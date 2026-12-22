// SPDX-License-Identifier: GPL-2.0-only
/*
 * BPF deferred user unwinding profiler runner.
 *
 * Loads bpf/cuw_deferred.bpf.o, attaches cuw_sample_user to per-CPU
 * PERF_COUNT_SW_CPU_CLOCK perf events, collects deferred user stack traces
 * captured via bpf_task_work_schedule_resume() + bpf_cuw_unwind_user() kfunc,
 * and symbolizes them.
 */
#define _GNU_SOURCE
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <errno.h>
#include <linux/perf_event.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
#include "symbolize.h"

struct cuw_sample {
	uint64_t pid_tgid;
	uint64_t timestamp_ns;
	uint32_t nr;
	uint32_t cpu;
	uint64_t entries[128];
};

static volatile sig_atomic_t stop_req;
static unsigned int filter_pid;
static unsigned int sample_count;
static unsigned int total_frames;
static unsigned int max_samples = 5;
static int quiet_mode;

static void on_sig(int sig)
{
	(void)sig;
	stop_req = 1;
}

static int handle_sample(void *ctx, void *data, size_t len)
{
	const struct cuw_sample *s = data;
	unsigned int tgid;

	(void)ctx;
	if (len < __builtin_offsetof(struct cuw_sample, entries))
		return 0;
	tgid = (unsigned int)(s->pid_tgid >> 32);
	if (filter_pid && tgid != filter_pid)
		return 0;
	sample_count++;
	total_frames += s->nr > 128 ? 128 : s->nr;
	if (!quiet_mode) {
		printf("=== deferred sample #%u pid=%u cpu=%u depth=%u ===\n",
		       sample_count, tgid, s->cpu, s->nr);
		cuw_symbolize(tgid, s->entries, s->nr > 128 ? 128 : s->nr, getenv("CUW_JITDUMP"));
	}
	if (max_samples && sample_count >= max_samples) {
		stop_req = 1;
		return -1;
	}
	return 0;
}

static int open_perf_event(int cpu, uint64_t freq)
{
	struct perf_event_attr attr = { 0 };

	attr.type = PERF_TYPE_SOFTWARE;
	attr.size = sizeof(attr);
	attr.config = PERF_COUNT_SW_CPU_CLOCK;
	attr.sample_freq = freq;
	attr.freq = 1;
	return (int)syscall(__NR_perf_event_open, &attr, -1, cpu, -1, 0);
}

static void read_stats(struct bpf_map *map, uint64_t totals[5])
{
	int cpus = libbpf_num_possible_cpus();
	uint64_t *values;
	uint32_t key;
	int i;

	/* Per-CPU map lookups include offline CPUs, too. */
	if (!map || cpus <= 0)
		return;
	values = calloc((size_t)cpus, sizeof(*values));
	if (!values)
		return;
	for (key = 0; key < 5; key++) {
		if (bpf_map_lookup_elem(bpf_map__fd(map), &key, values))
			continue;
		for (i = 0; i < cpus; i++)
			totals[key] += values[i];
	}
	free(values);
}

int main(int argc, char **argv)
{
	const char *obj_path = "bpf/cuw_deferred.bpf.o";
	int duration = 3;
	uint64_t freq = 99;
	long ncpus;
	struct bpf_object *obj = NULL;
	struct bpf_program *prog;
	struct bpf_map *rb_map, *cfg_map, *stats_map;
	struct ring_buffer *rb = NULL;
	struct bpf_link **links = NULL;
	int *pfds = NULL;
	long i;
	struct timespec start, now;

	for (i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "--pid") && i + 1 < argc)
			filter_pid = (unsigned int)atoi(argv[++i]);
		else if (!strcmp(argv[i], "--duration") && i + 1 < argc)
			duration = atoi(argv[++i]);
		else if (!strcmp(argv[i], "--max-samples") && i + 1 < argc)
			max_samples = (unsigned int)atoi(argv[++i]);
		else if (!strcmp(argv[i], "--freq") && i + 1 < argc)
			freq = strtoull(argv[++i], NULL, 10);
		else if (!strcmp(argv[i], "--quiet"))
			quiet_mode = 1;
		else if (!strcmp(argv[i], "--obj") && i + 1 < argc)
			obj_path = argv[++i];
		else {
			fprintf(stderr, "usage: %s [--pid PID] [--duration SEC] [--max-samples N] [--freq HZ] [--quiet] [--obj PATH]\n",
				argv[0]);
			return 2;
		}
	}

	signal(SIGINT, on_sig);
	signal(SIGTERM, on_sig);

	obj = bpf_object__open_file(obj_path, NULL);
	if (!obj) {
		fprintf(stderr, "cuw_bpf_prof: failed to open %s: %s\n", obj_path, strerror(errno));
		return 1;
	}
	if (bpf_object__load(obj) < 0) {
		fprintf(stderr, "cuw_bpf_prof: failed to load %s: %s\n", obj_path, strerror(errno));
		bpf_object__close(obj);
		return 1;
	}

	prog = bpf_object__find_program_by_name(obj, "cuw_sample_user");
	rb_map = bpf_object__find_map_by_name(obj, "traces");
	cfg_map = bpf_object__find_map_by_name(obj, "cuw_cfg");
	stats_map = bpf_object__find_map_by_name(obj, "stats");
	if (!prog || !rb_map) {
		fprintf(stderr, "cuw_bpf_prof: missing program or ringbuf map\n");
		bpf_object__close(obj);
		return 1;
	}
	if (cfg_map && filter_pid) {
		uint32_t zero = 0, pid_val = filter_pid;
		bpf_map_update_elem(bpf_map__fd(cfg_map), &zero, &pid_val, BPF_ANY);
	}

	ncpus = sysconf(_SC_NPROCESSORS_ONLN);
	if (ncpus <= 0)
		ncpus = 1;
	links = calloc((size_t)ncpus, sizeof(*links));
	pfds = calloc((size_t)ncpus, sizeof(*pfds));
	if (!links || !pfds) {
		bpf_object__close(obj);
		return 1;
	}

	for (i = 0; i < ncpus; i++) {
		pfds[i] = open_perf_event((int)i, freq);
		if (pfds[i] < 0) {
			perror("perf_event_open");
			continue;
		}
		links[i] = bpf_program__attach_perf_event(prog, pfds[i]);
		if (!links[i]) {
			fprintf(stderr, "cuw_bpf_prof: attach_perf_event cpu %ld failed\n", i);
			close(pfds[i]);
			pfds[i] = -1;
		}
	}

	rb = ring_buffer__new(bpf_map__fd(rb_map), handle_sample, NULL, NULL);
	if (!rb) {
		fprintf(stderr, "cuw_bpf_prof: ring_buffer__new failed\n");
		goto cleanup;
	}

	clock_gettime(CLOCK_MONOTONIC, &start);
	while (!stop_req) {
		ring_buffer__poll(rb, 100);
		clock_gettime(CLOCK_MONOTONIC, &now);
		if ((now.tv_sec - start.tv_sec) >= duration)
			break;
	}

	{
		uint64_t totals[5] = { 0 };
		uint64_t unw_ns, unw_frames, unw_calls;

		read_stats(stats_map, totals);
		unw_ns = totals[2];
		unw_frames = totals[3];
		unw_calls = totals[4];
		printf("cuw_bpf_prof: freq=%lluHz collected %u deferred samples ",
		       (unsigned long long)freq, sample_count);
		printf("(sched=%llu drop=%llu total_frames=%u avg_depth=%.1f ",
		       (unsigned long long)totals[0], (unsigned long long)totals[1],
		       total_frames, sample_count ? (double)total_frames / sample_count : 0.0);
		printf("unw_ns/call=%.0f unw_ns/frame=%.1f)\n",
		       unw_calls ? (double)unw_ns / unw_calls : 0.0,
		       unw_frames ? (double)unw_ns / unw_frames : 0.0);
	}

cleanup:
	if (rb)
		ring_buffer__free(rb);
	for (i = 0; i < ncpus; i++) {
		if (links[i])
			bpf_link__destroy(links[i]);
		if (pfds[i] >= 0)
			close(pfds[i]);
	}
	free(links);
	free(pfds);
	bpf_object__close(obj);
	return sample_count > 0 ? 0 : 1;
}
