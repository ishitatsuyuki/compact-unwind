// SPDX-License-Identifier: GPL-2.0
// Generate vmlinux.h with bpftool btf dump file /sys/kernel/btf/vmlinux format c
/* BTF emits tag-only declarations inside some generated structs. */
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wmissing-declarations"
#include "vmlinux.h"
#pragma clang diagnostic pop
#include <bpf/bpf_helpers.h>

extern s32 bpf_cuw_unwind_user(u64 *buf, u32 buf__sz) __ksym;
extern int bpf_task_work_schedule_resume(struct task_struct *task, struct bpf_task_work *tw,
					 void *map, int (*callback)(struct bpf_map *, void *,
								    void *)) __ksym;

#define CUW_SLOTS_PER_CPU 4U

struct cuw_sample {
	u64 pid_tgid;
	u64 timestamp_ns;
	u32 nr;
	u32 cpu;
	u64 entries[128];
};

struct cuw_work {
	struct bpf_task_work tw;
	struct cuw_sample sample;
};

/* config[0] = target_pid (0 = all tasks) */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 4);
	__type(key, u32);
	__type(value, u32);
} cuw_cfg SEC(".maps");

/* Per-CPU round-robin cursor */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, u32);
	__type(value, u32);
} cpu_rr SEC(".maps");

/* stats[0] = scheduled, stats[1] = dropped, stats[2] = unwind_ns,
 * stats[3] = unwind_frames, stats[4] = unwind_calls
 */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 5);
	__type(key, u32);
	__type(value, u64);
} stats SEC(".maps");

/* Four outstanding request slots per CPU to avoid slot drops at high Hz. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1024 * CUW_SLOTS_PER_CPU);
	__type(key, u32);
	__type(value, struct cuw_work);
} pending SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 22);
} traces SEC(".maps");

/* Task work runs in the sampled task's sleepable return-to-user context. */
static int collect_trace(struct bpf_map *map, void *key, void *value)
{
	struct cuw_work *work = value;
	struct cuw_sample *s = &work->sample;
	u64 t0, dt;
	u32 k2 = 2, k3 = 3, k4 = 4;
	u64 *cnt;
	int nr;

	t0 = bpf_ktime_get_ns();
	nr = bpf_cuw_unwind_user(s->entries, sizeof(s->entries));
	dt = bpf_ktime_get_ns() - t0;
	if (nr <= 0 || nr > 128)
		return 0;
	cnt = bpf_map_lookup_elem(&stats, &k2);
	if (cnt)
		__sync_fetch_and_add(cnt, dt);
	cnt = bpf_map_lookup_elem(&stats, &k3);
	if (cnt)
		__sync_fetch_and_add(cnt, nr);
	cnt = bpf_map_lookup_elem(&stats, &k4);
	if (cnt)
		__sync_fetch_and_add(cnt, 1);
	s->pid_tgid = bpf_get_current_pid_tgid();
	s->cpu = (*(u32 *)key) / CUW_SLOTS_PER_CPU;
	s->nr = nr;
	bpf_ringbuf_output(&traces, s, __builtin_offsetof(struct cuw_sample, entries) +
			   nr * sizeof(u64), 0);
	return 0;
}

SEC("perf_event")
int cuw_sample_user(struct bpf_perf_event_data *ctx)
{
	u32 zero = 0, one = 1;
	u32 *target_pid = bpf_map_lookup_elem(&cuw_cfg, &zero);
	u32 tgid = (u32)(bpf_get_current_pid_tgid() >> 32);
	u32 cpu, *rr, slot, i;
	struct task_struct *task;
	u64 ts;

	if (target_pid && *target_pid && tgid != *target_pid)
		return 0;

	cpu = bpf_get_smp_processor_id();
	rr = bpf_map_lookup_elem(&cpu_rr, &zero);
	slot = rr ? ((*rr)++ & (CUW_SLOTS_PER_CPU - 1)) : 0;
	task = bpf_get_current_task_btf();
	ts = bpf_ktime_get_ns();

	for (i = 0; i < CUW_SLOTS_PER_CPU; i++) {
		u32 idx = cpu * CUW_SLOTS_PER_CPU + ((slot + i) & (CUW_SLOTS_PER_CPU - 1));
		struct cuw_work *work = bpf_map_lookup_elem(&pending, &idx);

		if (!work)
			continue;
		if (bpf_task_work_schedule_resume(task, &work->tw, &pending, collect_trace) == 0) {
			u64 *cnt = bpf_map_lookup_elem(&stats, &zero);

			/* Only the owner can stamp this slot before returning to user mode. */
			work->sample.timestamp_ns = ts;
			if (cnt)
				(*cnt)++;
			return 0;
		}
	}

	{
		u64 *drop = bpf_map_lookup_elem(&stats, &one);
		if (drop)
			(*drop)++;
	}
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
