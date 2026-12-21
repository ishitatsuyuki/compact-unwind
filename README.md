# compact-unwind

Out-of-tree, DKMS-buildable in-kernel user-space unwinder prototype built on top
of Linux's deferred user-space unwinding infrastructure (`CONFIG_UNWIND_USER=y`).

## Features

- **Compact Unwind Format (`CUW1`)**: Two-level deduplicated CFI-chunk format
  inspired by `compact-frame`, with user/file-backed zero-copy tables cached by
  ELF GNU Build-ID (and PE timestamp/size) using atomic renames.
- **DWARF & PE Conversion**: Pure-C ELF64 `.eh_frame` and PE64 `.pdata`/`.xdata`
  converters with prologue/body/epilogue chunking and CDE deduplication.
- **Unified Stack-Switch Descriptors**: Bounded, data-driven descriptors for
  `sigaltstack` (`__restore_rt`) and Wine 9.0 PE↔Unix stack switching
  (`__wine_syscall_dispatcher` / `__wine_unix_call_dispatcher`), with reserved
  kinds for Go goroutine stacks and ARM64 DBT trampolines.
- **Non-Binary-Search JIT Unwinding (`CUW_JIT_NIBBLEMAP`)**: Lock-free,
  GC-load-barrier-free NibbleMap + direct-indexed metadata table with
  per-JIT-region user-space generation counters, demonstrated on OpenJDK 21
  HotSpot (non-FP) and .NET 10 RyuJIT (non-FP).
- **Fast Kernel Engine**: Tracks minimal registers (`{ip, sp, fp}` on x86-64),
  caches per-`mm` regions across consecutive frames, and uses a lock-free
  1021-bucket prime-sized replace-on-collision rule cache with generation-based
  invalidation.
- **Out-of-Tree Wiring**: Enabled-by-default `ftrace` `IPMODIFY` interposition
  on `unwind_user()` so stock `perf` deferred unwind mode and other
  `defer_callchain` profilers automatically use `compact_unwind` for registered
  processes, plus `/dev/compact_unwind` ioctls and a `KF_SLEEPABLE` BPF kfunc
  (`bpf_cuw_unwind_user`) for `perf_event` + `bpf_task_work_schedule_resume`.
- **Unmodified Userland Compatibility**: Freestanding `-nostdlib` agent
  (`user/cuw_agent.so`, zero undefined symbols / zero `DT_NEEDED`), injected via
  reentrancy-safe raw-syscall `ptrace` (`user/cuw_inject`), with event-driven
  trace-pipe hooks on `_dl_debug_state` and Wine `NtMapViewOfSection*` plus
  `inotify` on JIT perf-map/jitdump files.

## Building

Requires **Linux 7.0+** (with `CONFIG_MMU_NOTIFIER=y`, BTF/BPF kfunc support, and `CONFIG_UNWIND_USER=y` for the `unwind_user` hook).

### Kernel Module (Out-of-Tree Kbuild or DKMS)

```bash
# Direct out-of-tree build
make kernel KDIR=/lib/modules/$(uname -r)/build

# Or DKMS
sudo cp -a . /usr/src/compact_unwind-0.1.0
sudo dkms add -m compact_unwind -v 0.1.0
sudo dkms build -m compact_unwind -v 0.1.0
```

### Userland Tools

```bash
make user tests
# Optional: only needed for the standalone BPF deferred profiler demo
make bpf   # generates bpf/vmlinux.h from /sys/kernel/btf/vmlinux and builds bpf/cuw_deferred.bpf.o
```

## Quick Start

Warning: This makes use of function hooking. Doing this on game processes with anti-cheat will get you banned.

```bash
sudo insmod kernel/compact_unwind.ko
sudo chmod 666 /dev/compact_unwind

# Attach freestanding agent to an unmodified running process
sudo user/cuw_inject <PID> user/cuw_agent.so

# Preferred: profile with stock perf in deferred unwind mode (wired via ftrace hook on unwind_user())
sudo perf record -p <PID> --call-graph fp,defer -- sleep 5
sudo perf report
```

You can also use [`samply` (`deferred` branch)](https://github.com/ishitatsuyuki/samply/tree/deferred) (`https://github.com/ishitatsuyuki/samply.git`, branch `deferred`), which supports deferred unwinding via `samply record --deferred-unwind`:

```bash
samply record --deferred-unwind -p <PID>
```

Alternatively, you can run the standalone BPF kfunc profiler demo or the test suite:

```bash
# Sample deferred user stack traces via BPF kfunc at 1000 Hz
sudo user/cuw_bpf_prof --pid <PID> --freq 1000 --duration 5 --max-samples 10 --obj bpf/cuw_deferred.bpf.o

# Run unit & device tests
make check-device
```

See [DESIGN.md](DESIGN.md) for the full binary format and architecture specification.

## License

GPL-2.0-only (see [LICENSE](LICENSE)).
