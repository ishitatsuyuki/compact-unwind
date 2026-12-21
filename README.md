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
- **Out-of-Tree Wiring**: `/dev/compact_unwind` ioctls, `KF_SLEEPABLE` BPF kfunc
  (`bpf_cuw_unwind_user`) for `perf_event` + `bpf_task_work_schedule_resume`,
  and optional `ftrace` `IPMODIFY` interposition on `unwind_user()`.
- **Unmodified Userland Compatibility**: Freestanding `-nostdlib` agent
  (`user/cuw_agent.so`, zero undefined symbols / zero `DT_NEEDED`), injected via
  reentrancy-safe raw-syscall `ptrace` (`user/cuw_inject`), with event-driven
  trace-pipe hooks on `_dl_debug_state` and Wine `NtMapViewOfSection*` plus
  `inotify` on JIT perf-map/jitdump files.

## Building

### Kernel Module (Out-of-Tree Kbuild or DKMS)

```bash
# Direct out-of-tree build
make kernel KDIR=/lib/modules/$(uname -r)/build

# Or DKMS
sudo cp -a . /usr/src/compact_unwind-0.1.0
sudo dkms add -m compact_unwind -v 0.1.0
sudo dkms build -m compact_unwind -v 0.1.0
```

### Userland Tools & BPF Deferred Profiler

```bash
make user tests
make bpf   # generates bpf/vmlinux.h from /sys/kernel/btf/vmlinux and builds bpf/cuw_deferred.bpf.o
```

## Quick Start

```bash
sudo insmod kernel/compact_unwind.ko
sudo chmod 666 /dev/compact_unwind

# Attach freestanding agent to an unmodified running process
sudo user/cuw_inject <PID> user/cuw_agent.so

# Sample deferred user stack traces via BPF kfunc at 1000 Hz
sudo user/cuw_bpf_prof --pid <PID> --freq 1000 --duration 5 --max-samples 10 --obj bpf/cuw_deferred.bpf.o

# Run unit & device tests
make check-device
```

See [DESIGN.md](DESIGN.md) for the full binary format and architecture specification.

## License

GPL-2.0-only (see [LICENSE](LICENSE)).
