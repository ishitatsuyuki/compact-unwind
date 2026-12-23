# compact-unwind

Out-of-tree, DKMS-buildable in-kernel user-space unwinder prototype built on top
of Linux's deferred user-space unwinding infrastructure (`CONFIG_UNWIND_USER=y`).

## Features

- **CUW4** (version 8) indexes self-contained power-of-two code blocks
  (`block_shift` in `8..12`, i.e., 256 B–4 KiB, auto-selected per binary).
  Each block packs chunk lengths and frequency-ranked descriptor indices
  into 12, 16, 20, 24 or 32 bits, low nibble first. Gaps of up to 16 bytes
  use just 8 bits. Gaps allow frame-pointer fallback; an undefined return
  address stops the walk. Most single-row rules (including `>= 64 B` function
  bodies) fit inside the 8-byte `struct cuw_cde`, skipping `fre_data` and the
  FRE scan on a rule cache miss. See the
  [CUW4 layout](DESIGN.md#31-cuw4-compact-unwind-table).
- **DWARF & PE Conversion**: Pure-C ELF64 `.eh_frame` and PE64 `.pdata`/`.xdata`
  converters with two-round dynamic programming and CDE deduplication.
- **Stack switches** use bounded interpreter bytecode for `sigaltstack`
  (`__restore_rt`), Wine PE↔Unix dispatchers, Go goroutines and fibers.
- **JIT unwinding (`CUW_JIT_NIBBLEMAP`)** finds method starts in O(1) time.
  Each 16-bucket NibbleMap word has a 32-bit `block_head[]` entry that
  points directly to a method spanning the word boundary. Lookup reads
  the current word and, if needed, its head and one earlier nibble byte.
  Even large methods need at most three reads to locate the start.
  The kernel then indexes native metadata directly. Per-region generation
  counters support lock-free updates without GC load barriers. The agent
  supports non-FP code from OpenJDK 21 HotSpot and .NET 10 RyuJIT.
- **Fast Kernel Engine**: Tracks minimal registers (`{ip, sp, fp}` on x86-64),
  uses lockless RCU `maple_tree` region lookup with a 2-slot per-walk table
  cache (`walk.tables[2]`), a lock-free per-CPU 4096-set, two-way rule cache
  with generation-based invalidation, and a batched SMAP direct-scan fast path
  with bounded work (`CUW_MAX_BLOCK_CHUNKS = 512`, `CUW_MAX_FRES = 512`).
- **Out-of-Tree Wiring**: Enabled-by-default `ftrace` `IPMODIFY` interposition
  on `unwind_user()` so stock `perf` deferred unwind mode and other
  `defer_callchain` profilers automatically use `compact_unwind` for registered
  processes, plus `/dev/compact_unwind` ioctls and a `KF_SLEEPABLE` BPF kfunc
  (`bpf_cuw_unwind_user`) for `perf_event` + `bpf_task_work_schedule_resume`.
- **Unmodified Userland Compatibility**: Freestanding `-nostdlib` agent
  (`user/cuw_agent.so`, zero undefined symbols / zero `DT_NEEDED`), injected via
  reentrancy-safe raw-syscall `ptrace` (`user/cuw_inject`), with tracefs
  notifications from `_dl_debug_state` and Wine `NtMapViewOfSection*` plus
  `inotify` on JIT perf-map/jitdump files and periodic reconciliation.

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

### Converting a binary

```bash
user/cuw_convert user/cuw_agent.so /tmp/agent.cuw4
```

The summary reports the total table size, block count (`nr_blocks`), packed
stream size, entry count and descriptor deduplication ratio. Bits per entry
equals eight times the stream byte count divided by the entry count, including
block padding in the numerator and gaps and stops in the denominator.

The agent caches file-backed tables
under `/tmp/cuw-cache/v11-*.cuw4`, keyed by ELF GNU Build-ID or file content
hash and published by atomic rename. Older table versions are rejected.

Rebuild the kernel module, converter, agent and any JIT publishers together.
Regenerate standalone tables with the CUW4 converter.
The `CUW_IOC_REG_JIT` descriptor now requires `block_head_addr` and
`block_head_size`. See [the NibbleMap layout](DESIGN.md#32-cuw_jit_nibblemap-non-binary-search-zero-gc-barrier)
for the encoding and publication order.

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

# Run unit and device tests
make check
make check-device
# Additional runtime tests require Python, Lua, LuaJIT, Node.js and Go
make check-runtimes
```

### Loader events

Before attaching, `cuw_inject` prepares the shared tracefs instance
`/sys/kernel/tracing/instances/cuw`. The agent writes loader tags (`cuw:L` for
glibc and `cuw:W` for Wine) and `cuw:mod <hex_base> <hex_size> <path>` records
to `trace_marker`. It polls and drains the instance's nonblocking `trace_pipe`.
If either file cannot be opened, the agent uses `inotify` and a 500 ms
reconciliation timer.

The injector makes `trace_marker` world-writable and `trace_pipe` world-readable.
Other local users with path access can post events or see module addresses and
paths. Use this setup on a trusted host. On kernels that allow only one reader,
opening `trace_pipe` again returns `EBUSY`. To inspect the agent's reads while
the target loads a library, use the worker `tid` printed by the injector.

```bash
sudo strace -yy -s 4096 -e trace=read -P /sys/kernel/tracing/instances/cuw/trace_pipe -p <tid>
```

After all agents exit, remove the instance with
`sudo rmdir /sys/kernel/tracing/instances/cuw` and restore the previous mode
of `/sys/kernel/tracing/instances` if the injector changed it.

See [DESIGN.md](DESIGN.md) for the full binary format and architecture specification.

## License

GPL-2.0-only (see [LICENSE](LICENSE)).
