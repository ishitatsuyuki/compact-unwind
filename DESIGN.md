# Compact Out-of-Tree In-Kernel User Unwinder (`compact_unwind`)

## 1. Overview

`compact_unwind` is an out-of-tree, DKMS-buildable Linux kernel module and userland
runtime/profiler prototype built on top of Linux's deferred user-space unwinding
infrastructure (`kernel/unwind/deferred.c`, `CONFIG_UNWIND_USER=y`).

It demonstrates:
1. **Compact Unwind Table (`CUW1`)**: A two-level deduplicated CFI-chunk table format
   inspired by `ishitatsuyuki/compact-frame`, significantly smaller than `.eh_frame`
   and SFrame while remaining O(log N) lookup and O(1) rule evaluation in the kernel.
2. **DWARF (`.eh_frame`) and PE (`.pdata`/`.xdata`) Conversion**: Userland conversion
   of unmodified ELF binaries and Wine PE modules into `CUW1` tables with prologue/body/epilogue
   chunking and CDE deduplication.
3. **Unified Stack-Switch Descriptors**: Safe, bounded, data-driven stack-switch rules
   supporting `sigaltstack` (`__restore_rt` / `rt_sigframe`) and Wine PE<->Unix stack
   transitions (`__wine_syscall_dispatcher` / `wine_unix_call`), with forward-compatible
   descriptor kinds for Go goroutine stacks (`g0`/`gobuf`) and ARM64 DBT trampolines.
4. **Non-Binary-Search JIT Unwinding (NibbleMap)**: A standardized, GC-load-barrier-free
   NibbleMap + direct-indexed metadata slot table (`CUW_JIT_NIBBLEMAP`) allowing O(1)
   code-address-to-unwind-info resolution from native memory with lock-free updates.
5. **Deferred Unwinding Wiring & Ad-hoc Kfunc**: Out-of-tree integration via enabled-by-default
   `ftrace` (`FTRACE_OPS_FL_IPMODIFY`) interposition on `unwind_user()` so
   `kernel/unwind/deferred.c` (and stock `perf` deferred callchains or `samply --deferred-unwind`)
   automatically use `compact_unwind` for registered address spaces, alongside
   `/dev/compact_unwind` ioctls and `BTF_KFUNCS` (`KF_SLEEPABLE` kfunc callable from sleepable
   BPF contexts such as `bpf_task_work` deferred callbacks).
6. **Unmodified Userland Compatibility**: A reentrancy-safe `ptrace` injector that uses
   raw syscalls only (`mmap`, `openat`, `read`, `close`, `mprotect`, `clone`) to map a
   `-nostdlib` agent into an already-running target process without touching `malloc` or
   `dlopen` locks, registers all module tables and stack switches, and hooks dynamic
   loader / HotSpot / RyuJIT (non-FP) events to keep unwind metadata up to date.

## 2. Architecture

```
+-------------------------------------------------------------------+
| Unmodified Target Process (C/C++, HotSpot JVM, .NET RyuJIT, Wine) |
|  [Reentrancy-safe ptrace-injected -nostdlib agent thread]         |
|   - Scans /proc/self/maps -> converts .eh_frame/.pdata -> CUW1    |
|   - Registers sigaltstack & Wine PE/Unix stack-switch descriptors |
|   - Maintains native NibbleMap + meta_index for HotSpot & RyuJIT  |
|   - Hooks _dl_debug_state / HotSpot CodeCache / CoreCLR JIT       |
+-------------------------------+-----------------------------------+
                                | ioctl(/dev/compact_unwind)
                                v
+-------------------------------------------------------------------+
| Out-of-Tree DKMS Kernel Module: compact_unwind.ko                 |
|  - Per-mm unwind registry (rhashtable/xarray + mmu_notifier)      |
|    * CUW1 module tables (pinned/copied or user-mapped)            |
|    * Stack-switch descriptors (sigaltstack, Wine, Go, ARM64 DBT)  |
|    * JIT NibbleMap regions (user-space native mmap, zero GC)      |
|  - Core unwinder engine: cuw_unwind_current(entries, max_entries) |
|    1. Check stack-switch descriptors for ip in [ip_start, ip_end) |
|    2. Check JIT NibbleMap regions (O(1) backward nibble scan)     |
|    3. Check CUW1 binary tables (binary search addr_chunks -> CDE) |
|    4. Fallback to frame-pointer unwinding if enabled              |
|  - Wiring:                                                        |
|    * BPF kfunc: bpf_cuw_unwind_user(u64 *buf, u32 buf__sz)        |
|      (KF_SLEEPABLE, used with bpf_task_work deferred unwinding)   |
|    * ftrace IPMODIFY hook on unwind_user() -> wires directly into |
|      kernel/unwind/deferred.c (unwind_user_faultable / perf)      |
|    * ioctl CUW_IOC_UNWIND_SELF for synchronous self-test          |
+-------------------------------------------------------------------+
```

## 3. Binary Formats (`include/uapi/compact_unwind.h`)

### 3.1 `CUW1` Compact Unwind Table
- **Header (`struct cuw_table_hdr`)**: Magic `0x31575543` (`"CUW1"`), version `1`, arch,
  section offsets and counts.
- **Level 1 (`struct cuw_addr_chunk`, 8 bytes)**:
  `start_off` (`u32`, code offset from module base), `cde_idx` (`u16`, `0xFFFF` = gap),
  `cfa_delta` (`u16`, additive CFA offset in 8-byte words for parameterized body chunks).
  End of chunk `i` is implicitly `chunks[i+1].start_off`. A trailing sentinel chunk marks
  the end of the covered code range.
- **Level 2 (`struct cuw_cde`, 8 bytes)**:
  `fre_off` (`u32`), `nr_fres` (`u16`), `fre_type` (`u8`: addr offset width 1/2/4 bytes),
  `flags` (`u8`: signal frame, stack switch, etc.).
- **Level 3 (FRE stream)**:
  Variable-length records relative to `chunk.start_off`:
  - `addr_off` (1/2/4 bytes per `cde.fre_type`)
  - `rule` (`u8` bitfield): `cfa_reg` (SP/FP/SPECIAL/SWITCH), `has_ra_off`, `has_fp_off`,
    `ra_in_reg`, `off_size` (1B*8, 2B*8, 4B raw)
  - `cfa_off` (1/2/4B), optional `ra_off`, optional `fp_off`

### 3.2 `CUW_JIT_NIBBLEMAP` (Non-Binary-Search, Zero GC Barrier)
- Code heap `[code_base, code_base + code_size)` partitioned into buckets of `1 << bucket_shift`
  bytes (default `bucket_shift = 5`, 32 bytes).
- `nibble_map`: 4 bits per bucket (low nibble = even bucket, high nibble = odd bucket).
  - `0` = no method starts in this bucket.
  - `1..15` (`n`) = method starts at `bucket_addr + ((n - 1) << sub_shift)` (default `sub_shift = 1`, 2-byte alignment).
- Lookup scans backwards from `bucket = (ip - code_base) >> bucket_shift` 16 buckets (64 bits)
  at a time (bounded by `max_scan_words`, default 128 = 64 KiB max method size) using bit-scan.
- `meta_index[start_bucket]` (`u32` array in native `mmap` memory, indexed directly by `start_bucket`):
  - If bit 31 (`CUW_JIT_META_INLINE_BIT`) is set: inline 31-bit packed frame rule
    (encodes `use_fp`, `has_fp`, `cfa_off_words`, `fp_off_words`, `prolog_len`).
    Zero additional memory reads!
  - If bit 31 is 0: byte offset into `meta_arena` containing `struct cuw_jit_method_meta`
    followed by compact FREs relative to `method_start_pc`.
- Concurrency: Lock-free publish protocol:
  1. Write FREs into `meta_arena` (if non-inline).
  2. Write `meta_index[start_bucket]` with release barrier (`__atomic_store_n(..., __ATOMIC_RELEASE)`).
  3. Set nibble in `nibble_map` with release barrier.
  Unloading clears the nibble to `0` first.

### 3.3 Stack-Switch Descriptors (`struct cuw_stack_switch_desc`)
- Matches `ip in [ip_start, ip_end)`.
- Computes `base` from `SP`, `FP`, `TLS_FS` (`current->thread.fsbase`), `TLS_GS`
  (`current->thread.gsbase`), or absolute address + `base_off`.
- Performs 0, 1, or 2 bounded `copy_from_user` pointer dereferences (`DEREF1`, `DEREF2`).
- Reads `next_ip`, `next_sp`, and optional `next_fp` at fixed offsets.
- Bypasses the monotonic `next_sp > cur_sp` check while enforcing a bounded max switch count
  (`CUW_MAX_STACK_SWITCHES = 16`) to prevent cycles.

## 4. Directory Layout

```
compact-unwind/
├── DESIGN.md
├── Makefile                 # Top-level build (module + userland + bpf + tests)
├── dkms.conf                # DKMS packaging config
├── include/
│   └── uapi/
│       └── compact_unwind.h # Shared kernel/userland UAPI & binary formats
├── kernel/
│   ├── Kbuild
│   ├── Makefile             # Out-of-tree Kbuild Makefile
│   ├── cuw_main.c           # Module init/exit, /dev/compact_unwind, ftrace hook
│   ├── cuw_registry.c       # Per-mm registry, ioctl handlers, mmu_notifier
│   ├── cuw_unwind.c         # Core unwinder (CUW1, NibbleMap, stack-switch, FP)
│   ├── cuw_kfunc.c          # BTF kfunc registration (KF_SLEEPABLE)
│   └── cuw_internal.h
├── bpf/
│   └── cuw_deferred.bpf.c   # BPF perf_event + bpf_task_work + kfunc demo profiler
├── user/
│   ├── cuw_dwarf.c          # .eh_frame DWARF -> CUW1 converter + chunk deduplicator
│   ├── cuw_pe.c             # PE .pdata/.xdata -> CUW1 converter (for Wine)
│   ├── cuw_convert.h
│   ├── cuw_convert_cli.c    # Standalone converter & stats CLI
│   ├── cuw_agent.c          # -nostdlib reentrancy-safe injected runtime agent
│   ├── cuw_agent_syscall.h  # Raw x86_64 Linux syscall wrappers (zero libc)
│   ├── cuw_agent_jit.c      # HotSpot & RyuJIT NibbleMap builders + inline hooks
│   ├── cuw_inject.c         # Reentrancy-safe ptrace injector (raw syscalls + clone)
│   └── cuw_prof.c           # Profiler CLI (attach, inject, deferred unwind via BPF/perf)
└── tests/
    ├── test_native_dwarf.c  # -fomit-frame-pointer deep recursion & complex prologues
    ├── test_sigaltstack.c   # sigaltstack + SA_ONSTACK signal handler unwinding
    ├── test_wine_switch.c   # Simulated Wine PE<->Unix stack switch + PE .pdata/.xdata
    ├── TestHotSpot.java     # Real HotSpot JVM JIT workload (non-FP / compiled frames)
    ├── ryujit_test/         # Real .NET 10 RyuJIT non-FP workload
    └── run_kvm_tests.sh     # End-to-end KVM VM test harness
```
