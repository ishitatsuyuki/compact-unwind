# Compact Out-of-Tree In-Kernel User Unwinder (`compact_unwind`)

## 1. Overview

`compact_unwind` is an out-of-tree, DKMS-buildable Linux kernel module and userland
runtime/profiler prototype built on top of Linux's deferred user-space unwinding
infrastructure (`kernel/unwind/deferred.c`, `CONFIG_UNWIND_USER=y`).

It demonstrates:
1. **Compact Unwind Table (`CUW2`)**: Combines `compact-frame` descriptor deduplication
   with OpenTelemetry-style 64 KiB code pages. The kernel searches only the
   chunk starts on the selected page and scans the chosen descriptor's rows.
2. **DWARF (`.eh_frame`) and PE (`.pdata`/`.xdata`) Conversion**: Userland conversion
   of unmodified ELF binaries and Wine PE modules into `CUW2` tables with prologue/body/epilogue
   chunking and CDE deduplication.
3. **Stack switches** use bounded interpreter bytecode for signal restorers,
   Wine dispatchers, Go goroutines and fibers.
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
|   - Scans /proc/self/maps -> converts .eh_frame/.pdata -> CUW2    |
|   - Registers sigaltstack & Wine PE/Unix stack-switch programs    |
|   - Maintains native NibbleMap + meta_index for HotSpot & RyuJIT  |
|   - Hooks _dl_debug_state / HotSpot CodeCache / CoreCLR JIT       |
+-------------------------------+-----------------------------------+
                                | ioctl(/dev/compact_unwind)
                                v
+-------------------------------------------------------------------+
| Out-of-Tree DKMS Kernel Module: compact_unwind.ko                 |
|  - Per-mm unwind registry (rhashtable/xarray + mmu_notifier)      |
|    * CUW2 tables (copied header, user-mapped sections)            |
|    * Stack-switch programs (sigaltstack, Wine, Go, fibers)       |
|    * JIT NibbleMap regions (user-space native mmap, zero GC)      |
|  - Core unwinder engine: cuw_unwind_current(entries, max_entries) |
|    1. Check stack-switch programs for ip in [ip_start, ip_end)    |
|    2. Check JIT NibbleMap regions (O(1) backward nibble scan)     |
|    3. Check CUW2 tables (page directory -> chunk -> CDE or STOP)  |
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

### 3.1 `CUW2` Compact Unwind Table

The converter writes a 48-byte `struct cuw_table_hdr` followed by the page
directory, address chunks, chunk descriptor entries (CDEs) and frame row
entries (FREs). The header contains magic `0x32575543` (`CUW2`), version 2,
the architecture, total size, section counts and byte offsets from the table
start. Code offsets are relative to the registered `code_base`. The exclusive
`u32 code_end` bounds the last chunk and must fit within `code_size`.

| Section | Layout | Meaning |
| --- | --- | --- |
| Page directory | `u32 page_dir[nr_pages + 1]` at the 4-byte aligned `page_dir_off` | The first chunk index whose start is at or above each 64 KiB boundary |
| Address chunks | 4 bytes each, `u16 start_low` and `u16 cde_idx` | Low 16 bits of the start offset and a descriptor index or sentinel |
| CDEs | 8 bytes each, `u32 fre_off`, `u16 nr_fres`, `u8 fre_type`, `u8 flags` | Offset into the FRE stream, row count, address width and signal or leaf flags |
| FRE stream | Variable-length records | Chunk-relative address, rule byte, full CFA offset and optional RA and FP offsets |

The directory covers `ceil(code_end / 65536)` pages. Its indices increase
monotonically from zero to `nr_addr_chunks`, with equal adjacent values for
a page without any starts. Each chunk extends up to the next start or
`code_end`. Single-row chunks, gaps and stops repeat their index at every
interior page boundary with `start_low = 0`. Multi-row chunks are shorter
than 64 KiB. They retain their original start when crossing a boundary so
all FRE addresses stay relative to the same base.

For a code offset below `code_end`, the kernel reads both directory entries
for page `p = off >> 16` in one 8-byte copy. It checks
`lo <= hi <= nr_addr_chunks` and binary searches `[lo, hi)` for the last
start at or below the low 16 bits of `off`. If that range is empty or starts
after the PC, chunk `lo - 1` supplies the rule with base
`((p - 1) << 16) | start_low`. A missing predecessor or an out-of-range
offset yields a miss.

- `CUW_CDE_STOP` (`0xFFFE`) represents an undefined return address, including
  `DW_CFA_undefined(RA)`. The walk ends at that frame even with FP fallback enabled.
- `CUW_CDE_NONE` (`0xFFFF`) represents a gap or unsupported rule and allows FP fallback.
- Indices below `nr_cdes` (at most 65,534 descriptors) select an FRE sequence.
  The address field occupies 1, 2 or 4 bytes according to `fre_type`. The rule
  byte selects SP or FP, optional RA and FP fields, a register RA, and signed
  offsets in 1 or 2 bytes scaled by eight or 4 unscaled bytes.

The 1021-bucket rule cache stores decoded rules. STOP returns directly.
The agent stores converted tables under `/tmp/cuw-cache/v3-*.cuw2` and
registers `code_end` as the code size. Earlier cache entries are ignored.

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
    The rule covers only its own bucket.
  - If bit 31 is 0: byte offset into `meta_arena` containing `struct cuw_jit_method_meta`
    followed by compact FREs relative to `method_start_pc`.
- The first eight bytes of `meta_arena` hold the region generation. A writer
  sets `CUW_JIT_UPDATING` during replacement and releases the next generation
  after updating the arena, index and nibbles. Each lookup checks the owning
  region ID and generation. Unreadable counters disable caching.
- Refresh builds a new map from the latest record for each method address.
  It compares the resulting metadata and publishes changed regions, including
  removals and changes to the first representable instruction.

### 3.3 Stack-switch bytecode

Register `struct cuw_interp_desc` via `CUW_IOC_REG_INTERP` with
`CUW_INTERP_F_SWITCH`. The trigger matches the exact frame IP and may repeat
up to `CUW_MAX_STACK_SWITCHES` times per walk. The program can load saved
registers from the stack, TLS or a runtime root and optionally emit frames
before `CUW_BC_SWITCH`. Its immediate selects the next native lookup PC.

- `CUW_BC_SWITCH_EXACT_IP` uses the saved PC for signals and Wine.
- Zero uses the saved return address minus one for fibers and Go.
- For native rules, `CUW_CDE_F_SIGNAL_FRAME` selects an exact PC.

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
│   ├── cuw_unwind.c         # Core unwinder (CUW2, NibbleMap, stack-switch, FP)
│   ├── cuw_kfunc.c          # BTF kfunc registration (KF_SLEEPABLE)
│   └── cuw_internal.h
├── bpf/
│   └── cuw_deferred.bpf.c   # BPF perf_event + bpf_task_work + kfunc demo profiler
├── user/
│   ├── cuw_dwarf.c          # .eh_frame DWARF -> CUW2 rows
│   ├── cuw_pe.c             # PE .pdata/.xdata -> CUW2 converter (for Wine)
│   ├── cuw_table.c          # Shared chunk deduplication and CUW2 page directory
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
