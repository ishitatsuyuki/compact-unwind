# Compact Out-of-Tree In-Kernel User Unwinder (`compact_unwind`)

## 1. Overview

`compact_unwind` is an out-of-tree, DKMS-buildable Linux kernel module and userland
runtime/profiler prototype built on top of Linux's deferred user-space unwinding
infrastructure (`kernel/unwind/deferred.c`, `CONFIG_UNWIND_USER=y`).

It demonstrates:
1. **Compact Unwind Table (`CUW3`)** uses a 4 KiB page directory and a
   nibble-packed stream of chunk lengths and descriptor indices. The kernel
   scans one page's stream and the selected descriptor's frame rows.
2. **DWARF (`.eh_frame`) and PE (`.pdata`/`.xdata`) Conversion**: Userland conversion
   of unmodified ELF binaries and Wine PE modules into `CUW3` tables with two-round dynamic
   programming and CDE deduplication.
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
   `dlopen` locks. The agent registers module tables and stack switches, then
   tracks loader events through tracefs and JIT file changes through inotify.

## 2. Architecture

```
+-------------------------------------------------------------------+
| Unmodified Target Process (C/C++, HotSpot JVM, .NET RyuJIT, Wine) |
|  [Reentrancy-safe ptrace-injected -nostdlib agent thread]         |
|   - Scans /proc/self/maps -> converts .eh_frame/.pdata -> CUW3    |
|   - Registers sigaltstack & Wine PE/Unix stack-switch programs    |
|   - Maintains NibbleMap, block_head and meta_index for JIT code   |
|   - Writes trace_marker and polls trace_pipe + inotify            |
+-------------------------------+-----------------------------------+
                                | ioctl(/dev/compact_unwind)
                                v
+-------------------------------------------------------------------+
| Out-of-Tree DKMS Kernel Module: compact_unwind.ko                 |
|  - Per-mm unwind registry (rhashtable/xarray + mmu_notifier)      |
|    * CUW3 tables (copied header, user-mapped sections)            |
|    * Stack-switch programs (sigaltstack, Wine, Go, fibers)       |
|    * JIT NibbleMap regions (user-space native mmap, zero GC)      |
|  - Core unwinder engine: cuw_unwind_current(entries, max_entries) |
|    1. Check stack-switch programs for ip in [ip_start, ip_end)    |
|    2. Check JIT NibbleMap regions (O(1) method-start lookup)      |
|    3. Check CUW3 tables (page directory -> chunk -> CDE or STOP)  |
|    4. Fallback to frame-pointer unwinding if enabled              |
|  - Wiring:                                                        |
|    * BPF kfunc: bpf_cuw_unwind_user(u64 *buf, u32 buf__sz)        |
|      (KF_SLEEPABLE, used with bpf_task_work deferred unwinding)   |
|    * ftrace IPMODIFY hook on unwind_user() -> wires directly into |
|      kernel/unwind/deferred.c (unwind_user_faultable / perf)      |
|    * ioctl CUW_IOC_UNWIND_SELF for synchronous self-test          |
+-------------------------------------------------------------------+
```

### 2.1 Loader notifications and reconciliation

The injector creates or reuses `/sys/kernel/tracing/instances/cuw` before
attaching. It requests mode `0751` on `instances`, `0755` on `cuw`, `0222` on
`trace_marker` and `0444` on `trace_pipe` so the target can open the files
with its own credentials. The instance is shared across processes.

Before the initial scan, the agent thread tries to create the instance and
opens a write-only `trace_marker` and a read-only, nonblocking `trace_pipe`.
Both descriptors are close-on-exec. Each event uses a single raw `write`
without allocation, userspace locks or retries.

| Marker payload | Source |
| --- | --- |
| `cuw:L` | glibc `_dl_debug_state` hook |
| `cuw:W` | Wine `NtMapViewOfSection*` hooks |
| `cuw:mod <hex_base> <hex_size> <path>` | Successful table registration, including cache hits. The hexadecimal values describe the registered code range. |

Records end with a newline. The agent truncates long paths to keep the
whole record within 1024 bytes. It polls `trace_pipe` and the `/tmp` inotify
watch for `POLLIN`, drains ready descriptors and rescans mappings and JIT
files. Marker contents never determine which tables to register.

If either open fails, including when another reader owns `trace_pipe`, the
agent closes any partial setup and skips loader hooks. A 500 ms poll timeout
keeps reconciliation running even if both tracefs and inotify are unavailable.
The worker closes its descriptors at shutdown and leaves instance removal to
the operator.

## 3. Binary Formats (`include/uapi/compact_unwind.h`)

### 3.1 `CUW3` Compact Unwind Table

The 48-byte `struct cuw_table_hdr` identifies the format with magic
`0x33575543` and version 3. It records the architecture, total byte size,
section sizes or counts, and byte offsets from the start of the table.
The table covers `[0, code_end)` relative to the registered `code_base`.
The exclusive `u32 code_end` must be positive and fit within `code_size`.

| Section | Layout | Meaning |
| --- | --- | --- |
| Page directory | `u32 page_dir[nr_pages + 1]` at 4-byte aligned `page_dir_off` | Byte offsets relative to `chunk_stream_off` |
| Chunk stream | `chunk_stream_size` bytes at `chunk_stream_off` | One byte-aligned stream per 4 KiB code page |
| CDEs | 8 bytes each at 4-byte aligned `cdes_off` | `u32 fre_off`, `u16 nr_fres`, `u8 fre_type`, `u8 flags` |
| Frame row entries (FREs) | `fre_data_size` bytes at `fre_data_off` | Chunk-relative address, rule byte, CFA offset and optional RA and FP offsets |

The page size is fixed at 4096 bytes regardless of the host page size.
`nr_pages = ((code_end - 1) >> 12) + 1`. Directory offsets increase from
zero to `chunk_stream_size`, which includes page padding and excludes the
alignment bytes before the CDEs.

The converter mines repeated sequences of up to eight frame rows within
each uninterrupted run of supported rules. Internal gaps must be under 24
code bytes and row offsets must fit in one byte. Two rounds of integer
dynamic programming minimize the estimated stream cost plus each sequence's
share of its CDE and FRE bytes. The first round uses occurrence counts.
The second uses the counts and frequency ranks of the selected sequences.
After each round, unprofitable sequences drop out. Single rows remain
available throughout and provide a fallback if mining runs out of memory.

The converter splits every chunk at page boundaries, preserving all gaps
and stops. A split inside a rule repeats that rule at offset zero on the
next page. A rule starting exactly at the boundary takes effect immediately.
The converter rebases subsequent rows to the new chunk start, deduplicates
the resulting descriptors, then assigns indices in descending reference
count order. Ties keep first encounter order. The 16 and 256 most frequent
descriptors therefore fit the hot and warm index fields, respectively.

#### Chunk encoding

Page `p` occupies bytes `[page_dir[p], page_dir[p + 1])` of the stream.
Read the low nibble of each byte first, then the high nibble. Within an
entry, concatenate the nibbles in read order, most significant first.
The table below lists fields from most to least significant. The converter
uses the first matching entry type. Lengths are in code bytes.

| First nibble | Bits | Fields | Length | Index |
| --- | ---: | --- | --- | --- |
| `0x0–0x7` | 12 | `0` (1 bit), length minus one (7 bits), index (4 bits) | 1–128 | 0–15 |
| `0xC` | 12 | `C`, length minus one (8 bits) | 1–256 | NONE |
| `0x8–0xB` | 20 | `10` (2 bits), length minus one (10 bits), index (8 bits) | 1–1024 | 0–255 |
| `0xD` | 20 | `D`, length minus one (12 bits), index (4 bits) | 1–4096 | 0–15 |
| `0xE` | 32 | `E`, length minus one (12 bits), index (16 bits) | 1–4096 | Any, including STOP and NONE |
| `0xF` | 4 | End-of-page pad, only in the last high nibble after an odd nibble count | — | — |

For example, a page containing one 4096-byte chunk with index zero uses
nibbles `D F F F 0` followed by pad `F`, stored as bytes `FD FF F0`.

#### Lookup

For `off < code_end`, the kernel reads both directory offsets for
`p = off >> 12` in one 8-byte copy and checks `lo <= hi <= chunk_stream_size`.
It scans from `cur = 0`, refilling a 256-byte buffer within that span.
Each entry covers `[cur, cur + length)`. When this interval contains
`off & 4095`, the chunk base is `(p << 12) + cur`. Otherwise the scan
advances by the length. It can consume at most 4096 entries. A read fault,
truncated entry, overlong chunk or pad before the target yields a miss.

- `CUW_CDE_STOP` (`0xFFFE`) represents an undefined return address, including
  `DW_CFA_undefined(RA)`. The walk ends at that frame even with FP fallback enabled.
- `CUW_CDE_NONE` (`0xFFFF`) represents a gap or unsupported rule and allows FP fallback.
- Indices below `nr_cdes` (at most 65,534 descriptors) select an FRE sequence.
  The address field occupies 1, 2 or 4 bytes according to `fre_type`. The rule
  byte selects SP or FP, optional RA and FP fields, a register RA, and signed
  offsets in 1 or 2 bytes scaled by eight or 4 unscaled bytes.

The 1021-bucket rule cache stores decoded rules. STOP returns directly.
The agent stores converted tables under `/tmp/cuw-cache/v5-*.cuw3` and
registers `code_end` as the code size. Earlier cache entries are ignored.

### 3.2 `CUW_JIT_NIBBLEMAP` (Non-Binary-Search, Zero GC Barrier)
- Code heap `[code_base, code_base + code_size)` partitioned into buckets of `1 << bucket_shift`
  bytes (default `bucket_shift = 5`, 32 bytes).
- `nibble_map`: 4 bits per bucket (low nibble = even bucket, high nibble = odd bucket).
  - `0` = no method starts in this bucket.
  - `1..15` (`n`) = method starts at `bucket_addr + ((n - 1) << sub_shift)` (default `sub_shift = 1`, 2-byte alignment).
- Each 64-bit NibbleMap word covers 16 buckets (512 code bytes by default).
  `block_head` contains one aligned `u32` per word, including a partial final
  word. Registration requires at least `ceil(buckets / 16) * sizeof(u32)` bytes.
  `block_head[w]` is zero unless a method from an earlier word covers the
  first byte of word `w`. In that case it holds `start_bucket + 1`, so even
  a method starting in bucket zero has a nonzero head.
- Method-start lookup is O(1) with at most three user-memory reads. The
  kernel reads the sampled word, masks out later buckets and checks nonzero
  nibbles from highest to lowest for a start at or before the PC. A local
  match costs one read. If no start qualifies, word zero misses immediately.
  For any other word the kernel reads its head once. A nonzero head must
  point strictly before bucket `16 * w`. The kernel then reads just the byte
  containing that start nibble and rejects an empty nibble or an offset
  outside the bucket. It never reads intervening words or follows another head.
- `meta_index[start_bucket]` (`u32` array in native `mmap` memory, indexed directly by `start_bucket`):
  - If bit 31 (`CUW_JIT_META_INLINE_BIT`) is set: inline 31-bit packed frame rule
    (encodes `use_fp`, `has_fp`, `cfa_off_words`, `fp_off_words`, `prolog_len`).
    The rule covers only its own bucket.
  - If bit 31 is 0: byte offset into `meta_arena` containing `struct cuw_jit_method_meta`
    followed by compact FREs relative to `method_start_pc`. The kernel checks
    `ip - method_start_pc < code_size` to reject gaps, including those in a
    method's final word. Metadata and FRE reads follow the start lookup.
- The first eight bytes of `meta_arena` hold the region generation. A writer
  sets `CUW_JIT_UPDATING` during replacement and releases the next generation
  after publishing the arena data, index, start nibble and heads in order.
  The writer fills heads from the word after the start through the word of
  the last code byte. Shortening or removing a method clears its old tail.
  Each lookup checks the owning region ID and generation. Unreadable
  counters disable caching.
- Refresh builds a new map from the latest record for each method address.
  It compares the resulting metadata and publishes changed regions, including
  removals and changes to the first representable instruction. It copies
  the rebuilt head table under the same update flag as the map and index.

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
│   ├── cuw_unwind.c         # Core unwinder (CUW3, NibbleMap, stack-switch, FP)
│   ├── cuw_kfunc.c          # BTF kfunc registration (KF_SLEEPABLE)
│   └── cuw_internal.h
├── bpf/
│   └── cuw_deferred.bpf.c   # BPF perf_event + bpf_task_work + kfunc demo profiler
├── user/
│   ├── cuw_dwarf.c          # .eh_frame DWARF -> CUW3 rows
│   ├── cuw_pe.c             # PE .pdata/.xdata -> CUW3 converter (for Wine)
│   ├── cuw_table.c          # Shared chunk deduplication and CUW3 page directory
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
