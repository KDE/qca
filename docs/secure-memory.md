# QCA secure memory allocator

## Contract and threat model

The pool supplies aligned, zeroed storage for the public `qca_secure_*` API,
`SecureArray`, and the bundled big-integer scratch buffers. A caller owns the
requested interval and must synchronize all accesses to an allocation,
including resize and free. The allocator mutex serializes changes to metadata,
page ownership and lock accounting. Independent allocations can be accessed
concurrently, and a caller can hand an allocation to another thread.

Each mapping is anonymous. QCA tries existing locked storage first, then
tries to lock fresh pages. Locking can fail because of quota, privilege or
other OS constraints. Pageable allocations still have the same wipe and
bounds rules. After a failed probe, the pool waits up to 20 ms before
repeating a probe of at least that size. A smaller mapping can be tried
sooner. On Linux, a permission failure applies to all sizes during that
interval. Releasing a locked mapping permits an immediate retry. A
successful partial spill can be shared among smaller requests. The pool
keeps its initial reserve until deinitialization and releases empty spill
mappings. It leaves a previously pageable mapping in the pageable class.

`haveSecureMemory()` takes a snapshot under the pool mutex. It is true when
the current initial reserve is locked and all live QCA secure allocations
reside on locked pages. This includes still-live allocations from earlier
initializations. The snapshot refers to QCA pool pages and assumes that
callers leave their protection and locks under QCA control. A caller can
change process-wide VM state, for example with `munlockall()`. Allocations
made before initialization use wiping, pageable storage. A previously
pageable initial reserve continues to yield a conservative false snapshot
even if a later overflow allocation can be locked.

The allocator addresses residual data in reused storage, paging when the OS
accepts a lock, and accidental corruption at checked boundaries. Its
ordinary heap metadata contains addresses, lengths and occupancy, together
with the state needed for locking and lifetime management. A party with
arbitrary in-process reads or writes, privileged debugger access, or access
to VM snapshots can reach secret data. Locking also leaves hibernation,
caller-generated copies and platform dump facilities outside QCA's control.
The pool makes decisions based on allocation sizes and lifetime, and its
timing can reveal those patterns. A caller that needs
constant-time behavior must control the sizes and lifetime of its requests.

POSIX children can inherit private mapping contents without their page
locks. Use only the normal fork-to-exec or fork-to-exit path in the child
before invoking QCA again. Exclusion from core dumps is best effort through
native mapping flags or advice where available. Windows full-memory dumps
can include locked pages. [Linux mlock semantics](https://man7.org/linux/man-pages/man2/mlockall.2.html),
[Windows dump options](https://learn.microsoft.com/en-us/windows/win32/api/minidumpapiset/ne-minidumpapiset-minidump_type).

## Implementation and invariants

- The pool uses `alignof(std::max_align_t)`-byte slots. Pooled regions carry
  a 16-bit tag per slot to identify free space, an allocation head or a
  continuation. A head normally holds the exact requested byte count.
  For lengths beyond the direct encoding, the head records the final
  slot's payload length and the continuation run gives the remaining
  length. Dedicated mappings store their exact length in the descriptor.
- Allocation searches packed occupancy words. Tags and bits always change
  under the same mutex. After an unsuccessful first-fit search, a region
  caches an upper bound on the size of its largest free run. Taking slots
  can only reduce the actual maximum. When returning slots, only the
  adjoining run can produce a new maximum.
- Address validation uses an unsigned offset after checking the mapping
  base. Metadata is read only for a slot-aligned address inside the
  mapping. Free and continuation tags reject non-heads. Dedicated
  allocations accept only their base address. Foreign pointers, interior
  pointers and duplicate frees of unreused addresses fail closed. A
  dangling pointer whose address has been reused is indistinguishable
  from the new pointer under the public ABI.
- On POSIX and Windows two inaccessible pages enclose each payload
  mapping. They cost address space and a protection step per mapping.
  Metadata sits outside the mapping. Accesses into either boundary page
  fault. Within a live slab, neighbouring buffers share
  hardware pages.
- AddressSanitizer builds poison a new payload mapping and expose exactly
  the requested interval. An extra aligned slot ensures an addressable
  allocation is separated from the next allocation even at an
  eight-byte shadow boundary. The allocator temporarily unpoisons storage
  for wiping, then poisons returned slots. It unpoisons the full mapping
  before retiring its shadow. Linux uses the actual `mlock` syscall
  because ASan and TSan can replace the libc call with a success-returning
  stub, even when an instrumented process loads an uninstrumented QCA.
  Other ASan or TSan POSIX builds without a native path report pageable
  storage. Shadow checks require instrumented accesses and runtime
  support for user poisoning.
- Shrink wipes the removed bytes, including any alignment padding in the
  previous extent, before returning slots. In-place grow consumes
  adjacent clean slots or the page-rounded capacity of a dedicated
  mapping. It also works for already-live allocations in a retired
  region. A moving resize keeps the source allocation live until the
  copy is complete. The destination follows locked-first allocation
  policy and the source is wiped before release. A growth can still
  fall back to pageable memory if a second locked extent is unavailable.
- Releasing reusable slots wipes before clearing tags or bits. Teardown
  wipes each payload mapping before unmapping it and releasing its locks.
  Unused failed probes never received caller data. Wiping uses
  `SecureZeroMemory` on Windows, `explicit_bzero` where detected on Linux,
  and volatile byte stores elsewhere. Ordinary bounded copies execute
  outside the pool mutex when both allocation lifetimes are established.
- Failed mapping or protection operations leave the old allocation
  untouched. The constructor unmaps a failed protection setup before
  throwing. Failed lock probes leave existing storage usable. Rounding
  is checked against `ptrdiff_t` capacity, including ASan padding and
  native guard pages. An unexpected failure to unmap a QCA-owned region
  terminates after wiping the payload.
- On deinitialization the pool frees idle regions and retires live ones.
  Those regions can be resized in place or released by their existing
  owners. Subsequent initialization creates its own reserve. The small
  process-lifetime pool object remains available for late destructors.

Dedicated shrink keeps page-rounded capacity until release. This allows
growth without a copy or another lock attempt, at the cost of retaining
those pages when the new size remains small. Per-page protection of
entirely free slab pages would require protection transitions and cannot
cover neighbouring slots in a partially used page. QCA uses guard pages at
mapping boundaries and exact shadow poisoning in ASan builds.

## Comparison of allocator designs

- **Botan 3.14.1** supplies separately allocated locked pages with guards
  to a fixed pool. Twelve size classes cover 16–256 bytes. A bucket holds
  one class per page, uses an occupancy bitmap and returns empty pages to
  a FIFO free-page list. The debug path protects free pages. The
  requested size arrives on free, which is also used to choose a
  bucket. Requests the pool cannot serve go to the normal zeroed
  allocation path. Tests cover OS locking, and the pool fuzzer checks
  alignment, zeroed reuse and nonoverlap. QCA's unsized public free and
  resize require local length and live-head information. [Pool implementation](https://github.com/randombit/botan/blob/3.14.1/src/lib/utils/mem_pool/mem_pool.cpp),
  [pool interface](https://github.com/randombit/botan/blob/3.14.1/src/lib/utils/mem_pool/mem_pool.h),
  [allocation API](https://github.com/randombit/botan/blob/3.14.1/src/lib/utils/allocator.cpp),
  [locking adapter](https://github.com/randombit/botan/blob/3.14.1/src/lib/utils/locking_allocator/locking_allocator.cpp),
  [pool fuzzer](https://github.com/randombit/botan/blob/3.14.1/src/fuzzer/mem_pool.cpp),
  [OS tests](https://github.com/randombit/botan/blob/3.14.1/src/tests/test_os_utils.cpp).
- **OpenSSL** uses a fixed guarded buddy arena. External bitmaps encode
  block sizes and allocation state. Free-list heads are external and
  free-list links live in unused arena blocks. Splitting and coalescing
  find larger runs efficiently. Power-of-two rounding can waste close to
  half an allocated block, and QCA needs the exact byte count after
  shrinking within a size class. OpenSSL tests cover fallback before
  initialization, exhaustion, refusal to tear down with outstanding
  allocations and clearing. [Implementation](https://github.com/openssl/openssl/blob/master/crypto/mem_sec.c),
  [tests](https://github.com/openssl/openssl/blob/master/test/secmemtest.c).
- **libsodium** uses per-allocation mappings with a protected metadata
  page, guard pages, a canary and the payload placed at the end of its
  writable pages. Tests cover overflow rejection in sizing, zero-size
  allocations, protection changes and boundary detection. The VM cost per
  handle makes this attractive for dedicated buffers and expensive for
  QCA's small scratch allocations. QCA keeps its max-alignment and
  zero-on-allocation contract. [Implementation](https://github.com/jedisct1/libsodium/blob/master/src/libsodium/sodium/utils.c),
  [allocation tests](https://github.com/jedisct1/libsodium/blob/master/test/default/sodium_utils2.c),
  [boundary tests](https://github.com/jedisct1/libsodium/blob/master/test/default/sodium_utils3.c).
- **Libgcrypt** uses inline headers, 32-byte rounding, linear first-fit
  search and coalescing. It reserves a primary pool for locking and can
  use pageable overflow pools in non-FIPS configurations. Tests exercise
  the primary pool, overflow and out-of-core paths. Inlining QCA's
  header would cost one alignment unit per live buffer and would place
  allocator control data adjacent to application writes. [Implementation](https://github.com/gpg/libgcrypt/blob/master/src/secmem.c),
  [tests](https://github.com/gpg/libgcrypt/blob/master/tests/t-secmem.c).
- **QCA inline header vs. hash map.** The previous inline header is 16
  bytes on the measured ABI, with constant-time reverse lookup. The
  hash table moves control data out of the payload but adds a node per
  allocation and amortized bucket growth. The hash-specific allocation
  failure introduces a rollback after taking a slot. Each slab needs an ordinary heap allocation for its list node and one
  for each of the two arrays. A request served by the slab creates no
  ordinary heap allocation. A 64 KiB slab on the
  measured ABI uses 8,192 bytes of tags and 512 bytes of bitmap, both
  pageable. The region descriptor is 104 bytes with its four flags
  grouped, plus list links and heap overhead. Dedicated mappings need
  one list node and no arrays.
- **Size classes vs. variable extents.** Power-of-two classes or
  per-page size classes can make small allocation searches cheaper.
  Class rounding and partially occupied per-class pages add internal
  and external fragmentation. Adjacent-slot growth in the chosen
  layout can preserve a locked allocation even across a size threshold.
  A large request that fits the initial reserve may use it before
  resorting to a dedicated mapping.
- **Region lookup.** A linear search needs no address-index storage and
  the observed SecureArray, AES and BigInteger workloads fit one region.
  A sorted-range vector with binary search spent more time maintaining
  the index than it saved in the dedicated churn test. A page-indexed
  table would require more storage or an additional level of indirection
  and a key per tracked page or page group. The linear scan and global
  mutex remain scaling limits when many mappings are live. Split or
  per-thread arenas would require lock-budget coordination and more
  bookkeeping for cross-thread free and retirement.
- **Sized deallocation.** The bundled and experimental Botan adapters
  know buffer sizes. Their free path still needs region lookup, live-head
  validation, wiping and the same synchronization. The direct tag
  already supplies the length in the measured arithmetic workloads.
  A second private deallocation interface offered little leverage there,
  and the existing allocate/free entry points work with both backends.

## Reproducing the benchmark

Build the revisions in distinct Release build trees with the same compiler
and Qt. The comparisons below use `44e878dc` (master), `303e3daf` (inline
header), `66a70e26` (hash map) and this allocator. Build one shared
`qca-ossl` plugin for the AES-CBC case and use it for each revision. In the
commands, set `qca_build` to a Qt 6 build directory and `qca_plugins` to
the directory containing its `crypto` plugin subdirectory.

```sh
c++ -O3 -DNDEBUG -std=c++17 -pthread -Iinclude/QtCrypto -I"$qca_build" \
    $(pkg-config --cflags Qt6Core) tools/secure-memory-bench.cpp \
    -L"$qca_build/lib" -lqca3-qt6 $(pkg-config --libs Qt6Core) \
    -o secure-memory-bench
export LD_LIBRARY_PATH="$qca_build/lib"
export QCA_PLUGIN_PATH="$qca_plugins"
ldd ./secure-memory-bench
taskset -c 0 ./secure-memory-bench small 2000000 1
(ulimit -Sl 64; taskset -c 0 ./secure-memory-bench mixed 30000 1)
(ulimit -Sl 0; taskset -c 0 ./secure-memory-bench mixed 30000 1)
./secure-memory-bench fragmentation 150000 1 memory
(ulimit -Sl 0; strace -c -e trace=mmap,munmap,mprotect,madvise,mlock,munlock \
    ./secure-memory-bench mixed 10000 1)
```

Choose the same CPU affinity, number of workers and soft locking limit
for each build. Change `LD_LIBRARY_PATH` to switch allocator versions.
The operations include data writes. Resize measures a shrink and grow
pair. The blocked variant puts a neighbour next to the buffer before
attempting growth. Churn fixtures use a deterministic seed and hold 64
mixed buffers, 384 dedicated buffers or 1,024 buffers in the prolonged
fragmentation test. Use the same inputs for each library. Separate
processes isolate the lock budget and allocator lifetime.

The benchmark emits throughput and sampled p50/p95/p99 times. The
optional `memory` run samples `VmRSS` and `VmLck` and, with glibc 2.33
or later, the sum of allocated heap and malloc mapping sizes from
`mallinfo2`. These are process-level estimates including the harness.
Memory samples are outside the throughput comparison. Recompile with
`-DQCA_BENCH_COUNT_NEW -Wl,--export-dynamic` to count calls to ordinary
C++ `new` in a separate run. It measures STL and QCA object allocations,
excluding C allocator calls and the kernel's VM allocations.

## Linux measurements

Release builds used GCC 15.2, Qt 6.10.2 and 4 KiB pages on an Intel
Core i7-1255U. Single-thread runs were pinned to CPU 0. Four-thread
runs used CPUs 0, 2, 4 and 6. Results are medians of three runs with the
version order rotated. Each result gives **thousands of operations per
second / sampled p95 in microseconds**. The benchmark also emits p50
and p99. "Dedicated" churn keeps about 15 MiB of requests live, so it
exceeds even the 8 MiB lock budget. The master allocator differs in
protection and backing storage, especially at low lock limits.

| Workload | Limit (KiB) | Iterations per worker | Workers | Master | Inline | Hash map | Updated pool |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| small | 8,192 | 2,000,000 | 1 | 11,662 / 0.076 | 7,150 / 0.138 | 5,978 / 0.178 | 14,732 / 0.076 |
| medium | 8,192 | 200,000 | 1 | 146 / 4.98 | 135 / 6.89 | 129 / 7.27 | 2,684 / 0.331 |
| large | 8,192 | 1,500 | 1 | 7.07 / 128 | 1.46 / 3.43e+03 | 1.54 / 3.41e+03 | 4.48 / 205 |
| mixed | 8,192 | 100,000 | 1 | 849 / 2.53 | 369 / 4.8 | 351 / 5.2 | 1,024 / 0.647 |
| dedicated | 8,192 | 10,000 | 1 | 69.2 / 12.2 | 14.3 / 44.2 | 15.1 / 40.3 | 22.1 / 30.1 |
| fragmentation | 8,192 | 150,000 | 1 | 3,831 / 0.225 | 254 / 7.4 | 156 / 11.6 | 817 / 1.51 |
| resize | 8,192 | 300,000 | 1 | 3,650 / 0.176 | 1,837 / 0.405 | 1,619 / 0.506 | 6,916 / 0.121 |
| blocked | 8,192 | 220,000 | 1 | 2,805 / 0.225 | 1,062 / 0.688 | 851 / 0.839 | 3,644 / 0.185 |
| small | 8,192 | 160,000 | 4 | 6,399 / 3.88 | 3,785 / 6.33 | 2,363 / 10.3 | 6,469 / 3.78 |
| array | 8,192 | 300,000 | 1 | 1,359 / 0.409 | 2,002 / 0.335 | 1,670 / 0.391 | 3,069 / 0.211 |
| cipher | 8,192 | 60,000 | 1 | 324 / 1.6 | 267 / 1.96 | 251 / 2.26 | 373 / 1.45 |
| modpow | 8,192 | 220 | 1 | 0.591 / 3.9e+03 | 0.57 / 3.89e+03 | 0.454 / 4.14e+03 | 0.786 / 3.65e+03 |
| inverse | 8,192 | 800 | 1 | 1.35 / 3.37e+03 | 1.43 / 3.35e+03 | 1.19 / 3.43e+03 | 1.8 / 3.27e+03 |
| mixed | 64 | 30,000 | 1 | 1,221 / 2.01 | 128 / 34.8 | 129 / 31.2 | 826 / 2.89 |
| mixed | 0 | 30,000 | 1 | 210 / 16.4 | 14.1 / 49.2 | 14.1 / 51.3 | 802 / 3.24 |

There were zero moves in the unblocked resize fixture for the native
pools and two moves per iteration for master. The updated pool measured
about 1.26× master throughput on small raw requests and 1.33× on both
modular arithmetic fixtures. Four-worker small throughput was comparable
to master. Large sequential and dedicated churn achieved 63% and 32% of
master throughput respectively. They use a guarded mapping and native
lock attempt when an existing region cannot serve them. The updated
pool releases these mappings when empty.

This workload does not give one implementation a universal lead.
Under a 64 KiB limit the updated mixed throughput was about two-thirds
of master, with fewer lock attempts than either earlier native version.
With a zero limit the updated pool was about 57× the hash-map revision
and 3.8× master. The hash-map revision attempted a new lock before
looking at each existing pageable region. Master can fall back to
temporary file-backed storage at this limit.

### Search and wipe experiments

The initial 16-bit tag-only prototype removed hash nodes but still
searched long chains of occupied slots. In three pinned comparison runs,
the upper bound on free runs increased churn throughput from 156,000
to 268,000 ops/s. Adding a packed bitmap increased it to 677,000 ops/s
under the same test conditions. Median medium throughput in that
comparison fell from 1.86M to 1.43M ops/s with the prototype bitmap
updates. The shipped update handles whole bitmap words in bulk and
retains the exact lengths for common allocations.

A one-byte table halved tag storage but spent more time reconstructing
medium lengths. A byte table with a native byte search improved
fragmented scans compared with a plain byte table. Next-fit variants
were inconsistent across mixed and fragmented fixtures. A sorted region
index with binary-search lookup did not improve dedicated churn overall.
In the initial prototypes, removing guards gained about 11% on
dedicated churn. The region guards remain for the production mapping
boundary. The native wipe yielded about 17× the medium throughput of the
volatile loop in the first prototype comparison.

One P-core run of the hardware `cache-misses` counter for 150,000
fragmented operations recorded approximately 453,000 misses in the updated
pool, 1.57M in the hash-map version and 257,000 in master. The same
measurement over 2M small operations recorded approximately 77,000,
123,000 and 99,000 misses respectively. These are aggregate process
counters and include the benchmark harness.

### Mapping calls and memory

A separate traced run did 10,000 mixed operations. Counts include
loader overhead and initialization. The lock-probe time window
operates in real time, so the measured count depends on trace overhead.

| Limit (KiB) | Implementation | mlock (failed) | mmap | munmap | mprotect | madvise |
| ---: | --- | ---: | ---: | ---: | ---: | ---: |
| 8,192 | Master | 1,109 (0) | 101 | 1 | 20 | 0 |
| 8,192 | Inline | 160 (0) | 261 | 161 | 20 | 160 |
| 8,192 | Hash map | 165 (0) | 266 | 166 | 20 | 165 |
| 8,192 | Updated pool | 165 (0) | 266 | 166 | 185 | 165 |
| 64 | Master | 1,109 (618) | 101 | 1 | 20 | 0 |
| 64 | Inline | 1,427 (1,426) | 1,528 | 1,428 | 20 | 1,427 |
| 64 | Hash map | 1,423 (1,422) | 1,524 | 1,424 | 20 | 1,423 |
| 64 | Updated pool | 8 (7) | 273 | 173 | 192 | 165 |
| 0 | Master | 1 (1) | 1,211 | 1,109 | 20 | 0 |
| 0 | Inline | 20,133 (20,133) | 20,234 | 20,134 | 20 | 20,133 |
| 0 | Hash map | 20,133 (20,133) | 20,234 | 20,134 | 20 | 20,133 |
| 0 | Updated pool | 2 (2) | 268 | 168 | 187 | 165 |

The prolonged churn fixture also ran for one million iterations. It
sampled the same peak of 486,570 live payload bytes in each version.

| Implementation | Peak locked (KiB) | Increase in sampled RSS (KiB) | Increase in sampled libc heap (KiB) |
| --- | ---: | ---: | ---: |
| Master | 1,032 | 1,440 | 1,066 |
| Inline | 640 | 1,020 | 75 |
| Hash map | 576 | 956 | 129 |
| Updated pool | 576 | 1,004 | 112 |

In a separate 150,000-iteration placement trace of the updated pool, a
sample with 464,386 requested bytes occupied 472,224 bytes of rounded
slots. The nine slabs contained 117,600 free bytes, with the largest
contiguous gap at 47,184 bytes. This separates alignment waste from
space split among gaps. Two guard pages consume an extra 8 KiB of
virtual address space per mapping on this runner. QCA locks only the
interior payload. Sparse slabs can consume more ordinary
metadata memory than the previous hash map.

Profiled counts of ordinary C++ allocations during the timed operation
loops follow. Small raw and resize operations served by the initial
reserve need no auxiliary allocation. Spill mappings still incur the
descriptor and, for slabs, table allocation costs.

| Workload | Operations | Master | Inline | Hash map | Updated pool |
| --- | ---: | ---: | ---: | ---: | ---: |
| small | 100,000 | 0 | 0 | 100,000 | 0 |
| fragmentation | 150,000 | 9 | 61 | 150,048 | 67 |
| mixed (zero lock limit) | 10,000 | 3,316 | 30,001 | 40,001 | 496 |
| array | 50,000 | 300,000 | 100,000 | 200,000 | 100,000 |
| modpow | 220 | 24,430 | 24,207 | 1,446,547 | 24,207 |

An allocation-size trace of the actual public workloads showed one
region in each of the SecureArray, AES-CBC, modular exponentiation and
modular inverse tests. SecureArray principally allocated tens to a few
hundred bytes. The AES-CBC workload mostly allocated 1 KiB output and
scratch buffers. The modular arithmetic fixtures allocated hundreds
of thousands of buffers, all at most 256 bytes. The exponentiation
requests mostly used 65–256 bytes. Inverse spent more requests on
17–64-byte buffers. This explains why an allocation-specific hash
node was material even for arithmetic and why the single-region lookup
worked well in these fixtures.

## Verification

| Configuration | Result |
| --- | --- |
| Linux Qt 5.15.18 Release with available providers | 40/40 CTest entries passed |
| Linux Qt 6.10.2 Release with available providers | 40/40 CTest entries passed |
| Clang 21 ASan + LSan + UBSan, Qt 6, OpenSSL and Cyrus SASL | 39/39 CTest entries passed |
| Clang 21 TSan, instrumented QtBase 6.10.2, OpenSSL and Cyrus SASL | 39/39 CTest entries passed |
| Android API 28, Qt 6.12.0, NDK r30, x86 and x86_64 | Core library cross-compiled and linked |
| Linux experiment with Botan 3.14.1 and the updated allocator | BigInteger, BigIntegerModularArithmetic, SecureArray and SecureMemoryFaults passed |
| Linux Release LTO with the portable volatile wipe forced | SecureMemoryFaults passed |

Linux runs included a local Cyrus SASL SCRAM fixture. The ASan/TSan provider
set matches the main sanitizer job. A wider sanitizer run also exercised NSS
and GnuPG. NSS cipher and HMAC resource leaks and a PGP environment-fixture
leak reproduced on unmodified master. The narrower provider set completed
without those failures. An initial TSan run with the system Qt reported
synchronization issues in its uninstrumented dependencies. The result in
the table uses a separately built, instrumented QtBase.

The TSan run also exposed the sanitizer runtime's `mlock` interception.
The independent kernel probe rejected a lock under a zero limit while the
old libc path kept reporting a locked pool. The Linux syscall path fixed
the discrepancy in both the instrumented QCA build and a separate ASan
caller loading an uninstrumented QCA. Both limit-denial and lock-recovery
tests passed after this change.

Randomized tests keep live patterned allocations while allocating, resizing
and releasing their neighbours. Dedicated tests cover exact ASan boundary
and freed-slot shadow state, invalid pointers in subprocesses and resize
with outstanding allocations across deinitialization and reinitialization.
The Linux fault executable independently injects `mmap` and `mprotect`
failures, checks rollback and verifies zeroed payload bytes at unmap.
Its resize cases cross occupancy-word boundaries and the short and long
size encodings. The real lock tests use `RLIMIT_MEMLOCK` and an independent
kernel call to exercise both quota and permission paths.

The Linux shared library has the same exported symbol set, SONAME and
runtime dependency set as the hash-map revision. The Botan experiment
uses the source pinned to 3.14.1 and the same private allocate/free
entry points. Native Windows and macOS execution and Android device
execution remain outside this local verification.
