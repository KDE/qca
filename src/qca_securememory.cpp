/*
 * Private secure memory pool for QCA.
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#include "qca_securememory_p.h"

#include <QtAlgorithms>
#include <QtGlobal>
#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <iterator>
#include <limits>
#include <list>
#include <mutex>
#include <new>
#include <vector>

#ifdef QCA_SECURE_MEMORY_ASAN
#include <sanitizer/asan_interface.h>
#endif

#ifdef Q_OS_WIN
#include <qt_windows.h>
#elif defined(Q_OS_UNIX)
#include <sys/mman.h>
#include <unistd.h>
#ifdef Q_OS_LINUX
#include <sys/syscall.h>
#endif
#if !defined(MAP_ANONYMOUS) && defined(MAP_ANON)
#define MAP_ANONYMOUS MAP_ANON
#endif
#endif

#if defined(__SANITIZE_THREAD__)
#define QCA_SECURE_MEMORY_TSAN
#elif defined(__has_feature)
#if __has_feature(thread_sanitizer)
#define QCA_SECURE_MEMORY_TSAN
#endif
#endif

namespace QCA {

void secureWipe(void *p, std::size_t bytes) noexcept
{
    if (!bytes)
        return;
#ifdef Q_OS_WIN
    SecureZeroMemory(p, bytes);
#elif defined(QCA_HAVE_EXPLICIT_BZERO)
    explicit_bzero(p, bytes);
#else
    auto *out = static_cast<volatile unsigned char *>(p);
    while (bytes--)
        *out++ = 0;
#endif
}

namespace {
constexpr std::size_t Unit           = alignof(std::max_align_t);
constexpr std::size_t Slab           = 64 * 1024;
constexpr auto        LockProbeDelay = std::chrono::milliseconds(20);
#ifdef QCA_SECURE_MEMORY_ASAN
// A whole extra unit keeps adjacent allocations separated even when a
// request is a multiple of the shadow granularity (8 bytes).
constexpr std::size_t Redzone = Unit;
static_assert(Unit % 8 == 0, "Secure allocation slots must align with ASan shadow granules");
#else
constexpr std::size_t Redzone = 0;
#endif

#if defined(Q_OS_UNIX) && !defined(QCA_SECURE_MEMORY_ASAN) && !defined(QCA_SECURE_MEMORY_TSAN)
#define QCA_SECURE_MEMORY_USE_MLOCK
#endif

#if defined(Q_OS_WIN) || defined(SYS_mlock) || defined(QCA_SECURE_MEMORY_USE_MLOCK)
constexpr bool CanLock = true;
#else
constexpr bool CanLock = false;
#endif

using Slot                  = std::uint16_t;
constexpr Slot Continuation = std::numeric_limits<Slot>::max();
// Most heads store the exact byte count plus one (zero denotes a free slot).
// Large heads use the last Unit values to encode the length of the last
// payload slot. The number of continuation slots gives the rest of the size.
constexpr Slot LargeHead = Continuation - Unit;
static_assert(Unit < Continuation / 2 && sizeof(Slot) <= Unit, "Invalid secure allocation slot width");
constexpr std::size_t WordBits = std::numeric_limits<quint64>::digits;
constexpr quint64     AllBits  = std::numeric_limits<quint64>::max();

std::size_t roundUp(std::size_t bytes, std::size_t alignment, std::size_t extra = 0)
{
    const auto max = std::size_t(std::numeric_limits<std::ptrdiff_t>::max());
    if (extra > max || alignment - 1 > max - extra || bytes > max - extra - (alignment - 1))
        throw std::bad_alloc();
    return ((bytes + alignment - 1) / alignment) * alignment + extra;
}

std::size_t allocationBytes(std::size_t bytes)
{
    return roundUp(std::max<std::size_t>(1, bytes), Unit, Redzone);
}

std::size_t systemPageSize()
{
#ifdef Q_OS_WIN
    SYSTEM_INFO info;
    GetSystemInfo(&info);
    return info.dwPageSize;
#elif defined(Q_OS_UNIX)
    const long n = sysconf(_SC_PAGESIZE);
    return n > 0 ? std::size_t(n) : 4096;
#else
    return 4096;
#endif
}

std::size_t pageSize()
{
    static const auto size = [] {
        const auto page = systemPageSize();
        if (!page || page % Unit != 0 || page > std::size_t(std::numeric_limits<std::ptrdiff_t>::max()) / 3)
            std::abort();
        return page;
    }();
    return size;
}

void poison(void *p, std::size_t size)
{
#ifdef QCA_SECURE_MEMORY_ASAN
    __asan_poison_memory_region(p, size);
#else
    Q_UNUSED(p);
    Q_UNUSED(size);
#endif
}

void unpoison(void *p, std::size_t size)
{
#ifdef QCA_SECURE_MEMORY_ASAN
    __asan_unpoison_memory_region(p, size);
#else
    Q_UNUSED(p);
    Q_UNUSED(size);
#endif
}

struct Region
{
    const std::size_t size;
    unsigned char    *data;
    std::vector<Slot> slots;
    // Search packed occupancy words. A slot tag still identifies an
    // allocation head and gives its precise length on free or resize.
    std::vector<quint64> occupied;
    std::size_t          largestFree;
    std::size_t          live           = 0;
    std::size_t          firstFree      = 0;
    std::size_t          dedicatedBytes = 0;
    bool                 locked         = false;
    bool                 reserve        = false;
    bool                 retired        = false;
    bool                 exposed        = false;

    Region(std::size_t bytes, bool dedicated)
        : size(roundUp(bytes, pageSize()))
        , slots(dedicated ? 0 : size / Unit)
        , occupied((slots.size() + WordBits - 1) / WordBits)
        , largestFree(slots.size())
    {
#if defined(Q_OS_UNIX) || defined(Q_OS_WIN)
        const auto page        = pageSize();
        const auto mappingSize = roundUp(size, page, 2 * page);
#endif
#ifdef Q_OS_WIN
        auto *base = static_cast<unsigned char *>(VirtualAlloc(nullptr, mappingSize, MEM_RESERVE, PAGE_NOACCESS));
        if (!base)
            throw std::bad_alloc();
        data = static_cast<unsigned char *>(VirtualAlloc(base + page, size, MEM_COMMIT, PAGE_READWRITE));
        if (!data) {
            if (!VirtualFree(base, 0, MEM_RELEASE))
                std::abort();
            throw std::bad_alloc();
        }
#elif defined(Q_OS_UNIX)
        int flags = MAP_PRIVATE | MAP_ANONYMOUS;
#ifdef MAP_CONCEAL
        flags |= MAP_CONCEAL;
#elif defined(MAP_NOCORE)
        flags |= MAP_NOCORE;
#endif
        void *base = mmap(nullptr, mappingSize, PROT_NONE, flags, -1, 0);
        if (base == MAP_FAILED)
            throw std::bad_alloc();
        data = static_cast<unsigned char *>(base) + page;
        if (mprotect(data, size, PROT_READ | PROT_WRITE) != 0) {
            if (munmap(base, mappingSize) != 0)
                std::abort();
            throw std::bad_alloc();
        }
#else
        data = static_cast<unsigned char *>(std::calloc(1, size));
        if (!data)
            throw std::bad_alloc();
#endif
    }

    Region(const Region &)            = delete;
    Region &operator=(const Region &) = delete;

    ~Region()
    {
        // A failed lock probe has never exposed any payload. In particular,
        // do not fault in an entire unused mapping to wipe it.
        if (exposed) {
            unpoison(data, size);
            secureWipe(data, size);
        }
        // Releasing the mapping releases its page locks after the wipe.
#ifdef Q_OS_WIN
        if (!VirtualFree(data - pageSize(), 0, MEM_RELEASE))
            std::abort();
#elif defined(Q_OS_UNIX)
        if (munmap(data - pageSize(), size + 2 * pageSize()) != 0)
            std::abort();
#else
        std::free(data);
#endif
    }

    bool tryLock()
    {
#ifdef Q_OS_WIN
        locked = VirtualLock(data, size) != 0;
#elif defined(SYS_mlock)
        // Sanitizer runtimes can report success from mlock() without locking,
        // including when an uninstrumented QCA is loaded by a sanitized process.
        locked = syscall(SYS_mlock, data, size) == 0;
#elif defined(QCA_SECURE_MEMORY_USE_MLOCK)
        locked = mlock(data, size) == 0;
#endif
        return locked;
    }

    void prepare()
    {
#if defined(MADV_DONTDUMP)
        (void)madvise(data, size, MADV_DONTDUMP);
#elif defined(MADV_NOCORE)
        (void)madvise(data, size, MADV_NOCORE);
#endif
        poison(data, size);
        exposed = true;
    }

    bool dedicated() const
    {
        return slots.empty();
    }

    void setBytes(std::size_t index, std::size_t bytes)
    {
        if (dedicated())
            dedicatedBytes = bytes;
        else if (bytes < LargeHead - 1)
            slots[index] = Slot(bytes + 1);
        else
            slots[index] = Slot(LargeHead + (bytes - 1) % Unit);
    }

    std::size_t bytesAt(std::size_t index) const
    {
        if (dedicated())
            return dedicatedBytes;
        const auto head = slots[index];
        if (head < LargeHead)
            return head - 1;
        auto       begin = slots.begin() + index + 1;
        const auto end   = std::find_if(begin, slots.end(), [](Slot value) { return value != Continuation; });
        return std::size_t(end - begin) * Unit - Redzone + (head - LargeHead + 1);
    }

    template<bool Busy> std::size_t firstBit(std::size_t begin, std::size_t end) const
    {
        for (auto word = begin / WordBits, offset = begin % WordBits; word < (end + WordBits - 1) / WordBits;
             ++word, offset                       = 0) {
            const auto bits = (Busy ? occupied[word] : ~occupied[word]) >> offset;
            if (bits)
                return std::min(end, word * WordBits + offset + qCountTrailingZeroBits(bits));
        }
        return end;
    }

    std::size_t skipUsed(std::size_t index) const
    {
        return index < slots.size() && slots[index] ? firstBit<false>(index, slots.size()) : index;
    }

    template<bool Busy> void mark(std::size_t begin, std::size_t count)
    {
        const auto last      = begin + count - 1;
        const auto firstWord = begin / WordBits;
        const auto lastWord  = last / WordBits;
        const auto firstMask = AllBits << (begin % WordBits);
        const auto lastMask  = AllBits >> (WordBits - 1 - last % WordBits);
        const auto update    = [](quint64 &word, quint64 mask) {
            if (Busy)
                word |= mask;
            else
                word &= ~mask;
        };
        if (firstWord == lastWord) {
            update(occupied[firstWord], firstMask & lastMask);
        } else {
            update(occupied[firstWord], firstMask);
            std::fill(occupied.begin() + firstWord + 1, occupied.begin() + lastWord, Busy ? AllBits : quint64(0));
            update(occupied[lastWord], lastMask);
        }
    }

    unsigned char *take(std::size_t bytes, std::size_t total)
    {
        const auto units = total / Unit;
        if (retired || units > largestFree || units > slots.size() - firstFree)
            return nullptr;

        auto        start       = firstFree;
        std::size_t largestSeen = 0;
        while (start <= slots.size() - units) {
            const auto end  = start + units;
            const auto busy = live ? firstBit<true>(start, end) : end;
            if (busy == end) {
                setBytes(start, bytes);
                std::fill_n(slots.begin() + start + 1, units - 1, Continuation);
                mark<true>(start, units);
                if (start == firstFree)
                    firstFree = skipUsed(end);
                return data + start * Unit;
            }
            largestSeen = std::max(largestSeen, busy - start);
            start       = skipUsed(busy);
        }
        // A failed search gives an upper bound. The unsearched tail has
        // fewer than the requested number of slots.
        largestFree = std::max(largestSeen, slots.size() - start);
        return nullptr;
    }

    bool extend(std::size_t index, std::size_t units)
    {
        if (units > slots.size() - index)
            return false;
        const auto end = index + units;
        if (live > 1 && firstBit<true>(index, end) != end)
            return false;
        std::fill_n(slots.begin() + index, units, Continuation);
        mark<true>(index, units);
        if (index == firstFree)
            firstFree = skipUsed(end);
        return true;
    }

    void release(std::size_t index, std::size_t units)
    {
        std::fill_n(slots.begin() + index, units, 0);
        mark<false>(index, units);
        firstFree = std::min(firstFree, index);
        if (!live) {
            largestFree = slots.size();
        } else if (largestFree < slots.size()) {
            // Only the gap adjoining the released slots can have grown.
            const auto before =
                std::find_if(std::make_reverse_iterator(slots.begin() + index), slots.rend(), [](Slot value) {
                    return value != 0;
                }).base();
            const auto after = firstBit<true>(index + units, slots.size());
            largestFree      = std::max(largestFree, after - std::size_t(before - slots.begin()));
        }
    }
};

using Regions = std::list<Region>;

struct Allocation
{
    Regions::iterator region;
    std::size_t       offset;
};

class Pool
{
public:
    Regions::iterator tryLocked(std::size_t bytes, bool dedicated)
    {
        if (!CanLock)
            return regions.end();
        // Always try existing locked slots first. If a new lock failed
        // recently, skip equally large probes while allowing smaller ones.
        if (failedLockSize && bytes >= failedLockSize) {
            if (std::chrono::steady_clock::now() < retryLockAt)
                return regions.end();
            failedLockSize = 0;
        }

        auto failedSize = bytes;
        try {
            const auto candidate = regions.emplace(regions.end(), bytes, dedicated);
            if (candidate->tryLock()) {
                candidate->prepare();
                return candidate;
            }
#ifdef Q_OS_LINUX
            // Linux uses EPERM when locking is unavailable at any size.
            if (errno == EPERM)
                failedSize = pageSize();
#endif
            regions.erase(candidate);
        } catch (const std::bad_alloc &) {
            // A pageable region may already have space even if a new
            // mapping or its metadata could not be allocated.
        }
        failedLockSize = failedSize;
        retryLockAt    = std::chrono::steady_clock::now() + LockProbeDelay;
        return regions.end();
    }

    Allocation find(const void *ptr)
    {
        const auto address = reinterpret_cast<std::uintptr_t>(ptr);
        for (auto region = regions.begin(); region != regions.end(); ++region) {
            const auto base = reinterpret_cast<std::uintptr_t>(region->data);
            if (address < base || address - base >= region->size)
                continue;
            const auto offset = std::size_t(address - base);
            if (region->dedicated()) {
                if (offset == 0 && region->live)
                    return {region, offset};
            } else if (offset % Unit == 0) {
                const auto entry = region->slots[offset / Unit];
                if (entry != 0 && entry != Continuation)
                    return {region, offset};
            }
            break;
        }
        return {regions.end(), 0};
    }

    void erase(Regions::iterator region)
    {
        if (region->locked)
            failedLockSize = 0;
        regions.erase(region);
    }

    std::mutex                            mutex;
    Regions                               regions;
    std::chrono::steady_clock::time_point retryLockAt {};
    std::size_t                           failedLockSize = 0;
    std::size_t                           unlockedLive   = 0;
    bool                                  active         = false;
    bool                                  lockedReserve  = false;
};

// The control object has process lifetime. Idle mappings are released at
// deinit. Live objects can outlast an Initializer and keep their backing.
Pool &pool()
{
    static Pool *const instance = new Pool;
    return *instance;
}

// All region and slot operations below run with the pool mutex held.
unsigned char *allocate(Pool &p, std::size_t bytes, std::size_t total)
{
    auto           region = p.regions.end();
    unsigned char *slot   = nullptr;
    const bool     pooled = total <= Slab / 2;
    if (p.active) {
        for (auto it = p.regions.begin(); it != p.regions.end(); ++it) {
            if (it->locked && (slot = it->take(bytes, total))) {
                region = it;
                break;
            }
        }

        if (region == p.regions.end()) {
            const auto minimum   = roundUp(total, pageSize());
            const auto preferred = pooled ? std::max(minimum, Slab) : minimum;
            region               = p.tryLocked(preferred, !pooled);
            // A smaller spill slab can use the remaining lock budget and
            // still share its pages across subsequent small allocations.
            if (region == p.regions.end() && minimum < preferred)
                region = p.tryLocked(minimum, false);
        }

        if (region == p.regions.end()) {
            for (auto it = p.regions.begin(); it != p.regions.end(); ++it) {
                if (!it->locked && (slot = it->take(bytes, total))) {
                    region = it;
                    break;
                }
            }
        }
    }

    if (region == p.regions.end()) {
        const bool dedicated = !p.active || !pooled;
        region               = p.regions.emplace(p.regions.end(), dedicated ? total : Slab, dedicated);
        region->prepare();
    }

    if (!slot) {
        if (region->dedicated()) {
            slot                   = region->data;
            region->dedicatedBytes = bytes;
        } else {
            slot = region->take(bytes, total);
            if (!slot)
                std::abort();
        }
    }

    ++region->live;
    if (!region->locked)
        ++p.unlockedLive;
    unpoison(slot, bytes);
    return slot;
}

void release(Pool &p, Allocation allocation, std::size_t bytes)
{
    const auto region = allocation.region;
    if (!region->locked)
        --p.unlockedLive;
    if (--region->live == 0 && !region->reserve) {
        // The region destructor wipes the backing before unmapping it.
        p.erase(region);
    } else {
        auto      *slot  = region->data + allocation.offset;
        const auto total = allocationBytes(bytes);
        unpoison(slot, total);
        secureWipe(slot, total);
        poison(slot, total);
        region->release(allocation.offset / Unit, total / Unit);
    }
}

bool resizeInPlace(Allocation allocation, std::size_t oldBytes, std::size_t bytes, std::size_t total)
{
    const auto region   = allocation.region;
    const auto oldTotal = allocationBytes(oldBytes);
    const auto index    = allocation.offset / Unit;
    auto      *slot     = region->data + allocation.offset;
    if (total > oldTotal) {
        if (region->dedicated()) {
            if (total > region->size)
                return false;
        } else if (!region->extend(index + oldTotal / Unit, (total - oldTotal) / Unit)) {
            return false;
        }
    }
    if (bytes < oldBytes) {
        unpoison(slot, oldTotal);
        secureWipe(slot + bytes, oldTotal - bytes);
        poison(slot, oldTotal);
    }
    if (total < oldTotal && !region->dedicated())
        region->release(index + total / Unit, (oldTotal - total) / Unit);
    region->setBytes(index, bytes);
    unpoison(slot, bytes);
    return true;
}
}

void secureMemoryInit(int preallocKiB)
{
    auto                       &p = pool();
    std::lock_guard<std::mutex> guard(p.mutex);
    if (p.active)
        return;
    const auto kb = std::size_t(std::max(64, preallocKiB));
    if (kb > std::numeric_limits<std::size_t>::max() / 1024)
        throw std::bad_alloc();
    const auto desired = roundUp(kb * 1024, pageSize());
    p.failedLockSize   = 0;
    auto reserve       = p.regions.end();
    // Keep a smaller locked reserve if the full request exceeds the budget.
    for (auto pages = desired / pageSize(); CanLock && pages; pages /= 2) {
        reserve = p.tryLocked(pages * pageSize(), false);
        if (reserve != p.regions.end())
            break;
    }
    if (reserve == p.regions.end()) {
        reserve = p.regions.emplace(p.regions.end(), desired, false);
        reserve->prepare();
    }
    reserve->reserve = true;
    p.lockedReserve  = reserve->locked;
    p.active         = true;
}

void secureMemoryDeinit()
{
    auto                       &p = pool();
    std::lock_guard<std::mutex> guard(p.mutex);
    p.active        = false;
    p.lockedReserve = false;
    for (auto it = p.regions.begin(); it != p.regions.end();) {
        if (it->live == 0) {
            it = p.regions.erase(it);
        } else {
            it->retired = true;
            it->reserve = false;
            ++it;
        }
    }
}

bool secureMemoryAvailable()
{
    auto                       &p = pool();
    std::lock_guard<std::mutex> guard(p.mutex);
    return p.active && p.lockedReserve && p.unlockedLive == 0;
}

void *secureAllocate(std::size_t bytes)
{
    const auto                  total = allocationBytes(bytes);
    auto                       &p     = pool();
    std::lock_guard<std::mutex> guard(p.mutex);
    return allocate(p, bytes, total);
}

void *secureReallocate(void *ptr, std::size_t bytes)
{
    if (!ptr)
        return secureAllocate(bytes);

    const auto                   total = allocationBytes(bytes);
    auto                        &p     = pool();
    std::unique_lock<std::mutex> guard(p.mutex);
    const auto                   allocation = p.find(ptr);
    if (allocation.region == p.regions.end()) {
        guard.unlock();
        qFatal("QCA: invalid secure memory allocation");
    }
    const auto oldBytes = allocation.region->bytesAt(allocation.offset / Unit);
    if (resizeInPlace(allocation, oldBytes, bytes, total))
        return ptr;

    auto *replacement = allocate(p, bytes, total);
    // Both allocations remain live during the copy, even across deinit.
    // List iterators also survive unrelated allocations and releases.
    guard.unlock();
    std::memcpy(replacement, ptr, std::min(oldBytes, bytes));
    guard.lock();
    release(p, allocation, oldBytes);
    return replacement;
}

void secureFree(void *ptr) noexcept
{
    if (!ptr)
        return;
    auto                        &p = pool();
    std::unique_lock<std::mutex> guard(p.mutex);
    const auto                   allocation = p.find(ptr);
    if (allocation.region == p.regions.end()) {
        guard.unlock();
        qFatal("QCA: invalid secure memory allocation");
    }
    release(p, allocation, allocation.region->bytesAt(allocation.offset / Unit));
}

} // namespace QCA
