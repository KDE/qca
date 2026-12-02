/*
 * Linux fault injection for the private secure allocator.
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#include "qca_securememory_p.h"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <new>
#include <sys/mman.h>
#include <sys/resource.h>
#include <unistd.h>

namespace {

struct Mapping
{
    void          *base        = nullptr;
    std::size_t    size        = 0;
    unsigned char *payload     = nullptr;
    std::size_t    payloadSize = 0;
};

std::array<Mapping, 16> mappings;
enum class Fault
{
    None,
    Map,
    Protect
};
Fault fault = Fault::None;

void check(bool ok, const char *message)
{
    if (!ok) {
        std::fprintf(stderr, "%s\n", message);
        std::abort();
    }
}

std::size_t mappingCount()
{
    return std::count_if(mappings.begin(), mappings.end(), [](const Mapping &m) { return m.base != nullptr; });
}

template<class Operation> void expectBadAlloc(Operation operation)
{
    try {
        operation();
    } catch (const std::bad_alloc &) {
        return;
    }
    check(false, "Expected an allocation failure");
}

} // namespace

// Linker wrapping applies only to direct calls from the test executable.
// Qt and the sanitizer runtime keep using their own VM entry points.
extern "C" {
void *__real_mmap(void *, std::size_t, int, int, int, off_t);
int   __real_mprotect(void *, std::size_t, int);
int   __real_munmap(void *, std::size_t);

void *__wrap_mmap(void *address, std::size_t size, int prot, int flags, int fd, off_t offset)
{
    if (fault == Fault::Map) {
        errno = ENOMEM;
        return MAP_FAILED;
    }
    check(prot == PROT_NONE, "The mapping must start inaccessible");
    void *base = __real_mmap(address, size, prot, flags, fd, offset);
    if (base != MAP_FAILED) {
        const auto unused = std::find_if(mappings.begin(), mappings.end(), [](const Mapping &m) { return !m.base; });
        check(unused != mappings.end(), "Too many live mappings");
        *unused = {base, size, nullptr, 0};
    }
    return base;
}

int __wrap_mprotect(void *address, std::size_t size, int prot)
{
    const long page = sysconf(_SC_PAGESIZE);
    check(page > 0, "Cannot determine page size");
    const auto mapping = std::find_if(mappings.begin(), mappings.end(), [&](const Mapping &m) {
        return m.base && (static_cast<unsigned char *>(m.base) + page == address);
    });
    check(mapping != mappings.end() && size + 2 * page == mapping->size && prot == (PROT_READ | PROT_WRITE),
          "The writable payload must be bounded by two guard pages");
    if (fault == Fault::Protect) {
        errno = ENOMEM;
        return -1;
    }
    const int result = __real_mprotect(address, size, prot);
    if (result == 0) {
        mapping->payload     = static_cast<unsigned char *>(address);
        mapping->payloadSize = size;
    }
    return result;
}

int __wrap_munmap(void *address, std::size_t size)
{
    const auto mapping =
        std::find_if(mappings.begin(), mappings.end(), [&](const Mapping &m) { return m.base == address; });
    check(mapping != mappings.end() && mapping->size == size, "The whole mapping must be released");
    if (mapping->payload)
        check(std::all_of(mapping->payload,
                          mapping->payload + mapping->payloadSize,
                          [](unsigned char byte) { return byte == 0; }),
              "Payload must be wiped before the mapping is released");
    const int result = __real_munmap(address, size);
    if (result == 0)
        *mapping = {};
    return result;
}
}

int main()
{
    using namespace QCA;
    struct rlimit limit {};
    check(getrlimit(RLIMIT_MEMLOCK, &limit) == 0, "Cannot read RLIMIT_MEMLOCK");
    limit.rlim_cur = 0;
    check(setrlimit(RLIMIT_MEMLOCK, &limit) == 0, "Cannot set RLIMIT_MEMLOCK");

    for (auto kind : {Fault::Map, Fault::Protect}) {
        fault = kind;
        expectBadAlloc([] { secureMemoryInit(256); });
        check(mappingCount() == 0 && !secureMemoryAvailable(), "Failed initialization retained a mapping");
    }
    fault = Fault::None;
    secureMemoryInit(256);
    check(mappingCount() == 1, "Initialization did not retain exactly one reserve");
    auto *p = static_cast<unsigned char *>(secureAllocate(31));
    std::memset(p, 0xa5, 31);

    // Exercise the compact size encoding around slot and 16-bit boundaries
    // in the same reserve, including growth from a short allocation.
    for (const std::size_t size : {65517, 65518, 65519, 65535, 65536, 65537, 98351}) {
        check(secureReallocate(p, size) == p, "Growth should remain in the reserve");
        check(std::all_of(p + 31, p + size, [](unsigned char byte) { return byte == 0; }),
              "Reallocated tail is not zero");
        p[size - 1] = 0xa5;
        check(secureReallocate(p, 31) == p, "Shrink should remain in place");
    }

    for (auto kind : {Fault::Map, Fault::Protect}) {
        fault = kind;
        expectBadAlloc([&] { secureReallocate(p, 1024 * 1024); });
        check(mappingCount() == 1, "Failed growth leaked a mapping");
        check(std::all_of(p, p + 31, [](unsigned char byte) { return byte == 0xa5; }),
              "Failed growth changed the original buffer");
        auto *q = static_cast<unsigned char *>(secureAllocate(7));
        check(q != p && q[6] == 0, "Existing storage should be usable during mapping failures");
        secureFree(q);
    }
    fault = Fault::None;
    expectBadAlloc([&] { secureReallocate(p, std::numeric_limits<std::size_t>::max()); });
    secureMemoryDeinit();
    check(mappingCount() == 1 && p[30] == 0xa5, "Deinitialization released a live allocation");
    secureMemoryInit(64);
    check(mappingCount() == 2, "A retired mapping should remain separate from the new reserve");
    secureFree(p);
    check(mappingCount() == 1, "Final free retained a retired mapping");
    secureMemoryDeinit();
    check(mappingCount() == 0, "Deinitialization retained an idle mapping");
}
