/*
 * Opt-in benchmark for the QCA secure memory allocator. See docs/secure-memory.md.
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#include <QCoreApplication>
#include <QtCrypto>
#include <qca_bigint.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <iostream>
#include <limits>
#include <new>
#include <string>
#include <thread>
#include <vector>

#ifdef Q_OS_LINUX
#include <malloc.h>
#endif

#ifdef QCA_BENCH_COUNT_NEW
// Profile ordinary C++ allocations in a separate run from the timing run.
static std::atomic<std::size_t> newCalls {0};

void *operator new(std::size_t bytes)
{
    void *p = std::malloc(bytes ? bytes : 1);
    if (!p)
        throw std::bad_alloc();
    newCalls.fetch_add(1, std::memory_order_relaxed);
    return p;
}

void *operator new[](std::size_t bytes)
{
    return ::operator new(bytes);
}

void operator delete(void *p) noexcept
{
    std::free(p);
}
void operator delete[](void *p) noexcept
{
    std::free(p);
}
void operator delete(void *p, std::size_t) noexcept
{
    std::free(p);
}
void operator delete[](void *p, std::size_t) noexcept
{
    std::free(p);
}
#endif

namespace {

using Clock       = std::chrono::steady_clock;
using Nanoseconds = std::chrono::nanoseconds;

[[noreturn]] void fail(const char *message)
{
    std::fprintf(stderr, "%s\n", message);
    std::exit(EXIT_FAILURE);
}

int positiveInt(const char *argument)
{
    char *end;
    errno            = 0;
    const auto value = std::strtol(argument, &end, 10);
    if (errno == ERANGE || end == argument || *end || value < 1 || value > std::numeric_limits<int>::max())
        fail("Expected a positive integer");
    return int(value);
}

struct Memory
{
    std::size_t rss    = 0;
    std::size_t locked = 0;
    std::size_t heap   = 0;
};

Memory memory()
{
    Memory usage;
#ifdef Q_OS_LINUX
    if (auto *status = std::fopen("/proc/self/status", "r")) {
        char line[256];
        while (std::fgets(line, sizeof(line), status)) {
            if (std::sscanf(line, "VmRSS: %zu kB", &usage.rss) == 1)
                continue;
            if (std::sscanf(line, "VmLck: %zu kB", &usage.locked) == 1)
                continue;
        }
        std::fclose(status);
    }
#if defined(__GLIBC_PREREQ)
#if __GLIBC_PREREQ(2, 33)
    const auto heap = mallinfo2();
    usage.heap      = heap.uordblks + heap.hblkhd;
#endif
#endif
#endif
    return usage;
}

struct Result
{
    std::vector<long long> latency;
    std::size_t            moves               = 0;
    std::size_t            checksum            = 0;
    std::size_t            peakRequested       = 0;
    std::size_t            requestedAtPeakLock = 0;
    Memory                 peakUsage;

    void sampleMemory(std::size_t requested)
    {
        const auto usage = memory();
        peakRequested    = std::max(peakRequested, requested);
        peakUsage.rss    = std::max(peakUsage.rss, usage.rss);
        peakUsage.heap   = std::max(peakUsage.heap, usage.heap);
        if (usage.locked >= peakUsage.locked) {
            if (usage.locked > peakUsage.locked)
                requestedAtPeakLock = 0;
            peakUsage.locked    = usage.locked;
            requestedAtPeakLock = std::max(requestedAtPeakLock, requested);
        }
    }
};

template<class Job> void run(int iterations, bool measureMemory, Result &result, Job job)
{
    const int interval = std::max(1, iterations / 1024);
    for (int i = 0; i < iterations; ++i) {
        const bool sample = i % interval == 0;
        const auto start  = sample ? Clock::now() : Clock::time_point {};
        const auto live   = job(i, measureMemory && sample);
        if (sample) {
            result.latency.push_back(std::chrono::duration_cast<Nanoseconds>(Clock::now() - start).count());
            if (measureMemory && live)
                result.sampleMemory(live);
        }
    }
}

void sequential(const std::string &name, int iterations, bool measureMemory, Result &result)
{
    const bool large  = name == "large";
    const bool medium = name == "medium";
    run(iterations, measureMemory, result, [&](int i, bool sampleMemory) {
        const int size = large ? 131072 + (i % 16) * 65536 : medium ? 257 + (i * 1237LL) % (32768 - 256) : 1 + i % 256;
        auto     *p    = static_cast<unsigned char *>(qca_secure_alloc(size));
        std::memset(p, 0x5a, size);
        result.checksum += p[size - 1];
        if (sampleMemory)
            result.sampleMemory(size);
        qca_secure_free(p);
        return 0;
    });
}

struct Block
{
    void *data = nullptr;
    int   size = 0;
};

void churn(const std::string &name, int iterations, unsigned seed, bool measureMemory, Result &result)
{
    const bool         dedicated     = name == "dedicated";
    const bool         fragmentation = name == "fragmentation";
    std::vector<Block> live(dedicated ? 384 : fragmentation ? 1024 : 64);
    std::size_t        requested = 0;
    auto               next      = [&seed] {
        seed ^= seed << 13;
        seed ^= seed >> 17;
        seed ^= seed << 5;
        return seed;
    };
    bool crowded = false;
    run(iterations, measureMemory, result, [&](int i, bool) {
        if (i >= int(live.size()))
            crowded = true;
        auto &block = live[crowded ? next() % live.size() : std::size_t(i)];
        if (block.data) {
            qca_secure_free(block.data);
            requested -= block.size;
        }
        const auto random = next();
        block.size        = dedicated ? 32769 + random % 16384
                   : random % 8 == 0  ? 257 + random % (fragmentation ? 3840 : 32512)
                                      : 1 + random % 256;
        block.data        = qca_secure_alloc(block.size);
        std::memset(block.data, 0x5a, block.size);
        requested += block.size;
        return requested;
    });
    for (const auto &block : live) {
        if (block.data)
            qca_secure_free(block.data);
    }
}

void resize(const std::string &name, int iterations, bool measureMemory, Result &result)
{
    const bool blocked = name == "blocked";
    run(iterations, measureMemory, result, [&](int i, bool sampleMemory) {
        const int     size  = 129 + i % 512;
        constexpr int small = 17;
        auto         *p     = static_cast<unsigned char *>(qca_secure_alloc(size));
        // In the blocked case, the live neighbour prevents growing past the
        // original slot range when both allocations share a slab.
        void *neighbour = blocked ? qca_secure_alloc(size) : nullptr;
        std::memset(p, 0x5a, size);
        auto address = reinterpret_cast<quintptr>(p);
        p            = static_cast<unsigned char *>(qca_secure_realloc(p, small));
        result.moves += reinterpret_cast<quintptr>(p) != address;
        address         = reinterpret_cast<quintptr>(p);
        const int grown = blocked ? size + 64 : size;
        p               = static_cast<unsigned char *>(qca_secure_realloc(p, grown));
        result.moves += reinterpret_cast<quintptr>(p) != address;
        if (p[small - 1] != 0x5a || p[small] != 0 || p[grown - 1] != 0)
            fail("Resize did not preserve the prefix and zero the new bytes");
        result.checksum += p[small - 1];
        if (sampleMemory)
            result.sampleMemory(grown + (blocked ? size : 0));
        if (neighbour)
            qca_secure_free(neighbour);
        qca_secure_free(p);
        return 0;
    });
}

void secureArrayWorkload(int iterations, bool measureMemory, Result &result)
{
    run(iterations, measureMemory, result, [&](int i, bool sampleMemory) {
        const int        size = 16 + i % 241;
        QCA::SecureArray original(size, '\x5a');
        QCA::SecureArray copy(original);
        copy.resize(size + 33);
        copy[0] = '\x32';
        copy.resize(size / 2);
        result.checksum += copy.constData()[0] + original.constData()[0];
        if (sampleMemory)
            result.sampleMemory(original.size() + copy.size() + 2);
        return 0;
    });
}

void cipherWorkload(int iterations, bool measureMemory, Result &result)
{
    using QCA::Cipher;
    const QString name     = QStringLiteral("aes128");
    const QString provider = QStringLiteral("qca-ossl");
    if (!QCA::isSupported("aes128-cbc", provider))
        fail("The qca-ossl AES-CBC provider is required for this workload");
    const QCA::SymmetricKey         key(QCA::SecureArray(16, '\x5a'));
    const QCA::InitializationVector iv(QCA::SecureArray(16, '\x32'));
    const QCA::SecureArray          input(1024, '\x43');
    Cipher                          cipher(name, Cipher::CBC, Cipher::NoPadding, QCA::Encode, key, iv, provider);
    run(iterations, measureMemory, result, [&](int, bool sampleMemory) {
        cipher.setup(QCA::Encode, key, iv);
        const auto output = cipher.update(input);
        cipher.final();
        if (!cipher.ok() || output.size() != input.size())
            fail("AES-CBC operation failed");
        result.checksum += static_cast<unsigned char>(output.constData()[0]);
        if (sampleMemory)
            result.sampleMemory(input.size() + output.size() + 34);
        return 0;
    });
}

void integers(const std::string &name, int iterations, bool measureMemory, Result &result)
{
    QCA::SecureArray bytes(66, char(0xff));
    bytes[0] = 1; // 2^521 - 1
    const QCA::BigInteger modulus(bytes);
    for (int i = 0; i < bytes.size(); ++i)
        bytes[i] = char((i * 67 + 13) % 127);
    bytes[0] = 0;
    const QCA::BigInteger base(bytes);
    const QCA::BigInteger exponent("2828248277105513");
    QCA::BigInteger       inverse;
    run(iterations, measureMemory, result, [&](int, bool sampleMemory) {
        if (name == "modpow") {
            const auto out = QCA::BigIntegerMath::modPow(base, exponent, modulus);
            result.checksum += static_cast<unsigned char>(out.toArray().constData()[0]);
        } else {
            if (!QCA::BigIntegerMath::modInverse(base, modulus, &inverse))
                fail("modInverse failed");
            result.checksum += static_cast<unsigned char>(inverse.toArray().constData()[0]);
        }
        if (sampleMemory)
            result.sampleMemory(0); // BigInteger scratch sizes are internal.
        return 0;
    });
}

void workload(const std::string &name, int iterations, unsigned seed, bool measureMemory, Result &result)
{
    if (name == "small" || name == "medium" || name == "large")
        sequential(name, iterations, measureMemory, result);
    else if (name == "mixed" || name == "fragmentation" || name == "dedicated")
        churn(name, iterations, seed, measureMemory, result);
    else if (name == "resize" || name == "blocked")
        resize(name, iterations, measureMemory, result);
    else if (name == "array")
        secureArrayWorkload(iterations, measureMemory, result);
    else if (name == "cipher")
        cipherWorkload(iterations, measureMemory, result);
    else if (name == "modpow" || name == "inverse")
        integers(name, iterations, measureMemory, result);
    else
        fail("Unknown workload");
}

} // namespace

int main(int argc, char **argv)
{
    if (argc != 4 && argc != 5)
        fail("usage: secure-memory-bench WORKLOAD ITERATIONS THREADS [memory]");
    const std::string name(argv[1]);
    const int         iterations    = positiveInt(argv[2]);
    const int         threads       = positiveInt(argv[3]);
    const bool        measureMemory = argc == 5 && std::string(argv[4]) == "memory";
    if (threads > 32 || (measureMemory && threads != 1))
        fail("Use positive iterations and 1 to 32 threads (one thread for memory samples)");

    QCoreApplication app(argc, argv);
    const auto       before = memory();
    QCA::Initializer qca(QCA::Practical, 64);
    const auto       reserved = memory();

    // Load the provider and fault in code before recording timings.
    Result warmup;
    workload(name, std::min(iterations, 64), 0x514341, false, warmup);
    std::vector<Result> results(threads);
    for (auto &r : results)
        r.latency.reserve(2050);
    std::vector<std::thread> workers;
    workers.reserve(threads);

#ifdef QCA_BENCH_COUNT_NEW
    const auto callsBefore = newCalls.load(std::memory_order_relaxed);
#endif
    const auto start = Clock::now();
    for (int i = 1; i < threads; ++i)
        workers.emplace_back(workload, std::cref(name), iterations, 0x514341u + i, false, std::ref(results[i]));
    workload(name, iterations, 0x514341, measureMemory, results[0]);
    for (auto &worker : workers)
        worker.join();

    const auto ns = std::chrono::duration_cast<Nanoseconds>(Clock::now() - start).count();
#ifdef QCA_BENCH_COUNT_NEW
    const auto calls = newCalls.load(std::memory_order_relaxed) - callsBefore;
#endif

    std::vector<long long> latency;
    std::size_t            moves    = 0;
    std::size_t            checksum = 0;
    for (const auto &r : results) {
        latency.insert(latency.end(), r.latency.begin(), r.latency.end());
        moves += r.moves;
        checksum += r.checksum;
    }
    std::sort(latency.begin(), latency.end());
    const auto  percentile = [&](int p) { return latency[(latency.size() - 1) * p / 100]; };
    const auto &r          = results[0];
    std::cout << name << ' ' << iterations << ' ' << threads << " ops/s=" << (1e9 * iterations * threads / ns)
              << " p50_ns=" << percentile(50) << " p95_ns=" << percentile(95) << " p99_ns=" << percentile(99)
              << " moves=" << moves << " checksum=" << checksum;
    if (measureMemory) {
        std::cout << " rss_base_kib=" << before.rss << " rss_peak_kib=" << r.peakUsage.rss
                  << " locked_base_kib=" << before.locked << " locked_reserve_kib=" << reserved.locked
                  << " locked_peak_kib=" << r.peakUsage.locked << " heap_base_bytes=" << before.heap
                  << " heap_peak_bytes=" << r.peakUsage.heap << " live_peak_bytes=" << r.peakRequested
                  << " live_at_peak_lock_bytes=" << r.requestedAtPeakLock;
    }
#ifdef QCA_BENCH_COUNT_NEW
    std::cout << " new_calls=" << calls;
#endif
    std::cout << '\n';
}
