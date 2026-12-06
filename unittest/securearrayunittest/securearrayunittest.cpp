/**
 * Copyright (C)  2004-2006  Brad Hards <bradh@frogmouth.net>
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *
 * 1. Redistributions of source code must retain the above copyright
 *   notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *   notice, this list of conditions and the following disclaimer in the
 *   documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
 * IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
 * NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
 * THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

#include "qca_securememory_p.h"

#include <QCoreApplication>
#include <QProcess>
#include <QTest>
#include <QtCrypto>
#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstdio>
#include <cstring>
#include <memory>
#include <random>
#include <thread>
#include <vector>
#if defined(Q_OS_LINUX) && !defined(Q_OS_ANDROID)
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <unistd.h>
#endif

#ifdef QCA_SECURE_MEMORY_ASAN
#include <sanitizer/asan_interface.h>
#endif

#ifdef QT_STATICPLUGIN
#include "import_plugins.h"
#endif

namespace {

using SecureBlock = std::unique_ptr<unsigned char, decltype(&qca_secure_free)>;

SecureBlock block(int bytes)
{
    return {static_cast<unsigned char *>(qca_secure_alloc(bytes)), qca_secure_free};
}

#if defined(Q_OS_LINUX) && !defined(Q_OS_ANDROID)
bool probeLock(std::size_t bytes)
{
    void *ptr = mmap(nullptr, bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (ptr == MAP_FAILED)
        return false;
    // The sanitizer runtime can replace mlock() with a success-returning stub.
    const bool locked = syscall(SYS_mlock, ptr, bytes) == 0;
    munmap(ptr, bytes);
    return locked;
}
#endif

} // namespace

class SecureArrayUnitTest : public QObject
{
    Q_OBJECT

private Q_SLOTS:
    void initTestCase();
    void cleanupTestCase();
    void testAll();
    void rawAllocation();
    void inPlaceResize();
    void fragmentedAllocations();
    void retiredResize();
    void invalidPointer_data();
    void invalidPointer();
    void sanitizerBounds();
    void concurrentAllocation();
    void concurrentSharedBigInteger();
    void concurrentPoolLifecycle();
    void initializerLifetime();
    void lockFailure();
    void partialLockBudget();
    void lockRecovery();

private:
    QCA::Initializer *m_init;
};

void SecureArrayUnitTest::initTestCase()
{
    m_init = new QCA::Initializer;
}

void SecureArrayUnitTest::cleanupTestCase()
{
    delete m_init;
}

void SecureArrayUnitTest::testAll()
{
    QCA::SecureArray emptyArray;
    QCOMPARE(emptyArray.size(), 0);
    QVERIFY(emptyArray.isEmpty());

    QCA::SecureArray testArray(10);
    QCOMPARE(testArray.size(), 10);
    QCOMPARE(testArray.isEmpty(), false);

    QCA::SecureArray testArray64(64);
    QCOMPARE(testArray64.size(), 64);
    QCOMPARE(testArray64.isEmpty(), false);

    // testArray.fill( 'a' );
    for (int i = 0; i < testArray.size(); i++) {
        testArray[i] = 0x61;
    }
    QCOMPARE(QCA::arrayToHex(testArray.toByteArray()), QStringLiteral("61616161616161616161"));

    testArray.fill('b');
    testArray[7] = 0x00;
    QCOMPARE(QCA::arrayToHex(testArray.toByteArray()), QStringLiteral("62626262626262006262"));

    QByteArray       byteArray(10, 'c');
    QCA::SecureArray secureArray(byteArray);
    QCOMPARE(secureArray.size(), 10);
    QCOMPARE(QCA::arrayToHex(secureArray.toByteArray()), QStringLiteral("63636363636363636363"));
    byteArray.fill('d');
    // it should be a copy, so no effect
    QCOMPARE(QCA::arrayToHex(secureArray.toByteArray()), QStringLiteral("63636363636363636363"));

    QCA::SecureArray copyArray(secureArray);
    QCOMPARE(QCA::arrayToHex(copyArray.toByteArray()), QStringLiteral("63636363636363636363"));
    copyArray.fill(0x64);
    QCOMPARE(QCA::arrayToHex(copyArray.toByteArray()), QStringLiteral("64646464646464646464"));
    QCOMPARE(QCA::arrayToHex(secureArray.toByteArray()), QStringLiteral("63636363636363636363"));

    // test for detaching
    QCA::SecureArray detachArray1 = secureArray; // currently the same
    QCOMPARE(QCA::arrayToHex(detachArray1.toByteArray()), QStringLiteral("63636363636363636363"));
    for (int i = 0; i < detachArray1.size(); i++) {
        detachArray1[i] = 0x66; // implicit detach
    }
    QCOMPARE(QCA::arrayToHex(secureArray.toByteArray()), QStringLiteral("63636363636363636363"));
    QCOMPARE(QCA::arrayToHex(detachArray1.toByteArray()), QStringLiteral("66666666666666666666"));

    QCA::SecureArray detachArray2 = secureArray; // currently the same
    QCOMPARE(QCA::arrayToHex(detachArray2.toByteArray()), QStringLiteral("63636363636363636363"));
    // implicit detach
    for (int i = 0; i < detachArray2.size(); i++) {
        detachArray2.data()[i] = 0x67;
    }
    QCOMPARE(QCA::arrayToHex(secureArray.toByteArray()), QStringLiteral("63636363636363636363"));
    QCOMPARE(QCA::arrayToHex(detachArray2.toByteArray()), QStringLiteral("67676767676767676767"));

    QCA::SecureArray detachArray3 = secureArray; // implicitly shared copy
    QCOMPARE(QCA::arrayToHex(detachArray3.toByteArray()), QStringLiteral("63636363636363636363"));
    for (int i = 0; i < detachArray3.size(); i++) {
        detachArray3.data()[i] = 0x68;
    }
    QCOMPARE(QCA::arrayToHex(secureArray.toByteArray()), QStringLiteral("63636363636363636363"));
    QCOMPARE(QCA::arrayToHex(detachArray3.toByteArray()), QStringLiteral("68686868686868686868"));

    // test for resizing
    QCA::SecureArray resizeArray = emptyArray;
    QCOMPARE(resizeArray.size(), 0);
    resizeArray.resize(20);
    QCOMPARE(resizeArray.size(), 20);
    resizeArray.resize(40);
    QCOMPARE(resizeArray.size(), 40);
    resizeArray.resize(10);
    QCOMPARE(resizeArray.size(), 10);

    // test for append
    QCA::SecureArray appendArray = secureArray;
    appendArray.append(QCA::SecureArray());
    QCOMPARE(QCA::arrayToHex(secureArray.toByteArray()), QCA::arrayToHex(appendArray.toByteArray()));
    appendArray.append(secureArray);
    QCOMPARE(QCA::arrayToHex(secureArray.toByteArray()), QStringLiteral("63636363636363636363"));
    QCOMPARE(QCA::arrayToHex(appendArray.toByteArray()), QStringLiteral("6363636363636363636363636363636363636363"));
    QCA::SecureArray appendArray2 = secureArray;
    QCOMPARE(QCA::arrayToHex(appendArray2.append(secureArray).toByteArray()),
             QStringLiteral("6363636363636363636363636363636363636363"));

    // test for a possible problem with operator[]
    QVERIFY((secureArray[0] == (char)0x63));
}

void SecureArrayUnitTest::rawAllocation()
{
    qca_secure_free(nullptr);
    QVERIFY(qca_secure_alloc(-1) == nullptr);
    auto *p = static_cast<unsigned char *>(qca_secure_alloc(37));
    QVERIFY(p);
    QCOMPARE(reinterpret_cast<quintptr>(p) % alignof(std::max_align_t), quintptr(0));
    for (int i = 0; i < 37; ++i)
        QCOMPARE(p[i], static_cast<unsigned char>(0));
    std::memset(p, 0xa5, 37);
    QVERIFY(qca_secure_realloc(p, -1) == nullptr);
    p = static_cast<unsigned char *>(qca_secure_realloc(p, 131073));
    QVERIFY(p);
    for (int i = 0; i < 37; ++i)
        QCOMPARE(p[i], static_cast<unsigned char>(0xa5));
    QCOMPARE(p[37], static_cast<unsigned char>(0));
    QCOMPARE(p[131072], static_cast<unsigned char>(0));
    p = static_cast<unsigned char *>(qca_secure_realloc(p, 17));
    QVERIFY(p);
    for (int i = 0; i < 17; ++i)
        QCOMPARE(p[i], static_cast<unsigned char>(0xa5));
    qca_secure_free(p);
    p = static_cast<unsigned char *>(qca_secure_alloc(17));
    QVERIFY(p);
    for (int i = 0; i < 17; ++i)
        QCOMPARE(p[i], static_cast<unsigned char>(0));
    qca_secure_free(p);

    QCA::SecureArray a(19, 's');
    QVERIFY(a.resize(71));
    QCOMPARE(a.toByteArray(), QByteArray(19, 's') + QByteArray(52, '\0'));
    QCOMPARE(a.constData()[a.size()], '\0');
    QVERIFY(a.resize(3));
    QCOMPARE(a.toByteArray(), QByteArray(3, 's'));
    QCOMPARE(a.constData()[a.size()], '\0');
}

void SecureArrayUnitTest::inPlaceResize()
{
    // A shrink must not need new pages, even for a dedicated mapping.
    for (const int size : { 1024, 128 * 1024 }) {
        auto *p = static_cast<unsigned char *>(qca_secure_alloc(size));
        std::memset(p, 0xa5, size);
        auto *resized = static_cast<unsigned char *>(qca_secure_realloc(p, 17));
        const bool same = resized == p;
        const bool prefix = resized[0] == 0xa5 && resized[16] == 0xa5;
        resized = static_cast<unsigned char *>(qca_secure_realloc(resized, size));
        const bool cleared = std::all_of(resized + 17, resized + size, [](unsigned char b) { return b == 0; });
        qca_secure_free(resized);
        QVERIFY(same);
        QVERIFY(prefix);
        QVERIFY(cleared);
    }

    // Verify expansion both with free adjacent slots and with a live
    // neighbour that must not be overwritten.
    auto *first = static_cast<unsigned char *>(qca_secure_alloc(128));
    auto *second = static_cast<unsigned char *>(qca_secure_alloc(128));
    std::memset(first, 0x5a, 128);
    std::memset(second, 0xa5, 128);
    auto *grown = static_cast<unsigned char *>(qca_secure_realloc(first, 256));
    const bool preserved = std::all_of(grown, grown + 128, [](unsigned char b) { return b == 0x5a; })
        && std::all_of(grown + 128, grown + 256, [](unsigned char b) { return b == 0; })
        && std::all_of(second, second + 128, [](unsigned char b) { return b == 0xa5; });
    qca_secure_free(second);
    qca_secure_free(grown);
    QVERIFY(preserved);

    QCA::SecureArray a(1024, 'x');
    const char *original = a.constData();
    QVERIFY(a.resize(17));
    QCOMPARE(a.constData(), original);
    QCOMPARE(a.toByteArray(), QByteArray(17, 'x'));
    QCOMPARE(a.constData()[17], '\0');
    QVERIFY(a.resize(1024));
    QCOMPARE(a.constData(), original);
    QCOMPARE(a.toByteArray(), QByteArray(17, 'x') + QByteArray(1007, '\0'));
}

void SecureArrayUnitTest::fragmentedAllocations()
{
    struct Block {
        unsigned char *data = nullptr;
        int size = 0;
        unsigned char value = 0;
        ~Block() { qca_secure_free(data); }
    };
    Block blocks[32];
    std::mt19937 random(0x514341);
    for (int step = 0; step < 1500; ++step) {
        auto &block = blocks[random() % 32];
        const int size =
            step % 17 == 0 ? 32760 + static_cast<int>(random() % 66000) : static_cast<int>(random() % 4097);
        if (block.data && random() % 4 == 0) {
            qca_secure_free(block.data);
            block.data = nullptr;
            block.size = 0;
        } else {
            const int preserved = std::min(block.size, size);
            block.data = static_cast<unsigned char *>(qca_secure_realloc(block.data, size));
            QVERIFY(block.data);
            QCOMPARE(reinterpret_cast<quintptr>(block.data) % alignof(std::max_align_t), quintptr(0));
            QVERIFY(std::all_of(block.data, block.data + preserved,
                                [&block](unsigned char b) { return b == block.value; }));
            QVERIFY(std::all_of(block.data + preserved, block.data + size,
                                [](unsigned char b) { return b == 0; }));
            block.size = size;
            block.value = static_cast<unsigned char>(1 + random() % 255);
            std::memset(block.data, block.value, block.size);
        }

        // A resize or free must never damage another live allocation.
        for (const auto &other : blocks) {
            if (other.data)
                QVERIFY(std::all_of(other.data, other.data + other.size,
                                    [&other](unsigned char b) { return b == other.value; }));
        }
    }
}

void SecureArrayUnitTest::concurrentAllocation()
{
    std::atomic<bool> ok { true };
    std::vector<std::thread> workers;
    for (int worker = 0; worker < 4; ++worker) {
        workers.emplace_back([worker, &ok] {
            for (int round = 0; round < 300; ++round) {
                const int size = 1 + (round * 37 + worker) % 4096;
                QCA::SecureArray a(size, char('a' + worker));
                QCA::SecureArray copy(a);
                copy.resize(size + 7);
                if (a.size() != size || copy.constData()[size - 1] != char('a' + worker)
                    || copy.constData()[size] != 0 || copy.constData()[size + 7] != 0)
                    ok = false;
                QCA::BigInteger n(1234);
                n *= QCA::BigInteger(5678);
                if (n != QCA::BigInteger(7006652))
                    ok = false;
            }
        });
    }
    for (auto &worker : workers)
        worker.join();
    QVERIFY(ok.load());
}

void SecureArrayUnitTest::concurrentPoolLifecycle()
{
    std::atomic<bool> ok {true};
    std::atomic<bool> firstAllocation {false};
    std::atomic<bool> start {false};
    std::thread       worker([&] {
        auto p = block(51);
        std::memset(p.get(), 0x42, 51);
        firstAllocation.store(true, std::memory_order_release);
        while (!start.load(std::memory_order_acquire))
            std::this_thread::yield();
        for (int i = 0; i < 300; ++i) {
            const int grown = 52 + i * 227;
            p.reset(static_cast<unsigned char *>(qca_secure_realloc(p.release(), grown)));
            if (!std::all_of(p.get(), p.get() + 51, [](unsigned char b) { return b == 0x42; }) ||
                !std::all_of(p.get() + 51, p.get() + grown, [](unsigned char b) { return b == 0; }))
                ok = false;
            p.get()[grown - 1] = 0x42;
            p.reset(static_cast<unsigned char *>(qca_secure_realloc(p.release(), 51)));
            (void)QCA::haveSecureMemory();
        }
    });
    while (!firstAllocation.load(std::memory_order_acquire))
        std::this_thread::yield();
    for (int i = 0; i < 24; ++i) {
        delete m_init;
        m_init = nullptr;
        start.store(true, std::memory_order_release);
        m_init = new QCA::Initializer;
    }
    worker.join();
    QVERIFY(ok.load());
}

void SecureArrayUnitTest::concurrentSharedBigInteger()
{
    using QCA::BigInteger;
    using namespace QCA::BigIntegerMath;
    const BigInteger shared("1234567890123456789012345678901234567890");
    const BigInteger factor(17);
    const BigInteger offset("-1234567890123456789012345678901234567891");
    const BigInteger sum(-1);
    const BigInteger modulus("9876543210987654321098765432109876543211");
    const QString expected = QStringLiteral("1234567890123456789012345678901234567890");
    const BigInteger product("20987654132098765413209876541320987654130");
    std::atomic<bool> ok { true };
    std::atomic<bool> start { false };
    std::vector<std::thread> workers;
    for (int worker = 0; worker < 4; ++worker) {
        workers.emplace_back([&] {
            // Distinct public objects share the same backing data.
            BigInteger copy = shared;
            while (!start.load(std::memory_order_acquire))
                std::this_thread::yield();
            for (int round = 0; round < 50; ++round) {
                if (copy.toString() != expected || BigInteger(copy.toArray()) != shared
                    || copy.compare(shared) != 0)
                    ok = false;
                BigInteger n = copy;
                n += offset;
                if (n != sum)
                    ok = false;
                n -= offset;
                if (n != copy)
                    ok = false;
                n = copy;
                n *= factor;
                if (n != product)
                    ok = false;
                n /= factor;
                if (n != copy || modPow(copy, BigInteger(1), modulus) != shared)
                    ok = false;
            }
        });
    }
    start.store(true, std::memory_order_release);
    for (auto &worker : workers)
        worker.join();
    QVERIFY(ok.load());
}

void SecureArrayUnitTest::initializerLifetime()
{
    QCA::SecureArray a(33, 'x');
    QCA::BigInteger n("123456789012345678901234567890");
    void *p = qca_secure_alloc(20);
    std::memset(p, 0x5a, 20);
    delete m_init;
    m_init = nullptr;

    QCOMPARE(a.toByteArray(), QByteArray(33, 'x'));
    QCOMPARE(n.toString(), QStringLiteral("123456789012345678901234567890"));
    QCOMPARE(static_cast<unsigned char *>(p)[19], static_cast<unsigned char>(0x5a));

    m_init = new QCA::Initializer;
    a.resize(40);
    QCOMPARE(a.toByteArray(), QByteArray(33, 'x') + QByteArray(7, '\0'));
    n += QCA::BigInteger(1);
    QCOMPARE(n.toString(), QStringLiteral("123456789012345678901234567891"));
    qca_secure_free(p);
}

void SecureArrayUnitTest::lockFailure()
{
#if defined(Q_OS_LINUX) && !defined(Q_OS_ANDROID)
    struct rlimit original {};
    if (getrlimit(RLIMIT_MEMLOCK, &original) != 0)
        QSKIP("Cannot read memory locking limit");

    // Lower only the soft limit and restore it before any assertion/skip.
    // Existing locked pages remain locked; a fresh mapping must fail mlock
    // unless the process has CAP_IPC_LOCK.
    const bool initiallyLocked = QCA::haveSecureMemory();
    struct rlimit limited = original;
    limited.rlim_cur = 0;
    if (setrlimit(RLIMIT_MEMLOCK, &limited) != 0)
        QSKIP("Cannot lower memory locking limit");

    const long pageSize = sysconf(_SC_PAGESIZE);
    const auto page = static_cast<std::size_t>(pageSize > 0 ? pageSize : 4096);
    const bool denied             = !probeLock(page);
    bool during = true;
    bool after = false;
    bool fresh = true;
    bool zeroed = false;
    bool shrinkStayedLocked = true;
    if (denied) {
        // Nearly fill the 64 KiB reserve with two allocations. Shrinking
        // either must not request a new page under the zero soft limit.
        {
            QCA::SecureArray first(32736, 'a');
            QCA::SecureArray second(32736, 'b');
            const bool before = QCA::haveSecureMemory();
            const char *address = first.constData();
            const bool resized = first.resize(16368);
            shrinkStayedLocked = resized && first.constData() == address
                && QCA::haveSecureMemory() == before
                && first.constData()[16368] == '\0'
                && second.constData()[32735] == 'b';
        }
        // Exceed the preallocated slab, forcing an additional mapping.
        {
            QCA::SecureArray large(256 * 1024);
            during = QCA::haveSecureMemory();
            zeroed = large[0] == 0 && large[large.size() - 1] == 0;
            large.fill('x');
        }
        after = QCA::haveSecureMemory();
        delete m_init;
        m_init = new QCA::Initializer;
        fresh = QCA::haveSecureMemory();
        delete m_init;
        m_init = nullptr;
    }
    const bool restored = setrlimit(RLIMIT_MEMLOCK, &original) == 0;
    if (!m_init)
        m_init = new QCA::Initializer;
    QVERIFY(restored);
    if (!denied)
        QSKIP("The runner can lock memory despite the zero soft limit");
    QVERIFY(!during);
    QCOMPARE(after, initiallyLocked);
    QVERIFY(!fresh);
    QVERIFY(zeroed);
    QVERIFY(shrinkStayedLocked);
#else
    QSKIP("RLIMIT_MEMLOCK test requires native Linux");
#endif
}

void SecureArrayUnitTest::partialLockBudget()
{
#if defined(Q_OS_LINUX) && !defined(Q_OS_ANDROID)
    struct rlimit original {};
    const long page = sysconf(_SC_PAGESIZE);
    if (page <= 0 || page > 16384 || getrlimit(RLIMIT_MEMLOCK, &original) != 0)
        QSKIP("Cannot set up a partial memory locking budget");
    const auto budget = static_cast<rlim_t>(page) * 2;
    if (original.rlim_max < budget)
        QSKIP("Hard memory locking limit is too small");

    delete m_init;
    m_init = nullptr;
    struct rlimit limited = original;
    limited.rlim_cur = budget;
    if (setrlimit(RLIMIT_MEMLOCK, &limited) != 0) {
        m_init = new QCA::Initializer;
        QSKIP("Cannot set partial memory locking budget");
    }

    // Confirm that the OS allows the small mapping, but refuses the full
    // reserve. Skip rather than assuming the runner's privileges or other
    // existing locked mappings.
    const bool partial = probeLock(static_cast<std::size_t>(budget)) && !probeLock(64 * 1024);
    bool available = false;
    bool during = false;
    if (partial) {
        m_init = new QCA::Initializer;
        available = QCA::haveSecureMemory();
        {
            QCA::SecureArray small(128, 'x');
            during = QCA::haveSecureMemory();
        }
        delete m_init;
        m_init = nullptr;
    }
    const bool restored = setrlimit(RLIMIT_MEMLOCK, &original) == 0;
    m_init = new QCA::Initializer;
    QVERIFY(restored);
    if (!partial)
        QSKIP("Runner does not enforce the expected partial locking budget");
    QVERIFY(available);
    QVERIFY(during);
#else
    QSKIP("RLIMIT_MEMLOCK test requires native Linux");
#endif
}

void SecureArrayUnitTest::retiredResize()
{
    auto p = block(13);
    std::memset(p.get(), 0xa5, 13);
    const auto address = reinterpret_cast<quintptr>(p.get());
    delete m_init;
    m_init               = nullptr;
    const bool available = QCA::haveSecureMemory();
    // The live allocation may grow into its retired slab without moving.
    p.reset(static_cast<unsigned char *>(qca_secure_realloc(p.release(), 128)));
    m_init = new QCA::Initializer;
    QVERIFY(!available);
    QCOMPARE(reinterpret_cast<quintptr>(p.get()), address);
    QVERIFY(std::all_of(p.get(), p.get() + 13, [](unsigned char b) { return b == 0xa5; }));
    QVERIFY(std::all_of(p.get() + 13, p.get() + 128, [](unsigned char b) { return b == 0; }));
}

void SecureArrayUnitTest::invalidPointer_data()
{
    QTest::addColumn<QByteArray>("argument");
    QTest::newRow("foreign") << QByteArray("--invalid-foreign");
    QTest::newRow("unaligned interior") << QByteArray("--invalid-interior");
    QTest::newRow("aligned continuation") << QByteArray("--invalid-continuation");
    QTest::newRow("double free") << QByteArray("--invalid-double-free");
    QTest::newRow("resize with invalid address") << QByteArray("--invalid-resize");
}

void SecureArrayUnitTest::invalidPointer()
{
#if QT_CONFIG(process) && defined(Q_OS_UNIX) && !defined(Q_OS_ANDROID)
    QFETCH(QByteArray, argument);
    QProcess child;
    child.start(QCoreApplication::applicationFilePath(), {QString::fromLatin1(argument)});
    QVERIFY(child.waitForStarted());
    QVERIFY(child.waitForFinished());
    const auto error = child.readAllStandardError();
    QVERIFY2(error.contains("QCA: invalid secure memory allocation"), error.constData());
    QCOMPARE(child.exitStatus(), QProcess::CrashExit);
#else
    QSKIP("This process test requires native Unix");
#endif
}

void SecureArrayUnitTest::sanitizerBounds()
{
#ifdef QCA_SECURE_MEMORY_ASAN
    for (int size : {0, 1, 7, 8, 9, 16, 17, 128 * 1024 + 3}) {
        auto       p          = block(size);
        const bool hasPayload = size != 0;
        QCOMPARE(__asan_address_is_poisoned(p.get()), int(!hasPayload));
        if (hasPayload)
            QCOMPARE(__asan_address_is_poisoned(p.get() + size - 1), 0);
        QCOMPARE(__asan_address_is_poisoned(p.get() + size), 1);
    }
    auto p         = block(40);
    auto neighbour = block(19);
    std::memset(p.get(), 0xa5, 40);
    p.reset(static_cast<unsigned char *>(qca_secure_realloc(p.release(), 9)));
    QCOMPARE(__asan_address_is_poisoned(p.get() + 8), 0);
    QCOMPARE(__asan_address_is_poisoned(p.get() + 9), 1);
    p.reset(static_cast<unsigned char *>(qca_secure_realloc(p.release(), 23)));
    QCOMPARE(__asan_address_is_poisoned(p.get() + 22), 0);
    QCOMPARE(__asan_address_is_poisoned(p.get() + 23), 1);
    QVERIFY(std::all_of(p.get() + 9, p.get() + 23, [](unsigned char b) { return b == 0; }));
    auto *address = p.get();
    p.reset();
    QCOMPARE(__asan_address_is_poisoned(address), 1);
    QCOMPARE(__asan_address_is_poisoned(neighbour.get() + 18), 0);
#else
    QSKIP("ASan instrumentation is required");
#endif
}

void SecureArrayUnitTest::lockRecovery()
{
#if defined(Q_OS_LINUX) && !defined(Q_OS_ANDROID)
    const long page = sysconf(_SC_PAGESIZE);
    if (page <= 0 || page > 32768 || !QCA::haveSecureMemory())
        QSKIP("A locked reserve is required");
    struct rlimit original {};
    const auto    budget = static_cast<rlim_t>(64 * 1024 + page);
    if (getrlimit(RLIMIT_MEMLOCK, &original) != 0 || original.rlim_max < budget)
        QSKIP("Insufficient memory locking limit to test recovery");

    // Fill the reserve, leaving space for the sanitizer redzone if present.
    auto reserve = block(64 * 1024 - int(alignof(std::max_align_t)));
    if (!QCA::haveSecureMemory())
        QSKIP("Could not fill the locked reserve");
    struct rlimit limited = original;
    limited.rlim_cur      = 0;
    if (setrlimit(RLIMIT_MEMLOCK, &limited) != 0)
        QSKIP("Cannot lower the memory locking limit");
    const bool denied       = !probeLock(std::size_t(page));
    auto       pageable     = block(19);
    const bool usedFallback = !QCA::haveSecureMemory();
    limited.rlim_cur        = budget;
    const bool raised       = setrlimit(RLIMIT_MEMLOCK, &limited) == 0;

    // Keep the pageable slab live while waiting for a new locked spill slab.
    // Both small allocations must eventually share the single remaining page.
    bool packed     = false;
    bool foundSpill = false;
    if (denied && usedFallback && raised) {
        for (int attempt = 0; attempt < 100 && !foundSpill; ++attempt) {
            auto first  = block(29);
            auto second = block(35);
            foundSpill  = !probeLock(std::size_t(page));
            if (foundSpill) {
                pageable.reset();
                packed = QCA::haveSecureMemory();
            } else {
                QTest::qSleep(5);
            }
        }
    }

    QVERIFY(setrlimit(RLIMIT_MEMLOCK, &original) == 0);
    if (!denied)
        QSKIP("The runner can lock memory despite a zero soft limit");
    QVERIFY(usedFallback);
    QVERIFY(raised);
    QVERIFY(foundSpill);
    QVERIFY(packed);
#else
    QSKIP("RLIMIT_MEMLOCK test requires native Linux");
#endif
}

int main(int argc, char **argv)
{
    QCoreApplication app(argc, argv);
    if (argc == 2) {
        const QByteArray argument(argv[1]);
        if (argument.startsWith("--invalid-")) {
#if defined(Q_OS_LINUX) && !defined(Q_OS_ANDROID)
            const struct rlimit noCore {0, 0};
            (void)setrlimit(RLIMIT_CORE, &noCore);
#endif
            // Qt may route its default fatal output to the system log
            // rather than the child's stderr (notably on Haiku).
            qInstallMessageHandler([](QtMsgType, const QMessageLogContext &, const QString &message) {
                const auto utf8 = message.toUtf8();
                std::fprintf(stderr, "%s\n", utf8.constData());
                std::fflush(stderr);
            });
            QCA::Initializer qca;
            if (argument == "--invalid-foreign" || argument == "--invalid-resize") {
                char foreign = 0;
                if (argument == "--invalid-foreign")
                    qca_secure_free(&foreign);
                else
                    qca_secure_realloc(&foreign, 40);
            } else {
                auto neighbour = block(16);
                auto p         = block(128);
                if (argument == "--invalid-interior")
                    qca_secure_free(p.get() + 1);
                else if (argument == "--invalid-continuation")
                    qca_secure_free(p.get() + alignof(std::max_align_t));
                else if (argument == "--invalid-double-free") {
                    auto *address = p.get();
                    p.reset();
                    qca_secure_free(address);
                }
            }
            return 0;
        }
    }
    SecureArrayUnitTest test;
    return QTest::qExec(&test, argc, argv);
}

#include "securearrayunittest.moc"
