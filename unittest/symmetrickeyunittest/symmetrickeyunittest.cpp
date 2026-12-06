/**
 * Copyright (C)  2004, 2006  Brad Hards <bradh@frogmouth.net>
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

#include <QTest>
#include <QtCrypto>
#include <qcaprovider.h>

#ifdef QCA_TEST_BORINGSSL
#include <QScopedValueRollback>

#include <cerrno>
#include <sys/random.h>
#include <sys/syscall.h>
#include <unistd.h>

static thread_local int randomReadsBeforeFailure = -1;

extern "C" Q_DECL_EXPORT ssize_t getrandom(void *buffer, size_t length, unsigned int flags)
{
    // Affect only this test thread and requests made by the QCA provider.
    if (randomReadsBeforeFailure >= 0 && flags == GRND_NONBLOCK) {
        if (randomReadsBeforeFailure == 0) {
            errno = EAGAIN;
            return -1;
        }
        --randomReadsBeforeFailure;
        length = qMin(length, size_t(8));
    }
    return syscall(SYS_getrandom, buffer, length, flags);
}
#endif

#ifdef QT_STATICPLUGIN
#include "import_plugins.h"
#endif

class SymmetricKeyUnitTest : public QObject
{
    Q_OBJECT

private Q_SLOTS:
    void initTestCase();
    void cleanupTestCase();
    void test1();
    void randomFailure();
#ifdef QCA_TEST_BORINGSSL
    void systemRandomFailure();
#endif
    void weakKey_data();
    void weakKey();

private:
    QCA::Initializer *m_init;
};

void SymmetricKeyUnitTest::initTestCase()
{
    m_init = new QCA::Initializer;
}

void SymmetricKeyUnitTest::cleanupTestCase()
{
    delete m_init;
}

void SymmetricKeyUnitTest::test1()
{
    QCA::SymmetricKey emptyKey;
    QCOMPARE(emptyKey.size(), 0);

    QCA::SymmetricKey randomKey(10);
    QCOMPARE(randomKey.size(), 10);

    QByteArray        byteArray(10, 'c');
    QCA::SecureArray  secureArray(byteArray);
    QCA::SymmetricKey keyArray = secureArray;
    QCOMPARE(secureArray.size(), 10);
    QCOMPARE(keyArray.size(), secureArray.size());
    QCOMPARE(QCA::arrayToHex(keyArray.toByteArray()), QStringLiteral("63636363636363636363"));
    QCOMPARE(QCA::arrayToHex(secureArray.toByteArray()), QStringLiteral("63636363636363636363"));
    keyArray[3] = 0x00; // test keyArray detaches OK
    QCOMPARE(QCA::arrayToHex(keyArray.toByteArray()), QStringLiteral("63636300636363636363"));
    QCOMPARE(QCA::arrayToHex(secureArray.toByteArray()), QStringLiteral("63636363636363636363"));

    QCA::SymmetricKey anotherKey;
    anotherKey = keyArray;
    QCOMPARE(QCA::arrayToHex(anotherKey.toByteArray()), QStringLiteral("63636300636363636363"));
    QCA::SymmetricKey bigKey(100);
    anotherKey = bigKey;
    QCOMPARE(anotherKey.size(), 100);
    anotherKey = secureArray;
    QCOMPARE(QCA::arrayToHex(secureArray.toByteArray()), QStringLiteral("63636363636363636363"));
    QCOMPARE(anotherKey.size(), 10);
    anotherKey = emptyKey;
    QCOMPARE(anotherKey.size(), 0);
}

// These are from the Botan test suite
void SymmetricKeyUnitTest::weakKey_data()
{
    QTest::addColumn<QByteArray>("keyText");
    QTest::addColumn<bool>("isWeak");

    QTest::newRow("") << QByteArray("ffffffffffffffff") << true;
    QTest::newRow("") << QByteArray("0000000000000000") << true;
    QTest::newRow("") << QByteArray("d5d44ff720683d0d") << false;
    QTest::newRow("") << QByteArray("d5d44ff720683d0d") << false;
    QTest::newRow("") << QByteArray("1046913489980131") << false;
    QTest::newRow("") << QByteArray("1007103489988020") << false;
    QTest::newRow("") << QByteArray("10071034c8980120") << false;
    QTest::newRow("") << QByteArray("1046103489988020") << false;
}

void SymmetricKeyUnitTest::weakKey()
{
    QFETCH(QByteArray, keyText);
    QFETCH(bool, isWeak);

    QCA::SymmetricKey key(QCA::hexToArray(QString::fromLatin1(keyText)));
    QCOMPARE(key.isWeakDESKey(), isWeak);
}

void SymmetricKeyUnitTest::randomFailure()
{
    class WrongSizeContext : public QCA::RandomContext
    {
    public:
        WrongSizeContext(QCA::Provider *provider, int delta) : RandomContext(provider), delta(delta) {}
        QCA::Provider::Context *clone() const override { return new WrongSizeContext(provider(), delta); }
        QCA::SecureArray nextBytes(int size) override { return QCA::SecureArray(size + delta); }
    private:
        int delta;
    };

    class WrongSizeProvider : public QCA::Provider
    {
    public:
        int qcaVersion() const override { return QCA_VERSION; }
        QString name() const override { return QStringLiteral("test-random-failure"); }
        QStringList features() const override { return {QStringLiteral("random")}; }
        Context *createContext(const QString &) override { return new WrongSizeContext(this, -1); }
    };

    QCA::Random rng;
    QCA::SecureArray bytes;
    uchar byte = 42;
    QVERIFY(rng.tryNextBytes(16, bytes));
    QCOMPARE(bytes.size(), 16);
    QVERIFY(rng.tryNextBytes(0, bytes));
    QVERIFY(bytes.isEmpty());
    QVERIFY(!rng.tryNextBytes(-1, bytes));
    for (int delta : {-1, 0, 1}) {
        rng.change(delta == 0 ? nullptr : new WrongSizeContext(QCA::defaultProvider(), delta));
        bytes = QCA::SecureArray(16);
        QVERIFY(!rng.tryNextBytes(16, bytes));
        QVERIFY(bytes.isEmpty());
        QVERIFY(rng.nextBytes(16).isEmpty());
        byte = 42;
        QVERIFY(!rng.tryNextByte(byte));
        QCOMPARE(byte, uchar(0));
        QCOMPARE(rng.nextByte(), uchar(0));
    }

    const auto original = QCA::globalRandomProvider();
    const auto provider = QStringLiteral("test-random-failure");
    QVERIFY(QCA::insertProvider(new WrongSizeProvider));
    struct RestoreProvider {
        QString name;
        QString test;
        ~RestoreProvider()
        {
            QCA::setGlobalRandomProvider(name);
            QCA::unloadProvider(test);
        }
    } restore {original, provider};
    QCA::setGlobalRandomProvider(provider);
    QCOMPARE(QCA::globalRandomProvider(), provider);
    bytes = QCA::SecureArray(16);
    QVERIFY(!QCA::Random::tryRandomArray(16, bytes));
    QVERIFY(bytes.isEmpty());
    QVERIFY(QCA::Random::randomArray(16).isEmpty());
    byte = 42;
    QVERIFY(!QCA::Random::tryRandomChar(byte));
    QCOMPARE(byte, uchar(0));
    QCOMPARE(QCA::Random::randomChar(), uchar(0));
    int number = 42;
    QVERIFY(!QCA::Random::tryRandomInt(number));
    QCOMPARE(number, 0);
    QCOMPARE(QCA::Random::randomInt(), 0);
    QVERIFY(QCA::SymmetricKey(16).isEmpty());
    QVERIFY(QCA::InitializationVector(16).isEmpty());
}

#ifdef QCA_TEST_BORINGSSL
void SymmetricKeyUnitTest::systemRandomFailure()
{
    const QString provider = QStringLiteral("qca-ossl");
    QVERIFY(QCA::isSupported("random", provider));
    QCA::Random rng(provider);

    for (const int readsBeforeFailure : {0, 1}) {
        QScopedValueRollback<int> injectFailure(randomReadsBeforeFailure, readsBeforeFailure);
        QCA::SecureArray          bytes(32, 'x');
        QVERIFY(!rng.tryNextBytes(32, bytes));
        QVERIFY(bytes.isEmpty());
    }

    QCA::SecureArray bytes;
    QVERIFY(rng.tryNextBytes(32, bytes));
    QCOMPARE(bytes.size(), 32);
}
#endif

QTEST_MAIN(SymmetricKeyUnitTest)

#include "symmetrickeyunittest.moc"
