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

#include <QTest>
#include <QSignalSpy>
#include <QtCrypto>

#ifdef QT_STATICPLUGIN
#include "import_plugins.h"
#endif

class KeyGenUnitTest : public QObject
{
    Q_OBJECT

private Q_SLOTS:
    void initTestCase();
    void cleanupTestCase();
    void testRSA();
    void testDSA();
    void testDH();
    void testDHDeriveKey();
    void asyncOpenSSLGeneration_data();
    void asyncOpenSSLGeneration();

private:
    QCA::Initializer *m_init;
};

void KeyGenUnitTest::initTestCase()
{
    m_init = new QCA::Initializer;
}

void KeyGenUnitTest::cleanupTestCase()
{
    delete m_init;
}

void KeyGenUnitTest::testRSA()
{
    QCA::KeyGenerator keygen;
    QCOMPARE(keygen.isBusy(), false);
    QCOMPARE(keygen.blockingEnabled(), true);

    if (!QCA::isSupported("pkey") || !QCA::PKey::supportedTypes().contains(QCA::PKey::RSA) ||
        !QCA::PKey::supportedIOTypes().contains(QCA::PKey::RSA))
        QSKIP("RSA not supported!");

    QCA::PrivateKey    priv1 = keygen.createRSA(1024, 65537);
    QCA::RSAPrivateKey rsa1  = priv1.toRSA();
    QCOMPARE(rsa1.isNull(), false);
    QCOMPARE(rsa1.e(), QCA::BigInteger(65537));
    QCOMPARE(rsa1.bitSize(), 1024);

    priv1 = keygen.createRSA(512, 17);
    rsa1  = priv1.toRSA();
    QCOMPARE(rsa1.isNull(), false);
    QCOMPARE(rsa1.e(), QCA::BigInteger(17));
    QCOMPARE(rsa1.bitSize(), 512);

    priv1 = keygen.createRSA(512, 3);
    rsa1  = priv1.toRSA();
    QCOMPARE(rsa1.isNull(), false);
    QCOMPARE(rsa1.e(), QCA::BigInteger(3));
    QCOMPARE(rsa1.bitSize(), 512);
}

void KeyGenUnitTest::testDSA()
{
    QCA::KeyGenerator keygen;
    QCOMPARE(keygen.isBusy(), false);
    QCOMPARE(keygen.blockingEnabled(), true);

    if (!QCA::isSupported("pkey") || !QCA::PKey::supportedTypes().contains(QCA::PKey::DSA) ||
        !QCA::PKey::supportedIOTypes().contains(QCA::PKey::DSA))
        QSKIP("DSA not supported!");

    QCA::DLGroup       group;
    QCA::PrivateKey    priv2;
    QCA::DSAPrivateKey dsa1;

    if (QCA::DLGroup::supportedGroupSets().contains(QCA::DSA_512)) {
        group = keygen.createDLGroup(QCA::DSA_512);
        priv2 = keygen.createDSA(group);
        dsa1  = priv2.toDSA();
        QCOMPARE(dsa1.isNull(), false);
        QCOMPARE(dsa1.bitSize(), 512);
    }

    if (QCA::DLGroup::supportedGroupSets().contains(QCA::DSA_768)) {
        group = keygen.createDLGroup(QCA::DSA_768);
        priv2 = keygen.createDSA(group);
        dsa1  = priv2.toDSA();
        QCOMPARE(dsa1.isNull(), false);
        QCOMPARE(dsa1.bitSize(), 768);
    }

    if (QCA::DLGroup::supportedGroupSets().contains(QCA::DSA_1024)) {
        group = keygen.createDLGroup(QCA::DSA_1024);
        priv2 = keygen.createDSA(group);
        dsa1  = priv2.toDSA();
        QCOMPARE(dsa1.isNull(), false);
        QCOMPARE(dsa1.bitSize(), 1024);
    }
}

void KeyGenUnitTest::testDH()
{
    QCA::KeyGenerator keygen;
    QCOMPARE(keygen.isBusy(), false);
    QCOMPARE(keygen.blockingEnabled(), true);

    // Only key generation is exercised here, so do not require DH to appear in
    // supportedIOTypes() - DH keys are not serialisable, which made this test
    // skip unconditionally.
    if (!QCA::isSupported("pkey") || !QCA::PKey::supportedTypes().contains(QCA::PKey::DH))
        QSKIP("DH not supported!");

    QCA::DLGroup      group = keygen.createDLGroup(QCA::IETF_1024);
    QCA::PrivateKey   priv3 = keygen.createDH(group);
    QCA::DHPrivateKey dh1   = priv3.toDH();
    QCOMPARE(dh1.isNull(), false);
    QCOMPARE(dh1.bitSize(), 1024);

    group = keygen.createDLGroup(QCA::IETF_2048);
    priv3 = keygen.createDH(group);
    dh1   = priv3.toDH();
    QCOMPARE(dh1.isNull(), false);
    QCOMPARE(dh1.bitSize(), 2048);
}

void KeyGenUnitTest::testDHDeriveKey()
{
    QCA::KeyGenerator keygen;

    if (!QCA::isSupported("pkey") || !QCA::PKey::supportedTypes().contains(QCA::PKey::DH))
        QSKIP("DH not supported!");

    const QCA::DLGroup group = keygen.createDLGroup(QCA::IETF_1024);
    QCOMPARE(group.isNull(), false);

    QCA::PrivateKey ours   = keygen.createDH(group);
    QCA::PrivateKey theirs = keygen.createDH(group);
    QCOMPARE(ours.isNull(), false);
    QCOMPARE(theirs.isNull(), false);

    // Key agreement is what consumers such as the Secret Service DH-AES session
    // actually use. A key that failed to generate reaches this call looking
    // valid, so exercise it rather than only inspecting the generated keys.
    const QCA::SymmetricKey shared = ours.deriveKey(theirs.toPublicKey());
    QCOMPARE(shared.isEmpty(), false);

    // Both sides must arrive at the same secret.
    const QCA::SymmetricKey otherSide = theirs.deriveKey(ours.toPublicKey());
    QCOMPARE(shared, otherSide);
}

void KeyGenUnitTest::asyncOpenSSLGeneration_data()
{
    QTest::addColumn<QString>("algorithm");
    for (const char *name : {"rsa", "dsa", "dh", "ed25519"})
        QTest::newRow(name) << QString::fromLatin1(name);
}

void KeyGenUnitTest::asyncOpenSSLGeneration()
{
    QFETCH(QString, algorithm);
    const QString provider = QStringLiteral("qca-ossl");
    if (!QCA::isSupported(QStringList{algorithm}, provider))
        QSKIP("OpenSSL algorithm unavailable");

    QCA::KeyGenerator generator;
    QCA::DLGroup group;
    if (algorithm == QLatin1String("dsa"))
        group = generator.createDLGroup(QCA::DSA_1024, provider);
    else if (algorithm == QLatin1String("dh"))
        group = generator.createDLGroup(QCA::IETF_2048, provider);
    if (algorithm == QLatin1String("dsa") || algorithm == QLatin1String("dh"))
        QVERIFY(!group.isNull());

    auto start = [&](QCA::KeyGenerator &g) {
        g.setBlockingEnabled(false);
        if (algorithm == QLatin1String("rsa"))
            return g.createRSA(1024, 65537, provider);
        if (algorithm == QLatin1String("dsa"))
            return g.createDSA(group, provider);
        if (algorithm == QLatin1String("dh"))
            return g.createDH(group, provider);
        return g.createEd25519(provider);
    };

    QSignalSpy finished(&generator, &QCA::KeyGenerator::finished);
    QVERIFY(start(generator).isNull());
    QVERIFY(generator.isBusy());
    QTRY_COMPARE(finished.count(), 1);
    QVERIFY(!generator.isBusy());
    const auto key = generator.key();
    QVERIFY(!key.isNull());
    QVERIFY(key.isPrivate());
    const auto publicKey = key.toPublicKey();
    QVERIFY(!publicKey.isNull());
    QVERIFY(!publicKey.isPrivate());

    // Destroy the generator while its completion is still pending.
    {
        QCA::KeyGenerator abandoned;
        QVERIFY(start(abandoned).isNull());
        QVERIFY(abandoned.isBusy());
    }
    QCoreApplication::processEvents();
    QCOMPARE(finished.count(), 1);
}

QTEST_MAIN(KeyGenUnitTest)

#include "keygenunittest.moc"
