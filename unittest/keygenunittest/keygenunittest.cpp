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
#include <QThread>
#include <QtCrypto>
#include <qcaprovider.h>

#include <memory>

#ifdef QT_STATICPLUGIN
#include "import_plugins.h"
#endif

class KeyGenUnitTest : public QObject
{
    Q_OBJECT

private Q_SLOTS:
    void initTestCase();
    void cleanupTestCase();
    void unavailableKeys();
    void testRSA();
    void testDSA();
    void testDH();
    void testDHDeriveKey();
    void asyncOpenSSLGeneration_data();
    void asyncOpenSSLGeneration();
    void deferredEd25519Replacement();
    void openSSLSerialization_data();
    void openSSLSerialization();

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

void KeyGenUnitTest::deferredEd25519Replacement()
{
    const QString provider = QStringLiteral("qca-ossl");
    if (!QCA::isSupported("ed25519", provider))
        QSKIP("OpenSSL Ed25519 unavailable");

    auto *ossl = QCA::findProvider(provider);
    QVERIFY(ossl);
    std::unique_ptr<QCA::Ed25519Context> context(
        static_cast<QCA::Ed25519Context *>(ossl->createContext(QStringLiteral("ed25519"))));
    QVERIFY(context);
    // BasicContext starts without thread affinity. Match KeyGenerator's
    // setup before requesting asynchronous generation from the provider.
    context->moveToThread(QThread::currentThread());
    QSignalSpy finished(context.get(), &QCA::PKeyBase::finished);

    // A blocking replacement must invalidate an older deferred operation.
    context->createPrivate(false);
    QVERIFY(context->isNull());
    context->createPrivate(true);
    QVERIFY(!context->isNull());
    QCoreApplication::processEvents();
    QCOMPARE(finished.count(), 0);
    QVERIFY(context->isPrivate());

    // Two deferred requests must produce only the latest result.
    context->createPrivate(false);
    context->createPrivate(false);
    QVERIFY(context->isNull());
    QTRY_COMPARE(finished.count(), 1);
    QCoreApplication::processEvents();
    QCOMPARE(finished.count(), 1);
    QVERIFY(!context->isNull());
    QVERIFY(context->isPrivate());
}

void KeyGenUnitTest::openSSLSerialization_data()
{
    QTest::addColumn<QString>("algorithm");
    for (const char *name : {"rsa", "dsa", "ed25519"})
        QTest::newRow(name) << QString::fromLatin1(name);
}

void KeyGenUnitTest::openSSLSerialization()
{
    QFETCH(QString, algorithm);
    const QString provider = QStringLiteral("qca-ossl");
    if (!QCA::isSupported(QStringList{algorithm}, provider))
        QSKIP("OpenSSL algorithm unavailable");

    QCA::KeyGenerator generator;
    QCA::PrivateKey key;
    if (algorithm == QLatin1String("rsa"))
        key = generator.createRSA(1024, 65537, provider);
    else if (algorithm == QLatin1String("dsa")) {
        const auto group = generator.createDLGroup(QCA::DSA_1024, provider);
        QVERIFY(!group.isNull());
        key = generator.createDSA(group, provider);
    } else
        key = generator.createEd25519(provider);
    QVERIFY(!key.isNull());

    const auto pub = key.toPublicKey();
    const auto publicDER = pub.toDER();
    const auto publicPEM = pub.toPEM();
    QVERIFY(!publicDER.isEmpty());
    QVERIFY(!publicPEM.isEmpty());
    QCA::ConvertResult result = QCA::ErrorDecode;
    QCOMPARE(QCA::PublicKey::fromDER(publicDER, &result, provider).toDER(), publicDER);
    QCOMPARE(result, QCA::ConvertGood);
    QCOMPARE(QCA::PublicKey::fromPEM(publicPEM, &result, provider).toDER(), publicDER);
    QCOMPARE(result, QCA::ConvertGood);

    const QCA::SecureArray password("serialization regression");
    const QCA::SecureArray wrong("wrong password");
    const auto privateDER = key.toDER();
    QVERIFY(!privateDER.isEmpty());
    for (const auto &pass : {QCA::SecureArray(), password}) {
        const auto der = key.toDER(pass, QCA::PBES2_TripleDES_SHA1);
        const auto pem = key.toPEM(pass, QCA::PBES2_TripleDES_SHA1);
        QVERIFY(!der.isEmpty());
        QVERIFY(!pem.isEmpty());

        auto decoded = QCA::PrivateKey::fromDER(der, pass, &result, provider);
        QCOMPARE(result, QCA::ConvertGood);
        QVERIFY(!decoded.isNull());
        QVERIFY(decoded.isPrivate());
        QVERIFY(decoded.toDER() == privateDER);

        decoded = QCA::PrivateKey::fromPEM(pem, pass, &result, provider);
        QCOMPARE(result, QCA::ConvertGood);
        QVERIFY(!decoded.isNull());
        QVERIFY(decoded.isPrivate());
        QVERIFY(decoded.toDER() == privateDER);

        if (!pass.isEmpty()) {
            QVERIFY(QCA::PrivateKey::fromDER(der, wrong, &result, provider).isNull());
            QVERIFY(result != QCA::ConvertGood);
            QVERIFY(QCA::PrivateKey::fromPEM(pem, wrong, &result, provider).isNull());
            QVERIFY(result != QCA::ConvertGood);
        }

        QCA::SecureArray truncated = der;
        truncated.resize(der.size() / 2);
        QVERIFY(QCA::PrivateKey::fromDER(truncated, password, &result, provider).isNull());
        QVERIFY(result != QCA::ConvertGood);
    }
    QVERIFY(QCA::PublicKey::fromDER(QByteArray("invalid"), &result, provider).isNull());
    QVERIFY(result != QCA::ConvertGood);
    QVERIFY(QCA::PublicKey::fromPEM(QStringLiteral("invalid"), &result, provider).isNull());
    QVERIFY(result != QCA::ConvertGood);

    // A failed decode must not poison a later valid operation.
    const auto recovered = QCA::PrivateKey::fromDER(privateDER, password, &result, provider);
    QCOMPARE(result, QCA::ConvertGood);
    QVERIFY(!recovered.isNull());
    QVERIFY(recovered.toDER() == privateDER);
}

void KeyGenUnitTest::unavailableKeys()
{
    QCA::PrivateKey key;
    QVERIFY(key.isNull());
    QVERIFY(!key.isRSA());
    QVERIFY(!key.canSign());
    QVERIFY(!key.canExport());
    QCOMPARE(key.bitSize(), 0);
    QVERIFY(key.signMessage(QByteArray("message"), QCA::EMSA3_SHA256).isEmpty());
    QVERIFY(key.toDER().isEmpty());
    QVERIFY(key.toPEM().isEmpty());
    QCA::PublicKey pub;
    QVERIFY(!pub.canVerify());
    QVERIFY(!pub.verifyMessage(QByteArray("message"), QByteArray(), QCA::EMSA3_SHA256));
    QVERIFY(pub.toDER().isEmpty());
    class MissingProvider : public QCA::Provider
    {
    public:
        int qcaVersion() const override { return QCA_VERSION; }
        QString name() const override { return QStringLiteral("test-missing-key-context"); }
        QStringList features() const override
        {
            return {QStringLiteral("dh"), QStringLiteral("rsa"), QStringLiteral("pkey")};
        }
        Context *createContext(const QString &) override { return nullptr; }
    };
    const QString provider = QStringLiteral("test-missing-key-context");
    QVERIFY(QCA::insertProvider(new MissingProvider));
    {
        QCA::KeyGenerator generator;
        QVERIFY(generator.createRSA(2048, 65537, provider).isNull());
        QVERIFY(!generator.isBusy());
        generator.setBlockingEnabled(false);
        QSignalSpy finished(&generator, &QCA::KeyGenerator::finished);
        QVERIFY(generator.createDH(QCA::DLGroup(), provider).isNull());
        QVERIFY(generator.isBusy());
        QTRY_COMPARE(finished.count(), 1);
        QVERIFY(!generator.isBusy());
        QVERIFY(generator.key().isNull());
        QCA::ConvertResult result = QCA::ConvertGood;
        QVERIFY(QCA::PublicKey::fromDER(QByteArray("invalid"), &result, provider).isNull());
        QCOMPARE(result, QCA::ErrorDecode);
    }
    QVERIFY(QCA::unloadProvider(provider));
}

QTEST_MAIN(KeyGenUnitTest)

#include "keygenunittest.moc"
