/**
 * Copyright (C)  2005, 2006  Brad Hards <bradh@frogmouth.net>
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

#ifdef QT_STATICPLUGIN
#include "import_plugins.h"
#endif

class DSAUnitTest : public QObject
{
    Q_OBJECT

private Q_SLOTS:
    void initTestCase();
    void cleanupTestCase();
    void testdsa();
    void rawDsa();

private:
    QCA::Initializer *m_init;
};

void DSAUnitTest::initTestCase()
{
    m_init = new QCA::Initializer;
}

void DSAUnitTest::cleanupTestCase()
{
    delete m_init;
}

void DSAUnitTest::rawDsa()
{
    const QString provider = QStringLiteral("qca-ossl");
    if (!QCA::findProvider(provider))
        QSKIP("OpenSSL provider is not built");
    if (!QCA::isSupported("dsa-raw", provider))
        QSKIP("Raw DSA is unavailable in this qca-ossl backend");
    QCA::KeyGenerator generator;
    const auto group = generator.createDLGroup(QCA::DSA_1024, provider);
    QVERIFY(!group.isNull());
    const QCA::SignatureAlgorithm raw {QCA::SignatureScheme::DSA, QCA::SignatureDigest::None};
    const auto digest = QCA::SecureArray(QByteArray::fromHex("00112233445566778899aabbccddeeff00112233"));
    // Independently computed DSA signature in the standard JCE group.
    // The fixed test exponent and nonce are not used for generated keys.
    const QCA::BigInteger y(QCA::SecureArray(QByteArray::fromHex(
        "047ec191a2e84060467a988f58793050f4e2a8503fc40e713b96c50032496b917"
        "a4b91f3b896f90aea52a37eb9d644f09a9b49b3291e8029d21a1f41134cc9928"
        "40169587688317530d492e312bafa74a9f3421ee7b868af3080289ce7e1d9f450"
        "6e990b02364d8789e039a2056b6e3a79ae751424c8de29bff8ced2894987d4")));
    const auto known = QByteArray::fromHex(
        "5efc0cc619eb450149884dab211beba0208f66478461c54ce5298631426d3e54475f75f866f02692");
    QCA::DSAPublicKey verifier(group, y, provider);
    QVERIFY(!verifier.isNull());
    QVERIFY(verifier.verifyMessage(digest, known, raw));
    QVERIFY(!verifier.verifyMessage(digest, known, QCA::EMSA1_SHA1));
    QVERIFY(!verifier.verifyMessage(QCA::SecureArray(19), known, raw));
    QVERIFY(!verifier.verifyMessage(QCA::SecureArray(21), known, raw));
    auto signer = generator.createDSA(group, provider);
    QVERIFY(!signer.isNull());
    auto pub = signer.toPublicKey();
    for (const auto format : {QCA::IEEE_1363, QCA::DERSequence}) {
        signer.startSign(raw, format);
        signer.update(QCA::SecureArray(digest.toByteArray().left(7)));
        signer.update(QCA::SecureArray(digest.toByteArray().mid(7)));
        const auto sig = signer.signature();
        QVERIFY(!sig.isEmpty());
        QVERIFY(pub.verifyMessage(digest, sig, raw, format));
        QVERIFY(!pub.verifyMessage(QCA::SecureArray(20, 'x'), sig, raw, format));
        QVERIFY(!pub.verifyMessage(digest, sig, QCA::EMSA1_SHA1, format));
        QVERIFY(signer.signMessage(QCA::SecureArray(19), raw, format).isEmpty());
        signer.startSign(raw, format);
        signer.update(QCA::SecureArray(21));
        signer.update(digest);
        QVERIFY(signer.signature().isEmpty());
    }
}

void DSAUnitTest::testdsa()
{
    if (!QCA::isSupported("pkey") || !QCA::PKey::supportedTypes().contains(QCA::PKey::DSA) ||
        !QCA::PKey::supportedIOTypes().contains(QCA::PKey::DSA)) {
        QSKIP("DSA not supported!");
    }

    if (!QCA::DLGroup::supportedGroupSets().contains(QCA::DSA_1024)) {
        QSKIP("DSA_1024 discrete logarithm group sets not supported!");
    }

    QCA::KeyGenerator keygen;
    QCOMPARE(keygen.isBusy(), false);
    QCOMPARE(keygen.blockingEnabled(), true);
    QCA::DLGroup group = keygen.createDLGroup(QCA::DSA_1024);
    QCOMPARE(group.isNull(), false);

    QCA::PrivateKey dsaKey = keygen.createDSA(group);
    QCOMPARE(dsaKey.isNull(), false);
    QCOMPARE(dsaKey.isRSA(), false);
    QCOMPARE(dsaKey.isDSA(), true);
    QCOMPARE(dsaKey.isDH(), false);
    QCOMPARE(dsaKey.isPrivate(), true);
    QCOMPARE(dsaKey.isPublic(), false);
    QCOMPARE(dsaKey.canSign(), true);
    QCOMPARE(dsaKey.canDecrypt(), false);

    QCOMPARE(dsaKey.bitSize(), 1024);
    QCA::DSAPrivateKey dsaPrivKey = dsaKey.toDSA();
    QCOMPARE(dsaPrivKey.bitSize(), 1024);

    QCA::SecureArray dsaDER = dsaKey.toDER();
    QCOMPARE(dsaDER.isEmpty(), false);

    QString dsaPEM = dsaKey.toPEM();
    QCOMPARE(dsaPEM.isEmpty(), false);

    QCA::ConvertResult checkResult;
    QCA::PrivateKey    fromPEMkey = QCA::PrivateKey::fromPEM(dsaPEM, QCA::SecureArray(), &checkResult);
    QCOMPARE(checkResult, QCA::ConvertGood);
    QCOMPARE(fromPEMkey.isNull(), false);
    QCOMPARE(fromPEMkey.isRSA(), false);
    QCOMPARE(fromPEMkey.isDSA(), true);
    QCOMPARE(fromPEMkey.isDH(), false);
    QCOMPARE(fromPEMkey.isPrivate(), true);
    QCOMPARE(fromPEMkey.isPublic(), false);
    QVERIFY(dsaKey == fromPEMkey);

    QCA::PrivateKey fromDERkey = QCA::PrivateKey::fromDER(dsaDER, QCA::SecureArray(), &checkResult);
    QCOMPARE(checkResult, QCA::ConvertGood);
    QCOMPARE(fromDERkey.isNull(), false);
    QCOMPARE(fromDERkey.isRSA(), false);
    QCOMPARE(fromDERkey.isDSA(), true);
    QCOMPARE(fromDERkey.isDH(), false);
    QCOMPARE(fromDERkey.isPrivate(), true);
    QCOMPARE(fromDERkey.isPublic(), false);
    QVERIFY(dsaKey == fromDERkey);

    QCA::PublicKey publicKey = dsaKey.toPublicKey();
    QVERIFY(!publicKey.isNull());
    const QCA::SecureArray        message("signature algorithm separation");
    const QCA::SignatureAlgorithm algorithm {QCA::SignatureScheme::DSA, QCA::SignatureDigest::SHA1};

    const QByteArray signature = dsaKey.signMessage(message, algorithm);
    QVERIFY(!signature.isEmpty());
    QVERIFY(publicKey.verifyMessage(message, signature, algorithm));

    // The old EMSA1_SHA1 spelling remains source-compatible.
    const QByteArray legacySignature = dsaKey.signMessage(message, QCA::EMSA1_SHA1);
    QVERIFY(!legacySignature.isEmpty());
    QVERIFY(publicKey.verifyMessage(message, legacySignature, QCA::EMSA1_SHA1));

    const QCA::SignatureAlgorithm wrongScheme {QCA::SignatureScheme::RSA_PKCS1v15, QCA::SignatureDigest::SHA1};
    QVERIFY(dsaKey.signMessage(message, wrongScheme).isEmpty());
    QVERIFY(!publicKey.verifyMessage(message, signature, wrongScheme));
}

QTEST_MAIN(DSAUnitTest)

#include "dsaunittest.moc"
