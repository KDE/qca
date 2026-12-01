// SPDX-License-Identifier: LGPL-2.1-or-later
#include <QTest>
#include <QSignalSpy>
#include <QtCrypto>
#ifdef QT_STATICPLUGIN
#include "import_plugins.h"
#endif

namespace {
const QString Native = QStringLiteral("qca-wincrypto");
const QString OpenSSL = QStringLiteral("qca-ossl");

QCA::BigInteger integer(const char *hex)
{
    QByteArray positive(1, 0);
    positive.append(QByteArray::fromHex(hex));
    return QCA::BigInteger(QCA::SecureArray(positive));
}
}

class WinCryptoDHTest : public QObject
{
    Q_OBJECT
private Q_SLOTS:
    void initTestCase()
    {
        QVERIFY(QCA::isSupported("dh", Native));
        QVERIFY(QCA::PKey::supportedTypes(Native).contains(QCA::PKey::DH));
        QVERIFY(!QCA::PKey::supportedIOTypes(Native).contains(QCA::PKey::DH));
    }

    void fixedVector()
    {
        const QCA::DLGroup domain(integer(
            "ffffffffffffffffc90fdaa22168c234c4c6628b80dc1cd129024e088a67cc74"
            "020bbea63b139b22514a08798e3404ddef9519b3cd3a431b302b0a6df25f1437"
            "4fe1356d6d51c245e485b576625e7ec6f44c42e9a637ed6b0bff5cb6f406b7ed"
            "ee386bfb5a899fa5ae9f24117c4b1fe649286651ece45b3dc2007cb8a163bf05"
            "98da48361c55d39a69163fa8fd24cf5f83655d23dca3ad961c62f356208552bb"
            "9ed529077096966d670c354e4abc9804f1746c08ca237327ffffffffffffffff"), QCA::BigInteger(2));
        const auto x = integer(
            "8989898989898989898989898989898989898989898989898989898989898989"
            "8989898989898989");
        const auto z = integer(
            "abababababababababababababababababababababababababababababababab"
            "ababababababac1c");
        const auto a = integer(
            "1d6501d778264507caf8233e0f82f6e0c9e9eca9f94cbfd79cbfac6f6e238d55"
            "d68131c2ac7be677a17bf26efdb32411ecafc4ff06c08a658c2dcb30fbadfc36"
            "cda3c65b8e43bf4481de4f746c66446b341ff69d7806bf51d2309b5b0d15d206"
            "4b4df6940603f9587bd514171be01a7631a605f2357b692150a700544c4ce4ce"
            "e207de36df7c403479a9beda4be4df000be7fb90e655bd3575f1af9ac61e3b1b"
            "43d8de6d8b57c0f421177243f9add68a08b6ba7d13ff45f35d17e0851114a3eb");
        const auto b = integer(
            "4f2f5aa85deaedea9682ad38fb4c37d7d391c79a507e47c49dddf2ed4d0452bb"
            "dd4979a25000b03b063484b7a7d34e829c47e80c331f96c9fa1ee896f1beaf83"
            "0693eea186eb88b33a7e21496c8d3197f6fb939f7623839c4000f5de851156d0"
            "71207903968c825a1b534d75e38c936df779e1ef1afb9b66c8d14dcaf36349f1"
            "b82ab3837cee0f9cef4a1b911fad47bbcdbb8a925721349f5c5d457b15f00587"
            "d5bd05466da717603fd3fbd120b298db41307c1e898dcdcbb6d04a5d67cc047e");
        // Independently calculated with integer modular exponentiation.
        const auto expected = QByteArray::fromHex(
            "29a2458151cc7c6bbb13c5e1496f4df44536df53ac77e4e718b422b9aff5d14d"
            "0d1b6d4211aab732e82fef0ab2ed7e990252e94f53153391ab7d195be7e36fdd"
            "8da8d049451da715bab5630ca21b2c500e36ea3d610d1cfe01dd4c1c68c87716"
            "6d371126f41311702504849613d943d49634d3ea73380cd259bf2d5812bce54e"
            "606e16cf953baef03463034dda4600fd1981b0b4cb87149c09e9358c0eb0521b"
            "e4e6d979e8bdf3f88caa47c66b72bea57d053a3b230edbb598c26696211e09");
        QCOMPARE(expected.size(), 191);

        QCA::DHPrivateKey first(domain, a, x, Native);
        QCA::DHPrivateKey second(domain, b, z, Native);
        QVERIFY(!first.isNull());
        QVERIFY(!second.isNull());
        QCOMPARE(first.x(), x);
        QCOMPARE(second.x(), z);
        QCOMPARE(first.y(), a);
        QCOMPARE(second.y(), b);
        QCOMPARE(first.deriveKey(second.toPublicKey()).toByteArray(), expected);
        QCOMPARE(second.deriveKey(first.toPublicKey()).toByteArray(), expected);

        if (QCA::isSupported("dh", OpenSSL)) {
            QCA::DHPrivateKey ossl(domain, b, z, OpenSSL);
            QVERIFY(!ossl.isNull());
            QCOMPARE(first.deriveKey(ossl.toPublicKey()).toByteArray(), expected);
            QCOMPARE(ossl.deriveKey(first.toPublicKey()).toByteArray(), expected);
        }

        QVERIFY(QCA::DHPrivateKey(domain, b, x, Native).isNull());
        QVERIFY(QCA::DHPrivateKey(domain, a, QCA::BigInteger(0), Native).isNull());
        QVERIFY(QCA::DHPublicKey(domain, QCA::BigInteger(1), Native).isNull());
        auto upper = domain.p();
        upper -= QCA::BigInteger(1);
        QVERIFY(QCA::DHPublicKey(domain, upper, Native).isNull());
        QVERIFY(QCA::DHPublicKey(domain, domain.p(), Native).isNull());
        QVERIFY(QCA::DHPublicKey(QCA::DLGroup(domain.p(), QCA::BigInteger(3)), a, Native).isNull());
        QVERIFY(first.deriveKey(QCA::PublicKey()).isEmpty());
    }

    void generation_data()
    {
        QTest::addColumn<int>("set");
        QTest::addColumn<int>("bits");
        QTest::newRow("group2") << int(QCA::IETF_1024) << 1024;
        QTest::newRow("group5") << int(QCA::IETF_1536) << 1536;
        QTest::newRow("group14") << int(QCA::IETF_2048) << 2048;
        QTest::newRow("group16") << int(QCA::IETF_4096) << 4096;
    }

    void generation()
    {
        QFETCH(int, set);
        QFETCH(int, bits);
        QCA::KeyGenerator generator;
        const auto group = generator.createDLGroup(QCA::DLGroupSet(set), Native);
        QVERIFY(!group.isNull());
        auto first = generator.createDH(group, Native).toDH();
        QVERIFY(!first.isNull());
        QCOMPARE(first.bitSize(), bits);
        generator.setBlockingEnabled(false);
        QSignalSpy finished(&generator, &QCA::KeyGenerator::finished);
        QVERIFY(generator.createDH(group, Native).isNull());
        QTRY_COMPARE(finished.count(), 1);
        auto second = generator.key().toDH();
        QVERIFY(!second.isNull());
        const auto secret = first.deriveKey(second.toPublicKey());
        QVERIFY(!secret.isEmpty());
        QVERIFY(secret == second.deriveKey(first.toPublicKey()));
        const auto different = QCA::KeyGenerator().createDLGroup(QCA::IETF_1536 == QCA::DLGroupSet(set)
                                                                  ? QCA::IETF_2048 : QCA::IETF_1536, Native);
        auto other = QCA::KeyGenerator().createDH(different, Native);
        QVERIFY(!other.isNull());
        QVERIFY(first.deriveKey(other.toPublicKey()).isEmpty());
        if (QCA::isSupported("dh", OpenSSL)) {
            auto peer = QCA::KeyGenerator().createDH(group, OpenSSL);
            QVERIFY(!peer.isNull());
            const auto shared = first.deriveKey(peer.toPublicKey());
            QVERIFY(!shared.isEmpty());
            QVERIFY(shared == peer.deriveKey(first.toPublicKey()));
        }
    }

private:
    QCA::Initializer initializer_;
};

QTEST_MAIN(WinCryptoDHTest)
#include "wincryptodhunittest.moc"
