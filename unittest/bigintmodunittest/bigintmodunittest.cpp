#include <QTest>
#include <QtCrypto>

class BigIntegerModUnitTest : public QObject
{
    Q_OBJECT

private Q_SLOTS:
    void initTestCase();
    void cleanupTestCase();
    void modularPower();
    void modularInverse();
    void edgeCases();
    void benchmarkPower();
    void benchmarkInverse();
    void benchmarkModular_data();
    void benchmarkModular();

private:
    QCA::Initializer *initializer_ = nullptr;
};

void BigIntegerModUnitTest::initTestCase()
{
    initializer_ = new QCA::Initializer;
}

void BigIntegerModUnitTest::cleanupTestCase()
{
    delete initializer_;
}

void BigIntegerModUnitTest::modularPower()
{
    QCOMPARE(QCA::BigIntegerMath::modPow(QCA::BigInteger(4), QCA::BigInteger(13), QCA::BigInteger(497)),
             QCA::BigInteger(445));
    QCOMPARE(QCA::BigIntegerMath::modPow(QCA::BigInteger(2), QCA::BigInteger(256), QCA::BigInteger(1000000007)),
             QCA::BigInteger(792845266));
    QCOMPARE(QCA::BigIntegerMath::modPow(QCA::BigInteger("12345678901234567890"),
                                         QCA::BigInteger(12345),
                                         QCA::BigInteger("98765432109876543210987654321")),
             QCA::BigInteger("46424977923491832562457887692"));
    QCOMPARE(QCA::BigIntegerMath::modPow(QCA::BigInteger(123), QCA::BigInteger(0), QCA::BigInteger(17)),
             QCA::BigInteger(1));
    QCOMPARE(QCA::BigIntegerMath::modPow(QCA::BigInteger(123), QCA::BigInteger(-1), QCA::BigInteger(17)),
             QCA::BigInteger(0));
}

void BigIntegerModUnitTest::modularInverse()
{
    QCA::BigInteger inverse;

    QVERIFY(QCA::BigIntegerMath::modInverse(QCA::BigInteger(3), QCA::BigInteger(11), &inverse));
    QCOMPARE(inverse, QCA::BigInteger(4));

    QVERIFY(QCA::BigIntegerMath::modInverse(QCA::BigInteger(-3), QCA::BigInteger(11), &inverse));
    QCOMPARE(inverse, QCA::BigInteger(7));

    QVERIFY(!QCA::BigIntegerMath::modInverse(QCA::BigInteger(6), QCA::BigInteger(9), &inverse));
    QVERIFY(!QCA::BigIntegerMath::modInverse(QCA::BigInteger(3), QCA::BigInteger(1), &inverse));
    QVERIFY(!QCA::BigIntegerMath::modInverse(QCA::BigInteger(3), QCA::BigInteger(11), nullptr));
}

void BigIntegerModUnitTest::edgeCases()
{
    using QCA::BigInteger;
    using namespace QCA::BigIntegerMath;
    QCOMPARE(modPow(BigInteger(-4), BigInteger(3), BigInteger(17)), BigInteger(4));
    QCOMPARE(modPow(BigInteger(7), BigInteger(5), BigInteger(10)), BigInteger(7));
    QCOMPARE(modPow(BigInteger(0), BigInteger(0), BigInteger(17)), BigInteger(1));
    QCOMPARE(modPow(BigInteger(123), BigInteger(0), BigInteger(1)), BigInteger(0));
    QCOMPARE(modPow(BigInteger(4), BigInteger(2), BigInteger(0)), BigInteger(0));
    BigInteger value(3);
    QVERIFY(modInverse(value, BigInteger(10), &value));
    QCOMPARE(value, BigInteger(7));
    QVERIFY(!modInverse(BigInteger(5), BigInteger(10), &value));
    QCOMPARE(value, BigInteger(7));
}

void BigIntegerModUnitTest::benchmarkPower()
{
    if (!qEnvironmentVariableIsSet("QCA_BIGINT_BENCHMARK"))
        QSKIP("Opt-in comparative benchmark");
    const QCA::BigInteger base(7);
    const QCA::BigInteger exponent("0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff43");
    const QCA::BigInteger modulus("0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff61");
    const QCA::BigInteger expected("0x3f00432c7ef4bf0cdb4b0540e7d20d2a9c2355ffac3f873f1326a33bd6a13461eca4de209e7b159ae258d2e1077c69e94a12f302ead3b54db0ad386e481818bdfe3f21fe95cd6ab4e41aeeb88d58046177698fcb5db14701abf1289f9400fed9fbbdfd63a7b0e4969dbfe76da9e69373d54fe91b405b00f02350e7b33f0780115b6df7d1047659c6191dffa8609dec6bfb39769c61c8bb37f35df524d576806d3f541eb859bed88d8b9fafde5cdcf8d85366511ffc5178ca5bed2a1bbb3a9d42c8b97b8127d71290330b14e489a741835267ef17ca2c6fd8fb750b7aa69855952c8f1a0381b0497a7802275c854941eab1462ec8dae323de257afc96d755ca87");
    QCA::BigInteger result;
    QBENCHMARK {
        result = QCA::BigIntegerMath::modPow(base, exponent, modulus);
    }
    QCOMPARE(result, expected);
}

void BigIntegerModUnitTest::benchmarkInverse()
{
    if (!qEnvironmentVariableIsSet("QCA_BIGINT_BENCHMARK"))
        QSKIP("Opt-in comparative benchmark");
    const QCA::BigInteger value("0xb8213e5ad9164fc7082d96e0af3457c1b8213e5ad9164fc7082d96e0af3457c1b8213e5ad9164fc7082d96e0af3457c1b8213e5ad9164fc7082d96e0af3457c1b8213e5ad9164fc7082d96e0af3457c1b8213e5ad9164fc7082d96e0af3457c1b8213e5ad9164fc7082d96e0af3457c1b8213e5ad9164fc7082d96e0af3457c1b8213e5ad9164fc7082d96e0af3457c1b8213e5ad9164fc7082d96e0af3457c1b8213e5ad9164fc7082d96e0af3457c1b8213e5ad9164fc7082d96e0af3457c1b8213e5ad9164fc7082d96e0af3457c1b8213e5ad9164fc7082d96e0af3457c1b8213e5ad9164fc7082d96e0af3457c1b8213e5ad9164fc7082d96e0af3457c1");
    const QCA::BigInteger modulus("0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff61");
    const QCA::BigInteger expected("0x5ed4d358ee60683f3d134855d3e3e5356db309579ef5615c354e10b87637e38d0e7a767307c3f71a39cc1a811255ae239fa7ccf7a51c2d2ad32285357f018780ef556aeaf7e93a10f7057555fbeaffdd1c103e0023e558f83dc31e9825be67707a3f0492a5bc196e130eec64543bd2b57b478452147149bfd5c2538a21305d115fbd28f202c8d312fcad254768aad0591b3c7227c0d990779b84936e6de1f0f47080800f39b47338769bc591e43c4641a9fe0cfb770cb5d8ed815738d627a3eff2efed671daa480ba0ee53e28a0b0ecfbbbff292bf65dfbeb914e06cf5e883f02fbc96a9bc6f7d9da412c39371c417f95e43d8c6110f6048551b1b30cd4e51e4");
    QCA::BigInteger result;
    bool ok = false;
    QBENCHMARK {
        ok = QCA::BigIntegerMath::modInverse(value, modulus, &result);
    }
    QVERIFY(ok);
    QCOMPARE(result, expected);
}


void BigIntegerModUnitTest::benchmarkModular_data()
{
    QTest::addColumn<bool>("inverse");
    QTest::addColumn<QString>("value");
    QTest::addColumn<QString>("exponent");
    QTest::addColumn<QString>("modulus");
    QTest::addColumn<QString>("expected");
    // Independently generated reference vectors; exponent width is min(bits, 256).
    QTest::newRow("160-power") << false
        << QString::fromLatin1("0x97586d20a3f1cde597586d20a3f1cde597586d20")
        << QString::fromLatin1("0xe734bb29ac5d9c13e734bb29ac5d9c13e734bb29")
        << QString::fromLatin1("0xffffffffffffffffffffffffffffffffffffff61")
        << QString::fromLatin1("0xaeed5563e4a01392649f8fc3d119580f1ecb671e");
    QTest::newRow("160-inverse") << true
        << QString::fromLatin1("0x97586d20a3f1cde597586d20a3f1cde597586d20") << QString()
        << QString::fromLatin1("0xffffffffffffffffffffffffffffffffffffff61")
        << QString::fromLatin1("0x10b38ae803a494f1a5601f2e95dc6edc32e890b8");
    QTest::newRow("256-power") << false
        << QString::fromLatin1("0x97586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde5")
        << QString::fromLatin1("0xe734bb29ac5d9c13e734bb29ac5d9c13e734bb29ac5d9c13e734bb29ac5d9c13")
        << QString::fromLatin1("0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff61")
        << QString::fromLatin1("0xf5202d2422a4869d0d2b06d7566337e299eb9fc7a8c68853473f678604952a81");
    QTest::newRow("256-inverse") << true
        << QString::fromLatin1("0x97586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde5") << QString()
        << QString::fromLatin1("0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff61")
        << QString::fromLatin1("0x65567037924cdb96d1675e2b88ff731339f46fcf3555b51081e4d437580a5adb");
    QTest::newRow("1024-power") << false
        << QString::fromLatin1("0x97586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cd"
        "e597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cd"
        "e597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde5")
        << QString::fromLatin1("0xe734bb29ac5d9c13e734bb29ac5d9c13e734bb29ac5d9c13e734bb29ac5d9c13")
        << QString::fromLatin1("0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff61")
        << QString::fromLatin1("0x082b5e7abaf6342a683dc97f071af12c7acf74dc64bc919eb8ed01ec9e73e6c62d4c2605cb42c179db347c75eb1547"
        "18125c1225e544eed10525a7b2dd6294d14ab001270e5dc02ee232d16322f5dd41d2f7254ac55f5effcd1223aaa60981"
        "cf7be509947e667dd48f1d4c026ef382d6104bb3df9be6c1e647585edc9a1e6d2f");
    QTest::newRow("1024-inverse") << true
        << QString::fromLatin1("0x97586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cd"
        "e597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cd"
        "e597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde5") << QString()
        << QString::fromLatin1("0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff61")
        << QString::fromLatin1("0x41f069ed7de309a64d35f7b63b8583a4365060402171fd07733417699596f6eb0c648078d2c8e061c3445b0a29dc31"
        "babae3b1d9fc7a1944666a4193f6b14e03f92a33a53c9ab0aa416d3a64e02c208796dbb8c3c9313b9e29c0c3348d22e9"
        "ebebd090c6446d50189fe560761109298ff3ce205084f087f1a0878dbb48b1bb");
    QTest::newRow("1536-power") << false
        << QString::fromLatin1("0x97586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cd"
        "e597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cd"
        "e597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cd"
        "e597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cd"
        "e5")
        << QString::fromLatin1("0xe734bb29ac5d9c13e734bb29ac5d9c13e734bb29ac5d9c13e734bb29ac5d9c13")
        << QString::fromLatin1("0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        "61")
        << QString::fromLatin1("0x21ebe140dcb1ea777a7e67f026d3364a183c57af759752c0d1a554b79b4bf97b58225e180956789f1cc7e10a4b8ed0"
        "b73620471af526092eee1a89f2e30d7eab200a71b5e48a39ecdfbbe5657572a0a03604f21d6e7ec13440de0b34121595"
        "b36596e21aa838971329f5aa44dbb135059fd44d27bccaa203b6f76c431278d1c70839311305e6a4dd071b0ad025293c"
        "b738535515020b17b8092ee71f4552e54419e0cdc4737d4c6b33ffc70454268eacdbbb2405c3c9028798a7ff68c6daa4"
        "29");
    QTest::newRow("1536-inverse") << true
        << QString::fromLatin1("0x97586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cd"
        "e597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cd"
        "e597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cd"
        "e597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cd"
        "e5") << QString()
        << QString::fromLatin1("0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        "61")
        << QString::fromLatin1("0xbbbd3021547b66cd3aa489c226811f28c143d167750fc839642f5baae764a1ee3f5b03d47317770d641573ed053e49"
        "d8f0bc52d8eb55deb10464a3840c41865f3d165e47bcad1a790f9e77d44da70abb97c833d301f8d87fe4869bd5536961"
        "6645cfd98f6560b46811b562a9aa049eef24a8dcc8eea4053f15a165e4547baab857f1c2de0b50485c7a09f0f5c54f3d"
        "1e6b137f7db069dcc108e5404d752af51f734cf76c0c989eec5d9a430befab9ac135fdfbde7f6bb765e229b1d6cea136"
        "5f");
    QTest::newRow("2048-power") << false
        << QString::fromLatin1("0x97586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cd"
        "e597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cd"
        "e597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cd"
        "e597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cd"
        "e597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cd"
        "e597586d20a3f1cde597586d20a3f1cde5")
        << QString::fromLatin1("0xe734bb29ac5d9c13e734bb29ac5d9c13e734bb29ac5d9c13e734bb29ac5d9c13")
        << QString::fromLatin1("0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        "ffffffffffffffffffffffffffffffff61")
        << QString::fromLatin1("0x71213b482217258a740d2b438ad6684ad49a986d827f8362f1af08617188e5e5ced7242226fc593db1b149279eff10"
        "d0307e47658cd300bd198ffd54e8be7d8342b06cc217efdc6b251105fdba8cea877e23a53fd83084e5d91b79b8524e7f"
        "955847bf360f8a00d5835142ecbe871553bdda7aaa5f71686d8c4c2f67685aa78cc959cad5433a839b850c8a6a10308f"
        "7478bf4388db1e7ab2c0602345e9392f5d31af8dd19b1720e7315c44746ed07521c6ac967329852d8fa1b244ac2d34d5"
        "4929b32f4e9063e3ff47cce75ddd5e1edaee23de9ec376f1a6376b1ee7120c8917c376e97ee9c71f299589c075ea91c8"
        "404a5682f37dff41caf3eae59be2affc02");
    QTest::newRow("2048-inverse") << true
        << QString::fromLatin1("0x97586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cd"
        "e597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cd"
        "e597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cd"
        "e597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cd"
        "e597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cd"
        "e597586d20a3f1cde597586d20a3f1cde5") << QString()
        << QString::fromLatin1("0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        "ffffffffffffffffffffffffffffffff61")
        << QString::fromLatin1("0xe4ceff7546db3363d3f6007ca08d4d8eece4e43d24790e7b9b69278a7700e073db58b5053a7bba1490765297679fbb"
        "e380bb0826a80e4498068d638e259b1ec68fa1ab199f23e558d0def599bd8de8eb475ab4be3954852da5f3dfda615ee7"
        "1e2a26e715f034495c7c0cabcb3ad4ecdb2b509532840da8e00a5e9bc9d98ebf0c9c841ba7f3139977151c05fbf9cfad"
        "e065e6c9e362bb8fe2738014dbb8adb84405fca59ccef470f369af6d3b478210b6a19e4b05dd27ab5891225061c84364"
        "c9ef9a1305ca7c81c088dadc957f968571fbd2f287a605a1596368d2727ce9de7e2d0e3f1db7809ddd91a5e89f0563dc"
        "ac722b393e9365681c9f80bc3fba139ea0");
    QTest::newRow("4096-power") << false
        << QString::fromLatin1("0x97586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cd"
        "e597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cd"
        "e597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cd"
        "e597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cd"
        "e597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cd"
        "e597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cd"
        "e597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cd"
        "e597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cd"
        "e597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cd"
        "e597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cd"
        "e597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde5")
        << QString::fromLatin1("0xe734bb29ac5d9c13e734bb29ac5d9c13e734bb29ac5d9c13e734bb29ac5d9c13")
        << QString::fromLatin1("0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff61")
        << QString::fromLatin1("0xa52e321f4592676b127d688afd6911bc701f12fa2203501e04e34d5517ff9564a9a8735e3a740a63c11425257f3089"
        "0453815174285684623e1a8dd8a5ca1ebba8d2f1ee64217561db3b9754eef85ddf2e77ce368781eff2d1953877aeed32"
        "bffa9b2e5130adadc92d71b482c610711e88edc275f7989530ce1b6ba3b8d02b9a5ce9dddd234eb72922268d6854cdc8"
        "409c0bf4d88157c4616189fb6dcef42a755a52941c6e4f389b27b8f36423c7247a0dcc3cd5879213efecd385b8ba6715"
        "331e412100af2483fb116e4346e50118a68b1961478086f0a444fe8c289108dbb3dd607569831a54799b985b744a47d1"
        "c79cedf1032662da5587052d13dd788296acbd589ae38b1e108d7cc0f4f0cd608441122995674aeaaa478619c04410b7"
        "7cf20683c8b4e555fc435e6b2c2a4b0e549461c2298d1f220c6df7572bee17f040e931cfcdb841dcc81411ef8ea7efc6"
        "4e6c659436342abfb8a62073b8d48a8b4914c97f1b77c938d0d85a244278f652a77e4631fd2d2de8ca69f108c6eb4441"
        "5cd66d81c3c6e25a09db9713fda742f77257d37a60a61581c220c107b93b987c81396b4cb88145261ceb51320e283b77"
        "c574da938a1874dbc2dcb1467d57297f10cea68830eb7d80722561b12d5d92ee96edda69e5ec0cf787b88e2e6b4358f3"
        "aa8bf563fbf0fa7052cb8c80e8c0fc39a10f75024f68437a3686b761f2f782aeb7");
    QTest::newRow("4096-inverse") << true
        << QString::fromLatin1("0x97586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cd"
        "e597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cd"
        "e597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cd"
        "e597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cd"
        "e597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cd"
        "e597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cd"
        "e597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cd"
        "e597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cd"
        "e597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cd"
        "e597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cd"
        "e597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde597586d20a3f1cde5") << QString()
        << QString::fromLatin1("0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff61")
        << QString::fromLatin1("0x5c0706378976c7f86a0432ad48d1742cc3cb2b883c9f4fc3d2f4312a9499865331cfbe1f45a0b2cbcdd9cfec4cec61"
        "90d5cd04fa03c67d2a74c8e106de9f80109068c003abb00ae77f60eb649ea3d3dc3ec2bc37e81200f240bedef3d538e3"
        "c0b3c67c7cac555c154f7a7e9833dc9c7bf48790e219141642b632064047526b72ab48226a21c9f9626990673e905b09"
        "8657952979726953ad50aa7e3365f8b4962371cf70c26d2732dbdb78161b9fe2e835428440d8dea9f0941f2cfcce992e"
        "3b6c6f5a0179aac0bcd2d5e7872a33181b5ba5b79cba3b4fa8a629f56bdb110ea1589359e4eef25d0f40a42e1a647f51"
        "b889e08ccbd675afa1668c996b05459eba680d0ae5d0945b83217c876ddf049ba9ff5b822f06e0f193d9388d0ba5f3b0"
        "0ec19d07e3effdac7b333dbafdfdb4b0121f45417fee75d17e90f5fd87aa4b3c1ccced2ac398fffbe001f650b14dab54"
        "fb3438dc74a0864b391cdbf0e0784805feacc56d5844eacb5b0fe665fe86d4db70f89442b71ea0233048be769e3bc1b1"
        "9a0ffda3ee28231af7684644aac4c5aefe2a4b0a134c5fbc93568dd40e0c233a503487077ae594eb7387c04eb8cbb4de"
        "a2fb7902e7c4b37c70b71b81916d1d4421f7718a79b31b1e9d664d4746bb357ed088558e4b2db50ad6c4954745e9e812"
        "6f8900a463307a3b929c5a1b347cb9c040a18cbd182d29e5da1e19966c8c9dce25");
}

void BigIntegerModUnitTest::benchmarkModular()
{
    if (!qEnvironmentVariableIsSet("QCA_BIGINT_BENCHMARK"))
        QSKIP("Opt-in comparative benchmark");
    QFETCH(bool, inverse);
    QFETCH(QString, value);
    QFETCH(QString, exponent);
    QFETCH(QString, modulus);
    QFETCH(QString, expected);
    using QCA::BigInteger;
    const BigInteger a(value), m(modulus);
    BigInteger result;
    if (inverse) {
        bool ok = false;
        QBENCHMARK { ok = QCA::BigIntegerMath::modInverse(a, m, &result); }
        QVERIFY(ok);
    } else {
        const BigInteger e(exponent);
        QBENCHMARK { result = QCA::BigIntegerMath::modPow(a, e, m); }
    }
    QCOMPARE(result, BigInteger(expected));
}

QTEST_GUILESS_MAIN(BigIntegerModUnitTest)
#include "bigintmodunittest.moc"
