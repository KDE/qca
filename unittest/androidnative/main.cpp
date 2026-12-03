// SPDX-License-Identifier: LGPL-2.1-or-later
#include <QtCrypto>
#include <QGuiApplication>
#include <QDebug>
#include <QElapsedTimer>
#include <QTimer>
#include <QtPlugin>
#include <thread>

Q_IMPORT_PLUGIN(qca_android)
using namespace QCA;

namespace {
const QString provider = QStringLiteral("qca-android");

bool check(bool condition, const char *description)
{
    if (!condition)
        qCritical() << "QCA_ANDROID_NATIVE_FAIL:" << description;
    return condition;
}
SecureArray hex(const char *value)
{
    return SecureArray(QCA::hexToArray(QString::fromLatin1(value)));
}
bool run()
{
    Initializer init;
    BigInteger inverse;
    if (!check(BigIntegerMath::modPow(BigInteger(4), BigInteger(13), BigInteger(497)) == BigInteger(445),
               "BigInteger modular exponentiation")
        || !check(BigIntegerMath::modInverse(BigInteger(-3), BigInteger(11), &inverse)
                      && inverse == BigInteger(7), "BigInteger modular inverse")
        || !check(BigInteger(BigInteger(-128).toArray()) == BigInteger(-128), "signed BigInteger serialization"))
        return false;
    if (!check(isSupported("random,sha256,sha512,hmac(sha256),hmac(sha512),aes128-gcm,aes256-gcm,hkdf(sha256),pbkdf2(sha1),pbkdf2(sha256),argon2id", provider),
               "required native features")
        || !check(!findProvider(QStringLiteral("qca-ossl")), "no OpenSSL provider"))
        return false;

    Random random(provider);
    auto bytes = random.nextBytes(65537);
    if (!check(bytes.size() == 65537 && bytes != random.nextBytes(65537), "random bytes"))
        return false;

    Hash hash(QStringLiteral("sha256"), provider);
    hash.update("a");
    Hash copy(hash);
    hash.update("bc");
    copy.update("bd");
    Hash expected(QStringLiteral("sha256"), provider);
    expected.update("abd");
    if (!check(hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == hash.final(),
               "SHA-256 known answer")
        || !check(SecureArray(copy.final()) == expected.final(), "independent digest clone"))
        return false;
    // Exercise a reused array with a short tail, repeated short updates,
    // digest reset and cloning after the scratch array has grown.
    const QByteArray input(131101, 'x');
    Hash whole(QStringLiteral("sha256"), provider);
    whole.update(input);
    const auto reference = whole.final().toByteArray();
    Hash split(QStringLiteral("sha256"), provider);
    QElapsedTimer timer;
    timer.start();
    for (int offset = 0; offset < input.size(); offset += 37)
        split.update(input.mid(offset, 37));
    const auto elapsed = timer.nsecsElapsed();
    if (!check(!reference.isEmpty() && split.final().toByteArray() == reference, "reused digest scratch and partial blocks"))
        return false;
    whole.update(input.left(65537));
    Hash fork(whole);
    whole.update(input.mid(65537));
    fork.update(input.mid(65537));
    if (!check(whole.final().toByteArray() == reference && fork.final().toByteArray() == reference, "large digest clone and reset"))
        return false;
    qInfo() << "QCA_ANDROID_NATIVE_HASH_37B_NS:" << elapsed << "bytes:" << input.size();

    MessageAuthenticationCode mac(QStringLiteral("hmac(sha256)"), SymmetricKey(SecureArray(20, 0x0b)), provider);
    mac.update("Hi ");
    MessageAuthenticationCode macCopy(mac);
    mac.update("There");
    macCopy.update("There");
    auto expectedMac = hex("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
    if (!check(expectedMac == mac.final() && expectedMac == macCopy.final(), "RFC 4231 HMAC and clone"))
        return false;

    // RFC 5869 test case 1 (SHA-256, 42 bytes, two output blocks).
    HKDF hkdf(QStringLiteral("sha256"), provider);
    const SecureArray ikm(22, 0x0b);
    const InitializationVector hkdfSalt(hex("000102030405060708090a0b0c"));
    const InitializationVector info(hex("f0f1f2f3f4f5f6f7f8f9"));
    const auto hkdfExpected = hex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865");
    if (!check(hkdf.makeKey(ikm, hkdfSalt, info, 42) == hkdfExpected, "RFC 5869 HKDF")
        || !check(hkdf.makeKey(ikm, {}, {}, 8161).isEmpty(), "HKDF output limit"))
        return false;
    const SecureArray password("password");
    const InitializationVector salt(QByteArray("salt"));
    PBKDF2 pbkdf(QStringLiteral("sha256"), provider);
    if (!check(pbkdf.makeKey(password, salt, 32, 1u)
                   == hex("120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"), "PBKDF2 SHA-256")
        || !check(pbkdf.makeKey(hex("7061737300776f7264ff"), InitializationVector(hex("7361006c7480")), 36, 2u)
                   == hex("6f2248ac9aaf1667fdfdcc19a0d9dfbe99035618637562913a239e98bbbef28fb8b81f28"),
                   "PBKDF2 binary password and multiple blocks")
        || !check(pbkdf.makeKey(password, salt, 32, 0u).isEmpty(), "PBKDF2 zero iterations"))
        return false;
    unsigned iterations = 0;
    const auto timed = pbkdf.makeKey(password, salt, 32, 5, &iterations);
    if (!check(iterations && timed == pbkdf.makeKey(password, salt, 32, iterations), "PBKDF2 timed derivation"))
        return false;
    Argon2id argon(provider);
    if (!check(argon.makeKey(hex("7061737300776f7264"), InitializationVector(QByteArray("0123456789abcdef")),
                            32, 32, 3, 4)
                   == hex("74caf004825ab299e7bf2599a7bc9846ab59f7a9600d2a9a68454d7df656438a"),
               "portable Argon2id")
        || !check(argon.makeKey(password, salt, 32, 32, 2, 1).isEmpty(), "Argon2id invalid salt"))
        return false;

    bool threadOk = false;
    std::thread worker([&] {
        Hash workerHash(QStringLiteral("sha256"), provider);
        workerHash.update("abc");
        Random workerRandom(provider);
        threadOk = hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == workerHash.final()
            && workerRandom.nextBytes(17).size() == 17;
    });
    worker.join();
    if (!check(threadOk, "JNI from native thread"))
        return false;

    const SymmetricKey key{SecureArray(32)};
    const InitializationVector iv{SecureArray(12)};
    const SecureArray plain(16);
    const auto ciphertext = hex("cea7403d4d606b6e074ec5d3baf39d18");
    const auto tag = hex("d0d1c8a799996bf0265b98b5d48ab919");
    Cipher enc(QStringLiteral("aes256"), Cipher::GCM, Cipher::NoPadding, Encode, key, iv, AuthTag(16), provider);
    SecureArray encrypted(enc.update(SecureArray(7)));
    encrypted += SecureArray(enc.update(SecureArray(9)));
    encrypted += SecureArray(enc.final());
    if (!check(enc.ok() && encrypted == ciphertext && enc.tag() == tag, "NIST AES-256-GCM encryption"))
        return false;

    Cipher dec(QStringLiteral("aes256"), Cipher::GCM, Cipher::NoPadding, Decode, key, iv, AuthTag(tag), provider);
    auto pending = dec.update(ciphertext);
    Cipher decCopy(dec);
    if (!check(dec.ok() && pending.isEmpty(), "no unauthenticated plaintext")
        || !check(plain == dec.final() && dec.ok() && plain == decCopy.final() && decCopy.ok(), "GCM decryption clone"))
        return false;
    auto badTag = tag;
    badTag[0] ^= 1;
    Cipher bad(QStringLiteral("aes256"), Cipher::GCM, Cipher::NoPadding, Decode, key, iv, AuthTag(badTag), provider);
    if (!check(bad.update(ciphertext).isEmpty() && bad.final().isEmpty() && !bad.ok(), "bad tag fails closed"))
        return false;
    Cipher invalid(QStringLiteral("aes256"), Cipher::GCM, Cipher::NoPadding, Encode, SymmetricKey(SecureArray(15)),
                   iv, AuthTag(16), provider);
    if (!check(invalid.update(plain).isEmpty() && !invalid.ok(), "invalid key rejected"))
        return false;
    return true;
}
}

int main(int argc, char **argv)
{
    QGuiApplication app(argc, argv);
    QTimer::singleShot(0, &app, [&] {
        const bool ok = run();
        if (ok)
            qInfo() << "QCA_ANDROID_NATIVE_PASS";
        else
            qCritical() << "QCA_ANDROID_NATIVE_FAIL";
        app.exit(ok ? 0 : 1);
    });
    return app.exec();
}
