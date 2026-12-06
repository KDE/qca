// SPDX-License-Identifier: LGPL-2.1-or-later
#include <QtCrypto>
#include <QGuiApplication>
#include <QDebug>
#include <QElapsedTimer>
#include <QTimer>
#include <QtPlugin>
#include <thread>
#include <algorithm>
#include <cstring>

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
// NIST SP 800-38A CBC/CTR examples; exercise all supported key sizes,
// non-aligned updates, clone divergence and a carry into the next counter byte.
bool aesStreaming()
{
    const auto plain = hex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51");
    const InitializationVector cbcIv(hex("000102030405060708090a0b0c0d0e0f"));
    const InitializationVector ctrIv(hex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff"));
    struct Vector {
        const char *key, *cbc, *ctr, *padded;
    };
    const Vector vectors[] = {
        {"2b7e151628aed2a6abf7158809cf4f3c",
         "7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b2",
         "874d6191b620e3261bef6864990db6ce9806f66b7970fdff8617187bb9fffdff",
         "7649abac8119b246cee98e9b12e9197d34d2d260173113008c28112c77668c86"},
        {"8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b",
         "4f021db243bc633d7178183a9fa071e8b4d9ada9ad7dedf4e5e738763f69145a",
         "1abc932417521ca24f2b0459fe7e6e0b090339ec0aa6faefd5ccc2c6f4ce8e94",
         "4f021db243bc633d7178183a9fa071e87453ce286a878886c94d59ee96b8bb55"},
        {"603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
         "f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d",
         "601ec313775789a5b7a7f504bbf3d228f443e3ca4d62b59aca84e990cacaf5c5",
         "f58c4c04d6e5f1ba779eabfb5f7bfbd65a726c726afd31e4beb894033254d5cd"}
    };
    // Test inputs are public, not application secrets.
    const auto part = [](const SecureArray &data, int offset, int size) {
        return SecureArray(data.toByteArray().mid(offset, size));
    };
    const auto finish = [](Cipher &cipher, const SecureArray &data) {
        SecureArray result(cipher.update(data));
        if (cipher.ok())
            result += SecureArray(cipher.final());
        return result;
    };
    for (const auto &v : vectors) {
        const SymmetricKey key(hex(v.key));
        const auto algorithm = QStringLiteral("aes%1").arg(key.size() * 8);
        for (auto mode : {Cipher::CBC, Cipher::CTR}) {
            for (auto padding : {Cipher::NoPadding, Cipher::PKCS7}) {
                if (mode == Cipher::CTR && padding == Cipher::PKCS7)
                    continue;
                const QString feature = algorithm + QLatin1String(mode == Cipher::CTR ? "-ctr" :
                    padding == Cipher::PKCS7 ? "-cbc-pkcs7" : "-cbc");
                // AES-192 is optional on some Android devices.
                if (key.size() == 24 && !isSupported(QStringList{feature}, provider))
                    continue;
                if (!check(isSupported(QStringList{feature}, provider), "required native AES streaming mode"))
                    return false;
                const auto &iv = mode == Cipher::CTR ? ctrIv : cbcIv;
                const auto input = part(plain, 0, padding == Cipher::PKCS7 ? 17 : 32);
                const auto expected = hex(mode == Cipher::CTR ? v.ctr : padding == Cipher::PKCS7 ? v.padded : v.cbc);
                Cipher enc(algorithm, mode, padding, Encode, key, iv, provider);
                // Clone after consuming at least one complete block and a
                // partial block so both the restart point and tail matter.
                const int prefix = padding == Cipher::PKCS7 ? 17 : 21;
                SecureArray first(enc.update(part(input, 0, prefix)));
                if (!check(enc.ok() && enc.blockSize() == (mode == Cipher::CTR ? 1 : 16)
                           && first.size() == (mode == Cipher::CTR ? prefix : 16), "AES update semantics"))
                    return false;
                Cipher fork(enc);
                auto suffix = part(input, prefix, input.size() - prefix);
                SecureArray result = first + finish(enc, suffix);
                auto otherSuffix = suffix;
                if (otherSuffix.isEmpty())
                    otherSuffix = SecureArray(1, 0x5a);
                else
                    otherSuffix[0] ^= 1;
                Cipher reference(algorithm, mode, padding, Encode, key, iv, provider);
                auto otherPlain = part(input, 0, prefix) + otherSuffix;
                const auto other = first + finish(fork, otherSuffix);
                if (!check(enc.ok() && result == expected, "AES encryption known answer")
                    || !check(fork.ok() && other == finish(reference, otherPlain) && reference.ok()
                              && other != result, "independent AES encryption clone"))
                    return false;
                Cipher dec(algorithm, mode, padding, Decode, key, iv, provider);
                const int split = padding == Cipher::PKCS7 ? 16 : 21;
                SecureArray head(dec.update(part(result, 0, split)));
                Cipher copy(dec);
                auto rest = part(result, split, result.size() - split);
                if (!check(dec.ok() && (padding != Cipher::PKCS7 || head.isEmpty()), "padded CBC holds last block")
                    || !check(head + finish(dec, rest) == input && dec.ok()
                              && head + finish(copy, rest) == input && copy.ok(), "AES decryption clone"))
                    return false;
                enc.clear();
                if (!check(finish(enc, input) == expected && enc.ok(), "AES clear and reuse"))
                    return false;
                if (padding == Cipher::PKCS7) {
                    // Empty and block-aligned input still require an extra
                    // padding block. Also exercise a held full block followed
                    // by a single byte, then the rest of the ciphertext.
                    for (int n : {0, 16, 32}) {
                        const auto message = part(plain, 0, n);
                        enc.clear();
                        const auto padded = finish(enc, message);
                        if (!check(enc.ok() && padded.size() == n + 16, "CBC full padding block"))
                            return false;
                        dec.clear();
                        SecureArray restored(dec.update(part(padded, 0, 16)));
                        if (!check(dec.ok() && restored.isEmpty(), "CBC hold-back"))
                            return false;
                        if (padded.size() > 16) {
                            restored += SecureArray(dec.update(part(padded, 16, 1)));
                            if (!check(dec.ok(), "CBC held block followed by a byte"))
                                return false;
                            restored += finish(dec, part(padded, 17, padded.size() - 17));
                        } else {
                            restored += SecureArray(dec.final());
                        }
                        if (!check(dec.ok() && restored == message, "CBC full padding round trip"))
                            return false;
                    }
                    auto corrupt = result;
                    // Last plaintext byte is 15; corrupt it to zero through
                    // CBC's previous ciphertext, making invalid padding deterministic.
                    corrupt[15] ^= 15;
                    dec.clear();
                    dec.update(corrupt);
                    if (!check(dec.final().isEmpty() && !dec.ok(), "CBC rejects invalid padding"))
                        return false;
                    for (int n : {0, 31}) {
                        dec.clear();
                        dec.update(part(result, 0, n));
                        if (!check(dec.final().isEmpty() && !dec.ok(), "CBC rejects empty/truncated padded ciphertext"))
                            return false;
                    }
                } else if (mode == Cipher::CBC) {
                    enc.clear();
                    enc.update(part(input, 0, 15));
                    if (!check(enc.final().isEmpty() && !enc.ok(), "CBC rejects incomplete unpadded block"))
                        return false;
                }
                enc.setup(Encode, SymmetricKey(SecureArray(key.size() - 1)), iv);
                if (!check(enc.update(input).isEmpty() && !enc.ok(), "AES rejects invalid key"))
                    return false;
                enc.setup(Encode, key, InitializationVector(SecureArray(15)));
                if (!check(enc.update(input).isEmpty() && !enc.ok() && enc.final().isEmpty() && !enc.ok(),
                           "AES rejects invalid IV"))
                    return false;
            }
        }
    }
    // Measure the bounded JNI bulk path and the short-update path, and check
    // that outputs are identical across chunk boundaries. Timing is diagnostic
    // rather than a flaky pass/fail threshold on an emulator.
    const SymmetricKey key(hex(vectors[2].key));
    const SecureArray bulk(1024 * 1024 + 13, 0x5a);
    for (auto mode : {Cipher::CBC, Cipher::CTR}) {
        const auto pad = mode == Cipher::CBC ? Cipher::PKCS7 : Cipher::NoPadding;
        const auto &iv = mode == Cipher::CBC ? cbcIv : ctrIv;
        Cipher whole(QStringLiteral("aes256"), mode, pad, Encode, key, iv, provider);
        QElapsedTimer timer;
        timer.start();
        const auto expected = finish(whole, bulk);
        const auto elapsed = timer.nsecsElapsed();
        if (!check(whole.ok() && expected.size() >= bulk.size(), "large AES update"))
            return false;
        Cipher split(QStringLiteral("aes256"), mode, pad, Encode, key, iv, provider);
        SecureArray output;
        if (!output.resize(expected.size()) || output.size() != expected.size())
            return false;
        int used = 0;
        timer.restart();
        for (int offset = 0; offset < bulk.size();) {
            const int count = std::min(37, bulk.size() - offset);
            // Use a fixed-size public input instead of copying the bulk
            // array on every short update.
            const auto block = split.update(SecureArray(count, 0x5a));
            if (!split.ok() || block.size() > output.size() - used)
                return false;
            if (block.size())
                std::memcpy(output.data() + used, block.constData(), block.size());
            used += block.size();
            offset += count;
        }
        auto last = split.final();
        if (!split.ok() || last.size() != output.size() - used)
            return false;
        if (last.size())
            std::memcpy(output.data() + used, last.constData(), last.size());
        const auto shortElapsed = timer.nsecsElapsed();
        if (!check(output == expected, "AES bulk and short updates agree"))
            return false;
        qInfo() << "QCA_ANDROID_NATIVE_AES_NS:" << (mode == Cipher::CBC ? "CBC" : "CTR")
                << "bulk:" << elapsed << "37-byte updates:" << shortElapsed << "bytes:" << bulk.size();
    }
    return true;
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
    return aesStreaming();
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
