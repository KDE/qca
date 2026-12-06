/*
 * Copyright (C) 2004-2007  Justin Karneges <justin@affinix.com>
 * Copyright (C) 2004-2006  Brad Hards <bradh@frogmouth.net>
 * Copyright (C) 2013-2016  Ivan Romanov <drizt@land.ru>
 * Copyright (C) 2017       Fabian Vogt <fabian@ritter-vogt.de>
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301, USA
 *
 */

#include "pkeycontext.h"

#include "dhkey.h"
#include "dsakey.h"
#include "ed25519key.h"
#include "rsakey.h"
#include "utils.h"

#include <openssl/err.h>
#include <openssl/pkcs12.h>
#include <openssl/buffer.h>
#include <openssl/crypto.h>

#include <cstring>
#include <limits>

namespace opensslQCAPlugin {

namespace {

using BioPtr = std::unique_ptr<BIO, decltype(&BIO_free)>;
using Pkcs8Ptr = std::unique_ptr<PKCS8_PRIV_KEY_INFO, decltype(&PKCS8_PRIV_KEY_INFO_free)>;
using X509SigPtr = std::unique_ptr<X509_SIG, decltype(&X509_SIG_free)>;

// A read-only memory BIO borrows the input for the duration of the call.
BioPtr inputBio(const char *data, qint64 size)
{
    return BioPtr(size > 0 && size <= std::numeric_limits<int>::max()
                      ? BIO_new_mem_buf(data, int(size)) : nullptr, BIO_free);
}

struct PrivateBioDeleter
{
    void operator()(BIO *bio) const
    {
        if (bio) {
            BUF_MEM *buffer = nullptr;
            BIO_get_mem_ptr(bio, &buffer);
            if (buffer && buffer->data)
                OPENSSL_cleanse(buffer->data, buffer->max);
            BIO_free(bio);
        }
    }
};

using PrivateBioPtr = std::unique_ptr<BIO, PrivateBioDeleter>;

EVP_PKEY *readPrivateDER(BIO *bio, const SecureArray &passphrase)
{
    // Accept both unencrypted PrivateKeyInfo and encrypted PKCS#8, as before.
    Pkcs8Ptr info(d2i_PKCS8_PRIV_KEY_INFO_bio(bio, nullptr), PKCS8_PRIV_KEY_INFO_free);
    if (!info) {
        if (BIO_reset(bio) != 1)
            return nullptr;
        X509SigPtr encrypted(d2i_PKCS8_bio(bio, nullptr), X509_SIG_free);
        if (!encrypted)
            return nullptr;

        SecureArray password(PEM_BUFSIZE);
        const int length = passphrase.isEmpty()
            ? passphrase_cb(password.data(), password.size(), 0, nullptr)
            : PEM_def_callback(password.data(), password.size(), 0,
                               const_cast<char *>(passphrase.constData()));
        if (length <= 0)
            return nullptr;
        info.reset(PKCS8_decrypt(encrypted.get(), password.constData(), length));
    }
    return info ? EVP_PKCS82PKEY(info.get()) : nullptr;
}

const EVP_CIPHER *pbeCipher(PBEAlgorithm pbe)
{
    switch (pbe) {
    case PBES2_TripleDES_SHA1: return EVP_des_ede3_cbc();
    case PBES2_DES_SHA1:
#ifdef OPENSSL_IS_BORINGSSL
        return nullptr;
#else
        return EVP_des_cbc();
#endif
    default: return nullptr;
    }
}

} // namespace

MyPKeyContext::MyPKeyContext(Provider *p)
    : PKeyContext(p)
{
}

MyPKeyContext::~MyPKeyContext() = default;

Provider::Context *MyPKeyContext::clone() const
{
    auto c = std::make_unique<MyPKeyContext>(provider());
    if (k)
        c->setKey(static_cast<PKeyBase *>(k->clone()));
    return c.release();
}

QList<PKey::Type> MyPKeyContext::supportedTypes() const
{
    QList<PKey::Type> list;
    list += PKey::RSA;
#ifndef OPENSSL_IS_BORINGSSL
    list += PKey::DSA;
#endif
    list += PKey::DH;
#ifdef EVP_PKEY_ED25519
    list += PKey::Ed25519;
#endif
    return list;
}

QList<PKey::Type> MyPKeyContext::supportedIOTypes() const
{
    QList<PKey::Type> list;
    list += PKey::RSA;
#ifndef OPENSSL_IS_BORINGSSL
    list += PKey::DSA;
#endif
#ifdef EVP_PKEY_ED25519
    list += PKey::Ed25519;
#endif
    return list;
}

QList<PBEAlgorithm> MyPKeyContext::supportedPBEAlgorithms() const
{
    QList<PBEAlgorithm> list;
#ifndef OPENSSL_IS_BORINGSSL
    list += PBES2_DES_SHA1;
#endif
    list += PBES2_TripleDES_SHA1;
    return list;
}

PKeyBase *MyPKeyContext::key()
{
    return k.get();
}

const PKeyBase *MyPKeyContext::key() const
{
    return k.get();
}

void MyPKeyContext::setKey(PKeyBase *key)
{
    if (key != k.get())
        k.reset(key);
}

bool MyPKeyContext::importKey(const PKeyBase *key)
{
    Q_UNUSED(key);
    return false;
}

EVP_PKEY *MyPKeyContext::get_pkey() const
{
    if (!k)
        return nullptr;
    PKey::Type t = k->type();
    if (t == PKey::RSA)
        return static_cast<RSAKey *>(k.get())->pkey();
#ifndef OPENSSL_IS_BORINGSSL
    else if (t == PKey::DSA)
        return static_cast<DSAKey *>(k.get())->pkey();
#endif
#ifdef EVP_PKEY_ED25519
    else if (t == PKey::Ed25519)
        return static_cast<Ed25519Key *>(k.get())->pkey();
#endif
    else if (t == PKey::DH)
        return static_cast<DHKey *>(k.get())->pkey();
    return nullptr;
}

PKeyBase *MyPKeyContext::pkeyToBase(EVP_PKEY *pkey, bool sec) const
{
    PkeyPtr owned(pkey);
    if (!owned)
        return nullptr;
    const int type = EVP_PKEY_type(EVP_PKEY_id(owned.get()));
    if (type == EVP_PKEY_RSA)
        return new RSAKey(provider(), owned.release(), sec);
#ifndef OPENSSL_IS_BORINGSSL
    if (type == EVP_PKEY_DSA)
        return new DSAKey(provider(), owned.release(), sec);
#endif
    if (type == EVP_PKEY_DH)
        return new DHKey(provider(), owned.release(), sec);
#ifdef EVP_PKEY_ED25519
    if (type == EVP_PKEY_ED25519)
        return new Ed25519Key(provider(), owned.release(), sec);
#endif
    return nullptr;
}

EVP_PKEY *MyPKeyContext::exportableKey() const
{
    EVP_PKEY *pkey = get_pkey();
    // Preserve the provider's existing DH serialization policy.
    return pkey && EVP_PKEY_type(EVP_PKEY_id(pkey)) != EVP_PKEY_DH ? pkey : nullptr;
}

QByteArray MyPKeyContext::serializePublic(bool pem) const
{
    EVP_PKEY *pkey = exportableKey();
    if (!pkey)
        return {};

    BioPtr bio(BIO_new(BIO_s_mem()), BIO_free);
    if (!bio || (pem ? PEM_write_bio_PUBKEY(bio.get(), pkey)
                     : i2d_PUBKEY_bio(bio.get(), pkey)) != 1)
        return {};
    char *data = nullptr;
    const auto size = BIO_get_mem_data(bio.get(), &data);
    if (size <= 0 || size > std::numeric_limits<int>::max() || !data)
        return {};
    return QByteArray(data, int(size));
}

SecureArray MyPKeyContext::serializePrivate(bool pem, const SecureArray &passphrase, PBEAlgorithm pbe) const
{
    EVP_PKEY *pkey = exportableKey();
    const EVP_CIPHER *cipher = passphrase.isEmpty() ? nullptr : pbeCipher(pbe);
    if (!pkey || (!passphrase.isEmpty() && !cipher))
        return {};

    PrivateBioPtr bio(BIO_new(BIO_s_mem()));
    if (!bio)
        return {};
    // Preserve the existing OpenSSL default password callback semantics.
    void *password = passphrase.isEmpty() ? nullptr : const_cast<char *>(passphrase.constData());
    const int written = pem
        ? PEM_write_bio_PKCS8PrivateKey(bio.get(), pkey, cipher, nullptr, 0, nullptr, password)
        : i2d_PKCS8PrivateKey_bio(bio.get(), pkey, cipher, nullptr, 0, nullptr, password);
    if (written != 1)
        return {};

    char *data = nullptr;
    const auto size = BIO_get_mem_data(bio.get(), &data);
    if (size <= 0 || size > std::numeric_limits<int>::max() || !data)
        return {};
    SecureArray result(int(size), char(0));
    std::memcpy(result.data(), data, size_t(size));
    return result;
}

ConvertResult MyPKeyContext::deserialize(const char *data, qint64 size, bool pem, bool secret,
                                         const SecureArray &passphrase)
{
    k.reset();
    auto bio = inputBio(data, size);
    if (!bio)
        return ErrorDecode;

    EVP_PKEY *pkey = nullptr;
    if (!secret) {
        pkey = pem ? PEM_read_bio_PUBKEY(bio.get(), nullptr, passphrase_cb, nullptr)
                   : d2i_PUBKEY_bio(bio.get(), nullptr);
    } else if (pem) {
        pkey = passphrase.isEmpty()
            ? PEM_read_bio_PrivateKey(bio.get(), nullptr, passphrase_cb, nullptr)
            : PEM_read_bio_PrivateKey(bio.get(), nullptr, nullptr, const_cast<char *>(passphrase.constData()));
    } else {
        pkey = readPrivateDER(bio.get(), passphrase);
    }
    k.reset(pkeyToBase(pkey, secret));
    return k ? ConvertGood : ErrorDecode;
}

QByteArray MyPKeyContext::publicToDER() const
{
    return serializePublic(false);
}

QString MyPKeyContext::publicToPEM() const
{
    return QString::fromLatin1(serializePublic(true));
}

ConvertResult MyPKeyContext::publicFromDER(const QByteArray &in)
{
    return deserialize(in.constData(), in.size(), false, false);
}

ConvertResult MyPKeyContext::publicFromPEM(const QString &s)
{
    const auto in = s.toLatin1();
    return deserialize(in.constData(), in.size(), true, false);
}

SecureArray MyPKeyContext::privateToDER(const SecureArray &passphrase, PBEAlgorithm pbe) const
{
    return serializePrivate(false, passphrase, pbe);
}

QString MyPKeyContext::privateToPEM(const SecureArray &passphrase, PBEAlgorithm pbe) const
{
    const auto bytes = serializePrivate(true, passphrase, pbe);
    return QString::fromLatin1(bytes.constData(), bytes.size());
}

ConvertResult MyPKeyContext::privateFromDER(const SecureArray &in, const SecureArray &passphrase)
{
    return deserialize(in.constData(), in.size(), false, true, passphrase);
}

ConvertResult MyPKeyContext::privateFromPEM(const QString &s, const SecureArray &passphrase)
{
    auto in = s.toLatin1();
    const auto result = deserialize(in.constData(), in.size(), true, true, passphrase);
    OPENSSL_cleanse(in.data(), size_t(in.size()));
    return result;
}

} // namespace opensslQCAPlugin
