/*
 * Copyright (C) 2003-2007  Justin Karneges <justin@affinix.com>
 * Copyright (C) 2004,2005,2007  Brad Hards <bradh@frogmouth.net>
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
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA
 * 02110-1301  USA
 *
 */

#include "qca_basic.h"

#include "qcaprovider.h"

#include <QMutexLocker>
#include <QtGlobal>
#include <climits>
#include <limits>

namespace QCA {

// from qca_core.cpp
QMutex            *global_random_mutex();
Random            *global_random();
Provider::Context *getContext(const QString &type, Provider *p);

// from qca_publickey.cpp
ProviderList allProviders();
Provider    *providerForName(const QString &name);

static void mergeList(QStringList *a, const QStringList &b)
{
    foreach (const QString &s, b) {
        if (!a->contains(s))
            a->append(s);
    }
}

static QStringList get_hash_types(Provider *p)
{
    QStringList  out;
    InfoContext *c = static_cast<InfoContext *>(getContext(QStringLiteral("info"), p));
    if (!c)
        return out;
    out = c->supportedHashTypes();
    delete c;
    return out;
}

static QStringList get_cipher_types(Provider *p)
{
    QStringList  out;
    InfoContext *c = static_cast<InfoContext *>(getContext(QStringLiteral("info"), p));
    if (!c)
        return out;
    out = c->supportedCipherTypes();
    delete c;
    return out;
}

static QStringList get_mac_types(Provider *p)
{
    QStringList  out;
    InfoContext *c = static_cast<InfoContext *>(getContext(QStringLiteral("info"), p));
    if (!c)
        return out;
    out = c->supportedMACTypes();
    delete c;
    return out;
}

static QStringList get_types(QStringList (*get_func)(Provider *p), const QString &provider)
{
    QStringList out;
    if (!provider.isEmpty()) {
        Provider *p = providerForName(provider);
        if (p)
            out = get_func(p);
    } else {
        const ProviderList pl = allProviders();
        foreach (Provider *p, pl)
            mergeList(&out, get_func(p));
    }
    return out;
}

static QStringList supportedHashTypes(const QString &provider)
{
    return get_types(get_hash_types, provider);
}

static QStringList supportedCipherTypes(const QString &provider)
{
    return get_types(get_cipher_types, provider);
}

static QStringList supportedMACTypes(const QString &provider)
{
    return get_types(get_mac_types, provider);
}

//----------------------------------------------------------------------------
// Random
//----------------------------------------------------------------------------
Random::Random(const QString &provider)
{
    if (global_random_mutex())
        change(QStringLiteral("random"), provider);
}

Random::Random(const Random &from)
    : Algorithm(from)
{
}

Random::~Random()
{
}

Random &Random::operator=(const Random &from)
{
    Algorithm::operator=(from);
    return *this;
}

uchar Random::nextByte()
{
    uchar out = 0;
    (void)tryNextByte(out);
    return out;
}

SecureArray Random::nextBytes(int size)
{
    SecureArray out;
    (void)tryNextBytes(size, out);
    return out;
}

bool Random::tryNextByte(uchar &out)
{
    SecureArray bytes;
    if (!tryNextBytes(1, bytes)) {
        out = 0;
        return false;
    }
    out = static_cast<uchar>(bytes[0]);
    return true;
}

bool Random::tryNextBytes(int size, SecureArray &out)
{
    out.clear();
    if (size <= 0)
        return size == 0;
    auto *ctx = static_cast<RandomContext *>(context());
    if (!ctx)
        return false;
    auto bytes = ctx->nextBytes(size);
    if (bytes.size() != size)
        return false;
    out = bytes;
    return true;
}

uchar Random::randomChar()
{
    uchar out = 0;
    (void)tryRandomChar(out);
    return out;
}

int Random::randomInt()
{
    int out = 0;
    (void)tryRandomInt(out);
    return out;
}

SecureArray Random::randomArray(int size)
{
    SecureArray out;
    (void)tryRandomArray(size, out);
    return out;
}

bool Random::tryRandomChar(uchar &out)
{
    SecureArray bytes;
    if (!tryRandomArray(1, bytes)) {
        out = 0;
        return false;
    }
    out = static_cast<uchar>(bytes[0]);
    return true;
}

bool Random::tryRandomInt(int &out)
{
    SecureArray bytes;
    if (!tryRandomArray(sizeof(out), bytes)) {
        out = 0;
        return false;
    }
    memcpy(&out, bytes.constData(), sizeof(out));
    return true;
}

bool Random::tryRandomArray(int size, SecureArray &out)
{
    out.clear();
    if (size <= 0)
        return size == 0;
    auto *mutex = global_random_mutex();
    if (!mutex)
        return false;
    QMutexLocker locker(mutex);
    return global_random()->tryNextBytes(size, out);
}

//----------------------------------------------------------------------------
// Hash
//----------------------------------------------------------------------------
Hash::Hash(const QString &type, const QString &provider)
    : Algorithm(type, provider)
{
}

Hash::Hash(const Hash &from)
    : Algorithm(from)
    , BufferedComputation(from)
{
}

Hash::~Hash()
{
}

Hash &Hash::operator=(const Hash &from)
{
    Algorithm::operator=(from);
    return *this;
}

QStringList Hash::supportedTypes(const QString &provider)
{
    return supportedHashTypes(provider);
}

QString Hash::type() const
{
    // algorithm type is the same as the hash type
    return Algorithm::type();
}

void Hash::clear()
{
    if (auto *ctx = static_cast<HashContext *>(context()))
        ctx->clear();
}

void Hash::update(const MemoryRegion &a)
{
    if (auto *ctx = static_cast<HashContext *>(context()))
        ctx->update(a);
}

void Hash::update(const QByteArray &a)
{
    update(MemoryRegion(a));
}

#if QT_VERSION >= QT_VERSION_CHECK(6, 0, 0)
void Hash::update(QByteArrayView a)
{
    while (a.size() > INT_MAX) {
        update(a.data(), INT_MAX);
        a = a.sliced(INT_MAX);
    }
    update(a.data(), static_cast<int>(a.size()));
}
#endif

void Hash::update(const char *data, int len)
{
    if (len < 0) {
        const auto length = qstrlen(data);
        Q_ASSERT_X(length <= static_cast<size_t>(INT_MAX),
                   "QCA::Hash::update",
                   "Null-terminated input must not exceed INT_MAX bytes");
        len = static_cast<int>(length);
    }
    if (len == 0)
        return;

    update(MemoryRegion(QByteArray::fromRawData(data, len)));
}

// Reworked from KMD5, from KDE's kdelibs
void Hash::update(QIODevice *file)
{
    char buffer[1024];
    int  len;

    while ((len = file->read(reinterpret_cast<char *>(buffer), sizeof(buffer))) > 0)
        update(buffer, len);
}

MemoryRegion Hash::final()
{
    auto *ctx = static_cast<HashContext *>(context());
    return ctx ? ctx->final() : MemoryRegion();
}

MemoryRegion Hash::hash(const MemoryRegion &a)
{
    return process(a);
}

QString Hash::hashToString(const MemoryRegion &a)
{
    return arrayToHex(hash(a).toByteArray());
}

//----------------------------------------------------------------------------
// Cipher
//----------------------------------------------------------------------------
class Cipher::Private
{
public:
    QString              type;
    Cipher::Mode         mode;
    Cipher::Padding      pad;
    Direction            dir;
    SymmetricKey         key;
    InitializationVector iv;
    AuthTag              tag;

    bool configured = false;
    bool ok         = false;
    bool done       = true;
};

Cipher::Cipher(const QString              &type,
               Mode                        mode,
               Padding                     pad,
               Direction                   dir,
               const SymmetricKey         &key,
               const InitializationVector &iv,
               const QString              &provider)
    : Algorithm(withAlgorithms(type, mode, pad), provider)
{
    d       = new Private;
    d->type = type;
    d->mode = mode;
    d->pad  = pad;
    d->dir  = dir;
    if (!key.isEmpty())
        setup(dir, key, iv);
}

Cipher::Cipher(const QString              &type,
               Cipher::Mode                mode,
               Cipher::Padding             pad,
               Direction                   dir,
               const SymmetricKey         &key,
               const InitializationVector &iv,
               const AuthTag              &tag,
               const QString              &provider)
    : Algorithm(withAlgorithms(type, mode, pad), provider)
{
    d       = new Private;
    d->type = type;
    d->mode = mode;
    d->pad  = pad;
    d->dir  = dir;
    d->tag  = tag;
    if (!key.isEmpty())
        setup(dir, key, iv, tag);
}

Cipher::Cipher(const Cipher &from)
    : Algorithm(from)
    , Filter(from)
{
    d = new Private(*from.d);
}

Cipher::~Cipher()
{
    delete d;
}

Cipher &Cipher::operator=(const Cipher &from)
{
    Algorithm::operator=(from);
    *d = *from.d;
    return *this;
}

QStringList Cipher::supportedTypes(const QString &provider)
{
    return supportedCipherTypes(provider);
}

QString Cipher::type() const
{
    return d->type;
}

Cipher::Mode Cipher::mode() const
{
    return d->mode;
}

Cipher::Padding Cipher::padding() const
{
    return d->pad;
}

Direction Cipher::direction() const
{
    return d->dir;
}

KeyLength Cipher::keyLength() const
{
    const auto *ctx = static_cast<const CipherContext *>(context());
    return ctx ? ctx->keyLength() : KeyLength(1, 0, 1);
}

bool Cipher::validKeyLength(int n) const
{
    const KeyLength len = keyLength();
    return len.multiple() > 0 && n >= len.minimum() && n <= len.maximum() && n % len.multiple() == 0;
}

int Cipher::blockSize() const
{
    const auto *ctx = static_cast<const CipherContext *>(context());
    return ctx ? ctx->blockSize() : 0;
}

AuthTag Cipher::tag() const
{
    const auto *ctx = static_cast<const CipherContext *>(context());
    return d->ok && ctx ? ctx->tag() : AuthTag();
}

void Cipher::clear()
{
    auto *ctx = static_cast<CipherContext *>(context());
    d->ok     = ctx && d->configured;
    d->done   = !d->ok;
    if (d->ok)
        ctx->setup(d->dir, d->key, d->iv, d->tag);
}

MemoryRegion Cipher::update(const MemoryRegion &a)
{
    SecureArray out;
    if (d->done || !d->ok)
        return out;
    auto *ctx = static_cast<CipherContext *>(context());
    d->ok = ctx && ctx->update(a, &out);
    if (!d->ok)
        out.clear();
    return out;
}

MemoryRegion Cipher::final()
{
    SecureArray out;
    if (d->done || !d->ok)
        return out;
    d->done = true;
    auto *ctx = static_cast<CipherContext *>(context());
    d->ok = ctx && ctx->final(&out);
    if (!d->ok)
        out.clear();
    return out;
}

bool Cipher::ok() const
{
    return d->ok;
}

void Cipher::setup(Direction dir, const SymmetricKey &key, const InitializationVector &iv)
{
    setup(dir, key, iv, AuthTag());
}

void Cipher::setup(Direction dir, const SymmetricKey &key, const InitializationVector &iv, const AuthTag &tag)
{
    d->dir        = dir;
    d->key        = key;
    d->iv         = iv;
    d->tag        = tag;
    d->configured = true;
    clear();
}

QString Cipher::withAlgorithms(const QString &cipherType, Mode modeType, Padding paddingType)
{
    QString mode;
    switch (modeType) {
    case CBC:
        mode = QStringLiteral("cbc");
        break;
    case CFB:
        mode = QStringLiteral("cfb");
        break;
    case OFB:
        mode = QStringLiteral("ofb");
        break;
    case ECB:
        mode = QStringLiteral("ecb");
        break;
    case CTR:
        mode = QStringLiteral("ctr");
        break;
    case GCM:
        mode = QStringLiteral("gcm");
        break;
    case CCM:
        mode = QStringLiteral("ccm");
        break;
    default:
        Q_ASSERT(0);
    }

    // do the default
    if (paddingType == DefaultPadding) {
        // logic from Botan
        if (modeType == CBC)
            paddingType = PKCS7;
        else
            paddingType = NoPadding;
    }

    QString pad;
    if (paddingType == NoPadding)
        pad = QLatin1String("");
    else
        pad = QStringLiteral("pkcs7");

    QString result = cipherType + QLatin1Char('-') + mode;
    if (!pad.isEmpty())
        result += QStringLiteral("-") + pad;

    return result;
}

//----------------------------------------------------------------------------
// MessageAuthenticationCode
//----------------------------------------------------------------------------
class MessageAuthenticationCode::Private
{
public:
    SymmetricKey key;

    bool         done;
    MemoryRegion buf;
};

MessageAuthenticationCode::MessageAuthenticationCode(const QString      &type,
                                                     const SymmetricKey &key,
                                                     const QString      &provider)
    : Algorithm(type, provider)
{
    d = new Private;
    setup(key);
}

MessageAuthenticationCode::MessageAuthenticationCode(const MessageAuthenticationCode &from)
    : Algorithm(from)
    , BufferedComputation(from)
{
    d = new Private(*from.d);
}

MessageAuthenticationCode::~MessageAuthenticationCode()
{
    delete d;
}

MessageAuthenticationCode &MessageAuthenticationCode::operator=(const MessageAuthenticationCode &from)
{
    Algorithm::operator=(from);
    *d = *from.d;
    return *this;
}

QStringList MessageAuthenticationCode::supportedTypes(const QString &provider)
{
    return supportedMACTypes(provider);
}

QString MessageAuthenticationCode::type() const
{
    // algorithm type is the same as the mac type
    return Algorithm::type();
}

KeyLength MessageAuthenticationCode::keyLength() const
{
    const auto *ctx = static_cast<const MACContext *>(context());
    return ctx ? ctx->keyLength() : KeyLength(1, 0, 1);
}

bool MessageAuthenticationCode::validKeyLength(int n) const
{
    const KeyLength len = keyLength();
    return len.multiple() > 0 && n >= len.minimum() && n <= len.maximum() && n % len.multiple() == 0;
}

void MessageAuthenticationCode::clear()
{
    d->done = false;
    d->buf = MemoryRegion();
    if (auto *ctx = static_cast<MACContext *>(context()))
        ctx->setup(d->key);
}

void MessageAuthenticationCode::update(const MemoryRegion &a)
{
    if (d->done)
        return;
    if (auto *ctx = static_cast<MACContext *>(context()))
        ctx->update(a);
}

MemoryRegion MessageAuthenticationCode::final()
{
    if (!d->done) {
        d->done = true;
        if (auto *ctx = static_cast<MACContext *>(context()))
            ctx->final(&d->buf);
    }
    return d->buf;
}

void MessageAuthenticationCode::setup(const SymmetricKey &key)
{
    d->key = key;
    clear();
}

//----------------------------------------------------------------------------
// Key Derivation Function
//----------------------------------------------------------------------------
KeyDerivationFunction::KeyDerivationFunction(const QString &type, const QString &provider)
    : Algorithm(type, provider)
{
}

KeyDerivationFunction::KeyDerivationFunction(const KeyDerivationFunction &from)
    : Algorithm(from)
{
}

KeyDerivationFunction::~KeyDerivationFunction()
{
}

KeyDerivationFunction &KeyDerivationFunction::operator=(const KeyDerivationFunction &from)
{
    Algorithm::operator=(from);
    return *this;
}

SymmetricKey KeyDerivationFunction::makeKey(const SecureArray          &secret,
                                            const InitializationVector &salt,
                                            unsigned int                keyLength,
                                            unsigned int                iterationCount)
{
    auto *ctx = static_cast<KDFContext *>(context());
    return ctx ? ctx->makeKey(secret, salt, keyLength, iterationCount) : SymmetricKey();
}

SymmetricKey KeyDerivationFunction::makeKey(const SecureArray          &secret,
                                            const InitializationVector &salt,
                                            unsigned int                keyLength,
                                            int                         msecInterval,
                                            unsigned int               *iterationCount)
{
    auto *ctx = static_cast<KDFContext *>(context());
    if (!ctx) {
        if (iterationCount)
            *iterationCount = 0;
        return {};
    }
    return ctx->makeKey(secret, salt, keyLength, msecInterval, iterationCount);
}

QString KeyDerivationFunction::withAlgorithm(const QString &kdfType, const QString &algType)
{
    return (kdfType + QLatin1Char('(') + algType + QLatin1Char(')'));
}

//----------------------------------------------------------------------------
// HKDF
//----------------------------------------------------------------------------
HKDF::HKDF(const QString &algorithm, const QString &provider)
    : Algorithm(QStringLiteral("hkdf(") + algorithm + QLatin1Char(')'), provider)
{
}

HKDF::HKDF(const HKDF &from)
    : Algorithm(from)
{
}

HKDF::~HKDF()
{
}

HKDF &HKDF::operator=(const HKDF &from)
{
    Algorithm::operator=(from);
    return *this;
}

SymmetricKey HKDF::makeKey(const SecureArray          &secret,
                           const InitializationVector &salt,
                           const InitializationVector &info,
                           unsigned int                keyLength)
{
    auto *ctx = static_cast<HKDFContext *>(context());
    return ctx ? ctx->makeKey(secret, salt, info, keyLength) : SymmetricKey();
}

//----------------------------------------------------------------------------
// Argon2id
//----------------------------------------------------------------------------
Argon2id::Argon2id(const QString &provider)
    : Algorithm(provider.isEmpty() || isSupported("argon2id", provider) ? QStringLiteral("argon2id") : QString(),
                provider)
{
    if (!provider.isEmpty() && this->provider() && this->provider()->name() != provider)
        change(nullptr);
}

bool Argon2idContext::validParameters(const InitializationVector &salt,
                                     unsigned int keyLength,
                                     unsigned int memoryKiB,
                                     unsigned int passes,
                                     unsigned int lanes)
{
    return salt.size() >= 8 && keyLength >= 4 && keyLength <= unsigned(INT_MAX)
        && passes && lanes && lanes <= 0x00ffffffu && memoryKiB >= 8u * lanes
        && quint64(memoryKiB) * 1024 <= std::numeric_limits<size_t>::max();
}

SymmetricKey Argon2id::makeKey(const SecureArray          &password,
                              const InitializationVector &salt,
                              unsigned int                keyLength,
                              unsigned int                memoryKiB,
                              unsigned int                passes,
                              unsigned int                lanes)
{
    if (!Argon2idContext::validParameters(salt, keyLength, memoryKiB, passes, lanes))
        return {};
    auto *ctx = qobject_cast<Argon2idContext *>(context());
    if (!ctx)
        return {};
    auto key = ctx->makeKey(password, salt, keyLength, memoryKiB, passes, lanes);
    return key.size() == int(keyLength) ? key : SymmetricKey();
}

}
