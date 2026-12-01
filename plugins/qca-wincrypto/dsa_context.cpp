// SPDX-License-Identifier: LGPL-2.1-or-later
#include "dsa.h"
#include "native_keys.h"
#include "../modp_groups.h"

#include <QMetaObject>
#include <cstring>
#include <thread>

using namespace QCA;

namespace wincryptoQCAPlugin {
namespace {
constexpr int KeyBytes = 128;
constexpr int ScalarBytes = 20;

BigInteger fromHex(const char *hex)
{
    const auto data = QByteArray::fromHex(hex);
    SecureArray positive(data.size() + 1, 0);
    std::memcpy(positive.data() + 1, data.constData(), size_t(data.size()));
    return BigInteger(positive);
}

DLGroup jceGroup()
{
    const DLGroup group(
        fromHex("FD7F53811D75122952DF4A9C2EECE4E7F611B7523CEF4400C31E3F80B6512669455D402251FB593D8D58FABFC5F5BA30F6CB9B556CD7813B801D346FF26660B76B9950A5A49F9FE8047B1022C24FBBA9D7FEB7C61BF83B57E7C6A8A6150F04FB83F6D3C51EC3023554135A169132F675F3AE2B61D72AEFF22203199DD14801C7"),
        fromHex("9760508F15230BCCB292B982A2EB840BF0581CF5"),
        fromHex("F7E1A085D69B3DDECBBCAB5C36B857B97994AFBBFA3AEA82F9574C0B3D0782675159578EBAD4594FE67107108180B449167123E84C281613B7CF09328CC8A6E13C167A8B547C8D28E0A3AE1E2BB3A675916EA37F0BFA213562F1FB627A01243BCCA4F1BEA8519089A883DFE15AE59F06928B665E807B552564014C3BFECF492A"));
    return group;
}

bool sameGroup(const DLGroup &a, const DLGroup &b)
{
    return !a.isNull() && !b.isNull() && a.p() == b.p() && a.q() == b.q() && a.g() == b.g();
}

BigInteger positiveInteger(const char *data, int size)
{
    SecureArray value(size + 1, 0);
    std::memcpy(value.data() + 1, data, size_t(size));
    return BigInteger(value);
}

bool writeUnsigned(const BigInteger &value, char *out, int size)
{
    if (value <= BigInteger(0))
        return false;
    const auto bytes = value.toArray();
    int offset = 0;
    while (offset + 1 < bytes.size() && bytes[offset] == 0)
        ++offset;
    const int length = bytes.size() - offset;
    if (length > size)
        return false;
    std::memset(out, 0, size_t(size));
    std::memcpy(out + size - length, bytes.constData() + offset, size_t(length));
    return true;
}

template<typename Header> void setSeed(Header &header, const DLGroup &domain)
{
    // CNG accepts all-ones seed/counter when the original generation
    // metadata is unavailable (the component API does not provide it).
    std::memset(header.Count, 0xff, sizeof(header.Count));
    std::memset(header.Seed, 0xff, sizeof(header.Seed));
    if (sameGroup(domain, jceGroup())) {
        const auto seed = QByteArray::fromHex("8D5155894229D5E689EE01E6018A237E2CAE64CD");
        std::memset(header.Count, 0, sizeof(header.Count));
        header.Count[3] = 92;
        std::memcpy(header.Seed, seed.constData(), sizeof(header.Seed));
    }
}

bool writeDomain(const DLGroup &domain, UCHAR *q, char *p, char *g)
{
    if (domain.isNull() || domain.g() <= BigInteger(1) || domain.g() >= domain.p())
        return false;
    if (!writeUnsigned(domain.q(), reinterpret_cast<char *>(q), ScalarBytes)
        || !writeUnsigned(domain.p(), p, KeyBytes) || !writeUnsigned(domain.g(), g, KeyBytes))
        return false;
    // Only the 1024/160-bit DSA variant is implemented.
    return (uchar(p[0]) & 0x80) && (q[0] & 0x80);
}

QByteArray parameters(const DLGroup &domain)
{
    BCRYPT_DSA_PARAMETER_HEADER header {};
    header.cbLength = sizeof(header) + 2 * KeyBytes;
    header.dwMagic = BCRYPT_DSA_PARAMETERS_MAGIC;
    header.cbKeyLength = KeyBytes;
    QByteArray blob(int(header.cbLength), 0);
    if (!writeDomain(domain, header.q, blob.data() + sizeof(header), blob.data() + sizeof(header) + KeyBytes))
        return {};
    setSeed(header, domain);
    std::memcpy(blob.data(), &header, sizeof(header));
    return blob;
}

std::unique_ptr<DsaKey> importComponents(const DLGroup &domain, const BigInteger &y, const BigInteger *x)
{
    if (domain.isNull() || y <= BigInteger(1) || y >= domain.p()
        || (x && (*x <= BigInteger(0) || *x >= domain.q())))
        return {};
    BCRYPT_DSA_KEY_BLOB header {};
    header.dwMagic = x ? BCRYPT_DSA_PRIVATE_MAGIC : BCRYPT_DSA_PUBLIC_MAGIC;
    header.cbKey = KeyBytes;
    SecureArray blob(int(sizeof(header)) + 3 * KeyBytes + (x ? ScalarBytes : 0));
    auto *data = blob.data() + sizeof(header);
    if (!writeDomain(domain, header.q, data, data + KeyBytes)
        || !writeUnsigned(y, data + 2 * KeyBytes, KeyBytes)
        || (x && !writeUnsigned(*x, data + 3 * KeyBytes, ScalarBytes)))
        return {};
    setSeed(header, domain);
    std::memcpy(blob.data(), &header, sizeof(header));
    auto key = DsaKey::importBlob(blob, x != nullptr);
    // A private import must actually correspond to the supplied public key.
    // Validate through CNG rather than performing private modular arithmetic
    // in a generic big-integer implementation.
    if (key && x) {
        auto pub = DsaKey::importBlob(key->exportBlob(false), false);
        const SecureArray digest(ScalarBytes, 0);
        const auto signature = key->signDigest(digest);
        if (!pub || signature.isEmpty() || !pub->verifyDigest(digest, signature))
            return {};
    }
    return key;
}

QByteArray derSignature(const QByteArray &raw)
{
    if (raw.size() != 2 * ScalarBytes)
        return {};
    QByteArray payload;
    for (int offset : {0, ScalarBytes}) {
        int start = offset;
        const int end = offset + ScalarBytes;
        while (start + 1 < end && raw.at(start) == 0)
            ++start;
        const bool pad = (uchar(raw.at(start)) & 0x80) != 0;
        payload.append(char(2));
        payload.append(char(end - start + int(pad)));
        if (pad)
            payload.append(char(0));
        payload.append(raw.constData() + start, end - start);
    }
    QByteArray result;
    result.append(char(0x30));
    result.append(char(payload.size()));
    result += payload;
    return result;
}

QByteArray rawSignature(const QByteArray &der)
{
    // DSA-1024 has two <=21-byte canonical DER INTEGERs.
    if (der.size() < 8 || der.size() > 48 || der.at(0) != char(0x30)
        || uchar(der.at(1)) != der.size() - 2)
        return {};
    QByteArray raw(2 * ScalarBytes, 0);
    int pos = 2;
    for (int offset : {0, ScalarBytes}) {
        if (pos + 2 > der.size() || der.at(pos++) != char(2))
            return {};
        int length = uchar(der.at(pos++));
        if (length < 1 || length > ScalarBytes + 1 || pos + length > der.size()
            || (uchar(der.at(pos)) & 0x80))
            return {};
        if (length > 1 && der.at(pos) == 0) {
            if (!(uchar(der.at(pos + 1)) & 0x80))
                return {};
            ++pos;
            --length;
        }
        if (length > ScalarBytes)
            return {};
        std::memcpy(raw.data() + offset + ScalarBytes - length, der.constData() + pos, size_t(length));
        pos += length;
    }
    return pos == der.size() ? raw : QByteArray();
}

class WinDLGroup final : public DLGroupContext
{
public:
    explicit WinDLGroup(Provider *provider) : DLGroupContext(provider) {}
    Context *clone() const override
    {
        auto *copy = new WinDLGroup(provider());
        copy->_group = _group;
        return copy;
    }
    QList<DLGroupSet> supportedGroupSets() const override
    {
        QList<DLGroupSet> sets {DSA_1024};
        if (nativeDHAvailable())
            sets << IETF_1024 << IETF_1536 << IETF_2048 << IETF_4096;
        return sets;
    }
    bool isNull() const override { return _group.isNull(); }
    void fetchGroup(DLGroupSet set, bool block) override
    {
        _group = set == DSA_1024 ? jceGroup() : (nativeDHAvailable() ? QcaInternal::modpGroup(set) : DLGroup());
        if (!block)
            QMetaObject::invokeMethod(this, [this] { emit finished(); }, Qt::QueuedConnection);
    }
    void getResult(BigInteger *p, BigInteger *q, BigInteger *g) const override
    {
        if (!isNull()) {
            *p = _group.p();
            *q = _group.q();
            *g = _group.g();
        }
    }
private:
    DLGroup _group;
};

class WinDSA final : public DSAContext
{
    enum class Operation { Idle, Sign, Verify };
public:
    explicit WinDSA(Provider *provider) : DSAContext(provider) {}
    WinDSA(const WinDSA &other)
        : DSAContext(other.provider()), _key(other._key), _private(other._private),
          _hash(other._hash ? std::make_unique<Hash>(*other._hash) : nullptr),
          _raw(other._raw), _format(other._format), _operation(other._operation)
    {}
    ~WinDSA() override
    {
        if (_worker.joinable())
            _worker.join();
    }
    Context *clone() const override { return new WinDSA(*this); }
    bool isNull() const override { return !_key; }
    PKey::Type type() const override { return PKey::DSA; }
    bool isPrivate() const override { return _key && _private; }
    bool canExport() const override { return bool(_key); }
    int bits() const override { return _key ? KeyBytes * 8 : 0; }
    void convertToPublic() override
    {
        clearOperation();
        if (isPrivate()) {
            _key = DsaKey::importBlob(_key->exportBlob(false), false);
            _private = false;
        }
    }
    void createPrivate(const DLGroup &domain, bool block) override
    {
        reset();
        const auto params = parameters(domain);
        if (block) {
            if (!params.isEmpty())
                _key = DsaKey::generate(params);
            _private = bool(_key);
        } else {
            const auto generation = _generation;
            _worker = std::thread([this, params, generation] {
                std::shared_ptr<DsaKey> key;
                if (!params.isEmpty())
                    key = DsaKey::generate(params);
                QMetaObject::invokeMethod(this, [this, generation, key] {
                    if (generation != _generation)
                        return;
                    _worker.join();
                    _key = key;
                    _private = bool(key);
                    emit finished();
                }, Qt::QueuedConnection);
            });
        }
    }
    void createPrivate(const DLGroup &domain, const BigInteger &y, const BigInteger &x) override
    {
        reset();
        _key = importComponents(domain, y, &x);
        _private = bool(_key);
    }
    void createPublic(const DLGroup &domain, const BigInteger &y) override
    {
        reset();
        _key = importComponents(domain, y, nullptr);
    }
    DLGroup domain() const override
    {
        const auto blob = _key ? _key->exportBlob(false) : SecureArray();
        if (blob.isEmpty())
            return {};
        BCRYPT_DSA_KEY_BLOB header {};
        std::memcpy(&header, blob.constData(), sizeof(header));
        const auto *data = blob.constData() + sizeof(header);
        return DLGroup(positiveInteger(data, KeyBytes),
                       positiveInteger(reinterpret_cast<const char *>(header.q), ScalarBytes),
                       positiveInteger(data + KeyBytes, KeyBytes));
    }
    BigInteger y() const override
    {
        const auto blob = _key ? _key->exportBlob(false) : SecureArray();
        return blob.isEmpty() ? BigInteger() : positiveInteger(blob.constData() + sizeof(BCRYPT_DSA_KEY_BLOB)
                                                                + 2 * KeyBytes, KeyBytes);
    }
    BigInteger x() const override
    {
        const auto blob = isPrivate() ? _key->exportBlob(true) : SecureArray();
        return blob.isEmpty() ? BigInteger() : positiveInteger(blob.constData() + sizeof(BCRYPT_DSA_KEY_BLOB)
                                                                + 3 * KeyBytes, ScalarBytes);
    }
    void startSign(SignatureAlgorithm algorithm, SignatureFormat format) override
    {
        start(algorithm, format, Operation::Sign);
    }
    void startVerify(SignatureAlgorithm algorithm, SignatureFormat format) override
    {
        start(algorithm, format, Operation::Verify);
    }
    void update(const MemoryRegion &input) override
    {
        if (_operation == Operation::Idle)
            return;
        if (_hash)
            _hash->update(input);
        else if (input.size() > ScalarBytes - _raw.size())
            clearOperation();
        else
            _raw.append(SecureArray(input));
    }
    QByteArray endSign() override
    {
        QByteArray result;
        if (_operation == Operation::Sign) {
            const auto digest = _hash ? SecureArray(_hash->final()) : _raw;
            const auto signature = _key->signDigest(digest);
            result = _format == DERSequence ? derSignature(signature) : signature;
        }
        clearOperation();
        return result;
    }
    bool endVerify(const QByteArray &signature) override
    {
        bool verified = false;
        if (_operation == Operation::Verify) {
            const auto digest = _hash ? SecureArray(_hash->final()) : _raw;
            verified = _key->verifyDigest(digest, _format == DERSequence ? rawSignature(signature) : signature);
        }
        clearOperation();
        return verified;
    }
private:
    void start(SignatureAlgorithm algorithm, SignatureFormat format, Operation operation)
    {
        clearOperation();
        const SignatureAlgorithm rawAlgorithm {SignatureScheme::DSA, SignatureDigest::None};
        if (!_key || (operation == Operation::Sign && !isPrivate())
            || (algorithm != EMSA1_SHA1 && algorithm != rawAlgorithm)
            || (format != DefaultFormat && format != IEEE_1363 && format != DERSequence))
            return;
        if (algorithm == EMSA1_SHA1)
            _hash = std::make_unique<Hash>(QStringLiteral("sha1"), provider()->name());
        _format = format;
        _operation = operation;
    }
    void clearOperation()
    {
        _hash.reset();
        _raw.clear();
        _operation = Operation::Idle;
    }
    void reset()
    {
        ++_generation;
        if (_worker.joinable())
            _worker.join();
        clearOperation();
        _key.reset();
        _private = false;
    }
    std::shared_ptr<DsaKey> _key;
    bool _private = false;
    std::unique_ptr<Hash> _hash;
    SecureArray _raw;
    SignatureFormat _format = DefaultFormat;
    Operation _operation = Operation::Idle;
    std::thread _worker;
    quint64 _generation = 0;
};
}

Provider::Context *createDSAContext(Provider *provider) { return new WinDSA(provider); }
Provider::Context *createDLGroupContext(Provider *provider) { return new WinDLGroup(provider); }

} // namespace wincryptoQCAPlugin
