// SPDX-License-Identifier: LGPL-2.1-or-later
#include "native_keys.h"
#include "../modp_groups.h"

#include <QMetaObject>
#include <QOperatingSystemVersion>
#include <bcrypt.h>
#include <algorithm>
#include <cstring>
#include <thread>

using namespace QCA;

namespace wincryptoQCAPlugin {
namespace {


PUCHAR bytes(const void *p) { return static_cast<PUCHAR>(const_cast<void *>(p)); }

BigInteger integer(const char *data, int size)
{
    SecureArray positive(size + 1, 0);
    std::memcpy(positive.data() + 1, data, size_t(size));
    return BigInteger(positive);
}

bool writeInteger(const BigInteger &value, char *out, int size)
{
    if (value <= BigInteger(0))
        return false;
    const auto data = value.toArray();
    if (data.isEmpty())
        return false;
    const int offset = data[0] == 0 ? 1 : 0;
    const int length = data.size() - offset;
    if (length > size)
        return false;
    std::memset(out, 0, size_t(size));
    std::memcpy(out + size - length, data.constData() + offset, size_t(length));
    return true;
}

struct Group
{
    DLGroupSet set;
    int size;

    DLGroup domain() const { return QcaInternal::modpGroup(set); }
    BigInteger order(const BigInteger &prime) const
    {
        auto q = prime;
        q -= BigInteger(1);
        q /= BigInteger(2);
        return q;
    }
};

// Only known safe-prime groups are accepted, including explicit p/g inputs.
// This avoids depending on undocumented native validation of arbitrary primes.
const Group *groupFor(const DLGroup &domain)
{
    if (domain.isNull() || domain.g() != BigInteger(2))
        return nullptr;
    static constexpr Group groups[] = {
        {IETF_1024, 128}, {IETF_1536, 192}, {IETF_2048, 256}, {IETF_4096, 512}
    };
    const auto p = domain.p();
    if (p <= BigInteger(0))
        return nullptr;
    const auto encoded = p.toArray();
    if (encoded.isEmpty())
        return nullptr;
    const int size = encoded.size() - (encoded[0] == 0 ? 1 : 0);
    for (const auto &group : groups) {
        if (size == group.size && p == group.domain().p()
            && (domain.q() == BigInteger(0) || domain.q() == group.order(p)))
            return &group;
    }
    return nullptr;
}

bool validPublic(const Group &group, const BigInteger &y)
{
    const auto p = group.domain().p();
    auto upper = p;
    upper -= BigInteger(1);
    // Public inputs only: no variable-time secret exponentiation.
    return y > BigInteger(1) && y < upper
        && BigIntegerMath::modPow(y, group.order(p), p) == BigInteger(1);
}

struct NativeDH
{
    BCRYPT_ALG_HANDLE algorithm = nullptr;
    BCRYPT_KEY_HANDLE key = nullptr;
    const Group *group = nullptr;
    bool secret = false;

    ~NativeDH()
    {
        if (key)
            BCryptDestroyKey(key);
        if (algorithm)
            BCryptCloseAlgorithmProvider(algorithm, 0);
    }

    static std::shared_ptr<NativeDH> open(const Group &group)
    {
        auto result = std::make_shared<NativeDH>();
        result->group = &group;
        if (!BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&result->algorithm, BCRYPT_DH_ALGORITHM, nullptr, 0)))
            return {};
        return result;
    }

    SecureArray exportBlob(bool privateKey) const
    {
        if (privateKey && !secret)
            return {};
        if (!key)
            return {};
        const auto format = privateKey ? BCRYPT_DH_PRIVATE_BLOB : BCRYPT_DH_PUBLIC_BLOB;
        const ULONG expected = ULONG(sizeof(BCRYPT_DH_KEY_BLOB) + (privateKey ? 4 : 3) * group->size);
        SecureArray blob(int(expected), 0);
        ULONG written = 0;
        if (!BCRYPT_SUCCESS(BCryptExportKey(key, nullptr, format, bytes(blob.data()), expected, &written, 0))
            || written != expected)
            return {};
        BCRYPT_DH_KEY_BLOB header {};
        std::memcpy(&header, blob.constData(), sizeof(header));
        if (header.cbKey != ULONG(group->size)
            || header.dwMagic != (privateKey ? BCRYPT_DH_PRIVATE_MAGIC : BCRYPT_DH_PUBLIC_MAGIC))
            return {};
        return blob;
    }

    BigInteger component(int index, bool privateKey = false) const
    {
        const auto blob = exportBlob(privateKey);
        return blob.isEmpty() ? BigInteger() : integer(blob.constData() + sizeof(BCRYPT_DH_KEY_BLOB)
                                                       + index * group->size, group->size);
    }

    SecureArray agree(const NativeDH &peer) const
    {
        if (!secret || group != peer.group)
            return {};
        struct Agreement {
            BCRYPT_SECRET_HANDLE handle = nullptr;
            ~Agreement() { if (handle) BCryptDestroySecret(handle); }
        } agreement;
        if (!BCRYPT_SUCCESS(BCryptSecretAgreement(key, peer.key, &agreement.handle, 0)))
            return {};
        SecureArray result(group->size, 0);
        ULONG written = 0;
        // The raw CNG KDF returns little-endian; QCA/OpenSSL expects unsigned
        // big-endian, without leading zero octets.
        if (!BCRYPT_SUCCESS(BCryptDeriveKey(agreement.handle, L"TRUNCATE", nullptr, bytes(result.data()),
                                           ULONG(result.size()), &written, 0))
            || !written || written > ULONG(result.size()))
            return {};
        while (written && result[int(written) - 1] == 0)
            --written;
        if (!written)
            return {};
        result.resize(int(written));
        auto *data = result.data();
        std::reverse(data, data + result.size());
        return result;
    }

    static std::shared_ptr<NativeDH> import(const Group &group, const BigInteger &y, const BigInteger *x = nullptr)
    {
        const auto domain = group.domain();
        auto upper = domain.p();
        upper -= BigInteger(1);
        if (!validPublic(group, y) || (x && (*x <= BigInteger(1) || *x >= upper)))
            return {};
        auto result = open(group);
        if (!result)
            return {};
        BCRYPT_DH_KEY_BLOB header {};
        header.dwMagic = x ? BCRYPT_DH_PRIVATE_MAGIC : BCRYPT_DH_PUBLIC_MAGIC;
        header.cbKey = ULONG(group.size);
        SecureArray blob(int(sizeof(header)) + (x ? 4 : 3) * group.size, 0);
        std::memcpy(blob.data(), &header, sizeof(header));
        auto *data = blob.data() + sizeof(header);
        if (!writeInteger(domain.p(), data, group.size)
            || !writeInteger(domain.g(), data + group.size, group.size)
            || !writeInteger(y, data + 2 * group.size, group.size)
            || (x && !writeInteger(*x, data + 3 * group.size, group.size)))
            return {};
        if (!BCRYPT_SUCCESS(BCryptImportKeyPair(result->algorithm, nullptr,
                            x ? BCRYPT_DH_PRIVATE_BLOB : BCRYPT_DH_PUBLIC_BLOB,
                            &result->key, bytes(blob.data()), ULONG(blob.size()), 0)))
            return {};
        result->secret = x != nullptr;
        // Do not silently accept a truncated or normalized imported exponent.
        if (result->component(2) != y || (x && result->component(3, true) != *x))
            return {};
        if (x) {
            const auto base = import(group, domain.g());
            const auto derived = base ? result->agree(*base) : SecureArray();
            if (derived.isEmpty() || integer(derived.constData(), derived.size()) != y)
                return {};
        }
        return result;
    }

    static std::shared_ptr<NativeDH> generate(const Group &group)
    {
        auto result = open(group);
        if (!result)
            return {};
        BCRYPT_DH_PARAMETER_HEADER header {};
        header.cbLength = ULONG(sizeof(header) + 2 * group.size);
        header.dwMagic = BCRYPT_DH_PARAMETERS_MAGIC;
        header.cbKeyLength = ULONG(group.size);
        QByteArray params(int(header.cbLength), 0);
        std::memcpy(params.data(), &header, sizeof(header));
        auto *data = params.data() + sizeof(header);
        if (!writeInteger(group.domain().p(), data, group.size)
            || !writeInteger(group.domain().g(), data + group.size, group.size)
            || !BCRYPT_SUCCESS(BCryptGenerateKeyPair(result->algorithm, &result->key, ULONG(group.size * 8), 0))
            || !BCRYPT_SUCCESS(BCryptSetProperty(result->key, BCRYPT_DH_PARAMETERS, bytes(params.data()),
                                                ULONG(params.size()), 0))
            || !BCRYPT_SUCCESS(BCryptFinalizeKeyPair(result->key, 0)))
            return {};
        result->secret = true;
        if (result->component(0) != group.domain().p() || result->component(1) != group.domain().g()
            || !validPublic(group, result->component(2)))
            return {};
        return result;
    }
};

class WinDH final : public DHContext
{
public:
    explicit WinDH(Provider *provider) : DHContext(provider) {}
    ~WinDH() override { reset(); }
    Context *clone() const override
    {
        auto *copy = new WinDH(provider());
        copy->key_ = key_;
        return copy;
    }
    bool isNull() const override { return !key_; }
    PKey::Type type() const override { return PKey::DH; }
    bool isPrivate() const override { return key_ && key_->secret; }
    bool canExport() const override { return bool(key_); }
    int bits() const override { return key_ ? key_->group->size * 8 : 0; }

    void convertToPublic() override
    {
        if (isPrivate())
            key_ = NativeDH::import(*key_->group, y());
    }
    void createPrivate(const DLGroup &domain, bool block) override
    {
        reset();
        const auto *group = groupFor(domain);
        if (block) {
            if (group)
                key_ = NativeDH::generate(*group);
            return;
        }
        const auto generation = generation_;
        worker_ = std::thread([this, group, generation] {
            const auto result = group ? NativeDH::generate(*group) : std::shared_ptr<NativeDH>();
            QMetaObject::invokeMethod(this, [this, generation, result] {
                if (generation != generation_)
                    return;
                worker_.join();
                key_ = result;
                emit finished();
            }, Qt::QueuedConnection);
        });
    }
    void createPrivate(const DLGroup &domain, const BigInteger &y, const BigInteger &x) override
    {
        reset();
        if (const auto *group = groupFor(domain))
            key_ = NativeDH::import(*group, y, &x);
    }
    void createPublic(const DLGroup &domain, const BigInteger &y) override
    {
        reset();
        if (const auto *group = groupFor(domain))
            key_ = NativeDH::import(*group, y);
    }
    DLGroup domain() const override { return key_ ? key_->group->domain() : DLGroup(); }
    BigInteger y() const override { return key_ ? key_->component(2) : BigInteger(); }
    BigInteger x() const override { return isPrivate() ? key_->component(3, true) : BigInteger(); }

    SymmetricKey deriveKey(const PKeyBase &theirs) override
    {
        if (!isPrivate() || theirs.isNull() || theirs.type() != PKey::DH)
            return {};
        if (const auto *native = dynamic_cast<const WinDH *>(&theirs))
            return SymmetricKey(key_->agree(*native->key_));
        const auto *peer = dynamic_cast<const DHContext *>(&theirs);
        if (!peer || groupFor(peer->domain()) != key_->group)
            return {};
        const auto publicKey = NativeDH::import(*key_->group, peer->y());
        return publicKey ? SymmetricKey(key_->agree(*publicKey)) : SymmetricKey();
    }
private:
    void reset()
    {
        ++generation_;
        if (worker_.joinable())
            worker_.join();
        key_.reset();
    }
    std::shared_ptr<NativeDH> key_;
    std::thread worker_;
    quint64 generation_ = 0;
};

} // namespace

bool nativeDHAvailable()
{
    // The raw-secret KDF is unavailable on older Windows versions.
    // Fail closed on individual CNG calls even on supported versions.
    return QOperatingSystemVersion::current() >= QOperatingSystemVersion(QOperatingSystemVersion::Windows, 6, 3);
}

Provider::Context *createDHContext(Provider *provider)
{
    return nativeDHAvailable() ? new WinDH(provider) : nullptr;
}

} // namespace wincryptoQCAPlugin
