// SPDX-License-Identifier: LGPL-2.1-or-later
// Internal HMAC-based KDFs. Never select a different provider implicitly.
#ifndef QCA_PORTABLE_HMAC_KDF_H
#define QCA_PORTABLE_HMAC_KDF_H

#include <QtCrypto>
#include <QElapsedTimer>
#include <algorithm>
#include <cstring>
#include <initializer_list>
#include <limits>
#include <memory>

namespace QcaPortable {
namespace Detail {
class HmacPrf
{
public:
    HmacPrf(QCA::Provider *provider, const QString &algorithm, int length, const QCA::SecureArray &key)
        : length(length)
    {
        keyed.reset(static_cast<QCA::MACContext *>(
            provider->createContext(QStringLiteral("hmac(%1)").arg(algorithm))));
        if (keyed)
            keyed->setup(QCA::SymmetricKey(key));
    }

    QCA::SecureArray operator()(std::initializer_list<const QCA::MemoryRegion *> parts) const
    {
        if (!keyed)
            return {};
        // Clone the keyed state rather than hashing the HMAC pads for each
        // iteration. The seed stays untouched, including across failures.
        std::unique_ptr<QCA::MACContext> mac(static_cast<QCA::MACContext *>(keyed->clone()));
        if (!mac)
            return {};
        for (const auto *part : parts)
            if (!part->isEmpty())
                mac->update(*part);
        QCA::MemoryRegion output;
        mac->final(&output);
        if (output.size() != length)
            return {};
        return QCA::SecureArray(output);
    }

private:
    int length;
    std::unique_ptr<QCA::MACContext> keyed;
};
} // namespace Detail

class HmacHkdfContext final : public QCA::HKDFContext
{
public:
    HmacHkdfContext(QCA::Provider *provider, const QString &algorithm, int digestLength)
        : HKDFContext(provider, QStringLiteral("hkdf(%1)").arg(algorithm)),
          algorithm(algorithm), length(digestLength) {}
    Context *clone() const override { return new HmacHkdfContext(*this); }

    QCA::SymmetricKey makeKey(const QCA::SecureArray &secret, const QCA::InitializationVector &salt,
                              const QCA::InitializationVector &info, unsigned keyLength) override
    {
        if (length <= 0 || !keyLength || keyLength > 255u * unsigned(length))
            return {};
        // RFC 5869: absent salt is HashLen zero bytes.
        const Detail::HmacPrf extract(provider(), algorithm, length,
                                      salt.isEmpty() ? QCA::SecureArray(length, 0) : QCA::SecureArray(salt));
        const auto prk = extract({&secret});
        if (prk.size() != length)
            return {};
        const Detail::HmacPrf expand(provider(), algorithm, length, prk);
        QCA::SecureArray out(int(keyLength), 0), previous;
        unsigned offset = 0;
        for (unsigned counter = 1; offset < keyLength; ++counter) {
            const QCA::SecureArray count(1, char(counter));
            previous = expand({&previous, &info, &count});
            if (previous.size() != length)
                return {};
            const auto take = std::min(unsigned(length), keyLength - offset);
            std::memcpy(out.data() + offset, previous.constData(), take);
            offset += take;
        }
        return out;
    }

private:
    QString algorithm;
    int length;
};

class HmacPbkdf2Context final : public QCA::KDFContext
{
public:
    HmacPbkdf2Context(QCA::Provider *provider, const QString &algorithm, int digestLength)
        : KDFContext(provider, QStringLiteral("pbkdf2(%1)").arg(algorithm)),
          algorithm(algorithm), length(digestLength) {}
    Context *clone() const override { return new HmacPbkdf2Context(*this); }

    QCA::SymmetricKey makeKey(const QCA::SecureArray &secret, const QCA::InitializationVector &salt,
                              unsigned keyLength, unsigned iterations) override
    {
        if (length <= 0 || !iterations || !keyLength || keyLength > unsigned(std::numeric_limits<int>::max()))
            return {};
        const Detail::HmacPrf prf(provider(), algorithm, length, secret);
        QCA::SecureArray out(int(keyLength), 0);
        unsigned offset = 0;
        for (unsigned block = 1; offset < keyLength; ++block) {
            // RFC 8018: INT(i) is a four-octet big-endian block index.
            QCA::SecureArray index(4);
            for (int n = 0; n < 4; ++n)
                index[n] = char((block >> (24 - 8 * n)) & 0xff);
            auto u = prf({&salt, &index});
            if (u.size() != length)
                return {};
            auto sum = u;
            for (unsigned i = 1; i < iterations; ++i) {
                u = prf({&u});
                if (u.size() != length)
                    return {};
                for (int n = 0; n < length; ++n)
                    sum[n] ^= u.at(n);
            }
            const auto take = std::min(unsigned(length), keyLength - offset);
            std::memcpy(out.data() + offset, sum.constData(), take);
            offset += take;
        }
        return out;
    }

    QCA::SymmetricKey makeKey(const QCA::SecureArray &secret, const QCA::InitializationVector &salt,
                              unsigned keyLength, int msecInterval, unsigned *iterations) override
    {
        if (!iterations)
            return {};
        *iterations = 0;
        QElapsedTimer timer;
        timer.start();
        unsigned count = 1;
        for (;;) {
            auto sample = makeKey(secret, salt, keyLength, count);
            if (sample.isEmpty())
                return {};
            if (timer.elapsed() >= msecInterval || count == std::numeric_limits<unsigned>::max()) {
                *iterations = count;
                return sample;
            }
            count = count > std::numeric_limits<unsigned>::max() / 2
                ? std::numeric_limits<unsigned>::max() : count * 2;
        }
    }

private:
    QString algorithm;
    int length;
};
} // namespace QcaPortable

#endif
