/*
 * Experimental Botan 3 implementation of QCA BigInteger.
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#include "qca_bigint.h"

#include <botan/bigint.h>
#include <botan/numthry.h>
#include <QTextStream>
#include <cstdlib>
#include <limits>
#include <span>

namespace QCA {

namespace {
void negateBinary(SecureArray &a)
{
    unsigned carry = 1;
    for (int i = a.size(); i > 0; --i) {
        const unsigned value = (static_cast<unsigned char>(a[i - 1]) ^ 0xffu) + carry;
        a[i - 1] = static_cast<char>(value & 0xffu);
        carry = value >> 8;
    }
}
}

class BigInteger::Private : public QSharedData
{
public:
    Botan::BigInt n;
};

struct BigIntegerBackendAccess
{
    // Botan may cache significant word counts or grow internal storage in
    // const operations. Never operate directly on an implicitly shared
    // BigInt; published storage is immutable, including its internal cache.
    static Botan::BigInt get(const BigInteger &value) { return value.d.constData()->n; }
    static BigInteger make(Botan::BigInt value)
    {
        BigInteger result;
        result.d->n = std::move(value);
        return result;
    }
};

BigInteger::BigInteger() : d(new Private) {}

BigInteger::BigInteger(int i) : d(new Private)
{
    // Widen before negation, including INT_MIN.
    const auto wide = static_cast<qint64>(i);
    d->n = Botan::BigInt::from_u64(static_cast<quint64>(wide < 0 ? -wide : wide));
    if (wide < 0)
        d->n.set_sign(Botan::BigInt::Negative);
}

BigInteger::BigInteger(const char *c) : d(new Private) { fromString(QString::fromLatin1(c)); }
BigInteger::BigInteger(const QString &s) : d(new Private) { fromString(s); }
BigInteger::BigInteger(const SecureArray &a) : d(new Private) { fromArray(a); }
BigInteger::BigInteger(const BigInteger &from) : d(from.d) {}
BigInteger::~BigInteger() = default;

BigInteger &BigInteger::operator=(const BigInteger &from)
{
    d = from.d;
    return *this;
}

BigInteger &BigInteger::operator=(const QString &s)
{
    fromString(s);
    return *this;
}

// Evaluate from const storage before detaching the result. This also handles
// self-aliasing and implicitly shared operands without order dependencies.
BigInteger &BigInteger::operator+=(const BigInteger &i)
{
    auto lhs = BigIntegerBackendAccess::get(*this);
    auto rhs = BigIntegerBackendAccess::get(i);
    auto result = lhs + rhs;
    d->n = std::move(result);
    return *this;
}

BigInteger &BigInteger::operator-=(const BigInteger &i)
{
    auto lhs = BigIntegerBackendAccess::get(*this);
    auto rhs = BigIntegerBackendAccess::get(i);
    auto result = lhs - rhs;
    d->n = std::move(result);
    return *this;
}

BigInteger &BigInteger::operator*=(const BigInteger &i)
{
    auto lhs = BigIntegerBackendAccess::get(*this);
    auto rhs = BigIntegerBackendAccess::get(i);
    auto result = lhs * rhs;
    d->n = std::move(result);
    return *this;
}

BigInteger &BigInteger::operator/=(const BigInteger &i)
{
    try {
        auto lhs = BigIntegerBackendAccess::get(*this);
        auto rhs = BigIntegerBackendAccess::get(i);
        auto result = lhs / rhs;
        d->n = std::move(result);
    } catch (const std::exception &) {
        qFatal("QCA: integer division error");
    }
    return *this;
}

BigInteger &BigInteger::operator%=(const BigInteger &i)
{
    try {
        auto lhs = BigIntegerBackendAccess::get(*this);
        auto rhs = BigIntegerBackendAccess::get(i);
        auto result = lhs % rhs;
        d->n = std::move(result);
    } catch (const std::exception &) {
        qFatal("QCA: integer modulo error");
    }
    return *this;
}

int BigInteger::compare(const BigInteger &n) const
{
    const auto lhs = BigIntegerBackendAccess::get(*this);
    const auto rhs = BigIntegerBackendAccess::get(n);
    return lhs.cmp(rhs);
}

QTextStream &operator<<(QTextStream &stream, const BigInteger &b)
{
    return stream << b.toString();
}

SecureArray BigInteger::toArray() const
{
    const auto n = BigIntegerBackendAccess::get(*this);
    const auto bytes = n.bytes();
    if (bytes == 0)
        return SecureArray(1);
    // Preserve QCA's historical sign-extension convention, including the
    // extra leading byte for negative magnitudes with the top bit set.
    const int offset = n.get_bit(bytes * 8 - 1) ? 1 : 0;
    if (bytes > static_cast<size_t>(std::numeric_limits<int>::max() - offset))
        qFatal("QCA: BigInteger serialization exceeds SecureArray capacity");
    SecureArray a(static_cast<int>(bytes) + offset);
    n.serialize_to(std::span(reinterpret_cast<uint8_t *>(a.data()) + offset, bytes));
    if (n.signum() < 0)
        negateBinary(a);
    return a;
}

void BigInteger::fromArray(const SecureArray &input)
{
    if (input.isEmpty()) {
        d->n = Botan::BigInt::zero();
        return;
    }
    const bool negative = (static_cast<unsigned char>(input[0]) & 0x80u) != 0;
    SecureArray magnitude = input;
    if (negative)
        negateBinary(magnitude);
    auto value = Botan::BigInt::from_bytes(std::span(
        reinterpret_cast<const uint8_t *>(magnitude.constData()), static_cast<size_t>(magnitude.size())));
    if (negative)
        value.set_sign(Botan::BigInt::Negative);
    d->n = std::move(value);
}

QString BigInteger::toString() const
{
    const auto decimal = BigIntegerBackendAccess::get(*this).to_dec_string();
    return QString::fromLatin1(decimal.data(), static_cast<int>(decimal.size()));
}

bool BigInteger::fromString(const QString &s)
{
    const QByteArray encoded = s.toLatin1();
    const bool negative = encoded.startsWith('-');
    const char *data = encoded.constData() + (negative ? 1 : 0);
    const auto size = encoded.size() - (negative ? 1 : 0);
    if (size == 0)
        return false;

    try {
        Botan::BigInt value;
        if (size > 1 && (data[1] == 'x' || data[1] == 'X')) {
            // Match the historical QCA hex parsing policy.
            if (size == 2 || ((size - 2) & 1))
                return false;
            const auto hex = QByteArray::fromHex(QByteArray(data + 2, size - 2));
            if (hex.size() != (size - 2) / 2)
                return false;
            value = Botan::BigInt::from_bytes(std::span(
                reinterpret_cast<const uint8_t *>(hex.constData()), static_cast<size_t>(hex.size())));
        } else {
            // Reject non-decimal characters exactly as the legacy decoder.
            for (decltype(encoded.size()) i = 0; i < size; ++i)
                if (data[i] < '0' || data[i] > '9')
                    return false;
            value = Botan::BigInt::from_string(std::string_view(data, static_cast<size_t>(size)));
        }
        if (negative)
            value.set_sign(Botan::BigInt::Negative);
        d->n = std::move(value);
        return true;
    } catch (const std::exception &) {
        return false;
    }
}

namespace BigIntegerMath {

BigInteger modPow(const BigInteger &base, const BigInteger &exponent, const BigInteger &modulus)
{
    using Access = BigIntegerBackendAccess;
    const auto m = Access::get(modulus);
    const auto e = Access::get(exponent);
    if (m.signum() <= 0 || e.signum() < 0)
        return BigInteger(0);
    if (m == 1)
        return BigInteger(0);
    if (e.is_zero())
        return BigInteger(1);
    return Access::make(Botan::power_mod(Access::get(base) % m, e, m));
}

bool modInverse(const BigInteger &value, const BigInteger &modulus, BigInteger *inverse)
{
    using Access = BigIntegerBackendAccess;
    const auto m = Access::get(modulus);
    if (!inverse || m <= 1)
        return false;
    auto result = Botan::inverse_mod(Access::get(value) % m, m);
    if (result.is_zero())
        return false;
    *inverse = Access::make(std::move(result));
    return true;
}

} // namespace BigIntegerMath
} // namespace QCA
