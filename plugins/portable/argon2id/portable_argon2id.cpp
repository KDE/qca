#include "portable_argon2id.h"

// The embedded C implementation uses private, prefixed symbols.
#define argon2id_ctx qca_internal_argon2id_ctx
#include "argon2.h"

namespace QcaPortable {
namespace {
class PortableArgon2idContext final : public QCA::Argon2idContext
{
public:
    explicit PortableArgon2idContext(QCA::Provider *provider)
        : Argon2idContext(provider)
    {
    }

    QCA::Provider::Context *clone() const override
    {
        return new PortableArgon2idContext(*this);
    }

    QCA::SymmetricKey makeKey(const QCA::SecureArray          &password,
                              const QCA::InitializationVector &salt,
                              unsigned int keyLength,
                              unsigned int memoryKiB,
                              unsigned int passes,
                              unsigned int lanes) override
    {
        if (!validParameters(salt, keyLength, memoryKiB, passes, lanes))
            return {};

        QCA::SecureArray out(int(keyLength), char(0));
        argon2_context context {};
        context.out = reinterpret_cast<uint8_t *>(out.data());
        context.outlen = keyLength;
        // The reference implementation only modifies the password when
        // ARGON2_FLAG_CLEAR_PASSWORD is requested. Do not mutate caller data.
        context.pwd = reinterpret_cast<uint8_t *>(const_cast<char *>(password.constData()));
        context.pwdlen = uint32_t(password.size());
        context.salt = reinterpret_cast<uint8_t *>(const_cast<char *>(salt.constData()));
        context.saltlen = uint32_t(salt.size());
        context.t_cost = passes;
        context.m_cost = memoryKiB;
        context.lanes = lanes;
        context.threads = 1;
        context.version = ARGON2_VERSION_13;
        context.flags = ARGON2_DEFAULT_FLAGS;
        // Derive directly into SecureArray. The reference implementation wipes
        // its working memory before freeing it; no raw output copy is needed.
        if (argon2id_ctx(&context) != ARGON2_OK)
            return {};
        return QCA::SymmetricKey(out);
    }
};
}

QCA::Argon2idContext *createArgon2idContext(QCA::Provider *provider)
{
    return new PortableArgon2idContext(provider);
}
}
