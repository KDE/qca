#include "ed25519key.h"

#ifdef EVP_PKEY_ED25519

namespace opensslQCAPlugin {

EVP_PKEY *Ed25519Key::publicKey() const
{
    unsigned char publicBytes[32];
    size_t size = sizeof(publicBytes);
    if (EVP_PKEY_get_raw_public_key(pkey(), publicBytes, &size) != 1 || size != sizeof(publicBytes))
        return nullptr;
    return EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, nullptr, publicBytes, size);
}

void Ed25519Key::createPrivate(bool block)
{
    generateKey([]() -> EVP_PKEY * {
        PkeyCtxPtr ctx(EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, nullptr));
        EVP_PKEY *generated = nullptr;
        if (!ctx || EVP_PKEY_keygen_init(ctx.get()) != 1
            || EVP_PKEY_keygen(ctx.get(), &generated) != 1) {
            EVP_PKEY_free(generated);
            return nullptr;
        }
        return generated;
    }, block, GenerationMode::Deferred);
}

void Ed25519Key::startSign(QCA::SignatureAlgorithm alg, QCA::SignatureFormat)
{
    _message.clear();
    _operation = isPrivate() && pkey() && alg.scheme == QCA::SignatureScheme::Ed25519
                         && alg.digest == QCA::SignatureDigest::None
        ? Operation::Signing : Operation::Error;
}

void Ed25519Key::startVerify(QCA::SignatureAlgorithm alg, QCA::SignatureFormat)
{
    _message.clear();
    _operation = pkey() && alg.scheme == QCA::SignatureScheme::Ed25519
                      && alg.digest == QCA::SignatureDigest::None
        ? Operation::Verifying : Operation::Error;
}

void Ed25519Key::update(const QCA::MemoryRegion &message)
{
    if (_operation == Operation::Signing || _operation == Operation::Verifying)
        _message += message;
}

QByteArray Ed25519Key::endSign()
{
    if (_operation != Operation::Signing)
        return {};
    _operation = Operation::Idle;
    MdCtxPtr ctx(EVP_MD_CTX_new());
    if (!ctx) {
        _message.clear();
        return {};
    }
    QByteArray signature;
    size_t size = 0;
    if (EVP_DigestSignInit(ctx.get(), nullptr, nullptr, nullptr, pkey()) == 1
        && EVP_DigestSign(ctx.get(), nullptr, &size,
                          reinterpret_cast<const unsigned char *>(_message.constData()),
                          static_cast<size_t>(_message.size())) == 1
        && size == 64) {
        signature.resize(static_cast<int>(size));
        if (EVP_DigestSign(ctx.get(), reinterpret_cast<unsigned char *>(signature.data()), &size,
                           reinterpret_cast<const unsigned char *>(_message.constData()),
                           static_cast<size_t>(_message.size())) != 1 || size != 64) {
            signature.clear();
        }
    }
    _message.clear();
    return signature;
}

bool Ed25519Key::endVerify(const QByteArray &signature)
{
    if (_operation != Operation::Verifying)
        return false;
    _operation = Operation::Idle;
    MdCtxPtr ctx(EVP_MD_CTX_new());
    bool verified = false;
    if (ctx && signature.size() == 64 && EVP_DigestVerifyInit(ctx.get(), nullptr, nullptr, nullptr, pkey()) == 1) {
        verified = EVP_DigestVerify(ctx.get(),
                      reinterpret_cast<const unsigned char *>(signature.constData()),
                      static_cast<size_t>(signature.size()),
                      reinterpret_cast<const unsigned char *>(_message.constData()),
                      static_cast<size_t>(_message.size())) == 1;
    }
    _message.clear();
    return verified;
}

} // namespace opensslQCAPlugin
#endif
