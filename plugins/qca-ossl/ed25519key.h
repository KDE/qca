/*
 * Ed25519 public/private key provider for QCA.
 * RFC 8032 signatures use a one-shot message API and no external digest.
 */
#pragma once

#include "keycontext.h"

#include <openssl/evp.h>

namespace opensslQCAPlugin {

#ifdef EVP_PKEY_ED25519
class Ed25519Key final : public KeyContext<Ed25519Key, QCA::Ed25519Context, QCA::PKey::Ed25519>
{
    using Base = KeyContext<Ed25519Key, QCA::Ed25519Context, QCA::PKey::Ed25519>;
    friend Base;

public:
    using Base::Base;
    Ed25519Key(const Ed25519Key &from) : Base(from) {}
    bool canExport() const override { return !isNull(); }
    void createPrivate(bool block) override;

    void startSign(QCA::SignatureAlgorithm alg, QCA::SignatureFormat format) override;
    void startVerify(QCA::SignatureAlgorithm alg, QCA::SignatureFormat format) override;
    void update(const QCA::MemoryRegion &message) override;
    QByteArray endSign() override;
    bool endVerify(const QByteArray &signature) override;

private:
    enum class Operation { Idle, Signing, Verifying, Error };
    EVP_PKEY *publicKey() const;
    void clearOperation() { _message.clear(); _operation = Operation::Idle; }
    Operation _operation = Operation::Idle;
    QCA::SecureArray _message;
};
#endif

} // namespace opensslQCAPlugin
