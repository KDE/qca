// SPDX-License-Identifier: LGPL-2.1-or-later
#pragma once

#include <QtCrypto>
#include <windows.h>
#include <bcrypt.h>
#include <memory>

namespace wincryptoQCAPlugin {

// In-memory CNG DSA-1024 key. No storage-provider keys or software signing
// implementation. The native handles and any exported private blobs have
// independent lifetimes; callers must retain exported blobs in SecureArray.
class DsaKey
{
public:
    ~DsaKey();
    DsaKey(const DsaKey &) = delete;
    DsaKey &operator=(const DsaKey &) = delete;

    // The optional public parameter blob uses BCRYPT_DSA_PARAMETER_HEADER.
    static std::unique_ptr<DsaKey> generate(const QByteArray &parameters = {});
    static std::unique_ptr<DsaKey> importBlob(const QCA::SecureArray &blob, bool privateKey);

    QCA::SecureArray exportBlob(bool privateKey) const;
    QByteArray signDigest(const QCA::SecureArray &digest) const;
    bool verifyDigest(const QCA::SecureArray &digest, const QByteArray &signature) const;

private:
    DsaKey() = default;
    static std::unique_ptr<DsaKey> open();

    BCRYPT_ALG_HANDLE _algorithm = nullptr;
    BCRYPT_KEY_HANDLE _key = nullptr;
    bool _private = false;
};

QCA::Provider::Context *createDSAContext(QCA::Provider *provider);
QCA::Provider::Context *createDLGroupContext(QCA::Provider *provider);

} // namespace wincryptoQCAPlugin
