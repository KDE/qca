// SPDX-License-Identifier: LGPL-2.1-or-later
#include "dsa.h"

#include <cstring>

namespace wincryptoQCAPlugin {
namespace {
constexpr int KeyBytes = 128;
constexpr int ScalarBytes = 20;
constexpr int SignatureBytes = 2 * ScalarBytes;

bool ok(NTSTATUS status)
{
    return BCRYPT_SUCCESS(status);
}

PUCHAR bytes(const void *data)
{
    return static_cast<PUCHAR>(const_cast<void *>(data));
}

int blobSize(bool privateKey)
{
    return int(sizeof(BCRYPT_DSA_KEY_BLOB)) + 3 * KeyBytes + (privateKey ? ScalarBytes : 0);
}

bool validBlob(const QCA::SecureArray &blob, bool privateKey)
{
    if (blob.size() != blobSize(privateKey))
        return false;
    BCRYPT_DSA_KEY_BLOB header;
    std::memcpy(&header, blob.constData(), sizeof(header));
    return header.cbKey == KeyBytes
        && header.dwMagic == static_cast<ULONG>(privateKey ? BCRYPT_DSA_PRIVATE_MAGIC : BCRYPT_DSA_PUBLIC_MAGIC);
}
}

DsaKey::~DsaKey()
{
    if (_key)
        BCryptDestroyKey(_key);
    if (_algorithm)
        BCryptCloseAlgorithmProvider(_algorithm, 0);
}

std::unique_ptr<DsaKey> DsaKey::open()
{
    auto result = std::unique_ptr<DsaKey>(new DsaKey);
    if (!ok(BCryptOpenAlgorithmProvider(&result->_algorithm, BCRYPT_DSA_ALGORITHM, nullptr, 0)))
        return {};
    return result;
}

std::unique_ptr<DsaKey> DsaKey::generate(const QByteArray &parameters)
{
    if (!parameters.isEmpty()) {
        if (parameters.size() != int(sizeof(BCRYPT_DSA_PARAMETER_HEADER)) + 2 * KeyBytes)
            return {};
        BCRYPT_DSA_PARAMETER_HEADER header;
        std::memcpy(&header, parameters.constData(), sizeof(header));
        if (header.cbLength != ULONG(parameters.size()) || header.cbKeyLength != KeyBytes
            || header.dwMagic != BCRYPT_DSA_PARAMETERS_MAGIC)
            return {};
    }
    auto result = open();
    if (!result || !ok(BCryptGenerateKeyPair(result->_algorithm, &result->_key, KeyBytes * 8, 0)))
        return {};
    if (!parameters.isEmpty()
        && !ok(BCryptSetProperty(result->_key, BCRYPT_DSA_PARAMETERS,
                                 bytes(parameters.constData()), ULONG(parameters.size()), 0)))
        return {};
    if (!ok(BCryptFinalizeKeyPair(result->_key, 0)))
        return {};
    result->_private = true;
    return result;
}

std::unique_ptr<DsaKey> DsaKey::importBlob(const QCA::SecureArray &blob, bool privateKey)
{
    if (!validBlob(blob, privateKey))
        return {};
    auto result = open();
    if (!result || !ok(BCryptImportKeyPair(result->_algorithm, nullptr,
                                          privateKey ? BCRYPT_DSA_PRIVATE_BLOB : BCRYPT_DSA_PUBLIC_BLOB,
                                          &result->_key, bytes(blob.constData()), ULONG(blob.size()), 0)))
        return {};
    result->_private = privateKey;
    return result;
}

QCA::SecureArray DsaKey::exportBlob(bool privateKey) const
{
    if (!_key || (privateKey && !_private))
        return {};
    QCA::SecureArray result(blobSize(privateKey));
    ULONG written = 0;
    if (!ok(BCryptExportKey(_key, nullptr, privateKey ? BCRYPT_DSA_PRIVATE_BLOB : BCRYPT_DSA_PUBLIC_BLOB,
                            bytes(result.data()), ULONG(result.size()), &written, 0))
        || written != ULONG(result.size()) || !validBlob(result, privateKey))
        return {};
    return result;
}

QByteArray DsaKey::signDigest(const QCA::SecureArray &digest) const
{
    if (!_key || !_private || digest.size() != ScalarBytes)
        return {};
    QByteArray signature(SignatureBytes, 0);
    ULONG written = 0;
    if (!ok(BCryptSignHash(_key, nullptr, bytes(digest.constData()), ULONG(digest.size()),
                           bytes(signature.data()), ULONG(signature.size()), &written, 0))
        || written != ULONG(signature.size()))
        return {};
    return signature;
}

bool DsaKey::verifyDigest(const QCA::SecureArray &digest, const QByteArray &signature) const
{
    return _key && digest.size() == ScalarBytes && signature.size() == SignatureBytes
        && ok(BCryptVerifySignature(_key, nullptr, bytes(digest.constData()), ULONG(digest.size()),
                                    bytes(signature.constData()), ULONG(signature.size()), 0));
}

} // namespace wincryptoQCAPlugin
