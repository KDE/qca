/*
 * Copyright (C) 2004-2007  Justin Karneges <justin@affinix.com>
 * Copyright (C) 2004-2006  Brad Hards <bradh@frogmouth.net>
 * Copyright (C) 2013-2016  Ivan Romanov <drizt@land.ru>
 * Copyright (C) 2017       Fabian Vogt <fabian@ritter-vogt.de>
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
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301, USA
 *
 */

#include "digestsignature.h"
#include "keyutils.h"

#include <openssl/rsa.h>

#include <limits>

namespace opensslQCAPlugin {

namespace {
static SecureArray rsaRawSign(EVP_PKEY *pkey, const SecureArray &input)
{
    PkeyCtxPtr context(newPkeyContext(pkey));
    if (!context || EVP_PKEY_sign_init(context.get()) <= 0 ||
        EVP_PKEY_CTX_set_rsa_padding(context.get(), RSA_PKCS1_PADDING) <= 0)
        return {};

    size_t outputSize = 0;
    if (EVP_PKEY_sign(context.get(),
                      nullptr,
                      &outputSize,
                      reinterpret_cast<const unsigned char *>(input.data()),
                      static_cast<size_t>(input.size())) <= 0 ||
        outputSize == 0 || outputSize > static_cast<size_t>(std::numeric_limits<int>::max()))
        return {};

    SecureArray output(static_cast<int>(outputSize));
    if (EVP_PKEY_sign(context.get(),
                      reinterpret_cast<unsigned char *>(output.data()),
                      &outputSize,
                      reinterpret_cast<const unsigned char *>(input.data()),
                      static_cast<size_t>(input.size())) <= 0 ||
        outputSize > static_cast<size_t>(output.size()))
        return {};

    output.resize(static_cast<int>(outputSize));
    return output;
}

static bool rsaRawVerifyRecover(EVP_PKEY *pkey, const SecureArray &signature, SecureArray *output)
{
    if (!output)
        return false;

    PkeyCtxPtr context(newPkeyContext(pkey));
    if (!context || EVP_PKEY_verify_recover_init(context.get()) <= 0 ||
        EVP_PKEY_CTX_set_rsa_padding(context.get(), RSA_PKCS1_PADDING) <= 0)
        return false;

    size_t outputSize = 0;
    if (EVP_PKEY_verify_recover(context.get(),
                                nullptr,
                                &outputSize,
                                reinterpret_cast<const unsigned char *>(signature.data()),
                                static_cast<size_t>(signature.size())) <= 0 ||
        outputSize > static_cast<size_t>(std::numeric_limits<int>::max()))
        return false;

    SecureArray recovered(static_cast<int>(outputSize));
    if (EVP_PKEY_verify_recover(context.get(),
                                reinterpret_cast<unsigned char *>(recovered.data()),
                                &outputSize,
                                reinterpret_cast<const unsigned char *>(signature.data()),
                                static_cast<size_t>(signature.size())) <= 0 ||
        outputSize > static_cast<size_t>(recovered.size()))
        return false;

    recovered.resize(static_cast<int>(outputSize));
    *output = recovered;
    return true;
}
} // namespace

void DigestSignature::clear()
{
    raw.clear();
    raw_type = false;
    state = Idle;
    if (mdctx_ && EVP_MD_CTX_reset(mdctx_.get()) != 1)
        mdctx_.reset();
}

bool DigestSignature::ensureDigestContext()
{
    if (!mdctx_)
        mdctx_.reset(EVP_MD_CTX_new());
    return bool(mdctx_);
}

void DigestSignature::startSign(EVP_PKEY *key, const EVP_MD *type)
{
    clear();
    if (!key) {
        state = SignError;
        return;
    }
    state = SignActive;
    raw_type = !type;
    if (type && (!ensureDigestContext() || EVP_SignInit_ex(mdctx_.get(), type, nullptr) != 1))
        startSignError();
}

void DigestSignature::startSignError()
{
    clear();
    state = SignError;
}

void DigestSignature::startVerify(EVP_PKEY *key, const EVP_MD *type)
{
    clear();
    if (!key) {
        state = VerifyError;
        return;
    }
    state = VerifyActive;
    raw_type = !type;
    if (type && (!ensureDigestContext() || EVP_VerifyInit_ex(mdctx_.get(), type, nullptr) != 1))
        startVerifyError();
}

void DigestSignature::startVerifyError()
{
    clear();
    state = VerifyError;
}

void DigestSignature::update(const MemoryRegion &in)
{
    if (state == SignActive || state == VerifyActive) {
        if (raw_type) {
            raw += in;
        } else if (state == SignActive) {
            if (EVP_SignUpdate(mdctx_.get(), in.data(), static_cast<unsigned int>(in.size())) != 1)
                startSignError();
        } else if (EVP_VerifyUpdate(mdctx_.get(), in.data(), static_cast<unsigned int>(in.size())) != 1) {
            startVerifyError();
        }
    }
}

SecureArray DigestSignature::endSign(EVP_PKEY *key)
{
    if (state != SignActive)
        return {};

    SecureArray output;
    if (raw_type) {
        if (EVP_PKEY_id(key) == EVP_PKEY_RSA)
            output = rsaRawSign(key, raw);
    } else {
        const int maximumSize = EVP_PKEY_size(key);
        if (maximumSize > 0) {
            output.resize(maximumSize);
            unsigned int outputSize = static_cast<unsigned int>(output.size());
            if (EVP_SignFinal(mdctx_.get(), reinterpret_cast<unsigned char *>(output.data()), &outputSize, key) == 1
                && outputSize <= static_cast<unsigned int>(output.size()))
                output.resize(static_cast<int>(outputSize));
            else
                output.clear();
        }
    }
    clear();
    return output;
}

bool DigestSignature::endVerify(EVP_PKEY *key, const SecureArray &sig)
{
    if (state != VerifyActive)
        return false;

    bool verified = false;
    if (raw_type) {
        SecureArray recovered;
        verified = EVP_PKEY_id(key) == EVP_PKEY_RSA
            && rsaRawVerifyRecover(key, sig, &recovered) && recovered == raw;
    } else {
        verified = EVP_VerifyFinal(mdctx_.get(),
                                   reinterpret_cast<const unsigned char *>(sig.data()),
                                   static_cast<unsigned int>(sig.size()), key) == 1;
    }
    clear();
    return verified;
}

} // namespace opensslQCAPlugin
