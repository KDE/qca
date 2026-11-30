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

#pragma once

#include "keyutils.h"

#include <openssl/evp.h>

using namespace QCA;

namespace opensslQCAPlugin {

// State of a streaming digest signature (or RSA raw signature), not a key owner.
class DigestSignature
{
public:
    void        clear();
    void        startSign(EVP_PKEY *key, const EVP_MD *type);
    void        startSignError();
    void        startVerify(EVP_PKEY *key, const EVP_MD *type);
    void        startVerifyError();
    void        update(const MemoryRegion &in);
    SecureArray endSign(EVP_PKEY *key);
    bool        endVerify(EVP_PKEY *key, const SecureArray &sig);

private:
    enum State { Idle, SignActive, SignError, VerifyActive, VerifyError };
    bool ensureDigestContext();

    MdCtxPtr    mdctx_;
    State       state = Idle;
    bool        raw_type = false;
    SecureArray raw;
};

}
