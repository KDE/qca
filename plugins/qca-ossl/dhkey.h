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

#include "keycontext.h"
#include "qcaprovider.h"

#include <openssl/dh.h>

using namespace QCA;
namespace opensslQCAPlugin {

class DHKey final : public KeyContext<DHKey, DHContext, PKey::DH>
{
    using Base = KeyContext<DHKey, DHContext, PKey::DH>;
    friend Base;

public:
    using Base::Base;
    DHKey(const DHKey &from) : Base(from) {}
    SymmetricKey       deriveKey(const PKeyBase &theirs) override;
    void               createPrivate(const DLGroup &domain, bool block) override;
    void               createPrivate(const DLGroup &domain, const BigInteger &y, const BigInteger &x) override;
    void               createPublic(const DLGroup &domain, const BigInteger &y) override;
    DLGroup            domain() const override;

    BigInteger y() const override;
    BigInteger x() const override;

private:
    EVP_PKEY *publicKey() const;
};

}
