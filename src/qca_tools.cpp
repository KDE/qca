/*
 * Copyright (C) 2003-2007  Justin Karneges <justin@affinix.com>
 * Copyright (C) 2004,2005  Brad Hards <bradh@frogmouth.net>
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
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA
 * 02110-1301  USA
 *
 */

#include "qca_tools.h"

#include "qdebug.h"

#include "qca_securememory_p.h"

#include <cstdlib>
#include <cstring>
#include <new>

void *qca_secure_alloc(int bytes)
{
    if (bytes < 0)
        return nullptr;
    try {
        return QCA::secureAllocate(std::size_t(bytes));
    } catch (const std::bad_alloc &) {
        qFatal("QCA: secure memory allocation failed");
    }
}

void qca_secure_free(void *p)
{
    QCA::secureFree(p);
}

void *qca_secure_realloc(void *p, int bytes)
{
    if (bytes < 0)
        return nullptr;
    try {
        return QCA::secureReallocate(p, std::size_t(bytes));
    } catch (const std::bad_alloc &) {
        qFatal("QCA: secure memory allocation failed");
    }
}

namespace QCA {

// Secure or non-secure buffer, with a trailing zero byte.
struct alloc_info
{
    bool sec;
    char *data;
    int size;
    QByteArray *qbuf;
};

static bool ai_new(alloc_info *ai, int size, bool sec)
{
    if (size < 0)
        return false;
    alloc_info next {};
    next.size = size;
    next.sec = sec;
    if (size != 0) {
        if (sec)
            next.data = static_cast<char *>(secureAllocate(std::size_t(size) + 1));
        else {
            next.qbuf = new QByteArray(size, 0);
            next.data = next.qbuf->data();
        }
    }
    *ai = next;
    return true;
}

static bool ai_copy(alloc_info *ai, const alloc_info *from)
{
    if (!ai_new(ai, from->size, from->sec))
        return false;
    if (from->size != 0)
        std::memcpy(ai->data, from->data, from->size);
    return true;
}

static void ai_delete(alloc_info *ai)
{
    if (ai->sec)
        secureFree(ai->data);
    else
        delete ai->qbuf;
}

static bool ai_resize(alloc_info *ai, int new_size)
{
    if (new_size < 0)
        return false;
    if (new_size == ai->size)
        return true;
    if (ai->sec && new_size > 0) {
        ai->data           = static_cast<char *>(secureReallocate(ai->data, std::size_t(new_size) + 1));
        ai->size = new_size;
        ai->data[new_size] = '\0';
        return true;
    }
    if (!ai->sec && new_size > 0 && ai->qbuf) {
        ai->qbuf->resize(new_size);
        ai->data = ai->qbuf->data();
        ai->size = new_size;
        return true;
    }

    alloc_info next {};
    if (!ai_new(&next, new_size, ai->sec))
        return false;
    if (new_size > 0 && ai->size > 0)
        std::memcpy(next.data, ai->data, qMin(new_size, ai->size));
    ai_delete(ai);
    *ai = next;
    return true;
}

//----------------------------------------------------------------------------
// MemoryRegion
//----------------------------------------------------------------------------
static char blank[] = "";

class MemoryRegion::Private : public QSharedData
{
public:
    // Initialize all pointers and the size before ai_new() fills them.
    // Failed/empty allocations must remain safe for memcpy and destruction.
    alloc_info ai {};

    Private(int size, bool sec)
    {
        ai_new(&ai, size, sec);
    }

    Private(const QByteArray &from, bool sec)
    {
        ai_new(&ai, from.size(), sec);
        if (ai.size > 0)
            memcpy(ai.data, from.constData(), ai.size);
    }

    Private(const Private &from)
        : QSharedData(from)
    {
        ai_copy(&ai, &from.ai);
    }

    ~Private()
    {
        ai_delete(&ai);
    }

    bool resize(int new_size)
    {
        return ai_resize(&ai, new_size);
    }

    void setSecure(bool sec)
    {
        // if same mode, do nothing
        if (ai.sec == sec)
            return;

        alloc_info other {};
        ai_new(&other, ai.size, sec);
        if (ai.size > 0)
            memcpy(other.data, ai.data, ai.size);
        ai_delete(&ai);
        ai = other;
    }
};

MemoryRegion::MemoryRegion()
    : _secure(false)
    , d(nullptr)
{
}

MemoryRegion::MemoryRegion(const char *str)
    : _secure(false)
    , d(new Private(QByteArray::fromRawData(str, int(strlen(str))), false))
{
}

MemoryRegion::MemoryRegion(const QByteArray &from)
    : _secure(false)
    , d(new Private(from, false))
{
}

MemoryRegion::MemoryRegion(const MemoryRegion &from)
    : _secure(from._secure)
    , d(from.d)
{
}

MemoryRegion::~MemoryRegion()
{
}

MemoryRegion &MemoryRegion::operator=(const MemoryRegion &from)
{
    _secure = from._secure;
    d       = from.d;
    return *this;
}

MemoryRegion &MemoryRegion::operator=(const QByteArray &from)
{
    set(from, false);
    return *this;
}

bool MemoryRegion::isNull() const
{
    return (d ? false : true);
}

bool MemoryRegion::isSecure() const
{
    return _secure;
}

QByteArray MemoryRegion::toByteArray() const
{
    if (!d)
        return QByteArray();

    if (d->ai.sec) {
        QByteArray buf(d->ai.size, 0);
        if (d->ai.size > 0)
            memcpy(buf.data(), d->ai.data, d->ai.size);
        return buf;
    } else {
        if (d->ai.size > 0)
            return *(d->ai.qbuf);
        else
            return QByteArray((int)0, (char)0);
    }
}

MemoryRegion::MemoryRegion(bool secure)
    : _secure(secure)
    , d(nullptr)
{
}

MemoryRegion::MemoryRegion(int size, bool secure)
    : _secure(secure)
    , d(new Private(size, secure))
{
}

MemoryRegion::MemoryRegion(const QByteArray &from, bool secure)
    : _secure(secure)
    , d(new Private(from, secure))
{
}

char *MemoryRegion::data()
{
    if (!d)
        return blank;
    return d->ai.data;
}

const char *MemoryRegion::data() const
{
    if (!d)
        return blank;
    return d->ai.data;
}

const char *MemoryRegion::constData() const
{
    if (!d)
        return blank;
    return d->ai.data;
}

char &MemoryRegion::at(int index)
{
    return *(d->ai.data + index);
}

const char &MemoryRegion::at(int index) const
{
    return *(d->ai.data + index);
}

int MemoryRegion::size() const
{
    if (!d)
        return 0;
    return d->ai.size;
}

bool MemoryRegion::isEmpty() const
{
    if (!d)
        return true;
    return (d->ai.size > 0 ? false : true);
}

bool MemoryRegion::resize(int size)
{
    if (!d) {
        d = new Private(size, _secure);
        return true;
    }

    if (d->ai.size == size)
        return true;

    return d->resize(size);
}

void MemoryRegion::set(const QByteArray &from, bool secure)
{
    _secure = secure;

    if (!from.isEmpty())
        d = new Private(from, secure);
    else
        d = new Private(0, secure);
}

void MemoryRegion::setSecure(bool secure)
{
    _secure = secure;

    if (!d) {
        d = new Private(0, secure);
        return;
    }

    d->setSecure(secure);
}

//----------------------------------------------------------------------------
// SecureArray
//----------------------------------------------------------------------------
SecureArray::SecureArray()
    : MemoryRegion(true)
{
}

SecureArray::SecureArray(int size, char ch)
    : MemoryRegion(size, true)
{
    // ai_new fills with zeros for us
    if (ch != 0)
        fill(ch, size);
}

SecureArray::SecureArray(const char *str)
    : MemoryRegion(QByteArray::fromRawData(str, int(strlen(str))), true)
{
}

SecureArray::SecureArray(const QByteArray &a)
    : MemoryRegion(a, true)
{
}

SecureArray::SecureArray(const MemoryRegion &a)
    : MemoryRegion(a)
{
    setSecure(true);
}

SecureArray::SecureArray(const SecureArray &from)
    : MemoryRegion(from)
{
}

SecureArray::~SecureArray()
{
}

SecureArray &SecureArray::operator=(const SecureArray &from)
{
    MemoryRegion::operator=(from);
    return *this;
}

SecureArray &SecureArray::operator=(const QByteArray &from)
{
    MemoryRegion::set(from, true);
    return *this;
}

void SecureArray::clear()
{
    MemoryRegion::resize(0);
}

bool SecureArray::resize(int size)
{
    return MemoryRegion::resize(size);
}

char &SecureArray::operator[](int index)
{
    return at(index);
}

const char &SecureArray::operator[](int index) const
{
    return at(index);
}

char &SecureArray::at(int index)
{
    return MemoryRegion::at(index);
}

const char &SecureArray::at(int index) const
{
    return MemoryRegion::at(index);
}

char *SecureArray::data()
{
    return MemoryRegion::data();
}

const char *SecureArray::data() const
{
    return MemoryRegion::data();
}

const char *SecureArray::constData() const
{
    return MemoryRegion::constData();
}

int SecureArray::size() const
{
    return MemoryRegion::size();
}

bool SecureArray::isEmpty() const
{
    return MemoryRegion::isEmpty();
}

QByteArray SecureArray::toByteArray() const
{
    return MemoryRegion::toByteArray();
}

SecureArray &SecureArray::append(const SecureArray &a)
{
    const int oldsize = size();
    resize(oldsize + a.size());
    if (!a.isEmpty())
        memcpy(data() + oldsize, a.data(), a.size());
    return *this;
}

bool SecureArray::operator==(const MemoryRegion &other) const
{
    if (this == &other)
        return true;
    if (size() == other.size() && (size() == 0 || memcmp(data(), other.data(), size()) == 0))
        return true;
    return false;
}

SecureArray &SecureArray::operator+=(const SecureArray &a)
{
    return append(a);
}

void SecureArray::fill(char fillChar, int fillToPosition)
{
    const int len = (fillToPosition == -1) ? size() : qMin(fillToPosition, size());
    if (len > 0)
        memset(data(), (int)fillChar, len);
}

void SecureArray::set(const SecureArray &from)
{
    *this = from;
}

void SecureArray::set(const QByteArray &from)
{
    *this = from;
}

const SecureArray operator+(const SecureArray &a, const SecureArray &b)
{
    SecureArray c = a;
    return c.append(b);
}

}
