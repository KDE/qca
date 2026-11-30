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

#include <QPointer>
#include <QThread>
#include <QTimer>

#include <functional>
#include <utility>

namespace opensslQCAPlugin {

enum class GenerationMode { Worker, Deferred };

// Generation never accesses the owning context from the worker thread.
class KeyMaker final : public QThread
{
public:
    using Generate = std::function<EVP_PKEY *()>;

    explicit KeyMaker(Generate generate) : generate_(std::move(generate)) {}
    ~KeyMaker() override { wait(); }

    EVP_PKEY *takeResult()
    {
        wait();
        return result_.release();
    }

private:
    void run() override { result_.reset(generate_()); }

    Generate generate_;
    PkeyPtr  result_;
};

template<class Derived, class Context, QCA::PKey::Type Type>
class KeyContext : public Context
{
public:
    explicit KeyContext(QCA::Provider *provider, EVP_PKEY *key = nullptr, bool isPrivate = false)
        : Context(provider), key_(key), private_(key && isPrivate)
    {
    }

    KeyContext(const KeyContext &from)
        : Context(from.provider()), key_(retainPkey(from.pkey())), private_(key_ && from.private_)
    {
    }

    QCA::Provider::Context *clone() const override
    {
        return new Derived(static_cast<const Derived &>(*this));
    }

    bool isNull() const override { return !key_; }
    QCA::PKey::Type type() const override { return Type; }
    bool isPrivate() const override { return private_; }
    bool canExport() const override { return true; }
    int bits() const override { return key_ ? EVP_PKEY_bits(key_.get()) : 0; }

    EVP_PKEY *pkey() const { return key_.get(); }

    void convertToPublic() override
    {
        if (private_) {
            if (auto *key = static_cast<Derived *>(this)->publicKey())
                setKey(key, false);
        }
    }

protected:
    // Takes ownership of one native key reference. Do not copy pending work.
    void setKey(EVP_PKEY *key, bool isPrivate)
    {
        ++generation_;
        maker_.reset();
        static_cast<Derived *>(this)->clearOperation();
        key_.reset(key);
        private_ = key && isPrivate;
    }

    // DH has no signature state; signing contexts provide their own reset.
    void clearOperation() {}

    void generateKey(KeyMaker::Generate generate, bool block, GenerationMode mode = GenerationMode::Worker)
    {
        setKey(nullptr, false);
        if (block) {
            setKey(generate(), true);
            return;
        }

        if (mode == GenerationMode::Deferred) {
            QTimer::singleShot(0, this, [this, generate = std::move(generate), generation = generation_] {
                if (generation != generation_)
                    return;
                setKey(generate(), true);
                emit this->finished();
            });
            return;
        }

        maker_ = std::make_unique<KeyMaker>(std::move(generate));
        QObject::connect(maker_.get(), &QThread::finished, this,
                         [this, worker = QPointer<KeyMaker>(maker_.get())] {
            // A replacement or destruction can discard a pending result.
            if (!worker || worker.data() != maker_.get())
                return;
            setKey(worker->takeResult(), true);
            emit this->finished();
        }, Qt::QueuedConnection);
        maker_->start();
    }

private:
    PkeyPtr                   key_;
    bool                      private_ = false;
    std::unique_ptr<KeyMaker> maker_;
    quint64                   generation_ = 0;
};

} // namespace opensslQCAPlugin
