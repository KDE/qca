/*
 * Copyright (C) 2003-2008  Justin Karneges <justin@affinix.com>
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

#include "qca_support.h"

#include "qca_safeobj.h"
#include <QDir>
#include <QFileInfo>
#include <QFileSystemWatcher>
#include <QList>
#ifdef Q_OS_HAIKU
#include <QFile>
#include <QMutex>

#include <Looper.h>
#include <Message.h>
#include <NodeMonitor.h>
#include <sys/stat.h>

#include <atomic>
#include <memory>
#endif

namespace QCA {

// this gets us DOR-SS and SR, provided we delete the object between uses.
// we assume QFileSystemWatcher complies to DS,NE.
class QFileSystemWatcherRelay : public QObject
{
    Q_OBJECT
public:
    QFileSystemWatcher *watcher;

    QFileSystemWatcherRelay(QFileSystemWatcher *_watcher, QObject *parent = nullptr)
        : QObject(parent)
        , watcher(_watcher)
    {
        connect(watcher,
                &QFileSystemWatcher::directoryChanged,
                this,
                &QFileSystemWatcherRelay::directoryChanged,
                Qt::QueuedConnection);
        connect(watcher,
                &QFileSystemWatcher::fileChanged,
                this,
                &QFileSystemWatcherRelay::fileChanged,
                Qt::QueuedConnection);
    }

Q_SIGNALS:
    void directoryChanged(const QString &path);
    void fileChanged(const QString &path);
};

//----------------------------------------------------------------------------
// DirWatch
//----------------------------------------------------------------------------
class DirWatch::Private : public QObject
{
    Q_OBJECT
public:
    DirWatch                *q;
    QFileSystemWatcher      *watcher;
    QFileSystemWatcherRelay *watcher_relay;
    QString                  dirName;

    Private(DirWatch *_q)
        : QObject(_q)
        , q(_q)
        , watcher(nullptr)
        , watcher_relay(nullptr)
    {
    }

public Q_SLOTS:
    void watcher_changed(const QString &path)
    {
        Q_UNUSED(path);
        emit q->changed();
    }
};

DirWatch::DirWatch(const QString &dir, QObject *parent)
    : QObject(parent)
{
    d = new Private(this);
    setDirName(dir);
}

DirWatch::~DirWatch()
{
    delete d;
}

QString DirWatch::dirName() const
{
    return d->dirName;
}

void DirWatch::setDirName(const QString &dir)
{
    if (d->watcher) {
        delete d->watcher;
        delete d->watcher_relay;
        d->watcher       = nullptr;
        d->watcher_relay = nullptr;
    }

    d->dirName = dir;

    if (!d->dirName.isEmpty() && QFileInfo(d->dirName).isDir()) {
        d->watcher       = new QFileSystemWatcher(this);
        d->watcher_relay = new QFileSystemWatcherRelay(d->watcher, this);
        connect(d->watcher_relay, &QFileSystemWatcherRelay::directoryChanged, d, &Private::watcher_changed);

        d->watcher->addPath(d->dirName);
    }
}

//----------------------------------------------------------------------------
// FileWatch
//----------------------------------------------------------------------------

#ifdef Q_OS_HAIKU
static std::shared_ptr<BLooper> haikuWatchLooper()
{
    static QMutex                 mutex;
    static std::weak_ptr<BLooper> sharedLooper;
    const QMutexLocker            lock(&mutex);
    if (auto looper = sharedLooper.lock())
        return looper;

    // All active watches share one thread blocked on the Haiku message port.
    // Quit waits for the thread and destroys the BLooper.
    auto looper = std::shared_ptr<BLooper>(new BLooper("QCA file watcher"), [](BLooper *loop) {
        if (loop->IsLocked() || loop->Lock())
            loop->Quit();
    });
    if (looper->Sem() < B_OK || !BMessenger(looper.get()).IsValid() || looper->Run() < B_OK)
        return {};
    sharedLooper = looper;
    return looper;
}

class HaikuFileWatch : public QObject
{
    Q_OBJECT
public:
    HaikuFileWatch(const QString &path, QObject *parent)
        : QObject(parent)
        , filePath(QFile::encodeName(path))
    {
        const auto  directoryPath = QFile::encodeName(QFileInfo(path).absolutePath());
        struct stat directory {};
        if (::stat(directoryPath.constData(), &directory) != 0 || !S_ISDIR(directory.st_mode))
            return;

        looper = haikuWatchLooper();
        if (!looper || !looper->Lock())
            return;
        looper->AddHandler(&handler);
        // A directory watch survives replacement of the file at this path.
        const node_ref directoryNode(directory.st_dev, directory.st_ino);
        if (watch_node(&directoryNode, B_WATCH_DIRECTORY, &handler) == B_OK)
            updateFile();
        else
            looper->RemoveHandler(&handler);
        looper->Unlock();
    }

    ~HaikuFileWatch() override
    {
        if (looper && looper->Lock()) {
            if (handler.Looper()) {
                stop_watching(&handler);
                looper->RemoveHandler(&handler);
            }
            looper->Unlock();
        }
    }

Q_SIGNALS:
    void changed();

private:
    class NodeHandler : public BHandler
    {
    public:
        explicit NodeHandler(HaikuFileWatch *watch)
            : watch(watch)
        {
        }

        void MessageReceived(BMessage *message) override
        {
            if (message->what == B_NODE_MONITOR)
                watch->scheduleUpdate();
            else
                BHandler::MessageReceived(message);
        }

    private:
        HaikuFileWatch *const watch;
    };

    void scheduleUpdate()
    {
        if (updatePending.exchange(true))
            return;

        // Deliver on the Qt thread and discard queued work when the watch is
        // destroyed or retargeted.
        QMetaObject::invokeMethod(
            this,
            [this] {
                updatePending = false;
                if (updateFile())
                    emit changed();
            },
            Qt::QueuedConnection);
    }

    bool updateFile()
    {
        struct stat    current {};
        const bool     exists = ::stat(filePath.constData(), &current) == 0;
        const node_ref node(current.st_dev, current.st_ino);
        if (watchingFile && (!exists || node != watchedNode)) {
            watch_node(&watchedNode, B_STOP_WATCHING, &handler);
            watchingFile = false;
        }
        if (exists && !watchingFile) {
            watchingFile = watch_node(&node, B_WATCH_NAME | B_WATCH_STAT | B_WATCH_INTERIM_STAT, &handler) == B_OK;
            watchedNode  = node;
        }

        const bool different = exists != fileExists ||
            (exists &&
             (current.st_dev != previous.st_dev || current.st_ino != previous.st_ino ||
              current.st_size != previous.st_size || current.st_mtim.tv_sec != previous.st_mtim.tv_sec ||
              current.st_mtim.tv_nsec != previous.st_mtim.tv_nsec ||
              current.st_ctim.tv_sec != previous.st_ctim.tv_sec ||
              current.st_ctim.tv_nsec != previous.st_ctim.tv_nsec));
        fileExists = exists;
        previous   = current;
        return different;
    }

    const QByteArray         filePath;
    NodeHandler              handler {this};
    std::shared_ptr<BLooper> looper;
    std::atomic<bool>        updatePending {false};
    node_ref                 watchedNode;
    struct stat              previous {};
    bool                     fileExists   = false;
    bool                     watchingFile = false;
};
#endif

class FileWatch::Private : public QObject
{
    Q_OBJECT
public:
    FileWatch               *q;
    QFileSystemWatcher      *watcher;
    QFileSystemWatcherRelay *watcher_relay;
    QString                  fileName; // file (optionally w/ path) as provided by user
    QString                  filePath; // absolute path of file, calculated by us
    bool                     fileExisted;
#ifdef Q_OS_HAIKU
    HaikuFileWatch *nativeWatcher = nullptr;
#endif

    Private(FileWatch *_q)
        : QObject(_q)
        , q(_q)
        , watcher(nullptr)
        , watcher_relay(nullptr)
    {
    }

    void start(const QString &_fileName)
    {
        fileName = _fileName;
#ifdef Q_OS_HAIKU
        if (!fileName.isEmpty()) {
            nativeWatcher = new HaikuFileWatch(QFileInfo(fileName).absoluteFilePath(), this);
            connect(nativeWatcher, &HaikuFileWatch::changed, q, &FileWatch::changed);
        }
        return;
#endif

        watcher       = new QFileSystemWatcher(this);
        watcher_relay = new QFileSystemWatcherRelay(watcher, this);
        connect(watcher_relay, &QFileSystemWatcherRelay::directoryChanged, this, &Private::dir_changed);
        connect(watcher_relay, &QFileSystemWatcherRelay::fileChanged, this, &Private::file_changed);

        QFileInfo fi(fileName);
        fi.makeAbsolute();
        filePath       = fi.filePath();
        const QDir dir = fi.dir();

        // we watch both the directory and the file itself.  the
        //   reason we watch the directory is so we can detect when
        //   the file is deleted/created

        // we don't bother checking for dir existence before adding,
        //   since there isn't an atomic way to do both at once.  if
        //   it turns out that the dir doesn't exist, then the
        //   monitoring will just silently not work at all.

        watcher->addPath(dir.path());

        // can't watch for non-existent directory
        if (!watcher->directories().contains(dir.path())) {
            stop();
            return;
        }

        // save whether or not the file exists
        fileExisted = fi.exists();

        // add only if file existent
        // if no it will be added on directoryChanged signal
        if (fileExisted)
            watcher->addPath(filePath);

        // TODO: address race conditions and think about error
        //   reporting instead of silently failing.  probably this
        //   will require a Qt API update.
    }

    void stop()
    {
#ifdef Q_OS_HAIKU
        delete nativeWatcher;
        nativeWatcher = nullptr;
#endif
        if (watcher) {
            delete watcher;
            delete watcher_relay;
            watcher       = nullptr;
            watcher_relay = nullptr;
        }

        fileName.clear();
        filePath.clear();
    }

private Q_SLOTS:
    void dir_changed(const QString &path)
    {
        Q_UNUSED(path);
        QFileInfo  fi(filePath);
        const bool exists = fi.exists();
        if (exists && !fileExisted) {
            // this means the file was created.  put a
            //   watch on it.
            fileExisted = true;
            watcher->addPath(filePath);
            emit q->changed();
        }
    }

    void file_changed(const QString &path)
    {
        Q_UNUSED(path);
        QFileInfo fi(filePath);
        if (!fi.exists() && !fileExisted) {
            // Got a file changed signal on a file that does not exist
            // and is not actively watched. This happens when we
            // previously watched a file but it was deleted and after
            // the original deletion changed-signal we get another one
            // (for example because of bad signal timing). In this scenario
            // we must ignore the change as the change, whatever it may
            // have been, is of no interest to us because we don't watch
            // the file and furthermore the file does not even exist.
            return;
        } else if (!fi.exists()) {
            fileExisted = false;
        };
        emit q->changed();
    }
};

FileWatch::FileWatch(const QString &file, QObject *parent)
    : QObject(parent)
{
    d = new Private(this);
    d->start(file);
}

FileWatch::~FileWatch()
{
    delete d;
}

QString FileWatch::fileName() const
{
    return d->fileName;
}

void FileWatch::setFileName(const QString &file)
{
    d->stop();
    d->start(file);
}

}

#include "dirwatch.moc"
