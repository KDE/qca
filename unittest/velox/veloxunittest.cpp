/**
 * Copyright (C) 2006 Brad Hards <bradh@frogmouth.net>
 * Copyright (C) 2026 QCA contributors
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *
 * 1. Redistributions of source code must retain the above copyright
 *   notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *   notice, this list of conditions and the following disclaimer in the
 *   documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
 * IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
 * NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
 * THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

#include <QSignalSpy>
#include <QTest>
#include <QtCrypto>

#ifdef QT_STATICPLUGIN
#include "import_plugins.h"
#endif

namespace {

const QString qcaOsslProvider = QStringLiteral("qca-ossl");
const QString defaultHostName = QStringLiteral("default.sni.qca.test");

QCA::Certificate loadCertificate(const QString &identity)
{
    return QCA::Certificate::fromPEMFile(QStringLiteral("velox-certs/%1.crt").arg(identity), nullptr, qcaOsslProvider);
}

QCA::PrivateKey loadPrivateKey(const QString &identity)
{
    return QCA::PrivateKey::fromPEMFile(
        QStringLiteral("velox-certs/%1.key").arg(identity), QCA::SecureArray(), nullptr, qcaOsslProvider);
}

} // namespace

class VeloxUnitTest : public QObject
{
    Q_OBJECT

private Q_SLOTS:
    void initTestCase();
    void sni_data();
    void sni();

private:
    QCA::Initializer m_init;
    QCA::Certificate m_rootCertificate;
};

void VeloxUnitTest::initTestCase()
{
    QVERIFY2(QCA::isSupported("tls", qcaOsslProvider), qPrintable(QCA::pluginDiagnosticText()));
    m_rootCertificate = loadCertificate(QStringLiteral("root"));
    QVERIFY(!m_rootCertificate.isNull());
}

void VeloxUnitTest::sni_data()
{
    QTest::addColumn<QString>("identity");
    QTest::newRow("default") << QStringLiteral("default");
#ifdef HAVE_OPENSSL_CLIENT_HELLO_CB
    for (const char *identity : {"alice", "bob", "carol", "dave", "mallory", "ivan"})
        QTest::newRow(identity) << QString::fromLatin1(identity);
#endif
}

void VeloxUnitTest::sni()
{
    QFETCH(QString, identity);
    const QString hostName            = identity + QStringLiteral(".sni.qca.test");
    const auto    expectedCertificate = loadCertificate(identity);
    const auto    expectedKey         = loadPrivateKey(identity);
    const auto    defaultCertificate  = loadCertificate(QStringLiteral("default"));
    const auto    defaultKey          = loadPrivateKey(QStringLiteral("default"));
    QVERIFY(!expectedCertificate.isNull() && !expectedKey.isNull());
    QVERIFY(!defaultCertificate.isNull() && !defaultKey.isNull());

    QCA::TLS client(QCA::TLS::Stream, nullptr, qcaOsslProvider);
    QCA::TLS server(QCA::TLS::Stream, nullptr, qcaOsslProvider);
    QVERIFY(client.canSetHostName());

    QCA::CertificateCollection trusted;
    trusted.addCertificate(m_rootCertificate);
    client.setTrustedCertificates(trusted);
    server.setCertificate(QCA::CertificateChain(defaultCertificate), defaultKey);

    // Forward TLS records directly. QtNetwork can bring another SSL
    // implementation into the process through its own dependencies.
    connect(&client, &QCA::TLS::readyReadOutgoing, &server, [&] { server.writeIncoming(client.readOutgoing()); });
    connect(&server, &QCA::TLS::readyReadOutgoing, &client, [&] { client.writeIncoming(server.readOutgoing()); });
    connect(&client, &QCA::TLS::handshaken, &client, &QCA::TLS::continueAfterStep);
    connect(&server, &QCA::TLS::handshaken, &server, &QCA::TLS::continueAfterStep);
    connect(&server, &QCA::TLS::hostNameReceived, &server, [&] {
        if (server.hostName() == hostName && hostName != defaultHostName)
            server.setCertificate(QCA::CertificateChain(expectedCertificate), expectedKey);
        server.continueAfterStep();
    });

    QSignalSpy serverNameSpy(&server, &QCA::TLS::hostNameReceived);
    QSignalSpy clientHandshake(&client, &QCA::TLS::handshaken);
    QSignalSpy serverHandshake(&server, &QCA::TLS::handshaken);
    QSignalSpy clientError(&client, &QCA::TLS::error);
    QSignalSpy serverError(&server, &QCA::TLS::error);

    server.startServer();
    client.startClient(hostName);

    QTRY_VERIFY_WITH_TIMEOUT(!clientError.isEmpty() || !serverError.isEmpty() ||
                                 (!clientHandshake.isEmpty() && !serverHandshake.isEmpty()),
                             5000);
    QVERIFY2(clientError.isEmpty(), qPrintable(QString::number(client.errorCode())));
    QVERIFY2(serverError.isEmpty(), qPrintable(QString::number(server.errorCode())));
    QCOMPARE(clientHandshake.count(), 1);
    QCOMPARE(serverHandshake.count(), 1);
    QCOMPARE(client.peerIdentityResult(), QCA::TLS::Valid);

    const auto chain = client.peerCertificateChain();
    QVERIFY(!chain.isEmpty());
    QVERIFY(chain.primary().matchesHostName(hostName));
    QVERIFY(chain.primary() == expectedCertificate);

#ifdef HAVE_OPENSSL_CLIENT_HELLO_CB
    QCOMPARE(serverNameSpy.count(), 1);
    QCOMPARE(server.hostName(), hostName);
#else
    QCOMPARE(serverNameSpy.count(), 0);
#endif

    const auto binding = client.defaultChannelBindingType();
    QVERIFY(!binding.isEmpty());
    QCOMPARE(server.defaultChannelBindingType(), binding);
    const auto value = client.channelBinding(binding);
    QVERIFY(!value.isEmpty());
    QCOMPARE(server.channelBinding(binding), value);
}

QTEST_GUILESS_MAIN(VeloxUnitTest)

#include "veloxunittest.moc"
