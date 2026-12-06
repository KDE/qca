# QCA3 — Qt Cryptographic Architecture 3

**QCA3 (QCA 3.x)** is an open-source, general-purpose C++ cryptography library for Qt 5 and Qt 6. It is the independently maintained ABI-major-3 fork of [KDE QCA](https://invent.kde.org/libraries/qca), with an extensible provider architecture and native cryptographic backends. It is not an official KDE QCA 3 release.

[Project website](https://psi-im.github.io/qca/) · [Releases and SDKs](https://github.com/psi-im/qca/releases) · [Installation](INSTALL) · [Issues](https://github.com/psi-im/qca/issues)

## Why QCA3?

QCA3 retains QCA2's provider-based Qt/C++ API for cryptographic primitives, keys, certificates, secure memory, TLS, SASL and other security services. The following are extensions and improvements over the upstream QCA 2.x line:

- **Secure peer-to-peer transport.** Working DTLS in the OpenSSL and Windows Schannel providers, including datagram boundaries and MTU handling, plus DTLS-SRTP (RFC 5764) profile negotiation and key export. These extensions provide the cryptographic transport foundation for WebRTC-style audio/video calls and SCTP data channels, including P2P file transfer.
- **Modern authentication.** TLS channel binding (including TLS 1.3 exporter binding where supported) and SCRAM-SHA-1/256/384/512 with their channel-binding (+PLUS) variants through Cyrus SASL.
- **Native Windows cryptography without OpenSSL.** The legacy CryptoAPI-based WinCrypto provider has been rewritten around CNG, Crypt32 and Schannel. It now supports a much wider range of operations, including AES-GCM, RSA, DSA, certificate validation, stream TLS and DTLS. Native-only builds can use Cyrus SASL without linking OpenSSL.
- **Expanded cryptographic API.** SHA-3 and BLAKE2b hashing, Ed25519 key generation, signing, verification and PEM/DER key I/O in the OpenSSL provider. Qt 6 also gains a QByteArrayView hash-input overload.
- **Android system trust.** Use Android's system certificate store through the platform TrustManagerFactory rather than relying on a certificate bundle copied from the build host.
- **Independent ABI and deployment.** Distinct library, header, tool and provider paths and incompatible-plugin rejection before loading allow QCA3 to coexist with QCA2. Ready-to-use SDK archives and selected Linux DEB packages simplify deployment.
- **Reliability and security maintenance.** Fixes for key-store initialization deadlocks, TLS/DTLS state handling, protected-memory allocation and provider resource lifetime. Continued OpenSSL compatibility work, including OpenSSL 4.x, cross-platform CI and interoperability regression tests.

Current development (not yet in the v3.3.0 release): provider-independent Argon2id password-based key derivation, including a portable fallback; native finite-field DH in the Windows provider; and full Linux ASan/LSan/UBSan and TSan test suites with fixes for detected defects.

DTLS-SRTP exports keying material; SRTP/SRTCP packet protection, ICE and SCTP are outside QCA's scope. The available operations depend on the provider, platform and version. Applications should query QCA capabilities at runtime and handle unsupported operations explicitly. See the [Windows provider audit](docs/wincrypto-audit.md) and [native DH limitations](plugins/qca-wincrypto/DH.md).

## Platforms — one Qt crypto API, from desktop to mobile

QCA3 brings a common C++ cryptographic API to a broad range of operating systems, with native cryptographic backends where available. Build from source or use the published packages and SDKs.

| Platform | Architecture / Qt | Availability |
| --- | --- | --- |
| Linux | x86-64, Qt 5 / Qt 6 | Source builds and CI, including `qca-ossl` with LibreSSL 4.4 on Qt 6; selected Debian and Ubuntu packages |
| Windows | x86-64, Qt 5 / Qt 6 | SDKs and CI; native CNG, Crypt32 and Schannel providers, including OpenSSL-free configurations |
| macOS | Intel and Apple Silicon, Qt 6 | SDKs for both architectures; Intel CI |
| Android | ARM64, x86 and x86-64, Qt 6 | SDKs; Android emulator testing and native platform cryptography |
| FreeBSD 14.5 | x86-64, Qt 6 | Source builds and CTest in CI with OpenSSL |
| OpenBSD 8.0 | x86-64, Qt 6 | Source builds and CTest in CI with base-system LibreSSL and packaged OpenSSL 3.5 |
| Haiku R1 Beta 6 | x86-64, Qt 6 | Source builds and CTest in CI with OpenSSL |

[Release downloads](https://github.com/psi-im/qca/releases) · [Build and test CI](https://github.com/psi-im/qca/actions/workflows/ci.yml) · [LibreSSL on Linux](https://github.com/psi-im/qca/actions/workflows/libressl.yml) · [BSD and Haiku portability CI](https://github.com/psi-im/qca/actions/workflows/portability.yml)

The matrix describes tested or targeted configurations, not exclusive architecture or operating-system requirements. BSD and Haiku are currently source-build targets, not published SDKs. Provider availability and supported cryptographic operations vary by platform.

With LibreSSL 4.4, `qca-ossl` supports client SNI and servers with a certificate
configured before starting the handshake. Server-side certificate selection
through `TLS::hostNameReceived()` requires a backend with a pausable ClientHello
callback. TLS 1.3 cipher constraints require the backend's cipher-suite setter.
Certificate validation follows LibreSSL's validity encoding rules, including
the use of UTCTime for dates before 2050. Native DSA private key storage is
managed and wiped by LibreSSL and is outside QCA's protected allocator.
Use one SSL implementation per process when shared libraries expose
unversioned symbols. The provider refuses to load if its libcrypto version
query resolves to a different ABI family.

On Linux, [qca-ossl can also be built with BoringSSL](plugins/qca-ossl/README)
as an opt-in loadable module with private static linkage.
[BoringSSL on Linux CI](https://github.com/psi-im/qca/actions/workflows/boringssl.yml)

## QCA 3 vs QCA 2

QCA3 deliberately uses a distinct ABI major and separate library, headers, tools, CMake packages, pkg-config files and plugin installation paths. QCA 2 and QCA 3 can be installed side by side. Rebuild applications and providers against the intended ABI; do not mix QCA2 and QCA3 provider binaries. Qt's major version is independent of QCA's major version.

With Qt 6 and the default suffix:

| Interface | Name |
| --- | --- |
| Library | `qca3-qt6` |
| CMake package | `Qca3-qt6` |
| CMake target | `Qca3::Qca` |
| pkg-config | `qca3-qt6` |
| Tool | `qcatool3-qt6` |

## Use QCA3 in a Qt application

```cmake
find_package(Qca3-qt6 CONFIG REQUIRED)
target_link_libraries(my_target PRIVATE Qca3::Qca)
```

```cpp
#include <QtCrypto>

QCA::Initializer init;
// Keep the initializer alive for the lifetime of QCA objects.
```

Install the matching provider(s) for the algorithms and protocols used by your application. For Qt 5 builds with the default suffix, select `Qca3-qt5`.

## Install or build

Download source archives and platform SDKs from [GitHub Releases](https://github.com/psi-im/qca/releases). Release assets include selected Linux DEB packages and Windows, macOS and Android SDK archives. Build from a release tag for reproducible production builds.

For example, with Qt 6, CMake, a C++ compiler and OpenSSL development files installed:

```sh
git clone https://github.com/psi-im/qca.git
cd qca
cmake -S . -B build -DBUILD_WITH_QT6=ON -DBUILD_PLUGINS=ossl
cmake --build build --parallel
ctest --test-dir build --output-on-failure
cmake --install build
```

See [INSTALL](INSTALL) for provider selection, installation paths, Qt 5 and Android options.

## License and history

QCA is licensed under the GNU Lesser General Public License; see [COPYING](COPYING). Individual components retain their own license notices. QCA was originally developed by Justin Karneges. This fork welcomes contributions and reproducible bug reports. See the [historical README](README) for earlier changes and credits.
