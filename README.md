# QCA3 — Qt Cryptographic Architecture 3

**QCA3 (QCA 3.x)** is an open-source, general-purpose C++ cryptography library for Qt 5 and Qt 6. It is the independently maintained ABI-major-3 fork of [KDE QCA](https://invent.kde.org/libraries/qca), with an extensible provider architecture and native cryptographic backends. It is not an official KDE QCA 3 release.

[Project website](https://psi-im.github.io/qca/) · [Releases and SDKs](https://github.com/psi-im/qca/releases) · [Installation](INSTALL) · [Issues](https://github.com/psi-im/qca/issues)

## Why QCA3?

- A single Qt/C++ API for cryptographic primitives, keys, certificates, secure memory, TLS/DTLS, SASL and other security services, with backend-specific capabilities.
- OpenSSL provider (`qca-ossl`), native Windows cryptography (`qca-wincrypto`, CNG/Schannel), and SASL providers (`qca-cyrus-sasl`, `qca-wingss`).
- Modern cryptographic capabilities including SHA-3, BLAKE2b, AES-GCM, Ed25519, Argon2id, TLS channel binding, DTLS and DTLS-SRTP, depending on the selected provider and platform.
- Native Windows cryptographic operations without an OpenSSL dependency where supported; Android system certificate store integration.
- Linux, Windows, macOS and Android CI; separate Linux ASan, LSan, UBSan and TSan test configurations.

The available operations depend on the provider and its version. Applications should query QCA capabilities at runtime and handle unsupported operations explicitly. See the [Windows provider audit](docs/wincrypto-audit.md) and [native DH limitations](plugins/qca-wincrypto/DH.md). Some capabilities on master may not yet be in the latest tagged release.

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
