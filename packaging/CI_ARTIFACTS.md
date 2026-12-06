# QCA3 CI artifacts

The workflows are intentionally split by responsibility.

## Build and test

`.github/workflows/ci.yml` verifies that QCA builds on Linux, Windows, macOS and
Android. The required provider set includes `ossl;cyrus-sasl`, plus
`android` for Android SDK builds. This workflow
does not publish SDK or package artifacts.

Linux uses the distribution Cyrus SASL. Windows, macOS and Android consume the
static dependency bundles described below.

## Cyrus SASL dependency bundles

`.github/workflows/deps-cyrus-sasl.yml` is both a reusable and manually triggered dependency
build. It creates the prerelease tag
`deps-cyrus-sasl-${CYRUS_VERSION}-${CYRUS_REVISION}` and publishes one static
bundle per non-Linux target as release assets. The Windows source repository,
commit and bundle revision come from `cyrus_sasl_windows` in
`dependencies.lock.json`. Its assets use the release tag for that revision.

The bundle contains a static Cyrus SASL with only the mechanisms QCA needs:

- PLAIN
- SCRAM

Source preparation fetches the exact commit selected for each bundle.
The macOS and Android recipe regenerates the Autotools files with `autoreconf`.

On macOS and Android the upstream autotools static-plugin support is used with
`-std=gnu17` and `-fPIC`; the build also follows Gentoo's compatibility choices
including `--disable-macos-framework`, `--disable-cmulocal`, `--disable-krb4`,
`--with-dblib=none` and `--with-sphinx-build=no`. Cross builds explicitly set
`CC_FOR_BUILD`. Android is pinned to NDK r27c (27.2.12479018), matching Qt 6.10.
Because every object in these QCA bundles is intentionally PIC, source
preparation reverts the single Gentoo avoid-PIC-overwrite change that would
otherwise append the static mechanisms to a throw-away top-level archive rather
than `lib/.libs/libsasl2.a`. The build checks all six required client/server
mechanism entry points before installation.

On macOS and Android the static Cyrus bundle leaves OpenSSL references
for the final `qca-cyrus-sasl` link. macOS uses Homebrew's shared OpenSSL,
and the Android dependency build uses a private
shared OpenSSL sysroot with its static `libcrypto.a`/`libssl.a` archives removed
before Cyrus is configured and verified. The shipped QCA Android build then
links `OpenSSL::Crypto`/`OpenSSL::SSL` from KDAB `android_openssl` as shared
libraries.

On Windows `packaging/cyrus-sasl/patch-windows-static.py` adds a real
`libsasl2-static.lib` target to the upstream NMake build and explicitly compiles
the PLAIN and SCRAM mechanisms with SASLprep. The bundle uses CNG for SCRAM.
Upstream's `NO_STATIC_PLUGINS` define is intentionally retained so its Windows
`config.h` does not implicitly enable unrelated mechanisms.

Existing release assets are immutable. Update `cyrus_sasl_windows.revision`
when the Windows recipe or source changes. Other platforms use
`CYRUS_REVISION`.

Trusted CI/package runs call this workflow automatically. Existing assets are
reused and only missing bundles are built. It can still be run manually when
prebuilding a new dependency revision.

## Packages and SDKs

`.github/workflows/packages.yml` publishes Actions artifacts suitable for
consumer CI:

- Ubuntu 24.04 `.deb` packages:
  - `libqca3-qt6-3`
  - `libqca3-qt6-dev`
  - `libqca3-qt6-plugins`
  - `qca3-qt6-utils`
- Windows x64 QCA3 SDK archive
- macOS arm64 and x86_64 QCA3 SDK archives
- Android QCA3 SDK archives for arm64-v8a, armeabi-v7a, x86_64 and x86

The packaging jobs require both `qca-ossl` and `qca-cyrus-sasl`. Non-Linux
jobs also verify that `qca-cyrus-sasl` has no shared Cyrus SASL runtime
dependency.


## Bootstrap order

The static Cyrus SASL release is intentionally independent of normal QCA CI.
After changing the Cyrus source or bundle recipe, bump the revision for the affected bundles.
Trusted `ci.yml` and `packages.yml` runs invoke the reusable dependency workflow
before the desktop and Android jobs. Pull requests from forks require the
corresponding dependency assets to exist already.


## Automatic dependency bootstrap

`deps-cyrus-sasl.yml` is both manually runnable and a reusable workflow.
`packages.yml` calls it before desktop/Android packaging. Existing release assets are reused; only missing assets are built and uploaded.
Normal CI also bootstraps missing assets on master pushes, manual runs and
pull requests from the same repository. Pull requests from forks perform a
read-only availability check.

The dependency workflow is concurrency-serialized so simultaneous CI and package runs reuse the same published bundles.

## Test workflow selection

Build and test (`ci.yml`) remains the baseline Linux, Windows (Qt5 and Qt6,
native-only CNG/SSPI shared and static), Intel macOS and Android check.
Android native-only smoke tests include BigInteger checks; do not run a second
copy from arithmetic.yml.

Specialized workflows retain manual dispatch and run automatically on relevant
changes: arithmetic.yml (core arithmetic, secure memory and build configuration),
sanitizers.yml (shared core, Linux providers and tests), argon2id.yml (KDF and
OpenSSL compatibility on Debian 13), and debian-packaging.yml (Debian recipes).
Before a release, run the specialized workflows on the reviewed master SHA
when there is no successful applicable run for that SHA. Keep the full release
SDK and Debian package matrix unchanged.

The LibreSSL workflow builds a checksum-pinned LibreSSL release on Linux, checks
the provider's runtime linkage and runs CTest. Changes to relevant source and
test files trigger it on pull requests. It can also run manually.

FreeBSD 14.5, OpenBSD 8.0 and Haiku R1 Beta 6 use isolated QEMU guests on Ubuntu runners.
The portability workflow runs manually (and when its own recipe changes), using
system Qt6 and OpenSSL on FreeBSD/Haiku. OpenBSD runs separate jobs for
base-system LibreSSL and packaged OpenSSL. These jobs check compilation,
provider linkage and CTest. The workflow does not publish SDKs.
