# Debian packages

Install the build dependencies listed in debian/control. On Ubuntu or Debian:

    sudo apt install build-essential debhelper cmake ninja-build qt6-base-dev libssl-dev libsasl2-dev ca-certificates pkgconf dpkg-dev git

Build binary packages from the repository root:

    debian/build-deb

The helper builds the committed HEAD, using the current Debian packaging files,
and writes packages to debs/ and debug symbols to debs/symbols/. An optional
source ref and output directory can be supplied. No root access is needed for
the build. The working checkout and its changelog are not modified.

For a conventional Debian build of the working tree (including uncommitted
changes), use dpkg-buildpackage -b -us -uc. The package version in that case
comes from debian/changelog.

To prepare an unsigned source package for a distribution, run
debian/prepare-source with the exact release tag, distribution codename,
Debian revision and output directory. Sign and upload separately.
