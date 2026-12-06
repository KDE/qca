#!/bin/sh
# SPDX-License-Identifier: BSD-3-Clause
set -eu
uname -a
export CCACHE_DIR="$PWD/.portability-ccache"
export CCACHE_BASEDIR="$PWD"
# Hash compiler contents rather than VM-specific installation timestamps.
export CCACHE_COMPILERCHECK=content
ccache --version
ccache --max-size=250M
ccache --zero-stats
trap 'ccache --show-stats || true' 0
# On OpenBSD test the base-system LibreSSL and the packaged OpenSSL
# separately. Never let CMake silently select the other implementation.
backend=${1:-libressl}
if [ "$(uname -s)" = OpenBSD ]; then
    case "$backend" in
        libressl)
            include=/usr/include
            lib=/usr/lib
            grep -E '^#[[:space:]]*define[[:space:]]+LIBRESSL_VERSION_NUMBER' "$include/openssl/opensslv.h"
            ;;
        openssl)
            include=/usr/local/include/eopenssl35
            lib=/usr/local/lib/eopenssl35
            test -f "$include/openssl/opensslv.h"
            if grep -q LIBRESSL_VERSION_NUMBER "$include/openssl/opensslv.h"; then
                exit 1
            fi
            /usr/local/bin/eopenssl35 version
            ;;
        *) exit 1 ;;
    esac
    set -- "$lib"/libssl.so.*
    test "$#" = 1
    test -f "$1"
    ssl="$1"
    set -- "$lib"/libcrypto.so.*
    test "$#" = 1
    test -f "$1"
    set -- "-DOPENSSL_INCLUDE_DIR=$include" "-DOPENSSL_SSL_LIBRARY=$ssl" \
        "-DOPENSSL_CRYPTO_LIBRARY=$1" "-DCMAKE_BUILD_RPATH=$lib"
else
    set --
fi
cmake -S . -B build-portability -G Ninja \
    -DCMAKE_BUILD_TYPE=Release -DBUILD_WITH_QT6=ON \
    -DCMAKE_C_COMPILER_LAUNCHER=ccache -DCMAKE_CXX_COMPILER_LAUNCHER=ccache \
    -DBUILD_SHARED_LIBS=ON -DBUILD_PLUGINS=ossl \
    -DBUILD_OSSL_STATIC_PROVIDER=OFF -DBUILD_TOOLS=ON -DBUILD_TESTS=ON "$@"
cmake --build build-portability --parallel 2
plugin=$(find build-portability -type f -name '*qca-ossl*.so*' -print | head -n 1)
test -n "$plugin"
if [ "$(uname -s)" = OpenBSD ]; then
    ldd "$plugin" > build-portability/ossl-ldd.txt
    cat build-portability/ossl-ldd.txt
    grep -F "$lib/libssl.so." build-portability/ossl-ldd.txt
    grep -F "$lib/libcrypto.so." build-portability/ossl-ldd.txt
    # Reject mixed crypto runtimes in the provider's dependency tree.
    if grep -E '/(usr/)?(local/)?lib/(eopenssl[0-9]+/)?lib(ssl|crypto)\.so\.' build-portability/ossl-ldd.txt |
        grep -Fv "$lib/"; then
        exit 1
    fi
fi
# Haiku normally opens a crash dialog for an aborted process. The allocator
# death tests must terminate unattended; keep the override scoped to them.
if [ "$(uname -s)" = Haiku ]; then
    settings="$HOME/config/settings/system/debug_server/settings"
    mkdir -p "$(dirname "$settings")"
    printf 'default_action user\nexecutable_actions {\n    securearrayunittest kill\n}\n' > "$settings"
fi
export QT_QPA_PLATFORM=offscreen
ctest --test-dir build-portability --output-on-failure --no-tests=error --timeout 180
