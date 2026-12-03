#!/usr/bin/env bash
# Simulate an ABI-compatible upgrade without reconfiguring an existing consumer.
set -euo pipefail

sdk="$(realpath "$1")"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir "$work/consumer"
cat > "$work/consumer/CMakeLists.txt" <<'CMAKE'
cmake_minimum_required(VERSION 3.19)
project(qca_consumer LANGUAGES CXX)
find_package(Qca3-qt6 CONFIG REQUIRED)
file(APPEND "${CMAKE_BINARY_DIR}/configured" "configured\n")
add_executable(consumer main.cpp)
target_link_libraries(consumer PRIVATE Qca3::Qca)
CMAKE
cat > "$work/consumer/main.cpp" <<'CPP'
#include <QtCrypto>
int main() { QCA::Initializer init; return 0; }
CPP

# Use a disposable copy; do not mutate the real SDK.
cp -a "$sdk" "$work/sdk"
sdk="$work/sdk"
abi="$sdk/lib/libqca3-qt6.so.3"
old="$(readlink -f "$abi")"
test -f "$old"
test -L "$abi"
for generator in "Unix Makefiles" Ninja; do
    build="$work/${generator// /-}"
    cmake -S "$work/consumer" -B "$build" -G "$generator" \
        "-DQca3-qt6_DIR=$sdk/lib/cmake/Qca3-qt6"
    cmake --build "$build"
    "$build/consumer"
done

# Preserve package metadata timestamps and remove the old full-version path.
# The replacement has the exact same ABI and ELF SONAME.
mv "$old" "$old.upgraded"
ln -sfn "$(basename "$old").upgraded" "$abi"
for generator in "Unix Makefiles" Ninja; do
    build="$work/${generator// /-}"
    rm "$build/consumer"
    cmake --build "$build"
    "$build/consumer"
    test "$(wc -l < "$build/configured")" = 1
done
