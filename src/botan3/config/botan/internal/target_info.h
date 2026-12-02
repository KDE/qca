/*
 * Target configuration for QCA's private portable Botan arithmetic subset.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Only macros consumed by the imported modules are defined here. In particular
 * no optional CPU instruction set or assembly backend is enabled implicitly.
 * The compiler evaluates these macros per translation unit (also on universal
 * builds); no host architecture or toolchain guess is needed.
 */
#ifndef BOTAN_TARGET_INFO_H_
#define BOTAN_TARGET_INFO_H_

#include <botan/build.h>

[[maybe_unused]] static constexpr bool OptimizeForSize = false;

#if defined(_MSC_VER) && defined(__clang__)
# define BOTAN_BUILD_COMPILER_IS_CLANGCL
#elif defined(_MSC_VER)
# define BOTAN_BUILD_COMPILER_IS_MSVC
#endif

#if defined(__x86_64__) || defined(_M_X64)
# define BOTAN_TARGET_ARCH_IS_X86_64
# define BOTAN_TARGET_ARCH_IS_X86_FAMILY
#elif defined(__i386__) || defined(_M_IX86)
# define BOTAN_TARGET_ARCH_IS_X86_FAMILY
#elif defined(__aarch64__) || defined(_M_ARM64)
# define BOTAN_TARGET_ARCH_IS_ARM64
#elif defined(__arm__) || defined(_M_ARM)
# define BOTAN_TARGET_ARCH_IS_ARM32
#elif defined(__powerpc__) || defined(__powerpc64__) || defined(__ppc__) || defined(__ppc64__)
# define BOTAN_TARGET_ARCH_IS_PPC_FAMILY
#elif defined(__loongarch64)
# define BOTAN_TARGET_ARCH_IS_LOONGARCH64
#elif defined(__wasm__)
# define BOTAN_TARGET_ARCH_IS_WASM
#endif

#define BOTAN_TARGET_OS_HAS_SYSTEM_CLOCK

#if defined(_WIN32)
# define BOTAN_TARGET_OS_HAS_RTLSECUREZEROMEMORY
#elif defined(QCA_HAVE_EXPLICIT_BZERO)
# define BOTAN_TARGET_OS_HAS_EXPLICIT_BZERO
#endif

#endif
