/*
 * Private secure memory pool for QCA.
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#pragma once

#include <cstddef>

#if defined(__SANITIZE_ADDRESS__)
#define QCA_SECURE_MEMORY_ASAN
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
#define QCA_SECURE_MEMORY_ASAN
#endif
#endif

namespace QCA {
void secureMemoryInit(int preallocKiB);
void secureMemoryDeinit();
bool secureMemoryAvailable();
void *secureAllocate(std::size_t bytes);
void *secureReallocate(void *p, std::size_t bytes);
void  secureFree(void *p) noexcept;
void secureWipe(void *p, std::size_t bytes) noexcept;
}
