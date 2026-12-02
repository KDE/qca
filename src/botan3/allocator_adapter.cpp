/*
 * Allocation adapter for the private Botan arithmetic backend.
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#include "qca_securememory_p.h"

#include <botan/allocator.h>
#include <limits>
#include <new>

namespace Botan {

void *allocate_memory(size_t elems, size_t elem_size)
{
    if (elems == 0 || elem_size == 0)
        return nullptr;
    if (elems > std::numeric_limits<size_t>::max() / elem_size)
        throw std::bad_alloc();
    return QCA::secureAllocate(elems * elem_size);
}

void deallocate_memory(void *p, size_t, size_t)
{
    QCA::secureFree(p);
}

void initialize_allocator()
{
    // QCA's Initializer owns the pool. Early allocations are also supported.
}

} // namespace Botan
