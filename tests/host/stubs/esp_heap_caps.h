#pragma once

#include <stddef.h>
#include <stdint.h>

#define MALLOC_CAP_DMA      (1U << 0)
#define MALLOC_CAP_INTERNAL (1U << 1)

void *heap_caps_malloc(size_t size, uint32_t caps);
