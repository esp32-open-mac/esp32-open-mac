#pragma once

#include <stdint.h>

typedef void (*xt_handler)(void *);

void xt_set_interrupt_handler(int n, xt_handler f, void *arg);
void xt_ints_on(uint32_t mask);
