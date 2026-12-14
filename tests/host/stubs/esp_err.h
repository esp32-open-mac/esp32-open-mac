/*
 * Minimal host-test stub for esp_err.h
 */
#pragma once

#include <assert.h>
#include <stdint.h>

typedef int esp_err_t;

#define ESP_OK                  0
#define ESP_FAIL               -1
#define ESP_ERR_NO_MEM          0x101
#define ESP_ERR_INVALID_ARG     0x102
#define ESP_ERR_INVALID_STATE   0x103
#define ESP_ERR_INVALID_SIZE    0x104
#define ESP_ERR_NOT_FOUND       0x105
#define ESP_ERR_NOT_SUPPORTED   0x106
#define ESP_ERR_WIFI_BASE       0x3000

#ifndef BIT
#define BIT(nr) (1UL << (nr))
#endif

#ifndef ESP_ERROR_CHECK
#define ESP_ERROR_CHECK(x) do { esp_err_t __rc = (x); assert(__rc == ESP_OK); } while (0)
#endif
