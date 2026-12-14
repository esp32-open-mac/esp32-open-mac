/*
 * MIT License
 *
 * Copyright (c) 2026 "The esp32-open-mac project"
 */

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef OPENMAC_OTA_HOST_TEST
#ifndef ESP_OK
typedef int esp_err_t;
#define ESP_OK 0
#endif
#else
#include "esp_err.h"
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* Pure host-testable HTTP and crypto helpers */
bool openmac_ota_parse_request_line(const char *line,
                                    char *method_out, size_t method_cap,
                                    char *path_out, size_t path_cap);

bool openmac_ota_find_header(const char *headers,
                             const char *name,
                             char *val_out, size_t val_cap);

bool openmac_ota_parse_hex_sha256(const char *hex, uint8_t out[32]);

bool openmac_ota_consttime_eq(const char *a, const char *b);

#ifndef OPENMAC_OTA_HOST_TEST
esp_err_t openmac_ota_server_start(void);
void openmac_ota_notify_ip_up(void);
esp_err_t openmac_ota_confirm_valid(void);
void openmac_ota_print_status(void);
void openmac_cli_exec_line(const char *line);
#endif

#ifdef __cplusplus
}
#endif
