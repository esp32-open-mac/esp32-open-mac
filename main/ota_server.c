/*
 * MIT License
 *
 * Copyright (c) 2026 "The esp32-open-mac project"
 */

#include "ota_server.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ==========================================================================
 * Pure host-testable HTTP parsing & constant-time comparison helpers
 * ========================================================================== */

bool openmac_ota_parse_request_line(const char *line,
                                    char *method_out, size_t method_cap,
                                    char *path_out, size_t path_cap)
{
    if (line == NULL || method_out == NULL || path_out == NULL ||
        method_cap < 2u || path_cap < 2u) {
        return false;
    }

    const char *sp1 = strchr(line, ' ');
    if (sp1 == NULL || sp1 == line) {
        return false;
    }
    size_t mlen = (size_t)(sp1 - line);
    if (mlen >= method_cap) {
        return false;
    }
    for (size_t i = 0; i < mlen; i++) {
        if (!isupper((unsigned char)line[i])) {
            return false;
        }
    }

    const char *pstart = sp1 + 1;
    const char *sp2 = strchr(pstart, ' ');
    if (sp2 == NULL || sp2 == pstart || pstart[0] != '/') {
        return false;
    }
    size_t plen = (size_t)(sp2 - pstart);
    if (plen >= path_cap) {
        return false;
    }
    for (size_t i = 0; i < plen; i++) {
        unsigned char c = (unsigned char)pstart[i];
        if (c < 0x21u || c > 0x7eu) {
            return false;
        }
    }

    if (strncmp(sp2 + 1, "HTTP/1.", 7) != 0) {
        return false;
    }

    memcpy(method_out, line, mlen);
    method_out[mlen] = '\0';
    memcpy(path_out, pstart, plen);
    path_out[plen] = '\0';
    return true;
}

static bool ascii_ieq_n(const char *a, const char *b, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        if (tolower((unsigned char)a[i]) != tolower((unsigned char)b[i])) {
            return false;
        }
    }
    return true;
}

bool openmac_ota_find_header(const char *headers,
                             const char *name,
                             char *val_out, size_t val_cap)
{
    if (headers == NULL || name == NULL || val_out == NULL || val_cap < 2u) {
        return false;
    }
    size_t nlen = strlen(name);
    if (nlen == 0u) {
        return false;
    }

    const char *p = headers;
    while (*p != '\0') {
        const char *eol = strstr(p, "\r\n");
        size_t line_len = (eol != NULL) ? (size_t)(eol - p) : strlen(p);
        if (line_len == 0u) {
            break;
        }

        if (line_len > nlen && p[nlen] == ':' && ascii_ieq_n(p, name, nlen)) {
            const char *v = p + nlen + 1;
            const char *vend = p + line_len;
            while (v < vend && (*v == ' ' || *v == '\t')) {
                v++;
            }
            while (vend > v && (vend[-1] == ' ' || vend[-1] == '\t')) {
                vend--;
            }
            size_t vlen = (size_t)(vend - v);
            if (vlen >= val_cap) {
                return false;
            }
            for (size_t i = 0; i < vlen; i++) {
                if (v[i] == '\r' || v[i] == '\n') {
                    return false;
                }
            }
            memcpy(val_out, v, vlen);
            val_out[vlen] = '\0';
            return true;
        }

        if (eol == NULL) {
            break;
        }
        p = eol + 2;
    }
    return false;
}

static int hex_nibble(char c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return 10 + (c - 'a');
    }
    if (c >= 'A' && c <= 'F') {
        return 10 + (c - 'A');
    }
    return -1;
}

bool openmac_ota_parse_hex_sha256(const char *hex, uint8_t out[32])
{
    if (hex == NULL || out == NULL || strlen(hex) != 64u) {
        return false;
    }
    for (size_t i = 0; i < 32u; i++) {
        int hi = hex_nibble(hex[i * 2u]);
        int lo = hex_nibble(hex[i * 2u + 1u]);
        if (hi < 0 || lo < 0) {
            return false;
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return true;
}

bool openmac_ota_consttime_eq(const char *a, const char *b)
{
    if (a == NULL || b == NULL) {
        return false;
    }
    size_t la = strlen(a);
    size_t lb = strlen(b);
    size_t max_len = (la > lb) ? la : lb;
    uint8_t diff = (la != lb) ? 1u : 0u;
    for (size_t i = 0; i < max_len; i++) {
        uint8_t ca = (i < la) ? (uint8_t)a[i] : 0u;
        uint8_t cb = (i < lb) ? (uint8_t)b[i] : 0u;
        diff |= (uint8_t)(ca ^ cb);
    }
    return diff == 0u;
}

/* ==========================================================================
 * ESP-IDF runtime HTTP A/B OTA & remote CLI server
 * ========================================================================== */

#ifndef OPENMAC_OTA_HOST_TEST

#include <errno.h>
#include <inttypes.h>
#include "sdkconfig.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "esp_app_desc.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_ota_ops.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "lwip/sockets.h"
#include "mbedtls/sha256.h"

#include "aquila_stream.h"
#include "csi.h"
#include "hardware.h"

#if CONFIG_OPENMAC_OTA_ENABLE

static const char *TAG = "ota";

#define OTA_HDR_BUF_SIZE   1024u
#define OTA_CHUNK_SIZE     1024u
#define OTA_CMD_MAX_LEN    159u

static TaskHandle_t s_ota_task = NULL;
static volatile bool s_ip_up = false;
static volatile int64_t s_ip_up_us = 0;
static volatile bool s_pending_verify = false;

static void send_http_response(int fd, int status_code, const char *status_text,
                               const char *content_type, const char *body)
{
    size_t body_len = (body != NULL) ? strlen(body) : 0u;
    char hdr[256];
    int n = snprintf(hdr, sizeof(hdr),
                     "HTTP/1.1 %d %s\r\n"
                     "Content-Type: %s\r\n"
                     "Content-Length: %u\r\n"
                     "Connection: close\r\n\r\n",
                     status_code, status_text, content_type, (unsigned)body_len);
    if (n > 0) {
        (void)send(fd, hdr, (size_t)n, 0);
    }
    if (body_len > 0u) {
        (void)send(fd, body, body_len, 0);
    }
}

static bool check_auth_token(const char *headers)
{
    if (CONFIG_OPENMAC_OTA_TOKEN[0] == '\0') {
        return true;
    }
    char tok[128];
    if (!openmac_ota_find_header(headers, "X-OTA-Token", tok, sizeof(tok))) {
        return false;
    }
    return openmac_ota_consttime_eq(tok, CONFIG_OPENMAC_OTA_TOKEN);
}

static void format_hex(const uint8_t *bytes, size_t len, char *out)
{
    static const char kHex[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        out[i * 2u] = kHex[(bytes[i] >> 4) & 0x0fu];
        out[i * 2u + 1u] = kHex[bytes[i] & 0x0fu];
    }
    out[len * 2u] = '\0';
}

static void handle_get_status(int fd)
{
    const esp_partition_t *running = esp_ota_get_running_partition();
    const esp_app_desc_t *desc = esp_app_get_description();
    char sha_hex[17];
    format_hex(desc->app_elf_sha256, 8u, sha_hex);

    uint16_t node_id = (uint16_t)(((uint16_t)iface_1_mac_addr[4] << 8) | iface_1_mac_addr[5]);
    int64_t uptime_s = esp_timer_get_time() / 1000000LL;
    unsigned long free_dma = (unsigned long)heap_caps_get_free_size(MALLOC_CAP_DMA | MALLOC_CAP_INTERNAL);

    char body[512];
    snprintf(body, sizeof(body),
             "{\"mac\":\"%02x:%02x:%02x:%02x:%02x:%02x\","
             "\"node_id\":\"0x%04x\","
             "\"partition\":\"%s\","
             "\"version\":\"%s\","
             "\"date\":\"%s\","
             "\"time\":\"%s\","
             "\"sha256\":\"%s\","
             "\"pending_verify\":%s,"
             "\"uptime_s\":%" PRId64 ","
             "\"free_dma\":%lu,"
             "\"csi_enabled\":%s,"
             "\"ota_port\":%d}\n",
             iface_1_mac_addr[0], iface_1_mac_addr[1], iface_1_mac_addr[2],
             iface_1_mac_addr[3], iface_1_mac_addr[4], iface_1_mac_addr[5],
             (unsigned)node_id,
             (running != NULL) ? running->label : "unknown",
             desc->version,
             desc->date,
             desc->time,
             sha_hex,
             s_pending_verify ? "true" : "false",
             uptime_s,
             free_dma,
             openmac_csi_is_enabled() ? "true" : "false",
             CONFIG_OPENMAC_OTA_PORT);

    send_http_response(fd, 200, "OK", "application/json", body);
}

static void handle_post_ota(int fd, const char *headers,
                            const uint8_t *initial_body, size_t initial_len)
{
    if (!check_auth_token(headers)) {
        send_http_response(fd, 401, "Unauthorized", "application/json",
                           "{\"ok\":false,\"error\":\"unauthorized\"}\n");
        return;
    }

    char cl_str[32];
    if (!openmac_ota_find_header(headers, "Content-Length", cl_str, sizeof(cl_str))) {
        send_http_response(fd, 400, "Bad Request", "application/json",
                           "{\"ok\":false,\"error\":\"missing Content-Length\"}\n");
        return;
    }
    char *endptr = NULL;
    unsigned long content_len = strtoul(cl_str, &endptr, 10);
    if (endptr == cl_str || *endptr != '\0' || content_len == 0ul) {
        send_http_response(fd, 400, "Bad Request", "application/json",
                           "{\"ok\":false,\"error\":\"invalid Content-Length\"}\n");
        return;
    }

    bool have_expected_sha = false;
    uint8_t expected_sha[32];
    char sha_hdr[96];
    if (openmac_ota_find_header(headers, "X-OTA-SHA256", sha_hdr, sizeof(sha_hdr))) {
        if (!openmac_ota_parse_hex_sha256(sha_hdr, expected_sha)) {
            send_http_response(fd, 400, "Bad Request", "application/json",
                               "{\"ok\":false,\"error\":\"invalid X-OTA-SHA256\"}\n");
            return;
        }
        have_expected_sha = true;
    }

    const esp_partition_t *update_part = esp_ota_get_next_update_partition(NULL);
    if (update_part == NULL) {
        send_http_response(fd, 500, "Internal Server Error", "application/json",
                           "{\"ok\":false,\"error\":\"no OTA partition\"}\n");
        return;
    }
    if (content_len > update_part->size) {
        send_http_response(fd, 413, "Payload Too Large", "application/json",
                           "{\"ok\":false,\"error\":\"image exceeds OTA slot\"}\n");
        return;
    }

    /* Keep radio on the mesh channel during flash upload. */
    (void)aquila_stream_stop();

    uint8_t *chunk = (uint8_t *)malloc(OTA_CHUNK_SIZE);
    if (chunk == NULL) {
        send_http_response(fd, 500, "Internal Server Error", "application/json",
                           "{\"ok\":false,\"error\":\"out of memory\"}\n");
        return;
    }

    esp_ota_handle_t ota_hdl = 0;
    esp_err_t err = esp_ota_begin(update_part, OTA_WITH_SEQUENTIAL_WRITES, &ota_hdl);
    if (err != ESP_OK) {
        free(chunk);
        ESP_LOGE(TAG, "esp_ota_begin failed: %s", esp_err_to_name(err));
        send_http_response(fd, 500, "Internal Server Error", "application/json",
                           "{\"ok\":false,\"error\":\"esp_ota_begin failed\"}\n");
        return;
    }

    ESP_LOGI(TAG, "OTA begin: target=%s size=%lu B", update_part->label, content_len);

    mbedtls_sha256_context sha_ctx;
    mbedtls_sha256_init(&sha_ctx);
    mbedtls_sha256_starts(&sha_ctx, 0);

    size_t received = 0u;
    bool magic_checked = false;
    bool failed = false;

    if (initial_len > 0u) {
        size_t take = (initial_len > content_len) ? (size_t)content_len : initial_len;
        if (initial_body[0] != 0xe9u) {
            ESP_LOGE(TAG, "invalid ESP image magic 0x%02x", (unsigned)initial_body[0]);
            failed = true;
        } else {
            magic_checked = true;
            mbedtls_sha256_update(&sha_ctx, initial_body, take);
            err = esp_ota_write(ota_hdl, initial_body, take);
            if (err != ESP_OK) {
                ESP_LOGE(TAG, "esp_ota_write failed: %s", esp_err_to_name(err));
                failed = true;
            } else {
                received += take;
            }
        }
    }

    struct timeval tv;
    memset(&tv, 0, sizeof(tv));
    tv.tv_sec = 15;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    while (!failed && received < content_len) {
        size_t remain = (size_t)content_len - received;
        size_t to_read = (remain < OTA_CHUNK_SIZE) ? remain : OTA_CHUNK_SIZE;
        ssize_t n = recv(fd, chunk, to_read, 0);
        if (n <= 0) {
            ESP_LOGE(TAG, "OTA recv aborted at %u/%lu B (errno=%d)",
                     (unsigned)received, content_len, errno);
            failed = true;
            break;
        }
        if (!magic_checked) {
            if (chunk[0] != 0xe9u) {
                ESP_LOGE(TAG, "invalid ESP image magic 0x%02x", (unsigned)chunk[0]);
                failed = true;
                break;
            }
            magic_checked = true;
        }
        mbedtls_sha256_update(&sha_ctx, chunk, (size_t)n);
        err = esp_ota_write(ota_hdl, chunk, (size_t)n);
        if (err != ESP_OK) {
            ESP_LOGE(TAG, "esp_ota_write failed at %u B: %s",
                     (unsigned)received, esp_err_to_name(err));
            failed = true;
            break;
        }
        received += (size_t)n;
    }

    free(chunk);

    uint8_t actual_sha[32];
    mbedtls_sha256_finish(&sha_ctx, actual_sha);
    mbedtls_sha256_free(&sha_ctx);

    if (failed) {
        (void)esp_ota_abort(ota_hdl);
        send_http_response(fd, 400, "Bad Request", "application/json",
                           "{\"ok\":false,\"error\":\"OTA stream failed\"}\n");
        return;
    }

    if (have_expected_sha && memcmp(actual_sha, expected_sha, 32u) != 0) {
        (void)esp_ota_abort(ota_hdl);
        ESP_LOGE(TAG, "OTA SHA-256 mismatch");
        send_http_response(fd, 400, "Bad Request", "application/json",
                           "{\"ok\":false,\"error\":\"sha256 mismatch\"}\n");
        return;
    }

    err = esp_ota_end(ota_hdl);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "esp_ota_end failed: %s", esp_err_to_name(err));
        send_http_response(fd, 400, "Bad Request", "application/json",
                           "{\"ok\":false,\"error\":\"esp_ota_end failed\"}\n");
        return;
    }

    err = esp_ota_set_boot_partition(update_part);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "esp_ota_set_boot_partition failed: %s", esp_err_to_name(err));
        send_http_response(fd, 500, "Internal Server Error", "application/json",
                           "{\"ok\":false,\"error\":\"set boot partition failed\"}\n");
        return;
    }

    char sha_out[65];
    format_hex(actual_sha, 32u, sha_out);
    char resp[256];
    snprintf(resp, sizeof(resp),
             "{\"ok\":true,\"bytes\":%u,\"partition\":\"%s\",\"sha256\":\"%s\"}\n",
             (unsigned)received, update_part->label, sha_out);
    send_http_response(fd, 200, "OK", "application/json", resp);
    ESP_LOGI(TAG, "OTA complete (%u B -> %s), rebooting", (unsigned)received, update_part->label);

    close(fd);
    vTaskDelay(pdMS_TO_TICKS(350));
    esp_restart();
}

static void handle_post_cmd(int fd, const char *headers,
                            const uint8_t *initial_body, size_t initial_len)
{
    if (!check_auth_token(headers)) {
        send_http_response(fd, 401, "Unauthorized", "application/json",
                           "{\"ok\":false,\"error\":\"unauthorized\"}\n");
        return;
    }

#if CONFIG_OPENMAC_BENCH_CLI
    char cl_str[32];
    size_t want = initial_len;
    if (openmac_ota_find_header(headers, "Content-Length", cl_str, sizeof(cl_str))) {
        unsigned long parsed = strtoul(cl_str, NULL, 10);
        if (parsed > OTA_CMD_MAX_LEN) {
            send_http_response(fd, 400, "Bad Request", "application/json",
                               "{\"ok\":false,\"error\":\"command too long\"}\n");
            return;
        }
        want = (size_t)parsed;
    }

    char cmd[OTA_CMD_MAX_LEN + 1u];
    size_t got = (initial_len < want) ? initial_len : want;
    if (got > OTA_CMD_MAX_LEN) {
        got = OTA_CMD_MAX_LEN;
    }
    if (got > 0u) {
        memcpy(cmd, initial_body, got);
    }

    struct timeval tv;
    memset(&tv, 0, sizeof(tv));
    tv.tv_sec = 2;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    while (got < want && got < OTA_CMD_MAX_LEN) {
        ssize_t n = recv(fd, cmd + got, want - got, 0);
        if (n <= 0) {
            break;
        }
        got += (size_t)n;
    }
    cmd[got] = '\0';
    while (got > 0u && (cmd[got - 1u] == '\r' || cmd[got - 1u] == '\n')) {
        cmd[--got] = '\0';
    }
    if (got == 0u) {
        send_http_response(fd, 400, "Bad Request", "application/json",
                           "{\"ok\":false,\"error\":\"empty command\"}\n");
        return;
    }

    ESP_LOGI(TAG, "remote cmd: %s", cmd);
    openmac_cli_exec_line(cmd);
    send_http_response(fd, 200, "OK", "application/json", "{\"ok\":true}\n");
#else
    (void)initial_body;
    (void)initial_len;
    send_http_response(fd, 501, "Not Implemented", "application/json",
                       "{\"ok\":false,\"error\":\"bench CLI disabled\"}\n");
#endif
}

static void handle_client(int fd)
{
    struct timeval tv;
    memset(&tv, 0, sizeof(tv));
    tv.tv_sec = 5;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    char buf[OTA_HDR_BUF_SIZE + 1u];
    size_t used = 0u;
    char *hdr_end = NULL;

    while (used < OTA_HDR_BUF_SIZE) {
        ssize_t n = recv(fd, buf + used, OTA_HDR_BUF_SIZE - used, 0);
        if (n <= 0) {
            close(fd);
            return;
        }
        used += (size_t)n;
        buf[used] = '\0';
        hdr_end = strstr(buf, "\r\n\r\n");
        if (hdr_end != NULL) {
            break;
        }
    }

    if (hdr_end == NULL) {
        send_http_response(fd, 431, "Request Header Fields Too Large", "application/json",
                           "{\"ok\":false,\"error\":\"headers too large\"}\n");
        close(fd);
        return;
    }

    char *first_eol = strstr(buf, "\r\n");
    if (first_eol == NULL) {
        send_http_response(fd, 400, "Bad Request", "application/json",
                           "{\"ok\":false,\"error\":\"bad request line\"}\n");
        close(fd);
        return;
    }
    *first_eol = '\0';
    *hdr_end = '\0';

    char method[12];
    char path[64];
    if (!openmac_ota_parse_request_line(buf, method, sizeof(method), path, sizeof(path))) {
        send_http_response(fd, 400, "Bad Request", "application/json",
                           "{\"ok\":false,\"error\":\"malformed request line\"}\n");
        close(fd);
        return;
    }

    const char *headers = first_eol + 2;
    const uint8_t *initial_body = (const uint8_t *)(hdr_end + 4);
    size_t initial_len = used - (size_t)(initial_body - (const uint8_t *)buf);

    if (strcmp(method, "GET") == 0 && strcmp(path, "/status") == 0) {
        handle_get_status(fd);
    } else if (strcmp(method, "POST") == 0 && strcmp(path, "/ota") == 0) {
        handle_post_ota(fd, headers, initial_body, initial_len);
    } else if (strcmp(method, "POST") == 0 && strcmp(path, "/ota/confirm") == 0) {
        if (!check_auth_token(headers)) {
            send_http_response(fd, 401, "Unauthorized", "application/json",
                               "{\"ok\":false,\"error\":\"unauthorized\"}\n");
        } else {
            esp_err_t err = openmac_ota_confirm_valid();
            if (err == ESP_OK) {
                send_http_response(fd, 200, "OK", "application/json", "{\"ok\":true}\n");
            } else {
                send_http_response(fd, 500, "Internal Server Error", "application/json",
                                   "{\"ok\":false,\"error\":\"confirm failed\"}\n");
            }
        }
    } else if (strcmp(method, "POST") == 0 && strcmp(path, "/cmd") == 0) {
        handle_post_cmd(fd, headers, initial_body, initial_len);
    } else if (strcmp(method, "POST") == 0 && strcmp(path, "/reboot") == 0) {
        if (!check_auth_token(headers)) {
            send_http_response(fd, 401, "Unauthorized", "application/json",
                               "{\"ok\":false,\"error\":\"unauthorized\"}\n");
        } else {
            send_http_response(fd, 200, "OK", "application/json", "{\"ok\":true}\n");
            close(fd);
            vTaskDelay(pdMS_TO_TICKS(250));
            esp_restart();
        }
    } else {
        send_http_response(fd, 404, "Not Found", "application/json",
                           "{\"ok\":false,\"error\":\"not found\"}\n");
    }

    close(fd);
}

static void openmac_ota_task(void *arg)
{
    (void)arg;

    int listen_fd = -1;
    while (listen_fd < 0) {
        listen_fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (listen_fd < 0) {
            vTaskDelay(pdMS_TO_TICKS(1000));
            continue;
        }
        int opt = 1;
        (void)setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

        struct timeval tv;
        memset(&tv, 0, sizeof(tv));
        tv.tv_sec = 1;
        (void)setsockopt(listen_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

        struct sockaddr_in addr;
        memset(&addr, 0, sizeof(addr));
        addr.sin_family = AF_INET;
        addr.sin_port = htons((uint16_t)CONFIG_OPENMAC_OTA_PORT);
        addr.sin_addr.s_addr = htonl(INADDR_ANY);

        if (bind(listen_fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
            listen(listen_fd, 2) != 0) {
            close(listen_fd);
            listen_fd = -1;
            vTaskDelay(pdMS_TO_TICKS(1000));
            continue;
        }
    }

    ESP_LOGI(TAG, "OTA/remote server listening on TCP port %d", CONFIG_OPENMAC_OTA_PORT);

    while (true) {
        if (s_pending_verify && s_ip_up) {
            int64_t elapsed_us = esp_timer_get_time() - s_ip_up_us;
            if (elapsed_us >= (int64_t)CONFIG_OPENMAC_OTA_CONFIRM_DELAY_S * 1000000LL) {
                (void)openmac_ota_confirm_valid();
            }
        }

        struct sockaddr_in peer;
        socklen_t peer_len = sizeof(peer);
        int client_fd = accept(listen_fd, (struct sockaddr *)&peer, &peer_len);
        if (client_fd >= 0) {
            handle_client(client_fd);
        }
    }
}

esp_err_t openmac_ota_server_start(void)
{
    if (s_ota_task != NULL) {
        return ESP_OK;
    }

    const esp_partition_t *running = esp_ota_get_running_partition();
    esp_ota_img_states_t ota_state = ESP_OTA_IMG_UNDEFINED;
    if (running != NULL && esp_ota_get_state_partition(running, &ota_state) == ESP_OK) {
        s_pending_verify = (ota_state == ESP_OTA_IMG_PENDING_VERIFY);
        ESP_LOGI(TAG, "running partition=%s state=%d pending_verify=%d",
                 running->label, (int)ota_state, s_pending_verify ? 1 : 0);
    }

    if (xTaskCreate(&openmac_ota_task, "openmac_ota", 6144, NULL, 4, &s_ota_task) != pdPASS) {
        s_ota_task = NULL;
        return ESP_ERR_NO_MEM;
    }
    return ESP_OK;
}

void openmac_ota_notify_ip_up(void)
{
    if (!s_ip_up) {
        s_ip_up_us = esp_timer_get_time();
        s_ip_up = true;
    }
}

esp_err_t openmac_ota_confirm_valid(void)
{
    esp_err_t err = esp_ota_mark_app_valid_cancel_rollback();
    if (err == ESP_OK) {
        s_pending_verify = false;
        ESP_LOGI(TAG, "OTA image confirmed valid (rollback cancelled)");
    } else {
        ESP_LOGW(TAG, "esp_ota_mark_app_valid_cancel_rollback: %s", esp_err_to_name(err));
    }
    return err;
}

void openmac_ota_print_status(void)
{
    const esp_partition_t *running = esp_ota_get_running_partition();
    const esp_app_desc_t *desc = esp_app_get_description();
    char sha_hex[17];
    format_hex(desc->app_elf_sha256, 8u, sha_hex);
    printf("ota status: partition=%s version=%s sha256=%s pending_verify=%d port=%d\n",
           (running != NULL) ? running->label : "unknown",
           desc->version,
           sha_hex,
           s_pending_verify ? 1 : 0,
           CONFIG_OPENMAC_OTA_PORT);
}

#else /* !CONFIG_OPENMAC_OTA_ENABLE */

esp_err_t openmac_ota_server_start(void) { return ESP_OK; }
void openmac_ota_notify_ip_up(void) {}
esp_err_t openmac_ota_confirm_valid(void) { return ESP_OK; }
void openmac_ota_print_status(void) { printf("ota status: disabled\n"); }

#endif /* CONFIG_OPENMAC_OTA_ENABLE */
#endif /* OPENMAC_OTA_HOST_TEST */
