#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "ota_server.h"

static void test_request_line_valid(void)
{
    char method[16];
    char path[64];

    assert(openmac_ota_parse_request_line("GET /status HTTP/1.1", method, sizeof(method), path, sizeof(path)));
    assert(strcmp(method, "GET") == 0);
    assert(strcmp(path, "/status") == 0);

    assert(openmac_ota_parse_request_line("POST /ota HTTP/1.0", method, sizeof(method), path, sizeof(path)));
    assert(strcmp(method, "POST") == 0);
    assert(strcmp(path, "/ota") == 0);

    assert(openmac_ota_parse_request_line("POST /ota/confirm HTTP/1.1", method, sizeof(method), path, sizeof(path)));
    assert(strcmp(method, "POST") == 0);
    assert(strcmp(path, "/ota/confirm") == 0);
}

static void test_request_line_invalid(void)
{
    char method[16];
    char path[64];

    assert(!openmac_ota_parse_request_line("", method, sizeof(method), path, sizeof(path)));
    assert(!openmac_ota_parse_request_line("get /status HTTP/1.1", method, sizeof(method), path, sizeof(path)));
    assert(!openmac_ota_parse_request_line("GET status HTTP/1.1", method, sizeof(method), path, sizeof(path)));
    assert(!openmac_ota_parse_request_line("GET /status HTTP/2.0", method, sizeof(method), path, sizeof(path)));
    assert(!openmac_ota_parse_request_line("GET /status", method, sizeof(method), path, sizeof(path)));
    assert(!openmac_ota_parse_request_line("VERYLONGMETHODNAME /status HTTP/1.1", method, sizeof(method), path, sizeof(path)));
}

static void test_header_lookup(void)
{
    const char *headers =
        "Host: 192.168.10.100:8080\r\n"
        "Content-Length:   812345 \t\r\n"
        "x-ota-token: secret-token-123\r\n"
        "X-OTA-SHA256: 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\r\n";

    char val[128];
    assert(openmac_ota_find_header(headers, "Content-Length", val, sizeof(val)));
    assert(strcmp(val, "812345") == 0);

    assert(openmac_ota_find_header(headers, "X-OTA-Token", val, sizeof(val)));
    assert(strcmp(val, "secret-token-123") == 0);

    assert(openmac_ota_find_header(headers, "x-ota-sha256", val, sizeof(val)));
    assert(strlen(val) == 64u);

    assert(!openmac_ota_find_header(headers, "X-Missing", val, sizeof(val)));
    assert(!openmac_ota_find_header(headers, "X-OTA-SHA256", val, 16u));
}

static void test_hex_sha256(void)
{
    uint8_t out[32];
    const char *lower = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
    assert(openmac_ota_parse_hex_sha256(lower, out));
    assert(out[0] == 0x00u && out[1] == 0x11u && out[15] == 0xffu && out[31] == 0xffu);

    const char *upper = "AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899";
    assert(openmac_ota_parse_hex_sha256(upper, out));
    assert(out[0] == 0xaau && out[5] == 0xffu);

    assert(!openmac_ota_parse_hex_sha256("abcd", out));
    assert(!openmac_ota_parse_hex_sha256(
        "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz", out));
}

static void test_consttime_eq(void)
{
    assert(openmac_ota_consttime_eq("abc123", "abc123"));
    assert(openmac_ota_consttime_eq("", ""));
    assert(!openmac_ota_consttime_eq("abc123", "abc124"));
    assert(!openmac_ota_consttime_eq("abc123", "abc12"));
    assert(!openmac_ota_consttime_eq(NULL, "abc"));
}

int main(void)
{
    test_request_line_valid();
    test_request_line_invalid();
    test_header_lookup();
    test_hex_sha256();
    test_consttime_eq();
    printf("test_ota_server: all tests passed\n");
    return 0;
}
