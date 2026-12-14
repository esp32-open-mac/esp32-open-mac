//! Host tests ported from `tests/host/test_ota_server.c`.

use core::ffi::{c_char, CStr};
use core::ptr;
use openmac_app::{
    openmac_ota_consttime_eq, openmac_ota_find_header, openmac_ota_parse_hex_sha256,
    openmac_ota_parse_request_line,
};

fn cstr_from_buf(buf: &[c_char]) -> &str {
    unsafe { CStr::from_ptr(buf.as_ptr()) }
        .to_str()
        .expect("valid UTF-8")
}

#[test]
fn test_request_line_valid() {
    let mut method = [0 as c_char; 16];
    let mut path = [0 as c_char; 64];

    unsafe {
        assert!(openmac_ota_parse_request_line(
            c"GET /status HTTP/1.1".as_ptr(),
            method.as_mut_ptr(),
            method.len(),
            path.as_mut_ptr(),
            path.len(),
        ));
        assert_eq!(cstr_from_buf(&method), "GET");
        assert_eq!(cstr_from_buf(&path), "/status");

        assert!(openmac_ota_parse_request_line(
            c"POST /ota HTTP/1.0".as_ptr(),
            method.as_mut_ptr(),
            method.len(),
            path.as_mut_ptr(),
            path.len(),
        ));
        assert_eq!(cstr_from_buf(&method), "POST");
        assert_eq!(cstr_from_buf(&path), "/ota");

        assert!(openmac_ota_parse_request_line(
            c"POST /ota/confirm HTTP/1.1".as_ptr(),
            method.as_mut_ptr(),
            method.len(),
            path.as_mut_ptr(),
            path.len(),
        ));
        assert_eq!(cstr_from_buf(&method), "POST");
        assert_eq!(cstr_from_buf(&path), "/ota/confirm");
    }
}

#[test]
fn test_request_line_invalid() {
    let mut method = [0 as c_char; 16];
    let mut path = [0 as c_char; 64];

    unsafe {
        assert!(!openmac_ota_parse_request_line(
            c"".as_ptr(),
            method.as_mut_ptr(),
            method.len(),
            path.as_mut_ptr(),
            path.len(),
        ));
        assert!(!openmac_ota_parse_request_line(
            c"get /status HTTP/1.1".as_ptr(),
            method.as_mut_ptr(),
            method.len(),
            path.as_mut_ptr(),
            path.len(),
        ));
        assert!(!openmac_ota_parse_request_line(
            c"GET status HTTP/1.1".as_ptr(),
            method.as_mut_ptr(),
            method.len(),
            path.as_mut_ptr(),
            path.len(),
        ));
        assert!(!openmac_ota_parse_request_line(
            c"GET /status HTTP/2.0".as_ptr(),
            method.as_mut_ptr(),
            method.len(),
            path.as_mut_ptr(),
            path.len(),
        ));
        assert!(!openmac_ota_parse_request_line(
            c"GET /status".as_ptr(),
            method.as_mut_ptr(),
            method.len(),
            path.as_mut_ptr(),
            path.len(),
        ));
        assert!(!openmac_ota_parse_request_line(
            c"VERYLONGMETHODNAME /status HTTP/1.1".as_ptr(),
            method.as_mut_ptr(),
            method.len(),
            path.as_mut_ptr(),
            path.len(),
        ));
    }
}

#[test]
fn test_header_lookup() {
    let headers = c"Host: 192.168.10.100:8080\r\nContent-Length:   812345 \t\r\nx-ota-token: secret-token-123\r\nX-OTA-SHA256: 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\r\n";

    let mut val = [0 as c_char; 128];
    unsafe {
        assert!(openmac_ota_find_header(
            headers.as_ptr(),
            c"Content-Length".as_ptr(),
            val.as_mut_ptr(),
            val.len(),
        ));
        assert_eq!(cstr_from_buf(&val), "812345");

        assert!(openmac_ota_find_header(
            headers.as_ptr(),
            c"X-OTA-Token".as_ptr(),
            val.as_mut_ptr(),
            val.len(),
        ));
        assert_eq!(cstr_from_buf(&val), "secret-token-123");

        assert!(openmac_ota_find_header(
            headers.as_ptr(),
            c"x-ota-sha256".as_ptr(),
            val.as_mut_ptr(),
            val.len(),
        ));
        assert_eq!(cstr_from_buf(&val).len(), 64);

        assert!(!openmac_ota_find_header(
            headers.as_ptr(),
            c"X-Missing".as_ptr(),
            val.as_mut_ptr(),
            val.len(),
        ));
        assert!(!openmac_ota_find_header(
            headers.as_ptr(),
            c"X-OTA-SHA256".as_ptr(),
            val.as_mut_ptr(),
            16,
        ));
    }
}

#[test]
fn test_hex_sha256() {
    let mut out = [0u8; 32];
    unsafe {
        let lower = c"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
        assert!(openmac_ota_parse_hex_sha256(
            lower.as_ptr(),
            out.as_mut_ptr(),
        ));
        assert_eq!(out[0], 0x00);
        assert_eq!(out[1], 0x11);
        assert_eq!(out[15], 0xff);
        assert_eq!(out[31], 0xff);

        let upper = c"AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899";
        assert!(openmac_ota_parse_hex_sha256(
            upper.as_ptr(),
            out.as_mut_ptr(),
        ));
        assert_eq!(out[0], 0xaa);
        assert_eq!(out[5], 0xff);

        assert!(!openmac_ota_parse_hex_sha256(
            c"abcd".as_ptr(),
            out.as_mut_ptr(),
        ));
        assert!(!openmac_ota_parse_hex_sha256(
            c"zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz".as_ptr(),
            out.as_mut_ptr(),
        ));
    }
}

#[test]
fn test_consttime_eq() {
    unsafe {
        assert!(openmac_ota_consttime_eq(c"abc123".as_ptr(), c"abc123".as_ptr()));
        assert!(openmac_ota_consttime_eq(c"".as_ptr(), c"".as_ptr()));
        assert!(!openmac_ota_consttime_eq(c"abc123".as_ptr(), c"abc124".as_ptr()));
        assert!(!openmac_ota_consttime_eq(c"abc123".as_ptr(), c"abc12".as_ptr()));
        assert!(!openmac_ota_consttime_eq(ptr::null(), c"abc".as_ptr()));
    }
}
