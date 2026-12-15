#![no_main]

use laravel_rust_impersonate_core::{
    DEFAULT_REMEMBER_COOKIE_PREFIX, MAX_COOKIE_NAME_LEN, MAX_COOKIE_VALUE_LEN,
    find_remember_cookie, parse_cookie_header,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(header) = std::str::from_utf8(data) {
        let parsed = parse_cookie_header(header);
        if let Some(rec) = find_remember_cookie(&parsed, DEFAULT_REMEMBER_COOKIE_PREFIX) {
            assert!(!rec.name.is_empty() && rec.name.len() <= MAX_COOKIE_NAME_LEN);
            assert!(!rec.value.is_empty() && rec.value.len() <= MAX_COOKIE_VALUE_LEN);
            assert!(!rec.value.bytes().any(|b| b < 0x20 || b == 0x7f || b == b';'));
        }
    }
});
