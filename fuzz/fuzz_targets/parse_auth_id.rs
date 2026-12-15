#![no_main]

use laravel_rust_impersonate_core::{MAX_AUTH_ID_LEN, parse_auth_id};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };

    let as_string = parse_auth_id::<String>(s);
    let as_i64 = parse_auth_id::<i64>(s);
    let as_u64 = parse_auth_id::<u64>(s);

    if s.is_empty() || s.len() > MAX_AUTH_ID_LEN || s.chars().any(char::is_control) {
        assert!(as_string.is_none(), "must reject invalid string id");
        assert!(as_i64.is_none(), "must reject invalid i64 id");
        assert!(as_u64.is_none(), "must reject invalid u64 id");
        return;
    }

    assert_eq!(as_string.as_deref(), Some(s));

    if let Some(n) = as_i64 {
        assert_eq!(n.to_string(), s, "i64 id must round-trip canonically");
    }
    if let Some(n) = as_u64 {
        assert_eq!(n.to_string(), s, "u64 id must round-trip canonically");
    }
});
