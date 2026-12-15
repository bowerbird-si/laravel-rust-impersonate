#![no_main]

use laravel_rust_impersonate_core::traits::NoRoutes;
use laravel_rust_impersonate_core::{RedirectTarget, parse_redirect_target};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(input) = std::str::from_utf8(data) {
        if let Ok(RedirectTarget::Location(loc)) = parse_redirect_target(input, &NoRoutes) {
            assert!(loc.starts_with('/'));
            assert!(!loc.starts_with("//"));
            assert!(!loc.contains('\\'));
            assert!(!loc.bytes().any(|b| b < 0x20 || b == 0x7f));
        }
    }
});
