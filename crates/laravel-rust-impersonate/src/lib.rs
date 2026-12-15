//! Rust port of lab404/laravel-impersonate: TODO: one sentence on what laravel-rust-impersonate does.
//!
//! Upstream: <https://github.com/404labfr/laravel-impersonate>
//!
//! ```
//! assert_eq!(laravel_rust_impersonate::version(), env!("CARGO_PKG_VERSION"));
//! ```
#![forbid(unsafe_code)]
#![deny(missing_docs)]

/// The version of this crate.
///
/// ```
/// assert!(!laravel_rust_impersonate::version().is_empty());
/// ```
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[cfg(test)]
mod tests {
    #[test]
    fn version_is_set() {
        assert_eq!(super::version(), env!("CARGO_PKG_VERSION"));
    }
}
