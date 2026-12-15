// Ported from lab404/laravel-impersonate 1.7.8 (MIT).

//! Framework-free core for `laravel-rust-impersonate`, a Rust port of
//! [`lab404/laravel-impersonate`](https://github.com/404labfr/laravel-impersonate) 1.7.8.
//!
//! This crate provides [`ImpersonateManager`], the [`Impersonatable`] policy trait,
//! [`ImpersonateConfig`], multi-guard session switching, remember-me cookie preservation,
//! safe redirect target resolution, and the [`TakeImpersonation`] / [`LeaveImpersonation`]
//! events without depending on any web framework.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod config;
pub mod cookie;
pub mod error;
pub mod events;
pub mod manager;
pub mod memory;
pub mod redirect;
pub mod traits;

pub use crate::config::ImpersonateConfig;
pub use crate::cookie::{
    DEFAULT_REMEMBER_COOKIE_PREFIX, MAX_COOKIE_COUNT, MAX_COOKIE_HEADER_BYTES, MAX_COOKIE_NAME_LEN,
    MAX_COOKIE_VALUE_LEN, RememberCookieRecord, find_remember_cookie, find_remember_cookie_strict,
    is_authorized_remember_cookie_name, parse_cookie_header, try_parse_cookie_header,
};
pub use crate::error::ImpersonateError;
pub use crate::events::{ImpersonationAuditEvent, LeaveImpersonation, TakeImpersonation};
pub use crate::manager::ImpersonateManager;
pub use crate::redirect::{RedirectTarget, parse_redirect_target};
pub use crate::traits::{
    AuthGuards, CookieStore, EventSink, GrantStore, Impersonatable, MAX_AUTH_ID_LEN, RestorationGrant,
    RouteResolver, SessionStore, generate_grant_id, parse_auth_id,
};

/// Returns the crate version string.
#[must_use]
pub const fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}
