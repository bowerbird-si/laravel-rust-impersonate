// Ported from lab404/laravel-impersonate 1.7.8 (MIT).

//! Rust port of [`lab404/laravel-impersonate`](https://github.com/404labfr/laravel-impersonate)
//! 1.7.8 for Laravel for Rust 0.3.
//!
//! Provides [`LaravelImpersonate`], [`ImpersonateServiceProvider`], [`ProtectFromImpersonation`],
//! [`ImpersonateRouterExt`] (`POST /impersonate/take/{id}/{guard_name?}` and
//! `POST /impersonate/leave` with CSRF protection), [`TakeImpersonation`] / [`LeaveImpersonation`]
//! events, and template/handler helper predicates.
//!
//! For framework-free multi-guard impersonation, see [`laravel_rust_impersonate_core`].

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod adapter;
pub mod middleware;
pub mod provider;
pub mod routes;

pub use laravel_rust_impersonate_core::manager::compute_credential_binding;
pub use laravel_rust_impersonate_core::{
    GrantStore, Impersonatable, ImpersonateConfig, ImpersonateError, ImpersonateManager,
    ImpersonationAuditEvent, LeaveImpersonation, RedirectTarget, RememberCookieRecord, RestorationGrant,
    TakeImpersonation, find_remember_cookie, find_remember_cookie_strict, parse_auth_id, parse_cookie_header,
    parse_redirect_target, try_parse_cookie_header,
};

pub use crate::adapter::{
    CookieMutation, LaravelImpersonate, LeaveOutcome, NamedRouteTable, TakeOutcome, can_be_impersonated,
    can_impersonate, into_laravel_error, is_impersonating, is_impersonating_user, on_real_login,
    on_real_logout,
};
pub use crate::middleware::ProtectFromImpersonation;
pub use crate::provider::ImpersonateServiceProvider;
pub use crate::routes::{ImpersonateRouterExt, leave_handler, take_handler};

/// Returns the crate version string.
#[must_use]
pub const fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}
