// Ported from lab404/laravel-impersonate 1.7.8 (MIT).

//! Built-in impersonation routes and handlers
//! (PHP `Route::impersonate()` and `Lab404\Impersonate\Controllers\ImpersonateController`).
//!
//! Security hardening: registers `POST` routes instead of PHP's `GET` routes so Laravel for
//! Rust's `web` middleware group (`PreventRequestForgery`) protects both endpoints from CSRF,
//! and validates redirect destinations before committing any identity transition.

use laravel::auth::{Auth, Authenticatable, Authenticate, UserProvider};
use laravel::container;
use laravel::http::{Redirect, Request};
use laravel::routing::{Params, Router};
use laravel::session::Session;
use laravel_rust_impersonate_core::{Impersonatable, ImpersonateError, parse_auth_id};

use crate::adapter::{LaravelImpersonate, into_laravel_error};

/// Extension trait adding `route.impersonate::<U, P>()` to [`Router`]
/// (PHP `Route::impersonate()`).
pub trait ImpersonateRouterExt {
    /// Registers the impersonation endpoints on this router:
    ///
    /// - `POST /impersonate/take/{id}/{guard_name?}` (protected by [`Authenticate`])
    /// - `POST /impersonate/leave`
    ///
    /// Mount these inside `routing.web(...)` so `EncryptCookies`, `StartSession`, and
    /// `PreventRequestForgery` (CSRF) protect both endpoints, and register
    /// [`crate::ImpersonateServiceProvider`] so the container holds the configured
    /// [`LaravelImpersonate`] service and its single-use grant store.
    fn impersonate<U, P>(&mut self) -> &mut Self
    where
        U: Authenticatable + Impersonatable,
        P: UserProvider<User = U> + 'static;
}

impl ImpersonateRouterExt for Router {
    fn impersonate<U, P>(&mut self) -> &mut Self
    where
        U: Authenticatable + Impersonatable,
        P: UserProvider<User = U> + 'static,
    {
        self.post("/impersonate/take/{id}/{guard_name?}", take_handler::<U, P>)
            .middleware(Authenticate);
        self.post("/impersonate/leave", leave_handler::<U, P>);
        self
    }
}

/// HTTP handler for `POST /impersonate/take/{id}/{guard_name?}`
/// (PHP `ImpersonateController::take`).
///
/// Validates the configured redirect target before switching identity so an invalid redirect
/// can never leave a switched identity authenticated or drop a remember-cookie deletion.
///
/// # Errors
///
/// Returns `401` when unauthenticated, `403` on policy refusal / self-impersonation /
/// nested impersonation, `404` when the target user does not exist, or `500` on invalid
/// configuration/guard/session driver/service registration.
pub async fn take_handler<U, P>(
    auth: Auth<U>,
    session: Session,
    Params((raw_id, guard_name)): Params<(String, Option<String>)>,
    request: Request,
) -> laravel::Result<Redirect>
where
    U: Authenticatable + Impersonatable,
    P: UserProvider<User = U> + 'static,
{
    let service = resolve_service().await?;
    let provider = container::resolve::<P>().await?;

    // Resolve and validate the redirect target BEFORE any identity switch can commit.
    let target = service.get_take_redirect_to().map_err(into_laravel_error)?;

    let target_id = parse_auth_id::<U::Id>(&raw_id).ok_or_else(|| {
        into_laravel_error(ImpersonateError::UserNotFound {
            guard: guard_name
                .as_deref()
                .unwrap_or(&service.config().default_impersonator_guard)
                .to_owned(),
        })
    })?;

    let cookies = service
        .extract_remember_cookies(&request)
        .map_err(into_laravel_error)?;
    let outcome = service
        .take(
            &auth,
            &session,
            &*provider,
            &cookies,
            &target_id,
            guard_name.as_deref(),
        )
        .await
        .map_err(into_laravel_error)?;

    let redirect = LaravelImpersonate::redirect_for_request(target, &request, &session);
    Ok(LaravelImpersonate::apply_cookie_mutation(
        redirect,
        outcome.cookie_mutation,
    ))
}

/// HTTP handler for `POST /impersonate/leave`
/// (PHP `ImpersonateController::leave`).
///
/// Validates the configured or session-overridden redirect target before restoring identity
/// so an invalid redirect can never leave a switched identity authenticated or drop a
/// remember-cookie restoration.
///
/// # Errors
///
/// Returns `403` when not impersonating, when session metadata is invalid, or when the
/// impersonator's credentials changed during impersonation, or `500` on invalid redirect,
/// unsafe session driver, or missing service registration.
pub async fn leave_handler<U, P>(
    auth: Auth<U>,
    session: Session,
    request: Request,
) -> laravel::Result<Redirect>
where
    U: Authenticatable + Impersonatable,
    P: UserProvider<User = U> + 'static,
{
    let service = resolve_service().await?;
    let provider = container::resolve::<P>().await?;

    // Validate the leave redirect target BEFORE committing leave().
    let target = service
        .peek_leave_redirect_to(&session)
        .map_err(into_laravel_error)?;

    let outcome = service
        .leave(&auth, &session, &*provider)
        .await
        .map_err(into_laravel_error)?;

    service.consume_leave_redirect_override(&session);

    let redirect = LaravelImpersonate::redirect_for_request(target, &request, &session);
    Ok(LaravelImpersonate::apply_cookie_mutation(
        redirect,
        outcome.cookie_mutation,
    ))
}

async fn resolve_service() -> laravel::Result<LaravelImpersonate> {
    container::resolve::<LaravelImpersonate>()
        .await
        .map(|svc| (*svc).clone())
        .map_err(|_| into_laravel_error(ImpersonateError::storage("resolve_service")))
}
