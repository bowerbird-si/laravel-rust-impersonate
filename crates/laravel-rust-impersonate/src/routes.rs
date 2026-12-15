// Ported from lab404/laravel-impersonate 1.7.8 (MIT).

//! Built-in impersonation routes and handlers
//! (PHP `Route::impersonate()` and `Lab404\Impersonate\Controllers\ImpersonateController`).
//!
//! Security hardening: registers `POST` routes instead of PHP's `GET` routes so Laravel for
//! Rust's `web` middleware group (`PreventRequestForgery`) protects both endpoints from CSRF.

use laravel::auth::{Auth, Authenticatable, Authenticate, UserProvider};
use laravel::container;
use laravel::http::{Redirect, Request};
use laravel::routing::{Params, Router};
use laravel::session::Session;
use laravel_rust_impersonate_core::{Impersonatable, ImpersonateError};

use crate::adapter::{LaravelImpersonate, into_laravel_error, parse_auth_id};

/// Extension trait adding `route.impersonate::<U, P>()` to [`Router`]
/// (PHP `Route::impersonate()`).
pub trait ImpersonateRouterExt {
    /// Registers the impersonation endpoints on this router:
    ///
    /// - `POST /impersonate/take/{id}/{guard_name?}` (protected by [`Authenticate`])
    /// - `POST /impersonate/leave`
    ///
    /// Mount these inside `routing.web(...)` so `EncryptCookies`, `StartSession`, and
    /// `PreventRequestForgery` (CSRF) protect both endpoints.
    fn impersonate<U, P>(&mut self) -> &mut Self
    where
        U: Authenticatable + Impersonatable,
        P: UserProvider<User = U>;
}

impl ImpersonateRouterExt for Router {
    fn impersonate<U, P>(&mut self) -> &mut Self
    where
        U: Authenticatable + Impersonatable,
        P: UserProvider<User = U>,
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
/// # Errors
///
/// Returns `401` when unauthenticated, `403` on policy refusal / self-impersonation /
/// nested impersonation, `404` when the target user does not exist, or `500` on invalid
/// configuration/guard.
pub async fn take_handler<U, P>(
    auth: Auth<U>,
    session: Session,
    Params((raw_id, guard_name)): Params<(String, Option<String>)>,
    request: Request,
) -> laravel::Result<Redirect>
where
    U: Authenticatable + Impersonatable,
    P: UserProvider<User = U>,
{
    let service = resolve_service().await;
    let provider = container::resolve::<P>().await?;

    let target_id = parse_auth_id::<U::Id>(&raw_id).ok_or_else(|| {
        into_laravel_error(ImpersonateError::UserNotFound {
            guard: guard_name
                .as_deref()
                .unwrap_or(&service.config().default_impersonator_guard)
                .to_owned(),
        })
    })?;

    let cookies = LaravelImpersonate::request_cookies(&request);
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

    let target = service.get_take_redirect_to().map_err(into_laravel_error)?;
    let redirect = LaravelImpersonate::redirect_for(target);
    Ok(LaravelImpersonate::apply_cookie_mutation(
        redirect,
        outcome.cookie_mutation,
    ))
}

/// HTTP handler for `POST /impersonate/leave`
/// (PHP `ImpersonateController::leave`).
///
/// # Errors
///
/// Returns `403` when not impersonating, when session metadata is invalid, or when the
/// impersonator's credentials changed during impersonation.
pub async fn leave_handler<U, P>(auth: Auth<U>, session: Session) -> laravel::Result<Redirect>
where
    U: Authenticatable + Impersonatable,
    P: UserProvider<User = U>,
{
    let service = resolve_service().await;
    let provider = container::resolve::<P>().await?;

    let outcome = service
        .leave(&auth, &session, &*provider)
        .await
        .map_err(into_laravel_error)?;

    let target = service
        .get_leave_redirect_to(&session)
        .map_err(into_laravel_error)?;
    let redirect = LaravelImpersonate::redirect_for(target);
    Ok(LaravelImpersonate::apply_cookie_mutation(
        redirect,
        outcome.cookie_mutation,
    ))
}

async fn resolve_service() -> LaravelImpersonate {
    match container::resolve::<LaravelImpersonate>().await {
        Ok(svc) => (*svc).clone(),
        Err(_) => LaravelImpersonate::new(),
    }
}
