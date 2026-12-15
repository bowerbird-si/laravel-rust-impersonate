// Ported from lab404/laravel-impersonate 1.7.8 (MIT).

//! Middleware blocking access to sensitive routes while impersonating
//! (PHP `Lab404\Impersonate\Middleware\ProtectFromImpersonation`).

use laravel::container;
use laravel::http::{IntoResponse, Middleware, Next, Redirect, Request, Response};
use laravel_rust_impersonate_core::ImpersonateConfig;

use crate::adapter::LaravelImpersonate;

/// Rejects requests made while an impersonation session is active
/// (PHP `impersonate.protect` / `ProtectFromImpersonation`).
///
/// Browser requests are redirected back via [`Redirect::back()`] without running the route
/// handler; JSON requests (`request.expects_json()`) receive `403 Forbidden`.
#[derive(Debug, Clone, Default)]
pub struct ProtectFromImpersonation {
    config: Option<ImpersonateConfig>,
}

impl ProtectFromImpersonation {
    /// Creates the middleware, resolving [`LaravelImpersonate`] from the container (or falling
    /// back to default configuration).
    #[must_use]
    pub fn new() -> Self {
        Self { config: None }
    }

    /// Creates the middleware with an explicit [`ImpersonateConfig`].
    #[must_use]
    pub fn with_config(config: ImpersonateConfig) -> Self {
        Self { config: Some(config) }
    }
}

impl Middleware for ProtectFromImpersonation {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        let session = request.session()?;

        let is_imp = if let Some(ref cfg) = self.config {
            let svc =
                LaravelImpersonate::with_config(cfg.clone()).map_err(crate::adapter::into_laravel_error)?;
            svc.is_impersonating(session) || svc.has_any_impersonation_state(session)
        } else if let Ok(service) = container::resolve::<LaravelImpersonate>().await {
            service.is_impersonating(session) || service.has_any_impersonation_state(session)
        } else {
            let svc = LaravelImpersonate::new();
            svc.is_impersonating(session) || svc.has_any_impersonation_state(session)
        };

        if is_imp {
            if request.expects_json() {
                return Err(laravel::abort_with(
                    403,
                    "This action is not allowed while impersonating.",
                ));
            }
            return Ok(Redirect::back().into_response());
        }

        Ok(next.run(request).await)
    }
}
