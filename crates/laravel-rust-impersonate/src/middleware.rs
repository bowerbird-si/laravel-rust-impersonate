// Ported from lab404/laravel-impersonate 1.7.8 (MIT).

//! Middleware blocking access to sensitive routes while impersonating
//! (PHP `Lab404\Impersonate\Middleware\ProtectFromImpersonation`).

use laravel::container;
use laravel::http::{IntoResponse, Middleware, Next, Request, Response};
use laravel_rust_impersonate_core::{ImpersonateConfig, ImpersonateError};

use crate::adapter::{LaravelImpersonate, into_laravel_error};

/// Rejects requests made while an impersonation session is active or partial impersonation
/// session state is present (PHP `impersonate.protect` / `ProtectFromImpersonation`).
///
/// Browser requests are redirected back to a same-origin previous page (or `"/"`) without
/// running the route handler; JSON requests (`request.expects_json()`) receive `403 Forbidden`.
/// Fails closed with `500` if [`LaravelImpersonate`] cannot be resolved from the container
/// when no explicit configuration was passed to [`Self::with_config`].
#[derive(Debug, Clone, Default)]
pub struct ProtectFromImpersonation {
    config: Option<ImpersonateConfig>,
}

impl ProtectFromImpersonation {
    /// Creates the middleware, resolving [`LaravelImpersonate`] from the container (requiring
    /// [`crate::ImpersonateServiceProvider`] to be registered).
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
            let svc = LaravelImpersonate::with_config(cfg.clone()).map_err(into_laravel_error)?;
            svc.is_impersonating(session) || svc.has_any_impersonation_state(session)
        } else {
            let service = container::resolve::<LaravelImpersonate>()
                .await
                .map_err(|_| into_laravel_error(ImpersonateError::storage("resolve_service")))?;
            service.is_impersonating(session) || service.has_any_impersonation_state(session)
        };

        if is_imp {
            if request.expects_json() {
                return Err(laravel::abort_with(
                    403,
                    "This action is not allowed while impersonating.",
                ));
            }
            return Ok(LaravelImpersonate::safe_back_redirect(&request, session).into_response());
        }

        Ok(next.run(request).await)
    }
}

// Auth events contain the user, but no session. Limit access to the request
// running the guard, and keep the grant id across logout's session flush.
tokio::task_local! {
    static ACTIVE: (LaravelImpersonate, laravel::session::Session, std::cell::RefCell<Option<String>>);
    pub(crate) static INTERNAL_LOGIN: ();
}

pub(crate) struct TrackAuth(pub(crate) LaravelImpersonate);

impl Middleware for TrackAuth {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        let session = request.session()?.clone();
        self.0.discard_stale(&session);
        let grant = std::cell::RefCell::new(session.get::<String>(&self.0.grant_id_key()));
        let (response, grant) = ACTIVE
            .scope((self.0.clone(), session.clone(), grant), async {
                let response = next.run(request).await;
                (response, ACTIVE.with(|(_, _, id)| id.take()))
            })
            .await;
        self.0.discard_stale(&session);
        if let Some(id) = grant
            && session.get::<String>(&self.0.grant_id_key()).as_ref() != Some(&id)
        {
            self.0.grant_store().revoke(&id).map_err(into_laravel_error)?;
        }
        Ok(response)
    }
}

pub(crate) fn remember_grant(id: &str) {
    let _ = ACTIVE.try_with(|(_, _, grant)| grant.replace(Some(id.to_owned())));
}

fn clear_auth(login: bool) -> laravel::Result<()> {
    ACTIVE
        .try_with(|(service, session, _)| {
            if login {
                service.on_real_login(session)
            } else {
                service.on_real_logout(session)
            }
        })
        .unwrap_or(Ok(()))
        .map_err(into_laravel_error)
}

pub(crate) fn listen<U: laravel::auth::Authenticatable>(services: &mut laravel::container::Registrar) {
    use laravel::auth::events::{CurrentDeviceLoggedOut, LoggedIn, LoggedOut};
    use laravel::event::Event;
    let events = services.events();
    events.listen_at_dispatch(|_: Event<LoggedIn<U>>| async {
        if INTERNAL_LOGIN.try_with(|()| ()).is_ok() {
            return Ok(());
        }
        clear_auth(true)
    });
    events.listen_at_dispatch(|_: Event<LoggedOut<U>>| async { clear_auth(false) });
    events.listen_at_dispatch(|_: Event<CurrentDeviceLoggedOut<U>>| async { clear_auth(false) });
}
