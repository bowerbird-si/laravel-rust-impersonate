// Ported from lab404/laravel-impersonate 1.7.8 (MIT).

//! Laravel for Rust 0.3 adapter integrating [`ImpersonateConfig`] and core security invariants
//! with `laravel::auth::Auth`, `laravel::session::Session`, `laravel::cookie::Cookie`, and
//! `laravel::event::dispatch`.

use std::collections::BTreeMap;

use laravel::auth::{Auth, Authenticatable, UserProvider};
use laravel::cookie::Cookie;
use laravel::event;
use laravel::http::{Redirect, Request};
use laravel::session::Session;
use laravel_rust_impersonate_core::manager::{compute_credential_binding, is_valid_hex_digest};
use laravel_rust_impersonate_core::traits::RouteResolver;
use laravel_rust_impersonate_core::{
    Impersonatable, ImpersonateConfig, ImpersonateError, LeaveImpersonation, RedirectTarget,
    RememberCookieRecord, TakeImpersonation, find_remember_cookie, parse_cookie_header,
    parse_redirect_target,
};
use serde_json::Value;
use subtle::ConstantTimeEq;

/// Session key used by Laravel for Rust's built-in session guard (`laravel::auth::Auth`).
const LARAVEL_AUTH_SESSION_KEY: &str = "_auth.web";

/// Optional map of named routes resolved by [`LaravelImpersonate::get_take_redirect_to`] and
/// [`LaravelImpersonate::get_leave_redirect_to`].
#[derive(Debug, Default, Clone)]
pub struct NamedRouteTable {
    routes: BTreeMap<String, String>,
}

impl NamedRouteTable {
    /// Creates an empty named-route table.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a named route mapping to `target` (relative path or `http(s)` URL).
    #[must_use]
    pub fn with_route(mut self, name: impl Into<String>, target: impl Into<String>) -> Self {
        self.routes.insert(name.into(), target.into());
        self
    }
}

impl RouteResolver for NamedRouteTable {
    fn resolve_route(&self, name: &str) -> Option<String> {
        self.routes.get(name).cloned()
    }
}

/// Cookie update produced by [`LaravelImpersonate::take`] or [`LaravelImpersonate::leave`],
/// to be applied to the outgoing HTTP response or [`Redirect`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CookieMutation {
    /// Remove the impersonator's remember cookie from the browser during impersonation.
    Forget {
        /// Cookie name to remove.
        name: String,
    },
    /// Restore the impersonator's saved remember cookie on `leave`.
    Restore {
        /// Cookie name to restore.
        name: String,
        /// Decrypted cookie value (re-encrypted by `EncryptCookies`).
        value: String,
    },
}

/// Successful result of [`LaravelImpersonate::take`].
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct TakeOutcome<U> {
    /// Event dispatched for this impersonation.
    pub event: TakeImpersonation<U>,
    /// Optional remember-me cookie deletion to attach to the response.
    pub cookie_mutation: Option<CookieMutation>,
}

/// Successful result of [`LaravelImpersonate::leave`].
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct LeaveOutcome<U> {
    /// Event dispatched for leaving impersonation.
    pub event: LeaveImpersonation<U>,
    /// Optional remember-me cookie restoration to attach to the response.
    pub cookie_mutation: Option<CookieMutation>,
}

/// Laravel for Rust 0.3 impersonation service
/// (PHP `Lab404\Impersonate\Services\ImpersonateManager`).
#[derive(Debug, Clone, Default)]
pub struct LaravelImpersonate {
    config: ImpersonateConfig,
    routes: NamedRouteTable,
}

impl LaravelImpersonate {
    /// Creates a service with default upstream PHP configuration.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a service with validated custom configuration.
    ///
    /// # Errors
    ///
    /// Returns [`ImpersonateError::InvalidConfiguration`] if `config` is invalid.
    pub fn with_config(config: ImpersonateConfig) -> Result<Self, ImpersonateError> {
        config.validate()?;
        Ok(Self {
            config,
            routes: NamedRouteTable::new(),
        })
    }

    /// Attaches a [`NamedRouteTable`] used when `take_redirect_to` or `leave_redirect_to`
    /// names a route rather than a literal relative path or `"back"`.
    #[must_use]
    pub fn with_routes(mut self, routes: NamedRouteTable) -> Self {
        self.routes = routes;
        self
    }

    /// Returns the active configuration.
    #[must_use]
    pub const fn config(&self) -> &ImpersonateConfig {
        &self.config
    }

    /// Internal session key holding the impersonator's credential binding digest.
    #[must_use]
    pub fn credential_binding_key(&self) -> String {
        format!("{}:binding", self.config.session_key)
    }

    /// Returns `true` when the session currently records an active impersonation
    /// (PHP `ImpersonateManager::isImpersonating()`).
    #[must_use]
    pub fn is_impersonating(&self, session: &Session) -> bool {
        self.get_impersonator_id(session).is_some()
    }

    /// Returns the stored impersonator ID from the session, if any
    /// (PHP `ImpersonateManager::getImpersonatorId()`).
    #[must_use]
    pub fn get_impersonator_id(&self, session: &Session) -> Option<String> {
        let value = session.get::<Value>(&self.config.session_key)?;
        match value {
            Value::String(s) if !s.is_empty() => Some(s),
            Value::Number(n) => Some(n.to_string()),
            _ => None,
        }
    }

    /// Returns the original impersonator's guard name stored in the session
    /// (PHP `ImpersonateManager::getImpersonatorGuardName()`).
    #[must_use]
    pub fn get_impersonator_guard_name(&self, session: &Session) -> Option<String> {
        session
            .get::<String>(&self.config.session_guard)
            .filter(|s| !s.is_empty())
    }

    /// Returns the explicit target guard name stored in the session, if any
    /// (PHP `ImpersonateManager::getImpersonatorGuardUsingName()`).
    #[must_use]
    pub fn get_impersonator_guard_using_name(&self, session: &Session) -> Option<String> {
        session
            .get::<String>(&self.config.session_guard_using)
            .filter(|s| !s.is_empty())
    }

    /// Retrieves the original impersonator user via `provider`, or `None` if not impersonating
    /// (PHP `ImpersonateManager::getImpersonator()`).
    ///
    /// # Errors
    ///
    /// Returns [`ImpersonateError::MissingUserProvider`] if the stored guard does not match
    /// `default_impersonator_guard`, [`ImpersonateError::UserNotFound`] if the user cannot be
    /// resolved, or [`ImpersonateError::Storage`] on provider failure.
    pub async fn get_impersonator<U, P>(
        &self,
        session: &Session,
        provider: &P,
    ) -> Result<Option<U>, ImpersonateError>
    where
        U: Authenticatable + Impersonatable,
        P: UserProvider<User = U>,
    {
        let Some(id_str) = self.get_impersonator_id(session) else {
            return Ok(None);
        };
        if let Some(guard) = self.get_impersonator_guard_name(session)
            && guard != self.config.default_impersonator_guard
        {
            return Err(ImpersonateError::MissingUserProvider { guard });
        }
        let id = parse_auth_id::<U::Id>(&id_str).ok_or_else(|| ImpersonateError::InvalidSessionState {
            reason: "stored impersonator id cannot be parsed".to_owned(),
        })?;
        let user = provider
            .find(&id)
            .await
            .map_err(|e| ImpersonateError::Storage(e.to_string()))?
            .ok_or_else(|| ImpersonateError::UserNotFound {
                guard: self.config.default_impersonator_guard.clone(),
            })?;
        Ok(Some(user))
    }

    /// Removes all impersonation keys from `session`
    /// (PHP `ImpersonateManager::clear()`).
    pub fn clear(&self, session: &Session) {
        session.forget(&self.config.session_key);
        session.forget(&self.config.session_guard);
        session.forget(&self.config.session_guard_using);
        session.forget(&self.config.remember_cookie_prefix);
        session.forget(&self.credential_binding_key());
    }

    /// Clears impersonation keys after a standard (non-impersonation) login
    /// (PHP `Login` event listener).
    pub fn on_real_login(&self, session: &Session) {
        self.clear(session);
    }

    /// Clears impersonation keys after a standard (non-impersonation) logout
    /// (PHP `Logout` event listener).
    pub fn on_real_logout(&self, session: &Session) {
        self.clear(session);
    }

    /// Resolves and validates the redirect target after taking impersonation
    /// (PHP `ImpersonateManager::getTakeRedirectTo()`).
    ///
    /// # Errors
    ///
    /// Returns [`ImpersonateError::InvalidRedirectTarget`] if the configured target is unsafe.
    pub fn get_take_redirect_to(&self) -> Result<RedirectTarget, ImpersonateError> {
        parse_redirect_target(&self.config.take_redirect_to, &self.routes)
    }

    /// Resolves and validates the redirect target after leaving impersonation, consuming any
    /// one-shot `laravel-impersonate:leave_redirect_to` session override first
    /// (PHP `ImpersonateManager::getLeaveRedirectTo()`).
    ///
    /// # Errors
    ///
    /// Returns [`ImpersonateError::InvalidRedirectTarget`] if the resolved target is unsafe.
    pub fn get_leave_redirect_to(&self, session: &Session) -> Result<RedirectTarget, ImpersonateError> {
        let raw = if let Some(val) = session.get::<Value>(&self.config.leave_redirect_session_key) {
            session.forget(&self.config.leave_redirect_session_key);
            match val.as_str() {
                Some(s) => s.to_owned(),
                None => {
                    return Err(ImpersonateError::InvalidRedirectTarget {
                        reason: "session leave_redirect_to value must be a string".to_owned(),
                    });
                }
            }
        } else {
            self.config.leave_redirect_to.clone()
        };

        parse_redirect_target(&raw, &self.routes)
    }

    /// Returns `true` if any impersonation session key (including null markers, credential
    /// binding, or saved remember cookie) exists in `session`.
    #[must_use]
    pub fn has_any_impersonation_state(&self, session: &Session) -> bool {
        session.exists(&self.config.session_key)
            || session.exists(&self.config.session_guard)
            || session.exists(&self.config.session_guard_using)
            || session.exists(&self.credential_binding_key())
            || session.exists(&self.config.remember_cookie_prefix)
    }

    /// Starts impersonating the user identified by `target_id` on `auth` and `session`
    /// (PHP `ImpersonateManager::take` + `ImpersonateController::take` checks).
    ///
    /// Enforces all security invariants:
    /// - Refuses nested impersonation (`AlreadyImpersonating`).
    /// - Requires an authenticated user (`Unauthenticated`).
    /// - Refuses self-impersonation on the same guard (`SelfImpersonation`).
    /// - Runs both `from.can_impersonate()` and `to.can_be_impersonated()`.
    /// - Saves any `remember_web*` cookie in the session and returns [`CookieMutation::Forget`]
    ///   without mutating database remember tokens.
    /// - Calls `auth.login(&to).remember(false)` which regenerates the session ID and CSRF token
    ///   and updates `_auth.web` with `to`'s password fingerprint.
    /// - Binds the impersonator's credential digest into the session for `leave()` verification.
    /// - Dispatches [`TakeImpersonation`] on Laravel's event dispatcher.
    ///
    /// # Errors
    ///
    /// Returns an [`ImpersonateError`] on policy denial, missing user/guard, or storage failure.
    pub async fn take<U, P>(
        &self,
        auth: &Auth<U>,
        session: &Session,
        provider: &P,
        request_cookies: &[(String, String)],
        target_id: &U::Id,
        guard_name: Option<&str>,
    ) -> Result<TakeOutcome<U>, ImpersonateError>
    where
        U: Authenticatable + Impersonatable,
        P: UserProvider<User = U>,
    {
        if self.is_impersonating(session) {
            return Err(ImpersonateError::AlreadyImpersonating);
        }
        if self.has_any_impersonation_state(session) {
            return Err(ImpersonateError::InvalidSessionState {
                reason: "partial impersonation session state present".to_owned(),
            });
        }

        let from = auth
            .user()
            .await
            .map_err(|e| ImpersonateError::Storage(e.to_string()))?
            .ok_or(ImpersonateError::Unauthenticated)?;

        let current_guard = self.config.default_impersonator_guard.clone();
        let explicit_guard = guard_name.filter(|g| !g.is_empty());
        let effective_guard = explicit_guard
            .unwrap_or(&self.config.default_impersonator_guard)
            .to_owned();

        // Laravel for Rust 0.3 has one built-in session guard; fail closed on unknown guards.
        if effective_guard != self.config.default_impersonator_guard {
            return Err(ImpersonateError::MissingUserProvider {
                guard: effective_guard,
            });
        }

        // Check actor policy before probing target existence? Wait: self-check and actor policy
        // run first so unauthorized users cannot enumerate target user IDs.
        let target_id_str = auth_id_to_string(target_id)?;
        if from.impersonate_id() == target_id_str && current_guard == effective_guard {
            return Err(ImpersonateError::SelfImpersonation);
        }
        if !from.can_impersonate() {
            return Err(ImpersonateError::CannotImpersonate);
        }

        let to = provider
            .find(target_id)
            .await
            .map_err(|e| ImpersonateError::Storage(e.to_string()))?
            .ok_or_else(|| ImpersonateError::UserNotFound {
                guard: effective_guard.clone(),
            })?;

        if from.impersonate_id() == to.impersonate_id() && current_guard == effective_guard {
            return Err(ImpersonateError::SelfImpersonation);
        }
        if !to.can_be_impersonated() {
            return Err(ImpersonateError::CannotBeImpersonated);
        }

        let saved_remember = find_remember_cookie(request_cookies, &self.config.remember_cookie_prefix);

        let from_id = from.impersonate_id();
        let to_id = to.impersonate_id();
        let from_pw = effective_password_hash(&from);
        let binding = compute_credential_binding(&current_guard, &from_id, from_pw, &effective_guard, &to_id);
        let sid_before = session.id();

        session.put(&self.config.session_key, &from_id);
        session.put(&self.config.session_guard, &current_guard);
        match explicit_guard {
            Some(g) => session.put(&self.config.session_guard_using, g),
            None => session.put(&self.config.session_guard_using, Value::Null),
        }
        session.put(&self.credential_binding_key(), &binding);
        if let Some(ref record) = saved_remember {
            session.put(&self.config.remember_cookie_prefix, record.to_session_value());
        }

        if let Err(err) = auth.login(&to).remember(false).await {
            self.clear(session);
            return Err(ImpersonateError::Storage(err.to_string()));
        }

        if session.id() == sid_before
            && let Err(err) = session.regenerate()
        {
            self.clear(session);
            return Err(ImpersonateError::Storage(err.to_string()));
        }

        let ev = TakeImpersonation::new(from, to, current_guard, effective_guard);
        event::dispatch(ev.clone())
            .await
            .map_err(|e| ImpersonateError::Storage(e.to_string()))?;

        let cookie_mutation = saved_remember.map(|r| CookieMutation::Forget { name: r.name });
        Ok(TakeOutcome {
            event: ev,
            cookie_mutation,
        })
    }

    /// Ends the active impersonation session and restores the original impersonator
    /// (PHP `ImpersonateManager::leave()`).
    ///
    /// Reads the impersonator identity and credential binding exclusively from the server-side
    /// session. Fails closed (clearing auth and impersonation state and invalidating the session)
    /// if session metadata is missing, malformed, points to a deleted user, or if the
    /// impersonator's password hash changed while impersonating.
    ///
    /// # Errors
    ///
    /// Returns [`ImpersonateError::NotImpersonating`],
    /// [`ImpersonateError::InvalidSessionState`],
    /// [`ImpersonateError::ImpersonatorCredentialChanged`], or storage errors.
    pub async fn leave<U, P>(
        &self,
        auth: &Auth<U>,
        session: &Session,
        provider: &P,
    ) -> Result<LeaveOutcome<U>, ImpersonateError>
    where
        U: Authenticatable + Impersonatable,
        P: UserProvider<User = U>,
    {
        if !self.has_any_impersonation_state(session) {
            return Err(ImpersonateError::NotImpersonating);
        }

        let Some(impersonator_id_str) = self.get_impersonator_id(session) else {
            self.fail_closed(session);
            return Err(ImpersonateError::InvalidSessionState {
                reason: "missing impersonator id".to_owned(),
            });
        };

        let Some(impersonator_guard) = self.get_impersonator_guard_name(session) else {
            self.fail_closed(session);
            return Err(ImpersonateError::InvalidSessionState {
                reason: "missing impersonator guard".to_owned(),
            });
        };

        if impersonator_guard != self.config.default_impersonator_guard {
            self.fail_closed(session);
            return Err(ImpersonateError::MissingUserProvider {
                guard: impersonator_guard,
            });
        }

        let Some(stored_binding) = session
            .get::<String>(&self.credential_binding_key())
            .filter(|s| is_valid_hex_digest(s))
        else {
            self.fail_closed(session);
            return Err(ImpersonateError::InvalidSessionState {
                reason: "missing or malformed credential binding".to_owned(),
            });
        };

        let Some(impersonator_id) = parse_auth_id::<U::Id>(&impersonator_id_str) else {
            self.fail_closed(session);
            return Err(ImpersonateError::InvalidSessionState {
                reason: "stored impersonator id cannot be parsed".to_owned(),
            });
        };

        let target_guard = self
            .get_impersonator_guard_using_name(session)
            .unwrap_or_else(|| self.config.default_impersonator_guard.clone());

        let Some(impersonated) = auth.user().await.ok().flatten() else {
            self.fail_closed(session);
            return Err(ImpersonateError::InvalidSessionState {
                reason: "no active impersonated user on target guard".to_owned(),
            });
        };

        let impersonator = match provider.find(&impersonator_id).await {
            Ok(Some(user)) => user,
            Ok(None) => {
                self.fail_closed(session);
                return Err(ImpersonateError::UserNotFound {
                    guard: impersonator_guard,
                });
            }
            Err(err) => {
                self.fail_closed(session);
                return Err(ImpersonateError::Storage(err.to_string()));
            }
        };

        let expected_binding = compute_credential_binding(
            &impersonator_guard,
            &impersonator_id_str,
            effective_password_hash(&impersonator),
            &target_guard,
            &impersonated.impersonate_id(),
        );
        if !bool::from(stored_binding.as_bytes().ct_eq(expected_binding.as_bytes())) {
            self.fail_closed(session);
            return Err(ImpersonateError::ImpersonatorCredentialChanged);
        }

        let sid_before = session.id();
        if let Err(err) = auth.login(&impersonator).remember(false).await {
            self.fail_closed(session);
            return Err(ImpersonateError::Storage(err.to_string()));
        }
        if session.id() == sid_before
            && let Err(err) = session.regenerate()
        {
            self.fail_closed(session);
            return Err(ImpersonateError::Storage(err.to_string()));
        }

        let cookie_mutation = session
            .get::<Value>(&self.config.remember_cookie_prefix)
            .and_then(|v| RememberCookieRecord::from_session_value(&v))
            .map(|r| CookieMutation::Restore {
                name: r.name,
                value: r.value,
            });

        self.clear(session);

        let ev = LeaveImpersonation::new(impersonator, Some(impersonated), impersonator_guard, target_guard);
        event::dispatch(ev.clone())
            .await
            .map_err(|e| ImpersonateError::Storage(e.to_string()))?;

        Ok(LeaveOutcome {
            event: ev,
            cookie_mutation,
        })
    }

    /// Helper equivalent to PHP `can_impersonate()` for the current request's `Auth<U>`.
    ///
    /// # Errors
    ///
    /// Returns [`ImpersonateError::Storage`] if loading the user fails.
    pub async fn can_impersonate<U>(&self, auth: &Auth<U>) -> Result<bool, ImpersonateError>
    where
        U: Authenticatable + Impersonatable,
    {
        let user = auth
            .user()
            .await
            .map_err(|e| ImpersonateError::Storage(e.to_string()))?;
        Ok(user.is_some_and(|u| u.can_impersonate()))
    }

    /// Helper equivalent to PHP `can_be_impersonated($user)` for the current request's `Auth<U>`.
    ///
    /// # Errors
    ///
    /// Returns [`ImpersonateError::Storage`] if loading the user fails.
    pub async fn can_be_impersonated<U>(&self, auth: &Auth<U>, target: &U) -> Result<bool, ImpersonateError>
    where
        U: Authenticatable + Impersonatable,
    {
        let user = auth
            .user()
            .await
            .map_err(|e| ImpersonateError::Storage(e.to_string()))?;
        Ok(user.is_some_and(|current| !current.is_same_user(target) && target.can_be_impersonated()))
    }

    /// Helper equivalent to PHP `is_impersonating()` requiring both an authenticated user and
    /// active impersonation session state.
    ///
    /// # Errors
    ///
    /// Returns [`ImpersonateError::Storage`] if loading the user fails.
    pub async fn is_impersonating_user<U>(
        &self,
        auth: &Auth<U>,
        session: &Session,
    ) -> Result<bool, ImpersonateError>
    where
        U: Authenticatable + Impersonatable,
    {
        let checked = auth
            .check()
            .await
            .map_err(|e| ImpersonateError::Storage(e.to_string()))?;
        Ok(checked && self.is_impersonating(session))
    }

    /// Extracts decrypted cookies from a Laravel [`Request`] for remember-me cookie preservation.
    #[must_use]
    pub fn request_cookies(request: &Request) -> Vec<(String, String)> {
        let Some(raw) = request.header("cookie") else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for (name, _) in parse_cookie_header(raw) {
            if let Some(decoded) = request.cookie(&name) {
                out.push((name, decoded));
            }
        }
        out
    }

    /// Converts a validated [`RedirectTarget`] into a Laravel [`Redirect`].
    pub fn redirect_for(target: RedirectTarget) -> Redirect {
        match target {
            RedirectTarget::Back => Redirect::back(),
            RedirectTarget::Location(loc) => Redirect::to(loc),
            _ => Redirect::to("/"),
        }
    }

    /// Applies an optional [`CookieMutation`] to a [`Redirect`] response.
    pub fn apply_cookie_mutation(redirect: Redirect, mutation: Option<CookieMutation>) -> Redirect {
        match mutation {
            Some(CookieMutation::Forget { name }) => redirect.without_cookie(name),
            Some(CookieMutation::Restore { name, value }) => {
                redirect.with_cookie(Cookie::new(name, value).forever())
            }
            _ => redirect,
        }
    }

    fn fail_closed(&self, session: &Session) {
        session.forget(LARAVEL_AUTH_SESSION_KEY);
        self.clear(session);
        let _ = session.invalidate();
    }
}

/// Converts an [`ImpersonateError`] into a [`laravel::Error`] carrying the matching HTTP
/// status code (`401`, `403`, `404`, or `500`).
pub fn into_laravel_error(err: ImpersonateError) -> laravel::Error {
    laravel::Error::new(err.http_status(), err)
}

/// Top-level helper equivalent to PHP `can_impersonate()` using default configuration.
///
/// # Errors
///
/// Propagates [`ImpersonateError::Storage`] on provider failures.
pub async fn can_impersonate<U>(auth: &Auth<U>) -> Result<bool, ImpersonateError>
where
    U: Authenticatable + Impersonatable,
{
    LaravelImpersonate::new().can_impersonate(auth).await
}

/// Top-level helper equivalent to PHP `can_be_impersonated($user)` using default configuration.
///
/// # Errors
///
/// Propagates [`ImpersonateError::Storage`] on provider failures.
pub async fn can_be_impersonated<U>(auth: &Auth<U>, target: &U) -> Result<bool, ImpersonateError>
where
    U: Authenticatable + Impersonatable,
{
    LaravelImpersonate::new().can_be_impersonated(auth, target).await
}

/// Top-level helper checking whether `session` has an active impersonation key
/// (using default configuration).
#[must_use]
pub fn is_impersonating(session: &Session) -> bool {
    LaravelImpersonate::new().is_impersonating(session)
}

/// Top-level helper equivalent to PHP `is_impersonating()` checking both authentication and
/// impersonation session state (using default configuration).
///
/// # Errors
///
/// Propagates [`ImpersonateError::Storage`] on provider failures.
pub async fn is_impersonating_user<U>(auth: &Auth<U>, session: &Session) -> Result<bool, ImpersonateError>
where
    U: Authenticatable + Impersonatable,
{
    LaravelImpersonate::new()
        .is_impersonating_user(auth, session)
        .await
}

/// Top-level helper clearing impersonation keys after a standard login (default configuration).
pub fn on_real_login(session: &Session) {
    LaravelImpersonate::new().on_real_login(session);
}

/// Top-level helper clearing impersonation keys after a standard logout (default configuration).
pub fn on_real_logout(session: &Session) {
    LaravelImpersonate::new().on_real_logout(session);
}

fn effective_password_hash<U: Authenticatable + Impersonatable>(user: &U) -> Option<&str> {
    user.auth_password()
        .map(|h| h.as_str())
        .or_else(|| user.auth_password_hash())
}

fn auth_id_to_string<Id: serde::Serialize>(id: &Id) -> Result<String, ImpersonateError> {
    match serde_json::to_value(id).map_err(|e| ImpersonateError::Storage(e.to_string()))? {
        Value::String(s) => Ok(s),
        other => Ok(other.to_string()),
    }
}

/// Parses a string route parameter or stored session ID into `Id`.
pub(crate) fn parse_auth_id<Id: serde::de::DeserializeOwned>(raw: &str) -> Option<Id> {
    if let Ok(id) = serde_json::from_value(Value::String(raw.to_owned())) {
        return Some(id);
    }
    if let Ok(n) = raw.parse::<i64>()
        && let Ok(id) = serde_json::from_value(Value::Number(n.into()))
    {
        return Some(id);
    }
    if let Ok(n) = raw.parse::<u64>()
        && let Ok(id) = serde_json::from_value(Value::Number(n.into()))
    {
        return Some(id);
    }
    None
}
