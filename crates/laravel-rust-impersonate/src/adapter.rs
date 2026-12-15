// Ported from lab404/laravel-impersonate 1.7.8 (MIT).

//! Laravel for Rust 0.3 adapter integrating [`ImpersonateConfig`] and core security invariants
//! with `laravel::auth::Auth`, `laravel::session::Session`, `laravel::crypt`, `laravel::cookie::Cookie`,
//! and `laravel::event::dispatch`.

use std::any::TypeId;
use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use laravel::auth::{Auth, Authenticatable, UserProvider};
use laravel::config::session::Driver as SessionDriver;
use laravel::cookie::Cookie;
use laravel::crypt;
use laravel::event;
use laravel::http::{Redirect, Request};
use laravel::session::Session;
use laravel_rust_impersonate_core::cookie::is_valid_cookie_value;
use laravel_rust_impersonate_core::manager::{compute_credential_binding, is_valid_hex_digest};
use laravel_rust_impersonate_core::memory::InMemoryGrantStore;
use laravel_rust_impersonate_core::traits::RouteResolver;
use laravel_rust_impersonate_core::{
    GrantStore, Impersonatable, ImpersonateConfig, ImpersonateError, LeaveImpersonation, RedirectTarget,
    RememberCookieRecord, RestorationGrant, TakeImpersonation, generate_grant_id, parse_auth_id,
    parse_cookie_header, parse_redirect_target,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use subtle::ConstantTimeEq;
use url::Url;

/// Session key used by Laravel for Rust's built-in session guard (`laravel::auth::Auth`).
const LARAVEL_AUTH_SESSION_KEY: &str = "_auth.web";
/// Session key storing the authenticated user's ID in Laravel for Rust's session guard.
const LARAVEL_AUTH_USER_ID_KEY: &str = "_auth.web.id";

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
///
/// [`fmt::Debug`] always redacts `Restore { value }` so decrypted recaller credentials
/// cannot leak into diagnostic logs.
#[derive(Clone, PartialEq, Eq)]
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

impl fmt::Debug for CookieMutation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Forget { name } => f.debug_struct("Forget").field("name", name).finish(),
            Self::Restore { name, .. } => f
                .debug_struct("Restore")
                .field("name", name)
                .field("value", &"[REDACTED]")
                .finish(),
        }
    }
}

/// Successful result of [`LaravelImpersonate::take`].
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct TakeOutcome<U> {
    /// Event dispatched for this impersonation (its `Debug` redacts user models).
    pub event: TakeImpersonation<U>,
    /// Optional remember-me cookie deletion to attach to the response.
    pub cookie_mutation: Option<CookieMutation>,
}

/// Successful result of [`LaravelImpersonate::leave`].
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct LeaveOutcome<U> {
    /// Event dispatched for leaving impersonation (its `Debug` redacts user models).
    pub event: LeaveImpersonation<U>,
    /// Optional remember-me cookie restoration to attach to the response.
    pub cookie_mutation: Option<CookieMutation>,
}

/// Authenticated encrypted envelope stored in the session for the impersonator's remember cookie.
#[derive(Serialize, Deserialize)]
struct EncryptedRememberCookie {
    v: u8,
    payload: String,
}

/// Laravel for Rust 0.3 impersonation service
/// (PHP `Lab404\Impersonate\Services\ImpersonateManager`).
#[derive(Clone)]
pub struct LaravelImpersonate {
    config: ImpersonateConfig,
    routes: NamedRouteTable,
    grant_store: Arc<dyn GrantStore>,
    expected_provider: Option<TypeId>,
}

impl fmt::Debug for LaravelImpersonate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LaravelImpersonate")
            .field("config", &self.config)
            .field("routes", &self.routes)
            .field("provider_bound", &self.expected_provider.is_some())
            .finish_non_exhaustive()
    }
}

impl Default for LaravelImpersonate {
    fn default() -> Self {
        Self {
            config: ImpersonateConfig::default(),
            routes: NamedRouteTable::new(),
            grant_store: Arc::new(InMemoryGrantStore::new()),
            expected_provider: None,
        }
    }
}

impl LaravelImpersonate {
    /// Creates a service with default upstream PHP configuration and an in-memory single-use
    /// restoration grant store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a service with validated custom configuration and an in-memory single-use
    /// restoration grant store.
    ///
    /// # Errors
    ///
    /// Returns [`ImpersonateError::InvalidConfiguration`] if `config` is invalid.
    pub fn with_config(config: ImpersonateConfig) -> Result<Self, ImpersonateError> {
        config.validate()?;
        Ok(Self {
            config,
            routes: NamedRouteTable::new(),
            grant_store: Arc::new(InMemoryGrantStore::new()),
            expected_provider: None,
        })
    }

    /// Attaches a [`NamedRouteTable`] used when `take_redirect_to` or `leave_redirect_to`
    /// names a route rather than a literal relative path or `"back"`.
    #[must_use]
    pub fn with_routes(mut self, routes: NamedRouteTable) -> Self {
        self.routes = routes;
        self
    }

    /// Replaces the single-use restoration [`GrantStore`] (e.g. with a Redis- or database-backed
    /// store for multi-node deployments).
    #[must_use]
    pub fn with_grant_store(mut self, grant_store: Arc<dyn GrantStore>) -> Self {
        self.grant_store = grant_store;
        self
    }

    /// Binds this service to the exact [`UserProvider`] type `P` installed on the application's
    /// session guard (`auth.session::<P>()`), causing `take`, `leave`, and `get_impersonator`
    /// to fail closed with [`ImpersonateError::ProviderMismatch`] if called with a different
    /// provider type.
    #[must_use]
    pub fn with_provider<P: UserProvider + 'static>(mut self) -> Self {
        self.expected_provider = Some(TypeId::of::<P>());
        self
    }

    /// Returns the active configuration.
    #[must_use]
    pub const fn config(&self) -> &ImpersonateConfig {
        &self.config
    }

    /// Returns a reference to the active restoration [`GrantStore`].
    #[must_use]
    pub fn grant_store(&self) -> &Arc<dyn GrantStore> {
        &self.grant_store
    }

    /// Internal session key holding the impersonator's credential and session binding digest.
    #[must_use]
    pub fn credential_binding_key(&self) -> String {
        self.config.credential_binding_key()
    }

    /// Internal session key holding the single-use restoration grant identifier.
    #[must_use]
    pub fn grant_id_key(&self) -> String {
        self.config.grant_id_key()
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
    /// Returns [`ImpersonateError::ProviderMismatch`] if `P` does not match the bound provider,
    /// [`ImpersonateError::MissingUserProvider`] if the stored guard does not match
    /// `default_impersonator_guard`, [`ImpersonateError::UserNotFound`] if the user cannot be
    /// resolved, or [`ImpersonateError::Storage`] on provider failure.
    pub async fn get_impersonator<U, P>(
        &self,
        session: &Session,
        provider: &P,
    ) -> Result<Option<U>, ImpersonateError>
    where
        U: Authenticatable + Impersonatable,
        P: UserProvider<User = U> + 'static,
    {
        self.check_provider_type::<P>()?;
        let Some(id_str) = self.get_impersonator_id(session) else {
            return Ok(None);
        };
        if let Some(guard) = self.get_impersonator_guard_name(session)
            && guard != self.config.default_impersonator_guard
        {
            return Err(ImpersonateError::MissingUserProvider { guard });
        }
        let id = parse_auth_id::<U::Id>(&id_str).ok_or(ImpersonateError::InvalidSessionState {
            reason: "stored impersonator id cannot be parsed",
        })?;
        let user = provider
            .find(&id)
            .await
            .map_err(|_| ImpersonateError::storage("find_user"))?
            .ok_or_else(|| ImpersonateError::UserNotFound {
                guard: self.config.default_impersonator_guard.clone(),
            })?;
        Ok(Some(user))
    }

    /// Removes all impersonation keys from `session` and revokes any active restoration grant
    /// (PHP `ImpersonateManager::clear()`).
    pub fn clear(&self, session: &Session) {
        if let Some(grant_id) = session.get::<String>(&self.grant_id_key()) {
            self.grant_store.revoke(&grant_id);
        }
        session.forget(&self.config.session_key);
        session.forget(&self.config.session_guard);
        session.forget(&self.config.session_guard_using);
        session.forget(&self.config.remember_cookie_prefix);
        session.forget(&self.credential_binding_key());
        session.forget(&self.grant_id_key());
    }

    /// Clears impersonation keys, revokes any active restoration grant, and forgets any unused
    /// one-shot leave redirect override after a standard (non-impersonation) login
    /// (PHP `Login` event listener).
    pub fn on_real_login(&self, session: &Session) {
        self.clear(session);
        session.forget(&self.config.leave_redirect_session_key);
    }

    /// Clears impersonation keys, revokes any active restoration grant, and forgets any unused
    /// one-shot leave redirect override after a standard (non-impersonation) logout
    /// (PHP `Logout` event listener).
    pub fn on_real_logout(&self, session: &Session) {
        self.clear(session);
        session.forget(&self.config.leave_redirect_session_key);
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

    /// Resolves and validates the leave redirect target without consuming the one-shot session
    /// override yet, allowing handlers to validate redirects before committing `leave()`.
    ///
    /// # Errors
    ///
    /// Returns [`ImpersonateError::InvalidRedirectTarget`] if the resolved target is unsafe.
    pub fn peek_leave_redirect_to(&self, session: &Session) -> Result<RedirectTarget, ImpersonateError> {
        let raw = if let Some(val) = session.get::<Value>(&self.config.leave_redirect_session_key) {
            match val.as_str() {
                Some(s) => s.to_owned(),
                None => {
                    return Err(ImpersonateError::InvalidRedirectTarget {
                        reason: "session leave_redirect_to value must be a string",
                    });
                }
            }
        } else {
            self.config.leave_redirect_to.clone()
        };

        parse_redirect_target(&raw, &self.routes)
    }

    /// Resolves and validates the redirect target after leaving impersonation, consuming any
    /// one-shot `laravel-impersonate:leave_redirect_to` session override first
    /// (PHP `ImpersonateManager::getLeaveRedirectTo()`).
    ///
    /// # Errors
    ///
    /// Returns [`ImpersonateError::InvalidRedirectTarget`] if the resolved target is unsafe.
    pub fn get_leave_redirect_to(&self, session: &Session) -> Result<RedirectTarget, ImpersonateError> {
        let target = self.peek_leave_redirect_to(session);
        session.forget(&self.config.leave_redirect_session_key);
        target
    }

    /// Consumes any one-shot `leave_redirect_to` session override after `leave()` succeeds.
    pub fn consume_leave_redirect_override(&self, session: &Session) {
        session.forget(&self.config.leave_redirect_session_key);
    }

    /// Returns `true` if any impersonation session key (including null markers, credential
    /// binding, restoration grant ID, or saved remember cookie) exists in `session`.
    #[must_use]
    pub fn has_any_impersonation_state(&self, session: &Session) -> bool {
        session.exists(&self.config.session_key)
            || session.exists(&self.config.session_guard)
            || session.exists(&self.config.session_guard_using)
            || session.exists(&self.credential_binding_key())
            || session.exists(&self.grant_id_key())
            || session.exists(&self.config.remember_cookie_prefix)
    }

    /// Starts impersonating the user identified by `target_id` on `auth` and `session`
    /// (PHP `ImpersonateManager::take` + `ImpersonateController::take` checks).
    ///
    /// Enforces all security invariants:
    /// - Rejects the stateless `cookie` session driver (`UnsupportedSessionDriver`).
    /// - Verifies the bound [`UserProvider`] type if configured (`ProviderMismatch`).
    /// - Refuses nested impersonation (`AlreadyImpersonating`) or partial state
    ///   (`InvalidSessionState`).
    /// - Requires an active session-authenticated user (not a request guard) and reloads both
    ///   actor and target fresh from `provider`, checking ID and password-hash consistency.
    /// - Refuses self-impersonation on the same guard (`SelfImpersonation`).
    /// - Runs both `actor.can_impersonate()` and `target.can_be_impersonated()`.
    /// - Matches the guard's exact remember cookie name (rejecting ambiguous duplicates),
    ///   encrypts the saved value with `laravel::crypt::encrypt` before storing it in the
    ///   session, and returns [`CookieMutation::Forget`] without mutating DB remember tokens.
    /// - Calls `auth.login(&to).remember(false)` which regenerates the session ID and CSRF token
    ///   and updates `_auth.web` with `to`'s password fingerprint.
    /// - Issues an atomic single-use server-side [`RestorationGrant`] bound to the post-`take`
    ///   session ID, impersonator credentials, and target identity.
    /// - Dispatches [`TakeImpersonation`] on Laravel's event dispatcher; fails closed
    ///   (invalidating the session) if login, regeneration, grant insertion, or dispatch fails.
    ///
    /// # Errors
    ///
    /// Returns an [`ImpersonateError`] on policy denial, unsafe session driver, provider
    /// mismatch, missing user/guard, or storage failure.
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
        P: UserProvider<User = U> + 'static,
    {
        ensure_server_side_session_driver()?;
        self.check_provider_type::<P>()?;

        if self.is_impersonating(session) {
            return Err(ImpersonateError::AlreadyImpersonating);
        }
        if self.has_any_impersonation_state(session) {
            return Err(ImpersonateError::InvalidSessionState {
                reason: "partial impersonation session state present",
            });
        }

        // Require an existing session-authenticated user (not a request guard or recaller).
        let session_actor_id = session
            .get::<Value>(LARAVEL_AUTH_USER_ID_KEY)
            .filter(|v| !v.is_null())
            .ok_or(ImpersonateError::Unauthenticated)?;

        let guard_actor = auth
            .user()
            .await
            .map_err(|_| ImpersonateError::storage("load_user"))?
            .ok_or(ImpersonateError::Unauthenticated)?;

        let guard_actor_id_val = serde_json::to_value(guard_actor.auth_id())
            .map_err(|_| ImpersonateError::storage("serialize_id"))?;
        if session_actor_id != guard_actor_id_val {
            return Err(ImpersonateError::ActorMismatch);
        }

        // Reload the actor fresh from `provider` so cached user state on `Auth<U>` cannot supply
        // stale policy decisions, and verify identity + password hash match the session guard.
        let from = provider
            .find(&guard_actor.auth_id())
            .await
            .map_err(|_| ImpersonateError::storage("find_user"))?
            .ok_or(ImpersonateError::Unauthenticated)?;
        if from.auth_id() != guard_actor.auth_id()
            || from.impersonate_id() != guard_actor.impersonate_id()
            || !opt_ct_str_eq(
                effective_password_hash(&from),
                effective_password_hash(&guard_actor),
            )
        {
            return Err(ImpersonateError::ProviderMismatch);
        }

        let from_auth_id_str = auth_id_to_string(&from.auth_id())?;
        if from.impersonate_id() != from_auth_id_str {
            return Err(ImpersonateError::InvalidSessionState {
                reason: "actor auth_id and impersonate_id disagree",
            });
        }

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

        // Check self-impersonation and actor policy before probing target existence.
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
            .map_err(|_| ImpersonateError::storage("find_user"))?
            .ok_or_else(|| ImpersonateError::UserNotFound {
                guard: effective_guard.clone(),
            })?;

        if to.auth_id() != *target_id || to.impersonate_id() != auth_id_to_string(&to.auth_id())? {
            return Err(ImpersonateError::ProviderMismatch);
        }
        if from.impersonate_id() == to.impersonate_id() && current_guard == effective_guard {
            return Err(ImpersonateError::SelfImpersonation);
        }
        if !to.can_be_impersonated() {
            return Err(ImpersonateError::CannotBeImpersonated);
        }

        // Match Laravel's exact remember cookie name (default "remember_web") and reject ambiguity.
        let saved_remember =
            select_exact_remember_cookie(request_cookies, &self.config.remember_cookie_prefix)?;
        let encrypted_remember = match &saved_remember {
            Some(record) => Some(encrypt_remember_cookie(record)?),
            None => None,
        };

        let grant_id = generate_grant_id()?;
        let from_id = from.impersonate_id();
        let to_id = to.impersonate_id();
        let from_pw = effective_password_hash(&from).map(str::to_owned);
        let sid_before = session.id();

        if auth.login(&to).remember(false).await.is_err() {
            self.fail_closed(session, None);
            return Err(ImpersonateError::storage("login"));
        }

        if session.id() == sid_before && session.regenerate().is_err() {
            self.fail_closed(session, None);
            return Err(ImpersonateError::storage("session_regenerate"));
        }

        let post_take_sid = session.id();
        let binding = compute_credential_binding(
            &grant_id,
            &current_guard,
            &from_id,
            from_pw.as_deref(),
            &effective_guard,
            &to_id,
            &post_take_sid,
        );
        let grant = RestorationGrant::new(
            grant_id.clone(),
            current_guard.clone(),
            from_id.clone(),
            effective_guard.clone(),
            to_id,
            post_take_sid,
            binding.clone(),
        );
        if let Err(err) = self.grant_store.insert(grant) {
            self.fail_closed(session, Some(&grant_id));
            return Err(err);
        }

        session.put(&self.config.session_key, &from_id);
        session.put(&self.config.session_guard, &current_guard);
        match explicit_guard {
            Some(g) => session.put(&self.config.session_guard_using, g),
            None => session.put(&self.config.session_guard_using, Value::Null),
        }
        session.put(&self.credential_binding_key(), &binding);
        session.put(&self.grant_id_key(), &grant_id);
        if let Some(enc) = encrypted_remember {
            session.put(&self.config.remember_cookie_prefix, enc);
        }

        let ev = TakeImpersonation::new(from, to, current_guard, effective_guard);
        if event::dispatch(ev.clone()).await.is_err() {
            self.fail_closed(session, Some(&grant_id));
            return Err(ImpersonateError::storage("event_dispatch"));
        }

        let cookie_mutation = saved_remember.map(|r| CookieMutation::Forget { name: r.name });
        Ok(TakeOutcome {
            event: ev,
            cookie_mutation,
        })
    }

    /// Ends the active impersonation session and restores the original impersonator
    /// (PHP `ImpersonateManager::leave()`).
    ///
    /// Validates the complete restoration record (including explicit vs implicit target guard
    /// and any encrypted saved remember cookie) before switching identity, requires an active
    /// session-authenticated user (never falling back to remember-cookie auto-login), atomically
    /// consumes the single-use server-side restoration grant, and verifies the post-`take`
    /// session ID, target identity, and impersonator password hash in constant time. Fails
    /// closed (wiping auth/impersonation state and invalidating the session) on any error.
    ///
    /// # Errors
    ///
    /// Returns [`ImpersonateError::NotImpersonating`],
    /// [`ImpersonateError::UnsupportedSessionDriver`],
    /// [`ImpersonateError::ProviderMismatch`],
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
        P: UserProvider<User = U> + 'static,
    {
        ensure_server_side_session_driver()?;
        self.check_provider_type::<P>()?;

        if !self.has_any_impersonation_state(session) {
            return Err(ImpersonateError::NotImpersonating);
        }

        // 1. Validate EVERY restoration field BEFORE calling auth.user() or auth.login().
        let Some(impersonator_id_str) = self.get_impersonator_id(session) else {
            self.fail_closed(session, None);
            return Err(ImpersonateError::InvalidSessionState {
                reason: "missing impersonator id",
            });
        };

        let Some(impersonator_guard) = self.get_impersonator_guard_name(session) else {
            self.fail_closed(session, None);
            return Err(ImpersonateError::InvalidSessionState {
                reason: "missing impersonator guard",
            });
        };

        if impersonator_guard != self.config.default_impersonator_guard {
            self.fail_closed(session, None);
            return Err(ImpersonateError::MissingUserProvider {
                guard: impersonator_guard,
            });
        }

        // Distinguish explicit JSON null (implicit default guard) from missing or malformed values.
        let target_guard = match session.get::<Value>(&self.config.session_guard_using) {
            Some(Value::Null) => self.config.default_impersonator_guard.clone(),
            Some(Value::String(g)) if g == self.config.default_impersonator_guard => g,
            Some(Value::String(g)) if !g.is_empty() => {
                self.fail_closed(session, None);
                return Err(ImpersonateError::MissingUserProvider { guard: g });
            }
            _ => {
                self.fail_closed(session, None);
                return Err(ImpersonateError::InvalidSessionState {
                    reason: "missing or malformed target guard",
                });
            }
        };

        let Some(stored_binding) = session
            .get::<String>(&self.credential_binding_key())
            .filter(|s| is_valid_hex_digest(s))
        else {
            self.fail_closed(session, None);
            return Err(ImpersonateError::InvalidSessionState {
                reason: "missing or malformed credential binding",
            });
        };

        let Some(grant_id) = session
            .get::<String>(&self.grant_id_key())
            .filter(|s| is_valid_hex_digest(s))
        else {
            self.fail_closed(session, None);
            return Err(ImpersonateError::InvalidSessionState {
                reason: "missing or malformed restoration grant id",
            });
        };

        let Some(impersonator_id) = parse_auth_id::<U::Id>(&impersonator_id_str) else {
            self.fail_closed(session, Some(&grant_id));
            return Err(ImpersonateError::InvalidSessionState {
                reason: "stored impersonator id cannot be parsed",
            });
        };

        // Decrypt and strictly validate any saved remember cookie BEFORE switching identity.
        let saved_remember = if session.exists(&self.config.remember_cookie_prefix) {
            match decrypt_saved_remember_cookie(
                session.get::<Value>(&self.config.remember_cookie_prefix),
                &self.config.remember_cookie_prefix,
            ) {
                Ok(record) => Some(record),
                Err(err) => {
                    self.fail_closed(session, Some(&grant_id));
                    return Err(err);
                }
            }
        } else {
            None
        };

        // 2. Require an active session-authenticated user (never allow remember-cookie recall).
        let Some(session_target_id) = session
            .get::<Value>(LARAVEL_AUTH_USER_ID_KEY)
            .filter(|v| !v.is_null())
        else {
            self.fail_closed(session, Some(&grant_id));
            return Err(ImpersonateError::InvalidSessionState {
                reason: "no active session-authenticated target user",
            });
        };

        let Some(impersonated) = auth.user().await.ok().flatten() else {
            self.fail_closed(session, Some(&grant_id));
            return Err(ImpersonateError::InvalidSessionState {
                reason: "no active impersonated user on target guard",
            });
        };

        let impersonated_id_val = serde_json::to_value(impersonated.auth_id())
            .map_err(|_| ImpersonateError::storage("serialize_id"))?;
        if session_target_id != impersonated_id_val {
            self.fail_closed(session, Some(&grant_id));
            return Err(ImpersonateError::InvalidSessionState {
                reason: "active session user does not match guard user",
            });
        }

        // 3. Load original impersonator from provider and verify ID consistency.
        let impersonator = match provider.find(&impersonator_id).await {
            Ok(Some(user)) => user,
            Ok(None) => {
                self.fail_closed(session, Some(&grant_id));
                return Err(ImpersonateError::UserNotFound {
                    guard: impersonator_guard,
                });
            }
            Err(_) => {
                self.fail_closed(session, Some(&grant_id));
                return Err(ImpersonateError::storage("find_user"));
            }
        };
        if impersonator.auth_id() != impersonator_id || impersonator.impersonate_id() != impersonator_id_str {
            self.fail_closed(session, Some(&grant_id));
            return Err(ImpersonateError::ProviderMismatch);
        }

        // 4. Atomically consume the single-use restoration grant before switching identity.
        let grant = match self.grant_store.consume(&grant_id) {
            Ok(Some(grant)) => grant,
            Ok(None) => {
                self.fail_closed(session, Some(&grant_id));
                return Err(ImpersonateError::InvalidSessionState {
                    reason: "restoration grant missing or already consumed",
                });
            }
            Err(err) => {
                self.fail_closed(session, Some(&grant_id));
                return Err(err);
            }
        };

        let current_sid = session.id();
        let target_id = impersonated.impersonate_id();
        let grant_context_matches = ct_str_eq(&grant.impersonator_guard, &impersonator_guard)
            && ct_str_eq(&grant.impersonator_id, &impersonator_id_str)
            && ct_str_eq(&grant.target_guard, &target_guard)
            && ct_str_eq(&grant.target_id, &target_id)
            && ct_str_eq(&grant.post_take_session_id, &current_sid);

        if !grant_context_matches {
            self.fail_closed(session, Some(&grant_id));
            return Err(ImpersonateError::InvalidSessionState {
                reason: "restoration grant does not match active session",
            });
        }

        let expected_binding = compute_credential_binding(
            &grant_id,
            &impersonator_guard,
            &impersonator_id_str,
            effective_password_hash(&impersonator),
            &target_guard,
            &target_id,
            &current_sid,
        );
        let session_binding_ok = bool::from(stored_binding.as_bytes().ct_eq(expected_binding.as_bytes()));
        let grant_binding_ok = bool::from(grant.binding.as_bytes().ct_eq(expected_binding.as_bytes()));
        if !session_binding_ok || !grant_binding_ok {
            self.fail_closed(session, Some(&grant_id));
            return Err(ImpersonateError::ImpersonatorCredentialChanged);
        }

        // 5. Switch back to the original impersonator and guarantee session rotation.
        let sid_before = current_sid;
        if auth.login(&impersonator).remember(false).await.is_err() {
            self.fail_closed(session, Some(&grant_id));
            return Err(ImpersonateError::storage("login"));
        }
        if session.id() == sid_before && session.regenerate().is_err() {
            self.fail_closed(session, Some(&grant_id));
            return Err(ImpersonateError::storage("session_regenerate"));
        }

        let cookie_mutation = saved_remember.map(|r| CookieMutation::Restore {
            name: r.name,
            value: r.value,
        });

        self.clear(session);

        let ev = LeaveImpersonation::new(impersonator, Some(impersonated), impersonator_guard, target_guard);
        if event::dispatch(ev.clone()).await.is_err() {
            self.fail_closed(session, Some(&grant_id));
            return Err(ImpersonateError::storage("event_dispatch"));
        }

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
            .map_err(|_| ImpersonateError::storage("load_user"))?;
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
            .map_err(|_| ImpersonateError::storage("load_user"))?;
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
            .map_err(|_| ImpersonateError::storage("load_user"))?;
        Ok(checked && self.is_impersonating(session))
    }

    /// Extracts decrypted cookies matching `self.config.remember_cookie_prefix` from a Laravel
    /// [`Request`] in a single bounded pass, preserving duplicate entries of that cookie name
    /// so [`Self::take`] rejects ambiguous inputs.
    #[must_use]
    pub fn extract_remember_cookies(&self, request: &Request) -> Vec<(String, String)> {
        let target_name = self.config.remember_cookie_prefix.as_str();
        let Some(raw) = request.header("cookie") else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for (name, encoded_val) in parse_cookie_header(raw) {
            if name == target_name {
                // `EncryptCookies` percent-encodes decrypted cookie values in the Cookie header.
                let decoded = percent_decode_cookie_value(&encoded_val);
                out.push((name, decoded));
            }
        }
        out
    }

    /// Extracts decrypted cookies from a Laravel [`Request`] in a single bounded pass.
    #[must_use]
    pub fn request_cookies(request: &Request) -> Vec<(String, String)> {
        let Some(raw) = request.header("cookie") else {
            return Vec::new();
        };
        parse_cookie_header(raw)
            .into_iter()
            .map(|(name, encoded_val)| (name, percent_decode_cookie_value(&encoded_val)))
            .collect()
    }

    /// Converts a validated [`RedirectTarget`] into a Laravel [`Redirect`], enforcing
    /// same-origin validation on `"back"` destinations (both `Referer` and stored session
    /// `previous_url`) against `laravel::config().app.url`.
    pub fn redirect_for_request(target: RedirectTarget, request: &Request, session: &Session) -> Redirect {
        match target {
            RedirectTarget::Back => Self::safe_back_redirect(request, session),
            RedirectTarget::Location(loc) => Redirect::to(loc),
            _ => Redirect::to("/"),
        }
    }

    /// Builds a safe `"back"` redirect validating both `Referer` and the session's stored
    /// `previous_url` against the application's configured origin (`app.url`), falling back
    /// to `"/"` if neither is same-origin.
    pub fn safe_back_redirect(request: &Request, session: &Session) -> Redirect {
        let cfg = laravel::config();
        let origin = cfg.app.url.as_str();
        if let Some(referer) = request.header("referer")
            && is_same_origin(referer, origin)
        {
            return Redirect::to(referer);
        }
        if let Some(previous) = session.get::<String>("_previous.url")
            && is_same_origin(&previous, origin)
        {
            return Redirect::to(previous);
        }
        Redirect::to("/")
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

    fn check_provider_type<P: 'static>(&self) -> Result<(), ImpersonateError> {
        if let Some(expected) = self.expected_provider
            && expected != TypeId::of::<P>()
        {
            return Err(ImpersonateError::ProviderMismatch);
        }
        Ok(())
    }

    fn fail_closed(&self, session: &Session, extra_grant_id: Option<&str>) {
        if let Some(gid) = extra_grant_id {
            self.grant_store.revoke(gid);
        }
        session.forget(LARAVEL_AUTH_SESSION_KEY);
        self.clear(session);
        session.forget(&self.config.leave_redirect_session_key);
        if session.invalidate().is_err() {
            session.flush();
        }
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

fn ensure_server_side_session_driver() -> Result<(), ImpersonateError> {
    if laravel::config().session.driver == SessionDriver::Cookie {
        return Err(ImpersonateError::UnsupportedSessionDriver);
    }
    Ok(())
}

fn select_exact_remember_cookie(
    cookies: &[(String, String)],
    exact_name: &str,
) -> Result<Option<RememberCookieRecord>, ImpersonateError> {
    let mut matched: Option<RememberCookieRecord> = None;
    for (name, value) in cookies {
        if name != exact_name {
            continue;
        }
        if matched.is_some() {
            return Err(ImpersonateError::InvalidSessionState {
                reason: "ambiguous remember cookie",
            });
        }
        let Some(record) = RememberCookieRecord::new(name.clone(), value.clone()) else {
            return Err(ImpersonateError::InvalidSessionState {
                reason: "invalid remember cookie value",
            });
        };
        matched = Some(record);
    }
    Ok(matched)
}

fn encrypt_remember_cookie(record: &RememberCookieRecord) -> Result<Value, ImpersonateError> {
    let payload = crypt::encrypt(record).map_err(|_| ImpersonateError::storage("encrypt_cookie"))?;
    serde_json::to_value(EncryptedRememberCookie { v: 1, payload })
        .map_err(|_| ImpersonateError::storage("encrypt_cookie"))
}

fn decrypt_saved_remember_cookie(
    raw: Option<Value>,
    expected_name: &str,
) -> Result<RememberCookieRecord, ImpersonateError> {
    let Some(val) = raw else {
        return Err(ImpersonateError::InvalidSessionState {
            reason: "malformed or unauthorized saved remember cookie",
        });
    };
    let envelope: EncryptedRememberCookie =
        serde_json::from_value(val).map_err(|_| ImpersonateError::InvalidSessionState {
            reason: "malformed or unauthorized saved remember cookie",
        })?;
    if envelope.v != 1 {
        return Err(ImpersonateError::InvalidSessionState {
            reason: "malformed or unauthorized saved remember cookie",
        });
    }
    let record: RememberCookieRecord =
        crypt::decrypt(&envelope.payload).map_err(|_| ImpersonateError::InvalidSessionState {
            reason: "saved remember cookie failed decryption",
        })?;
    if record.name != expected_name || !is_valid_cookie_value(&record.value) {
        return Err(ImpersonateError::InvalidSessionState {
            reason: "malformed or unauthorized saved remember cookie",
        });
    }
    Ok(record)
}

fn percent_decode_cookie_value(encoded: &str) -> String {
    let bytes = encoded.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| encoded.to_owned())
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn is_same_origin(candidate: &str, origin: &str) -> bool {
    if candidate.is_empty() || candidate.contains('\\') || candidate.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return false;
    }
    let Ok(origin_url) = Url::parse(origin) else {
        return false;
    };
    let Ok(resolved) = origin_url.join(candidate) else {
        return false;
    };
    (resolved.scheme() == "http" || resolved.scheme() == "https") && resolved.origin() == origin_url.origin()
}

fn effective_password_hash<U: Authenticatable + Impersonatable>(user: &U) -> Option<&str> {
    user.auth_password()
        .map(|h| h.as_str())
        .or_else(|| user.auth_password_hash())
}

fn auth_id_to_string<Id: serde::Serialize>(id: &Id) -> Result<String, ImpersonateError> {
    match serde_json::to_value(id).map_err(|_| ImpersonateError::storage("serialize_id"))? {
        Value::String(s) => Ok(s),
        other => Ok(other.to_string()),
    }
}

fn ct_str_eq(a: &str, b: &str) -> bool {
    a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

fn opt_ct_str_eq(a: Option<&str>, b: Option<&str>) -> bool {
    match (a, b) {
        (Some(x), Some(y)) => ct_str_eq(x, y),
        (None, None) => true,
        _ => false,
    }
}
