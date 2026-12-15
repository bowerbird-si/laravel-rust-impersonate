// Ported from lab404/laravel-impersonate 1.7.8 (MIT).

//! Framework-free traits for users, guards, sessions, cookies, grant stores, routes, and events.

use std::fmt;

use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::error::ImpersonateError;
use crate::events::{LeaveImpersonation, TakeImpersonation};
use crate::manager::ImpersonateManager;

/// Maximum length of a serialized auth identifier accepted by [`parse_auth_id`].
pub const MAX_AUTH_ID_LEN: usize = 256;

/// Policy, identity, and lifecycle trait implemented by user types that participate in
/// impersonation (PHP `Lab404\Impersonate\Models\Impersonate`).
///
/// Following upstream PHP `lab404/laravel-impersonate`, both [`can_impersonate`](Self::can_impersonate)
/// and [`can_be_impersonated`](Self::can_be_impersonated) default to `true`. Applications
/// **must** override these hooks to enforce role/permission rules before exposing impersonation.
pub trait Impersonatable: Clone {
    /// Returns the user's stable authentication identifier as a string
    /// (PHP `Authenticatable::getAuthIdentifier()`).
    fn impersonate_id(&self) -> String;

    /// Returns `true` if this user is permitted to impersonate other users
    /// (PHP `Impersonate::canImpersonate()`, default `true`).
    fn can_impersonate(&self) -> bool {
        true
    }

    /// Returns `true` if this user may be impersonated by another user
    /// (PHP `Impersonate::canBeImpersonated()`, default `true`).
    fn can_be_impersonated(&self) -> bool {
        true
    }

    /// Returns the user's current password hash, if the user has one
    /// (PHP `Authenticatable::getAuthPassword()`).
    ///
    /// Used to maintain `password_hash_<guard>` session keys and to verify that the
    /// impersonator's credentials have not changed before restoring their session on `leave`.
    fn auth_password_hash(&self) -> Option<&str> {
        None
    }

    /// Returns the user's database remember token, if any (read-only; impersonation never mutates it).
    fn remember_token(&self) -> Option<&str> {
        None
    }

    /// Returns `true` if `self` and `other` represent the same user identity.
    fn is_same_user(&self, other: &Self) -> bool {
        self.impersonate_id() == other.impersonate_id()
    }

    /// Starts impersonating `target` on `guard_name` via `manager`
    /// (PHP `Impersonate::impersonate($user, $guardName = null)`).
    ///
    /// # Errors
    ///
    /// Propagates any [`ImpersonateError`] returned by [`ImpersonateManager::take`].
    #[allow(clippy::too_many_arguments)]
    fn impersonate(
        &self,
        target: &Self,
        guard_name: Option<&str>,
        manager: &ImpersonateManager,
        auth: &mut dyn AuthGuards<Self>,
        session: &mut dyn SessionStore,
        cookies: &mut dyn CookieStore,
        events: &mut dyn EventSink<Self>,
    ) -> Result<(), ImpersonateError>
    where
        Self: Sized,
    {
        manager.take(self, target, guard_name, auth, session, cookies, events)
    }

    /// Returns `true` if the current session is impersonating
    /// (PHP `Impersonate::isImpersonated()`).
    fn is_impersonated(&self, manager: &ImpersonateManager, session: &dyn SessionStore) -> bool {
        manager.is_impersonating(session)
    }

    /// Leaves the active impersonation session if currently impersonating, returning `Ok(None)`
    /// when not impersonating to mirror PHP `Impersonate::leaveImpersonation()` returning `null`,
    /// or `Ok(Some(()))` after successfully restoring the impersonator.
    ///
    /// # Errors
    ///
    /// Propagates any [`ImpersonateError`] returned by [`ImpersonateManager::leave`] when
    /// impersonation state is present.
    fn leave_impersonation(
        &self,
        manager: &ImpersonateManager,
        auth: &mut dyn AuthGuards<Self>,
        session: &mut dyn SessionStore,
        cookies: &mut dyn CookieStore,
        events: &mut dyn EventSink<Self>,
    ) -> Result<Option<()>, ImpersonateError>
    where
        Self: Sized,
    {
        if !manager.has_any_impersonation_state(session) {
            return Ok(None);
        }
        manager.leave(auth, session, cookies, events)?;
        Ok(Some(()))
    }
}

/// Framework-free session store abstraction used by [`crate::ImpersonateManager`].
pub trait SessionStore {
    /// Returns the current session identifier.
    fn session_id(&self) -> String;

    /// Regenerates the session identifier (and CSRF token where applicable), preserving session data.
    ///
    /// # Errors
    ///
    /// Returns [`ImpersonateError::Storage`] if the store cannot rotate the session ID.
    fn regenerate(&mut self) -> Result<(), ImpersonateError>;

    /// Reads a JSON value from the session.
    fn get(&self, key: &str) -> Option<Value>;

    /// Writes a JSON value into the session.
    fn put(&mut self, key: &str, value: Value);

    /// Removes a key from the session.
    fn forget(&mut self, key: &str);

    /// Returns `true` when the key exists with a non-null value.
    fn has(&self, key: &str) -> bool {
        self.get(key).is_some_and(|v| !v.is_null())
    }

    /// Returns `true` when the key exists in the session, even with a JSON `null` value.
    fn exists(&self, key: &str) -> bool {
        self.get(key).is_some()
    }

    /// Lists all keys currently stored in the session.
    fn keys(&self) -> Vec<String>;

    /// Unconditionally wipes all stored session keys and attempts to regenerate the session ID.
    ///
    /// Used during fail-closed transition recovery so no authentication, password-hash, or
    /// impersonation keys can survive a failed `take` or `leave` even if regeneration fails.
    fn invalidate(&mut self) -> Result<(), ImpersonateError> {
        for key in self.keys() {
            self.forget(&key);
        }
        self.regenerate()
    }
}

/// Framework-free cookie abstraction for preserving `remember_web*` cookies across take/leave.
pub trait CookieStore {
    /// Returns incoming request cookies as `(name, value)` pairs.
    fn request_cookies(&self) -> Vec<(String, String)>;

    /// Queues a cookie to be sent on the outgoing response.
    fn queue_cookie(&mut self, name: String, value: String);

    /// Queues a cookie deletion/removal on the outgoing response.
    fn forget_cookie(&mut self, name: &str);
}

/// Multi-guard authentication store abstraction supporting `quiet_login` and `quiet_logout`
/// (PHP `AuthManager` + `Lab404\Impersonate\Guard\SessionGuard`).
pub trait AuthGuards<U: Impersonatable> {
    /// Ordered list of configured guard names (matching `array_keys(config('auth.guards'))`).
    fn guard_names(&self) -> Vec<String>;

    /// Name of the default authentication guard (matching `config('auth.defaults.guard', 'web')`).
    fn default_guard(&self) -> &str;

    /// Checks whether `guard` has a valid configured user provider without mutating state.
    ///
    /// # Errors
    ///
    /// Returns [`ImpersonateError::MissingUserProvider`] or [`ImpersonateError::InvalidUserProvider`].
    fn validate_guard_provider(&self, guard: &str) -> Result<(), ImpersonateError>;

    /// Returns the currently authenticated user on `guard`, if any.
    ///
    /// # Errors
    ///
    /// Returns an error if the guard's provider is invalid or lookup fails.
    fn current_user(&self, guard: &str, session: &dyn SessionStore) -> Result<Option<U>, ImpersonateError>;

    /// Finds a user by auth identifier on `guard`
    /// (PHP `ImpersonateManager::findUserById($id, $guardName)`).
    ///
    /// # Errors
    ///
    /// Returns [`ImpersonateError::MissingUserProvider`], [`ImpersonateError::InvalidUserProvider`],
    /// or [`ImpersonateError::UserNotFound`].
    fn find_user_by_id(&self, guard: &str, id: &str) -> Result<U, ImpersonateError>;

    /// Logs `user` into `guard` quietly: regenerates the session ID, updates session auth state
    /// and `password_hash_<guard>`, and does **not** fire a standard `Login` event or mutate
    /// `remember_token` (PHP `SessionGuard::quietLogin`).
    ///
    /// Implementations should regenerate the session before writing new auth keys so a failed
    /// rotation never leaves a switched identity authenticated under the old session ID.
    ///
    /// # Errors
    ///
    /// Returns an error if the guard is invalid or session regeneration fails.
    fn quiet_login(
        &mut self,
        guard: &str,
        user: &U,
        session: &mut dyn SessionStore,
    ) -> Result<(), ImpersonateError>;

    /// Logs out of `guard` quietly: clears session auth state and `password_hash_<guard>`,
    /// forgets any recaller cookie on the response, and does **not** fire a standard `Logout`
    /// event or mutate `remember_token` (PHP `SessionGuard::quietLogout`).
    ///
    /// # Errors
    ///
    /// Returns an error if the guard is invalid.
    fn quiet_logout(
        &mut self,
        guard: &str,
        session: &mut dyn SessionStore,
        cookies: &mut dyn CookieStore,
    ) -> Result<(), ImpersonateError>;

    /// Unconditionally invalidates authentication and password-hash state across all guards
    /// during fail-closed error recovery, without depending on provider lookups or session
    /// rotation succeeding.
    ///
    /// Implementations MUST NOT rely on fallible provider lookups and must remove all guard
    /// auth keys, password-hash fingerprints, and recaller cookies unconditionally.
    fn force_invalidate_auth(&mut self, session: &mut dyn SessionStore, cookies: &mut dyn CookieStore);
}

/// Single-use server-side restoration grant binding an impersonation session to a specific
/// post-`take` session ID, impersonator identity/credentials, target identity, and the exact
/// saved remember-cookie name (if any).
///
/// [`fmt::Debug`] redacts `grant_id`, `post_take_session_id`, and `binding`.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RestorationGrant {
    /// Cryptographically random 64-character hex grant identifier.
    pub grant_id: String,
    /// Original impersonator's guard name.
    pub impersonator_guard: String,
    /// Original impersonator's auth identifier.
    pub impersonator_id: String,
    /// Guard used while impersonating the target.
    pub target_guard: String,
    /// Target user's auth identifier.
    pub target_id: String,
    /// Session ID observed immediately after `take()` completed login and regeneration.
    pub post_take_session_id: String,
    /// Exact remember-me cookie name preserved at `take()`, if any.
    pub saved_remember_cookie_name: Option<String>,
    /// SHA-256 hex digest binding all fields and the impersonator's password hash tag.
    pub binding: String,
}

impl RestorationGrant {
    /// Creates a new [`RestorationGrant`].
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        grant_id: impl Into<String>,
        impersonator_guard: impl Into<String>,
        impersonator_id: impl Into<String>,
        target_guard: impl Into<String>,
        target_id: impl Into<String>,
        post_take_session_id: impl Into<String>,
        saved_remember_cookie_name: Option<String>,
        binding: impl Into<String>,
    ) -> Self {
        Self {
            grant_id: grant_id.into(),
            impersonator_guard: impersonator_guard.into(),
            impersonator_id: impersonator_id.into(),
            target_guard: target_guard.into(),
            target_id: target_id.into(),
            post_take_session_id: post_take_session_id.into(),
            saved_remember_cookie_name,
            binding: binding.into(),
        }
    }
}

impl fmt::Debug for RestorationGrant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RestorationGrant")
            .field("grant_id", &"[REDACTED]")
            .field("impersonator_guard", &self.impersonator_guard)
            .field("impersonator_id", &self.impersonator_id)
            .field("target_guard", &self.target_guard)
            .field("target_id", &self.target_id)
            .field("post_take_session_id", &"[REDACTED]")
            .field("saved_remember_cookie_name", &self.saved_remember_cookie_name)
            .field("binding", &"[REDACTED]")
            .finish()
    }
}

/// Atomic server-side store for single-use [`RestorationGrant`] records.
///
/// Consuming a grant on `leave()` removes it atomically so concurrent `leave` requests or
/// replayed session snapshots can restore the impersonator at most once.
pub trait GrantStore: Send + Sync {
    /// Stores a newly issued restoration grant.
    ///
    /// # Errors
    ///
    /// Returns [`ImpersonateError::Storage`] if the backend fails to persist the grant.
    fn insert(&self, grant: RestorationGrant) -> Result<(), ImpersonateError>;

    /// Atomically removes and returns the grant for `grant_id`, or `Ok(None)` if absent or
    /// already consumed.
    ///
    /// # Errors
    ///
    /// Returns [`ImpersonateError::Storage`] if the backend fails.
    fn consume(&self, grant_id: &str) -> Result<Option<RestorationGrant>, ImpersonateError>;

    /// Revokes `grant_id` when impersonation state is cleared or invalidated.
    ///
    /// # Errors
    ///
    /// Returns [`ImpersonateError::Storage`] if a remote backend fails to revoke the grant.
    fn revoke(&self, grant_id: &str) -> Result<(), ImpersonateError>;
}

/// Generates a cryptographically random 256-bit (64 lowercase hex characters) grant identifier.
///
/// # Errors
///
/// Returns [`ImpersonateError::Storage`] if OS entropy is unavailable.
pub fn generate_grant_id() -> Result<String, ImpersonateError> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|_| ImpersonateError::storage("grant_id_entropy"))?;
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    Ok(out)
}

/// Parses a raw string route parameter or stored session identifier into `Id`, rejecting
/// empty, oversized (`>` [`MAX_AUTH_ID_LEN`]), non-canonical integer representations (such as
/// `"-0"`, `"+1"`, or leading zeros), or control-character-bearing inputs.
#[must_use]
pub fn parse_auth_id<Id: DeserializeOwned>(raw: &str) -> Option<Id> {
    if raw.is_empty() || raw.len() > MAX_AUTH_ID_LEN || raw.chars().any(char::is_control) {
        return None;
    }
    if let Ok(id) = serde_json::from_value(Value::String(raw.to_owned())) {
        return Some(id);
    }
    if let Ok(n) = raw.parse::<i64>()
        && n.to_string() == raw
        && let Ok(id) = serde_json::from_value(Value::Number(n.into()))
    {
        return Some(id);
    }
    if let Ok(n) = raw.parse::<u64>()
        && n.to_string() == raw
        && let Ok(id) = serde_json::from_value(Value::Number(n.into()))
    {
        return Some(id);
    }
    None
}

/// Sink receiving [`TakeImpersonation`] and [`LeaveImpersonation`] events.
pub trait EventSink<U> {
    /// Dispatches a [`TakeImpersonation`] event.
    fn dispatch_take(&mut self, event: TakeImpersonation<U>);

    /// Dispatches a [`LeaveImpersonation`] event.
    fn dispatch_leave(&mut self, event: LeaveImpersonation<U>);
}

/// Resolves application route names to URLs or paths for `take_redirect_to` and `leave_redirect_to`.
pub trait RouteResolver {
    /// Resolves a route name (e.g. `"dashboard"`) to a URL or path, or returns `None` if unknown.
    fn resolve_route(&self, name: &str) -> Option<String>;
}

/// A no-op [`RouteResolver`] that resolves no named routes.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoRoutes;

impl RouteResolver for NoRoutes {
    fn resolve_route(&self, _name: &str) -> Option<String> {
        None
    }
}
