// Ported from lab404/laravel-impersonate 1.7.8 (MIT).

//! Framework-free traits for users, guards, sessions, cookies, routes, and events.

use serde_json::Value;

use crate::error::ImpersonateError;
use crate::events::{LeaveImpersonation, TakeImpersonation};

/// Policy and identity trait implemented by user types that participate in impersonation
/// (PHP `Lab404\Impersonate\Models\Impersonate`).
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

    /// Lists all keys currently stored in the session.
    fn keys(&self) -> Vec<String>;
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

    /// Logs `user` into `guard` quietly: updates session auth state and `password_hash_<guard>`,
    /// regenerates the session ID, and does **not** fire a standard `Login` event or mutate
    /// `remember_token` (PHP `SessionGuard::quietLogin`).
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
