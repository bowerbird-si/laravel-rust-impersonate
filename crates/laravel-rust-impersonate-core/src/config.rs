// Ported from lab404/laravel-impersonate 1.7.8 (MIT).

//! Configuration matching `config/laravel-impersonate.php`.

use serde::{Deserialize, Serialize};

use crate::cookie::{DEFAULT_REMEMBER_COOKIE_PREFIX, is_valid_cookie_name};
use crate::error::ImpersonateError;
use crate::redirect::validate_configured_redirect;

/// Default session key storing the original impersonator user ID
/// (`config('laravel-impersonate.session_key')`).
pub const DEFAULT_SESSION_KEY: &str = "impersonated_by";

/// Default session key storing the original impersonator guard name
/// (`config('laravel-impersonate.session_guard')`).
pub const DEFAULT_SESSION_GUARD: &str = "impersonator_guard";

/// Default session key storing the guard name used while impersonating
/// (`config('laravel-impersonate.session_guard_using')`).
pub const DEFAULT_SESSION_GUARD_USING: &str = "impersonator_guard_using";

/// Default impersonator guard name
/// (`config('laravel-impersonate.default_impersonator_guard')`).
pub const DEFAULT_IMPERSONATOR_GUARD: &str = "web";

/// Default redirect URI after taking impersonation
/// (`config('laravel-impersonate.take_redirect_to')`).
pub const DEFAULT_TAKE_REDIRECT_TO: &str = "/";

/// Default redirect URI after leaving impersonation
/// (`config('laravel-impersonate.leave_redirect_to')`).
pub const DEFAULT_LEAVE_REDIRECT_TO: &str = "/";

/// Session key used for one-shot per-session `leave_redirect_to` overrides
/// (`laravel-impersonate:leave_redirect_to` in PHP).
pub const DEFAULT_LEAVE_REDIRECT_SESSION_KEY: &str = "laravel-impersonate:leave_redirect_to";

/// Configuration for [`crate::ImpersonateManager`], mirroring `config/laravel-impersonate.php`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ImpersonateConfig {
    /// Session key storing the original user's auth identifier
    /// (PHP `laravel-impersonate.session_key`, default `"impersonated_by"`).
    pub session_key: String,
    /// Session key storing the original user's guard name
    /// (PHP `laravel-impersonate.session_guard`, default `"impersonator_guard"`).
    pub session_guard: String,
    /// Session key storing the guard name used for the impersonated user
    /// (PHP `laravel-impersonate.session_guard_using`, default `"impersonator_guard_using"`).
    pub session_guard_using: String,
    /// Default guard used when no explicit guard is given
    /// (PHP `laravel-impersonate.default_impersonator_guard`, default `"web"`).
    pub default_impersonator_guard: String,
    /// Redirect URI, route name, or `"back"` after taking impersonation
    /// (PHP `laravel-impersonate.take_redirect_to`, default `"/"`).
    pub take_redirect_to: String,
    /// Redirect URI, route name, or `"back"` after leaving impersonation
    /// (PHP `laravel-impersonate.leave_redirect_to`, default `"/"`).
    pub leave_redirect_to: String,
    /// Cookie name prefix preserved across take/leave
    /// (PHP `ImpersonateManager::REMEMBER_PREFIX`, default `"remember_web"`).
    pub remember_cookie_prefix: String,
    /// Session key checked (and consumed) for per-session leave redirect overrides
    /// (PHP `"laravel-impersonate:leave_redirect_to"`).
    pub leave_redirect_session_key: String,
}

impl Default for ImpersonateConfig {
    fn default() -> Self {
        Self {
            session_key: DEFAULT_SESSION_KEY.to_owned(),
            session_guard: DEFAULT_SESSION_GUARD.to_owned(),
            session_guard_using: DEFAULT_SESSION_GUARD_USING.to_owned(),
            default_impersonator_guard: DEFAULT_IMPERSONATOR_GUARD.to_owned(),
            take_redirect_to: DEFAULT_TAKE_REDIRECT_TO.to_owned(),
            leave_redirect_to: DEFAULT_LEAVE_REDIRECT_TO.to_owned(),
            remember_cookie_prefix: DEFAULT_REMEMBER_COOKIE_PREFIX.to_owned(),
            leave_redirect_session_key: DEFAULT_LEAVE_REDIRECT_SESSION_KEY.to_owned(),
        }
    }
}

impl ImpersonateConfig {
    /// Creates a configuration with upstream PHP defaults.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets `session_key` (PHP `laravel-impersonate.session_key`).
    #[must_use]
    pub fn with_session_key(mut self, key: impl Into<String>) -> Self {
        self.session_key = key.into();
        self
    }

    /// Sets `session_guard` (PHP `laravel-impersonate.session_guard`).
    #[must_use]
    pub fn with_session_guard(mut self, key: impl Into<String>) -> Self {
        self.session_guard = key.into();
        self
    }

    /// Sets `session_guard_using` (PHP `laravel-impersonate.session_guard_using`).
    #[must_use]
    pub fn with_session_guard_using(mut self, key: impl Into<String>) -> Self {
        self.session_guard_using = key.into();
        self
    }

    /// Sets `default_impersonator_guard` (PHP `laravel-impersonate.default_impersonator_guard`).
    #[must_use]
    pub fn with_default_impersonator_guard(mut self, guard: impl Into<String>) -> Self {
        self.default_impersonator_guard = guard.into();
        self
    }

    /// Sets `take_redirect_to` (PHP `laravel-impersonate.take_redirect_to`).
    #[must_use]
    pub fn with_take_redirect_to(mut self, target: impl Into<String>) -> Self {
        self.take_redirect_to = target.into();
        self
    }

    /// Sets `leave_redirect_to` (PHP `laravel-impersonate.leave_redirect_to`).
    #[must_use]
    pub fn with_leave_redirect_to(mut self, target: impl Into<String>) -> Self {
        self.leave_redirect_to = target.into();
        self
    }

    /// Sets `remember_cookie_prefix` (PHP `ImpersonateManager::REMEMBER_PREFIX`).
    #[must_use]
    pub fn with_remember_cookie_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.remember_cookie_prefix = prefix.into();
        self
    }

    /// Derived session key storing the credential binding digest.
    #[must_use]
    pub fn credential_binding_key(&self) -> String {
        format!("{}:binding", self.session_key)
    }

    /// Derived session key storing the server-side single-use restoration grant ID.
    #[must_use]
    pub fn grant_id_key(&self) -> String {
        format!("{}:grant", self.session_key)
    }

    /// Validates that required keys are non-empty, distinct across the entire key namespace
    /// (including derived binding/grant keys, saved remember-cookie key, redirect override key,
    /// and dotted Laravel session path aliasing), contain no control characters, and that
    /// configured redirect targets are structurally safe.
    ///
    /// # Errors
    ///
    /// Returns [`ImpersonateError::InvalidConfiguration`] when any required field is invalid.
    pub fn validate(&self) -> Result<(), ImpersonateError> {
        for (name, val) in [
            ("session_key", self.session_key.as_str()),
            ("session_guard", self.session_guard.as_str()),
            ("session_guard_using", self.session_guard_using.as_str()),
            (
                "default_impersonator_guard",
                self.default_impersonator_guard.as_str(),
            ),
            ("take_redirect_to", self.take_redirect_to.as_str()),
            ("leave_redirect_to", self.leave_redirect_to.as_str()),
            ("remember_cookie_prefix", self.remember_cookie_prefix.as_str()),
            (
                "leave_redirect_session_key",
                self.leave_redirect_session_key.as_str(),
            ),
        ] {
            if val.is_empty() || val.chars().any(char::is_control) {
                return Err(ImpersonateError::InvalidConfiguration {
                    field: name,
                    reason: "must be non-empty and contain no control characters",
                });
            }
        }

        if !is_valid_cookie_name(&self.remember_cookie_prefix) {
            return Err(ImpersonateError::InvalidConfiguration {
                field: "remember_cookie_prefix",
                reason: "must be a valid RFC 6265 cookie name token",
            });
        }

        if validate_configured_redirect(&self.take_redirect_to).is_err() {
            return Err(ImpersonateError::InvalidConfiguration {
                field: "take_redirect_to",
                reason: "must be 'back', a safe relative path, or a route name",
            });
        }
        if validate_configured_redirect(&self.leave_redirect_to).is_err() {
            return Err(ImpersonateError::InvalidConfiguration {
                field: "leave_redirect_to",
                reason: "must be 'back', a safe relative path, or a route name",
            });
        }

        let binding_key = self.credential_binding_key();
        let grant_key = self.grant_id_key();
        let identity_key = format!("{}:identity", self.session_key);
        let all_keys: [(&'static str, &str); 8] = [
            ("session_key", self.session_key.as_str()),
            ("session_guard", self.session_guard.as_str()),
            ("session_guard_using", self.session_guard_using.as_str()),
            ("session_key", binding_key.as_str()),
            ("session_key", grant_key.as_str()),
            ("session_key", identity_key.as_str()),
            ("remember_cookie_prefix", self.remember_cookie_prefix.as_str()),
            (
                "leave_redirect_session_key",
                self.leave_redirect_session_key.as_str(),
            ),
        ];

        // Reject reserved framework session namespaces and core guard session keys.
        for (field, key) in &all_keys {
            for reserved in ["_auth", "_token", "_flash", "_previous"] {
                if keys_alias(key, reserved) {
                    return Err(ImpersonateError::InvalidConfiguration {
                        field,
                        reason: "must not alias reserved framework session keys",
                    });
                }
            }
            if key.starts_with("login_") || key.starts_with("password_hash_") {
                return Err(ImpersonateError::InvalidConfiguration {
                    field,
                    reason: "must not collide with guard auth or password_hash session keys",
                });
            }
        }

        // Reject exact or dotted-path collisions between any two package keys.
        for i in 0..all_keys.len() {
            for j in (i + 1)..all_keys.len() {
                if keys_alias(all_keys[i].1, all_keys[j].1) {
                    return Err(ImpersonateError::InvalidConfiguration {
                        field: all_keys[i].0,
                        reason: "impersonation session keys must not collide or alias via dot-notation",
                    });
                }
            }
        }

        Ok(())
    }
}

/// Returns `true` if `a` and `b` are equal or one is a dotted-path ancestor of the other.
fn keys_alias(a: &str, b: &str) -> bool {
    if a == b {
        return true;
    }
    a.strip_prefix(b).is_some_and(|rest| rest.starts_with('.'))
        || b.strip_prefix(a).is_some_and(|rest| rest.starts_with('.'))
}
