// Ported from lab404/laravel-impersonate 1.7.8 (MIT).

//! Configuration matching `config/laravel-impersonate.php`.

use serde::{Deserialize, Serialize};

use crate::cookie::DEFAULT_REMEMBER_COOKIE_PREFIX;
use crate::error::ImpersonateError;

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

    /// Validates that required keys are non-empty, distinct, and contain no control characters.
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
                    field: name.to_owned(),
                    reason: "must be non-empty and contain no control characters".to_owned(),
                });
            }
        }

        if self.session_key == self.session_guard
            || self.session_key == self.session_guard_using
            || self.session_guard == self.session_guard_using
        {
            return Err(ImpersonateError::InvalidConfiguration {
                field: "session_key".to_owned(),
                reason: "session_key, session_guard, and session_guard_using must be distinct".to_owned(),
            });
        }

        Ok(())
    }
}
