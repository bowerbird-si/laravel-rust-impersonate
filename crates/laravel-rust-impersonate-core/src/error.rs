// Ported from lab404/laravel-impersonate 1.7.8 (MIT).

//! Typed errors for impersonation operations.

use thiserror::Error;

/// Errors returned by [`crate::ImpersonateManager`] and helper routines.
///
/// Every variant carries only static text and guard/field identifiers; arbitrary provider,
/// database, session, or listener error strings are never embedded so credentials, password
/// hashes, remember tokens, session IDs, and cookie values cannot leak through `Display` or
/// `Debug`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum ImpersonateError {
    /// Configured guard has no user provider
    /// (PHP `Lab404\Impersonate\Exceptions\MissingUserProvider`).
    #[error("Missing user provider for guard {guard}")]
    MissingUserProvider {
        /// The guard name whose provider configuration is missing.
        guard: String,
    },

    /// Configured guard references a provider that cannot be instantiated
    /// (PHP `Lab404\Impersonate\Exceptions\InvalidUserProvider`).
    #[error("Invalid user provider for guard {guard}")]
    InvalidUserProvider {
        /// The guard name whose provider could not be created.
        guard: String,
    },

    /// Requested user could not be retrieved from the guard's provider
    /// (PHP `Illuminate\Database\Eloquent\ModelNotFoundException`).
    #[error("User not found for guard {guard}")]
    UserNotFound {
        /// The guard searched.
        guard: String,
    },

    /// No authenticated user is present on any configured guard.
    #[error("No authenticated user is available to start impersonation")]
    Unauthenticated,

    /// The supplied impersonator does not match the currently authenticated user on the active guard.
    #[error("Impersonator does not match the currently authenticated user")]
    ActorMismatch,

    /// Attempted to impersonate the same user on the same guard.
    #[error("Cannot impersonate yourself on the same guard")]
    SelfImpersonation,

    /// Attempted to start impersonation while already impersonating another user.
    #[error("Cannot impersonate another user while already impersonating")]
    AlreadyImpersonating,

    /// Attempted to leave impersonation when no impersonation is active.
    #[error("Not currently impersonating any user")]
    NotImpersonating,

    /// `Impersonatable::can_impersonate` returned `false`.
    #[error("Authenticated user is not permitted to impersonate")]
    CannotImpersonate,

    /// `Impersonatable::can_be_impersonated` returned `false`.
    #[error("Target user cannot be impersonated")]
    CannotBeImpersonated,

    /// Impersonation session metadata or restoration grant is missing, malformed, or tampered with.
    #[error("Invalid impersonation session state: {reason}")]
    InvalidSessionState {
        /// Static description of what failed validation.
        reason: &'static str,
    },

    /// The impersonator's credentials (password hash) changed while impersonating.
    #[error("Impersonator credentials changed during impersonation")]
    ImpersonatorCredentialChanged,

    /// A redirect target failed safety validation (e.g. open redirect or header injection).
    #[error("Invalid redirect target: {reason}")]
    InvalidRedirectTarget {
        /// Static reason why the redirect was rejected.
        reason: &'static str,
    },

    /// Configuration failed validation.
    #[error("Invalid configuration for `{field}`: {reason}")]
    InvalidConfiguration {
        /// Name of the configuration field.
        field: &'static str,
        /// Static reason why the value was rejected.
        reason: &'static str,
    },

    /// The configured session driver cannot revoke old sessions on rotation (e.g. cookie driver).
    #[error(
        "Impersonation requires a server-side session driver; the cookie session driver is not supported"
    )]
    UnsupportedSessionDriver,

    /// The supplied user provider does not match the session guard configured for impersonation.
    #[error("User provider does not match the session guard configured for impersonation")]
    ProviderMismatch,

    /// Underlying session, guard, grant store, crypt, event, or user provider operation failed.
    ///
    /// Carries only a static operation category, never dynamic backend error text.
    #[error("Impersonation storage failure during {operation}")]
    Storage {
        /// Static category describing the operation that failed.
        operation: &'static str,
    },
}

impl ImpersonateError {
    /// Creates a [`Self::Storage`] error carrying a static operation category.
    #[must_use]
    pub const fn storage(operation: &'static str) -> Self {
        Self::Storage { operation }
    }

    /// Suggested HTTP status code for this error.
    #[must_use]
    pub const fn http_status(&self) -> u16 {
        match self {
            Self::Unauthenticated => 401,
            Self::ActorMismatch
            | Self::SelfImpersonation
            | Self::AlreadyImpersonating
            | Self::NotImpersonating
            | Self::CannotImpersonate
            | Self::CannotBeImpersonated
            | Self::InvalidSessionState { .. }
            | Self::ImpersonatorCredentialChanged => 403,
            Self::UserNotFound { .. } => 404,
            Self::MissingUserProvider { .. }
            | Self::InvalidUserProvider { .. }
            | Self::InvalidRedirectTarget { .. }
            | Self::InvalidConfiguration { .. }
            | Self::UnsupportedSessionDriver
            | Self::ProviderMismatch
            | Self::Storage { .. } => 500,
        }
    }
}
