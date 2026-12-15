// Ported from lab404/laravel-impersonate 1.7.8 (MIT).

//! Domain events dispatched when starting and ending impersonation.

use std::fmt;

use crate::traits::Impersonatable;

/// Redacted, ID-and-guard-only audit record safe for structured logging.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ImpersonationAuditEvent {
    /// Auth identifier of the impersonator.
    pub impersonator_id: String,
    /// Auth identifier of the impersonated user, if known.
    pub impersonated_id: Option<String>,
    /// Guard the impersonator authenticated on.
    pub impersonator_guard: String,
    /// Guard used for the impersonated user.
    pub target_guard: String,
}

/// Event dispatched after impersonation starts
/// (PHP `Lab404\Impersonate\Events\TakeImpersonation`).
///
/// [`fmt::Debug`] intentionally redacts the `impersonator` and `impersonated` user structs
/// and prints only identifiers and guard names so password hashes, remember tokens, or other
/// application secrets on user models cannot leak into logs.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct TakeImpersonation<U> {
    /// The original authenticated user who initiated impersonation.
    pub impersonator: U,
    /// The target user now being impersonated.
    pub impersonated: U,
    /// Stable auth identifier of `impersonator` (safe for audit logging).
    pub impersonator_id: String,
    /// Stable auth identifier of `impersonated` (safe for audit logging).
    pub impersonated_id: String,
    /// The guard the impersonator was authenticated on.
    pub impersonator_guard: String,
    /// The guard the impersonated user is authenticated on.
    pub target_guard: String,
}

impl<U> fmt::Debug for TakeImpersonation<U> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TakeImpersonation")
            .field("impersonator", &"[REDACTED]")
            .field("impersonated", &"[REDACTED]")
            .field("impersonator_id", &self.impersonator_id)
            .field("impersonated_id", &self.impersonated_id)
            .field("impersonator_guard", &self.impersonator_guard)
            .field("target_guard", &self.target_guard)
            .finish()
    }
}

impl<U: Impersonatable> TakeImpersonation<U> {
    /// Creates a new [`TakeImpersonation`] event, capturing safe string identifiers.
    #[must_use]
    pub fn new(
        impersonator: U,
        impersonated: U,
        impersonator_guard: impl Into<String>,
        target_guard: impl Into<String>,
    ) -> Self {
        let impersonator_id = impersonator.impersonate_id();
        let impersonated_id = impersonated.impersonate_id();
        Self {
            impersonator,
            impersonated,
            impersonator_id,
            impersonated_id,
            impersonator_guard: impersonator_guard.into(),
            target_guard: target_guard.into(),
        }
    }
}

impl<U> TakeImpersonation<U> {
    /// Returns an ID-and-guard-only audit payload safe for structured logging.
    #[must_use]
    pub fn audit_event(&self) -> ImpersonationAuditEvent {
        ImpersonationAuditEvent {
            impersonator_id: self.impersonator_id.clone(),
            impersonated_id: Some(self.impersonated_id.clone()),
            impersonator_guard: self.impersonator_guard.clone(),
            target_guard: self.target_guard.clone(),
        }
    }
}

/// Event dispatched after impersonation ends and the impersonator's session is restored
/// (PHP `Lab404\Impersonate\Events\LeaveImpersonation`).
///
/// [`fmt::Debug`] intentionally redacts the `impersonator` and `impersonated` user structs
/// and prints only identifiers and guard names.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct LeaveImpersonation<U> {
    /// The original user whose session was restored.
    pub impersonator: U,
    /// The user who was being impersonated, if still resolvable from the active guard.
    pub impersonated: Option<U>,
    /// Stable auth identifier of `impersonator` (safe for audit logging).
    pub impersonator_id: String,
    /// Stable auth identifier of `impersonated`, if present (safe for audit logging).
    pub impersonated_id: Option<String>,
    /// The guard restored for the impersonator.
    pub impersonator_guard: String,
    /// The guard that was being used for impersonation.
    pub target_guard: String,
}

impl<U> fmt::Debug for LeaveImpersonation<U> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LeaveImpersonation")
            .field("impersonator", &"[REDACTED]")
            .field("impersonated", &self.impersonated.as_ref().map(|_| "[REDACTED]"))
            .field("impersonator_id", &self.impersonator_id)
            .field("impersonated_id", &self.impersonated_id)
            .field("impersonator_guard", &self.impersonator_guard)
            .field("target_guard", &self.target_guard)
            .finish()
    }
}

impl<U: Impersonatable> LeaveImpersonation<U> {
    /// Creates a new [`LeaveImpersonation`] event, capturing safe string identifiers.
    #[must_use]
    pub fn new(
        impersonator: U,
        impersonated: Option<U>,
        impersonator_guard: impl Into<String>,
        target_guard: impl Into<String>,
    ) -> Self {
        let impersonator_id = impersonator.impersonate_id();
        let impersonated_id = impersonated.as_ref().map(Impersonatable::impersonate_id);
        Self {
            impersonator,
            impersonated,
            impersonator_id,
            impersonated_id,
            impersonator_guard: impersonator_guard.into(),
            target_guard: target_guard.into(),
        }
    }
}

impl<U> LeaveImpersonation<U> {
    /// Returns an ID-and-guard-only audit payload safe for structured logging.
    #[must_use]
    pub fn audit_event(&self) -> ImpersonationAuditEvent {
        ImpersonationAuditEvent {
            impersonator_id: self.impersonator_id.clone(),
            impersonated_id: self.impersonated_id.clone(),
            impersonator_guard: self.impersonator_guard.clone(),
            target_guard: self.target_guard.clone(),
        }
    }
}
