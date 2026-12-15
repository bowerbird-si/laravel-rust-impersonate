// Ported from lab404/laravel-impersonate 1.7.8 (MIT).

//! Domain events dispatched when starting and ending impersonation.

/// Event dispatched after impersonation starts
/// (PHP `Lab404\Impersonate\Events\TakeImpersonation`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct TakeImpersonation<U> {
    /// The original authenticated user who initiated impersonation.
    pub impersonator: U,
    /// The target user now being impersonated.
    pub impersonated: U,
    /// The guard the impersonator was authenticated on.
    pub impersonator_guard: String,
    /// The guard the impersonated user is authenticated on.
    pub target_guard: String,
}

impl<U> TakeImpersonation<U> {
    /// Creates a new [`TakeImpersonation`] event.
    #[must_use]
    pub fn new(
        impersonator: U,
        impersonated: U,
        impersonator_guard: impl Into<String>,
        target_guard: impl Into<String>,
    ) -> Self {
        Self {
            impersonator,
            impersonated,
            impersonator_guard: impersonator_guard.into(),
            target_guard: target_guard.into(),
        }
    }
}

/// Event dispatched after impersonation ends and the impersonator's session is restored
/// (PHP `Lab404\Impersonate\Events\LeaveImpersonation`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct LeaveImpersonation<U> {
    /// The original user whose session was restored.
    pub impersonator: U,
    /// The user who was being impersonated, if still resolvable from the active guard.
    pub impersonated: Option<U>,
    /// The guard restored for the impersonator.
    pub impersonator_guard: String,
    /// The guard that was being used for impersonation.
    pub target_guard: String,
}

impl<U> LeaveImpersonation<U> {
    /// Creates a new [`LeaveImpersonation`] event.
    #[must_use]
    pub fn new(
        impersonator: U,
        impersonated: Option<U>,
        impersonator_guard: impl Into<String>,
        target_guard: impl Into<String>,
    ) -> Self {
        Self {
            impersonator,
            impersonated,
            impersonator_guard: impersonator_guard.into(),
            target_guard: target_guard.into(),
        }
    }
}
