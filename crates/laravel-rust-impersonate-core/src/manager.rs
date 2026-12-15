// Ported from lab404/laravel-impersonate 1.7.8 (MIT).

//! Core [`ImpersonateManager`] implementing take/leave flows, policy enforcement,
//! guard switching, remember-me cookie preservation, and helper predicates.

use serde_json::Value;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::config::ImpersonateConfig;
use crate::cookie::{RememberCookieRecord, find_remember_cookie};
use crate::error::ImpersonateError;
use crate::events::{LeaveImpersonation, TakeImpersonation};
use crate::redirect::{RedirectTarget, parse_redirect_target};
use crate::traits::{AuthGuards, CookieStore, EventSink, Impersonatable, RouteResolver, SessionStore};

/// Coordinates user impersonation across authentication guards, sessions, cookies, and events
/// (PHP `Lab404\Impersonate\Services\ImpersonateManager`).
#[derive(Debug, Clone, Default)]
pub struct ImpersonateManager {
    config: ImpersonateConfig,
}

impl ImpersonateManager {
    /// Creates a new manager with default upstream PHP configuration.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a new manager with validated custom configuration.
    ///
    /// # Errors
    ///
    /// Returns [`ImpersonateError::InvalidConfiguration`] if `config` fails validation.
    pub fn with_config(config: ImpersonateConfig) -> Result<Self, ImpersonateError> {
        config.validate()?;
        Ok(Self { config })
    }

    /// Returns a reference to the manager's configuration.
    #[must_use]
    pub const fn config(&self) -> &ImpersonateConfig {
        &self.config
    }

    /// Returns the configured session key storing the impersonator ID
    /// (PHP `ImpersonateManager::getSessionKey()`).
    #[must_use]
    pub fn get_session_key(&self) -> &str {
        &self.config.session_key
    }

    /// Returns the configured session key storing the impersonator's original guard
    /// (PHP `ImpersonateManager::getSessionGuard()`).
    #[must_use]
    pub fn get_session_guard(&self) -> &str {
        &self.config.session_guard
    }

    /// Returns the configured session key storing the target guard used while impersonating
    /// (PHP `ImpersonateManager::getSessionGuardUsing()`).
    #[must_use]
    pub fn get_session_guard_using(&self) -> &str {
        &self.config.session_guard_using
    }

    /// Returns the configured default impersonator guard name
    /// (PHP `ImpersonateManager::getDefaultSessionGuard()`).
    #[must_use]
    pub fn get_default_session_guard(&self) -> &str {
        &self.config.default_impersonator_guard
    }

    /// Internal session key storing the impersonator's credential binding digest.
    #[must_use]
    pub fn credential_binding_key(&self) -> String {
        format!("{}:binding", self.config.session_key)
    }

    /// Finds a user by auth identifier on `guard_name`, defaulting to `auth.default_guard()`
    /// when `guard_name` is `None` or empty (PHP `ImpersonateManager::findUserById`).
    ///
    /// # Errors
    ///
    /// Returns [`ImpersonateError::MissingUserProvider`],
    /// [`ImpersonateError::InvalidUserProvider`], or [`ImpersonateError::UserNotFound`].
    pub fn find_user_by_id<U: Impersonatable>(
        &self,
        auth: &dyn AuthGuards<U>,
        id: &str,
        guard_name: Option<&str>,
    ) -> Result<U, ImpersonateError> {
        let guard = match guard_name {
            Some(name) if !name.is_empty() => name,
            _ => auth.default_guard(),
        };
        auth.find_user_by_id(guard, id)
    }

    /// Returns `true` when an active impersonation session key is present
    /// (PHP `ImpersonateManager::isImpersonating()`).
    #[must_use]
    pub fn is_impersonating(&self, session: &dyn SessionStore) -> bool {
        self.get_impersonator_id(session).is_some()
    }

    /// Returns the stored impersonator auth identifier, if impersonating
    /// (PHP `ImpersonateManager::getImpersonatorId()`).
    #[must_use]
    pub fn get_impersonator_id(&self, session: &dyn SessionStore) -> Option<String> {
        value_to_id(session.get(&self.config.session_key)?)
    }

    /// Retrieves the original impersonator user from their original guard, or `None` if not
    /// impersonating (PHP `ImpersonateManager::getImpersonator()`).
    ///
    /// # Errors
    ///
    /// Returns an error if the stored guard is invalid or the impersonator cannot be found.
    pub fn get_impersonator<U: Impersonatable>(
        &self,
        auth: &dyn AuthGuards<U>,
        session: &dyn SessionStore,
    ) -> Result<Option<U>, ImpersonateError> {
        let Some(id) = self.get_impersonator_id(session) else {
            return Ok(None);
        };
        let guard = self.get_impersonator_guard_name(session);
        let user = self.find_user_by_id(auth, &id, guard.as_deref())?;
        Ok(Some(user))
    }

    /// Returns the original impersonator's guard name stored in the session
    /// (PHP `ImpersonateManager::getImpersonatorGuardName()`).
    #[must_use]
    pub fn get_impersonator_guard_name(&self, session: &dyn SessionStore) -> Option<String> {
        session
            .get(&self.config.session_guard)
            .and_then(|v| v.as_str().map(str::to_owned))
            .filter(|s| !s.is_empty())
    }

    /// Returns the target guard name used during impersonation, if explicitly stored
    /// (PHP `ImpersonateManager::getImpersonatorGuardUsingName()`).
    #[must_use]
    pub fn get_impersonator_guard_using_name(&self, session: &dyn SessionStore) -> Option<String> {
        session
            .get(&self.config.session_guard_using)
            .and_then(|v| v.as_str().map(str::to_owned))
            .filter(|s| !s.is_empty())
    }

    /// Returns the first configured guard that currently has an authenticated user
    /// (PHP `ImpersonateManager::getCurrentAuthGuardName()`).
    ///
    /// # Errors
    ///
    /// Propagates storage/provider errors from checking guards.
    pub fn get_current_auth_guard_name<U: Impersonatable>(
        &self,
        auth: &dyn AuthGuards<U>,
        session: &dyn SessionStore,
    ) -> Result<Option<String>, ImpersonateError> {
        for guard in auth.guard_names() {
            if auth.current_user(&guard, session)?.is_some() {
                return Ok(Some(guard));
            }
        }
        Ok(None)
    }

    /// Returns `true` if any impersonation session key (including null markers, credential
    /// binding, or saved remember cookie) is present in `session`.
    #[must_use]
    pub fn has_any_impersonation_state(&self, session: &dyn SessionStore) -> bool {
        let binding = self.credential_binding_key();
        let keys = session.keys();
        keys.iter().any(|k| {
            k == &self.config.session_key
                || k == &self.config.session_guard
                || k == &self.config.session_guard_using
                || k == &binding
                || k == &self.config.remember_cookie_prefix
        })
    }

    /// Starts impersonating `to` as `from` on `guard_name` (or the default guard if `None`)
    /// (PHP `ImpersonateManager::take($from, $to, $guardName)`).
    ///
    /// Unlike PHP where policy checks live only in the HTTP controller, this method enforces
    /// every security invariant directly using the authoritative guard-loaded actor and
    /// provider-loaded target:
    ///
    /// - Refuses nested impersonation (`AlreadyImpersonating`) or partial/corrupted state
    ///   (`InvalidSessionState`).
    /// - Requires an authenticated guard whose active user matches `from` (`Unauthenticated` /
    ///   `ActorMismatch`) and authorizes using that guard-loaded actor.
    /// - Reloads the target from the target guard's provider and authorizes that loaded record.
    /// - Refuses self-impersonation on the same guard (`SelfImpersonation`).
    /// - Enforces both `can_impersonate()` and `can_be_impersonated()`.
    /// - Regenerates the session ID to prevent session fixation.
    /// - Preserves any `remember_web*` cookie in the session without mutating DB remember tokens.
    /// - Binds `(impersonator_guard, impersonator_id, password_hash, target_guard, target_id)`
    ///   into the session for `leave()` verification.
    /// - Dispatches [`TakeImpersonation`] without firing a standard `Login` event.
    ///
    /// # Errors
    ///
    /// Returns the appropriate [`ImpersonateError`] variant on policy denial, invalid guard,
    /// or session/storage failure. On failure, no partial impersonation state is left behind.
    #[allow(clippy::too_many_arguments)]
    pub fn take<U: Impersonatable>(
        &self,
        from: &U,
        to: &U,
        guard_name: Option<&str>,
        auth: &mut dyn AuthGuards<U>,
        session: &mut dyn SessionStore,
        cookies: &mut dyn CookieStore,
        events: &mut dyn EventSink<U>,
    ) -> Result<(), ImpersonateError> {
        // 1. Refuse nested impersonation or partial/corrupted impersonation keys.
        if self.is_impersonating(session) {
            return Err(ImpersonateError::AlreadyImpersonating);
        }
        if self.has_any_impersonation_state(session) {
            return Err(ImpersonateError::InvalidSessionState {
                reason: "partial impersonation session state present".to_owned(),
            });
        }

        // 2. Require an authenticated guard and verify the actor matches the guard-loaded user.
        let current_guard = self
            .get_current_auth_guard_name(auth, session)?
            .ok_or(ImpersonateError::Unauthenticated)?;
        let active_user = auth
            .current_user(&current_guard, session)?
            .ok_or(ImpersonateError::Unauthenticated)?;
        if active_user.impersonate_id() != from.impersonate_id() {
            return Err(ImpersonateError::ActorMismatch);
        }

        // 3. Resolve and validate target guard before mutating any state.
        let explicit_guard = guard_name.filter(|g| !g.is_empty());
        let effective_target_guard = explicit_guard.unwrap_or_else(|| auth.default_guard()).to_owned();
        auth.validate_guard_provider(&effective_target_guard)?;

        // 4. Refuse self-impersonation and enforce actor policy before loading target.
        let requested_to_id = to.impersonate_id();
        if active_user.impersonate_id() == requested_to_id && current_guard == effective_target_guard {
            return Err(ImpersonateError::SelfImpersonation);
        }
        if !active_user.can_impersonate() {
            return Err(ImpersonateError::CannotImpersonate);
        }

        // 5. Load authoritative target record from the target guard's provider.
        let resolved_to = auth.find_user_by_id(&effective_target_guard, &requested_to_id)?;
        if active_user.impersonate_id() == resolved_to.impersonate_id()
            && current_guard == effective_target_guard
        {
            return Err(ImpersonateError::SelfImpersonation);
        }
        if !resolved_to.can_be_impersonated() {
            return Err(ImpersonateError::CannotBeImpersonated);
        }

        // 6. Save remember-me cookie from incoming request cookies before quiet logout.
        let saved_remember =
            find_remember_cookie(&cookies.request_cookies(), &self.config.remember_cookie_prefix);

        let sid_before = session.session_id();

        // 7. Quietly log out of the impersonator's current guard.
        auth.quiet_logout(&current_guard, session, cookies)?;
        if let Some(ref record) = saved_remember {
            cookies.forget_cookie(&record.name);
        }

        // 8. Record impersonation metadata and credential + target binding in the session.
        let from_id = active_user.impersonate_id();
        let to_id = resolved_to.impersonate_id();
        let binding = compute_credential_binding(
            &current_guard,
            &from_id,
            active_user.auth_password_hash(),
            &effective_target_guard,
            &to_id,
        );
        session.put(&self.config.session_key, Value::String(from_id));
        session.put(&self.config.session_guard, Value::String(current_guard.clone()));
        session.put(
            &self.config.session_guard_using,
            match explicit_guard {
                Some(g) => Value::String(g.to_owned()),
                None => Value::Null,
            },
        );
        session.put(&self.credential_binding_key(), Value::String(binding));
        if let Some(ref record) = saved_remember {
            session.put(&self.config.remember_cookie_prefix, record.to_session_value());
        }

        // 9. Quietly log in as the provider-loaded target user; roll back on failure.
        if let Err(err) = auth.quiet_login(&effective_target_guard, &resolved_to, session) {
            self.clear(session);
            return Err(err);
        }

        // 10. Guarantee session ID rotation even if a custom guard did not regenerate.
        if session.session_id() == sid_before
            && let Err(err) = session.regenerate()
        {
            self.clear(session);
            return Err(err);
        }

        // 11. Dispatch TakeImpersonation event (never Login).
        events.dispatch_take(TakeImpersonation::new(
            active_user,
            resolved_to,
            current_guard,
            effective_target_guard,
        ));

        Ok(())
    }

    /// Ends the active impersonation session and restores the original impersonator
    /// (PHP `ImpersonateManager::leave()`).
    ///
    /// `leave` accepts no external user ID or guard argument: it restores exclusively the
    /// server-recorded impersonator on the server-recorded guard, after verifying that the
    /// impersonator still exists and their password hash has not changed since `take()`.
    /// Any invalid, missing, or tampered session state fails closed.
    ///
    /// # Errors
    ///
    /// Returns [`ImpersonateError::NotImpersonating`],
    /// [`ImpersonateError::InvalidSessionState`],
    /// [`ImpersonateError::ImpersonatorCredentialChanged`], or provider/storage errors.
    pub fn leave<U: Impersonatable>(
        &self,
        auth: &mut dyn AuthGuards<U>,
        session: &mut dyn SessionStore,
        cookies: &mut dyn CookieStore,
        events: &mut dyn EventSink<U>,
    ) -> Result<(), ImpersonateError> {
        if !self.has_any_impersonation_state(session) {
            return Err(ImpersonateError::NotImpersonating);
        }

        let Some(impersonator_id) = self.get_impersonator_id(session) else {
            self.fail_closed_leave(auth, session, cookies);
            return Err(ImpersonateError::InvalidSessionState {
                reason: "missing impersonator id".to_owned(),
            });
        };

        let Some(impersonator_guard) = self.get_impersonator_guard_name(session) else {
            self.fail_closed_leave(auth, session, cookies);
            return Err(ImpersonateError::InvalidSessionState {
                reason: "missing impersonator guard".to_owned(),
            });
        };

        let Some(stored_binding) = session
            .get(&self.credential_binding_key())
            .and_then(|v| v.as_str().map(str::to_owned))
            .filter(|s| is_valid_hex_digest(s))
        else {
            self.fail_closed_leave(auth, session, cookies);
            return Err(ImpersonateError::InvalidSessionState {
                reason: "missing or malformed credential binding".to_owned(),
            });
        };

        let stored_using = self.get_impersonator_guard_using_name(session);
        let effective_using = stored_using
            .as_deref()
            .unwrap_or_else(|| auth.default_guard())
            .to_owned();

        let Some(impersonated) = auth.current_user(&effective_using, session).ok().flatten() else {
            self.fail_closed_leave(auth, session, cookies);
            return Err(ImpersonateError::InvalidSessionState {
                reason: "no active impersonated user on target guard".to_owned(),
            });
        };

        let impersonator = match auth.find_user_by_id(&impersonator_guard, &impersonator_id) {
            Ok(user) => user,
            Err(err) => {
                self.fail_closed_leave(auth, session, cookies);
                return Err(err);
            }
        };

        // Constant-time verification binding impersonator credentials AND active impersonated target.
        let expected_binding = compute_credential_binding(
            &impersonator_guard,
            &impersonator_id,
            impersonator.auth_password_hash(),
            &effective_using,
            &impersonated.impersonate_id(),
        );
        let matches = bool::from(stored_binding.as_bytes().ct_eq(expected_binding.as_bytes()));
        if !matches {
            self.fail_closed_leave(auth, session, cookies);
            return Err(ImpersonateError::ImpersonatorCredentialChanged);
        }

        let sid_before = session.session_id();

        // Quietly log out of the active / impersonated guard(s).
        if let Ok(Some(active_guard)) = self.get_current_auth_guard_name(auth, session) {
            auth.quiet_logout(&active_guard, session, cookies)?;
            if active_guard != effective_using {
                let _ = auth.quiet_logout(&effective_using, session, cookies);
            }
        } else {
            let _ = auth.quiet_logout(&effective_using, session, cookies);
        }

        // Quietly log back in as the original impersonator.
        if let Err(err) = auth.quiet_login(&impersonator_guard, &impersonator, session) {
            self.clear(session);
            return Err(err);
        }

        // Guarantee session ID rotation on leave.
        if session.session_id() == sid_before
            && let Err(err) = session.regenerate()
        {
            self.clear(session);
            return Err(err);
        }

        // Re-queue saved remember-me cookie if present and valid, then remove it from session.
        if let Some(raw_cookie) = session.get(&self.config.remember_cookie_prefix)
            && let Some(record) = RememberCookieRecord::from_session_value(&raw_cookie)
        {
            cookies.queue_cookie(record.name, record.value);
        }

        // Clear all impersonation keys (including saved remember cookie and credential binding).
        self.clear(session);

        events.dispatch_leave(LeaveImpersonation::new(
            impersonator,
            Some(impersonated),
            impersonator_guard,
            effective_using,
        ));

        Ok(())
    }

    /// Removes all impersonation keys from the session
    /// (PHP `ImpersonateManager::clear()`).
    pub fn clear(&self, session: &mut dyn SessionStore) {
        session.forget(&self.config.session_key);
        session.forget(&self.config.session_guard);
        session.forget(&self.config.session_guard_using);
        session.forget(&self.config.remember_cookie_prefix);
        session.forget(&self.credential_binding_key());
    }

    /// Clears impersonation metadata when a standard (non-impersonation) login occurs
    /// (PHP `ImpersonateServiceProvider` listener on `Illuminate\Auth\Events\Login`).
    pub fn on_real_login(&self, session: &mut dyn SessionStore) {
        self.clear(session);
    }

    /// Clears impersonation metadata when a standard (non-impersonation) logout occurs
    /// (PHP `ImpersonateServiceProvider` listener on `Illuminate\Auth\Events\Logout`).
    pub fn on_real_logout(&self, session: &mut dyn SessionStore) {
        self.clear(session);
    }

    /// Resolves and validates the redirect destination after taking impersonation
    /// (PHP `ImpersonateManager::getTakeRedirectTo()`).
    ///
    /// # Errors
    ///
    /// Returns [`ImpersonateError::InvalidRedirectTarget`] if the configured redirect target is unsafe.
    pub fn get_take_redirect_to(
        &self,
        routes: &dyn RouteResolver,
    ) -> Result<RedirectTarget, ImpersonateError> {
        parse_redirect_target(&self.config.take_redirect_to, routes)
    }

    /// Resolves and validates the redirect destination after leaving impersonation, checking
    /// and consuming the one-shot session key `laravel-impersonate:leave_redirect_to` first
    /// (PHP `ImpersonateManager::getLeaveRedirectTo()`).
    ///
    /// # Errors
    ///
    /// Returns [`ImpersonateError::InvalidRedirectTarget`] if the resolved target is unsafe.
    pub fn get_leave_redirect_to(
        &self,
        session: &mut dyn SessionStore,
        routes: &dyn RouteResolver,
    ) -> Result<RedirectTarget, ImpersonateError> {
        let raw = if let Some(override_val) = session.get(&self.config.leave_redirect_session_key) {
            session.forget(&self.config.leave_redirect_session_key);
            match override_val.as_str() {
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

        parse_redirect_target(&raw, routes)
    }

    /// Helper equivalent to PHP `can_impersonate(?string $guard = null): bool`.
    ///
    /// # Errors
    ///
    /// Propagates guard lookup errors.
    pub fn can_impersonate<U: Impersonatable>(
        &self,
        auth: &dyn AuthGuards<U>,
        session: &dyn SessionStore,
        guard: Option<&str>,
    ) -> Result<bool, ImpersonateError> {
        let Some(guard) = self.resolve_helper_guard(auth, session, guard)? else {
            return Ok(false);
        };
        Ok(auth
            .current_user(&guard, session)?
            .is_some_and(|u| u.can_impersonate()))
    }

    /// Helper equivalent to PHP `can_be_impersonated(Authenticatable $user, ?string $guard = null): bool`.
    ///
    /// Returns `true` only when a user is authenticated on `guard`, is not the same user as
    /// `target`, and `target.can_be_impersonated()` returns `true`.
    ///
    /// # Errors
    ///
    /// Propagates guard lookup errors.
    pub fn can_be_impersonated<U: Impersonatable>(
        &self,
        auth: &dyn AuthGuards<U>,
        session: &dyn SessionStore,
        target: &U,
        guard: Option<&str>,
    ) -> Result<bool, ImpersonateError> {
        let Some(guard) = self.resolve_helper_guard(auth, session, guard)? else {
            return Ok(false);
        };
        Ok(auth
            .current_user(&guard, session)?
            .is_some_and(|current| !current.is_same_user(target) && target.can_be_impersonated()))
    }

    /// Helper equivalent to PHP `is_impersonating(?string $guard = null): bool`.
    ///
    /// Returns `true` only when a user is authenticated on `guard` and the session is impersonating.
    ///
    /// # Errors
    ///
    /// Propagates guard lookup errors.
    pub fn is_impersonating_guard<U: Impersonatable>(
        &self,
        auth: &dyn AuthGuards<U>,
        session: &dyn SessionStore,
        guard: Option<&str>,
    ) -> Result<bool, ImpersonateError> {
        let Some(guard) = self.resolve_helper_guard(auth, session, guard)? else {
            return Ok(false);
        };
        Ok(auth.current_user(&guard, session)?.is_some() && self.is_impersonating(session))
    }

    /// Returns `true` if a request may proceed through `ProtectFromImpersonation`, or `false`
    /// if it must be blocked because the session is currently impersonating or has partial
    /// impersonation state.
    #[must_use]
    pub fn allow_protected_access(&self, session: &dyn SessionStore) -> bool {
        !self.is_impersonating(session) && !self.has_any_impersonation_state(session)
    }

    fn resolve_helper_guard<U: Impersonatable>(
        &self,
        auth: &dyn AuthGuards<U>,
        session: &dyn SessionStore,
        guard: Option<&str>,
    ) -> Result<Option<String>, ImpersonateError> {
        if let Some(g) = guard.filter(|s| !s.is_empty()) {
            return Ok(Some(g.to_owned()));
        }
        self.get_current_auth_guard_name(auth, session)
    }

    fn fail_closed_leave<U: Impersonatable>(
        &self,
        auth: &mut dyn AuthGuards<U>,
        session: &mut dyn SessionStore,
        cookies: &mut dyn CookieStore,
    ) {
        if let Ok(Some(active_guard)) = self.get_current_auth_guard_name(auth, session) {
            let _ = auth.quiet_logout(&active_guard, session, cookies);
        }
        self.clear(session);
        let _ = session.regenerate();
    }
}

/// Computes a deterministic SHA-256 hex digest binding
/// `(impersonator_guard, impersonator_id, impersonator_password_hash, target_guard, target_id)`.
///
/// Each field is length-prefixed so arbitrary delimiters cannot collide, and `None` vs `Some("")`
/// password hashes are explicitly distinguished. The raw password hash is never written to the
/// session under a second key.
#[must_use]
pub fn compute_credential_binding(
    impersonator_guard: &str,
    impersonator_id: &str,
    impersonator_password_hash: Option<&str>,
    target_guard: &str,
    target_id: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"impersonate-cred-v2");
    update_len_prefixed(&mut hasher, impersonator_guard.as_bytes());
    update_len_prefixed(&mut hasher, impersonator_id.as_bytes());
    match impersonator_password_hash {
        Some(h) => {
            hasher.update([1u8]);
            update_len_prefixed(&mut hasher, h.as_bytes());
        }
        None => {
            hasher.update([0u8]);
        }
    }
    update_len_prefixed(&mut hasher, target_guard.as_bytes());
    update_len_prefixed(&mut hasher, target_id.as_bytes());
    let digest = hasher.finalize();
    hex_encode(&digest)
}

fn update_len_prefixed(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update((bytes.len() as u64).to_be_bytes());
    hasher.update(bytes);
}

/// Returns `true` if `s` is a valid 64-character lowercase hex SHA-256 digest.
#[must_use]
pub fn is_valid_hex_digest(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn value_to_id(value: Value) -> Option<String> {
    match value {
        Value::String(s) if !s.is_empty() => Some(s),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}
