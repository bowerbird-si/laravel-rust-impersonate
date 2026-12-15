// Ported from lab404/laravel-impersonate 1.7.8 (MIT).

//! Core [`ImpersonateManager`] implementing take/leave flows, policy enforcement,
//! guard switching, atomic single-use restoration grants, remember-me cookie preservation,
//! and helper predicates.

use std::fmt;
use std::sync::Arc;

use serde_json::Value;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::config::ImpersonateConfig;
use crate::cookie::{RememberCookieRecord, find_remember_cookie_strict, matching_remember_cookie_names};
use crate::error::ImpersonateError;
use crate::events::{LeaveImpersonation, TakeImpersonation};
use crate::memory::InMemoryGrantStore;
use crate::redirect::{RedirectTarget, parse_redirect_target};
use crate::traits::{
    AuthGuards, CookieStore, EventSink, GrantStore, Impersonatable, RestorationGrant, RouteResolver,
    SessionStore, generate_grant_id,
};

/// Coordinates user impersonation across authentication guards, sessions, single-use
/// server-side restoration grants, cookies, and events
/// (PHP `Lab404\Impersonate\Services\ImpersonateManager`).
#[derive(Clone)]
pub struct ImpersonateManager {
    config: ImpersonateConfig,
    grant_store: Arc<dyn GrantStore>,
}

impl fmt::Debug for ImpersonateManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ImpersonateManager")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl Default for ImpersonateManager {
    fn default() -> Self {
        Self {
            config: ImpersonateConfig::default(),
            grant_store: Arc::new(InMemoryGrantStore::new()),
        }
    }
}

impl ImpersonateManager {
    /// Creates a new manager with default upstream PHP configuration and an in-memory
    /// single-use restoration grant store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a new manager with validated custom configuration and an in-memory
    /// single-use restoration grant store.
    ///
    /// # Errors
    ///
    /// Returns [`ImpersonateError::InvalidConfiguration`] if `config` fails validation.
    pub fn with_config(config: ImpersonateConfig) -> Result<Self, ImpersonateError> {
        config.validate()?;
        Ok(Self {
            config,
            grant_store: Arc::new(InMemoryGrantStore::new()),
        })
    }

    /// Replaces the single-use restoration [`GrantStore`] (e.g. with a Redis- or database-backed
    /// store for multi-node deployments).
    #[must_use]
    pub fn with_grant_store(mut self, grant_store: Arc<dyn GrantStore>) -> Self {
        self.grant_store = grant_store;
        self
    }

    /// Returns a reference to the manager's configuration.
    #[must_use]
    pub const fn config(&self) -> &ImpersonateConfig {
        &self.config
    }

    /// Returns a reference to the active restoration [`GrantStore`].
    #[must_use]
    pub fn grant_store(&self) -> &Arc<dyn GrantStore> {
        &self.grant_store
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

    /// Internal session key storing the impersonator's credential and session binding digest.
    #[must_use]
    pub fn credential_binding_key(&self) -> String {
        self.config.credential_binding_key()
    }

    /// Internal session key storing the single-use restoration grant identifier.
    #[must_use]
    pub fn grant_id_key(&self) -> String {
        self.config.grant_id_key()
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
    /// binding, restoration grant ID, or saved remember cookie) is present in `session`.
    #[must_use]
    pub fn has_any_impersonation_state(&self, session: &dyn SessionStore) -> bool {
        let binding = self.credential_binding_key();
        let grant_key = self.grant_id_key();
        let keys = session.keys();
        keys.iter().any(|k| {
            k == &self.config.session_key
                || k == &self.config.session_guard
                || k == &self.config.session_guard_using
                || k == &binding
                || k == &grant_key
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
    /// - Regenerates the session ID to prevent session fixation, failing closed across all
    ///   guards if login or regeneration fails.
    /// - Preserves any single authorized remember-me cookie matching `remember_cookie_prefix`
    ///   without mutating DB remember tokens, rejecting ambiguous cookies.
    /// - Issues a single-use server-side [`RestorationGrant`] bound to the post-`take` session ID,
    ///   impersonator credentials, and target identity.
    /// - Dispatches [`TakeImpersonation`] without firing a standard `Login` event.
    ///
    /// # Errors
    ///
    /// Returns the appropriate [`ImpersonateError`] variant on policy denial, invalid guard,
    /// or session/storage failure. If a failure occurs after authentication state begins changing,
    /// all authentication and impersonation state is invalidated unconditionally.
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
                reason: "partial impersonation session state present",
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

        // 6. Strictly validate remember-me cookies before mutating any state.
        let incoming_cookies = cookies.request_cookies();
        let saved_remember =
            find_remember_cookie_strict(&incoming_cookies, &self.config.remember_cookie_prefix)?;
        let remember_names_to_forget =
            matching_remember_cookie_names(&incoming_cookies, &self.config.remember_cookie_prefix);

        // 7. Generate grant ID before mutating auth state.
        let grant_id = generate_grant_id()?;
        let sid_before = session.session_id();

        // 8. Quietly log out of the impersonator's current guard and forget live recallers.
        if let Err(err) = auth.quiet_logout(&current_guard, session, cookies) {
            self.fail_closed_transition(auth, session, cookies, None);
            return Err(err);
        }
        for name in &remember_names_to_forget {
            cookies.forget_cookie(name);
        }

        // 9. Quietly log in as the provider-loaded target user and guarantee session rotation.
        if let Err(err) = auth.quiet_login(&effective_target_guard, &resolved_to, session) {
            self.fail_closed_transition(auth, session, cookies, None);
            return Err(err);
        }
        if session.session_id() == sid_before
            && let Err(err) = session.regenerate()
        {
            self.fail_closed_transition(auth, session, cookies, None);
            return Err(err);
        }

        // 10. Issue single-use server-side grant bound to the post-take session ID and exact remember cookie name.
        let post_take_sid = session.session_id();
        let from_id = active_user.impersonate_id();
        let to_id = resolved_to.impersonate_id();
        let saved_cookie_name = saved_remember.as_ref().map(|r| r.name.clone());
        let binding = compute_credential_binding(
            &grant_id,
            &current_guard,
            &from_id,
            active_user.auth_password_hash(),
            &effective_target_guard,
            &to_id,
            &post_take_sid,
            saved_cookie_name.as_deref(),
        );
        let grant = RestorationGrant::new(
            grant_id.clone(),
            current_guard.clone(),
            from_id.clone(),
            effective_target_guard.clone(),
            to_id,
            post_take_sid,
            saved_cookie_name,
            binding.clone(),
        );
        if let Err(err) = self.grant_store.insert(grant) {
            self.fail_closed_transition(auth, session, cookies, Some(&grant_id));
            return Err(err);
        }

        // 11. Record impersonation metadata, grant ID, and binding in the session.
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
        session.put(&self.grant_id_key(), Value::String(grant_id));
        if let Some(ref record) = saved_remember {
            session.put(&self.config.remember_cookie_prefix, record.to_session_value());
        }

        // 12. Dispatch TakeImpersonation event (never Login).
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
    /// `leave` accepts no external user ID or guard argument: it validates the entire session
    /// restoration record (including explicit vs implicit `session_guard_using` and any saved
    /// remember cookie name/value), atomically consumes the server-side single-use grant,
    /// verifies the post-`take` session ID, target identity, and impersonator credentials in
    /// constant time, and fails closed unconditionally on any error.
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

        // 1. Strictly decode and validate EVERY field of the restoration record before login.
        let Some(impersonator_id) = self.get_impersonator_id(session) else {
            self.fail_closed_transition(auth, session, cookies, None);
            return Err(ImpersonateError::InvalidSessionState {
                reason: "missing impersonator id",
            });
        };

        let Some(impersonator_guard) = self.get_impersonator_guard_name(session) else {
            self.fail_closed_transition(auth, session, cookies, None);
            return Err(ImpersonateError::InvalidSessionState {
                reason: "missing impersonator guard",
            });
        };

        // Distinguish explicit JSON null (implicit default guard) from absent or invalid types.
        let effective_using = match session.get(&self.config.session_guard_using) {
            Some(Value::Null) => auth.default_guard().to_owned(),
            Some(Value::String(g)) if !g.is_empty() => g,
            _ => {
                self.fail_closed_transition(auth, session, cookies, None);
                return Err(ImpersonateError::InvalidSessionState {
                    reason: "missing or malformed target guard",
                });
            }
        };

        let Some(stored_binding) = session
            .get(&self.credential_binding_key())
            .and_then(|v| v.as_str().map(str::to_owned))
            .filter(|s| is_valid_hex_digest(s))
        else {
            self.fail_closed_transition(auth, session, cookies, None);
            return Err(ImpersonateError::InvalidSessionState {
                reason: "missing or malformed credential binding",
            });
        };

        let Some(grant_id) = session
            .get(&self.grant_id_key())
            .and_then(|v| v.as_str().map(str::to_owned))
            .filter(|s| is_valid_hex_digest(s))
        else {
            self.fail_closed_transition(auth, session, cookies, None);
            return Err(ImpersonateError::InvalidSessionState {
                reason: "missing or malformed restoration grant id",
            });
        };

        // Validate saved remember cookie BEFORE any auth mutation, constraining name to prefix.
        let saved_remember = if let Some(raw_cookie) = session.get(&self.config.remember_cookie_prefix) {
            let Some(record) = RememberCookieRecord::from_session_value_for_prefix(
                &raw_cookie,
                &self.config.remember_cookie_prefix,
            ) else {
                self.fail_closed_transition(auth, session, cookies, Some(&grant_id));
                return Err(ImpersonateError::InvalidSessionState {
                    reason: "malformed or unauthorized saved remember cookie",
                });
            };
            Some(record)
        } else {
            None
        };

        // 2. Verify active target on target guard.
        let Some(impersonated) = auth.current_user(&effective_using, session).ok().flatten() else {
            self.fail_closed_transition(auth, session, cookies, Some(&grant_id));
            return Err(ImpersonateError::InvalidSessionState {
                reason: "no active impersonated user on target guard",
            });
        };

        // 3. Load original impersonator from their recorded guard.
        let impersonator = match auth.find_user_by_id(&impersonator_guard, &impersonator_id) {
            Ok(user) => user,
            Err(err) => {
                self.fail_closed_transition(auth, session, cookies, Some(&grant_id));
                return Err(err);
            }
        };

        // 4. Atomically consume the single-use restoration grant before switching identity.
        let grant = match self.grant_store.consume(&grant_id) {
            Ok(Some(grant)) => grant,
            Ok(None) => {
                self.fail_closed_transition(auth, session, cookies, Some(&grant_id));
                return Err(ImpersonateError::InvalidSessionState {
                    reason: "restoration grant missing or already consumed",
                });
            }
            Err(err) => {
                self.fail_closed_transition(auth, session, cookies, Some(&grant_id));
                return Err(err);
            }
        };

        let current_sid = session.session_id();
        let target_id = impersonated.impersonate_id();
        let saved_cookie_name = saved_remember.as_ref().map(|r| r.name.as_str());
        let cookie_name_matches = match (grant.saved_remember_cookie_name.as_deref(), saved_cookie_name) {
            (Some(expected), Some(actual)) => ct_str_eq(expected, actual),
            (None, None) => true,
            _ => false,
        };
        let grant_context_matches = ct_str_eq(&grant.impersonator_guard, &impersonator_guard)
            && ct_str_eq(&grant.impersonator_id, &impersonator_id)
            && ct_str_eq(&grant.target_guard, &effective_using)
            && ct_str_eq(&grant.target_id, &target_id)
            && ct_str_eq(&grant.post_take_session_id, &current_sid)
            && cookie_name_matches;

        if !grant_context_matches {
            self.fail_closed_transition(auth, session, cookies, Some(&grant_id));
            return Err(ImpersonateError::InvalidSessionState {
                reason: "restoration grant does not match active session",
            });
        }

        // 5. Constant-time verification of credential and session binding against both session and grant.
        let expected_binding = compute_credential_binding(
            &grant_id,
            &impersonator_guard,
            &impersonator_id,
            impersonator.auth_password_hash(),
            &effective_using,
            &target_id,
            &current_sid,
            saved_cookie_name,
        );
        let session_binding_ok = bool::from(stored_binding.as_bytes().ct_eq(expected_binding.as_bytes()));
        let grant_binding_ok = bool::from(grant.binding.as_bytes().ct_eq(expected_binding.as_bytes()));
        if !session_binding_ok || !grant_binding_ok {
            self.fail_closed_transition(auth, session, cookies, Some(&grant_id));
            return Err(ImpersonateError::ImpersonatorCredentialChanged);
        }

        let sid_before = current_sid;

        // 6. Quietly log out of the active / impersonated guard(s).
        if let Ok(Some(active_guard)) = self.get_current_auth_guard_name(auth, session) {
            if let Err(err) = auth.quiet_logout(&active_guard, session, cookies) {
                self.fail_closed_transition(auth, session, cookies, Some(&grant_id));
                return Err(err);
            }
            if active_guard != effective_using
                && let Err(err) = auth.quiet_logout(&effective_using, session, cookies)
            {
                self.fail_closed_transition(auth, session, cookies, Some(&grant_id));
                return Err(err);
            }
        } else if let Err(err) = auth.quiet_logout(&effective_using, session, cookies) {
            self.fail_closed_transition(auth, session, cookies, Some(&grant_id));
            return Err(err);
        }

        // 7. Quietly log back in as the original impersonator and guarantee rotation.
        if let Err(err) = auth.quiet_login(&impersonator_guard, &impersonator, session) {
            self.fail_closed_transition(auth, session, cookies, Some(&grant_id));
            return Err(err);
        }
        if session.session_id() == sid_before
            && let Err(err) = session.regenerate()
        {
            self.fail_closed_transition(auth, session, cookies, Some(&grant_id));
            return Err(err);
        }

        // 8. Re-queue pre-validated saved remember-me cookie if present.
        if let Some(record) = saved_remember {
            cookies.queue_cookie(record.name, record.value);
        }

        // 9. Clear all impersonation keys from session.
        self.clear(session);

        // 10. Dispatch LeaveImpersonation event.
        events.dispatch_leave(LeaveImpersonation::new(
            impersonator,
            Some(impersonated),
            impersonator_guard,
            effective_using,
        ));

        Ok(())
    }

    /// Removes all impersonation keys from the session and revokes any active restoration grant
    /// (PHP `ImpersonateManager::clear()`).
    ///
    /// Prefer [`Self::try_clear`] when using a remote [`GrantStore`] that can fail revocation.
    pub fn clear(&self, session: &mut dyn SessionStore) {
        let _ = self.try_clear(session);
    }

    /// Removes all impersonation keys from the session and revokes any active restoration grant,
    /// propagating any [`GrantStore::revoke`] error after clearing all session keys.
    ///
    /// # Errors
    ///
    /// Returns [`ImpersonateError::Storage`] if revoking the server-side grant fails.
    pub fn try_clear(&self, session: &mut dyn SessionStore) -> Result<(), ImpersonateError> {
        let grant_id = session
            .get(&self.grant_id_key())
            .and_then(|v| v.as_str().map(str::to_owned));
        session.forget(&self.config.session_key);
        session.forget(&self.config.session_guard);
        session.forget(&self.config.session_guard_using);
        session.forget(&self.config.remember_cookie_prefix);
        session.forget(&self.credential_binding_key());
        session.forget(&self.grant_id_key());
        if let Some(gid) = grant_id {
            self.grant_store.revoke(&gid)?;
        }
        Ok(())
    }

    /// Clears impersonation metadata, revokes any active grant, and clears unused one-shot
    /// leave redirect overrides when a standard (non-impersonation) login occurs
    /// (PHP `ImpersonateServiceProvider` listener on `Illuminate\Auth\Events\Login`).
    ///
    /// # Errors
    ///
    /// Returns [`ImpersonateError::Storage`] if revoking the server-side grant fails.
    pub fn on_real_login(&self, session: &mut dyn SessionStore) -> Result<(), ImpersonateError> {
        session.forget(&self.config.leave_redirect_session_key);
        self.try_clear(session)
    }

    /// Clears impersonation metadata, revokes any active grant, and clears unused one-shot
    /// leave redirect overrides when a standard (non-impersonation) logout occurs
    /// (PHP `ImpersonateServiceProvider` listener on `Illuminate\Auth\Events\Logout`).
    ///
    /// # Errors
    ///
    /// Returns [`ImpersonateError::Storage`] if revoking the server-side grant fails.
    pub fn on_real_logout(&self, session: &mut dyn SessionStore) -> Result<(), ImpersonateError> {
        session.forget(&self.config.leave_redirect_session_key);
        self.try_clear(session)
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

    /// Resolves and validates the leave redirect destination without consuming the one-shot
    /// session override yet, allowing callers to validate redirects before committing `leave()`.
    ///
    /// # Errors
    ///
    /// Returns [`ImpersonateError::InvalidRedirectTarget`] if the resolved target is unsafe.
    pub fn peek_leave_redirect_to(
        &self,
        session: &dyn SessionStore,
        routes: &dyn RouteResolver,
    ) -> Result<RedirectTarget, ImpersonateError> {
        let raw = if let Some(override_val) = session.get(&self.config.leave_redirect_session_key) {
            match override_val.as_str() {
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

        parse_redirect_target(&raw, routes)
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
        let target = self.peek_leave_redirect_to(session, routes);
        session.forget(&self.config.leave_redirect_session_key);
        target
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

    fn fail_closed_transition<U: Impersonatable>(
        &self,
        auth: &mut dyn AuthGuards<U>,
        session: &mut dyn SessionStore,
        cookies: &mut dyn CookieStore,
        extra_grant_id: Option<&str>,
    ) {
        if let Some(gid) = extra_grant_id {
            let _ = self.grant_store.revoke(gid);
        }
        let _ = self.try_clear(session);
        auth.force_invalidate_auth(session, cookies);
        session.forget(&self.config.leave_redirect_session_key);
        let _ = session.invalidate();
    }
}

/// Computes a deterministic SHA-256 hex digest binding
/// `(grant_id, impersonator_guard, impersonator_id, impersonator_password_hash, target_guard, target_id, post_take_session_id, saved_remember_cookie_name)`.
///
/// Each field is length-prefixed so arbitrary delimiters cannot collide, and `None` vs `Some("")`
/// optional fields are explicitly distinguished. The raw password hash is never written to the
/// session under a second key.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn compute_credential_binding(
    grant_id: &str,
    impersonator_guard: &str,
    impersonator_id: &str,
    impersonator_password_hash: Option<&str>,
    target_guard: &str,
    target_id: &str,
    post_take_session_id: &str,
    saved_remember_cookie_name: Option<&str>,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"impersonate-cred-v4");
    update_len_prefixed(&mut hasher, grant_id.as_bytes());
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
    update_len_prefixed(&mut hasher, post_take_session_id.as_bytes());
    match saved_remember_cookie_name {
        Some(name) => {
            hasher.update([1u8]);
            update_len_prefixed(&mut hasher, name.as_bytes());
        }
        None => {
            hasher.update([0u8]);
        }
    }
    let digest = hasher.finalize();
    hex_encode(&digest)
}

/// Returns `true` when `s` is a valid 64-character lowercase hexadecimal SHA-256 digest / grant ID.
#[must_use]
pub fn is_valid_hex_digest(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn ct_str_eq(a: &str, b: &str) -> bool {
    a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

fn update_len_prefixed(hasher: &mut Sha256, bytes: &[u8]) {
    let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    hasher.update(len.to_be_bytes());
    hasher.update(bytes);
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
