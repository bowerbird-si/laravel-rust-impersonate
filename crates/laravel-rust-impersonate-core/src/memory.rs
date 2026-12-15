// Ported from lab404/laravel-impersonate 1.7.8 (MIT).

//! Reference in-memory implementations of [`SessionStore`], [`CookieStore`], [`AuthGuards`],
//! [`GrantStore`], [`EventSink`], and [`RouteResolver`] for unit tests, conformance tests,
//! and custom frameworks.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::sync::{Mutex, PoisonError};

use serde_json::Value;

use crate::cookie::is_authorized_remember_cookie_name;
use crate::error::ImpersonateError;
use crate::events::{LeaveImpersonation, TakeImpersonation};
use crate::traits::{
    AuthGuards, CookieStore, EventSink, GrantStore, Impersonatable, RestorationGrant, RouteResolver,
    SessionStore,
};

/// In-memory [`SessionStore`] with deterministic session-ID rotation and optional failure injection.
#[derive(Debug, Clone)]
pub struct InMemorySession {
    id: String,
    regen_counter: u64,
    data: BTreeMap<String, Value>,
    fail_next_regenerate: bool,
}

impl Default for InMemorySession {
    fn default() -> Self {
        Self::new("sid-0")
    }
}

impl InMemorySession {
    /// Creates a new session with the given initial ID.
    #[must_use]
    pub fn new(initial_id: impl Into<String>) -> Self {
        Self {
            id: initial_id.into(),
            regen_counter: 0,
            data: BTreeMap::new(),
            fail_next_regenerate: false,
        }
    }

    /// Configures the next [`SessionStore::regenerate`] call to fail with [`ImpersonateError::Storage`].
    pub fn fail_next_regenerate(&mut self) {
        self.fail_next_regenerate = true;
    }

    /// Returns the number of times [`SessionStore::regenerate`] succeeded.
    #[must_use]
    pub const fn regeneration_count(&self) -> u64 {
        self.regen_counter
    }
}

impl SessionStore for InMemorySession {
    fn session_id(&self) -> String {
        self.id.clone()
    }

    fn regenerate(&mut self) -> Result<(), ImpersonateError> {
        if self.fail_next_regenerate {
            self.fail_next_regenerate = false;
            return Err(ImpersonateError::storage("session_regenerate"));
        }
        self.regen_counter += 1;
        self.id = format!("sid-regen-{}", self.regen_counter);
        Ok(())
    }

    fn get(&self, key: &str) -> Option<Value> {
        self.data.get(key).cloned()
    }

    fn put(&mut self, key: &str, value: Value) {
        self.data.insert(key.to_owned(), value);
    }

    fn forget(&mut self, key: &str) {
        self.data.remove(key);
    }

    fn keys(&self) -> Vec<String> {
        self.data.keys().cloned().collect()
    }
}

/// Thread-safe in-memory [`GrantStore`] supporting atomic single-use grant consumption.
///
/// [`fmt::Debug`] redacts all grant identifiers and prints only the active grant count.
#[derive(Default)]
pub struct InMemoryGrantStore {
    grants: Mutex<HashMap<String, RestorationGrant>>,
}

impl fmt::Debug for InMemoryGrantStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InMemoryGrantStore")
            .field("active_grants", &self.len())
            .finish_non_exhaustive()
    }
}

impl InMemoryGrantStore {
    /// Creates an empty in-memory grant store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the number of currently active (unconsumed, unrevoked) grants.
    #[must_use]
    pub fn len(&self) -> usize {
        self.grants.lock().unwrap_or_else(PoisonError::into_inner).len()
    }

    /// Returns `true` if no active grants are stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl GrantStore for InMemoryGrantStore {
    fn insert(&self, grant: RestorationGrant) -> Result<(), ImpersonateError> {
        let mut guard = self.grants.lock().unwrap_or_else(PoisonError::into_inner);
        guard.insert(grant.grant_id.clone(), grant);
        Ok(())
    }

    fn consume(&self, grant_id: &str) -> Result<Option<RestorationGrant>, ImpersonateError> {
        let mut guard = self.grants.lock().unwrap_or_else(PoisonError::into_inner);
        Ok(guard.remove(grant_id))
    }

    fn revoke(&self, grant_id: &str) -> Result<(), ImpersonateError> {
        let mut guard = self.grants.lock().unwrap_or_else(PoisonError::into_inner);
        guard.remove(grant_id);
        Ok(())
    }
}

/// In-memory [`CookieStore`] tracking incoming request cookies, queued cookies, and deletions.
#[derive(Debug, Default, Clone)]
pub struct InMemoryCookies {
    request: Vec<(String, String)>,
    queued: Vec<(String, String)>,
    forgotten: Vec<String>,
}

impl InMemoryCookies {
    /// Creates an empty cookie store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds an incoming request cookie (builder style).
    #[must_use]
    pub fn with_request_cookie(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.request.push((name.into(), value.into()));
        self
    }

    /// Adds an incoming request cookie.
    pub fn set_request_cookie(&mut self, name: impl Into<String>, value: impl Into<String>) {
        self.request.push((name.into(), value.into()));
    }

    /// Returns cookies queued for the outgoing response.
    #[must_use]
    pub fn queued_cookies(&self) -> &[(String, String)] {
        &self.queued
    }

    /// Returns cookie names scheduled for deletion on the outgoing response.
    #[must_use]
    pub fn forgotten_cookies(&self) -> &[String] {
        &self.forgotten
    }

    /// Clears queued/forgotten outgoing response cookies (e.g. between simulated HTTP requests).
    pub fn clear_outgoing(&mut self) {
        self.queued.clear();
        self.forgotten.clear();
    }

    /// Clears queued outgoing response cookies.
    pub fn clear_queued(&mut self) {
        self.queued.clear();
    }
}

impl CookieStore for InMemoryCookies {
    fn request_cookies(&self) -> Vec<(String, String)> {
        self.request.clone()
    }

    fn queue_cookie(&mut self, name: String, value: String) {
        self.queued.push((name, value));
    }

    fn forget_cookie(&mut self, name: &str) {
        self.forgotten.push(name.to_owned());
    }
}

/// Standard auth events recorded by [`InMemoryAuth`] when non-quiet login/logout occurs.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum StandardAuthEvent {
    /// Standard (non-quiet) login fired.
    Login {
        /// Guard name.
        guard: String,
        /// Authenticated user ID.
        user_id: String,
    },
    /// Standard (non-quiet) logout fired.
    Logout {
        /// Guard name.
        guard: String,
        /// Previously authenticated user ID, if any.
        user_id: Option<String>,
    },
}

#[derive(Debug, Clone)]
enum GuardEntry<U> {
    Valid { users: BTreeMap<String, U> },
    MissingProvider,
    InvalidProvider,
}

/// In-memory multi-guard [`AuthGuards`] implementation modeling Laravel's session guards,
/// `password_hash_<guard>` session keys, and quiet vs standard login/logout events.
#[derive(Debug, Clone)]
pub struct InMemoryAuth<U> {
    default_guard: String,
    guard_order: Vec<String>,
    guards: BTreeMap<String, GuardEntry<U>>,
    standard_events: Vec<StandardAuthEvent>,
}

impl<U: Impersonatable> InMemoryAuth<U> {
    /// Creates an auth store with the given default guard name (e.g. `"web"`).
    #[must_use]
    pub fn new(default_guard: impl Into<String>) -> Self {
        Self {
            default_guard: default_guard.into(),
            guard_order: Vec::new(),
            guards: BTreeMap::new(),
            standard_events: Vec::new(),
        }
    }

    /// Registers a valid guard populated with `users`.
    pub fn add_guard<I>(&mut self, guard: impl Into<String>, users: I)
    where
        I: IntoIterator<Item = U>,
    {
        let guard = guard.into();
        if !self.guard_order.contains(&guard) {
            self.guard_order.push(guard.clone());
        }
        let map = users
            .into_iter()
            .map(|u| (u.impersonate_id(), u))
            .collect::<BTreeMap<_, _>>();
        self.guards.insert(guard, GuardEntry::Valid { users: map });
    }

    /// Inserts or replaces a user in an already-registered valid guard.
    pub fn upsert_user(&mut self, guard: &str, user: U) {
        if let Some(GuardEntry::Valid { users }) = self.guards.get_mut(guard) {
            users.insert(user.impersonate_id(), user);
        }
    }

    /// Removes a user from a valid guard (simulating account deletion).
    pub fn remove_user(&mut self, guard: &str, id: &str) {
        if let Some(GuardEntry::Valid { users }) = self.guards.get_mut(guard) {
            users.remove(id);
        }
    }

    /// Registers a guard whose provider configuration is missing (`MissingUserProvider`).
    pub fn add_guard_without_provider(&mut self, guard: impl Into<String>) {
        let guard = guard.into();
        if !self.guard_order.contains(&guard) {
            self.guard_order.push(guard.clone());
        }
        self.guards.insert(guard, GuardEntry::MissingProvider);
    }

    /// Registers a guard whose provider driver is invalid (`InvalidUserProvider`).
    pub fn add_guard_with_invalid_provider(&mut self, guard: impl Into<String>) {
        let guard = guard.into();
        if !self.guard_order.contains(&guard) {
            self.guard_order.push(guard.clone());
        }
        self.guards.insert(guard, GuardEntry::InvalidProvider);
    }

    /// Session key storing the logged-in user ID for `guard`.
    #[must_use]
    pub fn login_session_key(guard: &str) -> String {
        format!("login_{guard}")
    }

    /// Session key storing the logged-in user's password hash for `guard`
    /// (Laravel's `password_hash_<guard>`).
    #[must_use]
    pub fn password_hash_session_key(guard: &str) -> String {
        format!("password_hash_{guard}")
    }

    /// Performs a standard (non-quiet) login on `guard`, recording a [`StandardAuthEvent::Login`].
    ///
    /// # Errors
    ///
    /// Returns an error if the guard or user does not exist or session regeneration fails.
    pub fn standard_login(
        &mut self,
        guard: &str,
        id: &str,
        session: &mut dyn SessionStore,
    ) -> Result<U, ImpersonateError> {
        let user = self.find_user_by_id(guard, id)?;
        self.quiet_login(guard, &user, session)?;
        self.standard_events.push(StandardAuthEvent::Login {
            guard: guard.to_owned(),
            user_id: user.impersonate_id(),
        });
        Ok(user)
    }

    /// Performs a standard (non-quiet) logout on `guard`, recording a [`StandardAuthEvent::Logout`].
    ///
    /// # Errors
    ///
    /// Returns an error if the guard is invalid.
    pub fn standard_logout(
        &mut self,
        guard: &str,
        session: &mut dyn SessionStore,
        cookies: &mut dyn CookieStore,
    ) -> Result<(), ImpersonateError> {
        let prev = self.current_user(guard, session)?.map(|u| u.impersonate_id());
        self.quiet_logout(guard, session, cookies)?;
        self.standard_events.push(StandardAuthEvent::Logout {
            guard: guard.to_owned(),
            user_id: prev,
        });
        Ok(())
    }

    /// Returns standard `Login`/`Logout` events fired so far.
    #[must_use]
    pub fn standard_events(&self) -> &[StandardAuthEvent] {
        &self.standard_events
    }

    /// Clears recorded standard `Login`/`Logout` events.
    pub fn clear_standard_events(&mut self) {
        self.standard_events.clear();
    }
}

impl<U: Impersonatable> AuthGuards<U> for InMemoryAuth<U> {
    fn guard_names(&self) -> Vec<String> {
        self.guard_order.clone()
    }

    fn default_guard(&self) -> &str {
        &self.default_guard
    }

    fn validate_guard_provider(&self, guard: &str) -> Result<(), ImpersonateError> {
        match self.guards.get(guard) {
            Some(GuardEntry::Valid { .. }) => Ok(()),
            Some(GuardEntry::MissingProvider) | None => Err(ImpersonateError::MissingUserProvider {
                guard: guard.to_owned(),
            }),
            Some(GuardEntry::InvalidProvider) => Err(ImpersonateError::InvalidUserProvider {
                guard: guard.to_owned(),
            }),
        }
    }

    fn current_user(&self, guard: &str, session: &dyn SessionStore) -> Result<Option<U>, ImpersonateError> {
        self.validate_guard_provider(guard)?;
        let Some(val) = session.get(&Self::login_session_key(guard)) else {
            return Ok(None);
        };
        let Some(id) = val.as_str() else {
            return Ok(None);
        };
        match self.find_user_by_id(guard, id) {
            Ok(user) => Ok(Some(user)),
            Err(ImpersonateError::UserNotFound { .. }) => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn find_user_by_id(&self, guard: &str, id: &str) -> Result<U, ImpersonateError> {
        match self.guards.get(guard) {
            Some(GuardEntry::Valid { users }) => {
                users
                    .get(id)
                    .cloned()
                    .ok_or_else(|| ImpersonateError::UserNotFound {
                        guard: guard.to_owned(),
                    })
            }
            Some(GuardEntry::MissingProvider) | None => Err(ImpersonateError::MissingUserProvider {
                guard: guard.to_owned(),
            }),
            Some(GuardEntry::InvalidProvider) => Err(ImpersonateError::InvalidUserProvider {
                guard: guard.to_owned(),
            }),
        }
    }

    fn quiet_login(
        &mut self,
        guard: &str,
        user: &U,
        session: &mut dyn SessionStore,
    ) -> Result<(), ImpersonateError> {
        self.validate_guard_provider(guard)?;
        // Regenerate BEFORE writing auth keys so a failed rotation never leaves
        // a newly authenticated identity stored under the old session ID.
        session.regenerate()?;
        session.put(
            &Self::login_session_key(guard),
            Value::String(user.impersonate_id()),
        );
        let pw_key = Self::password_hash_session_key(guard);
        match user.auth_password_hash() {
            Some(hash) => session.put(&pw_key, Value::String(hash.to_owned())),
            None => session.forget(&pw_key),
        }
        Ok(())
    }

    fn quiet_logout(
        &mut self,
        guard: &str,
        session: &mut dyn SessionStore,
        cookies: &mut dyn CookieStore,
    ) -> Result<(), ImpersonateError> {
        self.validate_guard_provider(guard)?;
        session.forget(&Self::login_session_key(guard));
        session.forget(&Self::password_hash_session_key(guard));
        let prefix = format!("remember_{guard}");
        for (name, _) in cookies.request_cookies() {
            if is_authorized_remember_cookie_name(&name, &prefix) {
                cookies.forget_cookie(&name);
            }
        }
        Ok(())
    }

    fn force_invalidate_auth(&mut self, session: &mut dyn SessionStore, cookies: &mut dyn CookieStore) {
        for guard in &self.guard_order {
            session.forget(&Self::login_session_key(guard));
            session.forget(&Self::password_hash_session_key(guard));
            let prefix = format!("remember_{guard}");
            for (name, _) in cookies.request_cookies() {
                if is_authorized_remember_cookie_name(&name, &prefix) {
                    cookies.forget_cookie(&name);
                }
            }
        }
        // Also strip any stray login_* / password_hash_* keys that might not correspond to a
        // currently registered guard.
        for key in session.keys() {
            if key.starts_with("login_") || key.starts_with("password_hash_") {
                session.forget(&key);
            }
        }
    }
}

/// Recorded impersonation event stored by [`VecEventSink`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum RecordedEvent<U> {
    /// A [`TakeImpersonation`] event.
    Take(TakeImpersonation<U>),
    /// A [`LeaveImpersonation`] event.
    Leave(LeaveImpersonation<U>),
}

/// In-memory [`EventSink`] storing dispatched events in order.
#[derive(Debug, Clone)]
pub struct VecEventSink<U> {
    events: Vec<RecordedEvent<U>>,
}

impl<U> Default for VecEventSink<U> {
    fn default() -> Self {
        Self { events: Vec::new() }
    }
}

impl<U> VecEventSink<U> {
    /// Creates an empty event sink.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns all recorded events.
    #[must_use]
    pub fn events(&self) -> &[RecordedEvent<U>] {
        &self.events
    }

    /// Clears recorded events.
    pub fn clear(&mut self) {
        self.events.clear();
    }
}

impl<U> EventSink<U> for VecEventSink<U> {
    fn dispatch_take(&mut self, event: TakeImpersonation<U>) {
        self.events.push(RecordedEvent::Take(event));
    }

    fn dispatch_leave(&mut self, event: LeaveImpersonation<U>) {
        self.events.push(RecordedEvent::Leave(event));
    }
}

/// In-memory [`RouteResolver`] backed by a map of route names to URLs/paths.
#[derive(Debug, Default, Clone)]
pub struct MapRouteResolver {
    routes: BTreeMap<String, String>,
}

impl MapRouteResolver {
    /// Creates an empty route table.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a named route (builder style).
    #[must_use]
    pub fn with_route(mut self, name: impl Into<String>, target: impl Into<String>) -> Self {
        self.routes.insert(name.into(), target.into());
        self
    }

    /// Registers a named route.
    pub fn add(&mut self, name: impl Into<String>, target: impl Into<String>) {
        self.routes.insert(name.into(), target.into());
    }
}

impl RouteResolver for MapRouteResolver {
    fn resolve_route(&self, name: &str) -> Option<String> {
        self.routes.get(name).cloned()
    }
}
