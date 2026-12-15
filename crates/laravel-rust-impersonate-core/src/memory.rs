// Ported from lab404/laravel-impersonate 1.7.8 (MIT).

//! In-memory reference implementations of [`SessionStore`], [`CookieStore`], [`AuthGuards`],
//! [`EventSink`], and [`RouteResolver`] for framework-free usage and testing.

use std::collections::BTreeMap;

use serde_json::Value;

use crate::error::ImpersonateError;
use crate::events::{LeaveImpersonation, TakeImpersonation};
use crate::traits::{AuthGuards, CookieStore, EventSink, Impersonatable, RouteResolver, SessionStore};

/// In-memory session store tracking session ID regeneration and JSON attributes.
#[derive(Debug, Clone)]
pub struct InMemorySession {
    id: String,
    generation: u64,
    data: BTreeMap<String, Value>,
}

impl Default for InMemorySession {
    fn default() -> Self {
        Self::new("session-0")
    }
}

impl InMemorySession {
    /// Creates a new in-memory session with the given initial session ID.
    #[must_use]
    pub fn new(initial_id: impl Into<String>) -> Self {
        Self {
            id: initial_id.into(),
            generation: 0,
            data: BTreeMap::new(),
        }
    }

    /// Returns how many times [`SessionStore::regenerate`] has been called.
    #[must_use]
    pub const fn regeneration_count(&self) -> u64 {
        self.generation
    }

    /// Returns a reference to the raw session attribute map.
    #[must_use]
    pub const fn attributes(&self) -> &BTreeMap<String, Value> {
        &self.data
    }
}

impl SessionStore for InMemorySession {
    fn session_id(&self) -> String {
        self.id.clone()
    }

    fn regenerate(&mut self) -> Result<(), ImpersonateError> {
        self.generation = self.generation.saturating_add(1);
        self.id = format!("session-{}", self.generation);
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

/// In-memory cookie jar capturing incoming request cookies, queued response cookies, and removals.
#[derive(Debug, Default, Clone)]
pub struct InMemoryCookies {
    request: Vec<(String, String)>,
    queued: Vec<(String, String)>,
    forgotten: Vec<String>,
}

impl InMemoryCookies {
    /// Creates an empty in-memory cookie store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds an incoming request cookie.
    #[must_use]
    pub fn with_request_cookie(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.request.push((name.into(), value.into()));
        self
    }

    /// Returns cookies queued for the outgoing response.
    #[must_use]
    pub fn queued_cookies(&self) -> &[(String, String)] {
        &self.queued
    }

    /// Returns cookie names queued for deletion.
    #[must_use]
    pub fn forgotten_cookies(&self) -> &[String] {
        &self.forgotten
    }

    /// Clears queued response cookies (for multi-request test simulations).
    pub fn clear_queued(&mut self) {
        self.queued.clear();
        self.forgotten.clear();
    }
}

impl CookieStore for InMemoryCookies {
    fn request_cookies(&self) -> Vec<(String, String)> {
        self.request.clone()
    }

    fn queue_cookie(&mut self, name: String, value: String) {
        self.queued.retain(|(k, _)| k != &name);
        self.queued.push((name, value));
    }

    fn forget_cookie(&mut self, name: &str) {
        self.queued.retain(|(k, _)| k != name);
        if !self.forgotten.iter().any(|k| k == name) {
            self.forgotten.push(name.to_owned());
        }
    }
}

/// Configuration state of a guard inside [`InMemoryAuth`].
#[derive(Debug, Clone)]
enum GuardEntry<U> {
    Valid { users: BTreeMap<String, U> },
    MissingProvider,
    InvalidProvider,
}

/// In-memory multi-guard authentication registry matching Laravel's session guards,
/// including `login_<guard>` and `password_hash_<guard>` session keys.
#[derive(Debug, Clone)]
pub struct InMemoryAuth<U: Impersonatable> {
    default_guard: String,
    guard_order: Vec<String>,
    guards: BTreeMap<String, GuardEntry<U>>,
    standard_events: Vec<StandardAuthEvent>,
}

/// Standard `Login`/`Logout` event recorded by [`InMemoryAuth`] when non-quiet auth methods run.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum StandardAuthEvent {
    /// Standard (non-quiet) login event.
    Login {
        /// Guard name.
        guard: String,
        /// Authenticated user ID.
        user_id: String,
    },
    /// Standard (non-quiet) logout event.
    Logout {
        /// Guard name.
        guard: String,
        /// Logged-out user ID, if any.
        user_id: Option<String>,
    },
}

impl<U: Impersonatable> InMemoryAuth<U> {
    /// Creates an empty in-memory auth registry with the given default guard name.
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
    pub fn add_guard(&mut self, name: impl Into<String>, users: impl IntoIterator<Item = U>) {
        let name = name.into();
        if !self.guard_order.contains(&name) {
            self.guard_order.push(name.clone());
        }
        let mut map = BTreeMap::new();
        for u in users {
            map.insert(u.impersonate_id(), u);
        }
        self.guards.insert(name, GuardEntry::Valid { users: map });
    }

    /// Registers a guard without a provider (triggers [`ImpersonateError::MissingUserProvider`]).
    pub fn add_guard_without_provider(&mut self, name: impl Into<String>) {
        let name = name.into();
        self.guards.insert(name, GuardEntry::MissingProvider);
    }

    /// Registers a guard with an invalid provider (triggers [`ImpersonateError::InvalidUserProvider`]).
    pub fn add_guard_with_invalid_provider(&mut self, name: impl Into<String>) {
        let name = name.into();
        self.guards.insert(name, GuardEntry::InvalidProvider);
    }

    /// Replaces or updates a user record in a registered guard (for credential-change tests).
    pub fn upsert_user(&mut self, guard: &str, user: U) {
        if let Some(GuardEntry::Valid { users }) = self.guards.get_mut(guard) {
            users.insert(user.impersonate_id(), user);
        }
    }

    /// Removes a user record from a registered guard (for deleted-impersonator tests).
    pub fn remove_user(&mut self, guard: &str, id: &str) {
        if let Some(GuardEntry::Valid { users }) = self.guards.get_mut(guard) {
            users.remove(id);
        }
    }

    /// Session key storing the logged-in user ID for `guard`.
    #[must_use]
    pub fn login_session_key(guard: &str) -> String {
        format!("login_{guard}")
    }

    /// Session key storing the authenticated user's password hash for `guard`
    /// (matching Laravel's `AuthenticateSession` key `password_hash_<guard>`).
    #[must_use]
    pub fn password_hash_session_key(guard: &str) -> String {
        format!("password_hash_{guard}")
    }

    /// Performs a standard (non-quiet) login on `guard`, recording a [`StandardAuthEvent::Login`].
    ///
    /// # Errors
    ///
    /// Returns an error if the guard or user does not exist, or session regeneration fails.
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
        session.put(
            &Self::login_session_key(guard),
            Value::String(user.impersonate_id()),
        );
        let pw_key = Self::password_hash_session_key(guard);
        match user.auth_password_hash() {
            Some(hash) => session.put(&pw_key, Value::String(hash.to_owned())),
            None => session.forget(&pw_key),
        }
        session.regenerate()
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
        for (name, _) in cookies.request_cookies() {
            if name.starts_with(&format!("remember_{guard}")) {
                cookies.forget_cookie(&name);
            }
        }
        Ok(())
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

/// Simple map-backed [`RouteResolver`] for named routes.
#[derive(Debug, Default, Clone)]
pub struct MapRouteResolver {
    routes: BTreeMap<String, String>,
}

impl MapRouteResolver {
    /// Creates an empty route resolver.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a named route mapping to `url`.
    #[must_use]
    pub fn with_route(mut self, name: impl Into<String>, url: impl Into<String>) -> Self {
        self.routes.insert(name.into(), url.into());
        self
    }
}

impl RouteResolver for MapRouteResolver {
    fn resolve_route(&self, name: &str) -> Option<String> {
        self.routes.get(name).cloned()
    }
}
