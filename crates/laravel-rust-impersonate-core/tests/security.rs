//! Security regression tests for `laravel-rust-impersonate-core`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use laravel_rust_impersonate_core::memory::{
    InMemoryAuth, InMemoryCookies, InMemorySession, MapRouteResolver, VecEventSink,
};
use laravel_rust_impersonate_core::traits::{
    AuthGuards, CookieStore, Impersonatable, NoRoutes, SessionStore,
};
use laravel_rust_impersonate_core::{
    ImpersonateConfig, ImpersonateError, ImpersonateManager, find_remember_cookie, parse_cookie_header,
    parse_redirect_target,
};
use serde_json::Value;

#[derive(Debug, Clone, PartialEq, Eq)]
struct TestUser {
    id: u64,
    password: String,
    can_imp: bool,
    can_be_imp: bool,
}

impl Impersonatable for TestUser {
    fn impersonate_id(&self) -> String {
        self.id.to_string()
    }

    fn can_impersonate(&self) -> bool {
        self.can_imp
    }

    fn can_be_impersonated(&self) -> bool {
        self.can_be_imp
    }

    fn auth_password_hash(&self) -> Option<&str> {
        Some(&self.password)
    }
}

fn setup() -> (
    ImpersonateManager,
    InMemoryAuth<TestUser>,
    InMemorySession,
    InMemoryCookies,
    VecEventSink<TestUser>,
) {
    let admin = TestUser {
        id: 1,
        password: "hash-admin-v1".to_owned(),
        can_imp: true,
        can_be_imp: true,
    };
    let member = TestUser {
        id: 2,
        password: "hash-member-v1".to_owned(),
        can_imp: false,
        can_be_imp: true,
    };
    let protected = TestUser {
        id: 3,
        password: "hash-protected-v1".to_owned(),
        can_imp: true,
        can_be_imp: false,
    };
    let other_admin = TestUser {
        id: 1,
        password: "hash-otheradmin-v1".to_owned(),
        can_imp: true,
        can_be_imp: true,
    };

    let mut auth = InMemoryAuth::new("web");
    auth.add_guard("web", [admin, member, protected]);
    auth.add_guard("otheruser", [other_admin]);

    (
        ImpersonateManager::new(),
        auth,
        InMemorySession::new("initial-sid"),
        InMemoryCookies::new(),
        VecEventSink::new(),
    )
}

#[test]
fn take_enforces_both_policy_hooks_directly() {
    let (mgr, mut auth, mut session, mut cookies, mut events) = setup();

    // Non-impersonator refused
    let member = auth.standard_login("web", "2", &mut session).unwrap();
    let admin = auth.find_user_by_id("web", "1").unwrap();
    let err = mgr
        .take(
            &member,
            &admin,
            Some("web"),
            &mut auth,
            &mut session,
            &mut cookies,
            &mut events,
        )
        .unwrap_err();
    assert_eq!(err, ImpersonateError::CannotImpersonate);
    assert_eq!(err.http_status(), 403);
    assert!(!mgr.is_impersonating(&session));
    assert!(events.events().is_empty());

    // Un-impersonatable target refused
    let mut session = InMemorySession::new("sid-2");
    let admin = auth.standard_login("web", "1", &mut session).unwrap();
    let protected = auth.find_user_by_id("web", "3").unwrap();
    let err = mgr
        .take(
            &admin,
            &protected,
            Some("web"),
            &mut auth,
            &mut session,
            &mut cookies,
            &mut events,
        )
        .unwrap_err();
    assert_eq!(err, ImpersonateError::CannotBeImpersonated);
    assert_eq!(err.http_status(), 403);
    assert!(!mgr.is_impersonating(&session));
    assert_eq!(auth.current_user("web", &session).unwrap().unwrap().id, 1);
    assert!(events.events().is_empty());
}

#[test]
fn take_refuses_self_impersonation_on_same_guard_but_allows_distinct_guard() {
    let (mgr, mut auth, mut session, mut cookies, mut events) = setup();
    let admin = auth.standard_login("web", "1", &mut session).unwrap();
    let err = mgr
        .take(
            &admin,
            &admin,
            Some("web"),
            &mut auth,
            &mut session,
            &mut cookies,
            &mut events,
        )
        .unwrap_err();
    assert_eq!(err, ImpersonateError::SelfImpersonation);
    assert_eq!(err.http_status(), 403);
    assert!(!mgr.is_impersonating(&session));

    // Same ID (1) on different guard (otheruser -> web) succeeds when policies allow.
    let mut session = InMemorySession::new("sid-other");
    let other_admin = auth.standard_login("otheruser", "1", &mut session).unwrap();
    let web_admin = auth.find_user_by_id("web", "1").unwrap();
    mgr.take(
        &other_admin,
        &web_admin,
        Some("web"),
        &mut auth,
        &mut session,
        &mut cookies,
        &mut events,
    )
    .unwrap();
    assert!(mgr.is_impersonating(&session));
    assert_eq!(
        mgr.get_impersonator_guard_name(&session).as_deref(),
        Some("otheruser")
    );
    assert_eq!(
        mgr.get_impersonator_guard_using_name(&session).as_deref(),
        Some("web")
    );
}

#[test]
fn take_refuses_nested_impersonation() {
    let (mgr, mut auth, mut session, mut cookies, mut events) = setup();
    // Make user 2 also able to impersonate to prove nesting is refused even if target has can_impersonate=true
    auth.upsert_user(
        "web",
        TestUser {
            id: 2,
            password: "hash-member-v1".to_owned(),
            can_imp: true,
            can_be_imp: true,
        },
    );
    let admin = auth.standard_login("web", "1", &mut session).unwrap();
    let second_admin = auth.find_user_by_id("web", "2").unwrap();
    mgr.take(
        &admin,
        &second_admin,
        Some("web"),
        &mut auth,
        &mut session,
        &mut cookies,
        &mut events,
    )
    .unwrap();

    let err = mgr
        .take(
            &second_admin,
            &admin,
            Some("web"),
            &mut auth,
            &mut session,
            &mut cookies,
            &mut events,
        )
        .unwrap_err();
    assert_eq!(err, ImpersonateError::AlreadyImpersonating);
    assert_eq!(err.http_status(), 403);
    assert_eq!(mgr.get_impersonator_id(&session).as_deref(), Some("1"));
}

#[test]
fn take_refuses_unauthenticated_and_actor_mismatch() {
    let (mgr, mut auth, mut session, mut cookies, mut events) = setup();
    let admin = auth.find_user_by_id("web", "1").unwrap();
    let member = auth.find_user_by_id("web", "2").unwrap();

    // Unauthenticated
    let err = mgr
        .take(
            &admin,
            &member,
            Some("web"),
            &mut auth,
            &mut session,
            &mut cookies,
            &mut events,
        )
        .unwrap_err();
    assert_eq!(err, ImpersonateError::Unauthenticated);
    assert_eq!(err.http_status(), 401);

    // Logged in as member #2, trying to pass admin #1 as `from`
    auth.standard_login("web", "2", &mut session).unwrap();
    let err = mgr
        .take(
            &admin,
            &member,
            Some("web"),
            &mut auth,
            &mut session,
            &mut cookies,
            &mut events,
        )
        .unwrap_err();
    assert_eq!(err, ImpersonateError::ActorMismatch);
    assert_eq!(err.http_status(), 403);
}

#[test]
fn password_hash_session_key_updated_on_take_and_restored_on_leave() {
    let (mgr, mut auth, mut session, mut cookies, mut events) = setup();
    let admin = auth.standard_login("web", "1", &mut session).unwrap();
    let member = auth.find_user_by_id("web", "2").unwrap();
    assert_eq!(
        session.get("password_hash_web"),
        Some(Value::String("hash-admin-v1".to_owned()))
    );

    mgr.take(
        &admin,
        &member,
        Some("web"),
        &mut auth,
        &mut session,
        &mut cookies,
        &mut events,
    )
    .unwrap();
    assert_eq!(
        session.get("password_hash_web"),
        Some(Value::String("hash-member-v1".to_owned()))
    );

    mgr.leave(&mut auth, &mut session, &mut cookies, &mut events)
        .unwrap();
    assert_eq!(
        session.get("password_hash_web"),
        Some(Value::String("hash-admin-v1".to_owned()))
    );
}

#[test]
fn leave_cannot_escalate_when_not_impersonating_or_session_tampered() {
    let (mgr, mut auth, mut session, mut cookies, mut events) = setup();
    auth.standard_login("web", "2", &mut session).unwrap();

    // 1. Not impersonating
    let err = mgr
        .leave(&mut auth, &mut session, &mut cookies, &mut events)
        .unwrap_err();
    assert_eq!(err, ImpersonateError::NotImpersonating);
    assert_eq!(err.http_status(), 403);

    // 2. Forged impersonated_by without credential binding -> fails closed and logs out
    session.put(mgr.get_session_key(), Value::String("1".to_owned()));
    session.put(mgr.get_session_guard(), Value::String("web".to_owned()));
    let sid_before = session.session_id();
    let err = mgr
        .leave(&mut auth, &mut session, &mut cookies, &mut events)
        .unwrap_err();
    assert!(matches!(err, ImpersonateError::InvalidSessionState { .. }));
    assert!(!mgr.is_impersonating(&session));
    assert!(auth.current_user("web", &session).unwrap().is_none());
    assert_ne!(session.session_id(), sid_before);

    // 3. Valid take followed by tampering impersonated_by to another user (id 3)
    let mut session = InMemorySession::new("sid-tamper");
    let admin = auth.standard_login("web", "1", &mut session).unwrap();
    let member = auth.find_user_by_id("web", "2").unwrap();
    mgr.take(
        &admin,
        &member,
        Some("web"),
        &mut auth,
        &mut session,
        &mut cookies,
        &mut events,
    )
    .unwrap();
    session.put(mgr.get_session_key(), Value::String("3".to_owned()));
    let err = mgr
        .leave(&mut auth, &mut session, &mut cookies, &mut events)
        .unwrap_err();
    assert_eq!(err, ImpersonateError::ImpersonatorCredentialChanged);
    assert!(!mgr.is_impersonating(&session));
    assert!(auth.current_user("web", &session).unwrap().is_none());
}

#[test]
fn leave_fails_closed_when_impersonator_password_changed_or_deleted() {
    // Password changed during impersonation
    let (mgr, mut auth, mut session, mut cookies, mut events) = setup();
    let admin = auth.standard_login("web", "1", &mut session).unwrap();
    let member = auth.find_user_by_id("web", "2").unwrap();
    mgr.take(
        &admin,
        &member,
        Some("web"),
        &mut auth,
        &mut session,
        &mut cookies,
        &mut events,
    )
    .unwrap();
    auth.upsert_user(
        "web",
        TestUser {
            id: 1,
            password: "hash-admin-v2-rotated".to_owned(),
            can_imp: true,
            can_be_imp: true,
        },
    );
    let sid_before = session.session_id();
    let err = mgr
        .leave(&mut auth, &mut session, &mut cookies, &mut events)
        .unwrap_err();
    assert_eq!(err, ImpersonateError::ImpersonatorCredentialChanged);
    assert!(!mgr.is_impersonating(&session));
    assert!(auth.current_user("web", &session).unwrap().is_none());
    assert_ne!(session.session_id(), sid_before);

    // Impersonator deleted during impersonation
    let (mgr, mut auth, mut session, mut cookies, mut events) = setup();
    let admin = auth.standard_login("web", "1", &mut session).unwrap();
    let member = auth.find_user_by_id("web", "2").unwrap();
    mgr.take(
        &admin,
        &member,
        Some("web"),
        &mut auth,
        &mut session,
        &mut cookies,
        &mut events,
    )
    .unwrap();
    auth.remove_user("web", "1");
    let err = mgr
        .leave(&mut auth, &mut session, &mut cookies, &mut events)
        .unwrap_err();
    assert_eq!(
        err,
        ImpersonateError::UserNotFound {
            guard: "web".to_owned()
        }
    );
    assert!(!mgr.is_impersonating(&session));
    assert!(auth.current_user("web", &session).unwrap().is_none());
}

struct NonRegeneratingAuth(InMemoryAuth<TestUser>);

impl AuthGuards<TestUser> for NonRegeneratingAuth {
    fn guard_names(&self) -> Vec<String> {
        self.0.guard_names()
    }
    fn default_guard(&self) -> &str {
        self.0.default_guard()
    }
    fn validate_guard_provider(&self, guard: &str) -> Result<(), ImpersonateError> {
        self.0.validate_guard_provider(guard)
    }
    fn current_user(
        &self,
        guard: &str,
        session: &dyn SessionStore,
    ) -> Result<Option<TestUser>, ImpersonateError> {
        self.0.current_user(guard, session)
    }
    fn find_user_by_id(&self, guard: &str, id: &str) -> Result<TestUser, ImpersonateError> {
        self.0.find_user_by_id(guard, id)
    }
    fn quiet_login(
        &mut self,
        guard: &str,
        user: &TestUser,
        session: &mut dyn SessionStore,
    ) -> Result<(), ImpersonateError> {
        // Deliberately omit session.regenerate() to prove ImpersonateManager enforces rotation.
        session.put(
            &InMemoryAuth::<TestUser>::login_session_key(guard),
            Value::String(user.impersonate_id()),
        );
        Ok(())
    }
    fn quiet_logout(
        &mut self,
        guard: &str,
        session: &mut dyn SessionStore,
        cookies: &mut dyn CookieStore,
    ) -> Result<(), ImpersonateError> {
        self.0.quiet_logout(guard, session, cookies)
    }
}

#[test]
fn manager_guarantees_session_regeneration_even_if_guard_omits_it() {
    let (mgr, mut base_auth, mut session, mut cookies, mut events) = setup();
    let admin = base_auth.standard_login("web", "1", &mut session).unwrap();
    let member = base_auth.find_user_by_id("web", "2").unwrap();
    let mut auth = NonRegeneratingAuth(base_auth);

    let sid0 = session.session_id();
    mgr.take(
        &admin,
        &member,
        Some("web"),
        &mut auth,
        &mut session,
        &mut cookies,
        &mut events,
    )
    .unwrap();
    let sid1 = session.session_id();
    assert_ne!(sid0, sid1, "session ID must rotate on take");

    mgr.leave(&mut auth, &mut session, &mut cookies, &mut events)
        .unwrap();
    let sid2 = session.session_id();
    assert_ne!(sid1, sid2, "session ID must rotate on leave");
}

#[test]
fn redirect_parser_rejects_open_redirects_and_crlf() {
    let routes = MapRouteResolver::new().with_route("evil", "javascript:alert(1)");
    for bad in [
        "",
        "//evil.example/phish",
        "/\\evil.example",
        "https://evil.example/steal",
        "javascript:alert(1)",
        "/ok\r\nSet-Cookie: pwn=1",
        "/ok\nLocation: //evil.example",
        "/path with space",
        "evil",
    ] {
        assert!(
            parse_redirect_target(bad, &routes).is_err(),
            "unsafe redirect `{bad:?}` must be rejected"
        );
    }

    assert!(parse_redirect_target("/", &NoRoutes).is_ok());
    assert!(parse_redirect_target("/dashboard?tab=users#top", &NoRoutes).is_ok());
    assert!(parse_redirect_target("back", &NoRoutes).is_ok());
}

#[test]
fn cookie_parser_and_config_validation_reject_malformed_inputs() {
    let parsed =
        parse_cookie_header("bad name=1; remember_web_abc=valid-token; evil=val\r\nX-Inject: 1; empty=");
    assert_eq!(
        parsed,
        vec![("remember_web_abc".to_owned(), "valid-token".to_owned())]
    );
    let rec = find_remember_cookie(&parsed, "remember_web").unwrap();
    assert_eq!(rec.name, "remember_web_abc");
    assert_eq!(rec.value, "valid-token");

    assert!(ImpersonateConfig::new().with_session_key("").validate().is_err());
    assert!(
        ImpersonateConfig::new()
            .with_session_key("same")
            .with_session_guard("same")
            .validate()
            .is_err()
    );
    assert!(
        ImpersonateConfig::new()
            .with_session_key("bad\nkey")
            .validate()
            .is_err()
    );
}

#[test]
fn take_authorizes_using_guard_and_provider_records_not_caller_structs() {
    let (mgr, mut auth, mut session, mut cookies, mut events) = setup();

    // Logged in as member #2 (can_impersonate=false in provider), caller passes a forged struct with can_imp=true.
    auth.standard_login("web", "2", &mut session).unwrap();
    let forged_actor = TestUser {
        id: 2,
        password: "forged".to_owned(),
        can_imp: true,
        can_be_imp: true,
    };
    let admin = auth.find_user_by_id("web", "1").unwrap();
    let err = mgr
        .take(
            &forged_actor,
            &admin,
            Some("web"),
            &mut auth,
            &mut session,
            &mut cookies,
            &mut events,
        )
        .unwrap_err();
    assert_eq!(err, ImpersonateError::CannotImpersonate);

    // Logged in as admin #1, targeting protected #3 (can_be_imp=false in provider) via forged struct with can_be_imp=true.
    let mut session = InMemorySession::new("sid-forged-target");
    let admin = auth.standard_login("web", "1", &mut session).unwrap();
    let forged_target = TestUser {
        id: 3,
        password: "forged".to_owned(),
        can_imp: true,
        can_be_imp: true,
    };
    let err = mgr
        .take(
            &admin,
            &forged_target,
            Some("web"),
            &mut auth,
            &mut session,
            &mut cookies,
            &mut events,
        )
        .unwrap_err();
    assert_eq!(err, ImpersonateError::CannotBeImpersonated);
    assert!(!mgr.is_impersonating(&session));
}

#[test]
fn out_of_band_login_cannot_inherit_leave_restoration_authority() {
    let (mgr, mut auth, mut session, mut cookies, mut events) = setup();
    let admin = auth.standard_login("web", "1", &mut session).unwrap();
    let member = auth.find_user_by_id("web", "2").unwrap();
    mgr.take(
        &admin,
        &member,
        Some("web"),
        &mut auth,
        &mut session,
        &mut cookies,
        &mut events,
    )
    .unwrap();

    // Simulate an out-of-band login switching the active user to user #3 without clearing impersonation keys.
    auth.standard_login("web", "3", &mut session).unwrap();

    let err = mgr
        .leave(&mut auth, &mut session, &mut cookies, &mut events)
        .unwrap_err();
    assert_eq!(err, ImpersonateError::ImpersonatorCredentialChanged);
    assert!(!mgr.has_any_impersonation_state(&session));
    assert!(auth.current_user("web", &session).unwrap().is_none());
}

#[test]
fn partial_or_null_impersonation_session_state_fails_closed() {
    let (mgr, mut auth, mut session, mut cookies, mut events) = setup();
    let admin = auth.standard_login("web", "1", &mut session).unwrap();
    let member = auth.find_user_by_id("web", "2").unwrap();

    // Null marker left in session_guard_using or orphaned binding/remember key.
    session.put(mgr.get_session_guard_using(), Value::Null);
    assert!(mgr.has_any_impersonation_state(&session));
    assert!(!mgr.allow_protected_access(&session));

    let take_err = mgr
        .take(
            &admin,
            &member,
            Some("web"),
            &mut auth,
            &mut session,
            &mut cookies,
            &mut events,
        )
        .unwrap_err();
    assert!(matches!(take_err, ImpersonateError::InvalidSessionState { .. }));

    let leave_err = mgr
        .leave(&mut auth, &mut session, &mut cookies, &mut events)
        .unwrap_err();
    assert!(matches!(leave_err, ImpersonateError::InvalidSessionState { .. }));
    assert!(!mgr.has_any_impersonation_state(&session));
    assert!(auth.current_user("web", &session).unwrap().is_none());
}
