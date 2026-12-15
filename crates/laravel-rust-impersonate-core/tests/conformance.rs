//! PHP parity conformance tests for `laravel-rust-impersonate-core`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;

use laravel_rust_impersonate_core::memory::{
    InMemoryAuth, InMemoryCookies, InMemorySession, MapRouteResolver, RecordedEvent, VecEventSink,
};
use laravel_rust_impersonate_core::traits::{AuthGuards, Impersonatable, NoRoutes, SessionStore};
use laravel_rust_impersonate_core::{
    ImpersonateConfig, ImpersonateError, ImpersonateManager, RedirectTarget,
};
use serde_json::Value;

#[derive(Debug, Clone, PartialEq, Eq)]
struct SyntheticUser {
    id: u64,
    name: &'static str,
    table: &'static str,
    password: &'static str,
    remember_token: &'static str,
    is_admin: bool,
    impersonatable: bool,
}

impl Impersonatable for SyntheticUser {
    fn impersonate_id(&self) -> String {
        self.id.to_string()
    }

    fn can_impersonate(&self) -> bool {
        self.is_admin
    }

    fn can_be_impersonated(&self) -> bool {
        self.impersonatable
    }

    fn auth_password_hash(&self) -> Option<&str> {
        Some(self.password)
    }

    fn remember_token(&self) -> Option<&str> {
        Some(self.remember_token)
    }

    fn is_same_user(&self, other: &Self) -> bool {
        self.id == other.id && self.table == other.table
    }
}

#[derive(Debug, Clone)]
struct DefaultPolicyUser {
    id: u64,
}

impl Impersonatable for DefaultPolicyUser {
    fn impersonate_id(&self) -> String {
        self.id.to_string()
    }
}

fn fixture_json(name: &str) -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../conformance/fixtures")
        .join(name);
    let raw = std::fs::read_to_string(&path).expect("fixture file must exist");
    serde_json::from_str(&raw).expect("fixture file must be valid JSON")
}

fn find_case<'a>(doc: &'a Value, id: &str) -> &'a Value {
    doc["cases"]
        .as_array()
        .expect("cases must be an array")
        .iter()
        .find(|c| c["id"].as_str() == Some(id))
        .unwrap_or_else(|| panic!("missing fixture case `{id}`"))
}

fn make_users() -> (
    SyntheticUser,
    SyntheticUser,
    SyntheticUser,
    SyntheticUser,
    SyntheticUser,
) {
    let admin = SyntheticUser {
        id: 1,
        name: "Admin User",
        table: "users",
        password: "hash-admin-v1",
        remember_token: "tok-admin-initial",
        is_admin: true,
        impersonatable: true,
    };
    let member = SyntheticUser {
        id: 2,
        name: "Member User",
        table: "users",
        password: "hash-member-v1",
        remember_token: "tok-member-initial",
        is_admin: false,
        impersonatable: true,
    };
    let protected = SyntheticUser {
        id: 3,
        name: "Protected User",
        table: "users",
        password: "hash-protected-v1",
        remember_token: "tok-protected-initial",
        is_admin: true,
        impersonatable: false,
    };
    let other_admin = SyntheticUser {
        id: 1,
        name: "Other Admin",
        table: "other_users",
        password: "hash-otheradmin-v1",
        remember_token: "tok-otheradmin-initial",
        is_admin: true,
        impersonatable: true,
    };
    let other_member = SyntheticUser {
        id: 10,
        name: "Other Member",
        table: "other_users",
        password: "hash-othermember-v1",
        remember_token: "tok-othermember-initial",
        is_admin: false,
        impersonatable: true,
    };
    (admin, member, protected, other_admin, other_member)
}

fn make_auth() -> InMemoryAuth<SyntheticUser> {
    let (admin, member, protected, other_admin, other_member) = make_users();
    let mut auth = InMemoryAuth::new("web");
    auth.add_guard("web", [admin.clone(), member.clone(), protected.clone()]);
    auth.add_guard("admin", [admin, member, protected]);
    auth.add_guard("otheruser", [other_admin, other_member]);
    auth
}

#[test]
fn config_defaults_match_php_fixtures() {
    let doc = fixture_json("config-defaults.json");
    let cfg = ImpersonateConfig::default();
    let mgr = ImpersonateManager::new();

    for (case_id, actual_cfg, actual_getter) in [
        (
            "config-default-session-key",
            cfg.session_key.as_str(),
            mgr.get_session_key(),
        ),
        (
            "config-default-session-guard",
            cfg.session_guard.as_str(),
            mgr.get_session_guard(),
        ),
        (
            "config-default-session-guard-using",
            cfg.session_guard_using.as_str(),
            mgr.get_session_guard_using(),
        ),
        (
            "config-default-default-impersonator-guard",
            cfg.default_impersonator_guard.as_str(),
            mgr.get_default_session_guard(),
        ),
        (
            "config-default-take-redirect-to",
            cfg.take_redirect_to.as_str(),
            mgr.get_take_redirect_to(&NoRoutes).unwrap().as_str(),
        ),
        (
            "config-default-leave-redirect-to",
            cfg.leave_redirect_to.as_str(),
            mgr.get_leave_redirect_to(&mut InMemorySession::default(), &NoRoutes)
                .unwrap()
                .as_str(),
        ),
    ] {
        let case = find_case(&doc, case_id);
        let expected_default = case["default"].as_str().unwrap();
        let expected_getter = case["getter"].as_str().unwrap();
        assert_eq!(actual_cfg, expected_default, "case `{case_id}` config default");
        assert_eq!(actual_getter, expected_getter, "case `{case_id}` getter");
    }
}

#[test]
fn find_user_by_id_matches_php_fixtures() {
    let doc = fixture_json("manager-flows.json");
    let mgr = ImpersonateManager::new();
    let mut auth = make_auth();
    auth.add_guard_without_provider("noprovider");
    auth.add_guard_with_invalid_provider("badprovider");

    for case_id in [
        "find-user-default-guard",
        "find-user-explicit-guard-web",
        "find-user-explicit-guard-admin",
        "find-user-explicit-guard-otheruser",
    ] {
        let case = find_case(&doc, case_id);
        let id = case["input"]["id"].as_u64().unwrap().to_string();
        let guard = case["input"]["guard"].as_str();
        let user = mgr
            .find_user_by_id(&auth, &id, guard)
            .unwrap_or_else(|e| panic!("case `{case_id}` unexpected error: {e}"));
        assert_eq!(
            user.id,
            case["expected"]["user_id"].as_u64().unwrap(),
            "case `{case_id}`"
        );
        assert_eq!(
            user.name,
            case["expected"]["name"].as_str().unwrap(),
            "case `{case_id}`"
        );
        assert_eq!(
            user.table,
            case["expected"]["table"].as_str().unwrap(),
            "case `{case_id}`"
        );
    }

    let missing_case = find_case(&doc, "find-user-missing-provider");
    let err = mgr.find_user_by_id(&auth, "1", Some("noprovider")).unwrap_err();
    assert_eq!(
        err,
        ImpersonateError::MissingUserProvider {
            guard: "noprovider".to_owned()
        },
        "case `find-user-missing-provider`"
    );
    assert_eq!(
        err.to_string(),
        missing_case["expected"]["message"].as_str().unwrap(),
        "case `find-user-missing-provider` message"
    );

    let invalid_case = find_case(&doc, "find-user-invalid-provider");
    let err = mgr.find_user_by_id(&auth, "1", Some("badprovider")).unwrap_err();
    assert_eq!(
        err,
        ImpersonateError::InvalidUserProvider {
            guard: "badprovider".to_owned()
        },
        "case `find-user-invalid-provider`"
    );
    assert_eq!(
        err.to_string(),
        invalid_case["expected"]["message"].as_str().unwrap(),
        "case `find-user-invalid-provider` message"
    );

    let not_found_case = find_case(&doc, "find-user-not-found");
    let target_id = not_found_case["input"]["id"].as_u64().unwrap().to_string();
    let target_guard = not_found_case["input"]["guard"].as_str().unwrap();
    let res = mgr.find_user_by_id(&auth, &target_id, Some(target_guard));
    assert_eq!(res.is_ok(), not_found_case["expected"]["ok"].as_bool().unwrap());
    assert_eq!(not_found_case["expected"]["error"].as_str(), Some("UserNotFound"));
    assert_eq!(
        res.unwrap_err(),
        ImpersonateError::UserNotFound {
            guard: target_guard.to_owned()
        },
        "case `find-user-not-found`"
    );
}

#[test]
fn initial_and_current_guard_match_php_fixtures() {
    let doc = fixture_json("manager-flows.json");
    let mgr = ImpersonateManager::new();
    let auth = make_auth();
    let session = InMemorySession::default();

    let init = find_case(&doc, "state-initial-not-impersonating");
    assert_eq!(
        mgr.is_impersonating(&session),
        init["expected"]["is_impersonating"].as_bool().unwrap()
    );
    assert_eq!(mgr.get_impersonator_id(&session), None);
    assert_eq!(mgr.get_impersonator(&auth, &session).unwrap(), None);
    assert_eq!(mgr.get_impersonator_guard_name(&session), None);
    assert_eq!(mgr.get_impersonator_guard_using_name(&session), None);
    assert_eq!(mgr.get_current_auth_guard_name(&auth, &session).unwrap(), None);

    for case_id in [
        "current-auth-guard-web",
        "current-auth-guard-admin",
        "current-auth-guard-otheruser",
    ] {
        let case = find_case(&doc, case_id);
        let mut auth = make_auth();
        let mut session = InMemorySession::default();
        let guard = case["input"]["logged_in_guard"].as_str().unwrap();
        let uid = case["input"]["user_id"].as_u64().unwrap().to_string();
        auth.standard_login(guard, &uid, &mut session).unwrap();
        assert_eq!(
            mgr.get_current_auth_guard_name(&auth, &session)
                .unwrap()
                .as_deref(),
            case["expected"]["current_auth_guard"].as_str(),
            "case `{case_id}`"
        );
    }
}

#[test]
fn take_and_leave_same_guard_matches_php_fixtures() {
    let doc = fixture_json("manager-flows.json");
    let case = find_case(&doc, "take-and-leave-same-guard");

    let mgr = ImpersonateManager::new();
    let mut auth = make_auth();
    let mut session = InMemorySession::default();
    let mut cookies = InMemoryCookies::new();
    let mut events = laravel_rust_impersonate_core::memory::VecEventSink::new();

    let admin = auth.standard_login("web", "1", &mut session).unwrap();
    let member = mgr.find_user_by_id(&auth, "2", Some("web")).unwrap();
    auth.clear_standard_events();

    let sid_before = session.session_id();
    mgr.take(
        &admin,
        &member,
        Some("web"),
        &mut auth,
        &mut session,
        &mut cookies,
        &mut events,
    )
    .expect("case `take-and-leave-same-guard` take must succeed");
    let sid_after_take = session.session_id();

    let during = &case["expected"]["during"];
    assert_eq!(
        mgr.is_impersonating(&session),
        during["is_impersonating"].as_bool().unwrap()
    );
    assert_eq!(
        auth.current_user("web", &session).unwrap().unwrap().id,
        during["current_user_id"].as_u64().unwrap()
    );
    assert_eq!(mgr.get_impersonator_id(&session).as_deref(), Some("1"));
    assert_eq!(
        mgr.get_impersonator(&auth, &session).unwrap().unwrap().name,
        during["impersonator_name"].as_str().unwrap()
    );
    assert_eq!(
        mgr.get_impersonator_guard_name(&session).as_deref(),
        during["impersonator_guard"].as_str()
    );
    assert_eq!(
        mgr.get_impersonator_guard_using_name(&session).as_deref(),
        during["impersonator_guard_using"].as_str()
    );
    assert_eq!(
        sid_before != sid_after_take,
        during["session_id_changed_on_take"].as_bool().unwrap()
    );
    assert!(
        auth.standard_events().is_empty(),
        "Login event must not fire on take"
    );
    assert_eq!(events.events().len(), 1);
    match &events.events()[0] {
        RecordedEvent::Take(ev) => {
            assert_eq!(ev.impersonator.id, 1);
            assert_eq!(ev.impersonated.id, 2);
        }
        other => panic!("expected Take event, got {other:?}"),
    }

    events.clear();
    mgr.leave(&mut auth, &mut session, &mut cookies, &mut events)
        .expect("case `take-and-leave-same-guard` leave must succeed");
    let sid_after_leave = session.session_id();

    let after = &case["expected"]["after_leave"];
    assert_eq!(
        mgr.is_impersonating(&session),
        after["is_impersonating"].as_bool().unwrap()
    );
    assert_eq!(
        auth.current_user("web", &session).unwrap().unwrap().id,
        after["current_user_id"].as_u64().unwrap()
    );
    assert_eq!(mgr.get_impersonator_id(&session), None);
    assert_eq!(mgr.get_impersonator_guard_name(&session), None);
    assert_eq!(mgr.get_impersonator_guard_using_name(&session), None);
    assert_eq!(
        sid_after_take != sid_after_leave,
        after["session_id_changed_on_leave"].as_bool().unwrap()
    );
    assert_eq!(
        auth.find_user_by_id("web", "1").unwrap().remember_token(),
        after["admin_remember_token"].as_str()
    );
    assert_eq!(
        auth.find_user_by_id("web", "2").unwrap().remember_token(),
        after["member_remember_token"].as_str()
    );
    assert!(
        auth.standard_events().is_empty(),
        "Logout event must not fire on leave"
    );
    assert_eq!(events.events().len(), 1);
    match &events.events()[0] {
        RecordedEvent::Leave(ev) => {
            assert_eq!(ev.impersonator.id, 1);
            assert_eq!(ev.impersonated.as_ref().unwrap().id, 2);
        }
        other => panic!("expected Leave event, got {other:?}"),
    }
}

#[test]
fn take_and_leave_null_target_guard_matches_php_fixtures() {
    let doc = fixture_json("manager-flows.json");
    let case = find_case(&doc, "take-and-leave-null-target-guard");

    let mgr = ImpersonateManager::new();
    let mut auth = make_auth();
    let mut session = InMemorySession::default();
    let mut cookies = InMemoryCookies::new();
    let mut events = laravel_rust_impersonate_core::memory::VecEventSink::new();

    let admin = auth.standard_login("web", "1", &mut session).unwrap();
    let member = mgr.find_user_by_id(&auth, "2", None).unwrap();

    mgr.take(
        &admin,
        &member,
        None,
        &mut auth,
        &mut session,
        &mut cookies,
        &mut events,
    )
    .unwrap();

    let during = &case["expected"]["during"];
    assert_eq!(
        mgr.is_impersonating(&session),
        during["is_impersonating"].as_bool().unwrap()
    );
    assert_eq!(
        auth.current_user("web", &session).unwrap().unwrap().id,
        during["current_user_id"].as_u64().unwrap()
    );
    assert_eq!(
        mgr.get_impersonator_guard_name(&session).as_deref(),
        during["impersonator_guard"].as_str()
    );
    assert_eq!(
        mgr.get_impersonator_guard_using_name(&session),
        None,
        "case `take-and-leave-null-target-guard`"
    );

    mgr.leave(&mut auth, &mut session, &mut cookies, &mut events)
        .unwrap();
    assert_eq!(
        auth.current_user("web", &session).unwrap().unwrap().id,
        case["expected"]["after_user_id"].as_u64().unwrap()
    );
    assert!(!mgr.is_impersonating(&session));
}

#[test]
fn take_and_leave_cross_guard_and_different_tables_match_php_fixtures() {
    let doc = fixture_json("manager-flows.json");

    // Cross-guard: admin -> web -> leave
    let cross = find_case(&doc, "take-and-leave-cross-guard");
    let mgr = ImpersonateManager::new();
    let mut auth = make_auth();
    let mut session = InMemorySession::default();
    let mut cookies = InMemoryCookies::new();
    let mut events = laravel_rust_impersonate_core::memory::VecEventSink::new();

    let admin = auth.standard_login("admin", "1", &mut session).unwrap();
    let member = mgr.find_user_by_id(&auth, "2", Some("web")).unwrap();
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
    let during = &cross["expected"]["during"];
    assert_eq!(
        auth.current_user("admin", &session).unwrap().is_some(),
        during["admin_guard_checked"].as_bool().unwrap()
    );
    assert_eq!(
        auth.current_user("web", &session).unwrap().is_some(),
        during["web_guard_checked"].as_bool().unwrap()
    );
    assert_eq!(
        mgr.get_impersonator_guard_name(&session).as_deref(),
        during["impersonator_guard"].as_str()
    );
    assert_eq!(
        mgr.get_impersonator_guard_using_name(&session).as_deref(),
        during["impersonator_guard_using"].as_str()
    );
    assert_eq!(
        mgr.get_current_auth_guard_name(&auth, &session)
            .unwrap()
            .as_deref(),
        during["current_auth_guard"].as_str()
    );

    mgr.leave(&mut auth, &mut session, &mut cookies, &mut events)
        .unwrap();
    let after = &cross["expected"]["after_leave"];
    assert_eq!(
        auth.current_user("admin", &session).unwrap().unwrap().id,
        after["admin_user_id"].as_u64().unwrap()
    );
    assert_eq!(
        auth.current_user("web", &session).unwrap().is_some(),
        after["web_guard_checked"].as_bool().unwrap()
    );

    // Different tables/providers: otheruser #1 -> web #2 -> leave
    let diff = find_case(&doc, "take-and-leave-different-tables");
    let mut auth = make_auth();
    let mut session = InMemorySession::default();
    let other_admin = auth.standard_login("otheruser", "1", &mut session).unwrap();
    let member = mgr.find_user_by_id(&auth, "2", Some("web")).unwrap();
    mgr.take(
        &other_admin,
        &member,
        Some("web"),
        &mut auth,
        &mut session,
        &mut cookies,
        &mut events,
    )
    .unwrap();
    let imp = mgr.get_impersonator(&auth, &session).unwrap().unwrap();
    assert_eq!(
        imp.name,
        diff["expected"]["during"]["impersonator_name"].as_str().unwrap()
    );
    assert_eq!(
        imp.table,
        diff["expected"]["during"]["impersonator_table"].as_str().unwrap()
    );
    assert_eq!(
        auth.current_user("web", &session).unwrap().unwrap().table,
        diff["expected"]["during"]["web_user_table"].as_str().unwrap()
    );

    mgr.leave(&mut auth, &mut session, &mut cookies, &mut events)
        .unwrap();
    let restored = auth.current_user("otheruser", &session).unwrap().unwrap();
    assert_eq!(
        restored.table,
        diff["expected"]["after_leave"]["otheruser_table"]
            .as_str()
            .unwrap()
    );
    assert_eq!(
        auth.current_user("web", &session).unwrap().is_some(),
        diff["expected"]["after_leave"]["web_guard_checked"]
            .as_bool()
            .unwrap()
    );
}

#[test]
fn clear_and_login_logout_events_match_php_fixtures() {
    let doc = fixture_json("manager-flows.json");
    let mgr = ImpersonateManager::new();

    // clear()
    let clear_case = find_case(&doc, "clear-removes-session-keys");
    let mut session = InMemorySession::default();
    session.put(mgr.get_session_key(), Value::String("1".to_owned()));
    session.put(mgr.get_session_guard(), Value::String("web".to_owned()));
    session.put(mgr.get_session_guard_using(), Value::String("admin".to_owned()));
    mgr.clear(&mut session);
    assert_eq!(
        session.has(mgr.get_session_key()),
        clear_case["expected"]["has_session_key"].as_bool().unwrap()
    );
    assert_eq!(
        session.has(mgr.get_session_guard()),
        clear_case["expected"]["has_session_guard"].as_bool().unwrap()
    );
    assert_eq!(
        session.has(mgr.get_session_guard_using()),
        clear_case["expected"]["has_session_guard_using"]
            .as_bool()
            .unwrap()
    );

    // Login & Logout listeners clear impersonation
    for case_id in [
        "login-event-clears-impersonation",
        "logout-event-clears-impersonation",
    ] {
        let case = find_case(&doc, case_id);
        let mut auth = make_auth();
        let mut session = InMemorySession::default();
        let mut cookies = InMemoryCookies::new();
        let mut events = laravel_rust_impersonate_core::memory::VecEventSink::new();
        let admin = auth.standard_login("web", "1", &mut session).unwrap();
        let member = mgr.find_user_by_id(&auth, "2", Some("web")).unwrap();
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
        if case_id.starts_with("login") {
            mgr.on_real_login(&mut session).unwrap();
        } else {
            mgr.on_real_logout(&mut session).unwrap();
        }
        assert_eq!(
            mgr.is_impersonating(&session),
            case["expected"]["is_impersonating"].as_bool().unwrap(),
            "case `{case_id}`"
        );
        assert!(!session.has(mgr.get_session_key()));
        assert!(!session.has(mgr.get_session_guard()));
        assert!(!session.has(mgr.get_session_guard_using()));
    }
}

#[test]
fn remember_cookie_preservation_matches_php_fixtures() {
    let doc = fixture_json("manager-flows.json");
    let case = find_case(&doc, "remember-cookie-preserved-across-take-leave");

    let cookie_name = case["input"]["cookie_name"].as_str().unwrap();
    let cookie_value = case["input"]["cookie_value"].as_str().unwrap();

    let mgr = ImpersonateManager::new();
    let mut auth = make_auth();
    let mut session = InMemorySession::default();
    let mut cookies = InMemoryCookies::new()
        .with_request_cookie(cookie_name, cookie_value)
        .with_request_cookie("unrelated_cookie", "keep-me");
    let mut events = laravel_rust_impersonate_core::memory::VecEventSink::new();

    let admin = auth.standard_login("web", "1", &mut session).unwrap();
    let member = mgr.find_user_by_id(&auth, "2", Some("web")).unwrap();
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
        session.get(&mgr.config().remember_cookie_prefix).unwrap(),
        case["expected"]["saved_in_session"]
    );
    assert!(cookies.forgotten_cookies().iter().any(|c| c == cookie_name));
    cookies.clear_queued();

    mgr.leave(&mut auth, &mut session, &mut cookies, &mut events)
        .unwrap();
    assert_eq!(
        cookies.queued_cookies(),
        &[(cookie_name.to_owned(), cookie_value.to_owned())]
    );
    // Rust also cleans up the session key on leave.
    assert!(!session.has(&mgr.config().remember_cookie_prefix));
}

#[test]
fn quiet_login_and_logout_match_php_fixtures() {
    let doc = fixture_json("manager-flows.json");
    let case = find_case(&doc, "quiet-login-and-quiet-logout");
    let mut auth = make_auth();
    let mut session = InMemorySession::default();
    let mut cookies = InMemoryCookies::new();
    let admin = auth.find_user_by_id("web", "1").unwrap();

    let sid0 = session.session_id();
    auth.quiet_login("web", &admin, &mut session).unwrap();
    let sid1 = session.session_id();
    assert_eq!(
        sid0 != sid1,
        case["expected"]["session_id_changed_on_quiet_login"]
            .as_bool()
            .unwrap()
    );
    assert_eq!(
        auth.current_user("web", &session).unwrap().unwrap().id,
        case["expected"]["logged_in_user_id"].as_u64().unwrap()
    );
    auth.quiet_logout("web", &mut session, &mut cookies).unwrap();
    assert_eq!(
        auth.current_user("web", &session).unwrap().is_none(),
        case["expected"]["logged_out_user_is_null"].as_bool().unwrap()
    );
    assert!(auth.standard_events().is_empty());
}

#[test]
fn redirect_resolution_and_custom_config_match_php_fixtures() {
    let doc = fixture_json("manager-flows.json");
    let routes = MapRouteResolver::new()
        .with_route("dashboard", "https://app.example.test/dashboard")
        .with_route("admin.home", "https://app.example.test/admin-home");

    let uri_case = find_case(&doc, "redirect-uri");
    let mgr = ImpersonateManager::with_config(
        ImpersonateConfig::new()
            .with_take_redirect_to("/home")
            .with_leave_redirect_to("/bye"),
    )
    .unwrap();
    assert_eq!(
        mgr.get_take_redirect_to(&routes).unwrap(),
        RedirectTarget::Location(uri_case["expected"]["take"].as_str().unwrap().to_owned())
    );
    assert_eq!(
        mgr.get_leave_redirect_to(&mut InMemorySession::default(), &routes)
            .unwrap(),
        RedirectTarget::Location(uri_case["expected"]["leave"].as_str().unwrap().to_owned())
    );

    let back_case = find_case(&doc, "redirect-back-keyword");
    let mgr = ImpersonateManager::with_config(
        ImpersonateConfig::new()
            .with_take_redirect_to("back")
            .with_leave_redirect_to("back"),
    )
    .unwrap();
    assert_eq!(
        mgr.get_take_redirect_to(&routes).unwrap().as_str(),
        back_case["expected"]["take"].as_str().unwrap()
    );
    assert_eq!(
        mgr.get_leave_redirect_to(&mut InMemorySession::default(), &routes)
            .unwrap()
            .as_str(),
        back_case["expected"]["leave"].as_str().unwrap()
    );

    let named_case = find_case(&doc, "redirect-named-route");
    let mgr = ImpersonateManager::with_config(
        ImpersonateConfig::new()
            .with_take_redirect_to("dashboard")
            .with_leave_redirect_to("admin.home"),
    )
    .unwrap();
    assert_eq!(
        mgr.get_take_redirect_to(&routes).unwrap().as_str(),
        named_case["expected"]["take"].as_str().unwrap()
    );
    assert_eq!(
        mgr.get_leave_redirect_to(&mut InMemorySession::default(), &routes)
            .unwrap()
            .as_str(),
        named_case["expected"]["leave"].as_str().unwrap()
    );

    let ov_case = find_case(&doc, "redirect-leave-session-override");
    let mgr = ImpersonateManager::with_config(ImpersonateConfig::new().with_leave_redirect_to("/fallback"))
        .unwrap();
    let mut session = InMemorySession::default();
    session.put(
        "laravel-impersonate:leave_redirect_to",
        Value::String("admin.home".to_owned()),
    );
    assert_eq!(
        mgr.get_leave_redirect_to(&mut session, &routes).unwrap().as_str(),
        ov_case["expected"]["first_read"].as_str().unwrap()
    );
    assert_eq!(
        mgr.get_leave_redirect_to(&mut session, &routes).unwrap().as_str(),
        ov_case["expected"]["second_read_after_forget"].as_str().unwrap()
    );
    assert_eq!(
        session.has("laravel-impersonate:leave_redirect_to"),
        ov_case["expected"]["session_key_remains"].as_bool().unwrap()
    );

    // Custom session keys config
    let custom_case = find_case(&doc, "custom-session-keys-config");
    let mgr = ImpersonateManager::with_config(
        ImpersonateConfig::new()
            .with_session_key("custom_by")
            .with_session_guard("custom_guard")
            .with_session_guard_using("custom_guard_using")
            .with_default_impersonator_guard("admin"),
    )
    .unwrap();
    let mut auth = make_auth();
    let mut session = InMemorySession::default();
    let mut cookies = InMemoryCookies::new();
    let mut events = laravel_rust_impersonate_core::memory::VecEventSink::new();
    let admin = auth.standard_login("admin", "1", &mut session).unwrap();
    let member = mgr.find_user_by_id(&auth, "2", Some("web")).unwrap();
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
        mgr.get_session_key(),
        custom_case["expected"]["session_key"].as_str().unwrap()
    );
    assert_eq!(
        mgr.get_default_session_guard(),
        custom_case["expected"]["default_session_guard"].as_str().unwrap()
    );
    assert_eq!(session.get("custom_by").unwrap(), Value::String("1".to_owned()));
    assert_eq!(
        session.get("custom_guard").unwrap(),
        Value::String("admin".to_owned())
    );
    assert_eq!(
        session.get("custom_guard_using").unwrap(),
        Value::String("web".to_owned())
    );
}

#[test]
fn model_trait_and_helpers_match_php_fixtures() {
    let doc = fixture_json("model-and-helpers.json");
    let mgr = ImpersonateManager::new();

    let defaults = find_case(&doc, "trait-defaults-allow-both");
    let plain = DefaultPolicyUser { id: 50 };
    assert_eq!(
        plain.can_impersonate(),
        defaults["expected"]["can_impersonate"].as_bool().unwrap()
    );
    assert_eq!(
        plain.can_be_impersonated(),
        defaults["expected"]["can_be_impersonated"].as_bool().unwrap()
    );

    let (admin, member, protected, _, _) = make_users();

    // Guest helpers
    let guest = find_case(&doc, "helpers-guest");
    let auth = make_auth();
    let session = InMemorySession::default();
    assert_eq!(
        mgr.can_impersonate(&auth, &session, None).unwrap(),
        guest["expected"]["can_impersonate"].as_bool().unwrap()
    );
    assert_eq!(
        mgr.can_be_impersonated(&auth, &session, &member, None).unwrap(),
        guest["expected"]["can_be_impersonated"].as_bool().unwrap()
    );
    assert_eq!(
        mgr.is_impersonating_guard(&auth, &session, None).unwrap(),
        guest["expected"]["is_impersonating"].as_bool().unwrap()
    );

    // Authenticated admin helpers
    let auth_admin = find_case(&doc, "helpers-authenticated-admin");
    let mut auth = make_auth();
    let mut session = InMemorySession::default();
    auth.standard_login("web", "1", &mut session).unwrap();
    assert_eq!(
        mgr.can_impersonate(&auth, &session, None).unwrap(),
        auth_admin["expected"]["can_impersonate"].as_bool().unwrap()
    );
    assert_eq!(
        mgr.can_impersonate(&auth, &session, Some("web")).unwrap(),
        auth_admin["expected"]["can_impersonate_web"].as_bool().unwrap()
    );
    assert_eq!(
        mgr.can_impersonate(&auth, &session, Some("admin")).unwrap(),
        auth_admin["expected"]["can_impersonate_admin_guard"]
            .as_bool()
            .unwrap()
    );
    assert_eq!(
        mgr.can_be_impersonated(&auth, &session, &admin, None).unwrap(),
        auth_admin["expected"]["can_be_impersonated_self"]
            .as_bool()
            .unwrap()
    );
    assert_eq!(
        mgr.can_be_impersonated(&auth, &session, &member, None).unwrap(),
        auth_admin["expected"]["can_be_impersonated_member"]
            .as_bool()
            .unwrap()
    );
    assert_eq!(
        mgr.can_be_impersonated(&auth, &session, &protected, None)
            .unwrap(),
        auth_admin["expected"]["can_be_impersonated_protected"]
            .as_bool()
            .unwrap()
    );

    // Authenticated member helpers
    let auth_member = find_case(&doc, "helpers-authenticated-member");
    let mut auth = make_auth();
    let mut session = InMemorySession::default();
    auth.standard_login("web", "2", &mut session).unwrap();
    assert_eq!(
        mgr.can_impersonate(&auth, &session, None).unwrap(),
        auth_member["expected"]["can_impersonate"].as_bool().unwrap()
    );
    assert_eq!(
        mgr.can_be_impersonated(&auth, &session, &admin, None).unwrap(),
        auth_member["expected"]["can_be_impersonated_admin"]
            .as_bool()
            .unwrap()
    );

    // While impersonating helpers
    let while_imp = find_case(&doc, "helpers-while-impersonating");
    let mut auth = make_auth();
    let mut session = InMemorySession::default();
    let mut cookies = InMemoryCookies::new();
    let mut events = laravel_rust_impersonate_core::memory::VecEventSink::new();
    let a = auth.standard_login("web", "1", &mut session).unwrap();
    let m = mgr.find_user_by_id(&auth, "2", Some("web")).unwrap();
    mgr.take(
        &a,
        &m,
        Some("web"),
        &mut auth,
        &mut session,
        &mut cookies,
        &mut events,
    )
    .unwrap();
    assert_eq!(
        mgr.can_impersonate(&auth, &session, None).unwrap(),
        while_imp["expected"]["can_impersonate"].as_bool().unwrap()
    );
    assert_eq!(
        mgr.can_be_impersonated(&auth, &session, &m, None).unwrap(),
        while_imp["expected"]["can_be_impersonated_member"]
            .as_bool()
            .unwrap()
    );
    assert_eq!(
        mgr.is_impersonating_guard(&auth, &session, None).unwrap(),
        while_imp["expected"]["is_impersonating"].as_bool().unwrap()
    );
    assert_eq!(
        mgr.is_impersonating_guard(&auth, &session, Some("web")).unwrap(),
        while_imp["expected"]["is_impersonating_web"].as_bool().unwrap()
    );
    assert_eq!(
        mgr.is_impersonating_guard(&auth, &session, Some("admin"))
            .unwrap(),
        while_imp["expected"]["is_impersonating_admin_guard"]
            .as_bool()
            .unwrap()
    );

    // ProtectFromImpersonation decision matches middleware fixtures
    let http_doc = fixture_json("controller-and-middleware.json");
    let allow_case = find_case(&http_doc, "middleware-protect-allows-when-not-impersonating");
    let block_case = find_case(&http_doc, "middleware-protect-blocks-when-impersonating");
    assert_eq!(
        mgr.allow_protected_access(&InMemorySession::default()),
        allow_case["expected"]["next_called"].as_bool().unwrap()
    );
    assert_eq!(
        mgr.allow_protected_access(&session),
        block_case["expected"]["next_called"].as_bool().unwrap()
    );
}

#[test]
fn model_trait_lifecycle_matches_php_fixtures() {
    let doc = fixture_json("model-and-helpers.json");
    let case = find_case(&doc, "trait-lifecycle-and-hooks");
    let exp = &case["expected"];

    let mgr = ImpersonateManager::new();
    let mut auth = make_auth();
    let mut session = InMemorySession::default();
    let mut cookies = InMemoryCookies::new();
    let mut events = VecEventSink::new();

    let admin = auth.standard_login("web", "1", &mut session).unwrap();
    let member = auth.find_user_by_id("web", "2").unwrap();
    let protected = auth.find_user_by_id("web", "3").unwrap();

    assert_eq!(
        admin.can_impersonate(),
        exp["admin_can_impersonate"].as_bool().unwrap()
    );
    assert_eq!(
        member.can_impersonate(),
        exp["member_can_impersonate"].as_bool().unwrap()
    );
    assert_eq!(
        member.can_be_impersonated(),
        exp["member_can_be_impersonated"].as_bool().unwrap()
    );
    assert_eq!(
        protected.can_be_impersonated(),
        exp["protected_can_be_impersonated"].as_bool().unwrap()
    );
    assert_eq!(
        admin.is_impersonated(&mgr, &session),
        exp["before_is_impersonated"].as_bool().unwrap()
    );
    assert!(exp["leave_when_not_impersonated"].is_null());
    assert_eq!(
        admin
            .leave_impersonation(&mgr, &mut auth, &mut session, &mut cookies, &mut events)
            .unwrap(),
        None
    );

    let imp_res = admin.impersonate(
        &member,
        None,
        &mgr,
        &mut auth,
        &mut session,
        &mut cookies,
        &mut events,
    );
    assert_eq!(imp_res.is_ok(), exp["impersonate_ok"].as_bool().unwrap());
    assert_eq!(
        member.is_impersonated(&mgr, &session),
        exp["during_is_impersonated"].as_bool().unwrap()
    );

    let leave_res = member.leave_impersonation(&mgr, &mut auth, &mut session, &mut cookies, &mut events);
    assert_eq!(leave_res.unwrap().is_some(), exp["leave_ok"].as_bool().unwrap());
    assert_eq!(
        admin.is_impersonated(&mgr, &session),
        exp["after_is_impersonated"].as_bool().unwrap()
    );
}
