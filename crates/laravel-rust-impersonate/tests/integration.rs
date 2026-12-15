//! End-to-end Laravel for Rust 0.3 integration, conformance, and security tests.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};

use laravel::Application;
use laravel::auth::{Auth, Authenticatable, RememberToken, UserProvider};
use laravel::config::Env;
use laravel::event::Event;
use laravel::hash::PasswordHash;
use laravel::http::{Request, Response};
use laravel::routing::{Params, Router};
use laravel::session::Session;
use laravel::testing::{TestResponse, prelude::*};
use laravel_rust_impersonate::{
    Impersonatable, ImpersonateConfig, ImpersonateRouterExt, ImpersonateServiceProvider, LeaveImpersonation,
    NamedRouteTable, ProtectFromImpersonation, TakeImpersonation, can_be_impersonated, can_impersonate,
    is_impersonating, is_impersonating_user, on_real_login, on_real_logout,
};
use serde_json::Value;

#[derive(Clone, Debug)]
struct TestUser {
    id: u64,
    email: String,
    password: Option<PasswordHash>,
    remember_token: Option<RememberToken>,
    is_admin: bool,
    allow_impersonation: bool,
}

impl Authenticatable for TestUser {
    type Id = u64;

    fn auth_id(&self) -> u64 {
        self.id
    }

    fn auth_password(&self) -> Option<&PasswordHash> {
        self.password.as_ref()
    }

    fn remember_token(&self) -> Option<&str> {
        self.remember_token.as_ref().map(RememberToken::as_str)
    }
}

impl Impersonatable for TestUser {
    fn impersonate_id(&self) -> String {
        self.id.to_string()
    }

    fn can_impersonate(&self) -> bool {
        self.is_admin
    }

    fn can_be_impersonated(&self) -> bool {
        self.allow_impersonation
    }
}

#[derive(Clone, Default)]
struct TestUsers {
    users: Arc<RwLock<HashMap<u64, TestUser>>>,
    remember_updates: Arc<Mutex<Vec<(u64, String)>>>,
}

impl TestUsers {
    fn seeded() -> Self {
        let mut map = HashMap::new();
        map.insert(
            1,
            TestUser {
                id: 1,
                email: "admin@example.test".to_owned(),
                password: Some(PasswordHash::from("synthetic-hash-admin-v1")),
                remember_token: Some(RememberToken::from("tok-admin-initial".to_owned())),
                is_admin: true,
                allow_impersonation: true,
            },
        );
        map.insert(
            2,
            TestUser {
                id: 2,
                email: "member@example.test".to_owned(),
                password: Some(PasswordHash::from("synthetic-hash-member-v1")),
                remember_token: Some(RememberToken::from("tok-member-initial".to_owned())),
                is_admin: false,
                allow_impersonation: true,
            },
        );
        map.insert(
            3,
            TestUser {
                id: 3,
                email: "protected@example.test".to_owned(),
                password: Some(PasswordHash::from("synthetic-hash-protected-v1")),
                remember_token: Some(RememberToken::from("tok-protected-initial".to_owned())),
                is_admin: true,
                allow_impersonation: false,
            },
        );
        Self {
            users: Arc::new(RwLock::new(map)),
            remember_updates: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn set_password(&self, id: u64, hash: PasswordHash) {
        if let Some(u) = self.users.write().unwrap().get_mut(&id) {
            u.password = Some(hash);
        }
    }

    fn remove_user(&self, id: u64) {
        self.users.write().unwrap().remove(&id);
    }

    fn remember_update_count(&self) -> usize {
        self.remember_updates.lock().unwrap().len()
    }
}

impl UserProvider for TestUsers {
    type User = TestUser;

    async fn find(&self, id: &u64) -> laravel::Result<Option<TestUser>> {
        Ok(self.users.read().unwrap().get(id).cloned())
    }

    async fn find_for_login(&self, email: &str) -> laravel::Result<Option<TestUser>> {
        Ok(self
            .users
            .read()
            .unwrap()
            .values()
            .find(|u| u.email == email)
            .cloned())
    }

    async fn update_password(&self, user: &TestUser, password: &PasswordHash) -> laravel::Result<()> {
        if let Some(u) = self.users.write().unwrap().get_mut(&user.id) {
            u.password = Some(password.clone());
        }
        Ok(())
    }

    async fn update_remember_token(&self, user: &TestUser, token: &str) -> laravel::Result<()> {
        self.remember_updates
            .lock()
            .unwrap()
            .push((user.id, token.to_owned()));
        if let Some(u) = self.users.write().unwrap().get_mut(&user.id) {
            u.remember_token = Some(RememberToken::from(token.to_owned()));
        }
        Ok(())
    }
}

#[derive(Clone, Default)]
struct RecordedEvents(Arc<Mutex<Vec<String>>>);

fn test_env() -> Env {
    let key = format!("base64:{}", "YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE=");
    Env::from_iter([
        ("APP_ENV", "testing"),
        ("APP_URL", "https://app.example.test"),
        ("APP_KEY", key.as_str()),
        ("SESSION_DRIVER", "memory"),
    ])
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

fn build_app(
    users: TestUsers,
    config: ImpersonateConfig,
    routes_table: NamedRouteTable,
    events_log: RecordedEvents,
) -> Application {
    let provider = ImpersonateServiceProvider::with_config(config)
        .unwrap()
        .with_routes(routes_table);

    let take_log = events_log.clone();
    let leave_log = events_log;

    Application::configure()
        .replace_env(test_env())
        .with_providers(|providers| {
            providers.add(provider);
        })
        .with_services(move |services| {
            services.instance(users.clone());
        })
        .with_auth(|auth, _| {
            auth.session::<TestUsers>();
        })
        .with_events(move |events, _| {
            let take_log = take_log.clone();
            events.listen(move |ev: Event<TakeImpersonation<TestUser>>| {
                let take_log = take_log.clone();
                async move {
                    take_log
                        .0
                        .lock()
                        .unwrap()
                        .push(format!("take:{}:{}", ev.impersonator.id, ev.impersonated.id));
                }
            });
            let leave_log = leave_log.clone();
            events.listen(move |ev: Event<LeaveImpersonation<TestUser>>| {
                let leave_log = leave_log.clone();
                async move {
                    leave_log.0.lock().unwrap().push(format!(
                        "leave:{}:{}",
                        ev.impersonator.id,
                        ev.impersonated.as_ref().map_or(0, |u| u.id)
                    ));
                }
            });
        })
        .with_routing(|routing, _| {
            routing.web(app_routes);
        })
        .create()
}

fn app_routes(route: &mut Router) {
    route.impersonate::<TestUser, TestUsers>();

    route.post("/test-login/{id}", test_login);
    route.post("/test-login-remember/{id}", test_login_remember);
    route.get("/whoami", whoami);
    route.get("/previous", previous_page);
    route.post("/set-leave-redirect", set_leave_redirect);
    route.post("/tamper-session/{id}", tamper_session);
    route.post("/real-login-clear", real_login_clear);
    route.post("/real-logout-clear", real_logout_clear);
    route.get("/helpers", helpers_endpoint);
    route
        .get("/protected", protected_endpoint)
        .middleware(ProtectFromImpersonation::new());
}

async fn test_login(
    auth: Auth<TestUser>,
    session: Session,
    Params(id): Params<u64>,
) -> laravel::Result<String> {
    let users = laravel::container::resolve::<TestUsers>().await?;
    let user = users.find(&id).await?.unwrap();
    auth.login(&user).remember(false).await?;
    Ok(session.id())
}

async fn test_login_remember(
    auth: Auth<TestUser>,
    session: Session,
    Params(id): Params<u64>,
) -> laravel::Result<String> {
    let users = laravel::container::resolve::<TestUsers>().await?;
    let user = users.find(&id).await?.unwrap();
    auth.login(&user).remember(true).await?;
    Ok(session.id())
}

async fn whoami(auth: Auth<TestUser>, session: Session) -> laravel::Result<String> {
    let uid = auth.id().await?.unwrap_or(0);
    let imp = is_impersonating(&session);
    let imp_user = is_impersonating_user(&auth, &session).await.unwrap_or(false);
    Ok(format!(
        "uid={uid};imp={imp};imp_user={imp_user};sid={};csrf={}",
        session.id(),
        session.token()
    ))
}

async fn previous_page() -> &'static str {
    "previous"
}

async fn set_leave_redirect(session: Session) -> &'static str {
    session.put("laravel-impersonate:leave_redirect_to", "/after-leave");
    "set"
}

async fn tamper_session(session: Session, Params(id): Params<String>) -> &'static str {
    session.put("impersonated_by", id);
    session.put("impersonator_guard", "web");
    "tampered"
}

async fn real_login_clear(session: Session) -> &'static str {
    on_real_login(&session);
    "cleared"
}

async fn real_logout_clear(session: Session) -> &'static str {
    on_real_logout(&session);
    "cleared"
}

async fn helpers_endpoint(auth: Auth<TestUser>, session: Session) -> laravel::Result<String> {
    let users = laravel::container::resolve::<TestUsers>().await?;
    let admin = users.find(&1).await?.unwrap();
    let member = users.find(&2).await?.unwrap();
    let protected = users.find(&3).await?.unwrap();

    let ci = can_impersonate(&auth).await.unwrap();
    let cbi_admin = can_be_impersonated(&auth, &admin).await.unwrap();
    let cbi_member = can_be_impersonated(&auth, &member).await.unwrap();
    let cbi_protected = can_be_impersonated(&auth, &protected).await.unwrap();
    let imp = is_impersonating_user(&auth, &session).await.unwrap();
    Ok(format!(
        "ci={ci};cbi_admin={cbi_admin};cbi_member={cbi_member};cbi_protected={cbi_protected};imp={imp}"
    ))
}

async fn protected_endpoint(_req: Request) -> Response {
    Response::new("private-content")
}

fn cookie_pairs(resp: &TestResponse) -> Vec<(String, String)> {
    resp.headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .filter_map(|s| {
            let first = s.split(';').next()?;
            let (name, val) = first.split_once('=')?;
            Some((name.trim().to_owned(), val.trim().to_owned()))
        })
        .collect()
}

fn apply_cookies(
    req: laravel::testing::TestRequest,
    jar: &HashMap<String, String>,
) -> laravel::testing::TestRequest {
    if jar.is_empty() {
        return req;
    }
    let header_val = jar
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("; ");
    req.header("cookie", header_val)
}

fn merge_cookies(jar: &mut HashMap<String, String>, resp: &TestResponse) {
    for val in resp.headers().get_all("set-cookie") {
        let Ok(s) = val.to_str() else { continue };
        let Some(first) = s.split(';').next() else {
            continue;
        };
        let Some((name, value)) = first.split_once('=') else {
            continue;
        };
        let name = name.trim().to_owned();
        let value = value.trim().to_owned();
        if value.is_empty() || s.to_ascii_lowercase().contains("max-age=0") {
            jar.remove(&name);
        } else {
            jar.insert(name, value);
        }
    }
}

fn parse_kv(body: &str) -> HashMap<String, String> {
    body.split(';')
        .filter_map(|part| part.split_once('='))
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect()
}

#[tokio::test]
async fn routes_require_post_and_enforce_csrf() {
    let users = TestUsers::seeded();
    let app = build_app(
        users,
        ImpersonateConfig::default(),
        NamedRouteTable::new(),
        RecordedEvents::default(),
    );

    // GET must not be allowed (divergence from PHP GET routes for CSRF hardening).
    app.get("/impersonate/take/2").await.assert_status(405);
    app.get("/impersonate/leave").await.assert_status(405);

    // Cross-site POST without CSRF token must be rejected with 403 by PreventRequestForgery.
    let mut jar = HashMap::new();
    let login = app.post("/test-login/1").await;
    login.assert_ok();
    merge_cookies(&mut jar, &login);

    let cross_take = apply_cookies(app.post("/impersonate/take/2"), &jar)
        .header("sec-fetch-site", "cross-site")
        .await;
    cross_take.assert_status(403);
    assert_eq!(
        cross_take
            .headers()
            .get("x-csrf-error")
            .and_then(|v| v.to_str().ok()),
        Some("token-mismatch")
    );

    let cross_leave = apply_cookies(app.post("/impersonate/leave"), &jar)
        .header("sec-fetch-site", "cross-site")
        .await;
    cross_leave.assert_status(403);
}

#[tokio::test]
async fn controller_take_and_leave_regenerate_session_and_dispatch_events() {
    let doc = fixture_json("controller-and-middleware.json");
    let take_default = find_case(&doc, "controller-take-success-default");
    let leave_default = find_case(&doc, "controller-leave-success-default");

    let users = TestUsers::seeded();
    let events_log = RecordedEvents::default();
    let app = build_app(
        users.clone(),
        ImpersonateConfig::default(),
        NamedRouteTable::new(),
        events_log.clone(),
    );

    let mut jar = HashMap::new();
    let login = app.post("/test-login/1").await;
    login.assert_ok();
    merge_cookies(&mut jar, &login);

    let before = apply_cookies(app.get("/whoami"), &jar).await;
    before.assert_ok();
    let before_kv = parse_kv(&before.text());
    assert_eq!(before_kv["uid"], "1");
    assert_eq!(before_kv["imp"], "false");

    // Take impersonation as admin #1 -> member #2
    let take = apply_cookies(app.post("/impersonate/take/2"), &jar).await;
    take.assert_status(take_default["expected"]["status"].as_u64().unwrap() as u16);
    assert_eq!(
        take.headers().get("location").and_then(|v| v.to_str().ok()),
        Some("/")
    );
    merge_cookies(&mut jar, &take);

    let during = apply_cookies(app.get("/whoami"), &jar).await;
    during.assert_ok();
    let during_kv = parse_kv(&during.text());
    assert_eq!(during_kv["uid"], "2");
    assert_eq!(during_kv["imp"], "true");
    assert_eq!(during_kv["imp_user"], "true");
    assert_ne!(
        before_kv["sid"], during_kv["sid"],
        "session ID must regenerate on take"
    );
    assert_ne!(
        before_kv["csrf"], during_kv["csrf"],
        "CSRF token must regenerate on take"
    );

    // Leave impersonation
    let leave = apply_cookies(app.post("/impersonate/leave"), &jar).await;
    leave.assert_status(leave_default["expected"]["status"].as_u64().unwrap() as u16);
    assert_eq!(
        leave.headers().get("location").and_then(|v| v.to_str().ok()),
        Some("/")
    );
    merge_cookies(&mut jar, &leave);

    let after = apply_cookies(app.get("/whoami"), &jar).await;
    after.assert_ok();
    let after_kv = parse_kv(&after.text());
    assert_eq!(after_kv["uid"], "1");
    assert_eq!(after_kv["imp"], "false");
    assert_ne!(
        during_kv["sid"], after_kv["sid"],
        "session ID must regenerate on leave"
    );
    assert_ne!(
        during_kv["csrf"], after_kv["csrf"],
        "CSRF token must regenerate on leave"
    );

    // Verify events and untouched DB remember tokens
    assert_eq!(
        *events_log.0.lock().unwrap(),
        vec!["take:1:2".to_owned(), "leave:1:2".to_owned()]
    );
    assert_eq!(
        users.remember_update_count(),
        0,
        "remember_token must never be rotated by take/leave"
    );
}

#[tokio::test]
async fn controller_preserves_and_restores_remember_web_cookie() {
    let users = TestUsers::seeded();
    let app = build_app(
        users.clone(),
        ImpersonateConfig::default(),
        NamedRouteTable::new(),
        RecordedEvents::default(),
    );

    let mut jar = HashMap::new();
    let login = app.post("/test-login-remember/1").await;
    login.assert_ok();
    merge_cookies(&mut jar, &login);
    assert!(
        jar.contains_key("remember_web"),
        "login with remember=true must issue remember_web cookie"
    );

    // Take impersonation: remember_web must be removed from browser during impersonation
    let take = apply_cookies(app.post("/impersonate/take/2"), &jar).await;
    take.assert_status(302);
    merge_cookies(&mut jar, &take);
    assert!(
        !jar.contains_key("remember_web"),
        "remember_web cookie must be cleared on take"
    );

    // Leave impersonation: remember_web must be re-issued on response
    let leave = apply_cookies(app.post("/impersonate/leave"), &jar).await;
    leave.assert_status(302);
    let set_cookies = cookie_pairs(&leave);
    assert!(
        set_cookies
            .iter()
            .any(|(k, v)| k == "remember_web" && !v.is_empty()),
        "remember_web cookie must be restored on leave"
    );
    merge_cookies(&mut jar, &leave);

    // Drop the session cookie and verify the restored remember_web cookie logs admin #1 back in!
    jar.retain(|k, _| k == "remember_web");
    let recalled = apply_cookies(app.get("/whoami"), &jar).await;
    recalled.assert_ok();
    let recalled_kv = parse_kv(&recalled.text());
    assert_eq!(recalled_kv["uid"], "1");
    assert_eq!(recalled_kv["imp"], "false");
}

#[tokio::test]
async fn controller_refuses_guest_self_nested_and_policy_denials() {
    let doc = fixture_json("controller-and-middleware.json");
    let self_case = find_case(&doc, "controller-take-self-same-guard-forbidden");
    let nested_case = find_case(&doc, "controller-take-nested-forbidden");
    let deny_actor = find_case(&doc, "controller-take-cannot-impersonate-forbidden");
    let not_found = find_case(&doc, "controller-take-target-not-found");

    let users = TestUsers::seeded();
    let app = build_app(
        users,
        ImpersonateConfig::default(),
        NamedRouteTable::new(),
        RecordedEvents::default(),
    );

    // Unauthenticated guest -> 401
    app.post("/impersonate/take/2").await.assert_status(401);

    // Admin #1 self-impersonation -> 403
    let mut jar = HashMap::new();
    let login = app.post("/test-login/1").await;
    merge_cookies(&mut jar, &login);
    apply_cookies(app.post("/impersonate/take/1"), &jar)
        .await
        .assert_status(self_case["expected"]["status"].as_u64().unwrap() as u16);

    // Admin #1 targeting protected user #3 (can_be_impersonated = false) -> 403
    apply_cookies(app.post("/impersonate/take/3"), &jar)
        .await
        .assert_status(403);

    // Admin #1 targeting nonexistent user #999 -> 404
    apply_cookies(app.post("/impersonate/take/999"), &jar)
        .await
        .assert_status(not_found["expected"]["status"].as_u64().unwrap() as u16);

    // Admin #1 targeting unknown guard -> 500 (MissingUserProvider)
    apply_cookies(app.post("/impersonate/take/2/unknown_guard"), &jar)
        .await
        .assert_status(500);

    // Nested impersonation -> 403
    let take = apply_cookies(app.post("/impersonate/take/2"), &jar).await;
    take.assert_status(302);
    merge_cookies(&mut jar, &take);
    apply_cookies(app.post("/impersonate/take/3"), &jar)
        .await
        .assert_status(nested_case["expected"]["status"].as_u64().unwrap() as u16);

    // Non-admin member #2 cannot impersonate -> 403
    let mut member_jar = HashMap::new();
    let mlogin = app.post("/test-login/2").await;
    merge_cookies(&mut member_jar, &mlogin);
    apply_cookies(app.post("/impersonate/take/1"), &member_jar)
        .await
        .assert_status(deny_actor["expected"]["status"].as_u64().unwrap() as u16);
}

#[tokio::test]
async fn controller_leave_refuses_invalid_tampered_and_password_changed_sessions() {
    let doc = fixture_json("controller-and-middleware.json");
    let not_imp_case = find_case(&doc, "controller-leave-not-impersonating-forbidden");

    let users = TestUsers::seeded();
    let app = build_app(
        users.clone(),
        ImpersonateConfig::default(),
        NamedRouteTable::new(),
        RecordedEvents::default(),
    );

    // Not impersonating -> 403
    let mut jar = HashMap::new();
    let login = app.post("/test-login/2").await;
    merge_cookies(&mut jar, &login);
    apply_cookies(app.post("/impersonate/leave"), &jar)
        .await
        .assert_status(not_imp_case["expected"]["status"].as_u64().unwrap() as u16);

    // Forged session without credential binding -> 403 and logged out (cannot become user 1!)
    let tamper = apply_cookies(app.post("/tamper-session/1"), &jar).await;
    tamper.assert_ok();
    merge_cookies(&mut jar, &tamper);
    let forged_leave = apply_cookies(app.post("/impersonate/leave"), &jar).await;
    forged_leave.assert_status(403);
    merge_cookies(&mut jar, &forged_leave);
    let after_forged = apply_cookies(app.get("/whoami"), &jar).await;
    assert_eq!(parse_kv(&after_forged.text())["uid"], "0");

    // Impersonator password rotated while impersonating -> leave fails closed (403) and logs out
    let mut jar2 = HashMap::new();
    let login2 = app.post("/test-login/1").await;
    merge_cookies(&mut jar2, &login2);
    let take2 = apply_cookies(app.post("/impersonate/take/2"), &jar2).await;
    take2.assert_status(302);
    merge_cookies(&mut jar2, &take2);

    users.set_password(1, PasswordHash::from("synthetic-hash-admin-v2-rotated"));

    let rotated_leave = apply_cookies(app.post("/impersonate/leave"), &jar2).await;
    rotated_leave.assert_status(403);
    merge_cookies(&mut jar2, &rotated_leave);
    let after_rotated = apply_cookies(app.get("/whoami"), &jar2).await;
    assert_eq!(parse_kv(&after_rotated.text())["uid"], "0");

    // Impersonator deleted while impersonating -> leave fails closed (404) and logs out
    let users3 = TestUsers::seeded();
    let app3 = build_app(
        users3.clone(),
        ImpersonateConfig::default(),
        NamedRouteTable::new(),
        RecordedEvents::default(),
    );
    let mut jar3 = HashMap::new();
    let login3 = app3.post("/test-login/1").await;
    merge_cookies(&mut jar3, &login3);
    let take3 = apply_cookies(app3.post("/impersonate/take/2"), &jar3).await;
    take3.assert_status(302);
    merge_cookies(&mut jar3, &take3);
    users3.remove_user(1);

    let deleted_leave = apply_cookies(app3.post("/impersonate/leave"), &jar3).await;
    deleted_leave.assert_status(404);
    merge_cookies(&mut jar3, &deleted_leave);
    let after_deleted = apply_cookies(app3.get("/whoami"), &jar3).await;
    assert_eq!(parse_kv(&after_deleted.text())["uid"], "0");

    // Out-of-band login to user #3 during impersonation of #2 cannot leave into admin #1
    let users4 = TestUsers::seeded();
    let app4 = build_app(
        users4,
        ImpersonateConfig::default(),
        NamedRouteTable::new(),
        RecordedEvents::default(),
    );
    let mut jar4 = HashMap::new();
    let l4 = app4.post("/test-login/1").await;
    merge_cookies(&mut jar4, &l4);
    let t4 = apply_cookies(app4.post("/impersonate/take/2"), &jar4).await;
    t4.assert_status(302);
    merge_cookies(&mut jar4, &t4);
    let oob = apply_cookies(app4.post("/test-login/3"), &jar4).await;
    oob.assert_ok();
    merge_cookies(&mut jar4, &oob);
    let oob_leave = apply_cookies(app4.post("/impersonate/leave"), &jar4).await;
    oob_leave.assert_status(403);
    merge_cookies(&mut jar4, &oob_leave);
    let after_oob = apply_cookies(app4.get("/whoami"), &jar4).await;
    assert_eq!(parse_kv(&after_oob.text())["uid"], "0");
}

#[tokio::test]
async fn controller_redirects_and_protect_middleware_match_php_fixtures() {
    let doc = fixture_json("controller-and-middleware.json");
    let custom_take = find_case(&doc, "controller-take-success-custom-uri");
    let override_leave = find_case(&doc, "controller-leave-success-session-override");
    let mw_allow = find_case(&doc, "middleware-protect-allows-when-not-impersonating");
    let mw_block = find_case(&doc, "middleware-protect-blocks-when-impersonating");

    let users = TestUsers::seeded();
    let cfg = ImpersonateConfig::new()
        .with_take_redirect_to("/dashboard")
        .with_leave_redirect_to("back");
    let app = build_app(
        users,
        cfg,
        NamedRouteTable::new().with_route("dashboard", "/dashboard"),
        RecordedEvents::default(),
    );

    let mut jar = HashMap::new();
    let login = app.post("/test-login/1").await;
    merge_cookies(&mut jar, &login);

    // Protected route allowed when not impersonating
    let allowed = apply_cookies(app.get("/protected"), &jar).await;
    allowed.assert_ok();
    assert_eq!(allowed.text(), mw_allow["expected"]["body"].as_str().unwrap());
    merge_cookies(&mut jar, &allowed);

    // Visit /previous so session records /previous as the last GET URL before take
    let prev = apply_cookies(app.get("/previous"), &jar).await;
    prev.assert_ok();
    merge_cookies(&mut jar, &prev);

    // Take -> custom URI /dashboard
    let take = apply_cookies(app.post("/impersonate/take/2"), &jar).await;
    take.assert_status(custom_take["expected"]["status"].as_u64().unwrap() as u16);
    assert_eq!(
        take.headers().get("location").and_then(|v| v.to_str().ok()),
        Some("/dashboard")
    );
    merge_cookies(&mut jar, &take);

    // Protected route blocked for browser (302 back) and JSON (403)
    let blocked = apply_cookies(app.get("/protected"), &jar).await;
    blocked.assert_status(mw_block["expected"]["status"].as_u64().unwrap() as u16);
    assert_eq!(
        blocked.headers().get("location").and_then(|v| v.to_str().ok()),
        Some("https://app.example.test/previous")
    );
    let blocked_json = apply_cookies(app.get("/protected"), &jar)
        .header("accept", "application/json")
        .await;
    blocked_json.assert_status(403);

    // One-shot session override for leave_redirect_to
    let set_ov = apply_cookies(app.post("/set-leave-redirect"), &jar).await;
    set_ov.assert_ok();
    merge_cookies(&mut jar, &set_ov);

    let leave = apply_cookies(app.post("/impersonate/leave"), &jar).await;
    leave.assert_status(override_leave["expected"]["status"].as_u64().unwrap() as u16);
    assert_eq!(
        leave.headers().get("location").and_then(|v| v.to_str().ok()),
        Some("/after-leave")
    );
    merge_cookies(&mut jar, &leave);

    // After leaving, protected route works again
    let allowed_after = apply_cookies(app.get("/protected"), &jar).await;
    allowed_after.assert_ok();
    assert_eq!(allowed_after.text(), "private-content");
}

#[tokio::test]
async fn helpers_and_real_login_logout_clear_work_end_to_end() {
    let users = TestUsers::seeded();
    let app = build_app(
        users,
        ImpersonateConfig::default(),
        NamedRouteTable::new(),
        RecordedEvents::default(),
    );

    // Guest helpers
    let guest = app.get("/helpers").await;
    guest.assert_ok();
    assert_eq!(
        guest.text(),
        "ci=false;cbi_admin=false;cbi_member=false;cbi_protected=false;imp=false"
    );

    // Admin helpers
    let mut jar = HashMap::new();
    let login = app.post("/test-login/1").await;
    merge_cookies(&mut jar, &login);
    let admin_h = apply_cookies(app.get("/helpers"), &jar).await;
    assert_eq!(
        admin_h.text(),
        "ci=true;cbi_admin=false;cbi_member=true;cbi_protected=false;imp=false"
    );

    // While impersonating member #2
    let take = apply_cookies(app.post("/impersonate/take/2"), &jar).await;
    take.assert_status(302);
    merge_cookies(&mut jar, &take);
    let imp_h = apply_cookies(app.get("/helpers"), &jar).await;
    assert_eq!(
        imp_h.text(),
        "ci=false;cbi_admin=true;cbi_member=false;cbi_protected=false;imp=true"
    );

    // Real login/logout clear removes impersonation keys
    let clear1 = apply_cookies(app.post("/real-login-clear"), &jar).await;
    clear1.assert_ok();
    merge_cookies(&mut jar, &clear1);
    assert_eq!(
        parse_kv(&apply_cookies(app.get("/whoami"), &jar).await.text())["imp"],
        "false"
    );

    // Re-impersonate then test real_logout_clear
    let mut jar2 = HashMap::new();
    let l2 = app.post("/test-login/1").await;
    merge_cookies(&mut jar2, &l2);
    let t2 = apply_cookies(app.post("/impersonate/take/2"), &jar2).await;
    merge_cookies(&mut jar2, &t2);
    let clear2 = apply_cookies(app.post("/real-logout-clear"), &jar2).await;
    clear2.assert_ok();
    merge_cookies(&mut jar2, &clear2);
    assert_eq!(
        parse_kv(&apply_cookies(app.get("/whoami"), &jar2).await.text())["imp"],
        "false"
    );
}
