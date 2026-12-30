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
    CookieMutation, Impersonatable, ImpersonateConfig, ImpersonateError, ImpersonateRouterExt,
    ImpersonateServiceProvider, LaravelImpersonate, LeaveImpersonation, NamedRouteTable,
    ProtectFromImpersonation, TakeImpersonation, can_be_impersonated, can_impersonate, is_impersonating,
    is_impersonating_user, on_real_login, on_real_logout,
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
        .with_routes(routes_table)
        .with_provider::<TestUsers>();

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
    route.post("/logout", |auth: Auth<TestUser>| async move {
        auth.logout().await?;
        Ok::<_, laravel::Error>("ok")
    });
    route.post("/logout-device", |auth: Auth<TestUser>| async move {
        auth.logout_current_device().await?;
        Ok::<_, laravel::Error>("ok")
    });
    route.post("/rotate", |session: Session| async move {
        session.regenerate()?;
        Ok::<_, laravel::Error>(is_impersonating(&session).to_string())
    });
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

async fn real_login_clear(session: Session) -> laravel::Result<&'static str> {
    on_real_login(&session)
        .await
        .map_err(laravel_rust_impersonate::into_laravel_error)?;
    Ok("cleared")
}

async fn real_logout_clear(session: Session) -> laravel::Result<&'static str> {
    on_real_logout(&session)
        .await
        .map_err(laravel_rust_impersonate::into_laravel_error)?;
    Ok("cleared")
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
    assert_eq!(parse_kv(&after_oob.text())["uid"], "3");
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

#[tokio::test]
async fn cookie_session_driver_is_rejected_for_impersonation() {
    let key = format!("base64:{}", "YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE=");
    let cookie_env = Env::from_iter([
        ("APP_ENV", "testing"),
        ("APP_URL", "https://app.example.test"),
        ("APP_KEY", key.as_str()),
        ("SESSION_DRIVER", "cookie"),
    ]);

    let users = TestUsers::seeded();
    let app = Application::configure()
        .replace_env(cookie_env)
        .with_providers(|providers| {
            providers.add(ImpersonateServiceProvider::new());
        })
        .with_services(move |services| {
            services.instance(users.clone());
        })
        .with_auth(|auth, _| {
            auth.session::<TestUsers>();
        })
        .with_routing(|routing, _| {
            routing.web(app_routes);
        })
        .create();

    let mut jar = HashMap::new();
    let login = app.post("/test-login/1").await;
    login.assert_ok();
    merge_cookies(&mut jar, &login);

    // Cookie session driver cannot revoke saved cookies on leave -> must refuse take (500).
    let take = apply_cookies(app.post("/impersonate/take/2"), &jar).await;
    take.assert_status(500);
    merge_cookies(&mut jar, &take);

    let who = apply_cookies(app.get("/whoami"), &jar).await;
    let kv = parse_kv(&who.text());
    assert_eq!(kv["uid"], "1");
    assert_eq!(kv["imp"], "false");
}

#[tokio::test]
async fn saved_session_replay_and_concurrent_leave_restore_at_most_once() {
    let users = TestUsers::seeded();
    let app = build_app(
        users,
        ImpersonateConfig::default(),
        NamedRouteTable::new(),
        RecordedEvents::default(),
    );

    let mut jar = HashMap::new();
    let login = app.post("/test-login/1").await;
    merge_cookies(&mut jar, &login);
    let take = apply_cookies(app.post("/impersonate/take/2"), &jar).await;
    take.assert_status(302);
    merge_cookies(&mut jar, &take);

    // Clone the during-impersonation cookie jar before leaving.
    let saved_during_impersonation = jar.clone();

    // Two concurrent leave requests carrying the exact same session cookie:
    // the atomic single-use grant ensures EXACTLY ONE succeeds (302) and the other fails (403).
    let (res_a, res_b) = tokio::join!(
        apply_cookies(app.post("/impersonate/leave"), &jar),
        apply_cookies(app.post("/impersonate/leave"), &saved_during_impersonation),
    );
    let mut statuses = [res_a.status().as_u16(), res_b.status().as_u16()];
    statuses.sort_unstable();
    assert_eq!(statuses, [302, 403], "only one concurrent leave may succeed");

    // Replaying the saved during-impersonation cookie jar after leave also fails closed.
    let replay = apply_cookies(app.post("/impersonate/leave"), &saved_during_impersonation).await;
    replay.assert_status(403);
}

#[tokio::test]
async fn same_target_relogin_and_recaller_only_session_cannot_leave() {
    let users = TestUsers::seeded();
    let app = Application::configure()
        .replace_env(test_env())
        .with_providers(|providers| {
            providers.add(ImpersonateServiceProvider::new().with_provider::<TestUsers>());
        })
        .with_services(move |services| {
            services.instance(users.clone());
        })
        .with_auth(|auth, _| {
            auth.session::<TestUsers>();
        })
        .with_routing(|routing, _| {
            routing.web(|route| {
                app_routes(route);
                route.post("/drop-auth-key", |session: Session| async move {
                    session.forget("_auth.web");
                    "dropped"
                });
            });
        })
        .create();

    // 1. Out-of-band fresh login to the SAME target (#2) keeps the new login and ends impersonation.
    let mut jar = HashMap::new();
    merge_cookies(&mut jar, &app.post("/test-login/1").await);
    let take = apply_cookies(app.post("/impersonate/take/2"), &jar).await;
    take.assert_status(302);
    merge_cookies(&mut jar, &take);

    let relogin_same = apply_cookies(app.post("/test-login/2"), &jar).await;
    relogin_same.assert_ok();
    merge_cookies(&mut jar, &relogin_same);

    let leave_after_same = apply_cookies(app.post("/impersonate/leave"), &jar).await;
    leave_after_same.assert_status(403);
    merge_cookies(&mut jar, &leave_after_same);
    assert_eq!(
        parse_kv(&apply_cookies(app.get("/whoami"), &jar).await.text())["uid"],
        "2"
    );

    // 2. Dropping _auth.web while sending a valid remember_web cookie for #2 must NOT let
    //    leave auto-authenticate #2 via recaller cookie and restore admin #1.
    let member_rem = app.post("/test-login-remember/2").await;
    member_rem.assert_ok();
    let member_remember_cookie = cookie_pairs(&member_rem)
        .into_iter()
        .find(|(k, _)| k == "remember_web")
        .expect("remember_web for member #2")
        .1;

    let mut jar2 = HashMap::new();
    merge_cookies(&mut jar2, &app.post("/test-login/1").await);
    let take2 = apply_cookies(app.post("/impersonate/take/2"), &jar2).await;
    take2.assert_status(302);
    merge_cookies(&mut jar2, &take2);

    let drop_res = apply_cookies(app.post("/drop-auth-key"), &jar2).await;
    drop_res.assert_ok();
    merge_cookies(&mut jar2, &drop_res);

    // Attach member #2's valid remember_web cookie alongside the auth-less session.
    jar2.insert("remember_web".to_owned(), member_remember_cookie);
    let leave_recaller = apply_cookies(app.post("/impersonate/leave"), &jar2).await;
    leave_recaller.assert_status(403);
}

#[tokio::test]
async fn remember_cookie_is_encrypted_in_session_and_ignores_decoy_cookies() {
    let users = TestUsers::seeded();
    let app = Application::configure()
        .replace_env(test_env())
        .with_providers(|providers| {
            providers.add(ImpersonateServiceProvider::new());
        })
        .with_services(move |services| {
            services.instance(users.clone());
        })
        .with_auth(|auth, _| {
            auth.session::<TestUsers>();
        })
        .with_routing(|routing, _| {
            routing.web(|route| {
                app_routes(route);
                route.get("/raw-saved-remember", |session: Session| async move {
                    session
                        .get::<Value>("remember_web")
                        .map_or_else(|| "none".to_owned(), |v| v.to_string())
                });
            });
        })
        .create();

    let mut jar = HashMap::new();
    let login = app.post("/test-login-remember/1").await;
    login.assert_ok();
    merge_cookies(&mut jar, &login);

    // Inject an unrelated decoy cookie containing "remember_web" as a substring before take.
    jar.insert("app_remember_web_banner".to_owned(), "dismissed".to_owned());

    let take = apply_cookies(app.post("/impersonate/take/2"), &jar).await;
    take.assert_status(302);
    merge_cookies(&mut jar, &take);
    assert!(
        !jar.contains_key("remember_web"),
        "real remember_web must be forgotten even when decoy cookie is present"
    );

    // Inspect raw session storage: saved remember_web MUST be encrypted (not plaintext token/JSON array).
    let raw = apply_cookies(app.get("/raw-saved-remember"), &jar).await;
    raw.assert_ok();
    let body = raw.text();
    let parsed: Value = serde_json::from_str(&body).expect("encrypted envelope JSON");
    assert_eq!(parsed["v"], 1);
    assert!(parsed["payload"].as_str().is_some_and(|p| !p.is_empty()));
    assert!(
        !body.contains("remember_web") && !body.contains("fingerprint"),
        "session must not contain plaintext recaller cookie fields: {body}"
    );
}

#[tokio::test]
async fn invalid_redirect_and_failing_listener_fail_closed_without_partial_switch() {
    // 1. Invalid session leave_redirect_to is rejected BEFORE leave() switches identity.
    let users = TestUsers::seeded();
    let app = Application::configure()
        .replace_env(test_env())
        .with_providers(|providers| {
            providers.add(ImpersonateServiceProvider::new());
        })
        .with_services(move |services| {
            services.instance(users.clone());
        })
        .with_auth(|auth, _| {
            auth.session::<TestUsers>();
        })
        .with_routing(|routing, _| {
            routing.web(|route| {
                app_routes(route);
                route.post("/set-bad-leave-redirect", |session: Session| async move {
                    session.put("laravel-impersonate:leave_redirect_to", "https://evil.test/steal");
                    "ok"
                });
                route.post("/set-cross-origin-prev", |session: Session| async move {
                    session.put("_previous.url", "https://evil.test/phish");
                    "ok"
                });
            });
        })
        .create();

    let mut jar = HashMap::new();
    merge_cookies(&mut jar, &app.post("/test-login-remember/1").await);
    let take = apply_cookies(app.post("/impersonate/take/2"), &jar).await;
    take.assert_status(302);
    merge_cookies(&mut jar, &take);

    let bad = apply_cookies(app.post("/set-bad-leave-redirect"), &jar).await;
    bad.assert_ok();
    merge_cookies(&mut jar, &bad);

    // Leave fails with 500 BEFORE identity switch; user remains #2 and impersonation is still active.
    let failed_leave = apply_cookies(app.post("/impersonate/leave"), &jar).await;
    failed_leave.assert_status(500);
    merge_cookies(&mut jar, &failed_leave);
    let who = parse_kv(&apply_cookies(app.get("/whoami"), &jar).await.text());
    assert_eq!(who["uid"], "2", "identity must not switch on invalid redirect");
    assert_eq!(
        who["imp"], "true",
        "grant and session must remain intact when pre-validation fails"
    );

    // 2. Cross-origin `_previous.url` in ProtectFromImpersonation falls back to "/", never evil.test.
    let prev = apply_cookies(app.post("/set-cross-origin-prev"), &jar).await;
    prev.assert_ok();
    merge_cookies(&mut jar, &prev);
    let blocked = apply_cookies(app.get("/protected"), &jar).await;
    blocked.assert_status(302);
    assert_eq!(
        blocked.headers().get("location").and_then(|v| v.to_str().ok()),
        Some("/")
    );

    // 3. Failing TakeImpersonation listener must fail closed (session invalidated, target NOT logged in).
    let users2 = TestUsers::seeded();
    let app_fail_ev = Application::configure()
        .replace_env(test_env())
        .with_providers(|providers| {
            providers.add(ImpersonateServiceProvider::new());
        })
        .with_services(move |services| {
            services.instance(users2.clone());
        })
        .with_auth(|auth, _| {
            auth.session::<TestUsers>();
        })
        .with_events(|events, _| {
            events.listen(|_ev: Event<TakeImpersonation<TestUser>>| async move {
                Err::<(), laravel::Error>(laravel::abort_with(500, "SENTINEL_LISTENER_SECRET_999"))
            });
        })
        .with_routing(|routing, _| {
            routing.web(app_routes);
        })
        .create();

    let mut jar2 = HashMap::new();
    merge_cookies(&mut jar2, &app_fail_ev.post("/test-login/1").await);
    let failed_take = apply_cookies(app_fail_ev.post("/impersonate/take/2"), &jar2).await;
    failed_take.assert_status(500);
    assert!(
        !failed_take.text().contains("SENTINEL_LISTENER_SECRET_999"),
        "HTTP error must not leak backend listener error text"
    );
    merge_cookies(&mut jar2, &failed_take);
    let after_fail = parse_kv(&apply_cookies(app_fail_ev.get("/whoami"), &jar2).await.text());
    assert_eq!(
        after_fail["uid"], "0",
        "failing take listener must invalidate session"
    );
    assert_eq!(after_fail["imp"], "false");
}

#[tokio::test]
async fn provider_binding_and_fresh_actor_reload_and_debug_redaction() {
    #[derive(Clone)]
    struct AlternateUsers(TestUsers);
    impl UserProvider for AlternateUsers {
        type User = TestUser;
        async fn find(&self, id: &u64) -> laravel::Result<Option<TestUser>> {
            self.0.find(id).await
        }
        async fn find_for_login(&self, login: &str) -> laravel::Result<Option<TestUser>> {
            self.0.find_for_login(login).await
        }
        async fn update_password(&self, u: &TestUser, p: &PasswordHash) -> laravel::Result<()> {
            self.0.update_password(u, p).await
        }
        async fn update_remember_token(&self, u: &TestUser, t: &str) -> laravel::Result<()> {
            self.0.update_remember_token(u, t).await
        }
    }

    let users = TestUsers::seeded();
    let alt = AlternateUsers(users.clone());
    let users_for_mutate = users.clone();

    let app = Application::configure()
        .replace_env(test_env())
        .with_providers(|providers| {
            providers.add(ImpersonateServiceProvider::new().with_provider::<TestUsers>());
        })
        .with_services(move |services| {
            services.instance(users.clone());
            services.instance(alt.clone());
        })
        .with_auth(|auth, _| {
            auth.session::<TestUsers>();
        })
        .with_routing(move |routing, _| {
            let users_for_mutate = users_for_mutate.clone();
            routing.web(move |route| {
                app_routes(route);
                route.post(
                    "/take-wrong-provider",
                    |auth: Auth<TestUser>, session: Session| async move {
                        let svc = laravel::container::resolve::<LaravelImpersonate>().await.unwrap();
                        let wrong = laravel::container::resolve::<AlternateUsers>().await.unwrap();
                        let err = svc
                            .take(&auth, &session, &*wrong, &[], &2, None)
                            .await
                            .unwrap_err();
                        assert_eq!(err, ImpersonateError::ProviderMismatch);
                        "mismatch-caught"
                    },
                );
                let users_mut = users_for_mutate.clone();
                route.post(
                    "/stale-cache-take",
                    move |auth: Auth<TestUser>, session: Session| {
                        let users_mut = users_mut.clone();
                        async move {
                            // Load & cache admin #1 on Auth<TestUser> first, then revoke is_admin in store.
                            let cached = auth.user().await.unwrap().unwrap();
                            assert!(cached.can_impersonate());
                            users_mut.users.write().unwrap().get_mut(&1).unwrap().is_admin = false;
                            let svc = laravel::container::resolve::<LaravelImpersonate>().await.unwrap();
                            let err = svc
                                .take(&auth, &session, &users_mut, &[], &2, None)
                                .await
                                .unwrap_err();
                            assert_eq!(err, ImpersonateError::CannotImpersonate);
                            "stale-actor-refused"
                        }
                    },
                );
            });
        })
        .create();

    let mut jar = HashMap::new();
    merge_cookies(&mut jar, &app.post("/test-login/1").await);

    let wrong_res = apply_cookies(app.post("/take-wrong-provider"), &jar).await;
    wrong_res.assert_ok();
    assert_eq!(wrong_res.text(), "mismatch-caught");

    let stale_res = apply_cookies(app.post("/stale-cache-take"), &jar).await;
    stale_res.assert_ok();
    assert_eq!(stale_res.text(), "stale-actor-refused");

    // Verify CookieMutation Debug redacts decrypted recaller values.
    let mutation = CookieMutation::Restore {
        name: "remember_web".to_owned(),
        value: "SENTINEL_RECALLER_SECRET_42".to_owned(),
    };
    let dbg = format!("{mutation:?}");
    assert!(!dbg.contains("SENTINEL_RECALLER_SECRET_42"));
    assert!(dbg.contains("[REDACTED]"));
}

#[tokio::test]
async fn top_level_hooks_revoke_registered_grant_and_missing_fingerprint_and_failing_leave_listener_fail_closed()
 {
    // 1. Custom session key + top-level `on_real_logout(&session).await` MUST revoke the
    //    registered grant so a pre-logout saved session cookie cannot restore admin #1.
    let custom_cfg = ImpersonateConfig::new()
        .with_session_key("custom_imp_by")
        .with_session_guard("custom_imp_guard")
        .with_session_guard_using("custom_imp_using");
    let users = TestUsers::seeded();
    let app = Application::configure()
        .replace_env(test_env())
        .with_providers(|providers| {
            providers.add(ImpersonateServiceProvider::with_config(custom_cfg.clone()).unwrap());
        })
        .with_services(move |services| {
            services.instance(users.clone());
        })
        .with_auth(|auth, _| {
            auth.session::<TestUsers>();
        })
        .with_routing(|routing, _| {
            routing.web(|route| {
                app_routes(route);
                route.post("/strip-fingerprint", |session: Session| async move {
                    // Leave `_auth.web.id` present while deleting `_auth.web.fingerprint`!
                    session.forget("_auth.web.fingerprint");
                    "stripped"
                });
            });
        })
        .create();

    let mut jar = HashMap::new();
    merge_cookies(&mut jar, &app.post("/test-login/1").await);
    let take = apply_cookies(app.post("/impersonate/take/2"), &jar).await;
    take.assert_status(302);
    merge_cookies(&mut jar, &take);
    let snapshot_before_logout = jar.clone();

    let clear = apply_cookies(app.post("/real-logout-clear"), &jar).await;
    clear.assert_ok();
    merge_cookies(&mut jar, &clear);

    // Replaying the pre-logout snapshot MUST fail (403) because top-level `on_real_logout`
    // resolved the registered service, cleared custom keys, and revoked the grant!
    let replay = apply_cookies(app.post("/impersonate/leave"), &snapshot_before_logout).await;
    replay.assert_status(403);

    // 2. Stripping `_auth.web.fingerprint` while keeping `_auth.web.id` and sending member #2's
    //    valid `remember_web` cookie MUST fail closed BEFORE calling `auth.user()` (no recall).
    let member_rem = app.post("/test-login-remember/2").await;
    let member_remember_cookie = cookie_pairs(&member_rem)
        .into_iter()
        .find(|(k, _)| k == "remember_web")
        .expect("remember_web for #2")
        .1;
    let mut jar2 = HashMap::new();
    merge_cookies(&mut jar2, &app.post("/test-login/1").await);
    let take2 = apply_cookies(app.post("/impersonate/take/2"), &jar2).await;
    take2.assert_status(302);
    merge_cookies(&mut jar2, &take2);
    let stripped = apply_cookies(app.post("/strip-fingerprint"), &jar2).await;
    stripped.assert_ok();
    merge_cookies(&mut jar2, &stripped);
    jar2.insert("remember_web".to_owned(), member_remember_cookie);
    let leave_no_fp = apply_cookies(app.post("/impersonate/leave"), &jar2).await;
    leave_no_fp.assert_status(403);

    // 3. Failing `LeaveImpersonation` listener MUST clear BOTH session AND in-request `Auth<U>` cache.
    let users3 = TestUsers::seeded();
    let app_fail_leave = Application::configure()
        .replace_env(test_env())
        .with_providers(|providers| {
            providers.add(ImpersonateServiceProvider::new());
        })
        .with_services(move |services| {
            services.instance(users3.clone());
        })
        .with_auth(|auth, _| {
            auth.session::<TestUsers>();
        })
        .with_events(|events, _| {
            events.listen(|_ev: Event<LeaveImpersonation<TestUser>>| async move {
                Err::<(), laravel::Error>(laravel::abort_with(500, "leave listener failure"))
            });
        })
        .with_routing(|routing, _| {
            routing.web(|route| {
                app_routes(route);
                route.post(
                    "/leave-and-check-cache",
                    |auth: Auth<TestUser>, session: Session| async move {
                        let svc = laravel::container::resolve::<LaravelImpersonate>().await.unwrap();
                        let provider = laravel::container::resolve::<TestUsers>().await.unwrap();
                        let err = svc.leave(&auth, &session, &*provider).await.unwrap_err();
                        assert_eq!(err, ImpersonateError::storage("event_dispatch"));
                        // Same-request `auth.user()` MUST return None (not cached admin #1!).
                        let cached_after = auth.user().await.unwrap();
                        assert!(
                            cached_after.is_none(),
                            "in-request Auth<U> cache must be cleared on failing leave listener"
                        );
                        "cache-cleared"
                    },
                );
            });
        })
        .create();

    let mut jar3 = HashMap::new();
    merge_cookies(&mut jar3, &app_fail_leave.post("/test-login/1").await);
    let take3 = apply_cookies(app_fail_leave.post("/impersonate/take/2"), &jar3).await;
    take3.assert_status(302);
    merge_cookies(&mut jar3, &take3);
    let check_res = apply_cookies(app_fail_leave.post("/leave-and-check-cache"), &jar3).await;
    check_res.assert_ok();
    assert_eq!(check_res.text(), "cache-cleared");
}

#[tokio::test]
async fn take_and_leave_emit_framework_logged_in_events_alongside_impersonation_events() {
    use laravel::auth::events::{LoggedIn, LoggedOut};

    let users = TestUsers::seeded();
    let events_log = RecordedEvents::default();
    let login_log = events_log.clone();
    let logout_log = events_log.clone();
    let take_log = events_log.clone();
    let leave_log = events_log.clone();

    let app = Application::configure()
        .replace_env(test_env())
        .with_providers(|providers| {
            providers.add(ImpersonateServiceProvider::new());
        })
        .with_services(move |services| {
            services.instance(users.clone());
        })
        .with_auth(|auth, _| {
            auth.session::<TestUsers>();
        })
        .with_events(move |events, _| {
            let login_log = login_log.clone();
            events.listen(move |ev: Event<LoggedIn<TestUser>>| {
                let login_log = login_log.clone();
                async move {
                    login_log
                        .0
                        .lock()
                        .unwrap()
                        .push(format!("logged_in:{}:remember={}", ev.user.id, ev.remember));
                }
            });
            let logout_log = logout_log.clone();
            events.listen(move |ev: Event<LoggedOut<TestUser>>| {
                let logout_log = logout_log.clone();
                async move {
                    logout_log
                        .0
                        .lock()
                        .unwrap()
                        .push(format!("logged_out:{}", ev.user.id));
                }
            });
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
            routing.web(|route| {
                app_routes(route);
                route.post("/test-logout", |auth: Auth<TestUser>| async move {
                    auth.logout().await?;
                    Ok::<_, laravel::Error>("logged-out")
                });
            });
        })
        .create();

    let mut jar = HashMap::new();

    // 1. Standard login emits LoggedIn for the impersonator.
    let login = app.post("/test-login/1").await;
    login.assert_ok();
    merge_cookies(&mut jar, &login);
    assert_eq!(
        std::mem::take(&mut *events_log.0.lock().unwrap()),
        vec!["logged_in:1:remember=false".to_owned()]
    );

    // 2. Taking impersonation emits framework LoggedIn for the target followed by TakeImpersonation
    //    (and no LoggedOut).
    let take = apply_cookies(app.post("/impersonate/take/2"), &jar).await;
    take.assert_status(302);
    merge_cookies(&mut jar, &take);
    assert_eq!(
        std::mem::take(&mut *events_log.0.lock().unwrap()),
        vec!["logged_in:2:remember=false".to_owned(), "take:1:2".to_owned(),]
    );

    // 3. Leaving impersonation emits framework LoggedIn for the restored impersonator followed by
    //    LeaveImpersonation (and no LoggedOut).
    let leave = apply_cookies(app.post("/impersonate/leave"), &jar).await;
    leave.assert_status(302);
    merge_cookies(&mut jar, &leave);
    assert_eq!(
        std::mem::take(&mut *events_log.0.lock().unwrap()),
        vec!["logged_in:1:remember=false".to_owned(), "leave:1:2".to_owned(),]
    );

    // 4. A standard logout emits framework LoggedOut.
    let logout = apply_cookies(app.post("/test-logout"), &jar).await;
    logout.assert_ok();
    assert_eq!(
        std::mem::take(&mut *events_log.0.lock().unwrap()),
        vec!["logged_out:1".to_owned()]
    );
}

#[tokio::test]
async fn application_auth_transitions() {
    for (path, uid) in [
        ("/test-login/1", "1"),
        ("/test-login/2", "2"),
        ("/logout", "0"),
        ("/logout-device", "0"),
        ("/rotate", "0"),
    ] {
        let app = build_app(
            TestUsers::seeded(),
            ImpersonateConfig::default(),
            NamedRouteTable::new(),
            RecordedEvents::default(),
        );
        let mut jar = HashMap::new();
        let login = app.post("/test-login/1").await;
        login.assert_ok();
        merge_cookies(&mut jar, &login);
        let take = apply_cookies(app.post("/impersonate/take/2"), &jar).await;
        take.assert_status(302);
        merge_cookies(&mut jar, &take);
        let change = apply_cookies(app.post(path), &jar).await;
        change.assert_ok();
        if path == "/rotate" {
            assert_eq!(change.text(), "false");
        }
        merge_cookies(&mut jar, &change);
        let who = apply_cookies(app.get("/whoami"), &jar).await;
        let values = parse_kv(&who.text());
        assert_eq!(values["uid"], uid, "{path}");
        assert_eq!(values["imp"], "false", "{path}");
        assert_eq!(values["imp_user"], "false", "{path}");
    }
}
