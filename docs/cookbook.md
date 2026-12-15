# Cookbook

End-to-end recipes for common impersonation workflows in Laravel for Rust and framework-free Rust services.

## 1. Admin impersonation form and leave banner

**Goal:** Render an impersonation button only for administrators targeting impersonatable users, and show a "Leave impersonation" form while impersonating.

**Setup:** Register `ImpersonateServiceProvider` and call `route.impersonate::<User, Users>()` inside `routing.web`.

**Complete code:**

```rust
use laravel::auth::Auth;
use laravel::session::Session;
use laravel_rust_impersonate::{
    Impersonatable, can_be_impersonated, can_impersonate, is_impersonating_user,
};

async fn render_user_controls<U>(
    auth: Auth<U>,
    session: Session,
    target: &U,
) -> laravel::Result<String>
where
    U: laravel::auth::Authenticatable + Impersonatable,
{
    let csrf = session.token();
    if is_impersonating_user(&auth, &session).await.unwrap_or(false) {
        return Ok(format!(
            "<form method=\"POST\" action=\"/impersonate/leave\">\
             <input type=\"hidden\" name=\"_token\" value=\"{csrf}\">\
             <button type=\"submit\">Leave impersonation</button>\
             </form>"
        ));
    }

    let actor_allowed = can_impersonate(&auth).await.unwrap_or(false);
    let target_allowed = can_be_impersonated(&auth, target).await.unwrap_or(false);
    if actor_allowed && target_allowed {
        let target_id = target.impersonate_id();
        return Ok(format!(
            "<form method=\"POST\" action=\"/impersonate/take/{target_id}\">\
             <input type=\"hidden\" name=\"_token\" value=\"{csrf}\">\
             <button type=\"submit\">Impersonate</button>\
             </form>"
        ));
    }

    Ok(String::new())
}
```

**How it works and pitfalls:** Both built-in routes require `POST` and pass through Laravel for Rust's `PreventRequestForgery` middleware. Submitting a `GET` link fails with `405 Method Not Allowed`, and a cross-site `POST` without `_token` or `X-CSRF-TOKEN` fails with `403 Forbidden`. Escape any user-supplied attributes if your `impersonate_id()` can contain HTML characters.

## 2. Protect sensitive routes with `ProtectFromImpersonation`

**Goal:** Prevent impersonating staff from changing passwords, viewing API secrets, or updating billing settings.

**Setup:** Attach `ProtectFromImpersonation::new()` to individual routes or a route group.

**Complete code:**

```rust
use laravel::routing::Router;
use laravel_rust_impersonate::ProtectFromImpersonation;

async fn update_password() -> &'static str {
    "Password updated"
}

async fn billing_settings() -> &'static str {
    "Billing settings"
}

pub fn register_sensitive_routes(route: &mut Router) {
    route
        .middleware(ProtectFromImpersonation::new())
        .group(|route| {
            route.post("/account/password", update_password);
            route.get("/account/billing", billing_settings);
        });
}
```

**How it works and pitfalls:** Before the route handler runs, `ProtectFromImpersonation` checks `is_impersonating(&session)`. Browser requests receive a `302` redirect back via `Redirect::back()`; JSON requests (`Accept: application/json`) receive `403 Forbidden`. The middleware needs a session, so attach it to routes inside `routing.web`.

## 3. Audit every impersonation with event listeners

**Goal:** Record an audit log entry whenever an administrator starts or ends an impersonation session.

**Setup:** Register listeners for `TakeImpersonation<User>` and `LeaveImpersonation<User>` in `Application::configure().with_events(...)`.

**Complete code:**

```rust
use laravel::Application;
use laravel::event::Event;
use laravel_rust_impersonate::{Impersonatable, LeaveImpersonation, TakeImpersonation};

pub fn attach_audit_listeners<U>(app: laravel::foundation::ApplicationBuilder) -> laravel::foundation::ApplicationBuilder
where
    U: Impersonatable + Send + Sync + 'static,
{
    app.with_events(|events, _| {
        events.listen(|ev: Event<TakeImpersonation<U>>| async move {
            let actor = ev.impersonator.impersonate_id();
            let target = ev.impersonated.impersonate_id();
            let guard = &ev.target_guard;
            let _audit = (actor, target, guard);
        });

        events.listen(|ev: Event<LeaveImpersonation<U>>| async move {
            let actor = ev.impersonator.impersonate_id();
            let target = ev.impersonated.as_ref().map(Impersonatable::impersonate_id);
            let _audit = (actor, target);
        });
    })
}
```

**How it works and pitfalls:** `TakeImpersonation` is dispatched only after policy checks pass and the session ID has rotated. `LeaveImpersonation` is dispatched only after credential verification succeeds and the original impersonator is logged back in. Neither event contains password hashes, remember tokens, or session IDs.

## 4. Multi-guard impersonation with `laravel-rust-impersonate-core`

**Goal:** Impersonate a `web` user from an `admin` guard backed by a separate user table or provider, without depending on `laravel-rust`.

**Setup:** Depend on `laravel-rust-impersonate-core` and implement `AuthGuards`, `SessionStore`, `CookieStore`, and `EventSink` (or start from the built-in `memory` implementations in tests).

**Complete code:**

```rust
use laravel_rust_impersonate_core::memory::{
    InMemoryAuth, InMemoryCookies, InMemorySession, VecEventSink,
};
use laravel_rust_impersonate_core::traits::{AuthGuards, Impersonatable};
use laravel_rust_impersonate_core::ImpersonateManager;

#[derive(Clone)]
struct Account {
    id: u64,
    password_hash: String,
    is_admin: bool,
    allow_impersonation: bool,
}

impl Impersonatable for Account {
    fn impersonate_id(&self) -> String {
        self.id.to_string()
    }

    fn can_impersonate(&self) -> bool {
        self.is_admin
    }

    fn can_be_impersonated(&self) -> bool {
        self.allow_impersonation
    }

    fn auth_password_hash(&self) -> Option<&str> {
        Some(&self.password_hash)
    }
}

fn cross_guard_flow() -> Result<(), laravel_rust_impersonate_core::ImpersonateError> {
    let admin = Account {
        id: 1,
        password_hash: "hash-admin-v1".to_owned(),
        is_admin: true,
        allow_impersonation: true,
    };
    let customer = Account {
        id: 2,
        password_hash: "hash-customer-v1".to_owned(),
        is_admin: false,
        allow_impersonation: true,
    };

    let mut auth = InMemoryAuth::new("web");
    auth.add_guard("admin", [admin.clone()]);
    auth.add_guard("web", [customer.clone()]);

    let mut session = InMemorySession::new("sid-0");
    let mut cookies = InMemoryCookies::new();
    let mut events = VecEventSink::new();
    let manager = ImpersonateManager::new();

    auth.standard_login("admin", "1", &mut session)?;
    manager.take(
        &admin,
        &customer,
        Some("web"),
        &mut auth,
        &mut session,
        &mut cookies,
        &mut events,
    )?;

    assert_eq!(manager.get_impersonator_guard_name(&session).as_deref(), Some("admin"));
    assert_eq!(manager.get_impersonator_guard_using_name(&session).as_deref(), Some("web"));

    manager.leave(&mut auth, &mut session, &mut cookies, &mut events)?;
    assert_eq!(auth.current_user("admin", &session)?.map(|u| u.id), Some(1));
    Ok(())
}
```

**How it works and pitfalls:** `ImpersonateManager::take` checks `can_impersonate()`, `can_be_impersonated()`, actor identity match, and self/nested rules, rotates the session ID, updates `password_hash_<guard>`, and records a credential binding digest that `leave` verifies in constant time before restoring the `admin` guard.
