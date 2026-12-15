# Getting started

Install `laravel-rust-impersonate`, implement the `Impersonatable` policy trait on your user type, and mount the impersonation routes in your Laravel for Rust application.

## Prerequisites

- Rust 1.99 or newer (edition 2024)
- A Laravel for Rust 0.3 application with a **server-side session driver** (`SESSION_DRIVER=file`, `database`, `redis`, `memory`, or a custom store — the stateless `cookie` driver is rejected), a session guard configured via `with_auth`, and routes in the `web` group (`EncryptCookies`, `StartSession`, and `PreventRequestForgery`)

## Install

Add `laravel-rust` and `laravel-rust-impersonate` to `Cargo.toml`:

```toml
[dependencies]
laravel-rust = "0.3"
laravel-rust-impersonate = { git = "https://github.com/bowerbird-si/laravel-rust-impersonate" }
```

If you need impersonation logic without Laravel for Rust, depend directly on `laravel-rust-impersonate-core` from the same repository.

## Minimal setup

Implement [`Impersonatable`](https://docs.rs/laravel-rust-impersonate) on your `Authenticatable` user type, register `ImpersonateServiceProvider`, and call `route.impersonate::<User, Users>()` inside `routing.web`:

```rust
use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use laravel::Application;
use laravel::auth::{Auth, Authenticatable, RememberToken, UserProvider};
use laravel::hash::PasswordHash;
use laravel::routing::Router;
use laravel_rust_impersonate::{
    Impersonatable, ImpersonateConfig, ImpersonateRouterExt, ImpersonateServiceProvider,
    ProtectFromImpersonation,
};

#[derive(Clone)]
struct User {
    id: u64,
    email: String,
    password: Option<PasswordHash>,
    remember_token: Option<RememberToken>,
    is_admin: bool,
    allow_impersonation: bool,
}

impl Authenticatable for User {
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

impl Impersonatable for User {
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
struct Users(Arc<RwLock<HashMap<u64, User>>>);

impl UserProvider for Users {
    type User = User;

    async fn find(&self, id: &u64) -> laravel::Result<Option<User>> {
        Ok(self.0.read().ok().and_then(|map| map.get(id).cloned()))
    }

    async fn find_for_login(&self, email: &str) -> laravel::Result<Option<User>> {
        Ok(self
            .0
            .read()
            .ok()
            .and_then(|map| map.values().find(|u| u.email == email).cloned()))
    }

    async fn update_password(
        &self,
        _user: &User,
        _password: &PasswordHash,
    ) -> laravel::Result<()> {
        Ok(())
    }

    async fn update_remember_token(
        &self,
        _user: &User,
        _token: &str,
    ) -> laravel::Result<()> {
        Ok(())
    }
}

async fn billing(auth: Auth<User>) -> laravel::Result<String> {
    let id = auth.id().await?.unwrap_or(0);
    Ok(format!("Billing for user {id}"))
}

fn routes(route: &mut Router) {
    route.impersonate::<User, Users>();
    route
        .get("/billing", billing)
        .middleware(ProtectFromImpersonation::new());
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = ImpersonateConfig::new()
        .with_take_redirect_to("/dashboard")
        .with_leave_redirect_to("/admin");
    let provider = ImpersonateServiceProvider::with_config(config)?.with_provider::<Users>();

    let _app = Application::configure()
        .replace_env(laravel::config::Env::from_iter([("SESSION_DRIVER", "memory")]))
        .with_providers(|providers| {
            providers.add(provider);
        })
        .with_services(|services| {
            services.instance(Users::default());
        })
        .with_auth(|auth, _| {
            auth.session::<Users>();
        })
        .with_routing(|routing, _| {
            routing.web(routes);
        })
        .create();

    Ok(())
}
```

This exact program compiles in CI as [`crates/laravel-rust-impersonate/examples/quickstart.rs`](../crates/laravel-rust-impersonate/examples/quickstart.rs); it builds a configured `Application` without starting a server.

## Registered routes

Calling `route.impersonate::<User, Users>()` registers two `POST` routes:

- `POST /impersonate/take/{id}/{guard_name?}` — requires authentication (`Authenticate`) and CSRF protection (`PreventRequestForgery` from the `web` group).
- `POST /impersonate/leave` — requires an active impersonation session and CSRF protection (`PreventRequestForgery`).

Because both routes require `POST`, submit HTML forms with a `_token` field (or send an `X-CSRF-TOKEN` header) rather than plain `<a href="...">` links.

## Next

- Adjust session keys and redirect rules in [Configuration](configuration.md).
- See complete application patterns in the [Cookbook](cookbook.md).
- Review policy defaults and session hardening in [Security](security.md).
