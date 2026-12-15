//! Quick start: wires `laravel-rust-impersonate` into a Laravel for Rust 0.3 application.
//!
//! This example compiles in CI and builds a configured `Application`; it does not bind a socket.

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

    async fn update_password(&self, _user: &User, _password: &PasswordHash) -> laravel::Result<()> {
        Ok(())
    }

    async fn update_remember_token(&self, _user: &User, _token: &str) -> laravel::Result<()> {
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
