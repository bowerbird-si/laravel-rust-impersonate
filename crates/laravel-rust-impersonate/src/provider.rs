// Ported from lab404/laravel-impersonate 1.7.8 (MIT).

//! Service provider registering [`LaravelImpersonate`] in the Laravel for Rust container
//! (PHP `Lab404\Impersonate\ImpersonateServiceProvider`).

use std::any::TypeId;
use std::fmt;
use std::sync::Arc;

use laravel::auth::UserProvider;
use laravel::container::Registrar;
use laravel::foundation::ServiceProvider;
use laravel_rust_impersonate_core::memory::InMemoryGrantStore;
use laravel_rust_impersonate_core::{GrantStore, ImpersonateConfig, ImpersonateError};

use crate::adapter::{LaravelImpersonate, NamedRouteTable};

/// Registers [`LaravelImpersonate`] as a singleton service in the application container,
/// sharing its atomic single-use restoration [`GrantStore`] across requests.
#[derive(Clone)]
pub struct ImpersonateServiceProvider {
    config: ImpersonateConfig,
    routes: NamedRouteTable,
    grant_store: Arc<dyn GrantStore>,
    provider_binder: Option<fn(LaravelImpersonate) -> LaravelImpersonate>,
    provider_type_id: Option<TypeId>,
    listeners: Option<fn(&mut Registrar)>,
}

impl fmt::Debug for ImpersonateServiceProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ImpersonateServiceProvider")
            .field("config", &self.config)
            .field("routes", &self.routes)
            .field("provider_bound", &self.provider_type_id.is_some())
            .finish_non_exhaustive()
    }
}

impl Default for ImpersonateServiceProvider {
    fn default() -> Self {
        Self {
            config: ImpersonateConfig::default(),
            routes: NamedRouteTable::new(),
            grant_store: Arc::new(InMemoryGrantStore::new()),
            provider_binder: None,
            provider_type_id: None,
            listeners: None,
        }
    }
}

impl ImpersonateServiceProvider {
    /// Creates a provider with default upstream PHP configuration.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a provider with validated custom configuration.
    ///
    /// # Errors
    ///
    /// Returns [`ImpersonateError::InvalidConfiguration`] if `config` is invalid.
    pub fn with_config(config: ImpersonateConfig) -> Result<Self, ImpersonateError> {
        config.validate()?;
        Ok(Self {
            config,
            ..Self::default()
        })
    }

    /// Attaches named routes resolved for `take_redirect_to` and `leave_redirect_to`.
    #[must_use]
    pub fn with_routes(mut self, routes: NamedRouteTable) -> Self {
        self.routes = routes;
        self
    }

    /// Configures a custom single-use restoration [`GrantStore`] (e.g. Redis or database
    /// backed for multi-node deployments).
    #[must_use]
    pub fn with_grant_store(mut self, grant_store: Arc<dyn GrantStore>) -> Self {
        self.grant_store = grant_store;
        self
    }

    /// Binds the registered [`LaravelImpersonate`] service to the exact [`UserProvider`] type
    /// `P` registered on `auth.session::<P>()`, rejecting any call with a mismatched provider.
    #[must_use]
    pub fn with_provider<P: UserProvider + 'static>(mut self) -> Self {
        self.provider_binder = Some(LaravelImpersonate::with_provider::<P>);
        self.provider_type_id = Some(TypeId::of::<P>());
        self.listeners = Some(crate::middleware::listen::<P::User>);
        self
    }
}

impl ServiceProvider for ImpersonateServiceProvider {
    fn register(&self, services: &mut Registrar) {
        let mut service = LaravelImpersonate::with_config(self.config.clone())
            .unwrap_or_default()
            .with_routes(self.routes.clone())
            .with_grant_store(Arc::clone(&self.grant_store));
        if let Some(bind) = self.provider_binder {
            service = bind(service);
        }
        if let Some(listen) = self.listeners {
            listen(services);
        }
        services.middleware().web(|web| {
            web.append(crate::middleware::TrackAuth(service.clone()));
        });
        services.instance(service);
    }
}
