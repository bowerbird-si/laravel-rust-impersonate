// Ported from lab404/laravel-impersonate 1.7.8 (MIT).

//! Service provider registering [`LaravelImpersonate`] in the Laravel for Rust container
//! (PHP `Lab404\Impersonate\ImpersonateServiceProvider`).

use laravel::container::Registrar;
use laravel::foundation::ServiceProvider;
use laravel_rust_impersonate_core::{ImpersonateConfig, ImpersonateError};

use crate::adapter::{LaravelImpersonate, NamedRouteTable};

/// Registers [`LaravelImpersonate`] as a singleton service in the application container.
#[derive(Debug, Clone, Default)]
pub struct ImpersonateServiceProvider {
    config: ImpersonateConfig,
    routes: NamedRouteTable,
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
            routes: NamedRouteTable::new(),
        })
    }

    /// Attaches named routes resolved for `take_redirect_to` and `leave_redirect_to`.
    #[must_use]
    pub fn with_routes(mut self, routes: NamedRouteTable) -> Self {
        self.routes = routes;
        self
    }
}

impl ServiceProvider for ImpersonateServiceProvider {
    fn register(&self, services: &mut Registrar) {
        let service = LaravelImpersonate::with_config(self.config.clone())
            .unwrap_or_default()
            .with_routes(self.routes.clone());
        services.instance(service);
    }
}
