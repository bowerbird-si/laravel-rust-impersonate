#![no_main]

use laravel_rust_impersonate_core::memory::{
    InMemoryAuth, InMemoryCookies, InMemorySession, VecEventSink,
};
use laravel_rust_impersonate_core::traits::{Impersonatable, SessionStore};
use laravel_rust_impersonate_core::ImpersonateManager;
use libfuzzer_sys::fuzz_target;

#[derive(Debug, Clone)]
struct FuzzUser {
    id: u64,
}

impl Impersonatable for FuzzUser {
    fn impersonate_id(&self) -> String {
        self.id.to_string()
    }
    fn auth_password_hash(&self) -> Option<&str> {
        Some("hash-fuzz-v1")
    }
}

fuzz_target!(|data: &[u8]| {
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(data) else {
        return;
    };
    let Some(obj) = val.as_object() else {
        return;
    };

    let mgr = ImpersonateManager::new();
    let mut auth = InMemoryAuth::new("web");
    auth.add_guard("web", [FuzzUser { id: 1 }, FuzzUser { id: 2 }]);
    let mut session = InMemorySession::new("fuzz-sid");
    for (k, v) in obj {
        session.put(k, v.clone());
    }
    let mut cookies = InMemoryCookies::new();
    let mut events = VecEventSink::new();

    // Must never panic on arbitrary untrusted session JSON, and must never restore
    // user 1 without a valid matching credential binding.
    let _ = mgr.is_impersonating(&session);
    let _ = mgr.get_impersonator_id(&session);
    let _ = mgr.leave(&mut auth, &mut session, &mut cookies, &mut events);
});
