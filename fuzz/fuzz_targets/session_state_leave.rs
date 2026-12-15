#![no_main]

use laravel_rust_impersonate_core::memory::{
    InMemoryAuth, InMemoryCookies, InMemorySession, VecEventSink,
};
use laravel_rust_impersonate_core::traits::{AuthGuards, Impersonatable, SessionStore};
use laravel_rust_impersonate_core::ImpersonateManager;
use libfuzzer_sys::fuzz_target;
use serde_json::Value;

#[derive(Debug, Clone)]
struct FuzzUser {
    id: u64,
    password_hash: &'static str,
}

impl Impersonatable for FuzzUser {
    fn impersonate_id(&self) -> String {
        self.id.to_string()
    }
    fn auth_password_hash(&self) -> Option<&str> {
        Some(self.password_hash)
    }
}

fuzz_target!(|data: &[u8]| {
    if data.is_empty() {
        return;
    }

    let mode = data[0] % 2;
    if mode == 0 {
        // Mode 0: Start from a real authorized `take()` (admin 1 -> member 2), then apply
        // fuzz-driven mutations and assert exact restoration authority, final identity,
        // marker cleanup, single-use grant consumption, and event emission.
        let mgr = ImpersonateManager::new();
        let mut auth = InMemoryAuth::new("web");
        let admin = FuzzUser {
            id: 1,
            password_hash: "hash-admin-v1",
        };
        let member = FuzzUser {
            id: 2,
            password_hash: "hash-member-v1",
        };
        let other = FuzzUser {
            id: 3,
            password_hash: "hash-other-v1",
        };
        auth.add_guard("web", [admin.clone(), member.clone(), other.clone()]);

        let mut session = InMemorySession::new("fuzz-init");
        let mut cookies = InMemoryCookies::new();
        cookies.set_request_cookie("remember_web", "recaller-token-v1");
        let mut events = VecEventSink::new();

        auth.standard_login("web", "1", &mut session).unwrap();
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
        events.clear();

        let mutation_op = data.get(1).copied().unwrap_or(0) % 13;
        let payload = String::from_utf8_lossy(data.get(2..).unwrap_or(&[])).into_owned();
        let mut should_succeed = true;

        match mutation_op {
            0 => {
                // Unmutated valid leave must succeed.
            }
            1 => {
                // Tamper impersonator ID (only fails if actually changed from "1").
                session.put(mgr.get_session_key(), Value::String(payload.clone()));
                if payload != "1" {
                    should_succeed = false;
                }
            }
            2 => {
                // Tamper impersonator guard (only fails if actually changed from "web").
                session.put(mgr.get_session_guard(), Value::String(payload.clone()));
                if payload != "web" {
                    should_succeed = false;
                }
            }
            3 => {
                // Tamper or remove session_guard_using (non-null non-web or absent).
                if payload.is_empty() {
                    session.forget(mgr.get_session_guard_using());
                    should_succeed = false;
                } else if payload != "web" {
                    session.put(mgr.get_session_guard_using(), Value::String(payload));
                    should_succeed = false;
                }
            }
            4 => {
                // Tamper binding digest.
                session.put(&mgr.credential_binding_key(), Value::String(payload));
                should_succeed = false;
            }
            5 => {
                // Tamper grant ID.
                session.put(&mgr.grant_id_key(), Value::String(payload));
                should_succeed = false;
            }
            6 => {
                // Tamper saved remember cookie name to arbitrary cookie.
                session.put(
                    &mgr.config().remember_cookie_prefix,
                    serde_json::json!(["csrf_token", payload]),
                );
                should_succeed = false;
            }
            7 => {
                // Rotate admin password hash during impersonation.
                auth.upsert_user(
                    "web",
                    FuzzUser {
                        id: 1,
                        password_hash: "hash-admin-v2",
                    },
                );
                should_succeed = false;
            }
            8 => {
                // Delete admin account during impersonation.
                auth.remove_user("web", "1");
                should_succeed = false;
            }
            9 => {
                // Out-of-band fresh login to the SAME target (rotates session ID).
                let _ = auth.standard_login("web", "2", &mut session);
                should_succeed = false;
            }
            10 => {
                // Out-of-band fresh login to a DIFFERENT user.
                let _ = auth.standard_login("web", "3", &mut session);
                should_succeed = false;
            }
            11 => {
                // Remove active auth login key before leave.
                session.forget(&InMemoryAuth::<FuzzUser>::login_session_key("web"));
                should_succeed = false;
            }
            _ => {
                // Revoke grant via clear() then re-insert only session keys without grant.
                let saved_id = session.get(mgr.get_session_key()).unwrap();
                let saved_guard = session.get(mgr.get_session_guard()).unwrap();
                let saved_using = session.get(mgr.get_session_guard_using()).unwrap();
                let saved_bind = session.get(&mgr.credential_binding_key()).unwrap();
                let saved_gid = session.get(&mgr.grant_id_key()).unwrap();
                mgr.clear(&mut session);
                session.put(mgr.get_session_key(), saved_id);
                session.put(mgr.get_session_guard(), saved_guard);
                session.put(mgr.get_session_guard_using(), saved_using);
                session.put(&mgr.credential_binding_key(), saved_bind);
                session.put(&mgr.grant_id_key(), saved_gid);
                should_succeed = false;
            }
        }

        let sid_before = session.session_id();
        let mut pre_leave_snapshot = session.clone();
        let res = mgr.leave(&mut auth, &mut session, &mut cookies, &mut events);

        if should_succeed {
            assert!(res.is_ok(), "unmutated leave must succeed: {res:?}");
            assert_eq!(
                auth.current_user("web", &session).unwrap().map(|u| u.id),
                Some(1),
                "must restore admin"
            );
            assert!(!mgr.has_any_impersonation_state(&session));
            assert_ne!(session.session_id(), sid_before, "leave must rotate session id");
            assert_eq!(events.events().len(), 1, "must emit exactly one leave event");
            // Replaying the PRE-leave snapshot MUST fail (single-use grant already consumed).
            let mut replay_events = VecEventSink::new();
            assert!(
                mgr.leave(&mut auth, &mut pre_leave_snapshot, &mut cookies, &mut replay_events)
                    .is_err(),
                "pre-leave snapshot replay must fail"
            );
            assert!(
                auth.current_user("web", &pre_leave_snapshot).unwrap().is_none(),
                "replayed snapshot must fail closed with no authenticated user"
            );
            assert!(replay_events.events().is_empty());
        } else {
            assert!(res.is_err(), "mutated leave must fail closed (op={mutation_op})");
            assert!(
                auth.current_user("web", &session).unwrap().is_none(),
                "failed leave must leave NO user authenticated"
            );
            assert!(
                !mgr.has_any_impersonation_state(&session),
                "failed leave must clear all impersonation keys"
            );
            assert!(
                events.events().is_empty(),
                "failed leave must not emit LeaveImpersonation"
            );
        }
    } else {
        // Mode 1: Raw arbitrary untrusted JSON injected into session with no valid grant.
        let Ok(val) = serde_json::from_slice::<Value>(&data[1..]) else {
            return;
        };
        let Some(obj) = val.as_object() else {
            return;
        };

        let mgr = ImpersonateManager::new();
        let mut auth = InMemoryAuth::new("web");
        auth.add_guard(
            "web",
            [
                FuzzUser {
                    id: 1,
                    password_hash: "hash-fuzz-v1",
                },
                FuzzUser {
                    id: 2,
                    password_hash: "hash-fuzz-v2",
                },
            ],
        );
        let mut session = InMemorySession::new("fuzz-sid");
        for (k, v) in obj {
            session.put(k, v.clone());
        }
        let mut cookies = InMemoryCookies::new();
        let mut events = VecEventSink::new();

        let _ = mgr.is_impersonating(&session);
        let _ = mgr.get_impersonator_id(&session);
        let had_state = mgr.has_any_impersonation_state(&session);
        let res = mgr.leave(&mut auth, &mut session, &mut cookies, &mut events);

        // Without a real take() issuing a server-side grant, leave MUST NEVER succeed.
        assert!(res.is_err(), "untrusted raw session JSON must never authorize leave");
        assert!(events.events().is_empty(), "must never emit LeaveImpersonation");
        if had_state {
            assert!(
                auth.current_user("web", &session).unwrap().is_none(),
                "invalid impersonation state must fail closed and clear auth"
            );
            assert!(
                !mgr.has_any_impersonation_state(&session),
                "invalid impersonation state must clear all package keys"
            );
        }
    }
});
