// Integration tests for the ledger state machine. Compiled against src/ledger.rs directly.
#[path = "../src/ledger.rs"]
#[allow(dead_code)]
mod ledger;

use ledger::*;
use serde_json::json;

fn l() -> Ledger { Ledger::open(":memory:").unwrap() }
fn ev(t: &serde_json::Value, id: &str, typ: &str, payload: serde_json::Value) -> serde_json::Value {
    json!({"event_id": id, "task_id": t["id"], "attempt_id": t["attempt_id"], "lease_token": t["lease_token"], "type": typ, "payload": payload})
}

#[test]
fn happy_path_submit_claim_run_complete() {
    let mut l = l();
    let t = l.create_task("echo", "smoke.echo", json!({"text":"hi"}), 100).unwrap();
    assert_eq!(t["state"], "queued");
    let c = l.claim("r1", 101).unwrap().unwrap();
    assert_eq!(c["state"], "leased");
    assert_eq!(l.event(&ev(&c, "e1", "started", json!({})), 102).unwrap()["task"]["state"], "running");
    let done = l.event(&ev(&c, "e2", "succeeded", json!({"ok":1})), 103).unwrap();
    assert_eq!(done["task"]["state"], "succeeded");
    assert!(done["task"]["version"].as_i64().unwrap() >= 4);
}

#[test]
fn no_double_claim_and_duplicate_events_ignored() {
    let mut l = l();
    l.create_task("echo", "smoke.echo", json!({}), 100).unwrap();
    let c = l.claim("r1", 101).unwrap().unwrap();
    assert!(l.claim("r2", 101).unwrap().is_none(), "leased task must not be claimed twice");
    l.event(&ev(&c, "e1", "started", json!({})), 102).unwrap();
    assert_eq!(l.event(&ev(&c, "e1", "started", json!({})), 102).unwrap()["duplicate"], true);
}

#[test]
fn stale_lease_rejected_and_invalid_transition_rejected() {
    let mut l = l();
    l.create_task("echo", "smoke.echo", json!({}), 100).unwrap();
    let c = l.claim("r1", 101).unwrap().unwrap();
    let mut bad = ev(&c, "e1", "started", json!({}));
    bad["lease_token"] = json!("lse_forged");
    assert!(matches!(l.event(&bad, 102), Err(LedgerError::Conflict(_))));
    // leased -> succeeded skips running: invalid
    assert!(matches!(l.event(&ev(&c, "e2", "succeeded", json!({})), 102), Err(LedgerError::Conflict(_))));
}

#[test]
fn lease_expiry_before_start_requeues_but_running_becomes_outcome_unknown() {
    let mut l = l();
    l.create_task("a", "smoke.echo", json!({}), 100).unwrap();
    let c1 = l.claim("r1", 100).unwrap().unwrap();
    // expired before start -> back to queued, re-claimable with a NEW attempt
    let c2 = l.claim("r2", 100 + LEASE_SECS + 1).unwrap().unwrap();
    assert_ne!(c1["attempt_id"], c2["attempt_id"]);
    // old runner's late event is stale
    assert!(l.event(&ev(&c1, "late", "started", json!({})), 100 + LEASE_SECS + 2).is_err());
    l.event(&ev(&c2, "s2", "started", json!({})), 100 + LEASE_SECS + 2).unwrap();
    l.sweep(100 + 3 * LEASE_SECS + 10).unwrap();
    let t = l.get(c2["id"].as_str().unwrap()).unwrap();
    assert_eq!(t["state"], "outcome_unknown");
    assert!(l.claim("r3", 100 + 3 * LEASE_SECS + 11).unwrap().is_none(), "outcome_unknown is never auto-retried");
}

#[test]
fn unregistered_capability_is_blocked() {
    let mut l = l();
    let t = l.create_task("rm", "shell.exec", json!({"cmd":"rm -rf /"}), 1).unwrap();
    assert_eq!(t["state"], "blocked");
    assert!(l.claim("r1", 2).unwrap().is_none());
    assert!(l.create_task("x", "bad action; rm", json!({}), 1).is_err());
}

#[test]
fn approval_is_one_shot_and_must_match() {
    let mut l = l();
    l.create_task("demo", "smoke.approval_demo", json!({}), 100).unwrap();
    let c = l.claim("r1", 101).unwrap().unwrap();
    l.event(&ev(&c, "s", "started", json!({})), 102).unwrap();
    l.event(&ev(&c, "w", "waiting_approval", json!({"prompt":"ok?"})), 103).unwrap();
    let ap = l.pending_approvals().unwrap().pop().unwrap();
    assert_eq!(ap["kind"], "native_approval");
    let mut d = json!({"task_id": c["id"], "kind":"approve", "nonce": ap["nonce"], "attempt_id": ap["attempt_id"], "args_digest": "wrong"});
    assert!(l.decide(&d, 104).is_err(), "digest mismatch rejected");
    d["args_digest"] = ap["args_digest"].clone();
    assert_eq!(l.decide(&d, 104).unwrap()["state"], "queued");
    assert!(l.decide(&d, 105).is_err(), "approval cannot be reused");
    let c2 = l.claim("r1", 106).unwrap().unwrap();
    let g = c2["grant_nonce"].clone();
    assert!(g.is_string());
    l.event(&ev(&c2, "s2", "started", json!({"grant_nonce": g})), 107).unwrap();
    // grant consumed: a replay with a new attempt cannot reuse it
    assert_eq!(l.conn.query_row("SELECT status FROM approvals", [], |r| r.get::<_, String>(0)).unwrap(), "consumed");
}

#[test]
fn expired_approval_rejected_and_retry_only_for_safe() {
    let mut l = l();
    l.create_task("demo", "smoke.approval_demo", json!({}), 100).unwrap();
    let c = l.claim("r1", 101).unwrap().unwrap();
    l.event(&ev(&c, "s", "started", json!({})), 102).unwrap();
    l.event(&ev(&c, "w", "waiting_approval", json!({})), 103).unwrap();
    let ap = l.pending_approvals().unwrap().pop().unwrap();
    let d = json!({"task_id": c["id"], "kind":"approve", "nonce": ap["nonce"], "attempt_id": ap["attempt_id"], "args_digest": ap["args_digest"]});
    assert!(l.decide(&d, 103 + APPROVAL_TTL_SECS + 1).is_err());
    // unsafe action in failed state cannot be retried
    let deny = json!({"task_id": c["id"], "kind":"deny", "nonce": ap["nonce"], "attempt_id": ap["attempt_id"], "args_digest": ap["args_digest"]});
    assert_eq!(l.decide(&deny, 104).unwrap()["state"], "failed");
    assert!(l.decide(&json!({"task_id": c["id"], "kind":"retry"}), 105).is_err());
}

#[test]
fn transition_table_rejects_terminal_exits() {
    for to in STATES { assert!(!allowed("succeeded", to)); assert!(!allowed("cancelled", to)); }
    assert!(allowed("outcome_unknown", "queued"));
    assert!(!allowed("outcome_unknown", "running"));
}

#[test]
fn answered_question_is_not_an_execution_grant() {
    let mut l = l();
    l.create_task("demo", "smoke.approval_demo", json!({}), 100).unwrap();
    let c = l.claim("r1", 101).unwrap().unwrap();
    l.event(&ev(&c, "s", "started", json!({})), 102).unwrap();
    l.event(&ev(&c, "w", "waiting_input", json!({"prompt":"which?"})), 103).unwrap();
    let q = l.pending_approvals().unwrap().pop().unwrap();
    assert_eq!(q["kind"], "business_question");
    let d = json!({"task_id": c["id"], "kind":"answer", "nonce": q["nonce"], "attempt_id": q["attempt_id"], "args_digest": q["args_digest"], "answer":"A"});
    assert_eq!(l.decide(&d, 104).unwrap()["state"], "queued");
    let c2 = l.claim("r1", 105).unwrap().unwrap();
    assert!(c2["grant_nonce"].is_null(), "an answer must not travel as an approval grant");
    let forged = json!({"event_id":"s2","task_id":c2["id"],"attempt_id":c2["attempt_id"],"lease_token":c2["lease_token"],"type":"started","payload":{"grant_nonce": q["nonce"]}});
    assert!(l.event(&forged, 106).is_err(), "answered nonce cannot be consumed as a grant");
}

#[test]
fn assignment_routes_and_manual_agents_park() {
    let mut l = l();
    // pinned to another runner: r1 must not take it
    let t = l.create_task_for("pinned", "smoke.echo", json!({}), Some("runner:r2"), 1).unwrap();
    assert_eq!(t["assignee"], "runner:r2");
    assert!(l.claim("r1", 2).unwrap().is_none());
    assert_eq!(l.claim("r2", 3).unwrap().unwrap()["id"], t["id"]);
    // registry agent that is not enabled => parked as manual_required, never claimed
    let m = l.create_task_for("to sentinel", "smoke.echo", json!({}), Some("sentinel"), 4).unwrap();
    assert_eq!(m["state"], "blocked");
    assert_eq!(m["reason"], "manual_required:sentinel");
    assert!(l.claim("r1", 5).unwrap().is_none());
    // owner re-assigns to any runner => queued
    let q = l.decide(&json!({"task_id": m["id"], "kind": "assign", "assignee": null}), 6).unwrap();
    assert_eq!(q["state"], "queued");
    assert!(l.create_task_for("x", "smoke.echo", json!({}), Some("nobody"), 7).is_err());
    assert!(l.create_task_for("x", "smoke.echo", json!({}), Some("runner:bad id"), 7).is_err());
    // capability blocks cannot be released by assignment
    let b = l.create_task("sh", "shell.exec", json!({}), 8).unwrap();
    assert!(l.decide(&json!({"task_id": b["id"], "kind": "assign", "assignee": "runner:r1"}), 9).is_err());
    let audit = l.audit_tail(50).unwrap();
    assert!(audit.iter().any(|a| a["action"] == "decision:assign"));
    assert!(audit.iter().any(|a| a["action"] == "claim"));
}

#[test]
fn migration_v2_is_idempotent_on_reopen() {
    let p = std::env::temp_dir().join(format!("acp-mig-{}.db", std::process::id()));
    let _ = std::fs::remove_file(&p);
    { Ledger::open(p.to_str().unwrap()).unwrap(); }
    { let l = Ledger::open(p.to_str().unwrap()).unwrap(); assert!(l.audit_tail(1).is_ok()); }
    let _ = std::fs::remove_file(&p);
}
