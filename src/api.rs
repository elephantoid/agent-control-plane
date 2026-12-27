//! Local-mode JSON API (protocol v1), bound to 127.0.0.1. Same contract as the cloud Worker
//! for Bearer clients. Browser cookie sessions are implemented only in the cloud Worker.
use crate::ledger::{Ledger, LedgerError, PROTOCOL};
use crate::runner::now;
use axum::{
    extract::{DefaultBodyLimit, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

#[derive(Clone)]
pub struct AppState {
    pub ledger: Arc<Mutex<Ledger>>,
    pub owner_hash: [u8; 32],
    pub runner_hash: [u8; 32],
    /// Runner identity bound to the runner token.
    pub runner_id: String,
}

#[derive(PartialEq, Clone, Copy)]
pub enum Role { Owner, Runner }

fn h(s: &str) -> [u8; 32] { Sha256::digest(s.as_bytes()).into() }

/// Fail closed. Compare SHA-256 digests in constant time.
/// Clients may declare `x-acp-protocol`; a mismatch is rejected (schema/version check).
fn protocol_ok(hd: &HeaderMap) -> bool {
    hd.get("x-acp-protocol").map(|v| v.as_bytes() == PROTOCOL.as_bytes()).unwrap_or(true)
}

fn role(st: &AppState, hd: &HeaderMap) -> Option<Role> {
    let tok = hd.get("authorization")?.to_str().ok()?.strip_prefix("Bearer ")?;
    let d = h(tok);
    let eq = |a: &[u8; 32]| a.iter().zip(d.iter()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0;
    if eq(&st.owner_hash) { Some(Role::Owner) } else if eq(&st.runner_hash) { Some(Role::Runner) } else { None }
}

fn err(code: StatusCode, msg: &str) -> Response { (code, Json(json!({"error": msg}))).into_response() }
fn map(e: LedgerError) -> Response {
    match e {
        LedgerError::BadRequest(m) => err(StatusCode::BAD_REQUEST, &m),
        LedgerError::NotFound => err(StatusCode::NOT_FOUND, "not_found"),
        LedgerError::Conflict(m) => err(StatusCode::CONFLICT, &m),
    }
}
macro_rules! need {
    ($st:expr, $hd:expr, $($r:expr),+) => {{
        if !protocol_ok(&$hd) { return err(StatusCode::BAD_REQUEST, "protocol_mismatch"); }
        match role(&$st, &$hd) {
            Some(r) if [$($r),+].contains(&r) => r,
            Some(_) => return err(StatusCode::FORBIDDEN, "forbidden"),
            None => return err(StatusCode::UNAUTHORIZED, "unauthorized"),
        }
    }};
}

pub fn router(st: AppState) -> Router {
    Router::new()
        .route("/health", get(|| async { Json(json!({"ok": true, "protocol": PROTOCOL, "mode": "local"})) }))
        .route("/api/v1/tasks", get(list).post(create))
        .route("/api/v1/claim", post(claim))
        .route("/api/v1/events", post(events))
        .route("/api/v1/decisions", post(decisions))
        .layer(DefaultBodyLimit::max(16 * 1024))
        .with_state(st)
}

async fn list(State(st): State<AppState>, hd: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Response {
    let r = need!(st, hd, Role::Owner, Role::Runner);
    let l = st.ledger.lock().unwrap();
    if let Some(id) = q.get("id") {
        return match l.get(id) { Ok(t) => Json(json!({"task": t})).into_response(), Err(e) => map(e) };
    }
    if r == Role::Runner { return err(StatusCode::FORBIDDEN, "forbidden"); }
    Json(json!({"protocol": PROTOCOL, "now": now(), "tasks": l.list(100).unwrap_or_default(),
        "approvals": l.pending_approvals().unwrap_or_default(), "runners": l.runners().unwrap_or_default(),
        "audit": l.audit_tail(30).unwrap_or_default()})).into_response()
}

async fn create(State(st): State<AppState>, hd: HeaderMap, Json(b): Json<Value>) -> Response {
    need!(st, hd, Role::Owner);
    let mut l = st.ledger.lock().unwrap();
    match l.create_task_for(b["title"].as_str().unwrap_or(""), b["action"].as_str().unwrap_or(""), b.get("args").cloned().unwrap_or(json!({})), b["assignee"].as_str(), now()) {
        Ok(t) => Json(json!({"task": t})).into_response(),
        Err(e) => map(e),
    }
}

async fn claim(State(st): State<AppState>, hd: HeaderMap, Json(b): Json<Value>) -> Response {
    need!(st, hd, Role::Runner);
    let rid = b["runner_id"].as_str().unwrap_or("");
    if !rid.is_empty() && rid != st.runner_id { return err(StatusCode::FORBIDDEN, "runner_id_mismatch"); }
    let mut l = st.ledger.lock().unwrap();
    match l.claim(rid, now()) { Ok(t) => Json(json!({"task": t})).into_response(), Err(e) => map(e) }
}

async fn events(State(st): State<AppState>, hd: HeaderMap, Json(b): Json<Value>) -> Response {
    need!(st, hd, Role::Runner);
    let mut l = st.ledger.lock().unwrap();
    match l.event(&b, now()) { Ok(v) => Json(v).into_response(), Err(e) => map(e) }
}

async fn decisions(State(st): State<AppState>, hd: HeaderMap, Json(b): Json<Value>) -> Response {
    need!(st, hd, Role::Owner);
    let mut l = st.ledger.lock().unwrap();
    match l.decide(&b, now()) { Ok(t) => Json(json!({"task": t})).into_response(), Err(e) => map(e) }
}

pub fn hash(s: &str) -> [u8; 32] { h(s) }
