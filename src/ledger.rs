//! Ledger: the authoritative task/run/approval/lease state machine (protocol v1).
//! In hybrid mode the Cloudflare Durable Object is the ledger and this module only
//! serves `--mode local` (independent test/backup). Both implement the same contract,
//! checked by scripts/contract-test.mjs.
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

pub const PROTOCOL: &str = "v1";
pub const LEASE_SECS: i64 = 120;
pub const APPROVAL_TTL_SECS: i64 = 900;
pub const MAX_ARGS_BYTES: usize = 4096;
pub const MAX_TITLE: usize = 200;

/// Registered capabilities. Anything else is recorded as `blocked`.
/// (name, safe_to_retry)
pub const CAPABILITIES: &[(&str, bool)] = &[
    ("smoke.echo", true),
    ("smoke.sysinfo", true),
    ("smoke.repo_status", true),
    ("orca.status", true),
    ("smoke.approval_demo", false),
    ("plan.request", true),
    ("agent.work", true),
];

// Items allowed as `only used by tests/ledger_test.rs` are ledger contract surface the agentd
// binary never calls; that test crate compiles this file via `#[path]`, so the lint fires only here.
#[allow(dead_code, reason = "only used by tests/ledger_test.rs")]
pub const STATES: &[&str] = &[
    "queued", "leased", "running", "waiting_input", "waiting_approval", "succeeded",
    "failed", "blocked", "outcome_unknown", "cancelled",
];

#[derive(Debug, PartialEq)]
pub enum LedgerError {
    BadRequest(String),
    NotFound,
    Conflict(String),
}
pub type R<T> = Result<T, LedgerError>;

impl From<rusqlite::Error> for LedgerError {
    fn from(e: rusqlite::Error) -> Self {
        LedgerError::Conflict(format!("db: {e}"))
    }
}

pub fn allowed(from: &str, to: &str) -> bool {
    matches!(
        (from, to),
        ("queued", "leased" | "cancelled")
            | ("leased", "running" | "queued" | "cancelled" | "outcome_unknown")
            | ("running", "succeeded" | "failed" | "waiting_approval" | "waiting_input" | "outcome_unknown")
            | ("waiting_approval", "queued" | "failed" | "cancelled")
            | ("waiting_input", "queued" | "cancelled")
            | ("outcome_unknown", "queued" | "cancelled")
            | ("failed", "queued")
            | ("blocked", "cancelled")
    )
}

pub fn capability(action: &str) -> Option<bool> {
    CAPABILITIES.iter().find(|(n, _)| *n == action).map(|(_, s)| *s)
}

/// Canonical JSON (serde_json Map is sorted by key without `preserve_order`).
pub fn digest(action: &str, args: &Value) -> String {
    let canon = serde_json::to_string(&json!({"action": action, "args": args})).unwrap();
    hex(&Sha256::digest(canon.as_bytes()))
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn random_id(prefix: &str) -> String {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).expect("os rng");
    format!("{prefix}_{}", hex(&b))
}

pub struct Ledger {
    pub conn: Connection,
}

const SCHEMA: &str = include_str!("../migrations/0001_ledger.sql");
const SCHEMA_V2: &str = include_str!("../migrations/0002_assignee_audit.sql");
const SCHEMA_V3: &str = include_str!("../migrations/0003_requests_mailbox.sql");
/// Agent registry (single source of truth shared with the Worker).
const REGISTRY: &str = include_str!("../config/agents.json");

/// Validate an assignee. None = any runner. "runner:<id>" = that runner.
/// A registry agent id is allowed; it is executable only if the registry marks it enabled.
/// Returns (normalised assignee, Some(blocked_reason) when it cannot run automatically).
pub fn check_assignee(a: Option<&str>) -> R<(Option<String>, Option<String>)> {
    let Some(a) = a.filter(|a| !a.is_empty()) else { return Ok((None, None)) };
    if let Some(r) = a.strip_prefix("runner:") {
        if r.is_empty() || r.len() > 64 || !r.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
            return Err(LedgerError::BadRequest("assignee".into()));
        }
        return Ok((Some(a.to_string()), None));
    }
    let reg: Value = serde_json::from_str(REGISTRY).expect("registry json");
    let agent = reg["agents"].as_array().and_then(|v| v.iter().find(|x| x["id"] == a)).ok_or(LedgerError::BadRequest("unknown assignee".into()))?;
    let reason = if agent["enabled"] == true { None } else { Some(format!("manual_required:{a}")) };
    Ok((Some(a.to_string()), reason))
}

impl Ledger {
    pub fn open(path: &str) -> R<Self> {
        let conn = Connection::open(path)?;
        conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;")?;
        conn.execute_batch(SCHEMA)?;
        conn.execute_batch("CREATE TABLE IF NOT EXISTS schema_meta(k TEXT PRIMARY KEY, v INTEGER NOT NULL)")?;
        let v: i64 = conn.query_row("SELECT COALESCE((SELECT v FROM schema_meta WHERE k='version'),1)", [], |r| r.get(0))?;
        if v < 2 {
            conn.execute_batch(&format!("BEGIN; {SCHEMA_V2} INSERT OR REPLACE INTO schema_meta(k,v) VALUES('version',2); COMMIT;"))?;
        }
        if v < 3 {
            conn.execute_batch(&format!("BEGIN; {SCHEMA_V3} INSERT OR REPLACE INTO schema_meta(k,v) VALUES('version',3); COMMIT;"))?;
        }
        Ok(Self { conn })
    }

    pub fn audit(&self, actor: &str, action: &str, task: Option<&str>, detail: &str, now: i64) {
        let _ = self.conn.execute("INSERT INTO audit(at,actor,action,task_id,detail) VALUES(?1,?2,?3,?4,?5)",
            params![now, actor, action, task, detail.chars().take(300).collect::<String>()]);
    }

    pub fn audit_tail(&self, n: i64) -> R<Vec<Value>> {
        let mut st = self.conn.prepare("SELECT at,actor,action,task_id,detail FROM audit ORDER BY id DESC LIMIT ?1")?;
        let rows = st.query_map([n], |r| Ok(json!({"at": r.get::<_, i64>(0)?, "actor": r.get::<_, String>(1)?,
            "action": r.get::<_, String>(2)?, "task_id": r.get::<_, Option<String>>(3)?, "detail": r.get::<_, String>(4)?})))?;
        Ok(rows.filter_map(Result::ok).collect())
    }

    #[allow(dead_code, reason = "only used by tests/ledger_test.rs")]
    pub fn create_task(&mut self, title: &str, action: &str, args: Value, now: i64) -> R<Value> {
        self.create_task_for(title, action, args, None, now)
    }

    pub fn create_task_for(&mut self, title: &str, action: &str, args: Value, assignee: Option<&str>, now: i64) -> R<Value> {
        if title.is_empty() || title.chars().count() > MAX_TITLE {
            return Err(LedgerError::BadRequest("title length".into()));
        }
        if !args.is_object() {
            return Err(LedgerError::BadRequest("args must be object".into()));
        }
        if serde_json::to_string(&args).unwrap().len() > MAX_ARGS_BYTES {
            return Err(LedgerError::BadRequest("args too large".into()));
        }
        if action.len() > 64 || !action.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_') {
            return Err(LedgerError::BadRequest("action name".into()));
        }
        let (assignee, manual) = check_assignee(assignee)?;
        let (state, reason, safe) = match capability(action) {
            None => ("blocked", Some("capability_not_registered".to_string()), false),
            Some(s) => match manual { Some(m) => ("blocked", Some(m), s), None => ("queued", None, s) },
        };
        let id = random_id("tsk");
        self.conn.execute(
            "INSERT INTO tasks(id,title,action,args_json,args_digest,state,reason,safe,version,created_at,updated_at,assignee)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8,1,?9,?9,?10)",
            params![id, title, action, args.to_string(), digest(action, &args), state, reason, safe as i64, now, assignee],
        )?;
        self.audit("owner", "task_created", Some(&id), &format!("{action} state={state} assignee={}", assignee.as_deref().unwrap_or("-")), now);
        self.get(&id)
    }

    pub fn get(&self, id: &str) -> R<Value> {
        self.conn
            .query_row("SELECT * FROM tasks WHERE id=?1", [id], row_to_json)
            .optional()?
            .ok_or(LedgerError::NotFound)
    }

    pub fn list(&self, limit: i64) -> R<Vec<Value>> {
        let mut st = self.conn.prepare("SELECT * FROM tasks ORDER BY created_at DESC, id LIMIT ?1")?;
        let rows = st.query_map([limit.clamp(1, 200)], row_to_json)?;
        Ok(rows.filter_map(Result::ok).collect())
    }

    pub fn pending_approvals(&self) -> R<Vec<Value>> {
        let mut st = self.conn.prepare(
            "SELECT nonce,task_id,attempt_id,kind,action,args_digest,expires_at,status,prompt FROM approvals WHERE status='pending'",
        )?;
        let rows = st.query_map([], |r| {
            Ok(json!({"nonce": r.get::<_, String>(0)?, "task_id": r.get::<_, String>(1)?,
                "attempt_id": r.get::<_, String>(2)?, "kind": r.get::<_, String>(3)?,
                "action": r.get::<_, String>(4)?, "args_digest": r.get::<_, String>(5)?,
                "expires_at": r.get::<_, i64>(6)?, "status": r.get::<_, String>(7)?,
                "prompt": r.get::<_, String>(8)?}))
        })?;
        Ok(rows.filter_map(Result::ok).collect())
    }

    /// Expired leases: never started -> queued (safe, nothing ran);
    /// started -> outcome_unknown (side effects uncertain, no auto-retry).
    pub fn sweep(&mut self, now: i64) -> R<usize> {
        let a = self.conn.execute(
            "UPDATE tasks SET state='queued', lease_token=NULL, lease_runner=NULL, lease_expires_at=NULL,
             reason='lease_expired_before_start', version=version+1, updated_at=?1
             WHERE state='leased' AND lease_expires_at < ?1", [now])?;
        let b = self.conn.execute(
            "UPDATE tasks SET state='outcome_unknown', lease_token=NULL, reason='lease_expired_while_running',
             version=version+1, updated_at=?1 WHERE state='running' AND lease_expires_at < ?1", [now])?;
        Ok(a + b)
    }

    pub fn touch_runner(&mut self, runner: &str, now: i64) -> R<()> {
        self.conn.execute(
            "INSERT INTO runners(id,last_seen) VALUES(?1,?2) ON CONFLICT(id) DO UPDATE SET last_seen=?2",
            params![runner, now])?;
        Ok(())
    }

    pub fn runners(&self) -> R<Vec<Value>> {
        let mut st = self.conn.prepare("SELECT id,last_seen FROM runners ORDER BY last_seen DESC")?;
        let rows = st.query_map([], |r| Ok(json!({"id": r.get::<_, String>(0)?, "last_seen": r.get::<_, i64>(1)?})))?;
        Ok(rows.filter_map(Result::ok).collect())
    }

    /// Record that `task_id` must wait for `depends_on` to succeed before it can be claimed.
    #[allow(dead_code, reason = "only used by tests/ledger_test.rs")]
    pub fn add_dep(&self, task_id: &str, depends_on: &str) -> R<()> {
        self.conn.execute("INSERT OR IGNORE INTO task_deps(task_id,depends_on) VALUES(?1,?2)", params![task_id, depends_on])?;
        Ok(())
    }

    /// Kill switch: while paused, `claim` hands out nothing.
    #[allow(dead_code, reason = "only used by tests/ledger_test.rs")]
    pub fn set_paused(&self, paused: bool) -> R<()> {
        self.conn.execute("INSERT INTO control(k,v) VALUES('paused',?1) ON CONFLICT(k) DO UPDATE SET v=?1", [if paused { "1" } else { "0" }])?;
        Ok(())
    }

    /// Atomically lease the oldest queued task. Returns None when idle.
    pub fn claim(&mut self, runner: &str, now: i64) -> R<Option<Value>> {
        if runner.is_empty() || runner.len() > 64 {
            return Err(LedgerError::BadRequest("runner_id".into()));
        }
        self.sweep(now)?;
        self.touch_runner(runner, now)?;
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let id: Option<String> = tx
            .query_row("SELECT id FROM tasks WHERE state='queued' AND (assignee IS NULL OR assignee = 'runner:' || ?1)
                        AND NOT EXISTS (SELECT 1 FROM task_deps d LEFT JOIN tasks p ON p.id = d.depends_on
                                        WHERE d.task_id = tasks.id AND (p.id IS NULL OR p.state <> 'succeeded'))
                        AND NOT EXISTS (SELECT 1 FROM control WHERE k='paused' AND v='1')
                        ORDER BY created_at, id LIMIT 1", [runner], |r| r.get(0))
            .optional()?;
        let Some(id) = id else { return Ok(None) };
        let attempt = random_id("att");
        let lease = random_id("lse");
        let n = tx.execute(
            "UPDATE tasks SET state='leased', attempt_id=?2, lease_token=?3, lease_runner=?4,
             lease_expires_at=?5, reason=NULL, version=version+1, updated_at=?6 WHERE id=?1 AND state='queued'",
            params![id, attempt, lease, runner, now + LEASE_SECS, now],
        )?;
        if n != 1 {
            return Err(LedgerError::Conflict("claim race".into()));
        }
        // An approved grant for this task travels with the lease; it is consumed on `started`.
        let grant: Option<String> = tx
            .query_row("SELECT nonce FROM approvals WHERE task_id=?1 AND kind='native_approval' AND status='approved' AND expires_at>=?2",
                params![id, now], |r| r.get(0)).optional()?;
        tx.commit()?;
        self.audit("runner", "claim", Some(&id), runner, now);
        let mut t = self.get(&id)?;
        t["lease_token"] = json!(lease);
        t["grant_nonce"] = json!(grant);
        Ok(Some(t))
    }

    /// Runner event. Idempotent by event_id; rejects stale lease/attempt.
    pub fn event(&mut self, ev: &Value, now: i64) -> R<Value> {
        let s = |k: &str| ev.get(k).and_then(Value::as_str).unwrap_or("").to_string();
        let (task_id, attempt, event_id, lease, typ) = (s("task_id"), s("attempt_id"), s("event_id"), s("lease_token"), s("type"));
        if event_id.is_empty() || event_id.len() > 80 || task_id.is_empty() {
            return Err(LedgerError::BadRequest("event_id/task_id".into()));
        }
        let payload = ev.get("payload").cloned().unwrap_or(json!({}));
        if payload.to_string().len() > 8192 {
            return Err(LedgerError::BadRequest("payload too large".into()));
        }
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let dup: Option<String> = tx.query_row("SELECT event_id FROM events WHERE event_id=?1", [&event_id], |r| r.get(0)).optional()?;
        if dup.is_some() {
            return Ok(json!({"duplicate": true}));
        }
        /// (state, attempt_id, lease_token, lease_expires_at, action, args_digest)
        type TaskLeaseRow = (
            String,
            Option<String>,
            Option<String>,
            Option<i64>,
            String,
            String,
        );
        let row: Option<TaskLeaseRow> = tx
            .query_row("SELECT state,attempt_id,lease_token,lease_expires_at,action,args_digest FROM tasks WHERE id=?1", [&task_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)))
            .optional()?;
        let Some((state, cur_att, cur_lease, exp, action, adigest)) = row else { return Err(LedgerError::NotFound) };
        if cur_att.as_deref() != Some(attempt.as_str()) || cur_lease.as_deref() != Some(lease.as_str()) {
            return Err(LedgerError::Conflict("stale_lease".into()));
        }
        if exp.unwrap_or(0) < now {
            return Err(LedgerError::Conflict("lease_expired".into()));
        }
        let to = match typ.as_str() {
            "started" => "running",
            "heartbeat" => state.as_str(),
            "succeeded" | "failed" | "waiting_approval" | "waiting_input" | "outcome_unknown" => typ.as_str(),
            _ => return Err(LedgerError::BadRequest("event type".into())),
        };
        if typ != "heartbeat" && !allowed(&state, to) {
            return Err(LedgerError::Conflict(format!("invalid_transition {state}->{to}")));
        }
        if typ == "started" {
            // Approval-gated actions must present a valid grant; consumed exactly once.
            if capability(&action) == Some(false) {
                if let Some(nonce) = payload.get("grant_nonce").and_then(Value::as_str) {
                    let n = tx.execute(
                        "UPDATE approvals SET status='consumed' WHERE nonce=?1 AND task_id=?2 AND kind='native_approval' AND status='approved'
                         AND args_digest=?3 AND action=?4 AND expires_at>=?5",
                        params![nonce, task_id, adigest, action, now])?;
                    if n != 1 {
                        return Err(LedgerError::Conflict("grant_invalid_or_consumed".into()));
                    }
                }
            }
        }
        let mut reason: Option<String> = None;
        if typ == "waiting_approval" || typ == "waiting_input" {
            let kind = if typ == "waiting_approval" { "native_approval" } else { "business_question" };
            let nonce = random_id("apn");
            let prompt = payload.get("prompt").and_then(Value::as_str).unwrap_or("").chars().take(500).collect::<String>();
            tx.execute(
                "INSERT INTO approvals(nonce,task_id,attempt_id,kind,action,args_digest,expires_at,status,prompt,created_at)
                 VALUES(?1,?2,?3,?4,?5,?6,?7,'pending',?8,?9)",
                params![nonce, task_id, attempt, kind, action, adigest, now + APPROVAL_TTL_SECS, prompt, now])?;
            reason = Some(format!("{kind}:{nonce}"));
        }
        let result = if matches!(typ.as_str(), "succeeded" | "failed" | "outcome_unknown") { Some(payload.to_string()) } else { None };
        let release = matches!(typ.as_str(), "succeeded" | "failed" | "waiting_approval" | "waiting_input" | "outcome_unknown");
        tx.execute(
            "UPDATE tasks SET state=?2, version=version+1, updated_at=?3,
               lease_expires_at = CASE WHEN ?4 THEN NULL ELSE ?5 END,
               lease_token = CASE WHEN ?4 THEN NULL ELSE lease_token END,
               result_json = COALESCE(?6, result_json), reason = COALESCE(?7, reason)
             WHERE id=?1",
            params![task_id, to, now, release, now + LEASE_SECS, result, reason])?;
        tx.execute("INSERT INTO events(event_id,task_id,attempt_id,type,payload,created_at) VALUES(?1,?2,?3,?4,?5,?6)",
            params![event_id, task_id, attempt, typ, payload.to_string(), now])?;
        tx.commit()?;
        Ok(json!({"duplicate": false, "task": self.get(&task_id)?}))
    }

    /// Owner decision. kinds: approve|deny (native approval), answer (business question), cancel, retry.
    pub fn decide(&mut self, d: &Value, now: i64) -> R<Value> {
        let s = |k: &str| d.get(k).and_then(Value::as_str).unwrap_or("").to_string();
        let (task_id, kind) = (s("task_id"), s("kind"));
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (state, safe, adigest, action): (String, bool, String, String) = tx
            .query_row("SELECT state,safe,args_digest,action FROM tasks WHERE id=?1", [&task_id], |r| Ok((r.get(0)?, r.get::<_, i64>(1)? == 1, r.get(2)?, r.get(3)?)))
            .optional()?.ok_or(LedgerError::NotFound)?;
        let to: &str = match kind.as_str() {
            "approve" | "deny" | "answer" => {
                let (nonce, att, dg) = (s("nonce"), s("attempt_id"), s("args_digest"));
                let want_kind = if kind == "answer" { "business_question" } else { "native_approval" };
                // Answered business questions never become an execution grant.
                let new_status = match kind.as_str() { "deny" => "denied", "answer" => "answered", _ => "approved" };
                let answer = d.get("answer").and_then(Value::as_str).map(|a| a.chars().take(1000).collect::<String>());
                // Atomic one-shot match on task/run/action/args-digest/expiry/nonce.
                let n = tx.execute(
                    "UPDATE approvals SET status=?1, answer=?2 WHERE nonce=?3 AND task_id=?4 AND attempt_id=?5 AND kind=?6
                     AND args_digest=?7 AND action=?8 AND status='pending' AND expires_at>=?9",
                    params![new_status, answer, nonce, task_id, att, want_kind, dg, action, now])?;
                if n != 1 || adigest != dg {
                    return Err(LedgerError::Conflict("approval_mismatch_or_used".into()));
                }
                if kind == "deny" { "failed" } else { "queued" }
            }
            "assign" => {
                // Re-route a queued task, or release one parked as manual_required. Capability blocks stay blocked.
                let cur_reason: Option<String> = tx.query_row("SELECT reason FROM tasks WHERE id=?1", [&task_id], |r| r.get(0))?;
                let parked = state == "blocked" && cur_reason.as_deref().is_some_and(|r| r.starts_with("manual_required:"));
                if state != "queued" && !parked {
                    return Err(LedgerError::Conflict(format!("not_assignable_from {state}")));
                }
                let (a, manual) = check_assignee(d.get("assignee").and_then(Value::as_str))?;
                let to = if manual.is_some() { "blocked" } else { "queued" };
                tx.execute("UPDATE tasks SET assignee=?2, state=?3, reason=?4, version=version+1, updated_at=?5 WHERE id=?1",
                    params![task_id, a, to, manual.unwrap_or_else(|| "owner:assign".into()), now])?;
                tx.commit()?;
                self.audit("owner", "decision:assign", Some(&task_id), d.get("assignee").and_then(Value::as_str).unwrap_or("-"), now);
                return self.get(&task_id);
            }
            "cancel" => "cancelled",
            "retry" => {
                if !safe {
                    return Err(LedgerError::Conflict("retry_not_safe".into()));
                }
                "queued"
            }
            _ => return Err(LedgerError::BadRequest("kind".into())),
        };
        if !allowed(&state, to) {
            return Err(LedgerError::Conflict(format!("invalid_transition {state}->{to}")));
        }
        tx.execute("UPDATE tasks SET state=?2, version=version+1, updated_at=?3, lease_token=NULL, lease_expires_at=NULL,
                    reason=?4 WHERE id=?1", params![task_id, to, now, format!("owner:{kind}")])?;
        tx.commit()?;
        self.audit("owner", &format!("decision:{kind}"), Some(&task_id), &format!("{state}->{to}"), now);
        self.get(&task_id)
    }
}

fn row_to_json(r: &rusqlite::Row) -> rusqlite::Result<Value> {
    let args: String = r.get("args_json")?;
    let result: Option<String> = r.get("result_json")?;
    Ok(json!({
        "id": r.get::<_, String>("id")?, "title": r.get::<_, String>("title")?,
        "action": r.get::<_, String>("action")?,
        "args": serde_json::from_str::<Value>(&args).unwrap_or(Value::Null),
        "args_digest": r.get::<_, String>("args_digest")?, "state": r.get::<_, String>("state")?,
        "reason": r.get::<_, Option<String>>("reason")?, "attempt_id": r.get::<_, Option<String>>("attempt_id")?,
        "lease_runner": r.get::<_, Option<String>>("lease_runner")?,
        "lease_expires_at": r.get::<_, Option<i64>>("lease_expires_at")?,
        "version": r.get::<_, i64>("version")?,
        "assignee": r.get::<_, Option<String>>("assignee")?,
        "result": result.and_then(|s| serde_json::from_str::<Value>(&s).ok()),
        "created_at": r.get::<_, i64>("created_at")?, "updated_at": r.get::<_, i64>("updated_at")?,
    }))
}
