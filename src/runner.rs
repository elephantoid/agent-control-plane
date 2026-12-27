//! Hybrid runner: outbound HTTPS polling only. Local SQLite = journal + outbox + cache,
//! never the ledger. Cloud down => no new work, outbox kept. Restart => flush outbox,
//! report crashed in-flight attempts as outcome_unknown (never re-executed).
use crate::actions::{Gate, Outcome};
use crate::ledger::random_id;
use rusqlite::{params, Connection};
use serde_json::{json, Value};
use std::time::Duration;

pub const IDLE_POLL: u64 = 60;
pub const ACTIVE_POLL: u64 = 15;
pub const MAX_BACKOFF: u64 = 600;
/// How often the runner asks which agents have claimable work.
pub const WAKE_EVERY: u64 = 30;
/// Do not re-wake the same agent sooner than this (a woken run needs time to boot and claim).
pub const WAKE_COOLDOWN: i64 = 300;

/// Wakes Orca bot automations directly with `orca automations run <uuid>` (no webhook, no third party).
/// The agent→automation map comes ONLY from the local file ~/.agentd/orca-wake.json; the server
/// supplies agent ids, which are looked up, never executed.
pub struct Waker {
    pub orca_bin: std::path::PathBuf,
    pub map: std::collections::HashMap<String, String>,
    pub last: std::sync::Mutex<std::collections::HashMap<String, i64>>,
}

impl Waker {
    pub fn load(path: &std::path::Path, orca_bin: Option<std::path::PathBuf>) -> Option<Waker> {
        let orca_bin = orca_bin?;
        let v: Value = serde_json::from_slice(&std::fs::read(path).ok()?).ok()?;
        let uuid = regex_lite_uuid;
        let map = v.as_object()?.iter()
            .filter_map(|(k, x)| x.as_str().map(|u| (k.clone(), u.to_string())))
            .filter(|(k, u)| k.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-') && uuid(u))
            .collect::<std::collections::HashMap<_, _>>();
        if map.is_empty() { return None; }
        Some(Waker { orca_bin, map, last: Default::default() })
    }
    /// Which agents to wake now: has claimable work, not already running something, mapped, past cooldown.
    pub fn due(&self, wake: &Value, now: i64) -> Vec<String> {
        let last = self.last.lock().unwrap();
        wake.as_array().into_iter().flatten()
            .filter(|w| w["ready"].as_u64().unwrap_or(0) > 0 && !w["busy"].as_bool().unwrap_or(true))
            .filter_map(|w| w["agent"].as_str().map(str::to_string))
            .filter(|a| self.map.contains_key(a) && last.get(a).is_none_or(|t| now - t >= WAKE_COOLDOWN))
            .collect()
    }
}

fn regex_lite_uuid(u: &str) -> bool {
    let p: Vec<&str> = u.split('-').collect();
    p.len() == 5 && [8, 4, 4, 4, 12].iter().zip(&p).all(|(n, s)| s.len() == *n && s.chars().all(|c| c.is_ascii_hexdigit()))
}

pub struct Journal {
    pub conn: Connection,
}

impl Journal {
    pub fn open(path: &str) -> rusqlite::Result<Self> {
        let conn = Connection::open(path)?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             CREATE TABLE IF NOT EXISTS journal(seq INTEGER PRIMARY KEY AUTOINCREMENT, task_id TEXT, attempt_id TEXT,
               kind TEXT, detail TEXT, at INTEGER);
             CREATE TABLE IF NOT EXISTS outbox(event_id TEXT PRIMARY KEY, body TEXT NOT NULL, sent INTEGER NOT NULL DEFAULT 0, at INTEGER);
             CREATE TABLE IF NOT EXISTS inflight(attempt_id TEXT PRIMARY KEY, task_id TEXT, lease_token TEXT, phase TEXT);",
        )?;
        Ok(Self { conn })
    }
    pub fn log(&self, task: &str, att: &str, kind: &str, detail: &str) {
        let _ = self.conn.execute("INSERT INTO journal(task_id,attempt_id,kind,detail,at) VALUES(?1,?2,?3,?4,?5)",
            params![task, att, kind, detail, now()]);
    }
    pub fn enqueue(&self, body: &Value) {
        let _ = self.conn.execute("INSERT OR IGNORE INTO outbox(event_id,body,at) VALUES(?1,?2,?3)",
            params![body["event_id"].as_str().unwrap_or(""), body.to_string(), now()]);
    }
    pub fn pending(&self) -> Vec<Value> {
        let mut st = self.conn.prepare("SELECT body FROM outbox WHERE sent=0 ORDER BY at").unwrap();
        st.query_map([], |r| r.get::<_, String>(0)).unwrap().filter_map(Result::ok)
            .filter_map(|s| serde_json::from_str(&s).ok()).collect()
    }
    pub fn mark_sent(&self, id: &str) {
        let _ = self.conn.execute("UPDATE outbox SET sent=1 WHERE event_id=?1", [id]);
    }
}

pub fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64
}

pub struct Runner {
    pub base: String,
    pub token: String,
    pub id: String,
    pub http: reqwest::Client,
    pub journal: Journal,
    pub gate: Gate,
    pub waker: Option<Waker>,
}

#[derive(Debug)]
pub enum NetErr {
    Unreachable,
    // Read only through the derived `Debug` in `run_forever`'s `tracing::warn!(?e, ..)`;
    // dead_code ignores derived impls, but the status code is the operational signal in that log.
    #[allow(dead_code, reason = "read via derived Debug in the backoff log")]
    Status(u16),
}

impl Runner {
    async fn post(&self, path: &str, body: &Value) -> Result<Value, NetErr> {
        let r = self.http.post(format!("{}{}", self.base, path)).bearer_auth(&self.token).header("x-acp-protocol", crate::ledger::PROTOCOL).json(body)
            .timeout(Duration::from_secs(20)).send().await.map_err(|_| NetErr::Unreachable)?;
        let code = r.status().as_u16();
        let v: Value = r.json().await.unwrap_or(Value::Null);
        if code == 200 { Ok(v) } else if code == 409 || code == 400 { Ok(json!({"rejected": code, "body": v})) } else { Err(NetErr::Status(code)) }
    }

    async fn get_task(&self, id: &str) -> Result<Value, NetErr> {
        let r = self.http.get(format!("{}/api/v1/tasks?id={}", self.base, id)).bearer_auth(&self.token).header("x-acp-protocol", crate::ledger::PROTOCOL)
            .timeout(Duration::from_secs(20)).send().await.map_err(|_| NetErr::Unreachable)?;
        if r.status().as_u16() != 200 { return Err(NetErr::Status(r.status().as_u16())); }
        r.json().await.map_err(|_| NetErr::Unreachable)
    }

    /// Deliver outbox in order. Duplicates are ignored server-side (event_id), stale ones rejected (409) and dropped.
    pub async fn flush(&self) -> Result<(), NetErr> {
        for ev in self.journal.pending() {
            let id = ev["event_id"].as_str().unwrap_or("").to_string();
            let r = self.post("/api/v1/events", &ev).await?;
            if r.get("rejected").is_some() {
                self.journal.log(ev["task_id"].as_str().unwrap_or(""), ev["attempt_id"].as_str().unwrap_or(""), "event_rejected", &r.to_string());
            }
            self.journal.mark_sent(&id);
        }
        Ok(())
    }

    /// Crash recovery: any attempt that reached `executing` without a terminal record has uncertain side effects.
    pub fn recover(&self) -> usize {
        let rows: Vec<(String, String, String, String)> = {
            let mut st = self.journal.conn.prepare("SELECT attempt_id,task_id,lease_token,phase FROM inflight").unwrap();
            st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))).unwrap().filter_map(Result::ok).collect()
        };
        for (att, task, lease, phase) in &rows {
            if phase == "executing" {
                self.event(task, att, lease, "outcome_unknown", json!({"reason": "runner_restart_mid_execution"}));
            }
            self.journal.log(task, att, "recovered", phase);
            let _ = self.journal.conn.execute("DELETE FROM inflight WHERE attempt_id=?1", [att]);
        }
        rows.len()
    }

    fn event(&self, task: &str, att: &str, lease: &str, typ: &str, payload: Value) {
        let ev = json!({"event_id": random_id("evt"), "task_id": task, "attempt_id": att, "lease_token": lease, "type": typ, "payload": payload});
        self.journal.enqueue(&ev);
    }

    /// One poll cycle. Returns true if a task was processed.
    pub async fn tick(&self) -> Result<bool, NetErr> {
        self.flush().await?; // never claim new work while undelivered results exist
        let r = self.post("/api/v1/claim", &json!({"runner_id": self.id})).await?;
        let Some(t) = r.get("task").filter(|t| !t.is_null()) else { return Ok(false) };
        let (task, att, lease) = (t["id"].as_str().unwrap_or(""), t["attempt_id"].as_str().unwrap_or(""), t["lease_token"].as_str().unwrap_or(""));
        let action = t["action"].as_str().unwrap_or("");
        let grant = t["grant_nonce"].as_str().map(str::to_string);
        self.journal.log(task, att, "claimed", action);
        let _ = self.journal.conn.execute("INSERT OR REPLACE INTO inflight VALUES(?1,?2,?3,'claimed')", params![att, task, lease]);
        self.event(task, att, lease, "started", json!({"grant_nonce": grant}));
        self.flush().await?;
        // Verify the start was accepted before executing (e.g. grant consumed, lease still ours).
        let cur = self.get_task(task).await.unwrap_or(Value::Null);
        if cur["task"]["state"] != "running" || cur["task"]["attempt_id"] != att {
            self.journal.log(task, att, "start_not_accepted", &cur["task"]["state"].to_string());
            let _ = self.journal.conn.execute("DELETE FROM inflight WHERE attempt_id=?1", [att]);
            return Ok(true);
        }
        let _ = self.journal.conn.execute("UPDATE inflight SET phase='executing' WHERE attempt_id=?1", [att]);
        if std::env::var("AGENTD_CRASH_AFTER_START").is_ok() {
            eprintln!("simulated crash mid-execution");
            std::process::exit(99);
        }
        let out = self.gate.run(action, &t["args"], grant.is_some()).await;
        let (typ, payload) = match out {
            Outcome::Ok(v) => ("succeeded", v),
            Outcome::Fail(e) => ("failed", json!({"error": e})),
            Outcome::NeedsApproval(p) => ("waiting_approval", json!({"prompt": p})),
        };
        self.journal.log(task, att, typ, &payload.to_string());
        self.event(task, att, lease, typ, payload);
        let _ = self.journal.conn.execute("DELETE FROM inflight WHERE attempt_id=?1", [att]);
        self.flush().await?;
        Ok(true)
    }

    /// Refuse to work against a ledger speaking another protocol version. Unreachable is not a mismatch.
    pub async fn protocol_check(&self) -> Result<(), String> {
        // Authenticated so it is charged to the runner's bucket. Only an explicit 200 declaring another
        // protocol is fatal; anything else is "unavailable" and left to the backoff loop.
        let Ok(r) = self.http.get(format!("{}/health", self.base)).bearer_auth(&self.token)
            .timeout(Duration::from_secs(10)).send().await else { return Ok(()) };
        if r.status().as_u16() != 200 { return Ok(()); }
        let Ok(v) = r.json::<Value>().await else { return Ok(()) };
        match v["protocol"].as_str() {
            Some(p) if p != crate::ledger::PROTOCOL => Err(format!("ledger protocol {p} != {}", crate::ledger::PROTOCOL)),
            _ => Ok(()),
        }
    }

    /// Ask the ledger who has claimable work and start those Orca automations now.
    pub async fn wake_check(&self) -> Result<usize, NetErr> {
        let Some(w) = &self.waker else { return Ok(0) };
        let r = self.http.get(format!("{}/api/v1/wakeups", self.base)).bearer_auth(&self.token).header("x-acp-protocol", crate::ledger::PROTOCOL)
            .timeout(Duration::from_secs(20)).send().await.map_err(|_| NetErr::Unreachable)?;
        if r.status().as_u16() != 200 { return Err(NetErr::Status(r.status().as_u16())); }
        let v: Value = r.json().await.map_err(|_| NetErr::Unreachable)?;
        let t = now();
        let mut n = 0;
        for agent in w.due(&v["wake"], t) {
            let uuid = w.map[&agent].clone();
            w.last.lock().unwrap().insert(agent.clone(), t); // cooldown starts even if the run fails
            match crate::actions::fixed_cap(w.orca_bin.to_str().unwrap_or("orca"), &["automations", "run", &uuid, "--json"], None, 4096).await {
                Outcome::Ok(_) => { n += 1; tracing::info!(%agent, "woke orca automation"); }
                o => tracing::warn!(%agent, outcome = ?matches!(o, Outcome::Fail(_)), "orca wake failed; cron backstop remains"),
            }
        }
        Ok(n)
    }

    pub async fn run_forever(&self, once: bool) {
        if let Err(e) = self.protocol_check().await {
            tracing::error!(%e, "protocol mismatch; refusing to run");
            std::process::exit(3);
        }
        let n = self.recover();
        if n > 0 {
            tracing::warn!(recovered = n, "journal recovery");
        }
        let mut backoff = 5u64;
        let mut next_wake = 0i64;
        loop {
            if now() >= next_wake {
                next_wake = now() + WAKE_EVERY as i64;
                if let Err(e) = self.wake_check().await { tracing::warn!(?e, "wake check failed"); }
            }
            let sleep = match self.tick().await {
                Ok(true) => { backoff = 5; ACTIVE_POLL }
                Ok(false) => { backoff = 5; if once { return; } IDLE_POLL }
                Err(e) => {
                    // 429/5xx/offline: stop taking work, keep outbox, exponential backoff with cap.
                    tracing::warn!(?e, backoff, "cloud unavailable; holding outbox");
                    if once { return; }
                    let b = backoff; backoff = (backoff * 2).min(MAX_BACKOFF); b
                }
            };
            if once { continue; }
            tokio::time::sleep(Duration::from_secs(sleep.min(if self.waker.is_some() { WAKE_EVERY } else { sleep }))).await;
        }
    }
}

#[cfg(test)]
mod wake_tests {
    use super::*;
    fn w() -> Waker {
        let mut map = std::collections::HashMap::new();
        map.insert("forge".to_string(), "a43b6ed8-afae-42fc-bdca-734120dc5cb4".to_string());
        Waker { orca_bin: "/usr/bin/true".into(), map, last: Default::default() }
    }
    #[test]
    fn wakes_only_mapped_ready_idle_agents_past_cooldown() {
        let k = w();
        let v = json!([{"agent":"forge","ready":1,"busy":false},{"agent":"evil; rm -rf /","ready":1,"busy":false},{"agent":"atlas","ready":1,"busy":false}]);
        assert_eq!(k.due(&v, 1000), vec!["forge".to_string()]);
        assert!(k.due(&json!([{"agent":"forge","ready":1,"busy":true}]), 1000).is_empty());
        assert!(k.due(&json!([{"agent":"forge","ready":0,"busy":false}]), 1000).is_empty());
        k.last.lock().unwrap().insert("forge".into(), 1000);
        assert!(k.due(&v, 1000 + WAKE_COOLDOWN - 1).is_empty());
        assert_eq!(k.due(&v, 1000 + WAKE_COOLDOWN).len(), 1);
    }
    #[test]
    fn uuid_check() {
        assert!(regex_lite_uuid("a43b6ed8-afae-42fc-bdca-734120dc5cb4"));
        assert!(!regex_lite_uuid("a43b6ed8-afae-42fc-bdca-734120dc5cb4 --pairing-code x"));
        assert!(!regex_lite_uuid("--help"));
    }
}
