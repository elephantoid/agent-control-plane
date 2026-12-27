mod actions;
mod api;
mod ledger;
mod runner;

use serde_json::{json, Value};
use std::path::PathBuf;
use sha2::Digest;
use std::sync::{Arc, Mutex};

const USAGE: &str = "agentd — Hybrid Agent Control Plane v0.1
USAGE:
  agentd init                         create ~/.agentd/credentials.json (0600) if absent
  agentd serve [--port 8788]          local-mode ledger API on 127.0.0.1 (test/backup mode)
  agentd runner --url URL [--once]    hybrid runner: poll URL, execute allowlisted actions
  agentd task add --url URL [--assignee runner:ID|AGENT] ACTION TITLE [ARGS_JSON]
  agentd task list --url URL
  agentd agent-token issue --agent ID [--url URL]   mint ~/.agentd/agents/ID.token (0600), register hash with ledger
  agentd mailbox check --agent ID [--url URL]       exit 0 = work waiting, 1 = none/paused, 2 = error (precheck)
  agentd mailbox claim --agent ID [--url URL]       lease the next mailbox task, print JSON
  agentd mailbox event --agent ID --task TID --lease L --attempt A --kind started|succeeded|failed|waiting_input
                       [--result-file PATH] [--error TEXT] [--question TEXT] [--url URL]
ENV: AGENTD_URL (default for --url), AGENTD_HOME (default ~/.agentd), AGENTD_REPOS (colon-separated read-only repo roots), RUST_LOG";

fn home() -> PathBuf {
    std::env::var("AGENTD_HOME").map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(std::env::var("HOME").expect("HOME")).join(".agentd"))
}

fn creds() -> Value {
    let p = home().join("credentials.json");
    let s = std::fs::read_to_string(&p).unwrap_or_else(|_| die("no credentials; run `agentd init`"));
    serde_json::from_str(&s).unwrap_or_else(|_| die("bad credentials file"))
}

/// Credentials are only ever sent over https, or plain http to an exact loopback host. No userinfo.
fn check_url(raw: &str) -> String {
    let u = reqwest::Url::parse(raw).unwrap_or_else(|_| die("invalid --url"));
    let loopback = matches!(u.host_str(), Some("127.0.0.1" | "localhost" | "[::1]"));
    let ok = (u.scheme() == "https" || (u.scheme() == "http" && loopback)) && u.username().is_empty() && u.password().is_none();
    if !ok { die("--url must be https:// or http:// to an exact loopback host, without userinfo"); }
    raw.trim_end_matches('/').to_string()
}

fn die(m: &str) -> ! { eprintln!("agentd: {m}"); std::process::exit(2) }

fn flag(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1).cloned())
}

fn valid_agent_id(id: &str) -> bool {
    (1..=32).contains(&id.len()) && id.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
}

fn url_arg(args: &[String]) -> String {
    let raw = flag(args, "--url").or_else(|| std::env::var("AGENTD_URL").ok()).unwrap_or_else(|| die("--url or AGENTD_URL required"));
    check_url(&raw)
}

fn agent_arg(args: &[String]) -> String {
    let id = flag(args, "--agent").unwrap_or_else(|| die("--agent required"));
    if !valid_agent_id(&id) { die("--agent must match ^[a-z0-9_-]{1,32}$"); }
    id
}

/// Read an agent token; refuse files readable/writable by anyone but the owner.
fn read_agent_token(id: &str) -> String {
    use std::os::unix::fs::PermissionsExt;
    let p = home().join("agents").join(format!("{id}.token"));
    let md = std::fs::metadata(&p).unwrap_or_else(|_| die("no agent token; run `agentd agent-token issue`"));
    if md.permissions().mode() & 0o177 != 0 { die("agent token file mode is wider than 0600"); }
    std::fs::read_to_string(&p).unwrap_or_else(|_| die("unreadable agent token")).trim().to_string()
}

fn short_err(e: reqwest::Error) -> String { e.without_url().to_string() }

async fn agent_issue(args: &[String]) {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let id = agent_arg(args);
    let url = url_arg(args);
    let c = creds();
    let owner = c["owner_token"].as_str().unwrap_or_else(|| die("owner_token"));
    let token = format!("agt_{}{}", &ledger::random_id("x")[2..], &ledger::random_id("x")[2..]);
    let sha = ledger::hex(&sha2::Sha256::digest(token.as_bytes()));
    let dir = home().join("agents");
    std::fs::create_dir_all(&dir).unwrap_or_else(|_| die("cannot create agents dir"));
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap_or_else(|_| die("chmod agents dir"));
    let path = dir.join(format!("{id}.token"));
    let tmp = dir.join(format!(".{id}.token.tmp"));
    let _ = std::fs::remove_file(&tmp);
    {
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp).unwrap_or_else(|_| die("cannot write token file"));
        std::io::Write::write_all(&mut f, token.as_bytes()).unwrap_or_else(|_| die("cannot write token file"));
    }
    // Register first; only then replace any existing token file.
    let r = reqwest::Client::new().post(format!("{url}/api/v1/agents/token")).bearer_auth(owner)
        .header("x-acp-protocol", ledger::PROTOCOL).json(&json!({"agent_id": id, "token_sha256": sha}))
        .timeout(std::time::Duration::from_secs(20)).send().await;
    match r {
        Ok(r) if r.status().is_success() => {
            std::fs::rename(&tmp, &path).unwrap_or_else(|_| die("cannot store token file"));
            println!("{}", json!({"agent_id": id, "registered": true, "token_sha256_prefix": &sha[..8]}));
        }
        Ok(r) => { let _ = std::fs::remove_file(&tmp); die(&format!("registration failed: HTTP {}", r.status().as_u16())) }
        Err(e) => { let _ = std::fs::remove_file(&tmp); die(&format!("registration failed: {}", short_err(e))) }
    }
}

async fn mailbox(args: &[String]) {
    let sub = args.get(2).map(String::as_str).unwrap_or("");
    let id = agent_arg(args);
    let url = url_arg(args);
    let tok = read_agent_token(&id);
    let http = reqwest::Client::builder().user_agent("agentd/0.1").timeout(std::time::Duration::from_secs(20)).build().unwrap();
    let req = match sub {
        "check" => http.get(format!("{url}/api/v1/mailbox")),
        "claim" => http.post(format!("{url}/api/v1/mailbox/claim")).json(&json!({})),
        "event" => {
            let need = |n: &str| flag(args, n).unwrap_or_else(|| die(&format!("{n} required")));
            let kind = need("--kind");
            let mut payload = json!({});
            match kind.as_str() {
                "started" => {}
                "succeeded" => {
                    let f = need("--result-file");
                    let t = std::fs::read(&f).unwrap_or_else(|_| die("cannot read --result-file"));
                    let t: String = String::from_utf8_lossy(&t).chars().take(12000).collect();
                    payload = json!({"text": t});
                }
                "failed" => payload = json!({"error": flag(args, "--error").unwrap_or_else(|| "failed".into()).chars().take(500).collect::<String>()}),
                "waiting_input" => payload = json!({"prompt": need("--question").chars().take(500).collect::<String>()}),
                _ => die("--kind must be started|succeeded|failed|waiting_input"),
            }
            let body = json!({"task_id": need("--task"), "lease_token": need("--lease"), "attempt_id": need("--attempt"),
                "event_id": ledger::random_id("evt"), "type": kind, "payload": payload});
            http.post(format!("{url}/api/v1/mailbox/events")).json(&body)
        }
        _ => die(USAGE),
    };
    let resp = req.bearer_auth(tok).header("x-acp-protocol", ledger::PROTOCOL).send().await;
    let r = resp.unwrap_or_else(|e| { eprintln!("agentd: request failed: {}", short_err(e)); std::process::exit(2) });
    let code = r.status().as_u16();
    let v: Value = r.json().await.unwrap_or(Value::Null);
    if sub == "check" {
        if code != 200 { eprintln!("agentd: mailbox HTTP {code}"); std::process::exit(2); }
        let n = v["tasks"].as_array().map_or(0, Vec::len);
        let paused = v["paused"] == true;
        println!("{n} task(s){}", if paused { " (paused)" } else { "" });
        std::process::exit(if n > 0 && !paused { 0 } else { 1 });
    }
    println!("{v}");
    if code != 200 { std::process::exit(2); }
}

fn init() {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let d = home();
    std::fs::create_dir_all(&d).unwrap();
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
    let p = d.join("credentials.json");
    if p.exists() {
        println!("credentials exist: {} (not overwritten)", p.display());
        return;
    }
    let body = json!({"owner_token": ledger::random_id("own"), "runner_token": ledger::random_id("run"), "runner_id": "mac-runner-1"});
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&p).unwrap();
    std::io::Write::write_all(&mut f, serde_json::to_string_pretty(&body).unwrap().as_bytes()).unwrap();
    println!("created {} (0600). Tokens are not printed.", p.display());
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt().with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| "info".into())).init();
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("init") => init(),
        Some("agent-token") if args.get(2).map(String::as_str) == Some("issue") => agent_issue(&args).await,
        Some("mailbox") => mailbox(&args).await,
        Some("serve") => {
            let c = creds();
            let port: u16 = flag(&args, "--port").and_then(|p| p.parse().ok()).unwrap_or(8788);
            let db = home().join("local-ledger.db");
            let st = api::AppState {
                ledger: Arc::new(Mutex::new(ledger::Ledger::open(db.to_str().unwrap()).unwrap_or_else(|e| die(&format!("{e:?}"))))),
                owner_hash: api::hash(c["owner_token"].as_str().unwrap_or_else(|| die("owner_token"))),
                runner_hash: api::hash(c["runner_token"].as_str().unwrap_or_else(|| die("runner_token"))),
                runner_id: c["runner_id"].as_str().unwrap_or("mac-runner-1").to_string(),
            };
            let l = tokio::net::TcpListener::bind(("127.0.0.1", port)).await.unwrap_or_else(|e| die(&e.to_string()));
            tracing::info!(%port, db = %db.display(), "agentd local-mode ledger listening on 127.0.0.1");
            axum::serve(l, api::router(st)).with_graceful_shutdown(async { let _ = tokio::signal::ctrl_c().await; }).await.unwrap();
        }
        Some("runner") => {
            let c = creds();
            let url = check_url(&flag(&args, "--url").unwrap_or_else(|| die("--url required")));
            let repos = std::env::var("AGENTD_REPOS").unwrap_or_else(|_| std::env::current_dir().unwrap().display().to_string());
            let gate = actions::Gate { repos: repos.split(':').filter_map(|r| std::fs::canonicalize(r).ok()).collect(), orca_bin: actions::resolve_bin("orca") };
            let j = runner::Journal::open(home().join("journal.db").to_str().unwrap()).unwrap();
            let r = runner::Runner {
                base: url.trim_end_matches('/').to_string(),
                token: c["runner_token"].as_str().unwrap_or_else(|| die("runner_token")).to_string(),
                id: c["runner_id"].as_str().unwrap_or("mac-runner-1").to_string(),
                http: reqwest::Client::builder().user_agent("agentd/0.1").build().unwrap(),
                journal: j,
                waker: runner::Waker::load(&home().join("orca-wake.json"), actions::resolve_bin("orca")),
                gate,
            };
            tracing::info!(wake = r.waker.as_ref().map(|w| w.map.len()).unwrap_or(0), "orca direct wake (0 = disabled)");
            tracing::info!(url = %r.base, runner = %r.id, "runner start (outbound polling)");
            r.run_forever(args.iter().any(|a| a == "--once")).await;
        }
        Some("task") => {
            let c = creds();
            let raw_url = flag(&args, "--url").unwrap_or_else(|| die("--url required"));
            let url = check_url(&raw_url);
            let assignee = flag(&args, "--assignee");
            let pos: Vec<&String> = args.iter().skip(2)
                .filter(|a| !a.starts_with("--") && **a != raw_url && Some(a.as_str()) != assignee.as_deref()).collect();
            let http = reqwest::Client::new();
            let tok = c["owner_token"].as_str().unwrap_or_else(|| die("owner_token"));
            let resp = match pos.first().map(|s| s.as_str()) {
                Some("add") => {
                    let a: Value = pos.get(3).map(|s| serde_json::from_str(s).unwrap_or_else(|_| die("ARGS_JSON"))).unwrap_or(json!({}));
                    http.post(format!("{url}/api/v1/tasks")).bearer_auth(tok)
                        .header("x-acp-protocol", ledger::PROTOCOL)
                        .json(&json!({"action": pos.get(1).unwrap_or_else(|| die(USAGE)), "title": pos.get(2).unwrap_or_else(|| die(USAGE)), "args": a, "assignee": assignee}))
                        .send().await
                }
                Some("list") => http.get(format!("{url}/api/v1/tasks")).bearer_auth(tok).send().await,
                _ => die(USAGE),
            };
            match resp {
                Ok(r) => println!("{}", r.text().await.unwrap_or_default()),
                Err(e) => die(&format!("request failed: {}", e.without_url())),
            }
        }
        _ => println!("{USAGE}"),
    }
}
