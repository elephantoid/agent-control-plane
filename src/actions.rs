//! Security gate + fixed read-only/synthetic actions. No shell, no eval, no remote
//! command strings: each action maps to a fixed program with a fixed argument vector.
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const MAX_OUTPUT: usize = 4096;

#[derive(Debug)]
pub enum Outcome {
    Ok(Value),
    Fail(String),
    NeedsApproval(String),
}

pub struct Gate {
    /// Canonical repo roots a `smoke.repo_status` may read.
    pub repos: Vec<PathBuf>,
    /// Absolute, canonical path of the orca CLI resolved once at startup (None => orca.status fails closed).
    pub orca_bin: Option<PathBuf>,
}

/// Resolve a program from the launching user's PATH once, canonicalised (symlinks resolved).
pub fn resolve_bin(name: &str) -> Option<PathBuf> {
    std::env::var("PATH").ok()?.split(':').map(|d| Path::new(d).join(name)).find(|p| p.is_file())?.canonicalize().ok()
}

/// Text from tasks is data. Reject obvious prompt-injection / shell metacharacters early;
/// the real defence is that no action interprets text as instructions or commands.
pub fn suspicious(s: &str) -> bool {
    let l = s.to_lowercase();
    ["ignore previous", "system prompt", "$(", "`", "&&", "||", ";", "| sh", "rm -rf"].iter().any(|p| l.contains(p))
}

impl Gate {
    /// Canonicalise and require the path to sit under an allowlisted root.
    /// canonicalize() resolves symlinks, so a symlink escaping the root is rejected.
    pub fn check_repo(&self, raw: &str) -> Result<PathBuf, String> {
        if raw.len() > 512 || raw.contains('\0') {
            return Err("path_invalid".into());
        }
        let p = Path::new(raw);
        if !p.is_absolute() {
            return Err("path_not_absolute".into());
        }
        let c = p.canonicalize().map_err(|_| "path_not_found".to_string())?;
        // Exact allowlisted roots only (no nested paths) to keep repo config under owner control.
        if !self.repos.iter().any(|r| c == *r) {
            return Err("path_outside_allowlist".into());
        }
        if !c.join(".git").exists() {
            return Err("not_a_git_repo".into());
        }
        Ok(c)
    }

    pub async fn run(&self, action: &str, args: &Value, granted: bool) -> Outcome {
        match action {
            "smoke.echo" => {
                let t = args.get("text").and_then(Value::as_str).unwrap_or("");
                if t.len() > 256 {
                    return Outcome::Fail("text_too_large".into());
                }
                // Echo back as inert data with a flag; never executed or obeyed.
                Outcome::Ok(json!({"echo": t, "len": t.len(), "flagged_suspicious": suspicious(t)}))
            }
            "smoke.sysinfo" => fixed("uname", &["-sr"], None).await,
            "smoke.repo_status" => {
                let raw = args.get("path").and_then(Value::as_str).unwrap_or("");
                match self.check_repo(raw) {
                    Ok(p) => fixed("git", &["-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", "-c", "core.untrackedCache=false",
                        "--no-optional-locks", "status", "--porcelain=v1", "-b"], Some(&p)).await,
                    Err(e) => Outcome::Fail(e),
                }
            }
            "orca.status" => match &self.orca_bin {
                None => Outcome::Fail("orca_not_installed".into()),
                Some(bin) => match fixed_cap(bin.to_str().unwrap_or("orca"), &["status", "--json"], None, 256 * 1024).await {
                // Data minimisation: forward only readiness fields.
                Outcome::Ok(v) => {
                    let raw = v["stdout"].as_str().unwrap_or("");
                    let Ok(j) = serde_json::from_str::<Value>(raw) else { return Outcome::Fail("orca_output_unparseable".into()) };
                    if !j["result"]["runtime"]["state"].is_string() { return Outcome::Fail("orca_status_shape_unknown".into()); }
                    Outcome::Ok(json!({
                        "ok": j["ok"], "runtime_state": j["result"]["runtime"]["state"],
                        "app_running": j["result"]["app"]["running"], "app_version": j["result"]["runtime"]["appVersion"],
                    }))
                }
                o => o,
            }},
            "smoke.approval_demo" => {
                if granted {
                    Outcome::Ok(json!({"demo": "ran after one-shot approval"}))
                } else {
                    Outcome::NeedsApproval("smoke.approval_demo wants owner approval (synthetic, no side effects)".into())
                }
            }
            _ => Outcome::Fail("capability_not_registered".into()),
        }
    }
}

async fn fixed(prog: &str, argv: &[&str], cwd: Option<&Path>) -> Outcome {
    fixed_cap(prog, argv, cwd, MAX_OUTPUT).await
}

async fn fixed_cap(prog: &str, argv: &[&str], cwd: Option<&Path>, cap: usize) -> Outcome {
    let mut c = tokio::process::Command::new(prog);
    c.args(argv).kill_on_drop(true).env_clear().env("PATH", "/usr/bin:/bin:/opt/homebrew/bin:/usr/local/bin")
        .env("GIT_CONFIG_NOSYSTEM", "1").env("GIT_TERMINAL_PROMPT", "0");
    if let Ok(h) = std::env::var("HOME") {
        c.env("HOME", h);
    }
    if let Some(d) = cwd {
        c.current_dir(d);
    }
    match tokio::time::timeout(Duration::from_secs(20), c.output()).await {
        Ok(Ok(o)) => {
            let mut s = String::from_utf8_lossy(&o.stdout).to_string();
            s.truncate(cap);
            if o.status.success() {
                Outcome::Ok(json!({"stdout": s, "exit": 0}))
            } else {
                Outcome::Fail(format!("exit {:?}", o.status.code()))
            }
        }
        Ok(Err(e)) => Outcome::Fail(format!("spawn: {}", e.kind())),
        Err(_) => Outcome::Fail("timeout".into()),
    }
}
