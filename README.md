# Agent Control Plane v0.1 (Hybrid)

Owner가 폰에서 태스크를 접수하면 Cloudflare Durable Object가 원장으로 상태를 소유하고, Mac의 `agentd runner`가 outbound polling으로 수임해 **고정된 read-only/synthetic action만** 실행한다.

```
iPhone/브라우저 ──HTTPS(cookie+CSRF)──▶ Worker (workers.dev) ──▶ Durable Object "ledger/main" (SQLite, 유일 원장)
                                                                   ▲
Mac: agentd runner ──outbound HTTPS polling (Bearer runner)────────┘   local SQLite = journal/outbox/cache only
```

- Live: https://agent-control-plane.finnews-rec-worker.workers.dev — 로그인: 인증 앱(Authy/Google Authenticator) 6자리 코드, 비상용 owner token
- 인증 앱 등록: `node scripts/totp-enroll.mjs --qrcode-module <path>/qrcode` → QR 스캔 → `jq -r .totp_secret ~/.agentd/credentials.json | (cd cloud && npx wrangler secret put TOTP_SECRET)`
- Protocol v1: `GET /health` · `GET/POST /api/v1/tasks` · `POST /api/v1/claim` · `POST /api/v1/events` · `POST /api/v1/decisions` (+ `POST /api/v1/login|logout`, 브라우저 전용)

## Quick start

```bash
./scripts/bootstrap.sh                     # build, npm ci, ~/.agentd/credentials.json(0600), cargo test (idempotent)
(cd cloud && npx wrangler dev --ip 127.0.0.1 --port 8787)   # local DO emulation
./scripts/start.sh                         # runner -> http://127.0.0.1:8787 (current session only)
./scripts/start.sh https://agent-control-plane.finnews-rec-worker.workers.dev   # runner -> live
./scripts/stop.sh
./scripts/launchd-install.sh <URL>     # 로그인 시 자동 시작 (LaunchAgent dev.agent-control-plane.runner, log ~/.agentd/logs/runner.log)
./scripts/launchd-uninstall.sh
./scripts/test-all.sh [BASE_URL]           # cargo + contract(local agentd & DO) + runner e2e (loopback)
./scripts/test-live.sh <URL>               # live contract test; pauses the LaunchAgent runner, refuses if real work is queued
```

CLI: `agentd task add --url URL smoke.echo "title" '{"text":"hi"}'`, `agentd task list --url URL`, `agentd serve` (local-mode ledger, 127.0.0.1:8788, 독립 테스트/백업용).

## Actions (registered capabilities)

| action | 내용 | retry |
|---|---|---|
| `smoke.echo` | 텍스트를 inert data로 반환 (≤256B) | safe |
| `smoke.sysinfo` | `uname -sr` | safe |
| `smoke.repo_status` | `git status --porcelain -b`, `AGENTD_REPOS` 허용 루트 안의 canonical path만 | safe |
| `orca.status` | `orca status --json` → readiness 필드만 | safe |
| `smoke.approval_demo` | native approval 1회 소비 후 실행 (부작용 없음) | unsafe |

그 외 action은 접수 시 `blocked(capability_not_registered)`.

## Layout

`src/ledger.rs` 상태기계 · `src/api.rs` local-mode API · `src/runner.rs` journal/outbox/backoff · `src/actions.rs` 보안 게이트 · `migrations/0001_ledger.sql` 공용 스키마 · `cloud/src/index.ts` Worker+DO · `cloud/src/dashboard.ts` 모바일 UI · `config/agents.json` 9개 agent registry · `scripts/` · `docs/`

자세한 내용: [docs/architecture.md](docs/architecture.md), [SECURITY.md](SECURITY.md), [docs/capability-matrix.md](docs/capability-matrix.md), [docs/setup-report.md](docs/setup-report.md).

License: MIT ([LICENSE](LICENSE)).
