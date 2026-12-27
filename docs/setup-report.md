# Setup report — Phase 3.0 v0.1

- Start 2026-12-27T10:36:55Z · End ≈10:52Z (wall clock ~15 min, 60분 상한 내)
- Repo `~/code/agent-control-plane` (신규, local git), branch `feat/phase3-bootstrap`, **미커밋**(커밋은 owner 요청 시)
- 판정: **PASS_LIVE_HYBRID** (2026-12-27 11:28Z 갱신, 초기 판정 PARTIAL). 단, Orca bot 왕복은 Orca 전용 터미널에서 수동 트리거한 것이며 runner 파이프라인에는 아직 연동되지 않음.
- 초기 판정: **PARTIAL** — live hybrid(배포·인증 왕복·offline 복구·보안 테스트)는 PASS. 실제 Orca bot 합성 왕복은 BLOCKED라 PASS_LIVE_HYBRID 기준 미충족.

## Steps
| Step | 결과 | 증거 |
|---|---|---|
| 0 Preflight | PASS | rustc/cargo 1.97.1, node 22.22.3, 캐시 wrangler 4.131.2, Orca 1.4.323 runtime ready, Tailscale 미설치(SKIPPED), 디스크 404G 여유. 승인 3건 일괄 획득 |
| 1 Local core | PASS | `cargo test` 8/8 (상태전이, 중복 수임, 중복 이벤트, stale lease, lease 만료→queued/outcome_unknown, blocked, 1회성 승인, retry 제한) |
| 2 Cloud + dashboard | PASS | `wrangler deploy` → workers.dev. secret 등록 전 `/api/v1/tasks` 503(fail-closed) 확인. 모바일 390×844 로그인 화면 `docs/mobile-login-390x844.png` |
| 3 Adapter/조직 | PARTIAL | 9개 registry `config/agents.json`, Orca bot 8개 식별. Orca runtime read-only(`orca.status`) VERIFIED. Sentinel 합성 질문 BLOCKED(`no_active_sender_terminal`) |
| 4 통합 | PASS | 계약 테스트: local agentd 29/29(+1 SKIP: cookie는 cloud 전용), wrangler dev 37/37, **live 37/37** (`logs/contract-live.log`). Runner e2e: wrangler dev 17/17, **live 17/17** (`logs/e2e-live.log`). 상주 runner live 왕복 1건 succeeded |
| 5 마감 | PASS | 문서/스크립트/lockfile 작성, bootstrap 2회차 exit 0 (`logs/bootstrap-2nd-run.log`) |

Live e2e 범위: echo/sysinfo/repo_status/orca.status 왕복, 허용 경로 밖(`/etc`) 거절, cloud 불통 시 미실행+queued 유지, 재접속 후 1회 실행, runner 2대 동시 polling 시 단일 attempt, 실행 중 crash → 재시작 시 `outcome_unknown`(재실행 없음), native approval 대기→승인→재개, outbox/inflight 비움.
계약 테스트 범위: 무인증/위조 토큰/역할 교차 거절, 크기·스키마 제한, 미등록 capability blocked, stale lease·잘못된 전이·해제 후 이벤트 거절, 중복 이벤트 무시, 승인 digest/nonce 불일치·재사용 거절, unsafe retry 거절, 쿠키 Secure/HttpOnly/SameSite=Strict, Origin/CSRF, CSP.

## Follow-up (2026-12-27, owner 요청)
- TOTP 로그인 추가(Authy/Google Authenticator), 세션 7일, 로그인 잠금. 계약 테스트 local DO 40/40, **live 40/40**.
- Owner 실기기 모바일 로그인(owner token) 확인 완료 → iPhone PENDING 해소.
- 커밋·GitHub 공개 push·MIT 라이선스·launchd 상주: owner 승인 → 완료. Repo https://github.com/elephantoid/agent-control-plane (branch `feat/phase3-bootstrap`, PR 미생성).
- launchd: `dev.agent-control-plane.runner` (바이너리 `~/.agentd/bin/agentd`, KeepAlive). live `orca.status` → `runtime_state: ready` 확인.
- 자동 보안 리뷰 9건 반영: 승인/답변 kind 분리(답변은 실행 grant 불가), TOTP 실패 슬롯 동기 예약(TOCTOU), 잠금은 TOTP에만, 익명/인증 cap 분리, Content-Length 선검사, git `core.fsmonitor`/hooks 비활성 + 정확한 repo root만, URL 파싱 검증(https 또는 정확한 loopback, userinfo 금지).
- 버그 수정: `orca status` 출력이 4KB 절단 후 파싱돼 null 반환 → 전체 파싱(256KB 상한) + 파싱 실패 시 failed. 이전 e2e가 키 존재만 확인해 놓쳤음 → 타입 검증으로 강화.
- 2차 보안 리뷰 반영: quota bucket을 검증된 자격증명 기준으로 선택(위조 헤더는 익명), 로그인은 IP별(CF-Connecting-IP) 한도 + 유효 owner token은 무제한(복구 경로 보장), Content-Length 없는 POST 411, git config 전체 검사(1MB, 절단 시 거절) + 확장 denylist + `GIT_NO_LAZY_FETCH`/`GIT_ALLOW_PROTOCOL=`.
- contract-test의 TOTP 음성 케이스는 실행당 1회 실패만 남김(테스트가 owner TOTP를 잠그지 않도록). 잠금 활성 시 SKIP.
- 테스트: cargo 9/9 + actions 2/2, contract local DO 40/40 · agentd 29/29(+1 SKIP) · **live 40/40**, e2e local DO 17/17. live e2e는 상주 runner와 경합하므로 local DO에서만 실행.

- Orca 합성 왕복(owner 승인): repo를 Orca에 등록(`orca repo add --path`), 전용 터미널 `acp: sentinel synthetic ask` 생성, Sentinel 새 chat에 질문 1회 → 답장 `ACK tsk_f55126693d05d8e57b863c88a4b36e4b` (msg_8834f844b603 → msg_5755efaec2cd, 12초). 기존 bot 설정·Home Chat 변경 없음.

## 원본 지시서 잔여 항목 완료 (2026-12-27 11:45Z)
- **배정(Step 2)**: task `assignee`(없음=아무 runner, `runner:<id>`, registry agent id). 비활성 agent 배정 시 `blocked(manual_required:<id>)`, owner `assign` 결정으로 재배정. 대시보드 배정 선택·카드별 재배정. live에서 `runner:mac-runner-1` 배정 태스크 succeeded.
- **구조화 감사 기록**: `audit` 테이블(task_created, claim, decision:*, login_ok/fail:*), 대시보드 "감사 로그". 비밀값·요청 본문 미기록.
- **API 버전 검사**: `x-acp-protocol` 불일치 400, runner는 시작 시 `/health` protocol 불일치면 종료(exit 3).
- **스키마 v2 마이그레이션**: `migrations/0002_assignee_audit.sql`, `schema_meta` 버전으로 1회 적용(Rust·DO 공통). 기존 live 데이터에 적용 확인.
- **외부 4개 agent 조사(Step 3)**: duet=무료 후보(Claude Code scheduled task API trigger, 미테스트), dot=manual_only, gemini=앱 manual_only, muse=unknown(플랫폼 식별 필요). 출처는 `config/agents.json`.
- 테스트: cargo 14/14 + actions 3/3, contract agentd 39/39(+1 SKIP) · local DO 50/50 · **live 50/50**, e2e local DO 17/17.

## 3차 보안 리뷰 반영 (2026-12-27 11:40Z)
- runner 신원을 자격증명에 바인딩: Worker `RUNNER_ID` var / 로컬 credentials `runner_id`와 다른 `runner_id`로 claim 시 403.
- 감사 로그 보존을 actor별로 분리(익명 2,000 / owner·runner 5,000), 로그인 방식은 실제 검증 분기에서 기록, 로그인 성공은 owner 기록(실패만 익명), 목록은 `audit`(owner·runner)과 `audit_logins`(익명) 분리.
- runner `/health` 확인은 runner 토큰으로 인증, 200이 아닌 응답은 일시 불가로 처리(명시적 protocol 불일치일 때만 종료).
- 계약 테스트가 live에서 실제 작업을 취소하지 않도록: 큐 비우기는 loopback 전용, live는 활성 태스크가 있으면 중단. `scripts/test-live.sh`가 상주 runner를 일시정지 후 실행·재개.
- 테스트: contract agentd 40/40(+1 SKIP) · local DO 53/53 · **live 53/53**, e2e 17/17, cargo 14/14 + actions 3/3.

## 비용
추가 비용 0원 근거: Workers Free 무료 한도 내 저용량(프로젝트 cap 20,000 req/일), DO SQLite·workers.dev만 사용, Queue/R2/D1/유료 API 미사용, 의존성은 crates.io/npm 무료. **Cloudflare 플랜 VERIFIED (2026-12-27 11:47Z)**: 대시보드 Billing › Subscriptions에서 `Workers Free — Active`, `Payment method: No payment method on file` 확인(읽기 전용 열람). 카드가 없으므로 과금 경로 없음.

## 기존 환경 변경 기록
| 항목 | 변경 |
|---|---|
| Orca bots/SOUL/메모리/스케줄 | 없음 (bot 수 불변, 메시지 전송 시도 1회는 Orca가 거절해 전달 안 됨) |
| Offhand, Notion, cv-agent, Git 전역 | 없음 |
| launchd/로그인 항목 | 없음 (runner는 현재 세션 nohup, `logs/runner.pid`) |
| 신규: `~/.agentd/` | credentials.json(0600), journal.db, local-ledger.db |
| 신규: wrangler OAuth 로그인 | `~/Library/Preferences/.wrangler/config/default.enc` |
| 신규: Cloudflare | Worker `agent-control-plane`, DO class `Ledger`, secrets OWNER_TOKEN/RUNNER_TOKEN |
| 툴체인 | subagent가 `rustup component add rust-analyzer` 실행 (승인 ③은 crates/npm 범위였음 — 범위 밖, 되돌리기: `rustup component remove rust-analyzer`) |
| Live 원장 데이터 | 테스트 태스크 다수 잔존(합성 데이터만) |

## Start / stop / logs
- `./scripts/start.sh https://agent-control-plane.finnews-rec-worker.workers.dev` · `./scripts/stop.sh`
- Logs: `logs/runner.log`, `logs/wrangler-dev.log`, `logs/contract-live.log`, `logs/e2e-live.log`

## Rollback (실행하지 않음, 가이드)
- Local: `./scripts/stop.sh && rm -rf ~/code/agent-control-plane ~/.agentd`
- Cloud: `cd cloud && npx wrangler delete agent-control-plane` (DO 데이터 포함 삭제) 또는 이전 버전으로 `npx wrangler rollback`
- Cloud 인증 해제: `npx wrangler logout`

## 남은 작업 / 승인 필요
1. Cloudflare 대시보드에서 플랜(Free)·결제수단 확인 (owner)
2. iPhone 실기기 접속 + owner token 로그인 확인 — PENDING USER CHECK
3. Orca bot 왕복: Orca 터미널 안에서 runner/coordinator 실행 or 공식 bot 트리거 경로 확인 (별도 승인)
4. 커밋 / GitHub push / 공개·라이선스 / launchd 상주 — 각각 별도 승인
5. 토큰 회전 절차, 로그인 rate limit, alarm 기반 sweep — v0.2
