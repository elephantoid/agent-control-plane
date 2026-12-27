# Security model (v0.1 — not production-certified)

## Implemented
- **Credentials**: 별도 랜덤 Owner/Runner 토큰(128-bit). 로컬 `~/.agentd/credentials.json` 0600(디렉터리 0700), cloud는 Worker secret. 토큰은 출력·로그하지 않음. 비교는 SHA-256 후 constant-time.
- **AuthZ fail-closed**: secret 미설정 시 `/health` 외 503. Owner만 create/decide, Runner만 claim/events. 익명은 `/health`(비민감 3필드)만.
- **Browser login**: RFC 6238 TOTP(인증 앱, ±1 step, 각 step 1회만 사용) 또는 비상용 owner token → `__Host-acp` 세션 쿠키(Secure, HttpOnly, SameSite=Strict, 7일, DO에 해시 저장). 로그인 실패 15분 내 10회 → 429 잠금(전역). 쿠키 기반 POST는 Origin 일치 + `X-CSRF-Token` 필수. CSP `script-src 'self'`, nosniff, no-referrer, frame-ancestors none. 데이터는 `textContent`로만 렌더.
- **Ledger integrity**: claim/전이는 DO `transactionSync` / SQLite IMMEDIATE 트랜잭션. `event_id` 중복 무시, `attempt_id`+`lease_token` 불일치·만료 거절, 단조 `version`. 실행 중 lease 만료 → `outcome_unknown`, 자동 재시도 없음. owner 수동 retry도 safe action만.
- **Approvals**: native approval과 business question을 별도 kind로 기록. task/attempt/action/args digest/nonce/expiry 일치 시 원자적 1회 소비(`pending→approved→consumed`).
- **Execution**: shell 없음. action→고정 프로그램·고정 argv, `env_clear`, 20s timeout, 출력 4KB 상한. 경로는 `canonicalize`(symlink 해석) 후 정확한 허용 repo root + `.git` 확인. git은 실행 전 config 전체(1MB, 절단 시 거절)를 검사해 filter/diff/fsmonitor/pager/credential/remote helper/include 키가 있으면 거절, fsmonitor·hooks 비활성, 시스템 config·lazy fetch·transport 차단. 외부 텍스트는 데이터로만 반환(prompt-injection 패턴은 플래그만).
- **Rate limits**: 인증 요청 20,000/일, 익명 5,000/일(검증된 자격증명 기준 분류), 실패한 로그인만 계수: 클라이언트별(IPv4, IPv6 /64) 200/일 + 전체 2,000/일, 두 한도는 조회 후 실패 시에만 함께 증가(유효 owner token은 제외).
- **Limits**: body 16KB(Content-Length 필수, 초과 시 읽기 전 거절), args 4KB, payload 8KB, project daily cap 20,000 req (Workers Free 100k/day보다 낮음), runner 429/5xx/offline 시 신규 작업 중지 + 지수 backoff(상한 600s).
- **Phase 3.1 planning**: LLM output is a proposal only; a deterministic policy engine allows only `agent.work`, registered capability tags, acyclic deps, ≤8 steps; unknown risk ⇒ `external_effect`; side-effect wording (NFKC) ⇒ `external_effect`; `external_effect` is never queued (`approval_required`).
- **Agent mailbox**: per-agent `agt_` tokens (SHA-256 stored, revocable), own tasks only, own daily bucket (2,000); owner kill switch/cancel/token endpoints never capped. Planner calls only `127.0.0.1:11434`.
- **Input gate**: upstream output reaches write-capable agents (Atlas/Forge/Newton) only after a rule check; flagged output goes to an automatic Sentinel review (`VERDICT: APPROVE` releases, anything else blocks); a secret in the output is a hard reject.
- **Effect approval**: external effects run only after a dashboard approval with a fresh TOTP code. The approval is bound to the exact inputs and args, is single use and lasts 24 h. Money movement stays owner-manual even when approved.
- **Audit**: `audit` 테이블에 생성·수임·결정·로그인 성공/실패를 구조화 기록(토큰·쿠키·본문 미기록), 5,000건 상한.
- **Protocol**: `x-acp-protocol` 불일치 거절, runner는 원장 protocol 불일치 시 실행 거부.
- **Network**: runner는 outbound only. `https://` 또는 loopback만 허용. local-mode API는 127.0.0.1 바인딩.

## Known gaps / residual risk
- Owner token 하나가 전체 권한. 회전·다중 기기·폐기 UI 없음 (회전: 새 토큰으로 `wrangler secret put` + credentials 갱신).
- TOTP 단일 요소 로그인은 편의 우선(6자리 + 전역 잠금). 기기 분실 시 `totp-enroll.mjs --rotate` 후 secret 재등록. 전체 세션 강제 로그아웃 UI 없음. 잠금은 전역이라 공격자가 owner를 일시적으로 잠글 수 있음(DoS).
- Runner가 원장 기준 `smoke.*` 이외를 거부하지만, runner 호스트가 장악되면 runner 토큰으로 허위 결과 보고 가능.
- 보안 테스트는 합성 테스트이며 외부 감사·펜테스트 아님.

## Reporting
취약점은 공개 issue 대신 GitHub Security Advisories(private vulnerability reporting)로 보고.
