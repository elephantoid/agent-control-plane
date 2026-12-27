# Architecture

## Source of truth
- **Hybrid mode**: Durable Object `Ledger` (`idFromName("main")`, SQLite) = task/run/approval/lease의 유일 원장.
- **Local SQLite (`~/.agentd/journal.db`)**: journal(감사 기록), outbox(미전송 이벤트), inflight(실행 단계). 원장 아님.
- **Local mode (`agentd serve`, `~/.agentd/local-ledger.db`)**: 독립 테스트/백업 전용 원장. hybrid 원장과 병합하지 않음. 모드 전환은 명시적(러너 `--url` 변경)이며 실행된 작업은 재실행하지 않는다.
- 스키마는 `migrations/0001_ledger.sql` 한 파일을 Rust(`include_str!`)와 Worker(Text module import)가 공유.

## State machine
```
queued → leased → running → succeeded | failed | waiting_approval | waiting_input | outcome_unknown
leased --(lease expired before start)--> queued        running --(lease expired)--> outcome_unknown
waiting_approval --approve--> queued (grant 동반) --deny--> failed
waiting_input --answer--> queued        outcome_unknown/failed --owner retry (safe only)--> queued
blocked (미등록 capability) → cancelled only        * → cancelled (owner, 비종결 상태에서)
```
허용 전이표는 `src/ledger.rs::allowed`와 `cloud/src/index.ts::ALLOWED`가 동일. `scripts/contract-test.mjs`가 두 구현에 같은 assertion을 실행(계약 테스트) — 추후 workers-rs 이식 시 같은 테스트로 검증.

## Runner loop
1. outbox flush (미전송 결과가 있으면 신규 claim 안 함)
2. `POST /claim` → journal `claimed`, inflight 기록 → `started` 이벤트(필요 시 `grant_nonce`) → 원장이 `running`/같은 attempt인지 재확인
3. inflight `executing` → 고정 action 실행 → 결과 이벤트 outbox → flush → inflight 삭제
4. 재시작 시 `executing` 상태 inflight는 `outcome_unknown` 보고(재실행 안 함)
- Poll: idle 60s, 작업 직후 15s, 실패 시 5→600s 지수 backoff.
- Mac sleep/offline: cloud는 접수/조회만, 작업은 `queued` 유지.

## Free-tier budget
Runner 1대 60s polling ≈ 1,440 claim/일 + 이벤트. Workers Free 100k req/일, CPU 10ms/req. DO는 요청당 SQL 수 회. 프로젝트 cap 20,000/일 초과 시 429. Queue/R2/D1/cron/WebSocket 미사용.

## Deferred
WebSocket push, cron/alarm 기반 sweep, workers-rs 이식, Offhand 없는 표준 MCP endpoint, 다중 runner capability 라우팅, launchd 상주.
