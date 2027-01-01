# STATUS (as of 2027-01-02 KST)

진행 상태는 이 파일이 소유한다. 의도는 `docs/INTENT.md`, 다음 기능은 `docs/PRD.md`, 연결 절차는 `docs/connect-duet-muse.md`를 본다.

## 운영
- URL: https://agent-control-plane.finnews-rec-worker.workers.dev (Cloudflare Workers Free, DO `Ledger`)
- 마지막 배포: `58ba2867` (PR #18, main `225f53c`). 이 PR(#19)은 병합과 배포 승인 전이다.

## 끝난 것 (최근)
| PR | 내용 |
|---|---|
| #13 | UI v2.1 |
| #14–#16 | 분류 우선(triage-first) 대시보드, UI 잔손질, contract 테스트의 TOTP 수정 (다른 세션) |
| #17 | 지시문 출처 표시 `brief_origin`(owner/planner/planner_llm/system/agent_handoff), 승인·입력 digest를 FNV에서 SHA-256으로 교체, Duet·Dot·Muse를 `enabled:false`로 |
| #18 | MCP `initialize` 안내문은 도구 설명만 함. 루틴은 오너의 예약 작업 프롬프트가 시킬 때만 실행 |
| #19 (이 PR) | Dot 다시 켬(VERIFIED_SCHEDULED), 세 에이전트의 예약 정보 기록, 연결 가이드의 빈도 안내 수정, INTENT/PRD/STATUS 문서 |

## 사건 기록
- **2027-01-01 18:16 KST: 예약 작업이 없는데 Duet probe가 처리됨.**
  - 2시간 동안 `wrangler tail`로 추적했다(시각, 경로, 상태, 출처 망만 기록).
  - MCP 호출은 전부 Anthropic ASN에서 UA `Claude-User`로 왔다. 로컬에서 토큰을 쓴 흔적은 없다.
  - 원인: 커넥터를 켠 Claude 대화가 서버 안내문의 "Routine: …claim…"을 따라 일을 가져갔다. PR #18에서 막았다.
- **2027-01-02: 에이전트 브라우저를 ego lite로 통일.**
  - 원인은 전역 `chrome-devtools-mcp` 플러그인이었다. 한 번 쓰면 Chrome이 자동화 모드로 떴다.
  - 플러그인을 끄고 deny 목록에 넣었다(Atlas 세션이 처리, 백업은 `~/.claude/settings.json.bak-20270102-chrome`).
  - 전역 `~/.claude/CLAUDE.md`에 "브라우저" 규칙을 추가했다.

## 외부 에이전트 예약 실행 검증
| 에이전트 | 예약 작업 | checkin | claim→succeeded | enabled |
|---|---|---|---|---|
| Dot (ChatGPT Plus) | `ACP mailbox · dot`, 하루 1~2회 | 01-02 00:10 예약 실행 | 01-02 00:10 예약 실행 (probe `tsk_e3a468…`) | **true (#19)** |
| Muse (Meta) | cron `ACP mailbox · muse` 09·18시 | 01-02 00:14 | 01-02 00:13 즉시 실행 (probe `tsk_a166b5…`, 대화 안 실행일 수 있음) | false |
| Duet (Claude) | `ACP mailbox · duet`, 매시간 | 01-02 00:00 Run now | 예약 실행으로는 아직 못 봄 (대기 작업 없음) | false |

## 다음 할 일 (순서대로)
1. **오너:** PR #19 병합·배포 승인.
   - 배포 뒤 `config/agents.json`은 바이너리에도 들어가므로 `cargo build --release`와 `scripts/launchd-install.sh`도 해야 한다(AGENTS.md).
2. **Muse:** 01-02 09:00 cron 실행 뒤 Muse의 `last_checkin`이 09시대로 바뀌었는지 확인한다. 바뀌었으면 Muse를 켜는 작은 PR을 낸다.
3. **Duet:** 꺼져 있는 동안 새로 만든 작업은 `manual_required`로 막힌다. 그래서 Duet을 켜는 PR에서 probe를 함께 넣고, 다음 매시간 실행이 처리하는지 본다. 또는 Duet과 Muse를 한 PR로 켠다.
4. **오너(선택):** 예전 Offhand 예약 작업을 정리한다. 루틴과 상관없는 Claude·ChatGPT 대화에서는 ACP 커넥터를 꺼 둔다.
5. **작은 보안 PR:** Sentinel 앞으로 가는 handoff 제안이 입력 관문을 건너뛰는 기존 허점을 막는다.
6. **PRD 구현:** 계획 협의 라운드(F1~F4) → 협의 UI(F5) → "지금" 보기(F6). 각 단계마다 승인을 받는다.
7. **나중에:** Orca 웹훅이나 Claude Routine으로 즉시 깨우기.

## 테스트 실행법
로컬에서 `wrangler dev`(예: :8789)를 띄운 뒤 아래 순서로 돌린다.
1. `PLANNER_BUNDLE=<planner.ts esbuild 번들> node scripts/phase31-test.mjs <URL>`
2. `contract-test.mjs`, `e2e-runner.mjs`, `oauth-test.mjs`, `ui-logic-test.mjs`, `sha256-test.mjs`
3. `cargo test --locked`

라이브 테스트(`test-live.sh`)는 작업이 진행 중이면 일부러 멈춘다.
