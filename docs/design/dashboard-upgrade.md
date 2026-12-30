# 대시보드 디자인 업그레이드 — 진단·차이·결과

브랜치 `feat/dashboard-design-upgrade`. 원칙 출처는 [video-analysis.md](video-analysis.md) (P1–P15).
범위: `cloud/src/ui/` 의 화면 구성과 CSS만. API·데이터 흐름·승인 로직·CSP는 그대로다.

## 1. 진단 기준

운영자가 홈을 열었을 때 한눈에(스크롤 없이) 답이 나와야 하는 네 가지:
**에이전트 상태 · 막힌 작업 · 승인 대기 · 비용.**

| 질문 | 전 (1440 px) | 전 (390 px) |
|---|---|---|
| 승인 대기 | 보임. 단 카드 1장이 ≈90 px이고 홈은 4건까지만 | 명령 입력창이 첫 화면을 다 차지. 스크롤해야 보임 |
| 막힌 작업 | 하단 헬스 스트립 `차단·실패 1` (11 px mono) 뿐. 목록으로 가는 길 없음 | 헬스 스트립이 잘려 `불명`·`큐` 가 안 보임 |
| 에이전트 상태 | 홈에 없음. 에이전트 화면은 10행 카드 ×9, 비교하려면 스크롤 | 동일 |
| 비용 | **API에 데이터 없음** (`/api/v1/tasks` 응답에 비용·토큰 필드 없음) | 동일 |

## 2. 원칙 / 현재 / 바꿀 내용

| 원칙 | 현재 | 바꿀 내용 | 반영 |
|---|---|---|---|
| P12 clarify, P11 bolder, P2 | 홈 첫 요소가 명령 입력 카드(≈280 px). 상황 요약 없음 | 홈 맨 위에 **상황 요약 4칸**: 오너 확인 대기 · 막힌 작업 · 실행 중 · 에이전트 신호. 누르면 해결 화면으로 이동. 명령 입력은 "오너 확인 필요" 아래로 | ✅ |
| P7, P13 distill | 승인 카드가 헤더+본문 2단, 종류 라벨을 헤더 오른쪽과 배지에 두 번 표기 | **한 줄 행**: 배지 · 제목 · 담당·단계 · 경과 시간. 라벨 1회 | ✅ |
| P13, P2 | 에이전트 상태는 카드 9장 × 10행. 살아 있는지·일하는지 비교 불가 | **에이전트 표** (신호 · 실행 가능성 · 현재 작업 · 대기 · 가용성), 일하는 순 정렬. 기존 카드는 "에이전트 상세"로 아래 유지 | ✅ |
| P4, P5 | 막힌 작업은 숫자만. "확인 필요" 필터는 승인 대기까지 섞여 11건 | 업무 화면에 **"막힘" 필터**(차단·실패·결과 불명만). 요약 타일이 이 필터로 연결. 막힌 태스크 카드에 기존 `accent-*` 상단선 적용 | ✅ |
| P8 audit, P6 | 입력란 포커스가 테두리 `#1E1F22→#2C2E33` 변화뿐 (≈1.3:1, WCAG 1.4.11 미달). 전역 링 1 px | 모든 컨트롤에 **2 px 포커스 링** `--focus-ring #C8C8CE` (배경 대비 8.5–12.6:1) | ✅ |
| P10 typeset | 섹션 제목 12 px 보조색 < 카드 제목 12–13 px 본문색 (위계 역전) | 섹션 제목 13 px 본문색 `--fs-section` | ✅ |
| P14 adapt, P8 | 390 px에서 헬스 스트립 끝 두 항목 잘림, 스크롤 영역에 키보드 접근 불가 (axe `scrollable-region-focusable`) | 모바일에서 간격 축소·`LEDGER` 라벨 숨김으로 6항목 모두 표시, `tabindex=0` | ✅ |
| P3 facts are real | 비용 표시 없음 | **추가하지 않음.** 서버가 비용을 수집하지 않는다. 지어낸 숫자나 "₩0"을 보이는 건 P3 위반. 필요하면 별도 백엔드 작업 (아래 6절) | ✗ (의도) |

## 3. 선정한 개선 (운영자 효과 순)

1. **상황 요약 4칸 (홈 최상단)** — 네 질문 중 셋(승인·막힘·에이전트)을 첫 화면에서 답한다. 390 px에서도 2×2로 스크롤 없이 보인다. 숫자는 본문색, 상태는 점+라벨로 표시해 색에만 의존하지 않는다. 0이면 회색, 처리할 게 있으면(오너 확인·막힘)만 상태색 틴트.
2. **승인함 한 줄 행** — 1440×900 승인함 첫 화면에 보이는 항목이 6건 → 10건 (같은 데이터). 홈 목록은 4 → 5건 + "나머지 N건 보기". 중복 라벨 제거, 경과 시간 추가.
3. **에이전트 표** — 9개 에이전트의 신호·부하·실행 가능성을 한 화면에서 비교. 일하는 에이전트가 위로.
   - "최근 신호" 판정: `max(last_pull, last_checkin)` 이 `max(3분, 2 × poll_interval_min)` (스케줄 모르면 30분) 안. 나머지는 "조용함"(경고색 아님 — 수동·소비자 에이전트는 원래 조용하다), 기록이 없으면 "신호 없음".
4. **막힘 필터 + 막힌 카드 강조** — 요약 타일 → 정확히 그 건들만. 기존 디자인 시스템의 미사용 `accent-danger/warn/unknown` 을 처음으로 씀.
5. **포커스 링·섹션 위계·모바일 헬스 스트립** — 키보드 사용과 AA, 정보 위계 보정.

## 4. 디자인 시스템 확장 (토큰·컴포넌트)

- 토큰: `--focus-ring`, `--fs-value` (22 px), `--fs-section` (13 px)
- 컴포넌트: `.glance` / `.glance-tile` (+`.glance-attn.st-warn|danger`), `.row-list` / `.list-row`, `.roster` (기존 미사용 `.table-wrap`·`table`·`.signal-dots` 활용)
- JS 공용 함수: `agentExec(a)` (실행 가능성, 기존 인라인 로직 추출), `agentSignal(a)` (생존 신호)
- 스펙 문서 [ui-design-spec.md](../ui-design-spec.md) 2·5절에 반영

## 5. 검증

| 항목 | 명령 | 결과 |
|---|---|---|
| Rust | `cargo test --locked` | 7 + 15 통과 |
| Lint | `cargo clippy --locked --all-targets` | 경고 0 |
| 빌드 | `cloud/node_modules/.bin/wrangler deploy --dry-run --outdir /tmp/acp-build` | 성공, 212.82 KiB / gzip 58.18 KiB (배포 안 함) |
| contract (DO) | `node scripts/contract-test.mjs http://127.0.0.1:8787` | 53/53 |
| contract (agentd) | `scripts/test-all.sh` 내 | 40 통과, 1 skip |
| e2e-runner | `node scripts/e2e-runner.mjs …` | 17/17 |
| phase31 (UI 테스트 10개 포함) | `node scripts/phase31-test.mjs …` | 138/138 (`PLANNER_BUNDLE` 없이 — 정책 단위 20개 제외, 변경 전과 동일 조건) |
| oauth | `node scripts/oauth-test.mjs …` | 20/20 |
| 접근성 | axe-core 4, WCAG 2A/AA/2.1AA/2.2AA, 홈·승인함·업무·에이전트 × 1440/390 | 위반 0 (변경 전 390 px에서 `scrollable-region-focusable` 1건) |
| 레이아웃 | 1440 / 390 px 가로 넘침 | 0 px, 콘솔 오류는 로그인 전 401 1건뿐(기존과 동일) |

로컬 `wrangler dev` 는 임시 secret(`.dev.vars`, gitignore)과 격리된 `--persist-to` 상태로 돌렸다. 실제 credentials는 건드리지 않았다.
`test-all.sh` 1회차에서 DO contract의 `totp valid code -> session` 이 401로 실패했는데, 직전 실행과 같은 30초 TOTP 구간 재사용(리플레이 차단) 때문이다. 31초 뒤 단독 재실행 53/53.

## 6. 남은 위험·한계

- **비용은 여전히 안 보인다.** 네 질문 중 하나는 미해결. 해결하려면 runner/에이전트가 사용량을 보고하는 필드와 원장 집계가 필요하다 (API·스키마 변경 → 이 작업 범위 밖, 오너 결정 필요).
- **"최근 신호" 기준은 휴리스틱**이다. `poll_interval_min` 이 없는 소비자 에이전트(duet·dot·muse)는 30분 창을 쓴다. 실제 운영 주기와 다르면 "조용함"이 과하게 뜰 수 있다.
- 요약 타일의 "막힌 작업"은 최근 100건 기준(헬스 스트립과 같은 범위)이다.
- 홈 순서 변경(명령 입력이 아래로)은 운영자 습관을 바꾼다. 도메인 화면의 명령 입력은 그대로 맨 위.
- 실기기 iOS Safari 미확인 (Chrome headless 390 px 에뮬레이션만).

## 7. 스크린샷

`docs/design/screenshots/` — 같은 데이터·같은 스크립트로 전/후 촬영.

| 화면 | 전 | 후 |
|---|---|---|
| 데스크톱 홈 1440×900 | `before-desktop-home.png` | `after-desktop-home.png` |
| 데스크톱 승인함 | `before-desktop-inbox.png` | `after-desktop-inbox.png` |
| 데스크톱 에이전트 | `before-desktop-agents.png` | `after-desktop-agents.png` |
| 키보드 포커스 | `before-desktop-focus.png` | `after-desktop-focus.png` |
| 모바일 홈 390×844 | `before-mobile-home.png` | `after-mobile-home.png` |
| 모바일 에이전트 | `before-mobile-agents.png` | `after-mobile-agents.png` |

## 8. PR 본문 초안

> 제목: `feat(ui): triage-first dashboard — glance bar, one-line inbox, agent roster`
>
> **무엇**: 대시보드 첫 화면을 "운영자가 지금 처리할 것" 중심으로 재배치했다. API·데이터·승인 흐름·CSP 변경 없음 (`cloud/src/ui/` 만).
>
> - 홈 최상단 상황 요약 4칸 (오너 확인 대기 / 막힌 작업 / 실행 중 / 에이전트 신호) — 누르면 해당 화면·필터로 이동
> - 승인함 한 줄 행 (중복 라벨 제거, 경과 시간) — 1440×900 첫 화면 6 → 10건
> - 에이전트 표 (신호·실행 가능성·현재 작업·대기·가용성), 기존 카드는 아래 "상세"로 유지
> - 업무 "막힘" 필터, 막힌 태스크 카드 강조 (기존 `accent-*`)
> - 2 px 포커스 링(입력란 포함), 섹션 제목 위계, 모바일 헬스 스트립 잘림·키보드 접근 수정
>
> **근거**: [docs/design/video-analysis.md](docs/design/video-analysis.md) (원칙 + 타임스탬프), [docs/design/dashboard-upgrade.md](docs/design/dashboard-upgrade.md) (원칙/현재/변경 표)
>
> **검증**: cargo test 7+15, clippy 0, wrangler dry-run 빌드, contract 53/53, e2e 17/17, phase31 138/138, oauth 20/20, axe WCAG 2.2 AA 위반 0 (1440/390).
>
> **스크린샷**: `docs/design/screenshots/{before,after}-{desktop-home,desktop-inbox,desktop-agents,desktop-focus,mobile-home,mobile-agents}.png`
>
> **남은 것**: 비용은 서버가 수집하지 않아 표시하지 않음 (백엔드 작업 필요). 에이전트 "최근 신호" 기준은 휴리스틱. 배포는 별도 승인 후 `wrangler deploy` (스키마 변경 없음, `wrangler rollback` 으로 원복 가능).
>
> 🤖 Generated with [Claude Code](https://claude.com/claude-code)

## 9. 후속 수정 (fix/dashboard-nits, Sentinel 지적 3건)

| # | 문제 | 수정 | 회귀 검사 |
|---|---|---|---|
| 1 | `input_gate:` 보류 태스크가 `stClass` 에서 danger → "막힌 작업"과 "오너 확인 대기"에 이중 집계 | 승인함과 같은 술어 `isGateHold()` 로 warn 분류. 헬스 스트립에서도 "차단·실패" → "대기·승인"으로 옮겨 셈 | `scripts/ui-logic-test.mjs` (gate reason 4종, taskTally, 이중 집계 없음) |
| 2 | "에이전트 신호 n/m" 분모에 `enabled:false`(gemini) 포함 | `signalTally()` — 분자·분모 모두 자동 실행 대상만. 제외 수는 부제에 "수동 N 제외" | 같은 파일 (fixture + `config/agents.json` 분모 = enabled 수) |
| 3a | 모바일 에이전트 표 가로 스크롤 단서 없음 | 가려진 쪽 가장자리에만 페이드 (`.table-scroll.more-left/right`, 스크롤·리사이즈 때 갱신). 포커스 링은 바깥 래퍼로 옮겨 페이드에 가리지 않음 (`:has` 미지원 브라우저는 기존 링 유지) | 스크린샷 + axe |
| 3b | 승인함 행이 `div role=button` + `aria-current` | 네이티브 `<button>` (Enter/Space 기본 동작, 수동 keydown 제거). `aria-current="true"` 는 "상세 창이 보여 주는 항목"이라는 뜻으로 유지 (사이드 nav 와 같은 규칙), `aria-controls="detailPane"` 추가 | 같은 파일 (정적 검사) + axe (선택 상태 포함) |

스크린샷: `docs/design/screenshots/nits-{before,after}-{desktop-home,mobile-home,mobile-agents,desktop-inbox-focus}.png`, `nits-after-mobile-agents-{scrolled,focus}.png`.
