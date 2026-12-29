# UI 디자인 스펙 — Agent Control Plane v2.1

정본 구현: `cloud/src/ui/app.css` (토큰·레이아웃), `cloud/src/ui/index.html` (셸), `cloud/src/ui/client.js.txt` (렌더링).
출처: Gemini 프로토타입 `personal_ai_os_acp_v2_1.html`. 시각 언어만 가져왔고, 목업 데이터와 가짜 성공 처리는 버렸다 (변경 내역은 [ui-v2.1-integration.md](ui-v2.1-integration.md)).

## 1. 원칙 — Matte Monochrome

- 화면 크롬은 무채색 계열만 쓴다. 색은 **상태**를 나타낼 때만 쓴다. 장식용 색·그라데이션·그림자는 없다.
- 상태 색은 ColorBrewer Set2 계열이다. 배지는 채움 0.16, 테두리 0.42, 글자는 원색. 점은 6 px.
- 데이터 밀도 우선: 기본 글자 13 px(모바일 14 px), 숫자·ID·digest는 tabular mono.
- 외부·에이전트 텍스트는 항상 데이터다. textContent로만 렌더링하고, 숨은 문자는 `⟦U+XXXX⟧` 표식으로 보인다.

## 2. 토큰

| 그룹 | 토큰 | 값 | 용도 |
|---|---|---|---|
| 배경 | `--bg-canvas` | `#000000` | 중앙 영역 |
| | `--bg-chrome` | `#070708` | 상단바·사이드바·상세·헬스 스트립 |
| | `--bg-card` | `#0D0D0F` | 카드 |
| | `--bg-elevated` | `#141518` | 활성 내비·토스트 |
| 경계 | `--border` / `--border-strong` | `#1E1F22` / `#2C2E33` | 구분선 / 입력·버튼 |
| 글자 | `--text-primary` | `#EDEDED` | 본문 |
| | `--text-secondary` | `#9A9AA0` | 보조 |
| | `--text-muted` | **`#808085`** | 라벨. 프로토타입 `#66666D`(3.4:1)가 AA에 못 미쳐 4.65:1로 올림 |
| 상태 | `--c-success` | `#66C2A5` | succeeded |
| | `--c-info` | `#8DA0CB` | leased · running · planning |
| | `--c-warn` | `#E5C494` | waiting_* · needs_info · 오너 처리 대기(approval_required / manual_required) |
| | `--c-danger` | `#FC8D62` | failed · rejected · 그 밖의 blocked |
| | `--c-unknown` | `#B3B3B3` | outcome_unknown |
| | `--c-queued` | `#7B8FA6` | queued · planned |
| 서체 | `--font-sans` | 시스템 + Apple SD Gothic Neo / Noto Sans KR | 한글 본문 |
| | `--font-mono` | ui-monospace 계열 | ID · digest · 수치 · 영문 라벨 |
| 치수 | `--topbar-h` 50 · `--sidebar-w` 228 · `--detail-w` 390 · `--health-h` 36 · `--bottomnav-h` 58 | px | 셸 |
| 모서리 | `--radius` 8 · `--radius-sm` 5 | px | 카드 / 버튼·입력 |
| 포커스 | `--focus-ring` | `#C8C8CE` | 모든 컨트롤의 2 px 링 (배경 대비 8.5–12.6:1) |
| 크기 | `--fs-value` 22 · `--fs-section` 13 | px | 요약 수치 / 섹션 제목 (카드 제목보다 위) |

## 3. 타이포그래피

- 본문 13 px / 1.5. 모바일은 14 px. 모바일 입력란은 16 px (iOS 확대 방지).
- 영문 대문자 mono 라벨(`NAVIGATION`, `LEDGER`)은 letter-spacing 0.06em.
- **한글 섹션 제목에는 mono·자간·대문자 변환을 쓰지 않는다** (`.section-title:lang(ko)`, `.inbox-group`). 한글 mono는 자간이 벌어져 읽기 어렵다.
- `word-break: keep-all` — 한국어 줄바꿈은 어절 단위.

## 4. 레이아웃·브레이크포인트

| 폭 | 구성 |
|---|---|
| > 1120 px | 3열: 사이드바(228) · 중앙 · 상세 패널(390, sticky) |
| 769–1120 px | 2열. 상세 패널은 오른쪽 오버레이(`.mobile-open`)로 열림 |
| ≤ 768 px | 1열. 사이드바 대신 하단 탭 5개. 상세는 전체 폭 시트로 열리고 하단 탭과 헬스 스트립 위에 놓임. 브랜드는 `ACP`로 축약. 터치 대상 44 px 이상 |

고정 요소: 상단바(top), 헬스 스트립(bottom, 모바일에서는 하단 탭 위), 하단 탭(모바일).

## 5. 컴포넌트 계층

```
topbar ─ brand · POLL pill(남은 초 / 갱신 중 / 연결 오류 / 탭 숨김) · PAUSE ALL(aria-pressed)
shell
 ├ sidebar ─ nav(홈·승인함·업무·에이전트·더보기, 승인함 대기 수) · 도메인 8개(진행 중 건수)
 ├ center ─ paused-banner(실제 범위 문구) · err-banner(통신 실패) · view
 │   ├ 홈: 상황 요약 4칸(glance) · 오너 확인 필요(한 줄 행) · 새 요청(명령 카드) · 최근 요청 · 도메인 그리드
 │   ├ 승인함: 종류별 그룹 → inbox card
 │   ├ 업무: 요청 카드 · 태스크 필터 칩(진행 중·막힘·확인 필요·끝남·전체) · task card(막힘·대기는 accent-*) · 수동 태스크(등록 Action)
 │   ├ 요청 상세: 원문 · 9단계 파이프라인 · 계획(목표·완료 조건·경고) · 단계 타임라인(배정 근거)
 │   ├ 에이전트: runner 카드 · 에이전트 표(roster) · agent 카드(kv 10행, "상세")
 │   ├ 도메인: 담당 가능 에이전트 · 명령 카드 · 요청 · 개별 태스크
 │   └ 더보기: 세션 · 일시정지 범위 · 로그인 시도 · 감사 로그
 ├ detail ─ 종류별 상세(아래 7절)
health strip ─ LEDGER 완료·실행·대기/승인·차단/실패·불명·큐 (최근 100건)
bottom nav (≤768)
toast (role=status)
```

기본 블록: `glance-tile`, `row-list`/`list-row`, `roster`(table-wrap), `card`(header/body), `badge.st-*`, `dot-*`, `tag-neutral`, `chip`, `btn` / `btn-sm` / `btn-approve` / `btn-reject`, `payload-box` (+`payload-full`), `u-marker`, `totp-grid`, `kv`, `pipeline`, `warn-banner`, `empty`.

## 6. 내비게이션

- 뷰 상태는 클라이언트 메모리에만 둔다(URL 라우팅 없음, 새로고침하면 홈). 이유: 해시에 task id를 남기지 않기 위해서다.
- 사이드바와 하단 탭은 같은 목록. 요청 상세는 '업무', 도메인은 '홈'에 속한 것으로 표시된다.

## 7. 상태 표시

- `stClass(state, reason)` 하나가 배지, 헬스 스트립, 필터의 색을 정한다.
- **승인 요청은 완료로 세지 않는다.** `blocked + approval_required` 는 warn(대기·승인)이다.
- 에이전트 상태는 두 축을 나눠 보인다.
  - **실행 가능성**(registry): `자동·검증됨`(VERIFIED_SCHEDULED) / `자동·연결됨(실행 미검증)`(CONNECTED) / `수동·<status>`
  - **생존 신호**: 마지막 pull(runner 표), 마지막 check-in(agent_seen), 가용성 보고, 현재 작업, 대기 업무
  - 요약·표의 신호 점(`agentSignal`): `max(last_pull, last_checkin)` 이 `max(3분, 2 × poll_interval_min)`(모르면 30분) 안이면 "최근 신호", 넘으면 "조용함"(경고 아님), 기록 없으면 "신호 없음"
- 홈 상황 요약: 숫자는 본문색, 상태는 점+라벨. 0이면 회색, 오너 확인·막힘이 있을 때만 상태색 틴트. 비용은 서버가 수집하지 않아 표시하지 않는다 ([design/dashboard-upgrade.md](design/dashboard-upgrade.md))
- 예약 실행은 서버가 아는 `poll_interval_min` 만 보인다. 외부 앱 자체 스케줄은 "서버에서 확인 불가"로 적는다.

## 8. 상호작용 — 확인 종류 네 가지 + 보조 두 가지

| 종류 | 출처 | 처리 |
|---|---|---|
| 외부 작용 승인 | `blocked approval_required:*` + `approval_view` | 전체 payload(접기·스크롤 없음) → TOTP 6칸 → `approve_effect{totp, inputs_digest}` / `deny_effect` |
| 플랫폼 승인 요청 | `approvals.kind=native_approval` | 프롬프트 표시 → approve/deny (nonce · attempt · args_digest 바인딩) |
| 업무 질문 | `approvals.kind=business_question` | 답변 입력 → `answer` |
| 계획 보완 질문 | `requests.state=needs_info` | planner 질문 목록 → 보완 문장을 홈 입력창에 미리 채움 (전용 API 없음) |
| 수동 처리 필요 | `blocked manual_required:*` | 재배정 / 취소 |
| 입력 검사 차단 | `blocked input_gate:review/rejected` | 화면에서 해제 불가(정책) → 취소 |

TOTP 규칙:
- 대상이 바뀌면(다른 항목 선택) 입력을 비운다.
- 같은 항목의 서버 digest가 바뀌면 입력을 비우고 경고를 띄운다.
- 실패하면 입력을 비운다.
- 6자리가 차기 전에는 승인 버튼이 비활성이다.

편집 보호: 입력 중에는 폴링 결과로 중앙과 상세를 다시 그리지 않고, 포커스가 빠질 때 반영한다.

## 9. 접근성

- 랜드마크: banner / navigation ×2 / main / complementary / contentinfo. 현재 위치는 `aria-current`, 동적 영역은 `aria-live`.
- 모든 입력에 label 또는 aria-label이 있다. TOTP 6칸은 group + 자리별 라벨.
- Lighthouse 접근성 100 (768 px, 실데이터). 대비 AA 이상.
- `prefers-reduced-motion` 을 존중한다.
