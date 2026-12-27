# UI v2.1 통합 보고

브랜치 `feat/ui-v2-1`. 디자인 스펙은 [ui-design-spec.md](ui-design-spec.md)에 있다.
범위는 대시보드 프런트엔드 교체와, 그것을 위한 읽기 전용 응답 필드 추가까지다. 아키텍처·권한·secret·runner·자동화·데이터는 건드리지 않았다.

## 1. 프로토타입에서 버린 것

| 프로토타입 | 처리 |
|---|---|
| 하드코딩된 `state` (태스크, 승인, 워크스페이스, 가짜 digest) | 삭제. `GET /api/v1/tasks` 와 `GET /api/v1/requests` 실데이터만 사용 |
| 세션 모달 (이메일, owner/auditor 역할 선택) | 삭제. 서버 TOTP / owner token 로그인. auditor 역할은 백엔드에 없다 |
| NL 입력 → "Atlas" 배정 가짜 태스크 | `POST /api/v1/requests`. 배정은 planner와 정책이 결정하고 화면은 결과만 보인다 |
| Approve/Reject 가짜 성공 토스트 | 실제 `/api/v1/decisions`. 서버 결과(`released`/`owner_manual`/`manual_required`)에 따라 문구가 다르다 |
| "Simulate inputs_changed_reload" 버튼 | 삭제. 실제 digest 변화와 409 응답으로 처리 |
| 단일 인라인 `<script>` | `/app.js`로 분리. CSS는 `/app.css`. CSP 변경 없음 |

## 2. 기존 UI 대비 변경 목록

**유지 (기능 회귀 없음)**
- 로그인 (TOTP, 자동 제출 / owner token), 로그아웃, 수동 새로고침
- 자연어 요청과 "규칙 기반만" 옵션, 요청 중지
- 계획의 목표·완료 조건·승인 필요 단계·경고, 단계별 배정 근거·결과·실패 사유
- 외부 작용 승인: 전체 payload, 숨은 문자 표시, TOTP 재인증, `inputs_digest` 반송, 선행 단계 미완료 안내
- 플랫폼 승인과 업무 질문 응답, 태스크 취소·재배정·재시도, 수동 태스크(등록 Action만)
- 일시정지/재개, runner와 에이전트 목록, 감사 로그 30건, 60초 폴링 (탭이 숨겨지면 정지)

**추가**
- 3열 / 2열 / 1열 반응형 셸, 하단 탭, 승인함(종류별 분리)과 상세 패널
- 9단계 파이프라인 표시 (접수 → … → 결과). 실제 상태에서 계산한 값이다
- 도메인 워크스페이스 8개: capability 태그와 pack에서 계산하는 클라이언트 뷰. 새 백엔드 없음
- 에이전트 카드에서 실행 가능성과 생존 신호를 분리 (마지막 pull / check-in / 가용성 / 현재 작업 / 대기 수 / 예약)
- 헬스 스트립: 승인 대기를 완료로 세지 않음. 로그인 실패 시도 10건 표시. 계획 보완 질문(`needs_info`) 처리 경로
- PAUSE ALL의 실제 범위 문구, 통신 실패 배너 (마지막 상태임을 표시)
- 입력 중 폴링 재렌더 보류. `/favicon.ico` 204 (콘솔 404 제거)

**버그 수정 (기존 UI에도 있던 것)**
- 틀린 재인증 코드(401 `totp_required`)를 세션 만료로 처리해 로그인 화면으로 튕기던 문제. 기존 UI에서는 "인증 코드가 틀렸습니다" 안내가 나올 수 없었다
- 새 탭에서 CSRF 토큰이 없을 때(403 `csrf`) 원인 불명 오류만 뜨던 문제 → 재로그인으로 안내
- `alert()` 제거 → 인라인 상태 문구와 토스트

## 3. API 연동 상태

| 화면 기능 | API | 상태 |
|---|---|---|
| 로그인 / 로그아웃 / 방식 조회 | `POST /api/v1/login`, `POST /api/v1/logout`, `GET /api/v1/login-methods` | 연동 (변경 없음) |
| 원장 스냅샷 | `GET /api/v1/tasks` | 연동. `agents[]` 에 읽기 전용 필드 추가: `connection`, `last_pull`, `last_checkin`, `availability`, `current_task`, `queued` |
| 요청·계획 | `GET /api/v1/requests` | 연동 (변경 없음) |
| 자연어 요청 / 중지 | `POST /api/v1/requests`, `POST /api/v1/requests/cancel` | 연동 |
| 외부 작용 승인·거절 | `POST /api/v1/decisions` `approve_effect{totp, inputs_digest}` / `deny_effect` | 연동 |
| 플랫폼 승인 / 업무 질문 | `decisions` approve · deny · answer (nonce · attempt · args_digest) | 연동 |
| 취소 / 재배정 / 재시도 | `decisions` cancel · assign · retry | 연동 |
| 수동 태스크 | `POST /api/v1/tasks` | 연동 |
| 일시정지 | `POST /api/v1/control {paused}` | 연동 |
| 계획 보완 답변 | — | **API 없음.** 보완 문장을 붙여 새 요청으로 접수하는 방식 |
| 에이전트 토큰 발급 / OAuth 페어링 | `/api/v1/agents/token`, `/api/v1/oauth/pair` | UI 미노출 (기존과 동일, CLI 전용) |
| 예약 실행 실제 시각 | — | **확인 불가.** Orca / 외부 앱 스케줄은 서버가 모른다. `poll_interval_min` 만 표시 |

## 4. 보안 점검 (약화 없음)

- CSP 원문 동일: `script-src 'self'`, 인라인 스크립트 없음, `style-src 'unsafe-inline'` 은 기존 그대로
- HTML 문자열 sink(innerHTML 등) 0건, 외부 URL 0건, eval 0건. 테스트로 강제한다
- 승인은 서버가 발급한 `inputs_digest` 를 그대로 반송한다. 1회성, TOTP 재인증, 5회/15분 잠금은 서버 소관이라 변경 없음
- TOTP 입력을 비우는 시점: 대상 변경, digest 변경, 실패 후
- 입력 검사 차단은 화면에서 해제할 수 없다
- 새 엔드포인트: `GET /app.css` (정적), `GET /favicon.ico` (204). 둘 다 `SEC_HEADERS` 적용, 인증 불필요, 데이터 없음

## 5. 테스트 결과 (로컬 `wrangler dev`)

| 묶음 | 결과 |
|---|---|
| phase31 (`PLANNER_BUNDLE` 로 정책 단위 포함) | 158/158. 신규 UI 테스트 9개 포함 |
| contract | 53/53 |
| e2e-runner | 17/17 |
| oauth | 20/20 |
| cargo test | 7 + 15 |
| clippy | 경고 0 |

브라우저(Chrome DevTools, 실데이터):
- 1440 / 768 / 390 px에서 가로 넘침 없음, 콘솔 오류 0
- Lighthouse 접근성 100, Best Practices 100 (favicon 수정 후). SEO 낮음은 의도: `noindex`
- TOTP: 대상 전환 후 비움, 틀린 코드 → 안내 + 비움 + 로그아웃 없음 + 미승인 유지
- PAUSE → 배너, `aria-pressed`, 범위 문구 → 재개. 숨은 문자 `U+200B` → `⟦U+200B⟧` 표시

## 6. 성능 / Cloudflare Free 영향

- 폴링: 60초마다 2요청. 기존과 동일하고 탭이 숨겨지면 정지
- 페이지 로드: `/app.css` 1요청과 favicon 1요청 추가 (압축 후 약 5 KB / 0 B). JS 약 16 KB
- `GET /tasks` 에 SQL 4개 추가. 에이전트별 조회 대신 일괄 조회이고, active 태스크는 `tasks_state` 인덱스를 쓴다. 폴링당 읽는 행 ≈ runner 수 + 에이전트 수 + 활성 태스크 수
- Worker 번들: HTML / CSS / JS를 text module로 포함 (wrangler `Text` 규칙). 별도 Assets 바인딩·유료 기능 없음. 추가 비용 0

## 7. 미구현 / 한계

- 계획 보완 질문 전용 답변 API 없음 → 새 요청으로 우회
- 도메인 분류는 클라이언트 휴리스틱 (capability → 도메인). 커리어 / SNS / 메일은 해당 capability를 가진 에이전트가 없으면 "수동 처리"로 보인다
- 예약 실행 시각은 서버가 모른다
- auditor 등 다중 역할: 백엔드에 없음 (owner 단일)
- 파이프라인의 "검증" 단계 판정은 `capability=verify` 단계 성공 여부로 근사한다
- 실 iOS Safari 기기 확인은 하지 않음 (Chrome 모바일 에뮬레이션만)

## 8. 실행 / 배포

```bash
cd cloud && npx wrangler dev --port 8787          # 로컬
node scripts/phase31-test.mjs http://127.0.0.1:8787
node scripts/contract-test.mjs http://127.0.0.1:8787
node scripts/e2e-runner.mjs http://127.0.0.1:8787
node scripts/oauth-test.mjs http://127.0.0.1:8787
# 운영 배포 (별도 승인 후, main 병합 뒤):
cd cloud && npx wrangler deploy
```

롤백: 이전 Worker 버전으로 `wrangler rollback`. 스키마 변경이 없으므로 데이터 영향은 없다.
