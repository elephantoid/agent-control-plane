# Capability matrix (2026-12-27, Phase 3.1)

정본 데이터: `config/agents.json` (registry v2). 상태 정의: VERIFIED_AUTO / VERIFIED_SCHEDULED / VERIFIED_MANUAL / UNVERIFIED / BLOCKED / UNSUPPORTED. "자동 실행 검증"은 업무 등록 → 에이전트 수임 → 실행 → 결과 반환이 실제로 확인된 경우만.

| id | platform | capability tags | adapter | enabled | status | 공식 문서 | 계정 사용 가능 | 종단간 자동 검증 |
|---|---|---|---|---|---|---|---|---|
| sentinel | Orca | verify, security | Orca cron */10 + precheck → mailbox | ✅ | **VERIFIED_SCHEDULED** | ✅ (Orca CLI) | ✅ | ✅ 12:20:59Z |
| atlas | Orca | design, code, review | 동일 | ✅ | **VERIFIED_SCHEDULED** | ✅ | ✅ | ✅ 13:24:18Z |
| forge | Orca | code | 동일 | ✅ | **VERIFIED_SCHEDULED** | ✅ | ✅ | ✅ 13:51:14Z (입력 게이트 경유) |
| newton | Orca | data, finance, eval | 동일 | ✅ | **VERIFIED_SCHEDULED** | ✅ | ✅ | ✅ 14:43:33Z (eval) |
| scout | Orca | career | 동일 (+cv-agent/Notion 읽기 전용, 재수집 금지) | ✅ | **VERIFIED_SCHEDULED** | ✅ | ✅ | ✅ 13:22:05Z |
| duet | Claude Duet | strategy, learning, social | 예약 작업 + custom connector → `/api/v1/mcp` | ❌ | UNVERIFIED | 부분 (예약 작업만) | 미확인 | ❌ |
| muse | Meta Muse | personal, web, social | 예약 작업 + connector → `/api/v1/mcp` | ❌ | UNVERIFIED | 미확인 (도움말 본문 미열람) | 미확인 | ❌ |
| dot | ChatGPT | mail, ops | MCP Events (미구현) | ❌ | UNVERIFIED | ✅ (MCP Events) | 미확인 | ❌ |
| gemini | Gemini | research, learning | 예약 작업(Free/Plus 1회/일) | ❌ | UNVERIFIED | ✅ (예약) / ❌ (MCP) | 미확인 | ❌ |

도구 목록(`tools`)은 오너 조직도(Offhand) 기준이며 독립 검증하지 않았다. Orca에는 registry 밖의 봇 2개(똘챙이, SRE — Infrastructure Engineer)도 있다 — 미등록.
