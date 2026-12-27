# Capability matrix (2026-12-27)

정본 데이터: `config/agents.json`. 이 표는 요약이다.

| id | platform | role | 실제 연동 | trigger | 질문/승인 전달 | enabled | 근거 |
|---|---|---|---|---|---|---|---|
| atlas | Orca | 기술 총괄 | 식별만 | manual | manual_required | false | `orca bot list`에 존재 |
| forge | Orca | 소프트웨어 엔지니어링 | 식별만 | manual | manual_required | false | `orca bot list`에 존재 |
| newton | Orca | ML·데이터 | 식별만 | manual | manual_required | false | `orca bot list`에 존재 |
| sentinel | Orca | 보안·QA | **VERIFIED (수동 트리거)** | Orca 터미널에서 orchestration send | manual_required | false | 합성 질문→`ACK <task>` 답장 12초, request/reply ID 일치 (runner 미연동) |
| scout | Orca | 구직 | 식별만 | manual | manual_required | false | cv-agent raw/facts/Notion 수정 금지 가드 |
| duet | Claude | 전략·기획 | UNVERIFIED | unsupported | manual_required | false | 공식 wake API 미확인 |
| dot | ChatGPT | 접수·운영 | UNVERIFIED | unsupported | manual_required | false | 무료 실행 API 없음, 유료 API 제외 |
| muse | 미확정 | 개인 지원·웹 | UNVERIFIED | unsupported | manual_required | false | 인터페이스 미확인 |
| gemini | Gemini | 공개 리서치 | UNVERIFIED | unsupported | manual_required | false | 무료 wake API 미확인 |

## Adapters
| adapter | 상태 | 증거 |
|---|---|---|
| mock (`smoke.*`) | VERIFIED | contract 37/37, e2e 17/17 (live workers.dev) |
| Orca runtime read-only (`orca.status`) | VERIFIED | live e2e에서 `orca status --json` 실행, readiness 필드만 전송 |
| Orca bot round trip | VERIFIED (manual) | `scripts/orca-ask-sentinel.sh`를 Orca 전용 터미널에서 1회 실행. runner 자동 연동은 후속 |

Webhook HTTP 성공은 수임/완료 증거로 취급하지 않는다. MCP 연결만으로 wake가 보장되지 않는다.
