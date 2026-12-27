# Capability matrix (2026-12-27)

정본 데이터: `config/agents.json`. 이 표는 요약이다.

| id | platform | role | 실제 연동 | trigger | 질문/승인 전달 | enabled | 근거 |
|---|---|---|---|---|---|---|---|
| atlas | Orca | 기술 총괄 | 식별만 | manual | manual_required | false | `orca bot list`에 존재 |
| forge | Orca | 소프트웨어 엔지니어링 | 식별만 | manual | manual_required | false | `orca bot list`에 존재 |
| newton | Orca | ML·데이터 | 식별만 | manual | manual_required | false | `orca bot list`에 존재 |
| sentinel | Orca | 보안·QA | **VERIFIED (수동 트리거)** | Orca 터미널에서 orchestration send | manual_required | false | 합성 질문→`ACK <task>` 답장 12초, request/reply ID 일치 (runner 미연동) |
| scout | Orca | 구직 | 식별만 | manual | manual_required | false | cv-agent raw/facts/Notion 수정 금지 가드 |
| duet | Claude | 전략·기획 | 조사: **무료 후보** | Claude Code cloud scheduled task API trigger (preview) | manual_required | false | 구독 쿼터 사용, usage credits OFF 필수, 결과는 run이 Worker 호출. 테스트는 별도 승인 |
| dot | ChatGPT | 접수·운영 | 조사: manual_only | Gmail/Slack/GitHub 이벤트 task만 | manual_required | false | 범용 trigger API 없음, custom MCP는 Business+, OpenAI API는 유료 |
| muse | Meta | 개인 지원·웹 | 식별됨(owner), 조사: manual_only | 공식 외부 trigger API 없음 | manual_required | false | 비공식 보도상 예약 작업 존재, 공식 API·과금 미확인 |
| gemini | Gemini | 공개 리서치 | 조사: manual_only (앱) | 앱 내부 예약만 | manual_required | false | custom MCP는 미국 계정 한정, free API/CLI는 데이터 학습 조건 승인 필요 |

## Adapters
| adapter | 상태 | 증거 |
|---|---|---|
| mock (`smoke.*`) | VERIFIED | contract 37/37, e2e 17/17 (live workers.dev) |
| Orca runtime read-only (`orca.status`) | VERIFIED | live e2e에서 `orca status --json` 실행, readiness 필드만 전송 |
| Orca bot round trip | VERIFIED (manual) | `scripts/orca-ask-sentinel.sh`를 Orca 전용 터미널에서 1회 실행. runner 자동 연동은 후속 |

조사 근거와 출처 URL은 `config/agents.json`의 `reason` 필드. MCP 연결만으로는 어느 서비스도 wake되지 않음.

Webhook HTTP 성공은 수임/완료 증거로 취급하지 않는다. MCP 연결만으로 wake가 보장되지 않는다.
