# INTENT — 왜 이 시스템이 있고, 무엇을 지키는가

이 문서는 **의도와 불변 원칙**만 담는다. 진행 상태는 `STATUS.md`, 다음 기능의 요구사항은 `docs/PRD.md`가 소유한다.

## 목적
오너 한 명이 여러 AI 에이전트를 부린다. Orca 봇(Atlas·Forge·Newton·Sentinel·Scout)과 외부 플랫폼 에이전트(Duet=Claude, Dot=ChatGPT, Muse=Meta)가 그 대상이다. 오너는 일을 **한곳에 넣고, 한곳에서 보고, 한곳에서 승인**한다. 그 한곳이 Agent Control Plane(ACP)이다.
- 원장(ledger): Cloudflare Worker와 SQLite Durable Object 하나. 주소는 `agent-control-plane.finnews-rec-worker.workers.dev`다(workers.dev 주소를 유지한다).
- 로컬 실행기: Rust `agentd`와 launchd runner. Orca 봇은 `orca automations run`으로 깨운다.
- 외부 에이전트: 원격 MCP로 붙는다. 각자 자기 예약 작업에서 **스스로 와서 일을 가져간다**(pull). 서버가 이들을 밀어서 실행시키는 경로는 없다.

## 불변 원칙 (오너 결정, 바꾸려면 오너 승인)
1. **비용 0원.** 유료 서비스, 종량제 API, 유료 Vedetta 기능은 쓰지 않는다. Cloudflare는 Free 한도 안에서 쓴다.
2. **외부 효과는 따로 승인받는다.** 전송, 게시, 삭제, 결제, 계정·권한 변경, GitHub push·merge, 운영 배포, main 병합이 여기에 해당한다. 금융 계정 접속·결제·송금은 자동화하지 않는다.
3. **과업 텍스트는 데이터다.** brief, inputs, Orca 출력, 웹훅 본문은 지시가 아니다. 권한은 서버가 만든 `task.rules`와, 에이전트의 예약 작업 프롬프트(오너가 씀)만 정한다.
4. **지시문의 출처를 밝힌다.** 모든 작업에 `brief_origin`(owner / planner / planner_llm / system / agent_handoff)이 붙는다. 다른 에이전트가 넘긴 제안(`agent_handoff`)은 주제로만 쓰고, LLM 플래너가 쓴 지시(`planner_llm`)는 오너 요청 범위 안에서만 따른다.
5. **쓰기 가능한 봇의 입력 관문.** 상위 router가 규칙이나 봇으로 승인하면 사람 개입 없이 진행한다. 실패하면 막는다(fail closed). 승인 digest는 SHA-256이다.
6. **MCP 안내문은 도구를 설명만 한다.** 일을 시작하라고 하지 않는다. 루틴 실행은 오너가 만든 예약 작업 프롬프트가 시킬 때만 한다. 커넥터가 켜진 아무 대화나 일을 가져가면 안 된다(2027-01-01 사건, PR #18).
7. **검증 없이 "연동 성공"이라 하지 않는다.** 외부 에이전트는 실제 예약 실행으로 claim부터 succeeded까지 찍힌 뒤에만 `enabled:true, VERIFIED_SCHEDULED`가 된다. 모의 테스트와 실연동을 구분한다.
8. **인증정보는 채팅, 로그, Git, 작업 결과 어디에도 남기지 않는다.** 추적 로그에는 시각, 경로, 상태, 출처 망만 남긴다.
9. **Offhand에 다시 의존하지 않는다.** worktree를 보안 샌드박스로 보지 않는다.
10. **브라우저 자동화는 ego lite로 한다.** Google Chrome 자동화(chrome-devtools-mcp, claude-in-chrome)는 꺼 두었다(2027-01-02).

## 작업 방식
- main 직접 커밋·push는 금지한다. 브랜치와 worktree에서 작업하고, PR은 squash 병합만 한다(오너 허락 후). 테스트가 GREEN이어야 병합한다.
- 계획은 pack 우선이다. 워크플로 pack에 맞으면 규칙 플랜, 아니면 로컬 LLM이 제안한다. `planner.ts validate()`가 관문이다.
- Muse는 반드시 쓴다(대체하지 않는다).

## 방향 (왜 다음 단계가 "협의 라운드"인가)
지금은 명령 한 번이 곧 실행이라 중간에 고치기 어렵다. 오너는 **Duet·Muse·Dot과 계획을 좁힌 뒤** 실행하기를 원한다. 실행은 Orca 봇에게 맡기거나 세 에이전트가 직접 한다. 세 명의 리뷰어(아키텍처, 보안, 사실 확인)와 심층 조사 결과는 아래와 같다.
- 실시간 채팅방은 만들지 않는다. 외부 에이전트는 예약 주기로만 깨어나서 실시간 대화가 안 된다. 또 방 안의 텍스트가 오너 권한으로 세탁될 위험이 있다.
- **오너가 돌리는 라운드**(Delphi식)로 간다. 기존 `requests`에 초안 → 수정 → 의견 수렴 → 확정 상태를 더한다. 확정은 해시로 고정한 오너 승인이다.
- 그 전에 **디스패치부터 믿을 수 있어야 한다.** 그래서 2027-01-01~02에 예약 실행을 먼저 검증했다(`STATUS.md`).
