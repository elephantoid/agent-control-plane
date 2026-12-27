<!--
작성 원칙: 리뷰어가 diff를 열기 전에 "왜·무엇·어떻게 검증했나·깨지면 어떻게 되돌리나"를 알 수 있게.
해당 없는 섹션은 지우지 말고 "N/A — 이유"로 남긴다 (빈칸과 "확인함"을 구분하기 위해).
-->

## 요약
<!-- 1~3문장. 이 PR이 머지되면 무엇이 달라지는가 (사용자/운영 관점). -->

## 왜
<!-- 문제, 동기, 관련 이슈·지시서 항목. 대안을 버렸다면 한 줄로 이유. -->

## 변경 사항
<!-- 리뷰 순서대로. 파일 나열이 아니라 "행동 변화" 단위로. -->
-

## 계약·호환성 영향
- [ ] 상태/전이/엔드포인트 변경 없음 — 또는 `src/ledger.rs` **와** `cloud/src/index.ts` 양쪽에 동일하게 반영
- [ ] 스키마 변경 없음 — 또는 `migrations/000N_*.sql` 추가 + `schema_meta` 버전으로 Rust·DO 양쪽 1회 적용, 기존 데이터에서 검증
- [ ] 프로토콜(`x-acp-protocol`) 버전 변경 없음 — 또는 runner/서버 배포 순서 명시
- [ ] `config/agents.json` 변경 시 재빌드 + `wrangler deploy` + `scripts/launchd-install.sh` 수행

## 보안 체크
- [ ] 토큰·쿠키·webhook URL·TOTP secret이 코드/로그/테스트 출력/PR 본문에 없음 (`gitleaks protect --staged` 통과)
- [ ] 새 action은 고정 program/argv, `env_clear`, shell·eval·호출자 지정 cwd 없음
- [ ] 외부 입력(task 텍스트, Orca 출력, webhook 본문)을 지시가 아닌 데이터로 취급
- [ ] 인증 우회·권한 확대·승인 단계 생략 없음 (승인 grant는 일회성, 질문 응답은 grant 아님)
- [ ] 비용 0원 유지 (유료 API·결제수단·유료 플랜 의존 없음)

## 테스트
<!-- 실제로 돌린 명령과 결과 숫자. "통과함"만 쓰지 않는다. 실패·SKIP은 이유와 함께. -->
| 대상 | 명령 | 결과 |
|---|---|---|
| Rust | `cargo test --locked` | |
| 계약 (local agentd) | `node scripts/contract-test.mjs http://127.0.0.1:8788` | |
| 계약 (local DO) | `node scripts/contract-test.mjs http://127.0.0.1:8787` | |
| 계약 (live) | `./scripts/test-live.sh <URL>` | |
| runner E2E (local DO) | `node scripts/e2e-runner.mjs http://127.0.0.1:8787` | |

## 배포·롤백
<!-- 배포 순서(Worker ↔ runner), 배포한 Version ID, 되돌리는 법(이전 Version ID로 `wrangler rollback`, launchd 재설치 등). -->
- 배포:
- 롤백:

## 리스크·남은 일
<!-- 알려진 한계, 의도적으로 미룬 것, 후속 PR. -->
-

## 리뷰어 메모
<!-- 특히 봐줬으면 하는 곳, 판단이 갈렸던 지점. -->
