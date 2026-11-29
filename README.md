# k8s-baseline-tests

> **상태: 설계 단계 (v0, 코드 없음).** 설계는 [DESIGN.md](DESIGN.md)(초안 v0.1-rev2)를 참고하세요.

Kubernetes 보안 기준선(**Pod Security Standards**, **NetworkPolicy**, **RBAC 최소권한**)을 Helm 차트 정책 테스트로 만들고, 같은 테스트를 **kind 클러스터에서 실제로 배포해 거부·허용 동작까지 검증**하는 오픈소스 연구 프로젝트입니다.

핵심 질문은 하나입니다. **정적 검사가 "통과"나 "위반"이라고 말할 때, 클러스터는 실제로 그렇게 동작하는가?**

## 왜 필요한가

- Pod Security Admission의 `enforce` 모드는 Deployment 같은 워크로드 리소스가 아니라 그 결과로 생긴 Pod에만 적용됩니다. 그래서 `helm install`은 성공하고 Pod만 만들어지지 않는 일이 생깁니다.
- NetworkPolicy는 이를 구현하는 네트워크 플러그인이 없으면 아무 효과가 없습니다. 정적 검사는 정책이 있는지만 볼 수 있습니다. 구현이 있어도 오류 시 트래픽을 허용하도록(fail-open) 설정된 경우가 있습니다(예: kind 기본 kindnetd).
- RBAC 실효 권한은 집계 역할, 다른 바인딩, 위험 동사(`escalate`, `bind`, `impersonate` 등)에 따라 달라집니다. 매니페스트 하나만 봐서는 알 수 없습니다.
- 런타임 "거부"가 모두 보안 정책 집행은 아닙니다. 일부 조합(예: `privileged: true`와 `allowPrivilegeEscalation: false`를 함께 설정)은 PSA보다 먼저 API 객체 검증에서 거부됩니다.

## 접근 방식

1. **변이 기반 정답**: 프로파일별 준수 기준 차트(영역마다 여러 개)에 목표 통제 하나를 위반하는 변이를 넣습니다. API 검증이 요구하는 동반 변경도 함께 기록합니다. 정답은 (케이스, 통제) 단위 레이블로 두고, 기대 런타임 결과는 Kubernetes 문서 조항을 근거로 미리 기록합니다.
   - **유효성 게이트**: PSA와 어드미션이 없는 네임스페이스에서 `kubectl apply --dry-run=server`를 통과한 변이만 테스트 케이스로 씁니다. API 객체 검증 거부가 "보안 정책 집행"으로 잘못 집계되지 않게 하기 위해서입니다.
2. **정적 검사**: `helm template` 결과를 kube-score, kube-linter, Polaris, Checkov, Trivy, Kubescape, kubesec, Kyverno CLI, Conftest 등으로 검사합니다.
3. **런타임 검증**: kind 클러스터에서 PSA 레벨, Kyverno 어드미션, CNI(kind 기본 kindnetd, Calico, Cilium, 그리고 측정기 검증용 정책 미구현 대조군인 flannel)를 바꿔 가며 설치합니다. 거부(원인 분류 포함)·지연 실패·허용, 연결성 행렬, SubjectAccessReview 결과를 관찰합니다. 요인을 모두 곱하지 않고 영역별로 필요한 요인만 교차합니다.
4. **차이 측정**: 도구의 판정 프로파일과 환경의 집행 프로파일이 같은 조건에서, 정적 사각지대(정적 통과·런타임 거부)와 집행 공백(정적 위반·런타임 허용)을 나눠 측정합니다.

## 핵심 지표 (상세 정의는 DESIGN.md §6)

| 지표 | 의미 |
|---|---|
| Static Precision / Recall / F1, Control Coverage | 정적 도구가 구성상 위반을 얼마나 정확히 찾는가 |
| Enforcement Rate, Deferred Failure Rate | 런타임에서 실제로 막히는가, 막힌다면 언제 막히는가 |
| Disagreement / Blind-Spot / Enforcement-Gap Rate, 양성·음성 일치율, κ·PABAK | 프로파일이 일치하는 조건에서 정적 판정과 런타임 결과의 차이 |
| Invalid Rate | 유효성 게이트를 통과했는데 API 검증에서 거부된 비율(0이어야 정상) |
| NetworkPolicy Matrix Accuracy, False-Open Rate | 기대 연결성 행렬과 관찰 행렬의 일치도, 막혀야 할 트래픽이 열린 비율 |
| Excess Privilege Ratio | 부여된 RBAC 권한 중 필요 없는 권한의 비율 |

## 범위 밖

노드·컨트롤 플레인 구성 점검, 이미지 CVE 스캔, 공급망, 런타임 위협 탐지, 관리형 클라우드 클러스터. 자세한 목록은 DESIGN.md §3.2에 있습니다.

## 윤리와 안전

- 런타임 실험은 **실험자가 소유한 로컬 kind 클러스터에서만** 합니다. kubeconfig 컨텍스트가 `kind-` 클러스터를 가리키고, API 서버가 루프백 주소이며, 노드가 로컬 kind 컨테이너인지를 모두 확인한 뒤에만 실행할 계획입니다.
- 실제 시크릿, 자격 증명, 개인정보, 실제 조직의 설정은 쓰지 않습니다.
- 권한 상승 경로는 "가능한가"만 SubjectAccessReview로 확인합니다. 실제 공격 코드는 작성하지 않습니다.
- 공개 표준, 공개 도구, 공개 차트, 일반 지식만 사용합니다(클린룸).

## 로드맵 요약

| 버전 | 내용 |
|---|---|
| v0.1 | PSS: 변이 케이스, 정적 도구 4개, PSA 런타임, 차이 지표 |
| v0.2 | NetworkPolicy: 참조 평가기, 연결성 행렬, CNI 비교, Kyverno 어드미션 |
| v0.3 | RBAC 최소권한, 공개 차트 코퍼스, 정적 도구 전체 |
| v0.4 | PSA 정책 버전·클러스터 버전·values 민감도, 정답 일치도 |
| v0.5 | 다중 변이, 집행 공백 원인 분류, Gatekeeper |
| v0.6–v0.9 | 제출 형식(어댑터 + 매핑표), HTML 보고서, 지표 정의 동결 |
| v1.0 | 벤치마크 사양 동결과 기준 결과 공개 |

## 라이선스

이 저장소의 코드와 문서는 [MIT License](LICENSE)를 따릅니다. Copyright (c) 2026 CH015. CH015는 저작권자의 공개 GitHub 핸들(`ch015`)입니다.
외부 도구, 정책 라이브러리, 공개 차트, 표준 문서(예: CIS Benchmark)는 각자의 라이선스를 따르며, 원칙적으로 이 저장소에 복사하지 않고 고정 버전으로 참조합니다. 복사가 필요한 경우(예: Apache-2.0 정책 파일)에는 원 저작권 표시와 라이선스 문구를 유지합니다. CIS Benchmark 본문은 복사하지 않습니다(PDF판은 CC BY-NC-SA 4.0이고, CIS 비회원 약관은 웹 게시와 2차 저작물 작성을 따로 제한합니다). 자세한 내용은 DESIGN.md §4를 참고하세요.
