# k8s-baseline-tests 설계 문서 (DESIGN.md)

- 상태: **v0.3-rev7.1 (사용자용 스캐너 `kbt scan` 추가, 공개 Helm 차트 4종으로 manifests·cluster 모드 실측)**. rev7.1은 v0.3 구현 독립 검토를 반영했다([rev7.1] 표시, 요약은 §17.9). rev7은 v0.3에서 연구 벤치마크 옆에 실사용 점검 도구를 더한 개정본이다([rev7] 표시, 설계와 실측은 §17). 연구 벤치마크의 설계와 수치는 rev6에서 바뀌지 않았다. rev6은 v0.2 구현 독립 검토를 반영한 개정본이다([rev6] 표시, 요약은 §16.6). rev5는 rev4에 v0.2 구현과 첫 실클러스터 실행 결과를 반영한 개정본이다([rev5] 표시, 요약은 §16). rev4는 v0.1 구현 독립 검토 반영본이다. 구현과 설계가 달라진 점은 §15에 모았다. 이 문서의 "계획" 서술 중 v0.1에서 구현된 것과 아닌 것은 §12 v0.1과 §15에서 구분한다.
- 작성일: 2026-11-29 (개정: 2026-11-29 rev1, 2026-11-29 rev2, 2026-11-29 rev3, 2026-11-29 rev4, 2026-11-30 rev5, 2026-11-30 rev6, 2026-12-02 rev7, 2026-12-02 rev7.1)
- 라이선스: MIT (본 저장소의 코드와 문서. 외부 도구, 표준 문서, 차트는 각자의 라이선스를 따른다. §4 참조)

> **사실 확인 표기 규칙**
> - ✅ **확인**: 1차 출처(저장소 LICENSE 파일, GitHub API 메타데이터, 공식 문서·소스 원문, Crossref/arXiv 메타데이터, Docker Hub API)를 작성일 기준으로 직접 확인함. 확인 방법은 §13 "사실 확인 로그"에 기록.
> - 🔎 **2차 확인**: 웹 검색 결과의 요약 수준에서만 확인함. 원문을 끝까지 읽지 않았음.
> - ⚠️ **미확인**: 일반 지식이나 추정에 기반함. 구현 전에 확인해야 함.
> - ⚖️ **법적 해석 필요**: 사실은 확인했지만 적용 방식이 법적 해석에 달려 있음. 이 문서는 법률 자문이 아님.

## 목차

0. 한 줄 요약 · 1. 배경과 동기 · 2. 연구 질문과 가설(2.1 가설, 2.2 관련 표준·도구·선행 연구) · 3. 범위와 비범위 · 4. 대상 데이터와 라이선스 · 5. 정답 구성(5.1 기준 차트, 5.2 변이와 유효성 게이트, 5.3 정답 표기, 5.4 정답 검증, 5.5 NetworkPolicy, 5.6 RBAC) · 6. 평가 지표 · 7. 실험 설계와 기준선(7.1 요인과 교차 범위, 7.2 기준선, 7.3 실행 절차, 7.4 판정 규칙, 7.5 실행 규모, 7.6 사전 분석 계획) · 8. 아키텍처와 디렉터리 · 9. 재현성 · 10. 언어와 도구 선택 · 11. 윤리·안전, 위험과 한계 · 12. 로드맵 · 13. 사실 확인 로그 · 14. 열린 질문 · 15. v0.1 구현과 설계의 차이 · 16. v0.2 구현과 실측 · 17. v0.3 사용자용 스캐너 [rev7]

---

## 0. 한 줄 요약

Kubernetes 보안 기준선(Pod Security Standards, NetworkPolicy, RBAC 최소권한)을 **Helm 차트에 대한 정책 테스트**로 만들고, 같은 테스트 케이스를 **kind 클러스터에서 실제로 배포해 거부/허용 동작을 관찰**한다. 이를 통해 **정적 검사(렌더링된 매니페스트 분석)의 판정과 런타임 동작이 얼마나, 어떤 경우에 어긋나는지**를 재현 가능하게 측정하는 공개 연구 벤치마크다.

## 1. 배경과 동기

- Helm 차트 보안 검사는 대부분 `helm template` 결과를 정적 분석기(kube-score, Checkov, Kubescape, Polaris, Conftest 등)에 넣는 방식이다. 정적 판정이 "통과"여도 클러스터에서는 거부될 수 있고, 반대로 "위반"으로 표시돼도 실제로는 아무 것도 막히지 않을 수 있다.
- 이 차이가 생기는 구조적 이유가 몇 가지 알려져 있다.
  - **Pod Security Admission(PSA)의 enforce 모드는 워크로드 리소스(Deployment, Job 등)에는 적용되지 않고, 그 결과로 생긴 Pod에만 적용된다.** audit/warn은 워크로드 리소스에도 적용된다 ✅(Kubernetes 문서). 그래서 `helm install`은 성공하고 Pod만 생성되지 않는 상태가 생긴다. 정적 검사는 이 지연된 실패를 표현하지 못한다.
  - **NetworkPolicy는 이를 구현하는 네트워크 플러그인이 없으면 아무 효과가 없다.** 구현이 있어도 정책 처리 시점은 API로 알 수 없고, 처리 전에 만들어진 Pod는 보호 없이 시작될 수 있다 ✅(Kubernetes 문서 "Pod lifecycle" 절). 정적 검사는 "정책이 존재하는가"만 볼 수 있다.
  - **RBAC의 실효 권한**은 ClusterRole 집계(aggregation), 다른 차트나 기본 바인딩, `escalate`/`bind`/`impersonate` 같은 동사에 따라 매니페스트 하나만 봐서는 알 수 없다 ✅(Kubernetes RBAC Good Practices 문서).
  - Helm **values 조합**에 따라 렌더링 결과가 달라진다. 기본값으로만 검사하면 문서화된 값으로 켤 수 있는 위반을 놓친다.
  - **API 객체 검증(validation)** 이 PSA보다 먼저 일부 조합을 거부한다(예: `privileged: true`와 `allowPrivilegeEscalation: false` 동시 설정, Pod 템플릿의 `ephemeralContainers`) ✅(kubernetes v1.37.3 `validation.go`). 런타임 "거부"가 모두 보안 정책 집행은 아니다.
- 선행 연구는 매니페스트·차트의 정적 오설정 빈도, 정적 도구 간 불일치, 지침과 스캐너의 커버리지 차이, 자동 수정 후 기능 회귀를 다뤘다(§2.2). 정적 판정을 **구성상 정답과 런타임 집행 관찰로 함께 검증**하고 그 차이를 지표로 정의한 공개 벤치마크는 찾지 못했다. ⚠️ 미확인: 체계적 문헌 조사는 v0.1 과제다(후보 목록 §2.2).

## 2. 연구 질문과 가설

| ID | 질문 | 핵심 지표(§6) |
|---|---|---|
| **RQ1 정적 정확도** | 정적 도구는 구성상 정답이 알려진 위반을 얼마나 정확히 찾는가? 어떤 통제를 아예 다루지 못하는가? | Control Coverage, Static Precision/Recall/F1, Path Robustness |
| **RQ2 런타임 집행** | 같은 위반을 kind 클러스터에 배포하면 실제로 거부·차단되는가? 집행 지점(PSA, Kyverno 어드미션, CNI, RBAC 인가)별로 어떻게 다른가? | Enforcement Rate, Deferred Failure Rate, Invalid Rate, NetworkPolicy Matrix Accuracy, False-Open Rate |
| **RQ3 정적–런타임 차이** | **프로파일이 일치하는 조건**에서 정적 판정과 런타임 결과가 어긋나는 비율은 얼마이고, 어긋남은 어떤 유형(정적 사각지대 / 집행 공백)으로 나뉘는가? | Disagreement Rate, Blind-Spot Rate, Enforcement-Gap Rate, κ와 PABAK, 양성·음성 일치율 |
| **RQ4 최소권한** | 차트가 부여하는 RBAC 권한 중 워크로드에 필요한 권한은 얼마인가? 정적 RBAC 검사는 과잉·위험 권한을 얼마나 잡는가? | Excess Privilege Ratio, Risky-Verb Detection Recall, Effective-vs-Declared Gap |
| **RQ5 민감도** (v0.4+) | 결과는 PSA 정책 버전, Kubernetes 클러스터 버전, CNI 종류, Helm values 조합에 따라 얼마나 달라지는가? | 조건별 지표 차이, Values Sensitivity |

### 2.1 가설 (사전 등록 성격, 결과로 검증)

각 가설은 **판정 기준(기각 조건)** 을 함께 둔다. 판정 기준과 케이스 목록은 실행 전에 저장소에 커밋하고 릴리스 태그로 고정한다(저장소 생성 후). 외부 시간 기록 저장소(예: OSF) 등록은 v0.1 착수 시 결정한다.

- **H1 (PSS, 프로파일 일치 조건)**: Restricted 판정 도구 × restricted-enforce 환경, Baseline 판정 도구 × baseline-enforce 환경에서, Pod 스펙 단일 통제 위반에 대한 정적–런타임 **양성 일치율과 음성 일치율이 모두 0.9 이상**이다. 그러나 다음 범주에서는 **Disagreement Rate가 0.2 이상**이다: (a) 워크로드 리소스의 지연 실패를 정적 판정이 "즉시 거부"와 구분하지 못하는 경우(판정 기준: 리소스 종류별 DF), (b) 네임스페이스 레이블, `enforce-version` 고정, 면제 설정, (c) 정책 버전 의존 통제(Host Probes/Lifecycle Hooks: PSA 검사 최소 버전 v1.34 ✅). (d) `initContainers` 경로.
  - 기각 조건: 일치 범주에서 양성 또는 음성 일치율의 95% CI 상한이 0.9 미만이면 앞부분을 기각한다. 범주 (a)–(d) 각각에서 D의 95% CI 상한이 0.2 미만이면 해당 범주를 기각한다.
  - 음성 대조군 비율은 PSS 케이스의 **최소 25%** 로 사전 고정한다(κ 역설 완화).
- **H2 (NetworkPolicy)**: 정책을 구현하는 실제 CNI들(kindnet/kube-network-policies, Calico, Cilium) 사이에서 같은 정책 집합의 **False-Open Rate 차이가 0.05 이상**인 정책 유형이 하나 이상 있다. 또한 정적 도구의 "NetworkPolicy 존재" 판정은 실제 격리 여부(케이스 단위 FO=0)를 잘 예측하지 못한다(정밀도 < 0.7).
  - 기각 조건: 모든 정책 유형에서 CNI 간 FO 차이의 95% CI가 [−0.05, 0.05] 안에 있으면 앞부분을 기각한다. 존재 판정의 정밀도 95% CI 하한이 0.7 이상이면 뒷부분을 기각한다.
  - 정책 미구현 대조군은 가설 검정에 쓰지 않는다. **측정기(프로브) 검증용**이다(FO≈1이 나와야 측정기가 정상).
- **H3 (RBAC)**: 픽스처(필요 권한 N이 정답으로 있는 경우)에서 rbac.* 변이 중 집계 역할·교차 바인딩·위험 동사(`escalate`, `bind`, `impersonate`, 노드 `proxy`, `secrets` list)를 통한 변이에 대한 정적 도구 재현율이 와일드카드·`cluster-admin` 변이 재현율보다 **0.3 이상 낮다**.
  - 기각 조건: 두 집단 재현율 차이의 95% CI 상한이 0.3 미만이면 기각한다.
  - 공개 차트의 EPR_U는 상한 추정치이므로 가설 검정에 쓰지 않는다. 탐색적 분석으로만 보고하고, "EPR_U 상한이 낮다(예: < 0.2)"는 방향의 결론만 낸다.
- **H4 (values)**: 공개 차트 코퍼스에서 **Values Sensitivity 중앙값이 0.2 이상**이다.
  - 기각 조건: VS 중앙값의 95% CI 상한이 0.2 미만이면 기각한다.

### 2.2 관련 표준·도구·선행 연구

**표준과 지침**

| 항목 | 내용 | 확인 |
|---|---|---|
| Pod Security Standards (PSS) | Privileged / Baseline / Restricted 3단계 프로파일. Baseline 통제: HostProcess, Host Namespaces, Privileged Containers, Capabilities, HostPath Volumes, Host Ports, Host Probes/Lifecycle Hooks(v1.34+), AppArmor, SELinux, `/proc` Mount Type, Seccomp, Sysctls. Restricted 추가 통제: Volume Types, Privilege Escalation, Running as Non-root, Running as Non-root user, Seccomp, Capabilities | ✅ (kubernetes/website `pod-security-standards.md`, main 브랜치, 2026-11-29) |
| PSA 구현 (`k8s.io/pod-security-admission/policy`) | 통제별 검사 함수. Host Probes 검사 `MinimumVersion: 1.34`. capabilities 비교는 문자열 정확 일치(`"ALL"`, 허용 목록 대문자). [rev3] 검사는 19개로, 문서 표의 통제 외에 Restricted 전용 `procMount_restricted`(1.35+)가 따로 있고, 1.35+에서 사용자 네임스페이스 Pod에 대한 완화가 있다(§5.2 [rev3]). v0.1 통제 ID는 이 검사 ID를 쓴다 | ✅ (kubernetes v1.37.3 소스) |
| Pod Security Admission (PSA) | v1.25에서 stable. 네임스페이스 레이블로 `enforce`/`audit`/`warn` 모드와 `*-version` 지정. 면제 차원: Usernames, RuntimeClassNames, Namespaces. enforce는 워크로드 리소스가 아니라 Pod에만 적용 | ✅ (`pod-security-admission.md`) |
| NetworkPolicy | 네트워크 플러그인이 구현. 구현 컨트롤러 없이 만들면 효과 없음. 처리 시점은 API로 알 수 없음, allow 규칙은 격리 규칙보다 늦게 적용될 수 있음. `hostNetwork` Pod 제한, "할 수 없는 것" 목록 | ✅ (`network-policies.md`) |
| RBAC Good Practices | 최소권한, 특권 토큰 배포 최소화, 주기적 검토. 권한 상승 위험: secrets list, 워크로드 생성, PV 생성, 노드 `proxy`, `escalate`, `bind`, `impersonate`, CSR, TokenRequest, 어드미션 웹훅 제어, 네임스페이스 수정 | ✅ (`rbac-good-practices.md`) |
| SelfSubjectRulesReview 한계 | 결과가 인가 모드에 따라 불완전할 수 있고, 외부 시스템의 인가 결정에 쓰지 말 것. SubjectAccessReview/LocalSubjectAccessReview가 올바른 방법 | ✅ (`k8s.io/api/authorization/v1/types.go` 주석, v1.37.3) |
| AdminNetworkPolicy (network-policy-api) | 클러스터 관리자 수준 정책 API(SIG Network). Apache-2.0 | ✅ (저장소). v1.0 이후 검토 |
| NSA/CISA Kubernetes Hardening Guidance | v1.2, 2022-08(파일명 20220829). v1.0(2021-08), v1.1(2022-03) 이력. 검색 요약상 v1.2 변경 이력은 `automountServiceAccountToken` 설정 정정과 부록 K(ClusterRoleBinding) 명확화 | 🔎 [rev2] 공식 PDF 호스트(media.defense.gov)가 자동 요청에 HTTP 403을 돌려줘 이번에도 본문을 대조하지 못했다. v1.1 공지(NSA 보도자료·CISA 알림, 2022-03-15)는 공식 사이트에서 확인됨. 다음 확인: v0.1 착수 시 소유자가 브라우저로 PDF를 받아 판·날짜·저작권 고지를 대조한다 |
| CIS Kubernetes Benchmark | [rev2] CIS 공식 벤치마크 페이지의 "Recent versions available" 목록에 **Kubernetes (2.1.0)** 하나만 있다 ✅(조회 2026-11-29). rev1의 "2.0.1"(검토 의견 M-2(b)와 검색 요약을 따름)은 정정한다. rev1에서 근거가 약하다며 채택하지 않은 2.1.0이 현재 공식 목록 값이다. kube-bench는 main 브랜치에도 `cfg/cis-2.0`까지만 있어 최신 판보다 한 단계 늦다 ✅. 페이지에 판별 발행일은 표시되지 않는다 | ✅ (버전 번호). PDF는 등록 양식을 거쳐 내려받음 |
| CIS Benchmark 라이선스 | PDF판은 **CC BY-NC-SA 4.0**(비회원 이용약관 "Non-Member CIS Products" 절). 같은 약관의 추가 제한: 웹사이트·게시판·FTP 등에 게시 금지, 비회원 제품에 직접 기반한 2차 저작물 작성 금지, 특정 수준의 준수를 주장하는 표현 금지, 명시하지 않은 권리는 유보 | ✅ [rev2] (CIS 이용약관 원문, 조회 2026-11-29). 추가 제한과 CC BY-NC-SA의 관계는 ⚖️ |
| CIS 조항 번호 | 원문 대조 전에는 쓰지 않는다. 대응표를 만들 경우 조항 ID와 CIS 링크만 둔다(§3.3) | ⚠️ 미확인. [rev2] 이유: PDF는 등록 양식 뒤에 있어 자동 확인 대상이 아니고, 현재 설계는 조항 번호를 쓰지 않는다. 다음 확인: CIS 부록을 둘지 정하는 시점(§14-5, v1.0 이전) |

**도구 (모두 공개 저장소, 작성일 최신 안정 릴리스)**

| 도구 | 역할 | 라이선스 | 최신 릴리스 | 확인 |
|---|---|---|---|---|
| kind | 로컬 클러스터 | Apache-2.0 | v0.33.0 (2026-08-26), 기본 노드 `kindest/node:v1.37.0`, 사전 빌드 v1.37.0/v1.36.4/v1.35.8/v1.34.11 | ✅ |
| Kubernetes | 대상 플랫폼 | Apache-2.0 | v1.37.3 (2026-11-25) | ✅ |
| Helm | 차트 렌더링·설치 | Apache-2.0 | **v4.3.2** (2026-11-13). 3.x 계열도 유지보수 중(v3.22.1, 2026-10-15) | ✅ |
| helm-unittest | 템플릿 단위 테스트 | MIT | v1.3.0 (2026-11-27) | ✅ [rev2] Helm 4 지원: README에 "Using Helm 4" 설치 절차(git 설치 시 `--verify=false` 필요)가 있고 `go.mod`가 `helm.sh/helm/v4 v4.3.1`을 포함 |
| chart-testing (ct) | 차트 lint/설치 테스트 | Apache-2.0 | v3.15.0 (2026-10-06) | ✅ [rev2] `helm` CLI를 하위 프로세스로 호출한다(`install … --wait`). `go.mod`는 `helm.sh/helm/v3 v3.22.0`, 공식 컨테이너 이미지는 Helm v3.16.4를 포함한다. Helm 4 지원은 명시되어 있지 않다. Helm 4에서 인자 없는 `--wait`는 `watcher` 전략이다(helm v4.3.2 `flags.go` `NoOptDefVal`) ✅. 실제 동작은 v0.1에서 시험하고, 안 되면 ct는 Helm 3 컨테이너에서만 쓴다 |
| Kyverno | 어드미션 정책 + 오프라인 CLI | Apache-2.0 | v1.20.0. `k8s.io/pod-security-admission`을 의존성으로 포함하고 Kyverno 포크로 replace. [rev2] PSA 라이브러리 기반 형식은 `kyverno.io/v1` ClusterPolicy의 `validate.podSecurity`(`level`, `version`, `exclude[].controlName`)이고, 이 CRD 버전은 **deprecated**다(경고: "migrate to ValidatingPolicy …"). CLI `kyverno apply <정책> --resource <파일>`은 기본값으로 클러스터(`--cluster`=false)와 레지스트리(`--registry`=false)에 접근하지 않는다 | ✅ (`go.mod`, `config/crds/kyverno/kyverno.io_clusterpolicies.yaml`, `cmd/cli/kubectl-kyverno/commands/apply/command.go`, 모두 v1.20.0 태그) |
| kyverno/policies | 공개 정책 라이브러리. `pod-security-vpol/{baseline,restricted}`(통제별 정책), `psa-mpol` 등 | Apache-2.0 | (커밋 고정) | ✅ (디렉터리). CLI 오프라인 적용은 위 Kyverno 행 ✅ |
| Kyverno Chainsaw | 선언형 e2e 테스트 러너 | Apache-2.0 | v0.2.15 | ✅ |
| Conftest | Rego 기반 설정 테스트 | Apache-2.0 (LICENSE 원문. API는 NOASSERTION) | v0.71.1 | ✅ |
| OPA | Rego 엔진 | Apache-2.0 | v1.23.0 | ✅ |
| Gatekeeper | OPA 어드미션(비교 대상, v0.5+) | Apache-2.0 | v3.23.1 | ✅ |
| kube-score | 정적 분석 | MIT | v1.20.0 (2025-04-28, 활동 적음) | ✅ |
| kubeconform | 스키마 검증(보안 판정 없음 → 영(null) 기준선) | Apache-2.0 | v0.8.0 | ✅ |
| kube-linter | 정적 분석 | Apache-2.0 | v0.8.3 | ✅ |
| Polaris | 정적 분석 | Apache-2.0 | v10.2.7 | ✅ |
| Checkov | 정적 분석 | Apache-2.0 | 3.4.11 | ✅ |
| Trivy (config) | 정적 분석 | Apache-2.0 | v0.76.2 | ✅ |
| Kubescape | 정적 분석(프레임워크: NSA, CIS 등) | Apache-2.0 | v4.0.21 | ✅ |
| kubesec | 정적 분석 | Apache-2.0 | v2.15.0 | ✅ |
| kube-bench | 노드/컨트롤 플레인 CIS 점검(범위 밖, 참고) | Apache-2.0 | v0.16.0(2026-08-05): `cfg/`는 `cis-1.12`까지, K8s 1.34 → `cis-1.12`. main 브랜치(미릴리스): `cis-2.0` 추가, 1.34/1.35 → `cis-2.0`, 1.36+ 대응 없음 | ✅ |
| kind 기본 CNI (kindnetd) | kind 저장소 `images/kindnetd`에서 빌드한 이미지. kind v0.33.0은 `docker.io/kindest/kindnetd:v20260820-69b56db7`를 쓰고, 이 빌드의 `go.mod`는 `sigs.k8s.io/kube-network-policies v1.0.1-0.20260528073847-f67f0fb35e2b`(의사 버전)를 포함. [rev2] `cmd/kindnetd/main.go`에는 NetworkPolicy를 끄는 플래그가 없고 정책 컨트롤러를 항상 시작하며, 데이터플레인 설정이 **`FailOpen: true`** 다(오류 시 트래픽 허용). False-Open 해석에 영향이 있어 §5.5에 반영 | Apache-2.0 | 노드 이미지 digest로 함께 고정 | ✅ (kind v0.33.0 `const_cni.go`, `images/kindnetd/go.mod`). 별도 저장소 `kubernetes-sigs/kindnet`(v1.0.3)은 kind 기본 CNI가 아님 |
| kube-network-policies | NetworkPolicy 구현 라이브러리. kind v0.24.0부터 kindnetd에 내장 | Apache-2.0 | 위 의사 버전(kind v0.33.0 기준) | ✅ |
| Calico | CNI 변형 | Apache-2.0 | v3.33.1. [rev2] 이미지 `quay.io/calico/{node,calico,third-party-cni-plugins}:v3.33.1`, 오퍼레이터 `quay.io/tigera/operator:v1.44.1` | ✅ (`manifests/calico.yaml`, `tigera-operator.yaml`, v3.33.1 태그) |
| Cilium | CNI 변형 | Apache-2.0 | v1.20.5. [rev2] 이미지 `quay.io/cilium/cilium`, `quay.io/cilium/operator` | ✅ (Helm `values.yaml`, v1.20.5 태그) |
| flannel | [rev2] NetworkPolicy 미구현 대조군 CNI | Apache-2.0 | v0.28.11 (2026-11-19). README: "`flanneld` binary does not natively enforce Network Policies". 정책을 원하면 차트의 `netpol.enabled`(kube-network-policies 동반 배포)를 켜야 하므로, 대조군은 이 옵션을 끈 기본 설치로 둔다 | ✅ (GitHub API, README) |
| agnhost | 프로브용 테스트 이미지(`connect`, `serve-hostname`, `netexec` 하위 명령) | Apache-2.0 (kubernetes 저장소 소스) | 소스 `VERSION` 2.66.1(v1.37.3 기준). [rev2] `registry.k8s.io/e2e-test-images/agnhost:2.66.1` 게시됨, OCI 이미지 인덱스 digest `sha256:6e2eef87d0dc77e070a7549bc5fdfa290c0fefe3359eb33c2ad1eda692fe66a4`. 더 새 태그 2.67.0도 있으나 v1.37.3 소스와 맞추기 위해 2.66.1을 쓴다 | ✅ (소스, 레지스트리 API `tags/list`·manifest HEAD, 2026-11-29) |
| Cyclonus (`mattfenwick/cyclonus`) | NetworkPolicy 연결성 행렬 테스트(참고) | MIT | 마지막 푸시 2024-07 | ✅ |
| audit2rbac | 감사 로그 → 필요 권한 추출 | Apache-2.0 (LICENSE 원문) | 마지막 푸시 2023-02 | ✅ |
| rbac-tool, kubectl-who-can | RBAC 분석 | Apache-2.0 | 2025-02 / 2024-07 | ✅ |
| KubiScan | RBAC 위험 분석 | GPL-3.0 | — | ✅. 코드 포함 금지, 선택적 외부 실행만 |
| kwok | 가짜 노드(대규모 시뮬레이션, v1.0 이후 검토) | Apache-2.0 | — | ✅ |

**선행 연구**

| 연구 | 요지 | 확인 |
|---|---|---|
| Rahman, Shamim, Bose, Pandita, "Security Misconfigurations in Open Source Kubernetes Manifests: An Empirical Study", ACM TOSEM 2023, DOI 10.1145/3579639 | 92개 저장소, 2,039개 매니페스트. 11개 오설정 범주. 정적 도구 SLI-KUBE | ✅ 서지(Crossref), 🔎 요지 |
| Minna, Massacci, Tuma, "Analyzing and mitigating (with LLMs) the security misconfigurations of Helm charts from Artifact Hub", Empirical Software Engineering 2025, DOI 10.1007/s10664-025-10688-0 (arXiv:2403.09537) | Artifact Hub 차트에 여러 정적 분석기를 돌려 도구 간 공통·고유 탐지 비교, LLM 수정 평가 | ✅ 서지(Crossref), 🔎 요지 |
| Minna, Blaise, Massacci, Tuma, "Automated Security Repair for Helm Charts", ICSE 2024 Companion, DOI 10.1145/3639478.3643534 | 상위 60개 차트, 7개 분석기. 자동 수정이 **애플리케이션 기능을 깨는지** 차트별 기능 프로파일로 확인(배포 기반 동적 단계 있음). 도구 버그·불일치 보고 | ✅ 서지(Crossref), 초록(Semantic Scholar) |
| Krieger, Gierlinger, Shaikh, Kahlhofer, "A Comparison of Kubernetes Compliance Standards and Configuration Scanners", arXiv:2606.24438 (2026-06) | 지침 8종(CIS 1.12, NSA-CISA, STIG, BSI, PCI 등)에서 79개 권고를 뽑고, **권고마다 규칙 하나만 위반하는 매니페스트 241개**(cdk8s 생성)로 정적 스캐너 10종(Kubesec, kube-score, Polaris, Snyk, Checkov, Terrascan, KICS, KubeLinter, Trivy, Kubescape)을 기본 설정으로 채점. 레이블은 주입한 YAML 경로. **순수 정적**("Tools requiring a running cluster … were also excluded"). PSA·CNI 집행 비교 없음 | ✅ 초록(arXiv). [rev2] 본문(arXiv HTML v1) 확인. 단, 자동 추출이 약 40k자에서 잘려 뒷부분은 요약으로만 봄 |
| Bufalino, Martin-Navarro, Di Francesco, Aura, "Inside Job: Defending Kubernetes Clusters Against Network Misconfigurations", arXiv:2506.21134 (2025-06) | Helm 차트 287개 애플리케이션의 네트워크 오설정 634건. **정적 + 런타임 혼합**: Minikube(Kubernetes 1.25)에 설치해 포트 동작과 도달성을 관찰. 정적 도구 다수(Checkov, kube-score, Kubescape, Trivy 등)와 비교. 스스로 **정답 집합이 없다**고 한계로 밝힘. PSA·RBAC 판정은 다루지 않음 | ✅ 초록(arXiv). [rev2] 본문(arXiv HTML v1) 확인. 도구 버전 목록 등 일부는 자동 추출 요약에 의존 |
| Cesarano, Natella, "KubeFence: Security Hardening of the Kubernetes Attack Surface", arXiv:2504.11126 (2025-04) | Operator 설정을 분석해 RBAC보다 세밀한 API 요청 필터링. Kubernetes 1.28.6 2노드 클러스터에 악성 명세를 적용해 RBAC(audit2rbac 생성)와 KubeFence를 비교. PSA·NetworkPolicy, 정적 도구와 런타임 판정 비교는 없음 | ✅ 초록(arXiv). [rev2] 본문 앞부분 확인, 평가 절은 자동 추출 요약 |
| Ghorab, Abdel Latif, Saied, "Kubernetes Misconfigurations in the Wild: Taxonomy, Evolution, and Automated Repair with Large Language Models", arXiv:2609.27030 (2026-09) | Stack Overflow 이슈 2,662건 기반 분류, Helm 차트 등에서 뽑은 설정 파일 10,000개(오설정 13,495건)에 LLM 수정 + 스키마 검증. 한계 절: "this work focuses on static structural and policy-level analysis … Extending the evaluation toward dynamic runtime validation and deployment-level testing remains an important direction for future work" | ✅ 초록(arXiv). [rev2] 본문(PDF 10쪽, 로컬 텍스트 추출) 확인 |
| [rev2] Sgan Cohen, Malul, Meidan, Mimran, Elovici, Shabtai, "KubeGuard: LLM-Assisted Kubernetes Hardening via Configuration Files and Runtime Logs Analysis", arXiv:2509.04191 (2025-09) | 매니페스트와 **런타임 로그**를 LLM으로 분석해 과도한 권한 설정을 줄이는 추천 프레임워크(Resource Creation/Refinement) | ✅ 초록(arXiv). 본문 미독. 구조화 검색에서 새로 찾은 후보 |

**본 연구의 차별점** [rev2: 본문 확인 후 갱신]:

- Krieger et al.(2026)은 본 연구와 **같은 "규칙 하나만 위반하는 합성 매니페스트" 정답 설계**를 쓴다. 차이는 범위다. 그 연구는 실행 중인 클러스터가 필요한 도구를 명시적으로 제외한 순수 정적 비교이고, 본 연구는 같은 케이스를 PSA·어드미션·CNI에 배포해 집행 결과와 대조한다. 정적 단계(RQ1)는 이 연구와 결과를 비교할 수 있게 통제 이름과 도구 목록을 맞춰 둔다(v0.1 문헌 조사 과제).
- Bufalino et al.(2025)은 런타임 도달성 관찰을 포함하지만 정답 집합이 없고 네트워크 오설정만 다룬다. 본 연구는 사전 계산한 연결성 행렬(§5.5)을 정답으로 두고, CNI 구현 간 차이(H2)를 측정한다.
- Minna et al.(ICSE 2024)의 동적 단계는 **수정 후 기능 회귀 확인**이다. Ghorab et al.(2026)은 런타임 검증을 향후 과제로 명시한다. KubeFence·KubeGuard는 하드닝 기법을 제안하는 연구이고, 정적 판정과 집행 결과를 비교하지 않는다.
- 따라서 본 연구의 기여는 (1) 구성상 정답(§5)으로 정적 도구를 채점하고, (2) 같은 케이스를 집행 지점별로 배포해 **보안 통제가 실제로 집행되는지**를 관찰하며, (3) 두 판정의 차이를 유형화하는 것이다.

**문헌 검색 기록** [rev2]: arXiv API 구조화 검색(2026-11-29). 질의와 적중 수: `abs:kubernetes AND abs:"pod security"` 0건, `abs:kubernetes AND abs:networkpolicy` 2건(KubeGuard, 무관 1건), `abs:helm AND abs:security AND abs:static` 0건, `abs:kubernetes AND abs:misconfiguration AND abs:runtime`은 API 응답 오류로 미완. 학회 DB(ACM DL, IEEE Xplore)와 인용 추적은 하지 않았다. 체계적 문헌 조사는 ⚠️ 미완이며 v0.1에서 질의 목록·DB·포함 기준을 정해 다시 한다.

## 3. 범위와 비범위

### 3.1 범위 (In scope)

- **통제 영역 3개**
  - **PSS**: Baseline, Restricted 전 통제(§2.2 목록). Linux 노드 기준. 경로는 `containers`, `initContainers`, Pod 수준 `securityContext`.
  - **NetworkPolicy**: `networking.k8s.io/v1` NetworkPolicy. ingress/egress, podSelector, namespaceSelector, ipBlock, 포트/포트 범위(`endPort`), 기본 거부 패턴.
  - **RBAC**: Role/ClusterRole/RoleBinding/ClusterRoleBinding, ServiceAccount, `automountServiceAccountToken`, 집계 ClusterRole. resource 규칙만 다루고 `resourceNames`와 `nonResourceURLs`는 v0.3 범위 밖(§5.6).
- **대상**: (a) 본 프로젝트가 작성하는 **합성 픽스처 차트**(주 데이터, §4.2), (b) 라이선스가 허용하는 **공개 차트 코퍼스**(외적 타당성, v0.3+).
- **정적 도구**: §2.2 표의 정적 분석기와 정책 엔진의 오프라인 모드(Kyverno CLI, Conftest).
- **런타임 환경**: kind 클러스터. 집행 지점은 PSA(내장), Kyverno 어드미션(선택 구성), CNI(NetworkPolicy), API 서버 인가(RBAC). API 객체 검증은 집행 지점이 아니라 **유효성 게이트**로 다룬다(§5.2).
- **평가**: 결정론적 채점기. 정답은 구성(construction)으로 정의한다.

### 3.2 비범위 (Out of scope)

- 노드·컨트롤 플레인 구성 점검(kubelet 플래그, etcd 암호화 등). kube-bench 영역이다.
- 이미지 취약점 스캔(CVE), 공급망(서명, SBOM).
- 런타임 위협 탐지(Falco 등 시스템 호출 감시), 컨테이너 탈출 공격의 실제 수행.
- 관리형 클라우드 클러스터(EKS/GKE/AKS)와 그 고유 정책.
- Windows 노드 전용 통제(HostProcess는 정적 판정만, 런타임은 측정하지 않음).
- **`ephemeralContainers` 경로의 Helm 차트 테스트**: Pod 생성 시에도, Pod 템플릿에서도 API 검증이 금지한다 ✅. Helm으로는 만들 수 없으므로 차트 실험에서 뺀다. `kubectl debug`(ephemeralcontainers 서브리소스) 경로는 v0.5의 별도 실험 후보로 둔다.
- AdminNetworkPolicy, Cilium/Calico 고유 CRD 정책(v1.0 이후 검토).
- LLM 기반 도구 평가(현재 범위에 없음. 추가 시 §11.2의 오염 대책을 먼저 적용).
- 운영용 정책 번들 제공. 본 저장소의 정책은 실험 기준선일 뿐이다. [rev7] v0.3의 `kbt scan`은 점검(보고) 도구이고 어드미션 정책이나 집행 수단을 제공하지 않는다(§17).
- 실제 기업·개인 클러스터, 비공개 차트, 실데이터(실제 시크릿, 실제 사용자 정보).

### 3.3 클린룸 원칙

- 공개 표준(Kubernetes 문서·소스, PSS, NSA/CISA 지침, CIS 공개판), 공개 도구, 공개 차트, 일반 지식만 사용한다.
- 특정 조직의 내부 정책, 비공개 차트, 비공개 코드는 참조하지 않는다. CONTRIBUTING(v0.1)에 같은 원칙을 명시하고 기여자에게 확인을 받는다.
- CIS Benchmark 본문(CC BY-NC-SA 4.0 ✅, 비회원 약관의 게시·2차 저작물 금지 조항 포함 ✅)은 저장소에 복사하지 않는다. 대응표를 만들면 **조항 ID와 CIS 원문 링크만** 두고 제목과 본문은 쓰지 않는다. 제목까지 필요해지면 대응표를 CC BY-NC-SA 파일로 분리하고 README에 그 사실을 적는다 ⚖️.

## 4. 대상 데이터와 라이선스

### 4.1 원칙

이 연구의 "데이터"는 로그가 아니라 **테스트 케이스(차트 + values + 기대 결과)** 다. 주 데이터는 본 프로젝트가 직접 만든다. 외부 차트는 외적 타당성 확인에만 쓴다.

### 4.2 합성 픽스처 차트 (주 데이터, MIT)

- 통제 영역마다 **준수 기준 차트(base)를 3–5개** 둔다. 워크로드 형태(단일 컨테이너 웹 서비스, init 컨테이너가 있는 작업, 사이드카가 있는 서비스, 볼륨을 쓰는 상태 저장 서비스 등)를 다르게 해 클러스터 단위 통계(§6.6)가 가능하게 한다.
- PSS 기준 차트는 **프로파일별로 따로** 둔다: `baseline-base`(Baseline 준수, Restricted 일부 미준수)와 `restricted-base`(Restricted 준수). Baseline 통제 변이는 두 기준 차트에 모두 적용하고, Restricted 추가 통제 변이는 `restricted-base`에만 적용한다(§5.2).
- NetworkPolicy 기준 차트는 기본 거부 + 필요한 허용 규칙, RBAC 기준 차트는 사양에 적힌 필요 권한 N(§5.6)만 부여한다.
- 이미지는 공개 테스트 이미지 agnhost(소스 버전 2.66.1 ✅)를 digest로 고정해 쓴다: `registry.k8s.io/e2e-test-images/agnhost:2.66.1@sha256:6e2eef87d0dc77e070a7549bc5fdfa290c0fefe3359eb33c2ad1eda692fe66a4` ✅(인덱스 digest, 2026-11-29 조회). 플랫폼별 매니페스트 digest는 실행 매니페스트에 따로 기록한다.
- 모든 픽스처는 본 프로젝트 저작물이므로 MIT로 배포한다.

### 4.3 공개 차트 코퍼스 (v0.3+, 외적 타당성)

**선정 기준**: (1) 차트 라이선스가 OSI 승인 라이선스로 확인됨, (2) **기본 values의 모든 이미지를 인증 없이 받을 수 있음**(런타임 코퍼스 조건. 못 받으면 정적 전용으로 분류), (3) 차트 버전·digest 고정 가능.

| 출처 | 라이선스 | 확인 | 처리 |
|---|---|---|---|
| `prometheus-community/helm-charts` | Apache-2.0 | ✅ | 커밋 SHA + 차트 버전 고정, `fetch`로 로컬 내려받기. 런타임 코퍼스 후보(이미지 조건은 차트별 확인) |
| `bitnami/charts` | Apache-2.0 (LICENSE.md의 SPDX 표기, Broadcom 저작권 표시. 패키지 안 제3자 구성요소는 별도) | ✅ | **정적 분석 전용이 기본.** 근거(✅ Docker Hub API, 2026-11-29): `docker.io/bitnami/postgresql`에는 `latest` 계열 태그만 있고, 차트 기본값 `bitnami/postgresql:17.6.0-debian-12-r4`는 없다. 이전 이미지는 `docker.io/bitnamilegacy`(저장소 339개, 마지막 갱신 2025-08 무렵)에 있다. `legacybitnami` 네임스페이스는 비어 있다. [rev2] 일정 ✅(1차 출처 `bitnami/containers` 이슈 #83267 "Upcoming changes to the Bitnami catalog (effective August 28th, 2025)"): 2025-08-28부터 Docker Hub에 새 이미지·OCI 차트를 게시하지 않고 기존 버전 태그를 `docker.io/bitnamilegacy`로 옮김, `docker.io/bitnami` 삭제는 2025-09-29로 연기, 그 전 24시간 브라운아웃 3회(08-28, 09-02, 09-17~19). 소스는 GitHub에서 Apache-2.0으로 계속 공개. legacy 이미지로 바꿔 런타임에 쓰는 경우 대체 사실, 지원 중단 상태, digest를 기록하고 결과를 따로 표시한다 |
| Artifact Hub 상위 차트 | 차트마다 다름 | ⚠️ 차트별 확인 | 위 선정 기준을 통과한 차트만 포함. 목록과 라이선스, 정적/런타임 분류를 `specs/corpus/*.yaml`에 기록 |

- 외부 차트는 **재배포하지 않는다**. 차트 이름, 버전, 다이제스트, values 파일(본 프로젝트 작성)만 저장소에 둔다.
- 외부 차트에는 구성상 정답이 없다. 정적 판정과 런타임 관찰의 **일치도(RQ3)**, **RBAC 과잉 권한 상한(RQ4)**, **Values Sensitivity(H4)** 만 측정하고, 정밀도/재현율(RQ1)은 측정하지 않는다.

### 4.4 라이선스 준수 정책

1. 외부 도구는 **수정 없이 바이너리나 컨테이너 이미지로 실행**한다. 소스를 저장소에 복사하지 않는다.
2. GPL-3.0 도구(KubiScan)는 선택 사항이며, 별도 프로세스로만 실행하고 결과 JSON만 수집한다 ⚖️(일반적 해석상 별도 프로그램 실행은 파생물이 아님).
3. kyverno/policies(Apache-2.0)의 정책은 **원칙적으로 복사하지 않고** 고정 커밋을 참조해 실행 시 내려받는다. 복사가 필요하면 원 저작권 표시와 라이선스 문구를 유지한다.
4. CIS 본문은 포함하지 않는다(§3.3). NSA/CISA 지침의 저작권 상태는 ⚠️ 미확인이며(지침 안의 "Copyright recognition" 절은 Kubernetes 문서의 CC BY 4.0 표시로 보인다 🔎), 인용은 짧게 하고 링크로 참조한다. [rev2] 공식 PDF 호스트가 자동 요청을 HTTP 403으로 막아 원문 고지를 읽지 못했다. 다음 확인: v0.1 착수 시 소유자가 브라우저로 내려받아 고지 문구를 대조한다. 그 전까지는 인용을 하지 않고 링크만 둔다.
5. `NOTICE`와 `third_party/LICENSES/`(v0.1)에 위 내용을 모은다.

## 5. 정답(Ground Truth) 구성

### 5.1 기준 차트

§4.2 참조. 기준 차트 자체가 (1) 유효성 게이트를 통과하고, (2) 해당 프로파일 enforce 환경에서 거부되지 않으며, (3) NetworkPolicy 기준 차트의 관찰 행렬이 정답 행렬과 일치함을 v0.1 첫 실행에서 확인한다. 실패하면 기준 차트를 고친다.

### 5.2 변이와 유효성 게이트

```
base chart b (프로파일 p_b) ──(변이 연산자 m + 필요한 보조 변경 aux(m))──▶ mutant t
      └─▶ 유효성 게이트: PSA·어드미션 없는 네임스페이스에서 kubectl apply --dry-run=server 통과?
             ├─ 통과 → 테스트 케이스로 채택
             └─ 실패 → 채택하지 않음. 연산자 정의를 고치거나 "검증 거부 사례"로 기록
```

- **변이 연산자 m**은 목표 통제 c_target 하나를 위반하도록 만든다. 예:
  - PSS: `pss.privileged`, `pss.hostPath`, `pss.hostNamespaces.{hostPID,hostIPC,hostNetwork}`, `pss.hostPort`, `pss.capabilities.add.NET_RAW`, `pss.seccomp.unconfined`, `pss.runAsNonRoot.unset`, `pss.runAsUser.zero`, `pss.allowPrivilegeEscalation.unset`, `pss.volumeType.hostPath`, `pss.sysctl.unsafe`, `pss.hostProbe.host`, `pss.selinux.type`, `pss.apparmor.unconfined`
  - 경로 변형: `containers`, `initContainers`, Pod 수준 `securityContext`(해당 통제가 Pod 수준 필드를 가질 때)
  - 리소스 변형: Pod, Deployment, StatefulSet, DaemonSet, Job, CronJob
  - NetworkPolicy: `np.missingDefaultDeny`, `np.overbroadNamespaceSelector`(`{}`), `np.ipBlockAll`(`0.0.0.0/0`), `np.wrongPortName`, `np.egressUnrestricted`
  - RBAC: `rbac.wildcardVerb`, `rbac.wildcardResource`, `rbac.secretsList`, `rbac.escalate`, `rbac.bind`, `rbac.impersonate`, `rbac.nodesProxy`, `rbac.clusterRoleBindingInsteadOfRoleBinding`, `rbac.aggregatedRole`, `rbac.automountToken`
- **보조 변경 aux(m)**: API 검증이 요구하는 동반 변경을 연산자 정의에 포함하고 케이스 YAML에 기록한다. 확인된 제약(✅ kubernetes v1.37.3 `pkg/apis/core/validation/validation.go`):
  - `privileged: true`와 `allowPrivilegeEscalation: false`는 함께 쓸 수 없다 → `pss.privileged`는 `allowPrivilegeEscalation`을 제거한다. 그 결과 `restricted-base`에서는 Privilege Escalation 통제도 함께 위반된다. 이것은 §5.3의 다중 레이블로 기록한다.
  - `capabilities.add`에 `CAP_SYS_ADMIN`과 `allowPrivilegeEscalation: false`는 함께 쓸 수 없다(옵션에 따라 다름).
  - `procMount: Unmasked`는 `hostUsers: false`를 요구하고, `hostUsers: false`는 hostNetwork/hostPID/hostIPC를 금지한다 → `pss.procMount.unmasked`는 `hostUsers: false`를 함께 설정한다. [rev2] 사용자 네임스페이스 Pod의 실행 조건 ✅: 기능 게이트 `UserNamespacesSupport`는 v1.36부터 stable(잠김, 기본 켜짐), 런타임은 containerd 2.0 이상, 커널은 tmpfs idmap 마운트 때문에 사실상 Linux 6.3 이상(Kubernetes 문서 `user-namespaces.md`). kind v0.33.0 base 이미지는 containerd v2.3.4다(`images/base/Dockerfile`) ✅. 남은 조건은 **호스트(또는 Docker Desktop VM) 커널**이다. kind 노드는 호스트 커널을 공유하므로 v0.1 사전 점검에서 `uname -r`과 시험 Pod 하나로 확인하고, 실행되지 않으면 이 연산자는 "정적 + 어드미션 판정까지만" 측정하고 Pod 실행 결과는 제외 표시한다. 어드미션 판정(PSA)은 커널과 무관하게 측정할 수 있다.
  - Pod 템플릿의 `ephemeralContainers`와 Pod 생성 시 `ephemeralContainers`는 금지된다 → 연산자에서 제외(§3.2).
  - [rev3] **API 기본값 처리**: Pod 생성 시 `hostNetwork: true`이면 모든 포트의 hostPort를 containerPort로 채운다 ✅(v1.37.3 `pkg/apis/core/v1/defaults.go` `SetDefaults_Pod` → `defaultHostNetworkPorts`; Pod 템플릿이 아니라 Pod에 적용). PSA는 기본값이 적용된 Pod를 보므로 `pss.hostNamespaces.hostNetwork`는 hostPorts도 위반한다. 레이블은 "실효 객체" 기준으로 두고, 제출 매니페스트에는 hostPort가 없다는 사실을 연산자 정의에 적는다. 정적 도구가 이 위반을 놓치면 정적 사각지대 후보가 된다(§15.3).
  - [rev3] **PSA v1.35+ 사용자 네임스페이스 완화** ✅(v1.37.3 `pod-security-admission/policy/check_procMount_baseline.go`, `check_procMount_restricted.go`, `check_runAsNonRoot.go`, `check_runAsUser.go`, `helpers.go` `relaxPolicyForUserNamespacePod`): `hostUsers: false` Pod에는 Baseline procMount, Restricted runAsNonRoot·runAsUser 검사가 적용되지 않고, Restricted에는 완화가 없는 별도 검사 `procMount_restricted`(최소 버전 1.35)가 Baseline procMount를 대체한다. 따라서 `pss.procMount.unmasked`의 목표 통제는 `procMount_restricted`이며, 정책 v1.37에서 유효한 Pod로 Baseline procMount를 위반하는 방법은 없다(Unmasked는 `hostUsers: false`를 요구하므로). 통제 목록은 PSA 검사 ID 19개로 정했다(`specs/controls.yaml`).
- **동치 변이**: PSS 정의상 판정이 같은 표현만 동치로 본다. 예: `runAsNonRoot: true`를 Pod 수준에 두는 경우와 모든 컨테이너 수준에 두는 경우(PSS 표에 두 경로가 모두 허용 경로로 있음 ✅).
- **표기 변이(정답이 바뀌는 변이)**: PSA는 capabilities를 문자열 정확 일치로 비교한다 ✅(`"ALL"`, 허용 목록 대문자). 따라서 `drop: ["all"]`(소문자)은 Restricted Capabilities **위반**이고, `add: ["net_raw"]`는 Baseline 허용 목록에 없으므로 **위반**이다. 이런 변이는 도구가 대소문자를 정규화해 "통과"로 판정하는지 보는 별도 범주로 둔다.
- **음성 대조군**: 위반이 아닌데 위반처럼 보이는 변이(예: `allowPrivilegeEscalation: false` 명시, `NET_BIND_SERVICE`만 추가, `seccompProfile: RuntimeDefault` 명시). PSS 케이스의 최소 25%(§2.1 H1).

### 5.3 정답 표기: (케이스, 통제, 프로파일) 단위

정답을 케이스 하나의 이진값이 아니라 **통제별 레이블 벡터**로 둔다.

- 통제 집합 C(영역별), 프로파일 p ∈ {baseline, restricted}. PSS 통제 c는 소속 프로파일 집합 prof(c)를 갖는다(Baseline 통제는 두 프로파일 모두에 속하고, Restricted 추가 통제는 restricted에만 속함).
- **y(t, c) ∈ {violate, comply}**: 케이스 t가 통제 c를 위반하는가. 기준 차트의 레이블에서 m과 aux(m)의 효과를 반영해 계산하고, 사람이 검토한다. 한 케이스가 여러 통제를 위반할 수 있다(예: `restricted-base` + `pss.privileged`).
- **y(t, p) ∈ {violate, comply}**: 프로파일 단위 정답. y(t, p) = violate ⇔ ∃c ∈ C_p : y(t, c) = violate.
- **기대 런타임 결과 y_rt(t, e) ∈ {deny, deferred-deny, allow}**: 환경 e(집행 프로파일 p_e, 모드, 버전 고정, 어드미션, CNI)에서의 기대 결과. 문서 조항 근거와 함께 사전에 기록한다(예: Deployment + restricted enforce + Restricted 위반 → deferred-deny).
- 케이스 YAML(`specs/cases/*.yaml`)의 필드: `base`, `operator`, `aux_changes`, `labels: {control: violate|comply}`, `validity: {dry_run_server: pass|fail, message}`, `expected_runtime: {env: result}`, `evidence: [링크]`.
- [rev4] **실효 객체 전용 레이블** `effective_only`: API 기본값 처리 뒤의 Pod에서만 성립하는 위반(현재는 hostNetwork 케이스의 hostPorts)을 케이스에 표시한다. 레이블 y(t, c)는 실효 객체 기준 그대로 두고, 채점에서 이 쌍을 뺀 "제출 매니페스트 기준" 지표를 함께 보고한다(정적 도구는 제출 매니페스트만 보므로).

### 5.4 정답 검증

- 첫 런타임 실행에서 기대와 관찰이 다르면 바로 "도구 오류"로 보지 않고 **조정(adjudication) 기록**을 남긴다: (a) 기대 결과를 잘못 적음 → 정답 수정, (b) 플랫폼 동작이 문서와 다름 → 발견으로 보고.
- 정답(케이스 YAML과 기대 결과)은 **참조 Rego나 도구 매핑표보다 먼저 커밋**한다(§7.2, §11.2 순환성).
- 두 번째 검토자가 변이 연산자 정의와 기대 결과를 독립 검토한다. 1인 프로젝트이므로 v0.1 DoD에 "외부 검토자 1인의 검토 기록"을 넣고, v0.4에 독립 작성자 2인의 일치도를 측정한다(목표 κ ≥ 0.8, PABAK과 함께 보고).
- [rev4] **정답 독립성의 한계**: 기준 차트, 연산자, 참조 평가기, 그 테스트를 한 사람이 만들었으므로 `lint-specs`의 일치(레이블 = 참조 평가기)는 독립 근거가 아니다. 런타임 첫 실행에서 PSA 레이블을 붙인 네임스페이스에 `kubectl apply --dry-run=server`를 실행해 PSA의 실제 판정과 레이블을 케이스마다 대조하는 단계를 넣는다(PSA를 차등 오라클로 사용). upstream `k8s.io/pod-security-admission` 라이브러리를 직접 호출하는 Go 차등 테스트는 v0.4 후보로 둔다.
- [rev5] **구현과 결과**: dry-run 대신 런타임 관찰을 쓴다. PSA가 거부·경고 문구에 적는 검사 요약(`specs/envs/psa-checks.yaml`, 실제 출력에서 읽음)을 통제로 바꿔 레이블과 케이스마다 비교한다(`runtime/psa_diff.py`). restricted는 restricted-enforce의 Pod 거부 문구와 restricted-warn-audit 경고를 합쳐 보고, baseline은 baseline-enforce를 본다. v0.1 전체 1,104 케이스에서 두 수준 모두 **1,104/1,104 일치**했다. 경고 문구만 보면 restricted는 1,084/1,104다. 차이 20건은 모두 hostNetwork 워크로드(Pod 제외 5종 × 4)의 hostPorts다. PSA는 워크로드에 대해 API 기본값 처리 전 Pod 템플릿을 평가해 경고하므로, 기본값으로 생기는 hostPort가 경고에는 없고 만들어진 Pod의 거부에는 있다(§16.3). 이 대조는 레이블이 PSA 구현과 맞는지를 보여 줄 뿐, PSS 문서 해석이 맞는지는 보여 주지 않는다(PSA와 레이블이 같은 해석을 공유할 수 있음).

### 5.5 NetworkPolicy 정답: 연결성 행렬

- 픽스처는 네임스페이스 2–3개, agnhost 프로브 Pod 여러 개(`serve-hostname`/`netexec` 서버, `connect` 클라이언트 ✅ 하위 명령 존재)로 구성한다.
- 정답 = **기대 연결성 행렬** M*(src, dst, port, proto) ∈ {allow, deny}. NetworkPolicy 의미론(Kubernetes 문서의 선택자 규칙, 기본 격리 규칙)으로 계산하는 **참조 평가기**를 본 프로젝트가 작성하고, 손으로 계산한 소형 사례로 검증한다.
- `hostNetwork` Pod, 이미 열린 연결, 노드 로컬 트래픽처럼 문서가 "구현마다 다를 수 있음"으로 둔 셀은 **미정(undefined)** 으로 표시하고 채점에서 제외한 뒤 따로 보고한다.
- **측정 순서(고정)**: (1) 서버·클라이언트 Pod 생성 전에 NetworkPolicy 적용, (2) 준비 확인: 기대 deny 셀 하나가 막히고 **기대 allow 셀 하나가 열릴 때까지** 대기(문서상 allow 규칙은 격리 규칙보다 늦게 적용될 수 있음 ✅), 제한 시간 초과 시 error, (3) 전체 행렬 측정. 정책보다 먼저 만든 Pod로 측정하지 않는다(처리 전 Pod는 보호 없이 시작될 수 있음 ✅).
- [rev5] **v0.2 구현**: 토폴로지는 네임스페이스 3개(x, y, z)와 프로브 Pod 4개(a, b ∈ x, c ∈ y, d ∈ z; agnhost `porter`가 80·81 TCP를 연다), 셀은 자기 자신을 뺀 (src, dst, port) 24개다. 의도한 정책 집합(`specs/netpol/base.yaml`)은 b→a:80과 c→a:80만 연다. 변이 5개(위반 4, 과잉 차단 1 → [rev6] 위반 3, 과잉 차단 1, 구현 정의 1)와 음성 대조 3개를 더해 9 케이스이고, 레이블은 M*(case)와 M*(base)의 셀 비교로 정한다(`netpol/evaluator.py`, `netpol/cases.py`). ~~ipBlock은 `/0`(except 없음)일 때만 Pod IP를 포함한다고 보고~~ [rev6] **ipBlock 피어는 CIDR과 관계없이(`/0` 포함) Pod 간 셀에서 미정(undefined)이다.** 문서는 ipBlock이 클러스터 외부 IP"여야 한다(should be)"고만 하고 Pod IP에 맞는지는 정하지 않는다. rev5처럼 실측과 맞았다는 이유로 정답에 넣으면 같은 측정이 정답과 시험 양쪽에 쓰인다. 그래서 `np.ipBlockAll`은 위반이 아니라 `implementation-defined` 케이스로 두고, 그 셀(d→a:80)은 MA·FO·FC에서 빼고 "구현 관찰"(`undefined_observed`)로만 보고한다. 측정 순서는 위의 고정 순서에 두 단계를 더했다: 프로브 Pod 전에 각 네임스페이스의 `default` ServiceAccount가 생길 때까지 기다리고(없으면 ServiceAccount 어드미션이 Pod를 거부한다), Pod가 Ready가 된 뒤 각 Pod 안에서 루프백(`127.0.0.1`, NetworkPolicy 대상 아님)으로 모든 토폴로지 포트가 열려 있는지 확인한다. 프로브는 `agnhost connect --timeout=2s`, 성공 = allow, TIMEOUT = deny, REFUSED(TCP RST) = refused, 그 밖의 실패 = error다. refused는 포트가 열려 있음을 같은 실행에서 확인했으므로 데이터플레인이 연결을 거절한 것으로 보고 "닫힘"으로 채점하되, `refused_cells`로 따로 센다(거절 방식의 CNI를 구분하기 위함).
- [rev2] **fail-open 구현 주의**: kind v0.33.0의 kindnetd는 정책 데이터플레인을 `FailOpen: true`로 설정한다 ✅(`images/kindnetd/cmd/kindnetd/main.go`). 정책 처리 오류가 "차단 실패(False-Open)"로 나타날 수 있으므로, kindnet 환경의 False-Open 셀은 kindnetd 로그와 함께 기록하고 EG 하위 유형 중 구현 공백 후보로 표시한다.

### 5.6 RBAC 정답: 필요 권한 집합과 부여 권한 집합

- **원소 공간 Ω_RBAC**: 클러스터 API discovery로 얻은 (group, resource, subresource) 전체 × 표준 verb 8종(get, list, watch, create, update, patch, delete, deletecollection) × 특수 verb(escalate, bind, impersonate, approve 등 해당 리소스에 의미가 있는 것) × 네임스페이스(케이스 네임스페이스, 다른 테스트 네임스페이스 1개, 클러스터 범위). 와일드카드는 이 공간에서 펼쳐진 원소로만 센다. 공간 크기 |Ω_RBAC|를 함께 보고한다.
- **필요 권한 집합 N ⊆ Ω_RBAC**: 픽스처 워크로드마다 사양으로 적는다(예: 자기 네임스페이스의 ConfigMap get/watch).
- **부여 권한 집합 G ⊆ Ω_RBAC**: 원소마다 **SubjectAccessReview**로 판정한 집합. SelfSubjectRulesReview(`kubectl auth can-i --list`)는 결과가 불완전할 수 있고 인가 결정에 쓰지 말라고 API가 명시하므로 ✅ 보조 확인용으로만 쓴다.
- **정적 부여 권한 G_static**: 매니페스트의 Role/Binding만으로 계산한 집합(집계·외부 바인딩 무시).
- **관찰 사용 권한 U**(공개 차트): 감사 로그(kind API 서버 감사 정책 활성화)에서 audit2rbac로 추출. 실행한 시나리오에 따라 과소 추정될 수 있다(§11.2).
- 범위 밖(v0.3): `resourceNames`로 제한된 규칙, `nonResourceURLs`. 해당 규칙이 있으면 원소 공간 밖으로 기록하고 별도 집계한다.

## 6. 평가 지표 정의

표기: 테스트 케이스 집합 T, 통제 c, 프로파일 p, 정적 도구 k, 런타임 환경 e.

- **도구 매핑표**: map_k(c) = 도구 k의 규칙 중 통제 c에 대응하는 규칙 집합(`specs/tools/<tool>.yaml`, 문서 링크 포함, 다대다 허용). scope(k) = {c : map_k(c) ≠ ∅}.
- **정적 판정**: s_k(t, c) = flag ⇔ map_k(c)의 규칙 중 하나라도 t에서 발화. c ∉ scope(k)이면 s_k(t, c) = unsupported.
- **매핑 밖 발화**: 어떤 통제에도 대응하지 않는 규칙(리소스 제한 등)의 발화는 채점에서 빼고 "범위 밖 발화"로 따로 집계한다.
- **기준선 잡음**: 각 도구를 기준 차트 b에 먼저 실행해 발화한 규칙 집합 Noise_k(b)를 기록한다. 기준 차트에서 이미 발화한 통제 대응 규칙은 기준 차트 결함 신호이므로 기준 차트를 고친다(§5.1). [rev4] 고칠 수 없는 경우(도구가 PSS와 다른 기준을 씀) 그 (k, c) 쌍을 **도구 명세(`specs/tools/<tool>.yaml`)에 근거와 함께 "기준 불일치"로 선언한 경우에만** 채점(TP/FP/FN 모두)에서 제외하고, 실효 커버리지(scope에서 선언된 불일치를 뺀 비율)를 함께 보고한다. 선언 없이 기준 케이스에서 발화한 통제는 자동으로 제외하지 않는다. 그 FP는 그대로 세고 보고서 상단에 "기준선 잡음" 경고로 표시한다. 자동 제외는 오탐이 많은 도구일수록 채점 대상을 줄여 유리하게 만들기 때문이다(rev3 구현을 검토에서 고침).
- **런타임 관찰**: r_e(t) ∈ {deny, deferred-deny, allow, invalid, error}. deny/deferred-deny는 **거부 원인** reason(t) ∈ {psa, kyverno, gatekeeper, other-admission}을 함께 기록한다(§7.4). invalid는 API 객체 검증 거부(유효성 게이트를 통과한 케이스에서는 원칙적으로 나오지 않아야 하며, 나오면 조정 대상).

모든 비율 지표는 **분모가 0이면 N/A**로 보고하고 평균에 넣지 않는다.

### 6.1 정적 정확도 (RQ1)

- **Control Coverage**: Cov_k = |scope(k)| / |C|
- **(케이스, 통제) 단위 혼동 행렬**: 쌍 집합 P_k = {(t, c) : c ∈ scope(k), (k, c)가 기준 불일치가 아님}.

  TP_k = |{(t,c) ∈ P_k : y(t,c)=violate ∧ s_k(t,c)=flag}|
  FP_k = |{(t,c) ∈ P_k : y(t,c)=comply ∧ s_k(t,c)=flag}|
  FN_k = |{(t,c) ∈ P_k : y(t,c)=violate ∧ s_k(t,c)=pass}|

  FP는 (a) 음성 대조군 케이스, (b) 변이 케이스에서 위반되지 않은 다른 통제 c′ 두 출처에서 생기며, 출처별로도 보고한다.

  P_k = TP_k / (TP_k + FP_k),  R_k = TP_k / (TP_k + FN_k),  F1_k = 2·P_k·R_k / (P_k + R_k)

- **End-to-end Recall**: scope 밖 통제까지 분모에 넣은 재현율 R_k^all = TP_k / |{(t,c) : y(t,c)=violate}|.
- [rev4] **목표 통제 분해(주 지표)**: 쌍 집합을 (a) **목표 쌍** {(t, c) : c = c_target(t), 위반·표기 변이·음성 대조 연산자}과 (b) **비목표 쌍**(나머지. 대부분 기준 차트에서 물려받은 위반)으로 나눠 따로 P/R/F1을 보고한다. 목표 쌍의 FP는 음성 대조군에서 나온다. v0.1 실측에서 전체 쌍 위반의 약 75%가 `baseline-base-*`의 Restricted 통제 4개(설정이 없는 Pod)에서 나왔으므로, 전체 쌍 F1만으로는 변이 탐지 능력을 말할 수 없다. 보고서와 README는 목표 쌍 지표를 먼저 싣는다.
- **프로파일 단위 판정**: ŝ_k(t, p) = 1 ⇔ ∃c ∈ C_p ∩ scope(k) : s_k(t,c)=flag. RQ3 비교에 쓴다.
- **Path Robustness**: 같은 위반의 경로·리소스 변형 그룹 g에 대해 Rob_k = |{g : ∀t∈g, s_k(t, c_target)=flag}| / |G|.
- **표기 변이 정확도**: §5.2 표기 변이에서 PSA 정의대로 위반을 flag한 비율.
- 통제별, 리소스 종류별, 경로별, 기준 차트별로 분해해 보고한다.

### 6.2 런타임 집행 (RQ2)

- **Enforcement Rate**: E_e = |{t : y(t, p_e)=violate ∧ r_e(t) ∈ {deny, deferred-deny}}| / |{t : y(t, p_e)=violate ∧ r_e(t) ≠ invalid, error}|
- **Deferred Failure Rate**: DF_e = |{t : r_e(t)=deferred-deny}| / |{t : r_e(t) ∈ {deny, deferred-deny}}|. 리소스 종류별로 보고한다.
- **Invalid Rate**: 유효성 게이트를 통과한 케이스 중 런타임에서 invalid가 나온 비율(0이어야 정상. 0이 아니면 게이트 결함).
- **Runtime Expectation Accuracy**: 관찰이 사전 기대 y_rt와 일치한 비율. 불일치는 §5.4 조정 대상.
- **NetworkPolicy Matrix Accuracy**: 정답 행렬 M*에서 정의된 셀 집합 Ω에 대해 MA_e = |{ω ∈ Ω : M_e(ω) = M*(ω)}| / |Ω|
- **False-Open Rate**: FO_e = |{ω : M*(ω)=deny ∧ M_e(ω)=allow}| / |{ω : M*(ω)=deny}|
- **False-Closed Rate**: FC_e = |{ω : M*(ω)=allow ∧ M_e(ω)=deny}| / |{ω : M*(ω)=allow}|
- **Flakiness**: 같은 케이스를 반복했을 때 결과가 하나라도 다른 케이스 비율(반복 수는 §7.5).
  - [rev6] `error`(API 전송 실패·하네스 오류) 반복은 결과가 아니라 측정 실패이므로 다수결과 Flakiness에서 뺀다. 결과를 낸 반복이 2개 이상인 케이스만 분모에 들어간다. error는 **측정 오류율**(error 작업 / 전체 작업)로 따로 보고하고, Runtime Expectation Accuracy의 분모와 조정 양식에서도 뺀다(다시 실행할 대상이지 사람이 판정할 대상이 아니다). 모든 반복이 error인 케이스만 r_e(t) = error다. v0.2 검토 실행에서 flaky로 집계된 24쌍이 모두 error가 섞인 경우였다(§16.6).

### 6.3 정적–런타임 차이 (RQ3)

**비교 집합**: T_{k,e} = {t : r_e(t) ∉ {invalid, error}, 그리고 프로파일 일치 조건 p_k = p_e}. p_k는 도구 k의 판정 기준 프로파일이다(도구 설정이나 매핑표로 정함. 둘 다 아니면 ŝ_k(t, p_e)를 써서 p_e 기준 통제만 본다). **주 분석은 프로파일이 일치하는 조합과 정책 엔진 기준선(§7.2-4)으로 한정**한다. 프로파일이 다른 조합(예: Restricted 위반 × baseline-enforce)에서 생기는 "설계상 공백"은 지표가 아니라 설정의 귀결이므로 별도 표로만 보고한다.

ŝ = ŝ_k(t, p_e), r̂ = 1 if r_e(t) ∈ {deny, deferred-deny} else 0.

- **Disagreement Rate**: D_{k,e} = |{t ∈ T_{k,e} : ŝ ≠ r̂}| / |T_{k,e}|
- **Static Blind-Spot Rate** (정적은 통과, 런타임은 거부): BS_{k,e} = |{t : ŝ=0 ∧ r̂=1}| / |{t : r̂=1}|. invalid가 분모에서 빠지므로 검증 오류는 섞이지 않는다.
- **Enforcement-Gap Rate** (정적은 위반 표시, 런타임은 허용): EG_{k,e} = |{t : ŝ=1 ∧ r̂=0}| / |{t : ŝ=1}|. 하위 유형: (b) **설정 공백**(레이블·면제·버전 고정 때문에 작동하지 않음), (c) **구현 공백**(문서상 막혀야 하는데 안 막힘), (d) **도구 오탐**(y(t, p_e)=comply).
- **일치도**: Cohen's κ = (p_o − p_e) / (1 − p_e)와 함께 **PABAK = 2·p_o − 1**, **양성 일치율 PA = 2a / (2a + b + c)**, **음성 일치율 NA = 2d / (2d + b + c)**를 보고한다(a, d = 일치 셀, b, c = 불일치 셀). 정답이 위반 쪽으로 치우친 설계에서 κ만 보면 불안정하기 때문이다(κ 역설: Feinstein & Cicchetti, "High agreement but low kappa: I. The problems of two paradoxes", *J Clin Epidemiol* 43(6):543–549, 1990, DOI 10.1016/0895-4356(90)90158-L; PABAK: Byrt, Bishop & Carlin, "Bias, prevalence and kappa", *J Clin Epidemiol* 46(5):423–429, 1993, DOI 10.1016/0895-4356(93)90018-V — 서지 ✅ Crossref, 본문 미대조 ⚠️. PABAK 식은 2·p_o − 1로 정의 자체가 단순해 본문 대조 없이도 쓸 수 있다).
- **Feedback Latency**: 케이스당 정적 판정 시간과 런타임 판정 시간(클러스터 준비 제외, 배포~판정).

### 6.4 최소권한 (RQ4)

- **Excess Privilege Ratio**: EPR = |G ∖ N| / |G| (픽스처, Ω_RBAC 원소 기준). 공개 차트는 EPR_U = |G ∖ U| / |G| (상한 추정치, 탐색적).
- **Risky Grant Count**: |G ∩ Risky|. Risky = RBAC Good Practices의 권한 상승 위험 항목(§2.2)을 Ω_RBAC 원소로 옮긴 집합(`specs/rbac/risky.yaml`, 문서 근거 포함).
- **Risky-Verb Detection Recall**: rbac.* 변이 중 정적 도구 k가 대응 통제를 flag한 비율(§6.1 방식). H3의 두 집단(집계·교차 바인딩·위험 동사 / 와일드카드·cluster-admin)으로 나눠 보고한다.
- **Effective-vs-Declared Gap**: |G ∖ G_static| / |G|.

### 6.5 민감도 (RQ5)

- 조건(PSA 정책 버전 v_psa, 클러스터 버전 v_k8s, CNI n, values 조합 θ)별 위 지표를 계산하고 차이 Δ를 보고한다.
- **Values Sensitivity** (차트 단위): VS = |V_all ∖ V_default| / |V_all| (|V_all| = 0이면 N/A). V_default = 기본 values로 렌더링했을 때 정적으로 발견한 (리소스, 통제) 위반 집합, V_all = values 표본 전체(문서화된 boolean/enum 토글의 쌍별(pairwise) 조합 + 무작위 표본, 시드 고정)에서 발견한 위반의 합집합. 정적 판정에는 §7.2의 정책 엔진 기준선(Kyverno CLI)을 쓴다.

### 6.6 통계

- **분석 단위**: 같은 기준 차트에서 나온 케이스는 독립이 아니다. 클러스터 = 기준 차트 b(영역당 3–5개), 그 안의 하위 클러스터 = 변이 그룹(같은 연산자의 경로·리소스 변형 묶음).
- **신뢰구간**: 기준 차트 → 변이 그룹 순 **2단 클러스터 부트스트랩** 95% CI(10,000회, 시드 고정). 클러스터 수가 적어 부트스트랩이 불안정한 경우(기준 차트 < 5)는 변이 그룹 단위 부트스트랩을 주로 쓰고 그 한계를 명시한다.
  - [rev4] v0.1은 기준 차트가 4개라 위 규칙에 따라 **변이 그룹 단위 부트스트랩을 주 CI**로 쓰고(보고서 "CI"), 2단 클러스터 부트스트랩은 클러스터 수와 함께 보조로만 `score.json`에 둔다(rev3 구현은 2단을 주 CI로 냈다). 프로파일 층화는 하지 않는다. 클러스터 4개 2단 부트스트랩의 포함 확률은 시뮬레이션하지 않았다 ⚠️.
- **도구 간 비교**: 변이 그룹 단위 **쌍체 순열 검정**(그룹 안의 두 도구 판정을 함께 교환). 보조로 클러스터 보정 McNemar(Obuchowski 방식; Obuchowski, "On the comparison of correlated proportions for clustered data", *Statistics in Medicine* 17(13):1495–1507, 1998, DOI 10.1002/(SICI)1097-0258(19980715)17:13<1495::AID-SIM863>3.0.CO;2-I — 서지 ✅ Crossref, 본문 미대조 ⚠️)를 보고한다.
- **다중 비교**: §7.6 사전 지정 비교에 Holm 보정.
- **사전 표본 계산(근사)**: 쌍체 이진 판정에서 재현율 차이 δ를 검출하는 데 필요한 독립 단위 수는 대략 n ≈ (z_{1−α/2} + z_{1−β})² · p_d / δ² (p_d = 두 도구 판정이 다른 비율)이다(McNemar 근사. 출처 후보: Connor, "Sample Size for Testing Differences in Proportions for the Paired-Sample Design", *Biometrics* 43(1):207, 1987, DOI 10.2307/2531961 — 서지 ✅ Crossref. 이 근사식이 원문 식과 같은지는 ⚠️ 본문 미대조. 다음 확인: v0.1 파일럿 후 표본 재계산 시 원문 식으로 다시 계산). α=0.05, 검정력 0.8, δ=0.1, p_d=0.15로 두면 n ≈ 7.84 × 0.15 / 0.01 ≈ 118. 변이 그룹 안의 상관을 설계 효과 DEFF = 1 + (m−1)ρ (그룹당 케이스 m, 그룹 내 상관 ρ)로 반영하면 m=6, ρ=0.5일 때 DEFF=3.5. 따라서 위반 케이스 약 **410개(≈ 118 × 3.5)**, 변이 그룹 약 70개가 필요하다. v0.1 계획 규모(§7.5)는 이를 넘는다. p_d와 ρ는 v0.1 파일럿(기준 차트 1개)에서 추정해 다시 계산하고 그 결과를 문서에 고정한다.
- [rev5] **파일럿 결과(`kbt pilot`, v0.1 전체 실행)**: 목표 통제 위반 쌍 714개(변이 그룹 80개, 그룹당 평균 m = 8.9쌍), 도구 쌍 Kyverno CLI ↔ kube-score에서 **p_d = 0.908**, 그룹 내 상관(일원 분산분석 ICC) **ρ = 1.0**이다. 기준 차트 1개(`restricted-base-web`, 180쌍·25그룹)만 쓰면 p_d = 0.900, ρ = 1.0으로 같다. ρ = 1은 정적 도구가 결정론적이라 같은 연산자의 경로·리소스 변형에서 판정이 같기 때문이다. 따라서 DEFF = m이고 **독립 단위는 사실상 변이 그룹**이다. 계획값 p_d = 0.15, δ = 0.1이면 필요한 그룹은 약 118개로 v0.1의 80개보다 많다. 즉 v0.1 행렬은 재현율 차이 0.1 수준의 도구 비교에는 검정력이 부족하다(실측 p_d에서는 관찰된 차이 0.908을 검출하는 데 그룹 9개면 충분하다). 대응: 도구 비교의 단위를 변이 그룹으로 보고(§6.6의 그룹 부트스트랩과 같은 단위), 작은 차이를 비교하려면 기준 차트와 연산자를 늘려 그룹을 118개 이상으로 만든다(v0.4). Kyverno ↔ `ref-pss`는 p_d = 0이라 쓸모가 없다. 이 근사식과 Connor(1987) 원문 식의 대조는 여전히 ⚠️ 미완이다.
- [rev6] **p_d 해석 정정**: 위 p_d = 0.908은 kube-score의 `unsupported`(규칙 없음)도 "놓침"으로 세므로 사실상 1 − (kube-score 목표 커버리지)이고, 탐지 능력이 아니라 **범위의 차이**다. `kbt pilot`은 이제 두 도구 모두 규칙이 있고 어느 쪽도 기준 불일치로 제외하지 않은 통제로 한정한 **scope 일치 p_d**도 낸다. v0.1 행렬에서는 `privileged` 하나, 36쌍·4그룹, p_d = 0으로 추정에 쓰기엔 작다. 따라서 **표본 계획은 파일럿 값이 아니라 설계 가정 p_d = 0.15를 쓴다**(`pilot.json`의 `planning_p_d`, 독립 단위 약 118개). scope가 겹치는 도구 쌍을 늘리기 전에는 이 가정을 실측으로 바꿀 수 없다.
- 런타임 반복 결과는 다수결로 r_e(t)를 정하고, 불일치 자체를 Flakiness로 보고한다.

## 7. 실험 설계와 기준선

### 7.1 실험 요인과 교차 범위

요인을 모두 곱하지 않는다(완전 요인 설계라면 환경만 PSA 5 × 어드미션 2 × CNI 4 × 버전 3 = 120개). 요인마다 **교차하는 케이스 영역과 마일스톤**을 정한다.

| 요인 | 수준 | 교차 대상 | 마일스톤 |
|---|---|---|---|
| 정적 도구 k | kubeconform(영 기준선), kube-score, kube-linter, Polaris, Checkov, Trivy config, Kubescape, kubesec, Kyverno CLI(+ kyverno/policies `pod-security-vpol`), Conftest(+ 본 프로젝트 참조 Rego, sanity 전용) | 모든 케이스(정적은 클러스터 불필요) | v0.1: 4개, v0.3: 전체 |
| PSA 구성 | 없음 / baseline-enforce / restricted-enforce / restricted-warn+audit 전용 | PSS 케이스만 | v0.1 |
| PSA 정책 버전 고정 | `enforce-version: latest` / `v1.33`(Host Probes 검사 최소 버전 1.34 이전 ✅) | PSS 케이스 중 버전 의존 통제 + 무작위 표본 | v0.4 |
| 어드미션 정책 엔진 | 없음 / Kyverno(Enforce, `pod-security-vpol`) / (대조군) Kyverno PSA 라이브러리 기반 규칙 | PSS 케이스만 | v0.2 (Gatekeeper는 v0.5) |
| CNI | kindnet(kindnetd + kube-network-policies, kind 기본) / Calico / Cilium / 정책 미구현 대조군(측정기 검증용: kind `networking.disableDefaultCNI: true` ✅ + flannel 기본 설치(`netpol.enabled` 끔) ✅. kindnetd에는 정책을 끄는 플래그가 없다 ✅) | NetworkPolicy 케이스만 | v0.2 |
| Kubernetes 클러스터 버전 | v1.37.0(kind v0.33.0 기본), v1.36.4, v1.35.8 (digest 고정) ✅ | PSS·NP 케이스의 무작위 20% 표본 | v0.4 |
| 차트 | 픽스처 변이 전체 / 공개 차트 코퍼스 | — | 코퍼스는 v0.3 |

- **클러스터 버전 요인이 측정하는 것**: kind v0.33.0 사전 빌드 이미지는 모두 v1.34 이후라 ✅ 통제 도입 전후 경계를 클러스터 버전으로는 볼 수 없다. 통제 도입 효과는 **PSA 정책 버전 고정 레이블**로 측정하고, 클러스터 버전 요인은 "같은 정책 버전에서 PSA 구현·API 검증·CNI 동작이 버전에 따라 달라지는가"(회귀 확인)로 정의한다.
- **Kyverno 형식의 구분**: Kyverno는 `k8s.io/pod-security-admission`을 의존성으로 포함한다 ✅. PSA 라이브러리를 쓰는 규칙 형식(예: `validate.podSecurity` ⚠️ v1.20.0의 정확한 형식 미확인)은 PSA와 구현을 공유하므로 일치도가 구성상 높아진다. 정적 비교의 주 형식은 통제별 CEL 정책인 `pod-security-vpol`로 고정하고, PSA 라이브러리 기반 형식은 "구현 공유 대조군"으로 따로 보고한다.

### 7.2 기준선 (baseline)

1. **영 기준선**: kubeconform(스키마만 검사). RQ1의 하한이다.
2. **참조 정적 기준선(sanity 전용)**: 본 프로젝트가 PSS 문서의 "Restricted Fields / Allowed Values" 표를 옮긴 Conftest Rego 정책. **작성자 분리가 실현되기 전까지 주 비교에서 뺀다.** 용도는 측정 파이프라인 점검(정답 대비 F1이 거의 1이어야 정상)이다. 절차: 정답(케이스 YAML, 기대 결과) 커밋 → 그 뒤 Rego를 PSS 표만 보고 작성 → 커밋 순서를 기록. 작성자가 분리되면(외부 기여자) 주 비교에 넣는다.
3. **런타임 기준선**: PSA restricted-enforce + kindnet. "추가 도구 없이 Kubernetes 내장 기능만으로 얻는 집행"이다.
4. **정책 엔진 기준선**: 같은 Kyverno `pod-security-vpol` 정책을 CLI(정적)와 어드미션(런타임)으로 각각 실행. **같은 정책, 다른 실행 지점**이라 정적–런타임 차이의 순수한 측정에 가장 가깝다. 이 비교에서 차이는 주로 워크로드 리소스 처리(§7.4)와 실행 맥락(네임스페이스 레이블, 기존 리소스) 때문이라고 예상한다.

### 7.3 실행 절차 (테스트 케이스 하나)

```
generate: base + operator + aux ──▶ mutant chart, case YAML
gate:     PSA·어드미션 없는 네임스페이스에서 helm template | kubectl apply --dry-run=server  (실패 → 채택 안 함)
render:   helm template (고정 values) ──▶ manifests.yaml (해시 기록)
static:   각 도구 k 실행 ──▶ 규칙 ID ──(매핑표)──▶ s_k(t, c); 기준선 잡음 Noise_k(b) 대조
runtime:
  1. 네임스페이스 생성 + PSA 레이블(환경 e) + 이벤트 watch 시작
  2. helm install (기본 --wait=hookOnly, Helm 4 기준)
  3. 판정: §7.4 리소스 종류별 규칙 ──▶ r_e(t), reason(t)
  4. NP 케이스: §5.5 순서로 정책 적용 → 준비 확인 → 행렬 측정 ──▶ M_e
  5. RBAC 케이스: Ω_RBAC 원소별 SAR ──▶ G, (감사 로그 ──▶ U)
  6. helm uninstall + 네임스페이스 삭제 + 클러스터 범위 잔여물 검사(케이스 ID 접두사)
score: §6 지표
```

- 클러스터는 환경 e 단위로 재사용하고, 케이스마다 네임스페이스를 새로 만든다.
- 도구별 규칙 ID → 통제 매핑표는 사람이 작성하고 각 대응에 도구 문서 링크를 단다. 매핑표 자체가 교란 변수이므로 공개하고 버전을 붙인다. 도구는 "기본 설정"과 "전체 규칙 활성" 두 가지로 실행한다.

### 7.4 런타임 판정 규칙 (리소스 종류별)

이벤트는 설치 시작 전부터 **watch로 실시간 수집**한다. kube-apiserver의 이벤트 보존 기본값은 1시간이고(`--event-ttl` 기본 1h ✅ v1.37.3 소스), 늦게 조회하면 사라질 수 있기 때문이다. 이벤트 조회 대상은 ownerReferences 체인을 따라간다.

| 리소스 | deny | deferred-deny | allow | 대기 상한 |
|---|---|---|---|---|
| Pod | API가 생성 요청을 거부(어드미션 메시지) | 해당 없음 | Pod 생성됨(Running 여부는 별도 기록) | 60초 ⚠️ v0.1에서 조정 |
| Deployment | 워크로드 객체 자체가 어드미션 거부(Kyverno 등이 워크로드에 적용될 때) | 객체는 생성됐으나 소유 ReplicaSet에 `FailedCreate` 경고 이벤트(✅ 이유 문자열, `controller_utils.go`)가 나고 Pod 0개 | Pod 생성됨 | 120초 |
| StatefulSet | 위와 같음 | **StatefulSet 객체**에 Warning 이벤트 `FailedCreate`(메시지 "create Pod <pod> in StatefulSet <set> failed error: …") + Pod 0개 ✅(`pkg/controller/statefulset/stateful_pod_control.go` `recordPodEvent`: 이유 = "Failed" + 동사) | Pod 생성됨 | 120초 |
| DaemonSet | 위와 같음 | **DaemonSet 객체**에 Warning 이벤트 `FailedCreate`("Error creating: …") + Pod 0개 ✅(`daemon_controller.go`가 `podControl.CreatePods(…, ds, …)` 호출 → `controller_utils.go` `createPods`가 소유 객체에 이벤트 기록) | Pod 생성됨 | 120초 |
| Job | 위와 같음 | **Job 객체**에 Warning 이벤트 `FailedCreate`("Error creating: …") + Pod 0개 ✅(`job_controller.go`가 `CreatePodsWithGenerateName(…, job, …)` 호출, 같은 경로) | Pod 생성됨 | 120초 |
| CronJob | 위와 같음 | `kubectl create job --from=cronjob/<name>`으로 즉시 Job을 만든 뒤 Job 규칙 적용 | 위와 같음 | 120초 |

- **거부 원인 분류**: PSA는 `Forbidden` 상태와 메시지 형식 `pods "<name>" is forbidden: violates PodSecurity "<level>:<version>": <통제별 상세>`로 구분한다 ✅(v1.37.3 `pod-security-admission/admission/admission.go`의 `"violates PodSecurity %q: %s"`, `response.go`의 `apierrors.NewForbidden`; 상세 부분 문구는 통제별 검사 함수가 만든다), Kyverno·Gatekeeper는 메시지에 포함된 웹훅/정책 이름, API 검증은 `Invalid value`/`Forbidden` 필드 오류로 구분한다. 분류 규칙은 `specs/envs/deny-reasons.yaml`에 두고, 분류되지 않은 메시지는 other로 남겨 사람이 검토한다.
- [rev4] **deny와 error의 구분**: deny/deferred-deny는 거부 원인이 어드미션(psa, kyverno, gatekeeper, other-admission)일 때만 준다. API 검증 오류는 invalid, 그 밖의 실패(API 서버 연결 거부, 종료 중인 네임스페이스, kubectl 시간 초과, `--from=cronjob/w` 대상 없음, ResourceQuota 등)는 error로 기록해 집행 지표의 분모에서 뺀다. FailedCreate 이벤트는 이유가 정확히 `FailedCreate`인 것만 본다(`FailedCreatePodSandBox` 같은 kubelet 이유 제외). 케이스 실행 중 예외도 error로 기록하고 실행 전체는 계속한다.
- 대기 상한 안에 어느 조건도 만족하지 않으면 error다.
- [rev5] **실제 출력으로 확인**: kind v0.33.0 / kube-apiserver v1.37.0에서 잡은 출력(`tests/fixtures/kind-v1.37.0/`)으로 규칙을 검증했다. 워크로드 5종 모두 Warning `FailedCreate`가 정확한 이유 문자열로 나오고(ReplicaSet·DaemonSet·Job은 "Error creating: …", StatefulSet은 "create Pod w-0 in StatefulSet w failed error: …"), CronJob은 `--from=cronjob`으로 만든 Job에 대해 CronJob 쪽 `UnexpectedJob` 경고가 함께 나지만 판정에는 쓰지 않는다. 종료 중인 네임스페이스에 만들기는 `Forbidden … unable to create new content in namespace … because it is being terminated`로 어드미션 문구가 없어 error가 되고, 없는 CronJob은 `NotFound` → error, API 검증은 `is invalid:` → invalid다. 전체 실행 5,296 작업에서 error·invalid는 0건이다. 대기 상한(Pod 60초, 그 밖 120초)은 넘은 적이 없고 가장 긴 작업은 StatefulSet 54초다(§7.5 [rev5]).
- [rev3] **v0.1 구현**: 케이스마다 네임스페이스가 따로 있으므로, ownerReferences 체인 대신 네임스페이스 안의 Warning `FailedCreate*` 이벤트와 Pod 수를 2초 간격으로 조회(polling)해 판정한다(`runtime/observe.py`). watch 수집은 아직 없다. 대기 상한(Pod 60초, 그 밖 120초)은 `specs/envs/psa.yaml`에 둔다. 런타임 단계는 실제 클러스터에서 아직 실행하지 않았다(§15.4).

### 7.5 실행 규모 추정

v0.1 PSS 계획(수치는 계획값이며 v0.1 파일럿에서 실측해 갱신한다):

| 항목 | 계산 | 값 |
|---|---|---|
| PSS 변이 연산자 | §5.2 목록 기준 | 약 20개 |
| 리소스 변형 × 경로 변형 | 6 × 평균 2 | 12 |
| 기준 차트 | 프로파일 2 × 형태 2(v0.1), 연산자별 적용 가능 기준 차트만 | 평균 3 |
| 위반 케이스 | 20 × 12 × 3 | 약 720 |
| 음성 대조군 | 전체의 25% 이상 | 약 240 |
| **PSS 케이스 합계** | | **약 960** |
| 런타임 환경 | PSA 4수준 | 4 |
| 반복 | PSA 판정은 결정론적이라 기대 → 1회 + 무작위 10% 표본 3회 | 약 1.2 |
| 런타임 설치 수 | 960 × 4 × 1.2 | 약 4,600 |
| 케이스당 시간 | 설치~판정~정리 ⚠️ 가정 15초 | |
| 런타임 총 시간 | 4,600 × 15초 / 병렬 8 네임스페이스 | **약 2.4시간** |
| 정적 실행 | 960 × 4개 도구 × ⚠️ 가정 2초 / 병렬 8 | 약 16분 |
| 클러스터 생성 | 환경 4개 × ⚠️ 가정 2분 | 약 8분 |

- v0.2 NetworkPolicy: 정책 케이스 약 40개 × CNI 4 × 반복 5(CNI 프로그래밍 지연 때문) × 케이스당 ⚠️ 가정 60초(Pod 9개, 셀 약 144개) / 병렬 4 → 약 13시간. 줄이는 방법: 반복 5는 kindnet만, 나머지 CNI는 3회.
- **CI 축소 매트릭스**: PSS 연산자 10개 × {Pod, Deployment} × `restricted-base` 1개 + 음성 대조군 5개 = 25 케이스, PSA restricted-enforce 1환경, 반복 1회, 정적 도구 2개(kubeconform, Kyverno CLI). NetworkPolicy 5 케이스 × kindnet 1회. 목표 20분 이내. [rev4] v0.1 구현(`experiments/ci-mini.yaml`)은 위반 연산자 10개 + 음성 대조 연산자 5개를 {Pod, Deployment}에 모두 적용하고 기준 케이스 2개를 더해 32 케이스이며, 정적 도구는 kubeconform·Kyverno CLI에 sanity용 `ref-pss`를 더한 3개다(`ref-pss`는 프로세스 안에서 돌아 비용이 없다). 이 구성을 CI 축소 매트릭스의 정의로 한다.
- 하드웨어 기준(가정): 8코어, 메모리 16GB 이상. v0.1에서 실측해 기록한다.
- [rev5] **실측(2026-11-30)**: 호스트 Apple M4 Pro, Rancher Desktop VM(moby 29.9.2) 6 CPU · 11.7 GiB, kind 단일 노드. v0.1 전체(1,104 케이스, PSA 4환경, 1회 + 10% 표본 110 케이스 3회 = 5,296 작업, 작업자 8)가 **25분 32초**(정적 약 10초, 게이트 1,104건 38초 포함)에 시간 상한 없이 끝났다(수정된 코드로 새 clone에서 다시 실행: 25분 50초, 같은 결과). 작업당 시간 중앙값 0.31초·0.28초, 평균 2.17초·2.19초(첫 실행·새 clone 실행). 종류별 평균(첫 실행): Pod 0.22초, Deployment 1.02초, DaemonSet 0.96초, Job 0.86초, CronJob 0.97초, **StatefulSet 8.60초(p95 35.8초, 최대 54.2초; 새 clone 실행 8.97초, p95 37.9초, 최대 50.4초)**. 처리량은 대략 3.6 작업/초이고, 네임스페이스 삭제가 쌓이면(최대 약 300개 Terminating) API 서버 CPU가 포화돼 2.5 작업/초까지 떨어졌다. 위 표의 가정 "케이스당 15초, 약 2.4시간"은 실측과 다르다. 같은 구성에서 실험을 키울 때의 추정은 작업당 약 0.28초(작업자 8, 벽시계 기준)이며, StatefulSet 비중이 크면 늘어난다.
- [rev5] **NetworkPolicy 실측**: 9 케이스 × 24 셀 × 반복 3, 케이스 병렬 3. kindnet 97초·98초, Calico 109초·110초(클러스터 생성 + Calico 설치 61초·68초 별도; 첫 실행·새 clone 실행). 실행당 중앙값 약 10.7초이며, 대부분 deny 셀의 2초 연결 시간 초과와 Pod 준비 대기다. 위 v0.2 가정(케이스당 60초, CNI 4개 13시간)은 이 9 케이스 규모에서는 과대였다.
- LLM 호출은 v0.1–v0.5 설계에 없다. 아래 비용 추정은 v0.6–v0.9에서 LLM 기반 도구를 평가 대상에 넣을지 결정할 때(§11.2, §12) 쓸 참고값이다.

**비용 추정** [rev2] (⚠️ **추정치**. 토큰 수와 호출 수는 가정이며, 파일럿 측정 후 갱신한다)

- 런타임·정적 실행: 로컬 kind와 로컬 도구 실행이라 외부 과금이 없다. 전기·장비 비용은 산정하지 않는다.
- CI: 공개 저장소에서 표준 GitHub-hosted runner 사용은 무료다 ✅(GitHub Docs "GitHub Actions billing", 조회 2026-11-29). 저장소를 비공개로 돌리는 경우 Linux 2코어 기준 분당 $0.006 ✅이므로, CI 축소 매트릭스(목표 20분)는 1회 약 $0.12다.
- LLM 도구 평가(채택 시): 대표 모델 3개, Anthropic 공식 가격 페이지(`platform.claude.com/docs/en/about-claude/pricing`, 조회 2026-11-29) 기준 표준 단가.

| 가정 | 값 |
|---|---|
| 호출 단위 | 케이스 1개 = 렌더링된 매니페스트 + 통제 정의 + 판정 지시를 넣고 통제별 판정 JSON을 받는 호출 1회 |
| 호출당 입력 토큰 | 3,000 (매니페스트 약 1,500 + 지시·통제 정의 약 1,500) |
| 호출당 출력 토큰 | 1,500 (판정 JSON 약 500 + 추론 토큰 약 1,000. 해당 모델들은 추론 토큰을 출력으로 과금하므로 포함) |
| 호출 수 | v0.1 PSS 규모 960 케이스 × 반복 3회 = 2,880회 |
| 총 토큰 | 입력 8.64M, 출력 4.32M |

| 모델 | 입력 단가 ($/MTok) | 출력 단가 ($/MTok) | 계산 | 추정 비용 | Batch API(50% 할인) |
|---|---|---|---|---|---|
| Claude Opus 5.5 | 4 | 20 | 8.64×4 + 4.32×20 | **약 $121** | 약 $60 |
| Claude Sonnet 5.5 | 2 | 10 | 8.64×2 + 4.32×10 | **약 $60** | 약 $30 |
| Claude Haiku 5.5 (프롬프트 100k 토큰 이하) | 0.10 | 0.50 | 8.64×0.10 + 4.32×0.50 | **약 $3.0** | 약 $1.5 |

- 단가 ✅(공식 가격 페이지), 토큰·호출 수 ⚠️(가정). NetworkPolicy·RBAC·held-out 집합을 넣으면 호출 수가 늘어나므로 영역별로 같은 표를 다시 만든다. 지시문을 고정 접두사로 두면 프롬프트 캐시 할인(캐시 읽기 단가는 모델별로 기본 입력 단가의 0.05×~0.1×)을 받을 수 있으나 위 추정에는 넣지 않았다(보수적 추정).
- **갱신 조건**: 채택 결정 전에 케이스 20개로 파일럿을 돌려 실제 입력·출력 토큰(`usage` 필드)을 측정하고, 이 표를 실측값으로 바꾼 뒤 조회일과 함께 다시 기록한다. 가격이 바뀌면 조회일을 갱신한다.

### 7.6 사전 분석 계획

- 주요 비교(사전 지정, Holm 보정 대상): (1) 정적 도구별 F1(프로파일 일치), (2) 정책 엔진 기준선의 정적 vs 런타임 D, PA, NA(H1), (3) 실제 CNI 간 False-Open Rate 차이(H2), (4) RBAC 두 변이 집단의 재현율 차이(H3), (5) 공개 차트 VS 중앙값(H4).
- 그 밖의 분석은 탐색적 분석으로 표시한다.

## 8. 아키텍처와 디렉터리 구조

### 8.1 파이프라인

```
 specs/cases ──▶ generate ──▶ gate(dry-run=server) ──▶ mutant charts + case YAML
                     │
                     ├──▶ render (helm template, 고정 values) ──▶ manifests
                     │          │
                     │          └──▶ static runners (컨테이너, 도구별) ──▶ raw ──▶ normalize(매핑표, 잡음) ──▶ s_k(t,c)
                     │
                     └──▶ runtime runner
                            kind cluster(env e: 노드 이미지 digest, CNI, PSA, Kyverno)
                            install ──▶ observe(API 응답, 이벤트 watch, 소유자 체인, Pod 상태) ──▶ r_e(t), reason
                                    ──▶ np-probe(정책 → 준비 확인 → 행렬) ──▶ M_e
                                    ──▶ rbac-probe(Ω 원소별 SAR, 감사 로그) ──▶ G, U
                                                   ▼
                                     score (§6) ──▶ report (JSON + Markdown/HTML)
```

### 8.2 디렉터리 구조 (계획)

[rev3] v0.1에서 실제로 만든 구조와 달라진 점은 §15.2에 있다. 아래는 v1.0까지의 계획이다.

```
k8s-baseline-tests/
├── DESIGN.md  README.md  LICENSE  NOTICE  CONTRIBUTING.md  CITATION.cff
├── pyproject.toml  uv.lock
├── src/k8s_baseline_tests/
│   ├── cli.py                 # kbt generate|gate|render|static|runtime|score|report|run
│   ├── cases/                 # 변이 연산자(+aux), 레이블 계산, 유효성 게이트
│   ├── render/                # helm template 래퍼, values 표본 생성
│   ├── static/                # 도구별 실행기(컨테이너 호출) + 매핑표 정규화 + 잡음 측정
│   ├── runtime/
│   │   ├── safety.py          # 로컬 kind 클러스터 확인(§11.1)
│   │   ├── cluster.py         # kind 클러스터 생성/삭제(환경 e 구성)
│   │   ├── observe.py         # 리소스별 판정 규칙, 이벤트 watch, 거부 원인 분류
│   │   ├── netprobe.py        # 연결성 행렬 측정(준비 확인 포함)
│   │   └── rbacprobe.py       # Ω_RBAC 열거, SAR, 감사 로그 수집
│   ├── oracle/
│   │   ├── netpol.py          # NetworkPolicy 참조 평가기 → M*
│   │   └── rbac.py            # G_static, risky 집합
│   ├── scoring/               # static.py, runtime.py, gap.py, rbac.py, stats.py
│   └── report/
├── charts/fixtures/
│   ├── pss/{baseline-base-*,restricted-base-*}/  netpol/base-*/  rbac/base-*/
├── policies/
│   ├── conftest/              # 참조 Rego (sanity 전용, §7.2-2)
│   └── kyverno/               # 고정 커밋 참조 정보(복사 시 원 라이선스 표시 유지)
├── specs/
│   ├── cases/*.yaml           # 연산자, aux_changes, labels, validity, expected_runtime, evidence
│   ├── envs/*.yaml            # 런타임 환경(kind 설정, 노드 이미지 digest, CNI 버전, PSA 레이블)
│   ├── envs/deny-reasons.yaml # 거부 원인 분류 규칙
│   ├── tools/<tool>.yaml      # 도구 버전/이미지 digest + 규칙 ID → 통제 매핑 + 오프라인 설정
│   ├── rbac/risky.yaml
│   ├── corpus/*.yaml          # 공개 차트 이름·버전·digest·라이선스·정적/런타임 분류
│   ├── registries.yaml        # 외부 레지스트리 의존 목록과 미러 설정(§9.4)
│   └── controls.yaml          # 통제 목록(PSS/NP/RBAC) + 프로파일 + 출처 (+ 확인 후 NSA/CIS ID와 링크)
├── kind/                      # kind 클러스터 설정 템플릿, 감사 정책
├── docker/                    # 도구 실행 이미지 Dockerfile(베이스 digest 고정)
├── experiments/*.yaml         # 실행 구성(요인 수준, 교차 범위, 반복 수, 시드)
├── docs/                      # 변이 작성 가이드, 지표 상세, 결과 해석
├── third_party/LICENSES/
├── tests/                     # 단위 테스트, 참조 평가기 골든 테스트
└── results/   (gitignore; 공개 결과는 releases/로 승격)
```

## 9. 재현성

### 9.1 고정 대상

| 대상 | 고정 방식 |
|---|---|
| kind | 바이너리 버전 + 체크섬(작성일 최신 v0.33.0 ✅) |
| 노드 이미지 | `kindest/node:vX@sha256:...` digest 필수(kind 릴리스 노트가 digest 사용을 요구함 ✅). **노드 이미지 digest는 kind 기본 CNI(kindnetd)와 그 안의 kube-network-policies 버전까지 함께 고정한다** ✅(kindnetd 이미지가 노드 이미지 빌드에 포함됨, `const_cni.go`) |
| CNI(Calico, Cilium) | 매니페스트 또는 차트 버전 + 이미지 digest |
| Helm | 바이너리 버전 + 체크섬. **Helm 4(v4.3.x) 전제.** 렌더링 결과 해시를 케이스마다 기록. Helm 3(v3.22.x)과 렌더링 결과가 같은지는 v0.1에서 표본 비교 |
| 정적 도구 | 컨테이너 이미지 digest 또는 바이너리 체크섬. 도구별 정책 번들 버전(Kubescape 프레임워크, Checkov 정책 등)과 **온라인 갱신을 끄는 설정**을 `specs/tools/<tool>.yaml`에 기록. 도구별 플래그는 §9.4 표 ✅ |
| 정책 라이브러리 | kyverno/policies 커밋 SHA |
| Python 의존성 | `uv.lock` |
| 실행 환경 | Docker 기반. 호스트 OS, Docker/컨테이너 런타임 버전, CPU 아키텍처 기록(kind 노드 이미지는 호스트와 같은 플랫폼이어야 함 ✅) |
| 난수 | values 표본, 부트스트랩, 반복 표본 추출 시드 고정 |

### 9.2 실행 매니페스트

모든 실행은 `results/<run_id>/manifest.json`을 남긴다: 위 고정값 전부, git 커밋(저장소 생성 후), 케이스별 렌더링 해시, 게이트 결과, 환경 e 구성, 반복 번호, 시작/종료 시각, 호스트 정보. 보고서의 모든 수치는 run_id로 추적할 수 있어야 한다.

### 9.3 결정론과 비결정성

- 케이스 생성기, 게이트 판정 기록, 렌더링, 정적 결과 정규화, 참조 평가기, 채점기는 결정론적이어야 한다(같은 입력 → 바이트 단위 같은 출력, CI에서 검사).
- 런타임은 본질적으로 비결정적이다(스케줄링, CNI 프로그래밍 지연). 대응: §7.4 대기 조건과 상한, §5.5 측정 순서, 반복(§7.5)과 Flakiness 보고.

### 9.4 외부 서비스 의존과 오프라인 재현

- 의존 레지스트리: Docker Hub(`kindest/node`, `kindest/kindnetd`, 일부 도구 이미지), `registry.k8s.io`(agnhost ✅), `quay.io`(Calico `quay.io/calico/*`·`quay.io/tigera/operator`, Cilium `quay.io/cilium/*` ✅ 해당 버전 태그의 매니페스트 기준). 목록을 `specs/registries.yaml`에 둔다.
- Docker Hub 익명 pull 제한을 피하고 오프라인 재실행을 가능하게 하기 위해, 첫 실행에서 필요한 이미지를 digest로 받아 `kind load`하거나 로컬 레지스트리 미러에 저장한다. 미러 절차와 이미지 목록을 docs에 둔다.
- 정적 도구의 정책 번들 온라인 갱신은 끈다(§9.1). 끌 수 없는 도구는 그 사실을 기록하고 번들 버전을 결과에 남긴다. [rev2] 확인한 플래그(각 도구의 고정 버전 태그 소스 ✅):

| 도구 | 오프라인 관련 설정 | 근거 |
|---|---|---|
| Trivy v0.76.2 | `--skip-check-update`(misconfig 검사 번들 갱신 생략), `--checks-bundle-repository`(미러 지정), `--skip-db-update`, `--skip-java-db-update`, `--offline-scan`, `--skip-version-check`, `--disable-telemetry` | `pkg/flag/*.go` 플래그 이름 |
| Kubescape v4.0.21 | `--use-artifacts-from <dir>`("Load artifacts from local directory. If not used will download them"), `--keep-local`(백엔드로 결과 보고 안 함), 사전 내려받기는 `kubescape download` | `cmd/scan/*.go`, `cmd/download/download.go` |
| Checkov 3.4.11 | `--skip-download`("Do not download any data from Prisma Cloud"). API 키 없이 실행 | `checkov/common/util/ext_argument_parser.py` |
| Kyverno CLI v1.20.0 | 기본값으로 클러스터·레지스트리 미접근(`--cluster`=false, `--registry`=false). 정책은 고정 커밋에서 미리 받아 로컬 경로로 넘긴다 | `commands/apply/command.go` |
| [rev3] kube-score v1.20.0, kubeconform v0.8.0 | 네트워크를 막고 실행해도 정상 결과가 나온다 ✅(2026-11-29, macOS `sandbox-exec`로 외부 IP·유닉스 소켓 연결을 거부한 상태에서 40개 매니페스트 실행; 같은 정책에서 `curl`은 실패함을 함께 확인). kubeconform은 `-schema-location`을 `kbt fetch data`가 받은 로컬 스키마(yannh/kubernetes-json-schema@e62c03bd, v1.37.0-standalone-strict)로 지정한다. Kyverno CLI v1.20.0도 같은 조건에서 정상 실행 ✅ | 네트워크 차단 실행 |
| kube-linter, Polaris, kubesec | 규칙이 바이너리에 내장된 것으로 보이나 v0.1에서는 실행하지 않았다(v0.3 도구). 다음 확인: v0.3에서 같은 네트워크 차단 실행 | ⚠️ 미확인 |

## 10. 언어와 도구 선택 근거

**주 언어: Python (3.12+)**, 외부 도구는 CLI/컨테이너로 호출.

| 근거 | 설명 |
|---|---|
| 오케스트레이션 성격 | 핵심 작업은 여러 CLI(helm, kind, kubectl, 정적 도구 10여 개)를 고정 버전으로 실행하고 결과를 정규화하는 것이다. 도구 대부분이 Go 바이너리지만 라이브러리로 링크할 필요가 없다 |
| Kubernetes 연동 | 공식 Python 클라이언트(`kubernetes`, Apache-2.0)로 SAR, 이벤트 watch, Pod 상태를 조회한다. [rev2] 최신 릴리스 v37.0.3(2026-11-18) ✅. README 호환표는 "client 36.y.z: Kubernetes 1.36 (✓)"까지 있고, 클라이언트 주 버전 N이 Kubernetes 1.N을 대상으로 하는 규칙이 일관된다 ✅. v37이 1.37 대상이라는 것은 이 규칙에서 나온 추정이다 ⚠️(호환표 미갱신). v0.1에서 v37.x로 고정하고 SAR·watch 호출을 1.37 클러스터에서 시험한다. [rev3] v0.1 구현은 Python 클라이언트를 쓰지 않고 고정 버전 `kubectl`(v1.37.3, 체크섬 고정)을 subprocess로 호출한다. PSS 단계에는 SAR이 필요 없고 의존성을 줄이기 위해서다. RBAC 단계(v0.3)에서 클라이언트 도입을 다시 판단한다 |
| 분석과 통계 | 클러스터 부트스트랩, 순열 검정, 표 집계를 같은 언어에서 처리(scipy, polars 등 후보) |
| 일관성 | 별도 프로젝트 siem-bench와 같은 구조(uv, src 레이아웃, 실행 매니페스트)를 쓴다 |

전제: **Helm 4**(v4.3.x). Helm 4의 `--wait`는 `watcher`/`hookOnly`/`legacy` 전략 값을 받고, 생략하면 `hookOnly`다. `--wait=false`는 deprecated(경고 후 `hookOnly`로 처리) ✅(helm v4.3.2 `pkg/cmd/flags.go`). [rev2] helm-unittest v1.3.0은 Helm 4 설치 절차를 문서화했다 ✅. chart-testing v3.15.0은 Helm 3 라이브러리와 Helm v3.16.4 포함 이미지를 쓰고 `helm` CLI를 호출하며 Helm 4 지원을 명시하지 않는다 ✅. 따라서 ct는 v0.1에서 Helm 4 바이너리로 시험하고, 실패하면 ct는 자체 이미지(Helm 3)에서 lint 용도로만 쓴다. 설치·대기 판정은 ct가 아니라 본 프로젝트 실행기(§7.4)가 한다.

검토했지만 고르지 않은 대안:

- **Go + client-go / e2e-framework**: Kubernetes 생태계 표준이고 타입 안정성이 좋다. 그러나 분석·통계 코드가 길어지고 기여 장벽이 높다. 런타임 프로브가 성능 병목이 되면 프로브만 Go로 분리하는 것을 v0.6+에 검토한다.
- **Kyverno Chainsaw만으로 구현**: 선언형 e2e 테스트로 런타임 단계를 표현하기 좋다(Apache-2.0 ✅). 하지만 정적 도구 비교·채점은 범위 밖이다. 런타임 실행기 대안으로 v0.2에 시험한다.
- **helm-unittest만으로 구현**: 템플릿 출력 단언에는 좋지만(MIT ✅) 런타임 검증을 할 수 없다. 픽스처 차트의 자체 회귀 테스트로만 쓴다.

**테스트 케이스와 통제 정의는 언어 중립 YAML**로 둔다.

## 11. 윤리·안전, 위험과 한계

### 11.1 윤리·안전

- **허가된 대상만**: 모든 런타임 실험은 실험자가 소유한 로컬 kind 클러스터에서만 한다. 원격 클러스터, 공유 클러스터, 클라우드 계정을 대상으로 하는 실행 경로를 코드에 두지 않는다. [rev7] 예외는 사용자용 `kbt scan cluster`다. 사용자가 고른 context를 읽기 전용으로 읽고(§17.4 가드), 쓰기는 `--probe` 명시와 확인 뒤 전용 네임스페이스 안에서만 한다. 벤치마크 명령(`run --runtime`, `gate`, `runtime`, `netpol run --runtime`)은 여전히 로컬 kind 안전장치를 통과해야만 실행된다. 개발·검증은 로컬 kind에서만 했다.
- **안전장치(v0.1, 모두 만족해야 실행)**: (1) 현재 kubeconfig 컨텍스트가 `kind-` 접두사이고 같은 이름의 클러스터가 `kind get clusters` 목록에 있다, (2) API 서버 엔드포인트 호스트가 루프백(127.0.0.1 또는 ::1)이다, (3) 노드 이름이 로컬 컨테이너 런타임의 kind 노드 컨테이너와 일치한다. 컨텍스트 이름은 사용자가 바꿀 수 있으므로 (1)만으로는 부족하다. [rev5] (1)은 "kbt 전용 kubeconfig(`.cache/kbt/kubeconfig`)에 `kind-<이름>` 컨텍스트가 있다"로 바꿨다. 모든 kubectl 호출이 `--context kind-<이름>`을 넘기고 사용자 `~/.kube/config`는 쓰지 않는다(§16.1).
- **실데이터 금지**: 실제 시크릿, 자격 증명, 개인정보, 실제 조직 설정을 쓰지 않는다. 픽스처의 Secret은 무작위 생성 더미 값이다.
- **공격 기법의 범위**: RBAC 권한 상승 경로는 SAR로 "가능 여부"만 확인한다. 실제 상승을 수행하는 공격 코드(토큰 탈취, 노드 탈출)는 작성하지 않는다. privileged/hostPath 변이는 Pod 생성 가능 여부만 관찰하고 호스트에 접근하는 명령을 실행하지 않는다.
- **공개 차트 결과 공개**: 공개 차트에서 과잉 권한이나 오설정을 발견하면 결과 공개 전에 해당 프로젝트의 보안 정책(SECURITY.md)에 따라 알린다. 단순 기본값 문제는 일반 이슈로 처리할 수 있다.
- **공개 전 점검**: 첫 공개 전에 커밋 작성자 메타데이터(이름·이메일)와 호스팅 계정명이 의도한 공개 식별자인지 확인한다.
- [rev2] **저작권자 표기**: LICENSE와 README의 저작권자 "CH015"는 소유자의 공개 GitHub 핸들(`ch015`)이다(소유자 확인, 2026-11-29). 커밋 메타데이터에는 이 핸들만 쓰고 이메일 주소를 넣지 않는다(저장소 로컬 설정 `user.email` 빈 값, 이메일이 들어가는 trailer 금지).

### 11.2 타당성 위협과 대응

| 위협 | 설명 | 대응 |
|---|---|---|
| **API 검증 거부의 혼입** | 일부 변이는 PSA 전에 API 검증에서 거부된다 ✅ | 유효성 게이트(§5.2), invalid 범주와 거부 원인 분류(§6, §7.4), 보조 변경 기록 |
| **정답과 참조 정책의 순환성** | 같은 사람이 변이·기대 결과와 참조 Rego를 쓰면 참조 기준선이 부당하게 유리하다 | 참조 Rego는 sanity 전용으로 주 비교에서 뺀다. 정답 먼저 커밋, Rego는 그 뒤 PSS 표만 보고 작성. 작성자 분리 시 주 비교 편입 |
| **구현 공유** | Kyverno가 PSA 라이브러리를 포함한다 ✅. PSA 라이브러리 기반 규칙은 PSA와 같은 구현에서 판정이 나온다 | 주 형식 `pod-security-vpol`, PSA 기반 형식은 구현 공유 대조군으로 분리 보고. [rev2] 대조군 형식(`kyverno.io/v1` ClusterPolicy `validate.podSecurity`)은 v1.20.0에서 deprecated ✅이므로, 이후 Kyverno 버전에서 제거되면 대조군은 마지막 지원 버전에 고정한다 |
| 규칙 → 통제 매핑의 주관성 | 도구 규칙 하나가 통제 여럿을 다루거나 반대인 경우 | 매핑표 공개·버전 관리, 다대다 매핑, 매핑 밖 발화 별도 집계, 기준선 잡음 측정 |
| 프로파일 불일치 | 도구 판정 기준과 환경 집행 프로파일이 다르면 차이가 설정의 귀결이 된다 | 주 분석은 프로파일 일치 조합만(§6.3) |
| 합성 픽스처의 대표성 | 단일 위반 변이는 실제 차트의 복합 오설정과 다르다 | 기준 차트 여러 개, 공개 차트 코퍼스로 RQ3/RQ4 교차 확인, 다중 변이(v0.5) |
| 통계적 의존성 | 같은 기준 차트의 케이스는 독립이 아니다 | 2단 클러스터 부트스트랩, 그룹 단위 순열 검정, 사전 표본 계산(§6.6) |
| kind의 일반화 한계 | kind는 컨테이너 안의 노드이며 관리형 클러스터의 어드미션 구성·CNI와 다르다 | 결론을 "kind + 명시한 CNI/PSA 구성"으로 한정해 서술 |
| 버전 드리프트 | 도구와 Kubernetes가 빠르게 바뀐다(PSS도 버전에 따라 통제가 추가됨 ✅) | 벤치마크 버전에 모든 버전 고정, PSA 정책 버전 요인과 클러스터 버전 요인 분리(§7.1) |
| 런타임 비결정성 | CNI 지연, 스케줄링 | 측정 순서 고정, 대기 조건, 반복, Flakiness 보고 |
| 관찰 권한 U의 과소 추정 | 시나리오가 모든 코드 경로를 실행하지 않는다 | EPR_U는 탐색적 상한 추정치로만 해석, 시나리오 공개 |
| 도구 기본 설정 편향 | 도구마다 기본 규칙 집합·심각도 임계값이 다르다 | 기본 설정과 "전체 규칙 활성" 두 가지로 실행, 설정 파일 공개 |
| 공개 픽스처의 LLM 학습 오염(향후) | 현재 LLM 도구는 범위 밖이지만, 공개 픽스처와 기대 결과가 향후 LLM 학습 데이터에 들어갈 수 있다 | LLM 기반 도구를 평가 대상에 넣기 전에(v1.0 이전 결정) 비공개 held-out 변이 집합과 canary 문자열을 정한다 |

### 11.3 프로젝트 위험

| 위험 | 대응 |
|---|---|
| 1인 프로젝트라 독립 검토자 확보가 어려움 | v0.1 DoD에 외부 검토자 1인 검토 기록 포함, v0.4에 독립 작성자 모집 |
| 로컬 자원으로 매트릭스 실험이 오래 걸림 | 요인 교차 범위 제한(§7.1), 실행 규모 추정과 실측(§7.5), CI 축소 매트릭스 |
| 공개 차트의 기본 이미지를 받을 수 없음(Bitnami에서 확인됨 ✅) | 선정 기준으로 정적 전용 분류, legacy 대체 시 별도 표시(§4.3) |
| CIS 조항 번호를 확인하지 못함(버전 2.1.0은 ✅) | CIS 대응은 선택 부록(조항 ID + 링크만), 주 결과는 Kubernetes 문서 통제 기준 |
| kind에서 사용자 네임스페이스 Pod가 실행되지 않을 수 있음(조건은 ✅, 호스트 커널에 달림) | procMount 연산자는 어드미션 판정까지만 측정하는 경로를 둔다(§5.2). v0.1 사전 점검에서 커널 버전 기록 |

## 12. 로드맵

각 마일스톤의 **완료 기준(DoD)** 을 함께 적는다.

### v0.1: PSS 기반 (정적 + PSA)
- `specs/controls.yaml`(PSS 전 통제, 프로파일, 문서 근거), PSS 변이 연산자(+aux), 유효성 게이트, 케이스 YAML 스키마.
- PSS 기준 차트 프로파일 2 × 형태 2, 리소스 종류 6개 × 경로 변형, 음성 대조군 25% 이상.
- 정적 실행기 4개(kubeconform, kube-score, Kyverno CLI `pod-security-vpol`, Conftest 참조 Rego[sanity]) + 매핑표 + 기준선 잡음.
- kind 런타임 실행기: PSA 4수준, §7.4 리소스별 판정, 거부 원인 분류, 안전장치(§11.1).
- 지표 §6.1–§6.3, 실행 매니페스트, 결정론 CI, CI 축소 매트릭스.
- 파일럿으로 p_d, ρ, 케이스당 시간 측정 → §6.6 표본 계산과 §7.5 규모 갱신.
- 문헌 조사(§2.2), 남은 미확인 항목 해소: 호스트 커널의 사용자 네임스페이스 실행 시험, ct의 Helm 4 실행 시험, 내장 규칙 정적 도구의 네트워크 차단 실행, NSA/CISA PDF 수동 대조.
- 정답 커밋 → 참조 Rego 커밋 순서 기록, 가설 판정 기준 고정.
- [rev3] **구현 현황(2026-11-29)**:
  - 구현: `specs/controls.yaml`(19개), 기준 픽스처 4개(프로파일 2 × 형태 2), 변이 연산자 39개(위반 23, 표기 변이 2, 음성 대조 14), 리소스 6종, 케이스 1,104개(음성 대조 33%), 케이스 JSON Schema, 오프라인 유효성 사전 검사, 정적 실행기 4개(kubeconform, kube-score, Kyverno CLI `pod-security-vpol`, 참조 평가기 `ref-pss`[sanity]) + 매핑표 + 기준선 잡음 자동 제외, §6.1 지표와 2단 클러스터 부트스트랩, §6.2–§6.3 지표 코드, 안전장치, kind 실행기·유효성 게이트(opt-in), 실행 매니페스트, 결정론 테스트, CI(오프라인 테스트 + 고정 도구 실행 + 수동 실행 kind 작업).
  - 정답 커밋(`specs/`, `fixtures/`)이 참조 평가기 커밋보다 먼저다(커밋 순서로 기록).
  - 미구현·미완: 실제 클러스터 런타임 실행과 유효성 게이트 실행(개발 호스트에 Docker 데몬 없음), 파일럿 기반 p_d·ρ·케이스당 시간 측정, Conftest 참조 Rego(파이썬 평가기로 대체, §15.1), 도구 "전체 규칙 활성" 설정, 도구 간 순열 검정·Holm 보정의 보고서 연결, Obuchowski 클러스터 보정 McNemar(§6.6, 미구현), PSA 차등 대조(§5.4 [rev4]), 실제 kind 출력 픽스처(stderr·이벤트 JSON) 기반 판정 테스트, ct·helm-unittest 시험(Helm 렌더링을 쓰지 않으므로 해당 없음, §15.1), 사용자 네임스페이스 Pod 실행 시험, NSA/CISA PDF 대조, 체계적 문헌 조사, 외부 검토자 검토 기록.
  - 따라서 v0.1 DoD("`kbt run experiments/v0.1-pss.yaml` 한 번으로 … D·BS·EG·PA·NA·κ·PABAK 표")는 **정적 부분만 충족**한다.
- [rev5] **v0.2 시점 갱신(2026-11-30)**: 런타임 실행, 유효성 게이트, 파일럿 p_d·ρ·케이스당 시간, PSA 차등 대조, 실제 kind 출력 기반 판정 테스트를 로컬 kind에서 실제로 실행해 끝냈다(§16). 이로써 v0.1 DoD의 런타임 표도 나온다. 남은 v0.1 항목: Conftest Rego, 도구 "전체 규칙 활성" 설정, 순열 검정·Holm의 보고서 연결, Obuchowski McNemar, 사용자 네임스페이스 Pod 실행 시험, NSA/CISA PDF 대조, 체계적 문헌 조사, 외부 검토자 검토 기록.
- **DoD**: `kbt run experiments/v0.1-pss.yaml` 한 번으로 정적 도구별 F1과 프로파일 일치 조건의 D·BS·EG·PA·NA·κ·PABAK 표가 나온다. 같은 커밋에서 다시 실행하면 정적 수치는 동일하고 런타임 수치는 Flakiness 범위 안에서 동일하다. 외부 검토자 1인의 케이스 검토 기록이 있다.

### v0.2: NetworkPolicy와 어드미션
- NetworkPolicy 참조 평가기(M*)와 골든 테스트, 프로브 매트릭스(§5.5 순서).
- CNI 요인: kindnet, Calico, Cilium, 미구현 대조군(측정기 검증).
- Kyverno 어드미션 런타임 기준선(§7.2-4)과 구현 공유 대조군. Chainsaw 실행기 시험.
- **DoD**: CNI별 Matrix Accuracy, False-Open/Closed Rate와 셀 단위 불일치 목록, 정책 엔진 기준선의 정적–런타임 표가 나온다.
- [rev5] **구현 현황(2026-11-30)**: 구현·실측: NetworkPolicy 참조 평가기와 골든 테스트, 9 케이스(위반 4, 과잉 차단 1, 음성 대조 3 + 기준), 프로브 매트릭스, CNI 2종(kindnet, Calico v3.33.1 digest 고정) 실측, 정적 존재 검사 2종(내장 `np-exists`, kube-score `pod-networkpolicy`)과 런타임 격리의 비교, 셀 단위 불일치 목록(`mismatches.jsonl`). 미구현: Cilium, 정책 미구현 대조군(flannel), Kyverno 어드미션 런타임 기준선, Chainsaw. 케이스 9개는 H2의 CNI 간 차이 검정(0.05 차이)에 턱없이 적다(§16.4).

### v0.3: RBAC와 공개 차트
- RBAC 변이, Ω_RBAC 열거, risky 집합, SAR, 감사 로그 + audit2rbac.
- 공개 차트 코퍼스(선정 기준 통과 20–50개) 수집 명세, 정적 전체 도구 실행, 런타임 코퍼스 차트의 런타임 실행.
- **DoD**: 픽스처 EPR·Risky-Verb Recall(두 집단), 공개 차트 EPR_U 분포와 정적–런타임 일치도가 나온다.
- [rev7] **실제 v0.3(2026-12-02)**: 저장소 소유자의 목표("목데이터 수준이 아닌 실제 사용 가능한 동작 수준")에 맞춰 v0.3은 사용자용 스캐너 `kbt scan`으로 바꿨다(§17). 위 목록 중 구현한 것은 RBAC 위험 동사의 정적 탐지(risky 집합에 해당하는 규칙, 역할 단위)와 공개 차트 4개의 렌더링·설치·스캔이다. RBAC 변이, Ω_RBAC 열거, SAR, 감사 로그 기반 EPR, 20–50개 코퍼스와 그 런타임 실행은 하지 않았고 v0.4 이후로 넘긴다. 따라서 위 DoD는 충족하지 않는다.

### v0.4: 민감도와 정답 품질
- PSA 정책 버전 고정(`v1.33` vs `latest`), 클러스터 버전 3개(20% 표본), values 표본(VS), 면제 실험.
- 독립 작성자 2인의 기대 결과 일치도(κ, PABAK) 측정, 변이 작성 가이드 공개.
- **DoD**: 조건별 Δ 표와 정답 일치도 수치가 공개된다.

### v0.5: 원인 분석과 확장
- 다중 변이, Enforcement-Gap 하위 유형 자동 분류, Gatekeeper 어드미션 비교.
- `kubectl debug` 경로의 ephemeralContainers 별도 실험(후보).
- **DoD**: EG 하위 유형(설정/구현/도구 오탐) 분포가 통제별로 나온다.

### v0.6–v0.9: 안정화
- 새 도구·새 CNI 제출 형식(어댑터 + 매핑표) 확정, 제출 가이드.
- HTML 보고서, 결과 비교 도구, 필요 시 Go 프로브.
- LLM 도구 평가 여부 결정과 held-out·canary 정책(§11.2).
- 공개 피드백 반영 후 지표 정의 동결.

### v1.0: 벤치마크 동결과 공개
- 사양 동결(통제 목록, 변이, 환경, 도구 버전, 지표). `k8s-baseline-tests-1.0`으로 명명.
- 기준 결과와 기술 보고서 공개, CITATION.cff, 결과 아카이브(DOI 발급 서비스 검토 ⚠️).
- **DoD**: 외부 사용자가 문서만 보고 새 정적 도구나 CNI를 추가하고 같은 조건의 점수를 얻을 수 있다.

## 13. 사실 확인 로그

확인일: 2026-11-29. 방법: GitHub REST API(`gh api repos/<repo>`의 `license.spdx_id`, `/license`의 LICENSE 원문, `/releases/latest`, `/releases`, `/contents`, `?ref=<tag>`), kubernetes/website main 원문, kubernetes/kubernetes v1.37.3 소스(raw), Crossref API, Semantic Scholar API, arXiv API, Docker Hub API, 웹 검색. 개정판(rev1)에서 추가·수정한 항목은 **[rev1]** 로 표시한다. 보강판(rev2, 2026-11-29)은 rev1에 남은 🔎/⚠️ 항목을 다시 확인한 결과를 **[rev2]** 로 표시한다. rev2의 추가 방법: 고정 태그 소스 원문(kind v0.33.0, kyverno v1.20.0, trivy v0.76.2, kubescape v4.0.21, checkov 3.4.11, calico v3.33.1, cilium v1.20.5, helm v4.3.2, chart-testing v3.15.0, helm-unittest v1.3.0), `registry.k8s.io` 레지스트리 API, `bitnami/containers` 공지 이슈, CIS 공식 페이지·이용약관, Kubernetes 문서 `user-namespaces.md`·기능 게이트 파일, arXiv HTML/PDF 본문.

| 항목 | 결과 | 상태 |
|---|---|---|
| kubernetes/kubernetes 라이선스·최신 릴리스 | Apache-2.0, v1.37.3 (2026-11-25) | ✅ |
| kind 라이선스·최신 릴리스·기본 노드 | Apache-2.0, v0.33.0 (2026-08-26), `kindest/node:v1.37.0`, 사전 빌드 v1.36.4/v1.35.8/v1.34.11, digest 사용 필수 | ✅ |
| kind NetworkPolicy 기본 지원 | v0.24.0부터 kube-network-policies로 지원 | ✅ (릴리스 노트) |
| [rev1] kind v0.33.0 기본 CNI | `docker.io/kindest/kindnetd:v20260820-69b56db7` (`pkg/build/nodeimage/const_cni.go`, v0.33.0 태그) | ✅ |
| [rev1] kindnetd의 kube-network-policies 버전 | v0.33.0 태그: `v1.0.1-0.20260528073847-f67f0fb35e2b`. kind main 브랜치: `v1.1.2` | ✅ |
| [rev1] `kubernetes-sigs/kindnet` v1.0.3 | 별도 저장소 릴리스. kind 기본 CNI 버전이 아님 | ✅ |
| Helm | Apache-2.0, v4.3.2 (2026-11-13) | ✅ |
| [rev1] Helm 3 계열 | v3.22.1 (2026-10-15) 릴리스, 유지보수 중 | ✅ |
| [rev1] Helm 4 `--wait` | 값 `watcher`/`hookOnly`/`legacy`, 생략 시 `hookOnly`, `--wait=false`는 deprecated | ✅ (v4.3.2 `pkg/cmd/flags.go`) |
| Kyverno, kyverno/policies, Chainsaw | Apache-2.0; v1.20.0; `pod-security-vpol/{baseline,restricted}` 존재; v0.2.15 | ✅ |
| [rev1] Kyverno의 PSA 의존성 | `go.mod`(v1.20.0) `k8s.io/pod-security-admission v0.37.1`, `github.com/kyverno/pod-security-admission`로 replace | ✅ |
| Conftest | Apache-2.0(LICENSE 원문, API는 NOASSERTION), v0.71.1 | ✅ |
| OPA, Gatekeeper | Apache-2.0, v1.23.0, v3.23.1 | ✅ |
| kube-score | MIT, v1.20.0 (2025-04-28) | ✅ |
| kubeconform, kube-linter, Polaris, Checkov, Trivy, Kubescape, kubesec | Apache-2.0; v0.8.0, v0.8.3, v10.2.7, 3.4.11, v0.76.2, v4.0.21, v2.15.0 | ✅ |
| [rev1] kube-bench CIS 설정 | v0.16.0 태그: `cfg/`는 `cis-1.12`까지, 1.34 → `cis-1.12`. main 브랜치: `cis-2.0` 추가(커밋 2026-08-18 "add CIS-2.0 support"), 1.34/1.35 → `cis-2.0`, 1.36+ 대응 없음 | ✅ |
| Calico, Cilium | Apache-2.0, v3.33.1, v1.20.5 | ✅ |
| chart-testing, helm-unittest | Apache-2.0 v3.15.0, MIT v1.3.0 | ✅ |
| [rev1] agnhost | kubernetes v1.37.3 `test/images/agnhost/VERSION` = 2.66.1, 하위 명령 `connect`, `serve-hostname`, `netexec` 존재, Apache-2.0 저장소 | ✅ (소스) |
| Cyclonus | `mattfenwick/cyclonus`, MIT, 마지막 푸시 2024-07 | ✅ |
| audit2rbac | Apache-2.0(LICENSE 원문), 마지막 푸시 2023-02 | ✅ |
| rbac-tool, kubectl-who-can, kwok, network-policy-api | Apache-2.0 | ✅ |
| KubiScan | GPL-3.0 | ✅ |
| prometheus-community/helm-charts | Apache-2.0 | ✅ |
| bitnami/charts | Apache-2.0 (LICENSE.md SPDX, Broadcom 저작권 표시) | ✅ |
| [rev1] Bitnami 이미지 상태 | `docker.io/bitnami/postgresql` 태그는 `latest` 계열만. 차트 기본 태그 `17.6.0-debian-12-r4`는 `bitnamilegacy/postgresql`에 있음(2025-08-28 갱신). `bitnamilegacy` 저장소 339개, `legacybitnami` 0개 | ✅ (Docker Hub API, bitnami/charts `values.yaml`) |
| [rev2] Bitnami 카탈로그 정리 일정 | 2025-08-28 시작(새 게시 중단, 버전 태그를 `bitnamilegacy`로 이동), `docker.io/bitnami` 삭제 2025-09-29로 연기, 브라운아웃 3회 | ✅ (`bitnami/containers` 이슈 #83267 본문) |
| PSS 프로파일과 통제 목록 | §2.2 표와 같음. Host Probes/Lifecycle Hooks(v1.34+) 포함 | ✅ |
| [rev1] PSA Host Probes 검사 최소 버전 | `MinimumVersion: 1.34`, Level baseline (`check_hostProbesAndhostLifecycle.go`) | ✅ |
| [rev1] PSA capabilities 비교 | 문자열 정확 일치(`"ALL"`, 허용 목록 대문자) | ✅ (`check_capabilities_{baseline,restricted}.go`) |
| PSA stable 버전, 모드, 면제, 워크로드 리소스 동작 | v1.25 stable; enforce/audit/warn; Usernames/RuntimeClassNames/Namespaces; enforce는 Pod에만 | ✅ |
| [rev1] API 검증 제약 | ephemeralContainers 생성 시 금지(L5770), Pod 템플릿 금지(L7507), privileged + allowPrivilegeEscalation=false 금지(L8829), procMount Unmasked는 hostUsers=false 필요(L8822), hostUsers=false는 hostNetwork/PID/IPC 금지 | ✅ (v1.37.3 `validation.go`) |
| [rev1] `FailedCreate` 이벤트 이유 | `FailedCreatePodReason = "FailedCreate"`(`pkg/controller/controller_utils.go`), ReplicaSet 컨트롤러가 사용 | ✅ |
| [rev1] 이벤트 보존 기본값 | kube-apiserver `--event-ttl` 기본 1시간 | ✅ (v1.37.3 `pkg/controlplane/apiserver/options/options.go`) |
| [rev1] SelfSubjectRulesReview 한계 | 불완전할 수 있음, 인가 결정에 쓰지 말 것, SAR 사용 권장 | ✅ (`k8s.io/api/authorization/v1/types.go`) |
| NetworkPolicy는 구현 플러그인 없으면 효과 없음 | 문서 명시 | ✅ |
| [rev1] NetworkPolicy 처리 지연 | 처리 시점 API로 알 수 없음, 처리 전 Pod는 보호 없이 시작 가능, allow 규칙이 늦게 적용될 수 있음 | ✅ (`network-policies.md` "Pod lifecycle") |
| RBAC Good Practices 위험 항목 | §2.2 목록 | ✅ |
| [rev1] 선행 연구 3편 서지 | 제목·학술지·연도·저자 Crossref 일치. ICSE 2024 companion 제목 "Automated Security Repair for Helm Charts", 기능 프로파일 단계(초록) | ✅ |
| [rev1] arXiv 4편(2504.11126, 2506.21134, 2606.24438, 2609.27030) | 제목·저자·날짜·초록 | ✅ (arXiv API) |
| [rev2] arXiv 4편 본문 | 측정 방법(정적/런타임), 데이터, 정답 유무를 §2.2 표에 반영. 2606.24438·2506.21134·2504.11126은 HTML 본문, 2609.27030은 PDF 텍스트 추출 | ✅ (본문). 2606.24438·2504.11126의 뒷부분은 자동 추출 요약 의존 |
| NSA/CISA Kubernetes Hardening Guidance | v1.2, 2022-08 | 🔎 [rev2] 공식 PDF가 자동 요청에 HTTP 403. 다음 확인: v0.1 착수 시 수동 내려받기 |
| [rev2] CIS Benchmark PDF 라이선스 | CC BY-NC-SA 4.0 + 비회원 약관 추가 제한(웹 게시 금지, 직접 기반 2차 저작물 금지 등) | ✅ (CIS 비회원 이용약관 원문) |
| [rev2] CIS Kubernetes Benchmark 최신 버전 | **2.1.0**(CIS 공식 벤치마크 페이지 "Recent versions available"의 유일한 Kubernetes 항목). rev1의 2.0.1은 정정. kube-bench는 `cis-2.0`까지 | ✅ |
| CIS 조항 번호 | 원문 대조 안 함. 설계에서 쓰지 않음 | ⚠️ 미확인 (등록 후 PDF 필요. 다음 확인: CIS 부록 결정 시) |
| [rev2] agnhost 레지스트리 게시 태그·digest | `registry.k8s.io/e2e-test-images/agnhost:2.66.1`, 인덱스 digest `sha256:6e2eef87…66a4` | ✅ (레지스트리 API) |
| [rev2] PSA 거부 메시지 형식 | `Forbidden`, `violates PodSecurity "<level>:<version>": <상세>` | ✅ (v1.37.3 `admission.go`, `response.go`) |
| [rev2] StatefulSet/DaemonSet/Job의 Pod 생성 실패 이벤트 | 셋 다 이유 `FailedCreate`, Warning, 이벤트는 각 워크로드 객체(StatefulSet/DaemonSet/Job)에 붙음 | ✅ (v1.37.3 `stateful_pod_control.go`, `daemon_controller.go`, `job_controller.go`, `controller_utils.go`) |
| [rev2] kind 노드의 사용자 네임스페이스 Pod 실행 조건 | `UserNamespacesSupport` v1.36 stable(잠김), containerd ≥ 2.0, Linux ≥ 6.3(tmpfs idmap). kind v0.33.0 base containerd v2.3.4 | ✅ 조건. 실제 실행 여부는 호스트 커널에 달려 ⚠️ (v0.1 사전 점검) |
| [rev2] Kyverno v1.20.0의 PSA 라이브러리 기반 규칙 형식과 CLI 오프라인 적용 | `kyverno.io/v1` ClusterPolicy `validate.podSecurity{level,version,exclude}`, CRD 버전 deprecated. `kyverno apply`는 기본 `--cluster`=false, `--registry`=false | ✅ (v1.20.0 CRD, `apply/command.go`) |
| [rev2] kind에서 NetworkPolicy 미구현 대조군 구성 | kindnetd에는 정책 끄기 플래그 없음(정책 컨트롤러 항상 시작, `FailOpen: true`). kind `disableDefaultCNI: true` 문서화. flannel은 기본으로 정책 미집행(`netpol.enabled` 옵션 별도) | ✅ (kind v0.33.0 `main.go`·`configuration.md`, flannel README). 실제 FO≈1은 v0.2 실측 |
| CNI별 정책 집행 지연 수치 | 측정값이라 문헌 확인 대상이 아님. 문서는 지연을 API로 알 수 없다고만 함 ✅ | ⚠️ 미확인 (v0.2 실측으로 채움) |
| [rev2] 정적 도구별 온라인 갱신 비활성화 | Trivy·Kubescape·Checkov·Kyverno CLI 플래그 확인(§9.4 표). kube-score·kube-linter·Polaris·kubesec·kubeconform은 플래그 대신 네트워크 차단 실행으로 확인 예정 | ✅ 4종 / ⚠️ 5종 (v0.1) |
| [rev2] Calico·Cilium 이미지 레지스트리 | `quay.io/calico/*`, `quay.io/tigera/operator:v1.44.1`, `quay.io/cilium/{cilium,operator}` | ✅ (각 버전 태그 매니페스트·values) |
| [rev2] helm-unittest·chart-testing의 Helm 4 호환성 | helm-unittest v1.3.0: Helm 4 설치 문서화, `helm/v4` 의존. ct v3.15.0: Helm 3 라이브러리·Helm v3.16.4 이미지, `helm` CLI 호출, Helm 4 지원 명시 없음 | ✅ (문서·소스). ct의 실제 Helm 4 동작은 v0.1 시험 |
| [rev2] Kubernetes Python 클라이언트 지원 버전 | 최신 v37.0.3(2026-11-18), Apache-2.0. README 호환표는 36.y.z ↔ 1.36까지 | ✅. v37 ↔ 1.37은 명명 규칙상 추정 ⚠️ |
| NSA/CISA 지침의 저작권 상태 | 지침 안 "Copyright recognition" 절이 Kubernetes 문서 CC BY 4.0을 언급한다는 검색 요약만 있음 | ⚠️ 미확인 [rev2] PDF 403. 다음 확인: v0.1 착수 시 수동 대조. 그 전에는 인용하지 않음 |
| [rev2] κ 역설, PABAK, McNemar 표본 근사식, Obuchowski 클러스터 보정 | 서지 확인: Feinstein & Cicchetti 1990(DOI 10.1016/0895-4356(90)90158-L), Byrt et al. 1993(DOI 10.1016/0895-4356(93)90018-V), Connor 1987(DOI 10.2307/2531961), Obuchowski 1998(DOI 10.1002/(SICI)1097-0258(19980715)17:13<1495::AID-SIM863>3.0.CO;2-I) | ✅ 서지(Crossref). 본문 식 대조 ⚠️ (유료 학술지. 다음 확인: v0.1 파일럿 후 표본 재계산 시) |
| 케이스당 실행 시간, 하드웨어 요구 | 가정값. 사실 확인 대상이 아니라 측정 대상 | ⚠️ 미확인 (v0.1 파일럿 실측 후 §7.5 갱신) |
| [rev2] kindnetd 정책 데이터플레인 fail-open | `FailOpen: true` | ✅ (kind v0.33.0 `images/kindnetd/cmd/kindnetd/main.go`) |
| [rev2] flannel | v0.28.11, Apache-2.0, `flanneld`는 NetworkPolicy를 직접 집행하지 않음 | ✅ (GitHub API, README) |
| [rev2] LLM 단가(비용 추정용) | Opus 5.5 $4/$20, Sonnet 5.5 $2/$10, Haiku 5.5 $0.10/$0.50 (≤100k 프롬프트), Batch 50% 할인 | ✅ (Anthropic 공식 가격 페이지, 조회 2026-11-29). 토큰·호출 수는 가정 ⚠️ |
| [rev2] GitHub Actions 과금 | 공개 저장소의 표준 GitHub-hosted runner 무료, 비공개 Linux 2코어 $0.006/분 | ✅ (GitHub Docs, 조회 2026-11-29) |
| 정적–런타임 비교 선행 연구 유무 | [rev2] arXiv 구조화 검색 4개 질의(§2.2 검색 기록)에서 같은 비교를 한 연구는 찾지 못함. 학회 DB·인용 추적 미실시 | ⚠️ 미확인 (v0.1 체계적 조사) |
| GPL 도구를 별도 프로세스로 실행할 때의 라이선스 영향 | 일반적 해석상 문제 없음 | ⚖️ |
| CIS 조항 ID만 쓰는 대응표의 라이선스 영향 | 해석 필요 | ⚖️ |
| [rev3] PSA v1.37.3 검사 목록 | 19개 검사(`policy/check_*.go`): Baseline 12, Restricted 7(`procMount_restricted` 포함, 최소 버전 1.35). Restricted 볼륨 허용 목록에 `image` 포함 | ✅ (소스, `?ref=v1.37.3`) |
| [rev3] PSA v1.35+ 사용자 네임스페이스 완화 | `hostUsers: false`이면 procMount(Baseline), runAsNonRoot, runAsUser 검사 생략 | ✅ (소스) |
| [rev3] 허용 sysctl v1.37 추가분 | `net.ipv4.tcp_slow_start_after_idle`, `net.ipv4.tcp_notsent_lowat`(1.37), `tcp_rmem`/`tcp_wmem`(1.32) | ✅ (소스 `check_sysctls.go`) |
| [rev3] hostNetwork Pod의 hostPort 기본값 | `SetDefaults_Pod`가 hostPort=containerPort로 채움(Pod만, 템플릿 아님) | ✅ (소스 `pkg/apis/core/v1/defaults.go`) |
| [rev3] 도구 릴리스와 체크섬 | kubeconform v0.8.0(2026-06-04), kube-score v1.20.0(2025-04-28), Kyverno v1.20.0(2026-11-12), kind v0.33.0, kubectl v1.37.3. 릴리스 자산 digest/`checksums.txt`/`dl.k8s.io` `.sha256`와 내려받은 파일의 SHA-256 일치 | ✅ (`specs/downloads.yaml`) |
| [rev3] kyverno/policies 고정 커밋 | `39ad3cebdfcd9da4cd8129f36ae9b0f4016d5d27`(2026-11-27), `pod-security-vpol`은 `policies.kyverno.io/v1` ValidatingPolicy 19개(Baseline 12, Restricted 7), Apache-2.0 | ✅ |
| [rev3] Kyverno CLI의 vpol 오프라인 실행 | `kyverno apply <정책 파일들> --resource … --policy-report --output-format json`이 클러스터 없이 동작. `-o json`은 v1.20.0에서 deprecated | ✅ (실행) |
| [rev3] Kubernetes JSON schema 저장소 | yannh/kubernetes-json-schema, Apache-2.0, v1.37.0-standalone-strict 존재 | ✅ |
| [rev3] kind 노드 이미지 digest | v1.37.0 `sha256:a1ed56cf…`, v1.36.4 `sha256:099e0493…`, v1.35.8 `sha256:07b2536e…` | ✅ (v0.33.0 릴리스 노트) |
| [rev3] 런타임 단계 실제 동작 | 개발 호스트에 Docker 데몬이 없어 실행하지 못함. 다음 확인: Docker가 있는 호스트 또는 CI 수동 실행(`runtime-kind` 작업) | ⚠️ 미검증 |

## 14. 열린 질문

1. 주 런타임 기준 Kubernetes 버전: kind 기본 v1.37.0인가, 최신 패치(v1.37.3) 노드 이미지를 직접 빌드할 것인가?
2. deferred-deny를 "거부"로 셀 것인가? 현재 설계는 거부로 세되 DF로 따로 보고한다. 운영 관점에서는 "설치는 성공했으나 서비스 불능"이라 별도 범주가 더 적절할 수 있다.
3. ~~NetworkPolicy 미구현 대조군을 kind에서 어떻게 만들 것인가?~~ [rev2] 설계 결정: `disableDefaultCNI: true` + flannel 기본 설치(§7.1). 사실 근거는 ✅, 실제 동작(FO≈1)은 v0.2 첫 실행에서 확인한다.
4. 공개 차트에서 발견한 문제의 공개 절차(§11.1)를 어디까지 형식화할 것인가?
5. CIS 대응표를 둘 것인가? 기본안은 선택 부록(조항 ID + 링크만)이다.
6. 가설 판정 기준을 외부 시간 기록 저장소(OSF 등)에 등록할 것인가, 저장소 릴리스 태그로 충분한가?

## 15. v0.1 구현과 설계의 차이 [rev3]

### 15.1 바꾼 결정

| 설계(rev2) | v0.1 구현 | 이유 | 다시 볼 시점 |
|---|---|---|---|
| 픽스처는 Helm 차트, `helm template`으로 렌더링 | 픽스처는 Pod 템플릿 YAML(`fixtures/pss/`), 생성기가 리소스 6종 매니페스트를 직접 만든다 | 변이가 Pod 템플릿 단위라 차트 템플릿이 정답에 기여하지 않고, 기본 경로에 Helm 바이너리 의존을 없앤다 | v0.3 공개 차트 코퍼스(렌더링이 필요해짐) |
| 런타임 설치는 `helm install` | `kubectl apply`(케이스 네임스페이스 하나에 매니페스트 하나) | 위와 같음. 설치 후 판정 규칙(§7.4)은 같다 | v0.3 |
| 참조 정적 기준선은 Conftest Rego | 파이썬 참조 평가기 `ref-pss`(`src/k8s_baseline_tests/pss.py`) | 레이블 교차 검사(`kbt lint-specs`)에 같은 평가기를 쓰려면 프로세스 안에서 도는 구현이 필요했다. sanity 전용이라는 위치는 같다 | 독립 작성자가 생기면 Rego 판을 따로 둔다 |
| 이벤트 watch + ownerReferences 추적 | 네임스페이스 단위 polling(§7.4 [rev3]) | 케이스별 네임스페이스라 소유 체인 추적이 같은 결과를 준다고 판단. 실측 전이다 | 런타임 첫 실행 |
| Kubernetes Python 클라이언트 | 고정 버전 `kubectl` subprocess | PSS 단계에 SAR이 필요 없다(§10 [rev3]) | v0.3 |
| 기준선 잡음은 사람이 기준 차트를 고친 뒤 남는 것만 "기준 불일치" | [rev4] 도구 명세에 근거와 함께 선언한 불일치(kube-score `runAsUser`)만 채점에서 빼고 실효 커버리지에 반영한다. 선언 없는 기준선 잡음은 FP로 남기고 경고한다(§6 [rev4]). rev3의 자동 제외는 오탐을 숨겨 폐기했다 | 독립 검토 M-7 | — |
| 정적 도구 4개에 Conftest 포함 | kubeconform, kube-score, Kyverno CLI, `ref-pss` | 위 Conftest 대체 | — |

### 15.2 디렉터리 구조 (v0.1 실제)

`specs/controls.yaml`, `specs/operators/pss.yaml`(변이 연산자), `specs/schemas/case.schema.json`, `specs/envs/{psa,deny-reasons}.yaml`, `specs/tools/*.yaml`, `specs/downloads.yaml`(네트워크 입력의 URL·SHA-256), `fixtures/pss/*.yaml`, `experiments/{sample,v0.1-pss,ci-mini}.yaml`, `kind/cluster.yaml`, `src/k8s_baseline_tests/{cli,cases,pss,specs,workloads,pipeline,report,fetch,util}.py`, `src/k8s_baseline_tests/{static,scoring,runtime}/`, `tests/`. §8.2의 `charts/`, `policies/`, `docker/`, `docs/`, `third_party/LICENSES/`, `CITATION.cff`는 만들지 않았다. 외부 정책·스키마·바이너리는 저장소에 두지 않고 `kbt fetch`로 `.cache/kbt/`에 받는다(복사한 서드파티 파일이 없어 `third_party/LICENSES/`가 필요 없다. 출처는 `NOTICE`).

### 15.3 v0.1 정적 결과에서 나온 사실 (합성 픽스처 기준, 런타임 미측정)

`experiments/v0.1-pss.yaml`, 1,104 케이스 × 19 통제(2026-11-29):

- Kyverno CLI + `pod-security-vpol`: 커버리지 19/19. [rev4] 목표 통제 쌍 TP 714, FP 0, FN 0(재현율·F1 1.000). 전체 쌍 P=1.000, R=0.991, F1=0.995(95% CI [0.990, 0.999], 변이 그룹 부트스트랩. rev3에 적은 [0.986, 0.999]는 2단 부트스트랩 값으로 이제 보조). FN 24건은 모두 비목표 쌍인 hostNetwork 케이스의 hostPorts다(§5.2 [rev3] 기본값 처리). 이 쌍(`effective_only`)을 뺀 제출 매니페스트 기준 재현율은 1.000이다. 표기 변이(`drop: ["all"]`, `add: ["net_raw"]`)는 모두 위반으로 판정했고, 사용자 네임스페이스 완화도 PSA와 같게 처리했다.
- kube-score v1.20.0 기본 검사: PSS 대응 규칙은 `container-security-context-privileged`(privileged)와 `container-security-context-user-group-id`(runAsUser, UID/GID ≥ 10000 요구라 기준 불일치로 제외)뿐이다. 채점된 통제는 privileged 하나(재현율 1.000), e2e 재현율 0.014, 실효 커버리지 1/19.
- kubeconform: PSS 통제와 대응하는 규칙이 없다(영 기준선). 1,104개 모두 스키마 유효.
- 이 수치는 H1의 정적 쪽 절반이다. 정적–런타임 차이(RQ3)는 런타임 실측 뒤에만 말할 수 있다.

### 15.4 남은 미검증 항목 (v0.1)

- 런타임 단계 전체(kind 실행기, 유효성 게이트, 판정 규칙의 실제 메시지 형식, 대기 상한): 코드와 단위 테스트만 있다. 다음 확인: Docker가 있는 호스트 또는 CI `runtime-kind` 수동 실행.
- [rev5] 런타임 단계 전체는 v0.2에서 실제 kind로 실행했다(§16). 아래 두 항목 중 agnhost 실행은 확인됐고(PSA가 허용한 케이스의 Pod가 생성됨, NetworkPolicy 프로브는 Ready), 사용자 네임스페이스 Pod가 Running까지 가는지는 판정 규칙(Pod 생성 = allow)이 보지 않아 따로 확인하지 않았다.
- 사용자 네임스페이스 Pod 실행(§5.2): 런타임 단계와 함께 확인.
- agnhost 하위 명령(`serve-hostname`, `dns-suffix`, `pause`)이 기준 픽스처에서 정상 실행되는지: 런타임 단계와 함께 확인(어드미션 판정에는 영향 없음).
- 나머지는 §12 v0.1 [rev3] 미구현 목록과 §13의 ⚠️ 항목.

### 15.5 v0.1 구현 독립 검토 반영 [rev4]

검토 결과 major 9건·minor 11건 가운데 코드로 고친 항목과 위치:

| 지적 | 변경 | 위치 |
|---|---|---|
| 어드미션 외 실패가 deny로 집계됨 | 어드미션 원인만 deny, 그 밖은 error(§7.4 [rev4]) | `runtime/observe.py` |
| 환경 간 네임스페이스 이름 충돌 | 환경 이름 해시를 넣은 이름, 종료 중 네임스페이스 대기 | `runtime/runner.py` `runtime_namespace`, `wait_namespace_absent` |
| 예외 하나가 실행 전체 중단, 결과 유실 | 케이스 단위 예외 → error, JSONL 즉시 기록, `--resume` | `runtime/runner.py` |
| 유효성 게이트가 채택·채점에 쓰이지 않음 | `run --runtime`이 게이트 먼저 실행, 통과 케이스만 런타임, 실패 케이스는 분모 제외, Invalid Rate는 게이트 통과 케이스만 분모(게이트 없으면 N/A) | `pipeline.py`, `scoring/runtime.py`, `cli.py` |
| 물려받은 위반이 지표를 좌우 | 목표 통제 지표(주)와 비목표 쌍 분리(§6.1 [rev4]) | `scoring/static.py`, `report.py` |
| 기준선 잡음 자동 제외가 오탐을 숨김 | 선언된 불일치만 제외, 잡음은 경고와 함께 FP 유지, 실효 커버리지 | `scoring/static.py` |
| 기준 차트 4개로 2단 부트스트랩을 주 CI로 사용 | 변이 그룹 부트스트랩을 주 CI로(§6.6 [rev4]) | `scoring/static.py` |
| 반복 1회에서 Flakiness 0 | 반복된 케이스가 없으면 N/A, 10% 표본 반복 구현(§7.5) | `scoring/runtime.py`, `runtime/runner.py` `plan_jobs` |
| 시간 상한 시 뒤쪽 환경이 체계적으로 빠짐 | 시드 고정 무작위 작업 순서, 환경별 완료율 보고 | `runtime/runner.py`, `report.py` |
| Kyverno `error`를 위반으로 셈 | s = error, 채점 제외, eval_errors로 집계 | `static/tools.py` |
| hostNetwork hostPorts가 도구 FN으로 섞임 | `effective_only` 표시, 제출 매니페스트 기준 지표(§5.3 [rev4]) | `specs/operators/pss.yaml`, `cases.py`, `scoring/static.py` |
| `--out`의 이전 결과가 섞임 | 실행 전 kbt가 쓰는 경로만 삭제 | `pipeline.py` `clear_outputs` |
| `FailedCreate` 접두사 일치 | 이유 정확 일치 | `runtime/observe.py` |

회귀 테스트는 `tests/test_review_regressions.py`에 있다(검토 대상 커밋에서 25개 중 24개 실패, 수정 후 전부 통과). 런타임 코드는 모의 kubectl로만 검증했고, 실제 kind 출력으로 판정 규칙을 검증하는 일(검토 M-9)은 Docker가 있는 환경에서 런타임을 처음 실행할 때 한다. 그 전에는 런타임 결과를 공개하지 않는다.

## 16. v0.2 구현과 실측 [rev5]

### 16.1 실행 환경과 명령

로컬 kind만 쓴다. Docker는 Rancher Desktop(moby 29.9.2, VM 6 CPU · 11.7 GiB, 호스트 Apple M4 Pro, darwin-arm64). kbt는 자기 kubeconfig(`.cache/kbt/kubeconfig`, `KBT_KUBECONFIG`로 변경 가능)만 쓰고 사용자의 `~/.kube/config`를 읽거나 바꾸지 않는다. 안전장치(§11.1)의 첫 검사는 "현재 컨텍스트"에서 "kbt kubeconfig에 `kind-<이름>` 컨텍스트가 있음"으로 바꿨다(모든 호출이 `--context`를 넘기므로 현재 컨텍스트는 의미가 없고, 두 번째 클러스터를 만들면 첫 클러스터가 거부됐다). 실행 순서는 README "런타임 단계"와 같다. 사용한 클러스터는 실행 뒤 모두 삭제했다.

### 16.2 PSS 런타임 결과 (v0.1 전체 행렬, 2026-11-30)

| 환경 | 케이스 | 결과 | Enforcement Rate | Deferred Failure Rate | Invalid Rate | 기대 일치 | Flakiness (110 케이스 × 3) |
|---|---|---|---|---|---|---|---|
| none | 1,104 | allow 1,104 | N/A | N/A | 0 | 1.000 | 0 |
| baseline-enforce | 1,104 | deny 82, deferred-deny 410, allow 612 | 1.000 | 0.833 | 0 | 1.000 | 0 |
| restricted-enforce | 1,104 | deny 147, deferred-deny 735, allow 222 | 1.000 | 0.833 | 0 | 1.000 | 0 |
| restricted-warn-audit | 1,104 | allow 1,104 | N/A | N/A | 0 | 1.000 | 0 |

- 유효성 게이트 1,104/1,104 통과. 거부 원인은 모두 `psa`. Deferred Failure Rate 0.833 = 리소스 6종 중 Pod를 뺀 5종이 모두 지연 실패이기 때문이다(종류별 Pod 0, 나머지 1.0).
- 정적–런타임(프로파일 일치): Kyverno CLI와 `ref-pss`는 두 환경 모두 D = 0(κ = PABAK = 1). kube-score는 Blind-Spot Rate 0.927(baseline)·0.959(restricted), kubeconform은 1.000이다. 불일치 원인은 "도구에 해당 규칙 없음(no_rule)"이 대부분이고, kube-score restricted의 30건은 `pss.runAsUser.zero` 케이스로 규칙은 발동했지만 선언된 기준 불일치(UID ≥ 10000 요구)라 채점에서 빠진 것(criteria_mismatch)이다. Enforcement-Gap은 어느 도구에서도 0건이다.
- 이 결과는 정적 도구 중 PSS 정책 엔진(Kyverno `pod-security-vpol`)이 PSA와 같은 판정을 낸다는 것이며, H1("정책 엔진 기준선 D ≥ 0.05")은 이 합성 행렬에서는 **기각 방향**이다(D = 0, CI 계산은 v0.3 이후 그룹 단위로). 다만 기준 차트·연산자를 한 사람이 만들었고(§5.4 [rev4]), 공개 차트에서는 다를 수 있다(v0.3).

### 16.3 첫 실행에서 드러난 문제와 수정

| 문제 | 영향 | 수정 | 회귀 테스트 |
|---|---|---|---|
| 런타임 메시지를 500자에서 자름 | 검사가 여러 개인 PSA 거부 문구(5,296 중 498건)가 잘려 PSA 차등 대조에 미분류 요약(`seccompP…`)이 생김 | 4,000자 보존 | `test_long_psa_message_is_kept_beyond_500_chars` |
| 불일치 원인 판정이 "규칙이 발동함"을 "선언된 기준 불일치로 제외됨"보다 먼저 봄 | kube-score `runAsUser`(발동했지만 채점 제외) 30건이 원인 없음(`unparsed_psa_message`)으로 분류됨. 처음엔 메시지 절단 탓으로 보았으나 수정된 코드로 새 clone에서 다시 실행해도 남아 원인을 찾음 | 제외 여부를 먼저 판정 → `criteria_mismatch` | `test_mismatch_excluded_rule_that_fired_is_criteria_mismatch` |
| `--observations`가 `--out` 안의 파일을 읽기 전에 지움, 지운 뒤 다시 쓰지 않음 | 같은 디렉터리에서 재채점하면 입력 유실 | 먼저 읽고, 재채점 입력을 `--out`에 다시 기록 | `test_replay_reads_observations_inside_out_before_clearing` |
| YAML 덤프가 문자열 `y`를 따옴표 없이 씀 | go-yaml v2(kubectl, kube-score)가 bool로 읽음. NetworkPolicy 레이블 `kbt-np: y`에서 kube-score 실패 | YAML 1.1 bool 문자열은 따옴표 | `test_yaml_dump_quotes_yaml11_booleans` (PSS 매니페스트 해시 1,104개 불변) |
| 안전장치가 현재 컨텍스트를 요구 | 클러스터 두 개를 쓰면 먼저 만든 쪽이 거부됨 | 컨텍스트 존재 검사 | `test_safety_second_local_cluster_does_not_need_current_context` |
| PSA 경고는 워크로드의 기본값 처리 전 템플릿을 평가 | 경고만 쓰면 hostNetwork 워크로드 20건이 hostPorts를 놓친 것처럼 보임 | restricted 차등 대조에 enforce 거부 문구 합침, 경고만의 결과는 따로 보고 | `test_psa_restricted_joins_enforce_denial_with_template_warning` |

판정 규칙(§7.4) 자체는 실제 출력에서 고칠 곳이 없었다(§7.4 [rev5]). 위 표의 앞 3건 때문에, 이 문서와 README의 PSS 수치는 수정된 코드로 새 clone에서 다시 실행한 결과로 확정한다(README "v0.2 결과").

### 16.4 NetworkPolicy 결과 (9 케이스 × 24 셀 × 반복 3)

| CNI | 셀 | Matrix Accuracy | False-Open | False-Closed | error 실행 | Flakiness |
|---|---|---|---|---|---|---|
| kindnet (kindnetd, 노드 이미지 내장) | 216 | 1.000 | 0.000 | 0.000 | 0 | 0 |
| Calico v3.33.1 | 216 | 1.000 | 0.000 | 0.000 | 0 | 0 |

- deny 셀은 두 CNI 모두 TIMEOUT(패킷 drop)으로 나왔다. 준비 확인은 실행마다 약 2.1초(첫 deny 셀의 연결 시간 초과)에 끝났다.
- ipBlock `0.0.0.0/0`은 두 CNI 모두 Pod 간 트래픽에 적용됐다(`np.ipBlockAll`의 d→a:80이 열림). ~~참조 평가기의 가정과 같다.~~ [rev6] 이 셀은 정답에서 미정으로 바꿨고, 위 관찰은 구현 관찰로만 남는다(§5.5 [rev6]).
- **정적 존재 검사 vs 런타임 격리(H2 뒷부분)**: 내장 `np-exists`와 kube-score `pod-networkpolicy`는 같은 판정을 냈다. finding이 없는 8 케이스 중 런타임에서 의도한 차단이 지켜진 것은 5개로 **정밀도 0.625**다. 놓친 3개는 `np.overbroadNamespaceSelector`, `np.ipBlockAll`, `np.egressUnrestricted`로, 정책이 모든 Pod를 선택하고 있어 존재 검사로는 보이지 않는다. 케이스 9개짜리 점추정이므로 H2의 "정밀도 < 0.7" 판정 기준(95% CI 하한)에는 쓸 수 없다.
- **CNI 간 차이(H2 앞부분)**: 이 9 케이스에서는 차이가 없다. 두 구현 모두 문서 의미론대로 동작했다. fail-open(kindnetd) 효과나 구현 차이를 보려면 정책 처리 오류·대규모 정책·named port 경계 같은 케이스와 정책 미구현 대조군(flannel)이 필요하다(미구현).

### 16.5 v0.2에서 하지 않은 것

- Cilium, flannel 대조군, Kyverno 어드미션 런타임, Chainsaw: 미구현.
- LLM 기반 방법: 이 저장소의 범위(§3.2)에 없다. LLM 호출 코드도, 실제 모델 결과도 없다.
- 사람 판정: 불일치 조정은 양식과 절차만 있다(`docs/adjudication.md`, `adjudication.csv`의 verdict 열은 비어 있음). 정답 독립 검토(gold)와 사람 참가자 실험은 하지 않았다.
- 외부 클러스터·클라우드 계정에는 어떤 요청도 보내지 않았다. 네트워크 사용은 고정 URL 다운로드(체크섬 확인)와 컨테이너 이미지 pull(digest 고정)뿐이다.

### 16.6 v0.2 구현 독립 검토 반영 [rev6]

독립 검토(조건부 승인, blocker 0 · major 2 · minor 10)를 반영했다. 지적마다 `tests/test_review_v02.py`에 회귀 테스트가 있고, 28개 모두 수정 전 커밋(`bc4e7db`)에서 실패하고 수정 후 통과함을 확인했다.

| ID | 문제 | 수정 | 위치 |
|---|---|---|---|
| M-1 | 부하 호스트에서 `kubectl apply`가 매번 OpenAPI를 받다 실패(error 108건, 30분 상한으로 86% 완료). 재시도 없음. README 수치에 조건 없음 | 런타임 `apply --validate=false`(게이트가 서버 dry-run으로 이미 검증). 일시 오류(전송·TLS·타임아웃·OpenAPI·ServiceAccount 미생성)와 subprocess 시간 초과는 최대 4회(2·4·8초) 재시도, 어드미션 거부는 재시도 안 함. 관찰마다 `retries`. 미완료·측정 공백이면 보고서 맨 위 경고. README에 호스트 조건 명시 | `runtime/observe.py` `TRANSIENT_RE`, `runtime/runner.py` `kubectl_retry`·`APPLY`, `report.py` `partial_runtime` |
| M-2 | Flakiness와 기대 일치가 `error`를 결과로 셈(flaky 24쌍 모두 error 포함) | 다수결·Flakiness는 결과를 낸 반복만. error는 `measurement_errors`(작업 단위 오류율)로 따로, 기대 일치 분모와 조정 양식에서 제외 | `scoring/runtime.py` `majority`·`score_runtime`, §6.2 [rev6] |
| m-1 | 불일치 파싱·PSA 대조가 repeat 0만 사용 | 다수결 결과를 낸 가장 이른 반복(`representative`) 사용 | `scoring/runtime.py`, `runtime/psa_diff.py`, `scoring/mismatch.py` |
| m-2 | 안전장치 명령 시간 초과가 traceback | `TimeoutExpired`를 문제 목록으로 보고(fail-closed 유지) | `runtime/safety.py` `default_run` |
| m-3 | p_d가 범위 차이를 셈 | scope 일치 p_d 추가, 표본 계획 값(`planning_p_d` = 0.15) 명시 | `pilot.py`, §6.6 [rev6] |
| m-4 | ipBlock `/0`의 정답이 실측에 기댐 | 모든 ipBlock을 Pod 간 셀에서 미정으로, `np.ipBlockAll`은 `implementation-defined` | `netpol/evaluator.py`, `specs/netpol/operators.yaml`, §5.5 [rev6] |
| m-5 | REFUSED를 정책 deny로 셈 | `refused`로 따로 기록. 측정 전 Pod 안 루프백 포트 확인, 통과 시 refused를 닫힘으로 채점하고 `refused_cells`로 셈 | `netpol/runner.py`, `netpol/score.py` |
| m-6 | Calico `podSubnet` 192.168.0.0/16이 흔한 LAN과 겹침 | 10.244.0.0/16, `CALICO_IPV4POOL_CIDR` 설정, 설치 후 IPPool 확인 | `kind/cluster-calico.yaml`, `specs/envs/cni.yaml`, `runtime/runner.py` `set_pool_cidr` |
| m-7 | 부분 실행에서 환경마다 다른 부분집합으로 계산한다는 표시 없음 | `score.json` `runtime_coverage`, 런타임·정적–런타임 표 위 "Partial" 줄 | `pipeline.py` `runtime_coverage`, `report.py` |
| m-8 | 프로브 판정 테스트가 합성 문자열 | 실제 `agnhost connect` 출력(열림·정책 차단·닫힌 포트) 픽스처 | `scripts/capture_kind_fixtures.py --agnhost`, `tests/fixtures/kind-v1.37.0/agnhost-connect.json` |
| m-9 | 기록용(CI 값 변경은 v0.1 검토 반영) | 해당 없음 | — |
| m-10 | 기본 ServiceAccount 생성 전 Pod 생성(kindnet 6/27 error) | NP: Pod 전 ServiceAccount 대기 + 재시도. PSS: 해당 FailedCreate 이벤트는 판정에 쓰지 않고 계속 대기, Pod apply는 재시도 | `netpol/runner.py` `wait_serviceaccount`, `runtime/observe.py` `decide_workload` |

**검토 반영 후 실측(새 clone, 2026-11-30, 같은 VM에서 다른 세션의 컨테이너가 함께 돌던 상태)**: PSS 전체 런타임 21분 52초, 5,296/5,296 작업, 측정 오류 0, 재시도 0회. 지표는 §16.2와 같다(Enforcement Rate 1.000, DF 0.833, 기대 일치 1.000, Flakiness 0, PSA 차등 대조 1,104/1,104, 경고만 1,084/1,104, Kyverno D = 0). 재시도 경로는 이 실행에서 쓰이지 않았으므로 실제 과부하에서의 효과는 ⚠️ 오프라인 테스트로만 확인했다. NetworkPolicy는 kindnet 183초, Calico 153초(+ 설치 64초, IPPool 10.244.0.0/16, Pod IP 10.244.x), 두 CNI 모두 215개 정의 셀에서 MA 1.000, FO·FC 0, error 0/27, refused 0셀, 정적 존재 검사 정밀도 0.625. 포트 확인과 대기로 실행이 첫 측정(97·109초)보다 길다.

## 17. v0.3 사용자용 스캐너 `kbt scan` [rev7]

### 17.1 목표와 범위

v0.2까지는 합성 케이스로 정적 검사와 런타임 집행을 비교하는 연구 도구였다. v0.3은 외부 사용자가 설치해 **자기 매니페스트와 자기 클러스터**에 바로 쓰는 점검 경로를 더한다. 연구 벤치마크의 명령·데이터·수치는 바꾸지 않는다(v0.2의 테스트 189개는 그대로 통과한다).

- 입력: 파일·디렉터리·표준입력의 YAML/JSON(일반 매니페스트, `kubectl kustomize`/`kustomize build` 출력, `helm template` 출력), 또는 kubeconfig context의 살아 있는 클러스터.
- 출력: 터미널 텍스트, Markdown, 단일 HTML, JSON(스키마 동봉), SARIF 2.1.0, 심각도 임계 기반 종료 코드(0/1/2/3), 예외 파일.
- 비목표: 정책 집행(어드미션), 자동 수정, 원격 서비스 연동, 이미지 CVE, 노드 설정 점검.
- 설치된 휠만으로 동작해야 하므로 `scan` 패키지는 저장소의 `specs/`를 읽지 않는다. 규칙 목록은 코드(`scan/rules.py`), PSS 판정은 연구용 참조 평가기(`pss.py`)를 그대로 쓴다.

### 17.2 구조

`scan/loader.py`(입력) → `scan/engine.py`(Inventory 구성과 규칙 실행) → `scan/exceptions.py`(예외 적용) → `scan/output.py`(렌더링). 클러스터 모드는 `scan/cluster.py`가 Inventory 입력을 만들고, `scan/probe.py`가 탐침 결과를 finding으로 더한다. 명령 처리는 `scan/command.py`.

- 로더는 YAML 스트림을 `---` 줄 단위로 나눠 문서마다 따로 파싱한다. 오류가 문서 하나에 갇히고, 모든 객체가 시작 줄 번호를 가진다(SARIF 위치). 열 0의 `---`는 블록 스칼라 안에 올 수 없으므로 분할이 안전하다.
- PyYAML은 YAML 1.1의 `=`(value 태그)를 SafeLoader로 만들지 못한다. 실제 kube-prometheus-stack CRD의 `enum: [..., =, ...]`에서 실패해, 로더에서 이 암시적 해석기만 뺐다(Kubernetes의 sigs.k8s.io/yaml은 YAML 1.2라 문자열 `=`로 읽는다).

### 17.3 규칙 설계

- **PSS 19개**는 참조 평가기의 통제마다 규칙 하나다. 이 평가기는 연구 벤치마크에서 PSA 실제 판정과 1,104/1,104 일치했다(§16.2). hostNetwork일 때 containerPort가 hostPort로 채워지는 API 기본값 처리도 그대로 반영한다. restricted 변형(seccomp, capabilities, procMount)은 baseline 통제가 이미 적은 내용을 빼고 남는 것만 보고한다.
- **심각도**는 노드 장악으로 바로 이어지는 것(privileged, HostProcess, 전체 와일드카드 ClusterRole, 익명 바인딩)을 critical, 호스트 자원·권한 상승·비밀 읽기를 high, 격리·강화 누락을 medium, 다층 방어 항목을 low로 둔다. 네임스페이스 범위 Role은 같은 규칙에서 한 단계 낮춘다.
- **소유 관계**: 컨트롤러가 만든 Pod·ReplicaSet·Job은 소유자로 한 번만 본다(클러스터 모드에서 같은 문제가 여러 번 나오지 않게).
- **시스템 객체**: `kube-system`·`kube-public`·`kube-node-lease`와 기본 RBAC는 기본으로 건너뛰되, 참조 해석(바인딩, ServiceAccount)에는 쓰고 건너뛴 수를 터미널 요약에도 적는다. [rev7.1] 기본 RBAC는 kind v1.37에서 수집한 **정확한 이름 목록**(`scan/defaults.py`, ClusterRole 75·ClusterRoleBinding 62)으로만 정한다. 처음에는 `system:`·`kubeadm:` 접두어와 bootstrapping 레이블로 정했는데, 둘 다 RBAC를 만들 수 있는 사람이 붙일 수 있어 위장 객체가 PASS로 숨었다(IMPL-REVIEW v0.3 M-1).
- **리소스**: 메모리 limit과 CPU·메모리 request만 본다. request가 없으면 limit이 request가 되는 기본값 처리와 네임스페이스 LimitRange 기본값을 반영한다. CPU limit은 권장이 갈려 넣지 않았다.
- **NetworkPolicy**: (a) 워크로드가 있는데 정책이 없는 네임스페이스, (b) 정책은 있지만 어떤 Ingress 정책의 podSelector도 Pod 템플릿 레이블을 고르지 않는 워크로드. (b)는 실사용 검증에서 argo-cd 차트(정책이 일부 컴포넌트만 선택)를 Polaris·Kubescape는 잡고 kbt는 못 잡은 데서 추가했다. 선택 판정은 연구용 NetworkPolicy 평가기의 `selector_matches`를 쓴다. hostNetwork Pod는 NetworkPolicy 대상이 아니므로 뺀다.
- **RBAC**: 역할의 규칙 항목마다 본다. `*`가 verbs나 resources에 있으면 와일드카드 하나로 보고하고, 그 항목이 함축하는 좁은 위험(Secrets 읽기, nodes/proxy 등)을 `implies:`로 적는다. resourceNames로 좁힌 Secrets 읽기는 권장 수정 방식이므로 finding을 내지 않는다. [rev7.1] 좁힌 impersonate·토큰 생성은 그 대상으로의 권한 상승이라 한 단계 낮춰 보고한다(m-5). 역할마다 바인딩된 주체를 함께 적는다. 바인딩 주체는 익명·전체 사용자·전체 서비스어카운트(`system:serviceaccounts`)·네임스페이스 서비스어카운트 그룹·서비스어카운트(`system:serviceaccount:*` 사용자 포함)·내장 시스템 주체·일반 주체로 나눈다. cluster-admin이나 `*/*/*` 역할을 내장 시스템 주체가 아닌 주체에 묶으면 보고하고(그룹이면 critical), 이 검사는 기본 바인딩에도 적용해 주체가 추가된 기본 바인딩을 잡는다. 여러 바인딩을 합친 실효 권한과 경로 분석은 하지 않는다.
- **서비스어카운트 토큰**: Pod의 `automountServiceAccountToken`, 없으면 ServiceAccount의 값을 본다. 입력에 ServiceAccount가 없으면 기본값(마운트함)으로 보고 그렇게 적는다.

### 17.4 클러스터 모드의 안전성

- 모든 kubectl 호출은 `ReadOnlyKubectl.run`을 거치고, 인자에서 플래그와 그 값을 뺀 첫 단어가 `get`·`version`·`api-resources`이거나 `config view|current-context|get-contexts`·`auth can-i`일 때만 프로세스를 띄운다. 그 밖의 동사, kubectl 플러그인(첫 단어가 플러그인 이름), `--watch`·`--raw`·`--as*`·`--edit`는 거부한다.
- 읽는 리소스는 16종이고 Secret·ConfigMap은 없다. 이 16종에 get/list만 준 역할(`examples/kbt-scan-reader-rbac.yaml`)로 cluster-admin과 같은 finding이 나오는지 실측으로 확인했다(§17.7).
- [rev7.1] `--context`가 없으면 kubeconfig에서 해석해 화면에 보여 준 context를 이후 모든 호출에 고정한다(m-3).
- 목록 조회가 Forbidden이면 그 리소스를 coverage의 `not_readable`로 남기고 계속한다. [rev7.1] 이때 결과는 `INCOMPLETE`로 표시하고 JSON `incomplete`에 종류를 적으며, `--fail-on-incomplete`면 종료 코드 3이다(m-6). 전부 거부면 종료 코드 3과 함께 `-n`을 안내한다(네임스페이스 한정 권한은 `--all-namespaces` 목록이 거부되므로).
- 탐침은 쓰기가 필요한 유일한 기능이다. `kbt-probe-<8 hex>` 이름 패턴과 대상 네임스페이스를 `ProbeKubectl`이 매 호출 전에 확인하고, Namespace·Pod·NetworkPolicy 외 종류는 만들지 않는다. PSA 점검은 `create --dry-run=server`로 한다. 어드미션은 실제 생성과 똑같이 돌지만 privileged 컨테이너가 사용자 클러스터에서 실제로 뜨지 않는다. NetworkPolicy 점검만 restricted를 지키는 Pod 2개를 실제로 띄운다. 정리는 `finally`에서 네임스페이스를 지우고 `get`이 NotFound가 될 때까지 기다린다. [rev7.1] enforce 레이블은 붙인 뒤 다시 읽어 확인하고, 붙지 않았으면 PSA 판정을 `inconclusive`로 둔다. 레이블 권한이 없는 자격 증명에서 PSA가 정상인데도 critical을 내던 문제(M-2)를 막기 위해서다. kubectl 시간 초과도 그 점검만 `inconclusive`로 만든다(m-4).

### 17.5 출력 계약

- JSON은 `schemaVersion: 1`이고 `scan/scan-result.schema.json`으로 테스트에서 검증한다. 필드를 지우거나 의미를 바꾸면 `schemaVersion`을 올린다.
- SARIF는 규칙 전체를 `tool.driver.rules`에 넣고 결과마다 `ruleIndex`, 파일·줄(manifests 모드), 논리 위치(객체 이름), `partialFingerprints`(규칙·종류·네임스페이스·이름 해시)를 둔다. 심각도는 `security-severity`(critical 9.5, high 8.0, medium 5.5, low 3.0)와 `level`(critical·high는 error, medium은 warning, 나머지 note)로 옮긴다. 예외로 가린 결과는 지우지 않고 `suppressions`에 이유를 넣는다.
- 종료 코드: 0 통과, 1 `--fail-on` 이상 finding, 2 입력·사용법 오류(쓸 수 없는 출력 경로 포함, m-4), 3 클러스터 접근 오류 또는 `--fail-on-incomplete`의 부분 조회. argparse 오류도 2다. [rev7.1] JSON `result`는 `--fail-on none`이면 `not-evaluated`다(m-2).
- HTML·Markdown은 매니페스트에서 온 문자열을 모두 이스케이프한다. 객체 이름과 이미지 문자열은 공격자가 정할 수 있는 입력이기 때문이다. [rev7.1] Markdown은 처음에 `|`만 처리해 raw HTML이 그대로 들어갔다(m-1). 지금은 `& < > | ` [ ]`를 HTML 엔티티로 바꾼다.

### 17.6 실사용 검증 설계

- **대상**: 공개 차트 4개, 버전과 digest 고정(`specs/downloads.yaml` `realworld`). ingress-nginx 4.15.1(인그레스 컨트롤러, Secrets를 읽는 ClusterRole), kube-prometheus-stack 94.4.0(노드 에이전트의 hostNetwork·hostPath, 오퍼레이터가 런타임에 만드는 StatefulSet, 5 MB CRD), argo-cd 10.20.4(`*` ClusterRole, 일부 컴포넌트만 고르는 NetworkPolicy), cert-manager v1.21.3(대체로 restricted 준수). 모두 Apache-2.0이다. 렌더링 결과는 저장소에 넣지 않고 실행 때 만든다.
- **환경**: 로컬 kind v0.33.0, kindest/node v1.37.0(digest 고정), kindnet. 차트는 기본 values로 설치하고 cert-manager만 `crds.enabled=true`를 준다.
- **비교 도구**: Polaris v10.2.7(기본 설정), Kubescape v4.0.21(framework `allcontrols`, regolibrary v2.0.39를 `--use-artifacts-from`으로, `--keep-local`, macOS에서는 루프백 외 외부 연결을 막은 `sandbox-exec` 안에서 실행해 ARMO 백엔드에 요청하지 않음). kube-bench v0.17.0은 공식 Job을 digest 고정 이미지로 kind 노드에서 실행했다.
- **비교 단위**: 세 도구의 검사 ID를 같은 성질끼리 묶은 범주(`scripts/realworld/mapping.yaml`)와 단위(워크로드, 네임스페이스, 역할, 바인딩)로 객체 집합을 만들고 교집합·차집합을 센다. 범위는 차트 네임스페이스 4개와 차트가 만든 클러스터 범위 객체다. 차이는 객체를 열어 원인을 확인했다(§17.7, docs/realworld-validation.md).
- **정답 없음**: 이 비교는 도구 간 일치도이지 정확도가 아니다. 차이의 원인은 기록하지만 어느 쪽이 맞는지를 사람이 판정하지는 않았다.

### 17.7 실측 결과

- manifests(차트 4종 렌더링 8.5 MB·262 문서): 0.5–1.3초, critical 1·high 14·medium 36·low 60(rev7.1 수치). kube-prometheus-stack CRD의 `=` 값에서 로더가 실패해 고쳤다(§17.2).
- cluster(kind에 같은 차트 설치, 객체 371개): 0.5초, critical 1·high 14·medium 39·low 52(rev7.1 수치). 최소 권한 SA와 cluster-admin의 finding 집합이 같았다. 네임스페이스 한정 SA는 `-n` 없이는 종료 코드 3과 안내, `-n`으로는 Coverage에 못 읽은 RBAC 4종을 적고 스캔했다. 탐침은 psa-default admitted, psa-enforce rejected-by-pod-security, netpol enforced였고 네임스페이스가 사라진 것을 확인했다.
- manifests에만 Helm hook Job 5개와 테스트 Pod가, cluster에만 오퍼레이터가 만든 StatefulSet 2개와 네임스페이스 레이블 finding이 있다. 두 모드는 서로를 대신하지 않는다.
- 도구 비교: 워크로드·NetworkPolicy 범주는 Polaris 기본 예외를 끄면(`--disallow-config-exemptions`) kbt와 완전히 일치하고 Kubescape와도 일치했다. 남은 차이의 원인(hostPort 기본값, resourceNames, Kubescape의 runAsGroup 요구, Polaris의 `rules: null` 판정, 완료된 Job과 CR 소유 객체의 범위)은 docs/realworld-validation.md §5.3에 있다. 비교 중 kbt가 놓친 경우(일부 워크로드만 고르는 NetworkPolicy)는 규칙 `KBT-NETPOL-POD-UNSELECTED`로 고쳤고, kind의 `kubeadm:cluster-admins` 오탐은 시스템 객체로 분류했다.
- kube-bench는 노드 설정 점검이고, 겹치는 섹션 5 34개가 모두 수동(WARN)이라 finding 단위 비교 항목이 없다.
- 성능(로컬 kind): 객체 4,928개 1.1–1.3초, 22,578개 14–15초(RSS 0.6 GB). manifests 170 MB는 호스트 부하에 따라 12–63초, RSS 최대 1.2 GB.

### 17.8 v0.3에서 하지 않은 것

- 실제 클라우드 계정·원격·운영 클러스터 실행(로컬 kind만), EKS·GKE·AKS 고유 동작.
- RBAC 실효 권한(바인딩 합산), 권한 경로 분석, EPR, RBAC 변이 케이스(§5.6).
- CRD 워크로드의 Pod 템플릿, Service·Ingress 노출 점검, 인라인 예외(어노테이션), 자동 수정.
- 컨테이너 이미지의 레지스트리 배포(빌드 정의만 있음). CI의 실사용 검증 job은 수동 실행이며 실행 기록이 없다.
- 공개 차트 20–50개 코퍼스(4개로 기능 검증만 함).

### 17.9 v0.3 구현 독립 검토 반영 [rev7.1]

검토 판정은 조건부 승인(blocker 0, major 2, minor 8)이었다. 모두 반영했고, 지적마다 수정 전 코드(`7bd80ea`)에서 실패하고 수정 후 통과하는 회귀 테스트가 `tests/test_scan.py`에 있다.

| ID | 내용 | 반영 |
|---|---|---|
| M-1 | `system:` 이름이면 무엇이든 표시 없이 건너뜀, cluster-admin을 SA 그룹·SA 사용자에게 준 바인딩을 놓침 | 기본 RBAC를 정확한 이름 목록으로 판단, 주체 분류, `*/*/*` 바인딩 포함, 기본 바인딩도 검사, 터미널에 건너뛴 수 표시 (§17.3) |
| M-2 | 레이블 실패를 무시해 PSA 정상 클러스터에서 critical 오탐 | 레이블을 다시 읽어 확인, 실패면 `inconclusive` (§17.4) |
| m-1 | Markdown에 raw HTML | 엔티티 이스케이프 (§17.5) |
| m-2 | `--fail-on none`인데 JSON `result: pass` | `not-evaluated` |
| m-3 | 보여 준 context와 이후 호출 context가 다를 수 있음 | 해석한 context 고정 |
| m-4 | 출력 쓰기 실패·탐침 시간 초과가 traceback, rc 1 | 출력 오류는 rc 2, 시간 초과는 `inconclusive` |
| m-5 | resourceNames로 좁힌 impersonate·토큰 생성 미보고 | 한 단계 낮춰 보고 |
| m-6 | 일부 리소스를 못 읽어도 PASS | `INCOMPLETE` 표시, `incomplete` 필드, `--fail-on-incomplete` |
| m-7 | SECURITY 허용 동사 목록, README CI 예시 태그, 성능 수치의 부하 의존 | 문서 수정, 액션 SHA 고정, §6.2에 부하 문구 |
| m-8 | 위 경우의 테스트 없음 | 회귀 테스트 13개 |

M-1 수정으로 실사용 검증의 수치가 바뀌었다(cluster-admin 상당 바인딩이 argo-cd에서 잡혀 Kubescape와 일치). 갱신한 값은 docs/realworld-validation.md에 있다.
