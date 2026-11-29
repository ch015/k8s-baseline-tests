# k8s-baseline-tests

> **상태: v0.1 구현(PSS 정적 단계 동작, 런타임 단계는 opt-in이며 미검증).** 설계는 [DESIGN.md](DESIGN.md)(초안 v0.1-rev3)를 참고하세요. v0.1에서 되는 것과 안 되는 것은 아래 [v0.1 범위](#v01-범위)에 나눠 적었습니다.

Kubernetes 보안 기준선(**Pod Security Standards**, **NetworkPolicy**, **RBAC 최소권한**)을 정책 테스트 케이스로 만들고, 같은 케이스를 **kind 클러스터에서 실제로 배포해 거부·허용 동작까지 검증**하는 오픈소스 연구 프로젝트입니다.

핵심 질문은 하나입니다. **정적 검사가 "통과"나 "위반"이라고 말할 때, 클러스터는 실제로 그렇게 동작하는가?**

## 빠른 시작

필요한 것: [uv](https://docs.astral.sh/uv/) 0.12.x, Python 3.12–3.14(없으면 `uv sync`가 받아 옵니다). Docker·클러스터·네트워크는 기본 경로에 필요 없습니다(처음 `uv sync`에서 PyPI 패키지를 받는 것만 예외).

```sh
git clone https://github.com/ch015/k8s-baseline-tests.git
cd k8s-baseline-tests
uv sync --locked
uv run pytest
uv run kbt lint-specs
uv run kbt run experiments/sample.yaml --out results/sample
cat results/sample/report.md
```

원격 저장소(`github.com/ch015/k8s-baseline-tests`)는 현재 비공개입니다. 접근 권한이 없으면 전달받은 사본의 경로를 `git clone`에 넘기면 되고, 나머지 명령은 같습니다.

- `uv run pytest`: 오프라인 테스트. 로컬 fixture만 쓰고, 외부 도구와 클러스터가 필요한 테스트(`tools`, `kind` 마커)는 skip합니다.
- `kbt lint-specs`: 전체 1,104개 케이스를 생성해 JSON Schema 검사와 레이블 교차 검사(선언 레이블 = 참조 평가기 판정)를 합니다.
- `kbt run experiments/sample.yaml`: 90개 케이스 표본으로 생성 → 정적 판정 → 채점 → 보고서를 만듭니다. 외부 도구가 설치되지 않았으면 해당 도구는 `skipped`로 표시되고, 저장소 안의 참조 평가기(`ref-pss`)만 실행됩니다.

### 정적 도구까지 실행하기 (네트워크 단계)

```sh
uv run kbt fetch tools      # kubeconform v0.8.0, kube-score v1.20.0, Kyverno CLI v1.20.0
uv run kbt fetch data       # kyverno/policies@39ad3ceb pod-security-vpol, Kubernetes JSON schema v1.37.0
KBT_TOOLS_TESTS=1 uv run pytest -m tools
uv run kbt run experiments/v0.1-pss.yaml --out results/v0.1-pss
```

내려받는 파일은 모두 `specs/downloads.yaml`에 URL과 SHA-256으로 고정돼 있고, 체크섬이 다르면 설치하지 않습니다. 결과는 git에서 제외된 `.cache/kbt/`에 들어갑니다. 이후 실행은 오프라인입니다.

### 런타임 단계 (opt-in, 로컬 kind + Docker 필요)

```sh
uv run kbt fetch runtime-tools          # kind v0.33.0, kubectl v1.37.3
uv run kbt cluster up                   # kindest/node:v1.37.0@sha256:a1ed56cf…
uv run kbt run experiments/ci-mini.yaml --out results/ci-mini --runtime
uv run kbt cluster down
```

- `run --runtime`은 먼저 유효성 게이트(`kubectl apply --dry-run=server`, PSA 레이블 없는 네임스페이스)를 돌려 `gate.jsonl`에 남기고, **통과한 케이스만** PSA 환경에서 실행합니다. 게이트 실패 케이스는 모든 런타임 지표의 분모에서 빠지고 보고서에 따로 나옵니다.
- 관찰 결과는 끝나는 대로 `runtime/observations.jsonl`에 한 줄씩 추가됩니다. 중단됐으면 같은 명령에 `--resume`을 붙여 끝난 작업을 건너뜁니다.
- 단계를 나눠 실행하려면 `kbt generate <실험> --out <dir>` → `kbt gate --out <dir>` → `kbt runtime <실험> --out <dir>` 순서로 합니다. `kbt runtime`은 게이트를 통과한 케이스가 없으면 실행하지 않습니다.
- 어드미션 거부(PSA, Kyverno, Gatekeeper, 기타 웹훅)만 `deny`/`deferred-deny`로 셉니다. 연결 실패, 종료 중인 네임스페이스, 시간 초과 같은 실패는 `error`로 기록되어 분모에서 빠집니다.

- 실행 전 안전장치가 세 가지를 모두 확인합니다: 컨텍스트가 `kind-<이름>`이고 `kind get clusters`에 있음, API 서버가 루프백 주소(127.0.0.1 또는 ::1), 노드 이름이 로컬 kind 노드 컨테이너와 일치. 하나라도 어긋나면 실행하지 않습니다.
- 런타임 실행에는 시간 상한(experiment의 `runtime.max_minutes`, 기본 30분)이 있고, 넘으면 새 작업을 더 시작하지 않고 건너뛴 수를 기록합니다.
- **이 단계는 아직 실제 클러스터에서 검증하지 않았습니다**(개발 호스트에 Docker 데몬이 없었음). 코드와 판정 규칙은 오프라인 단위 테스트로만 확인했습니다.

비밀값은 어느 단계에도 필요하지 않습니다(`.env`는 `.gitignore`로 제외돼 있습니다).

## v0.1 범위

| 구분 | v0.1에서 되는 것 | v0.1에서 안 되는 것 |
|---|---|---|
| 통제 | PSS 19개 통제(정책 버전 v1.37, PSA 검사 ID 기준) | NetworkPolicy(v0.2), RBAC(v0.3) |
| 케이스 | 기준 픽스처 4개(Baseline 2, Restricted 2) × 변이 연산자 39개(위반 23 · 표기 변이 2 · 음성 대조 14, 연산자마다 경로 1–3개) × 리소스 6종 = 1,104개. 음성 대조군 33% | HostProcess 연산자(Windows 전용), 다중 변이(v0.5), Helm 차트 렌더링(아래 참고) |
| 정답 | 연산자 정의로 계산한 (케이스, 통제) 레이블, 환경별 기대 런타임 결과. 참조 평가기와 전부 일치하는지 매번 검사 | 외부 검토자 검토 기록(DoD 항목, 미완) |
| 유효성 | 알려진 API 검증 제약의 오프라인 사전 검사. 런타임 단계에서는 서버 dry-run 게이트를 먼저 돌리고 실패 케이스를 제외(코드) | 게이트를 실제로 실행한 적 없음. 기본 경로의 케이스는 `validity.dry_run_server: unverified` |
| 정적 도구 | `ref-pss`(참조 평가기, sanity 전용), kubeconform(영 기준선), kube-score, Kyverno CLI + `pod-security-vpol` | Conftest 참조 Rego(파이썬 참조 평가기로 대체), Polaris·Checkov·Trivy·Kubescape·kubesec·kube-linter(v0.3), 도구별 "전체 규칙 활성" 설정 |
| 지표 | §6.1 정적 정확도: **목표 통제 지표(주 지표)**와 전체 (케이스, 통제) 쌍 지표, 비목표(기준 차트에서 물려받은) 쌍 분리, 제출 매니페스트 기준 재현율, 실효 커버리지, 기준선 잡음 경고, 경로 강건성, 표기 변이 정확도, 통제·리소스·경로별 분해. CI는 변이 그룹 부트스트랩(주)과 2단 클러스터 부트스트랩(보조) | §6.2–6.3 런타임·차이 지표는 코드는 있으나 실측 데이터 없음. 도구 간 순열 검정·Holm 보정은 함수만 있고 보고서에 연결되지 않음. Obuchowski 클러스터 McNemar 미구현 |
| 런타임 | kind 실행기, 안전장치, 리소스별 판정 규칙, 거부 원인 분류, 케이스 단위 예외 처리, 결과 스트리밍과 재개, 시드 고정 작업 순서와 10% 표본 반복(opt-in, 모의 kubectl로 단위 테스트) | 실제 클러스터 실행 결과(실제 kubectl·이벤트 출력으로 검증한 적 없음), 파일럿 기반 p_d·ρ·케이스당 시간 측정 |
| 재현성 | 의존성·도구·데이터 버전과 체크섬 고정, `score.json`·`report.md` 바이트 단위 결정론(테스트로 확인), 실행 매니페스트 | 원본 도구 출력(`static/*.raw.json`)은 도구가 순서와 시각을 바꾸므로 결정론 대상이 아님 |

**설계와 달라진 점**(DESIGN.md §15에 자세히): 픽스처는 Helm 차트가 아니라 Pod 템플릿 YAML이고, 생성기가 리소스 6종의 매니페스트를 직접 씁니다. 런타임은 `helm install` 대신 `kubectl apply`를 쓰고, 이벤트는 watch 대신 네임스페이스 단위 polling으로 수집합니다. 참조 정적 기준선은 Conftest Rego 대신 파이썬 평가기입니다.

## v0.1 정적 결과 (참고값, 이 저장소 커밋에서 재현 가능)

`experiments/v0.1-pss.yaml`, 1,104 케이스 × 19 통제, 2026-11-29 개발 호스트(darwin-arm64)에서 실행. 정적 단계 전체 약 10초.

**주 지표: 목표 통제.** 각 변이가 겨냥한 통제(c = c_target)만 센 결과입니다. FP는 음성 대조군에서 나옵니다.

| 도구 | 통제 커버리지 (실효) | 목표 TP | 목표 FP | 목표 FN | 목표 재현율 | 목표 F1 |
|---|---|---|---|---|---|---|
| `ref-pss` (sanity) | 19/19 (19/19) | 714 | 0 | 0 | 1.000 | 1.000 |
| Kyverno CLI + `pod-security-vpol` | 19/19 (19/19) | 714 | 0 | 0 | 1.000 | 1.000 |
| kube-score (기본 검사) | 2/19 (1/19: runAsUser는 기준 불일치로 제외) | 36 | 0 | 0 | 1.000 | 1.000 (privileged 하나만 채점) |
| kubeconform (스키마만) | 0/19 | — | — | — | N/A | N/A |

**보조 지표: 전체 (케이스, 통제) 쌍** (DESIGN §6.1 정의). 쌍의 대부분은 변이가 아니라 기준 차트에서 물려받은 위반입니다. 예를 들어 `baseline-base-*`는 securityContext가 없어서 모든 케이스가 Restricted 통제 4개를 위반합니다. 그래서 이 수치는 주로 "보안 설정이 없는 Pod를 Restricted 위반으로 잡는가"를 반영합니다.

| 도구 | TP | FP | FN | 정밀도 | 재현율 | F1 (95% CI, 변이 그룹 부트스트랩) | 비목표 TP/FN | 제출 매니페스트 기준 재현율 |
|---|---|---|---|---|---|---|---|---|
| `ref-pss` (sanity) | 2,568 | 0 | 0 | 1.000 | 1.000 | 1.000 | 1,854/0 | 1.000 |
| Kyverno CLI + `pod-security-vpol` | 2,544 | 0 | 24 | 1.000 | 0.991 | 0.995 [0.990, 0.999] | 1,830/24 | 1.000 |

- Kyverno가 놓친 24건은 모두 `hostNetwork: true` 케이스의 hostPorts이고, 목표 통제가 아닌 쪽에서 나왔습니다. API 서버가 Pod 기본값으로 hostPort를 containerPort로 채우기 때문에(`SetDefaults_Pod`) PSA는 위반으로 보지만, 제출된 매니페스트에는 hostPort가 없어 정적 검사로는 보이지 않습니다. 이 쌍은 케이스에 `effective_only`로 표시되며, 이 쌍을 뺀 "제출 매니페스트 기준" 재현율은 1.000입니다. 런타임에서 확인해야 할 정적 사각지대 후보입니다(런타임 미측정).
- CI: 기준 차트가 4개뿐이라 DESIGN §6.6에 따라 변이 그룹(132개) 단위 부트스트랩을 주 CI로 씁니다. 2단 클러스터 부트스트랩(기준 차트 → 변이 그룹, [0.986, 0.999])은 `score.json`에 보조로만 남기며, 클러스터 4개로는 포함 확률이 보장되지 않습니다.
- 정책 v1.35부터 `hostUsers: false` Pod에는 Baseline procMount, runAsNonRoot, runAsUser 검사가 완화되고 Restricted의 `procMount_restricted`만 남습니다. `procMount: Unmasked`는 API 검증상 `hostUsers: false`를 요구하므로, 유효한 Pod로는 Baseline procMount 통제를 위반할 수 없습니다(위반 케이스 0개).
- 수치는 합성 픽스처 기준이며, 외부 차트나 실제 운영 환경으로 일반화하지 않습니다(DESIGN §11.2). 기준 차트·변이·참조 평가기를 한 사람이 만들었으므로 `ref-pss`와의 일치는 독립 근거가 아닙니다. Kyverno와의 일치(2,544/2,568 쌍)만 부분적인 외부 근거입니다.

## 왜 필요한가

- Pod Security Admission의 `enforce` 모드는 Deployment 같은 워크로드 리소스가 아니라 그 결과로 생긴 Pod에만 적용됩니다. 그래서 설치는 성공하고 Pod만 만들어지지 않는 일이 생깁니다.
- NetworkPolicy는 이를 구현하는 네트워크 플러그인이 없으면 아무 효과가 없습니다. 정적 검사는 정책이 있는지만 볼 수 있습니다. 구현이 있어도 오류 시 트래픽을 허용하도록(fail-open) 설정된 경우가 있습니다(예: kind 기본 kindnetd).
- RBAC 실효 권한은 집계 역할, 다른 바인딩, 위험 동사(`escalate`, `bind`, `impersonate` 등)에 따라 달라집니다. 매니페스트 하나만 봐서는 알 수 없습니다.
- 런타임 "거부"가 모두 보안 정책 집행은 아닙니다. 일부 조합(예: `privileged: true`와 `allowPrivilegeEscalation: false`를 함께 설정)은 PSA보다 먼저 API 객체 검증에서 거부됩니다.

## 저장소 구조

```
specs/controls.yaml          PSS 통제 19개(프로파일, 필드, 허용값, 근거)
specs/operators/pss.yaml     변이 연산자(편집, 보조 변경, 레이블 효과)
fixtures/pss/*.yaml          기준 Pod 템플릿 4개
specs/schemas/case.schema.json  케이스 JSON Schema
specs/tools/*.yaml           도구 버전, 실행 인자, 규칙 → 통제 매핑
specs/envs/                  PSA 환경 4개, 거부 원인 분류 규칙, 대기 상한
specs/downloads.yaml         네트워크 입력의 URL과 SHA-256
experiments/*.yaml           sample(오프라인), v0.1-pss(전체), ci-mini(CI 축소)
src/k8s_baseline_tests/      생성기, 참조 평가기, 도구 실행기, 채점, 런타임, CLI
tests/                       오프라인 테스트, 기록된 도구 출력(tests/fixtures/tool-outputs)
```

실행 결과(`results/<이름>/`)에는 `cases/`, `manifests/`, `static/`, `score.json`, `report.md`, `manifest.json`(버전·해시·git 커밋·호스트 정보)이 생깁니다.

## 핵심 지표 (상세 정의는 DESIGN.md §6)

| 지표 | 의미 | v0.1 |
|---|---|---|
| Static Precision / Recall / F1, Control Coverage | 정적 도구가 구성상 위반을 얼마나 정확히 찾는가 | 측정 |
| Enforcement Rate, Deferred Failure Rate | 런타임에서 실제로 막히는가, 막힌다면 언제 막히는가 | 코드만(런타임 미검증) |
| Disagreement / Blind-Spot / Enforcement-Gap Rate, 양성·음성 일치율, κ·PABAK | 프로파일이 일치하는 조건에서 정적 판정과 런타임 결과의 차이 | 코드만(런타임 미검증) |
| Invalid Rate | 유효성 게이트를 통과했는데 API 검증에서 거부된 비율(0이어야 정상) | 코드만 |
| NetworkPolicy Matrix Accuracy, False-Open Rate | 기대 연결성 행렬과 관찰 행렬의 일치도 | v0.2 |
| Excess Privilege Ratio | 부여된 RBAC 권한 중 필요 없는 권한의 비율 | v0.3 |

## 범위 밖

노드·컨트롤 플레인 구성 점검, 이미지 CVE 스캔, 공급망, 런타임 위협 탐지, 관리형 클라우드 클러스터. LLM 기반 도구 평가도 v0.1 범위가 아니어서 LLM을 호출하는 코드가 없습니다. 자세한 목록은 DESIGN.md §3.2에 있습니다.

## 윤리와 안전

- 런타임 실험은 **실험자가 소유한 로컬 kind 클러스터에서만** 합니다. 원격 클러스터를 대상으로 하는 실행 경로는 없고, 위의 안전장치를 통과해야만 실행됩니다.
- 실제 시크릿, 자격 증명, 개인정보, 실제 조직의 설정은 쓰지 않습니다.
- privileged/hostPath 변이는 Pod 생성 여부만 관찰하고 호스트에 접근하는 명령을 실행하지 않습니다. 실제 공격 코드는 작성하지 않습니다.
- 공개 표준, 공개 도구, 공개 차트, 일반 지식만 사용합니다(클린룸, [CONTRIBUTING.md](CONTRIBUTING.md)).

## 로드맵 요약

| 버전 | 내용 |
|---|---|
| v0.1 | PSS: 변이 케이스, 정적 도구 4개, PSA 런타임, 차이 지표 (정적 단계 구현, 런타임 실측 미완) |
| v0.2 | NetworkPolicy: 참조 평가기, 연결성 행렬, CNI 비교, Kyverno 어드미션 |
| v0.3 | RBAC 최소권한, 공개 차트 코퍼스, 정적 도구 전체 |
| v0.4 | PSA 정책 버전·클러스터 버전·values 민감도, 정답 일치도 |
| v0.5 | 다중 변이, 집행 공백 원인 분류, Gatekeeper |
| v0.6–v0.9 | 제출 형식(어댑터 + 매핑표), HTML 보고서, 지표 정의 동결 |
| v1.0 | 벤치마크 사양 동결과 기준 결과 공개 |

## 라이선스

이 저장소의 코드와 문서는 [MIT License](LICENSE)를 따릅니다. Copyright (c) 2026 CH015. CH015는 저작권자의 공개 GitHub 핸들(`ch015`)입니다.
외부 도구, 정책 라이브러리, 스키마, 표준 문서(예: CIS Benchmark)는 각자의 라이선스를 따르며 이 저장소에 복사하지 않습니다. `kbt fetch`가 고정 버전을 체크섬과 함께 내려받습니다. 출처와 라이선스는 [NOTICE](NOTICE)에 있습니다. `tests/fixtures/tool-outputs/`에는 이 프로젝트의 픽스처에 도구를 실행한 결과 중 규칙 ID·결과·리소스 키만 남기고 메시지 문구는 지웠습니다. CIS Benchmark 본문은 복사하지 않습니다(PDF판은 CC BY-NC-SA 4.0이고, CIS 비회원 약관은 웹 게시와 2차 저작물 작성을 따로 제한합니다). 자세한 내용은 DESIGN.md §4를 참고하세요.
