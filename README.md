# k8s-baseline-tests

> **상태: v0.2.0.** PSS 정적 단계와 PSA 런타임 단계를 로컬 kind 클러스터에서 끝까지 실행했고, NetworkPolicy는 참조 평가기와 kindnet·Calico 실측까지 동작합니다. 설계는 [DESIGN.md](DESIGN.md)(v0.2-rev6, 실측 요약은 §16, 구현 검토 반영은 §16.6)를 참고하세요. 되는 것과 안 되는 것은 아래 [범위](#범위-v02)에 나눠 적었습니다.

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
uv run kbt netpol run --out results/np
cat results/np/np-report.md
```

원격 저장소(`github.com/ch015/k8s-baseline-tests`)는 현재 비공개입니다. 접근 권한이 없으면 전달받은 사본의 경로를 `git clone`에 넘기면 되고, 나머지 명령은 같습니다.

- `uv run pytest`: 오프라인 테스트. 로컬 fixture만 쓰고, 외부 도구와 클러스터가 필요한 테스트(`tools`, `kind` 마커)는 skip합니다.
- `kbt lint-specs`: 전체 1,104개 케이스를 생성해 JSON Schema 검사와 레이블 교차 검사(선언 레이블 = 참조 평가기 판정)를 합니다.
- `kbt run experiments/sample.yaml`: 90개 케이스 표본으로 생성 → 정적 판정 → 채점 → 보고서를 만듭니다. 외부 도구가 설치되지 않았으면 해당 도구는 `skipped`로 표시되고, 저장소 안의 참조 평가기(`ref-pss`)만 실행됩니다.
- `kbt netpol run`: NetworkPolicy 9 케이스(위반 3, 과잉 차단 1, 구현 정의 1, 음성 대조 4)를 만들고 참조 평가기로 기대 연결성 행렬을 계산한 뒤 정적 존재 검사(내장 `np-exists`, kube-score가 있으면 그 `pod-networkpolicy`)와 비교합니다. 런타임 행렬은 `--runtime`을 줄 때만 측정합니다.

### 정적 도구까지 실행하기 (네트워크 단계)

```sh
uv run kbt fetch tools      # kubeconform v0.8.0, kube-score v1.20.0, Kyverno CLI v1.20.0
uv run kbt fetch data       # kyverno/policies@39ad3ceb pod-security-vpol, Kubernetes JSON schema v1.37.0
KBT_TOOLS_TESTS=1 uv run pytest -m tools
uv run kbt run experiments/v0.1-pss.yaml --out results/v0.1-pss
```

내려받는 파일은 모두 `specs/downloads.yaml`에 URL과 SHA-256으로 고정돼 있고, 체크섬이 다르면 설치하지 않습니다. 결과는 git에서 제외된 `.cache/kbt/`에 들어갑니다. 이후 실행은 오프라인입니다.

### 런타임 단계 (opt-in, 로컬 kind + Docker 필요)

Docker가 필요합니다. Rancher Desktop을 쓰면 `docker`가 `~/.rd/bin`에 있으므로 먼저 PATH에 넣습니다(Docker Desktop이나 Linux의 docker는 그대로 됩니다). `KBT_DOCKER`로 docker 실행 파일을 직접 지정할 수도 있습니다.

```sh
export PATH="$HOME/.rd/bin:$PATH"          # Rancher Desktop만 해당
uv run kbt fetch runtime-tools            # kind v0.33.0, kubectl v1.37.3 (SHA-256 확인)
uv run kbt cluster up                     # kind 클러스터 kbt-v01, kindest/node:v1.37.0@sha256:a1ed56cf…
uv run kbt run experiments/sample.yaml --out results/sample-rt --runtime        # 약 1.5분
uv run kbt run experiments/v0.1-pss.yaml --out results/v0.1-rt --runtime        # 22–26분(5,296 작업, 아래 조건)
uv run kbt pilot --out results/v0.1-rt   # p_d, ρ, 작업당 시간
uv run kbt cluster down
```

- kbt는 **자기 kubeconfig**(`.cache/kbt/kubeconfig`, `KBT_KUBECONFIG`로 변경)만 씁니다. `kind create`가 여기에 컨텍스트를 쓰고, 모든 kubectl 호출이 이 파일과 `--context kind-<이름>`만 씁니다. 사용자의 `~/.kube/config`는 읽지도 바꾸지도 않습니다.
- 실행 전 안전장치가 세 가지를 모두 확인합니다: kbt kubeconfig에 `kind-<이름>` 컨텍스트가 있고 `kind get clusters`에 그 클러스터가 있음, API 서버가 루프백 주소(127.0.0.1 또는 ::1), 노드 이름이 로컬 kind 노드 컨테이너와 일치. 하나라도 어긋나면 실행하지 않습니다.
- `run --runtime`은 먼저 유효성 게이트(`kubectl apply --dry-run=server`, PSA 레이블 없는 네임스페이스)를 돌려 `gate.jsonl`에 남기고, **통과한 케이스만** PSA 환경에서 실행합니다. 게이트 실패 케이스는 모든 런타임 지표의 분모에서 빠집니다.
- 관찰 결과는 끝나는 대로 `runtime/observations.jsonl`에 한 줄씩 추가됩니다. 중단됐으면 같은 명령에 `--resume`을 붙입니다. 기록된 관찰로 다시 채점만 하려면 `kbt run <실험> --out <dir> --observations <dir>/runtime/observations.jsonl --gate <dir>/gate.jsonl`.
- 런타임 결과에는 `mismatches.jsonl`(정적–런타임 불일치 한 줄씩, 기계적 원인 포함)과 `adjudication.csv`(사람이 채우는 조정 양식, 절차는 [docs/adjudication.md](docs/adjudication.md))가 함께 나옵니다. **verdict 열은 비어 있고 kbt가 채우지 않습니다.**
- 어드미션 거부(PSA, Kyverno, Gatekeeper, 기타 웹훅)만 `deny`/`deferred-deny`로 셉니다. 연결 실패, 종료 중인 네임스페이스, 시간 초과 같은 실패는 `error`로 기록되어 분모에서 빠집니다.
- API 서버 과부하·연결 실패·기본 ServiceAccount 미생성 같은 일시 오류는 최대 4회(2·4·8초 간격) 재시도한 뒤에도 남을 때만 `error`가 됩니다. 런타임 `apply`는 `--validate=false`로 클라이언트 스키마 검증(매 호출 OpenAPI 다운로드)을 건너뜁니다. 같은 매니페스트를 게이트가 서버 dry-run으로 이미 검증했기 때문입니다.
- `error` 반복은 측정 실패로 보고 다수결·Flakiness·기대 일치·조정 양식에서 빼고, 측정 오류율로 따로 보고합니다.
- 런타임 실행에는 시간 상한(experiment의 `runtime.max_minutes`, 기본 30분)이 있고, 넘으면 새 작업을 시작하지 않고 건너뛴 수와 환경별 완료율을 기록합니다. 완료율이 100%가 아니거나 측정 못 한 케이스가 있으면 `report.md` 맨 위와 런타임·정적–런타임 표 위에 "Partial" 경고가 붙습니다. 그 수치는 완전한 실행과 비교하면 안 됩니다.
- **소요 시간은 호스트 부하에 크게 좌우됩니다.** 아래 시간은 개발 호스트(Rancher Desktop VM 6 CPU · 11.7 GiB) 기준입니다. 같은 VM에 다른 부하(다른 클러스터, 빌드)가 크면 30분 상한에 걸려 미완료로 끝날 수 있습니다(독립 검토에서 86% 완료로 끊긴 사례가 있음). 그 경우 `--resume`으로 이어서 실행합니다.

### NetworkPolicy 런타임 (opt-in)

```sh
uv run kbt fetch cni                                         # Calico v3.33.1 매니페스트 (SHA-256 확인)
uv run kbt cluster up                                        # kindnet (kind 기본 CNI)
uv run kbt netpol run --out results/np --runtime --cni kindnet     # 약 3분
uv run kbt cluster up --cni calico --cluster kbt-np-calico   # 기본 CNI 끄고 Calico 설치, 이미지는 digest 고정
uv run kbt netpol run --out results/np --runtime --cni calico      # 약 2.5분
uv run kbt cluster down && uv run kbt cluster down --cluster kbt-np-calico
```

- 측정 순서는 고정입니다: 네임스페이스 → 정책 → 기본 ServiceAccount 대기 → 프로브 Pod(agnhost `porter`) → 포트 확인(각 Pod 안에서 루프백으로 모든 포트가 열려 있는지) → 준비 확인(기대 deny 셀 하나가 막히고 기대 allow 셀 하나가 열릴 때까지) → 24개 셀 전부를 `agnhost connect`로 측정 → 삭제. TIMEOUT은 `deny`, REFUSED(TCP RST)는 `refused`로 따로 기록합니다. CNI마다 `results/np/runtime/<cni>.jsonl`이 남고, `np-report.md`에 CNI별 표가 함께 나옵니다.
- Calico 설치는 받은 매니페스트의 체크섬을 다시 확인하고, 모든 `image:`를 `specs/envs/cni.yaml`의 digest로 바꾼 뒤 적용합니다. digest가 없는 이미지가 있으면 설치하지 않습니다. Pod 대역은 흔한 LAN 대역(192.168.0.0/16)과 겹치지 않도록 10.244.0.0/16을 쓰고, 설치 뒤 Calico IPPool이 이 값인지 확인합니다.

비밀값은 어느 단계에도 필요하지 않습니다(`.env`는 `.gitignore`로 제외돼 있습니다). 실제 클라우드 계정이나 원격 클러스터로 가는 실행 경로는 없습니다.

## 범위 (v0.2)

| 구분 | 되는 것 (실제 데이터·도구로 끝까지 실행함) | 안 되는 것 / 하지 않은 것 |
|---|---|---|
| PSS 케이스 | 기준 픽스처 4개 × 변이 연산자 39개 × 리소스 6종 = 1,104개, 음성 대조군 33% | HostProcess 연산자(Windows), 다중 변이(v0.5), Helm 차트 렌더링 |
| PSS 정적 | `ref-pss`(sanity), kubeconform, kube-score, Kyverno CLI + `pod-security-vpol`, §6.1 지표 전부 | Conftest Rego, Polaris 등 추가 도구(v0.3), "전체 규칙 활성" 설정 |
| PSA 런타임 | 로컬 kind에서 유효성 게이트 + PSA 4환경 실행(1,104 케이스, 5,296 작업), §6.2–6.3 지표, 실제 kubectl·이벤트 출력으로 판정 규칙 검증(`tests/fixtures/kind-v1.37.0`), PSA 차등 대조, 불일치 목록 | 사용자 네임스페이스 Pod의 Running 여부(판정은 Pod 생성까지만 봄), Kyverno 어드미션 런타임 |
| 표본 계획 | 파일럿 p_d·ρ·작업당 시간 실측(`kbt pilot`), DESIGN §6.6·§7.5 갱신 | Connor(1987) 원문 식 대조, Obuchowski 클러스터 McNemar, 순열 검정·Holm의 보고서 연결 |
| NetworkPolicy | 참조 평가기, 9 케이스(위반 3, 과잉 차단 1, 구현 정의 1, 음성 대조 3 + 기준) × 24 셀, kindnet·Calico v3.33.1 실측, 정적 존재 검사 2종과 런타임 격리 비교 | Cilium, 정책 미구현 대조군(flannel), 많은 케이스(현재 9개는 CNI 간 차이 검정에 부족) |
| 사람 판정 | 조정 양식(`adjudication.csv`)과 절차(`docs/adjudication.md`) | **조정 자체, 정답 독립 검토(gold), 외부 검토자 검토, 사람 참가자 실험은 하지 않았습니다(미완)** |
| LLM | — | **LLM 기반 방법은 범위 밖이라 코드가 없고, 실제 모델 결과도 없습니다** |
| RBAC | — | v0.3 |
| CI | 오프라인 테스트, 샘플, NetworkPolicy 오프라인, 고정 도구 실행. 런타임과 NetworkPolicy kind 작업은 수동(`workflow_dispatch`) | CI에서 kind 작업을 실제로 돌린 기록 없음(로컬에서만 실행) |

## v0.2 결과 (합성 픽스처 기준)

2026-11-30, 개발 호스트(Apple M4 Pro, Rancher Desktop VM 6 CPU · 11.7 GiB, kind v0.33.0 단일 노드). 수치는 합성 픽스처 기준이며 외부 차트나 운영 환경으로 일반화하지 않습니다(DESIGN §11.2). 정적 수치는 같은 커밋에서 바이트 단위로 같습니다. **런타임 수치는 호스트 조건에 달려 있습니다**: 아래는 30분 상한 안에 모든 작업이 끝나고 측정 오류가 0건이었던 실행의 값입니다. 부하가 큰 호스트에서는 미완료·측정 오류가 생길 수 있고, 그때 보고서는 "Partial"로 표시됩니다.

### PSS 정적 (`experiments/v0.1-pss.yaml`, 1,104 케이스 × 19 통제, 정적 단계 약 10초)

**주 지표: 목표 통제.** 각 변이가 겨냥한 통제만 센 결과입니다. FP는 음성 대조군에서 나옵니다.

| 도구 | 통제 커버리지 (실효) | 목표 TP | 목표 FP | 목표 FN | 목표 재현율 | 목표 F1 |
|---|---|---|---|---|---|---|
| `ref-pss` (sanity) | 19/19 (19/19) | 714 | 0 | 0 | 1.000 | 1.000 |
| Kyverno CLI + `pod-security-vpol` | 19/19 (19/19) | 714 | 0 | 0 | 1.000 | 1.000 |
| kube-score (기본 검사) | 2/19 (1/19: runAsUser는 기준 불일치로 제외) | 36 | 0 | 0 | 1.000 | 1.000 (privileged 하나만 채점) |
| kubeconform (스키마만) | 0/19 | — | — | — | N/A | N/A |

전체 (케이스, 통제) 쌍 기준으로는 Kyverno가 2,544/2,568(F1 0.995, 변이 그룹 부트스트랩 95% CI [0.990, 0.999])입니다. 놓친 24쌍은 모두 `hostNetwork: true` 케이스의 hostPorts로, API 서버가 기본값으로 hostPort를 채운 뒤에만 성립하는 위반(`effective_only`)이라 제출된 매니페스트에는 보이지 않습니다.

### PSA 런타임 (같은 1,104 케이스, PSA 4환경, 5,296 작업, 22–26분)

| 환경 | 결과 | Enforcement Rate | Deferred Failure Rate | Invalid Rate | 기대 결과 일치 | Flakiness |
|---|---|---|---|---|---|---|
| none | allow 1,104 | N/A | N/A | 0 | 1.000 | 0 |
| baseline-enforce | deny 82, deferred-deny 410, allow 612 | 1.000 | 0.833 | 0 | 1.000 | 0 |
| restricted-enforce | deny 147, deferred-deny 735, allow 222 | 1.000 | 0.833 | 0 | 1.000 | 0 |
| restricted-warn-audit | allow 1,104 | N/A | N/A | 0 | 1.000 | 0 |

- 유효성 게이트는 1,104/1,104 통과, error·invalid 0건, 측정 오류 0/5,296 작업. Flakiness는 10% 표본(110 케이스)을 3회 반복한 값입니다(error 반복은 제외, 이번 실행에는 없음). Deferred Failure Rate 0.833은 Pod를 뺀 워크로드 5종이 모두 "객체는 생기고 Pod만 거부"되기 때문입니다.
- 정적–런타임(프로파일 일치, DESIGN §6.3): Kyverno CLI는 두 환경 모두 불일치 0(κ = PABAK = 1). kube-score의 Blind-Spot Rate는 0.927(baseline)·0.959(restricted), kubeconform은 1.000이며, 원인은 대부분 "도구에 해당 규칙 없음"이고, kube-score restricted의 30건은 runAsUser 규칙이 발동했지만 기준 불일치로 채점에서 빠진 경우입니다. 정적이 위반이라 했는데 런타임이 허용한 경우(Enforcement-Gap)는 0건입니다.
- **PSA 차등 대조**: PSA가 거부·경고 문구에 적은 검사를 통제 레이블과 케이스마다 비교했습니다. baseline·restricted 모두 1,104/1,104 일치합니다. 경고 문구만 보면 restricted는 1,084/1,104입니다. PSA가 워크로드에 대해 기본값 처리 전 Pod 템플릿으로 경고해서, hostNetwork 워크로드 20건의 hostPorts가 경고에는 빠지고 실제 Pod 거부에는 들어가기 때문입니다.
- **파일럿(`kbt pilot`)**: 변이 그룹 내 상관 ρ = 1.0입니다. 정적 도구는 결정론적이라 같은 연산자의 경로·리소스 변형에서 판정이 같고, 독립 단위는 사실상 변이 그룹(80개)입니다. Kyverno ↔ kube-score의 전체 쌍 불일치율 p_d = 0.908은 대부분 kube-score에 규칙이 없는 통제에서 나온 값이라 **탐지 능력 차이가 아니라 범위 차이**입니다. 두 도구 모두 규칙이 있는 통제만 보면(scope 일치) `privileged` 하나, 36쌍·4그룹에서 p_d = 0으로, 추정에 쓰기엔 너무 작습니다. **표본 계획은 두 값 모두 쓰지 않고 설계 가정 p_d = 0.15를 씁니다**: 재현율 차이 0.1을 검출하려면 독립 단위(변이 그룹) 약 118개가 필요해, 현재 80개로는 작은 도구 간 차이를 비교하기엔 부족합니다(DESIGN §6.6 [rev6]).
- **작업당 시간**: 중앙값 0.28–0.52초, 평균 1.8–2.2초(세 번 실행). StatefulSet이 평균 5.2–9.0초(p95 21–38초)로 가장 느립니다. 전체 실행은 25분 32초·25분 50초·21분 52초(검토 반영 후)였습니다. 설계 단계 가정(케이스당 15초, 2.4시간)보다 훨씬 빨랐습니다(DESIGN §7.5 [rev5]).

### NetworkPolicy (9 케이스 × 24 셀 × 반복 3, 검토 반영 후 실행)

| CNI | Matrix Accuracy | False-Open | False-Closed | error 실행 | Flakiness | 소요 |
|---|---|---|---|---|---|---|
| kindnet (kind 기본) | 1.000 | 0.000 | 0.000 | 0/27 | 0 | 183초 |
| Calico v3.33.1 | 1.000 | 0.000 | 0.000 | 0/27 | 0 | 153초 (+ 클러스터·Calico 설치 64초) |

- 두 CNI 모두 참조 평가기가 정의한 215셀에서 행렬이 같았습니다. deny는 모두 TIMEOUT이었고 REFUSED는 0셀입니다. 독립 검토 실행에서는 kindnet 27회 중 6회가 기본 ServiceAccount 생성 전 Pod를 만든 탓에 error였습니다. ServiceAccount 대기와 재시도를 넣은 뒤 0/27입니다. 포트 확인과 대기 때문에 실행 시간은 v0.2 첫 측정(97·109초)보다 깁니다.
- `ipBlock: 0.0.0.0/0`이 Pod IP에 맞는지는 문서가 정하지 않으므로 정답에서 미정으로 두었습니다(`np.ipBlockAll`은 `implementation-defined`). 두 CNI 모두 이 셀(d→a:80)을 열었고, 이는 채점이 아니라 구현 관찰로만 보고합니다.
- **정적 존재 검사는 격리를 예측하지 못했습니다**: 내장 `np-exists`와 kube-score `pod-networkpolicy` 모두 `np.missingDefaultDeny`만 잡았습니다. finding이 없던 8 케이스 중 3개(`overbroadNamespaceSelector`, `ipBlockAll`, `egressUnrestricted`)는 실제로 의도하지 않은 연결이 열려 있었습니다(정밀도 0.625, "의도한 차단이 런타임에서 지켜졌는가" 기준이라 ipBlock 정답 정의와 무관). 정책이 모든 Pod를 선택하므로 "정책이 있는가"만 보는 검사로는 보이지 않는 경우입니다. 케이스 9개짜리 점추정입니다.
- 이 9 케이스에서는 CNI 간 차이가 없었습니다. 차이를 보려면 더 많은 케이스와 정책 미구현 대조군이 필요합니다(미구현).

### 첫 실클러스터 실행에서 찾아 고친 문제

메시지 500자 절단(PSA 문구 498건이 잘림), 재채점이 `--out` 안의 입력을 지움, 불일치 원인 분류에서 채점 제외 규칙을 "발동"으로 먼저 봄, YAML `y`가 Go 쪽에서 bool로 읽힘, 클러스터 두 개일 때 안전장치가 먼저 만든 클러스터를 거부. 모두 회귀 테스트가 있습니다(DESIGN §16.3). 판정 규칙(§7.4)은 실제 출력에서 고칠 곳이 없었습니다.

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
specs/envs/                  PSA 환경 4개, 거부 원인 분류 규칙, PSA 검사 요약 → 통제, CNI 구성(digest)
specs/netpol/                NetworkPolicy 토폴로지, 의도한 정책 집합, 변이 연산자
specs/downloads.yaml         네트워크 입력의 URL과 SHA-256
experiments/*.yaml           sample(오프라인), v0.1-pss(전체), ci-mini(CI 축소)
kind/                        kind 클러스터 설정(kindnet, Calico)
src/k8s_baseline_tests/      생성기, 참조 평가기, 도구 실행기, 채점, 런타임, NetworkPolicy(netpol/), 파일럿, CLI
scripts/                     실제 kind 출력 픽스처 수집 스크립트(opt-in)
docs/adjudication.md         불일치 조정 절차와 양식 설명
tests/                       오프라인 테스트, 기록된 도구 출력, 실제 kind 출력(tests/fixtures/kind-v1.37.0)
```

실행 결과(`results/<이름>/`)에는 `cases/`, `manifests/`, `static/`, `score.json`, `report.md`, `manifest.json`(버전·해시·git 커밋·호스트 정보)이 생깁니다.

## 핵심 지표 (상세 정의는 DESIGN.md §6)

| 지표 | 의미 | v0.2 |
|---|---|---|
| Static Precision / Recall / F1, Control Coverage | 정적 도구가 구성상 위반을 얼마나 정확히 찾는가 | 측정 |
| Enforcement Rate, Deferred Failure Rate | 런타임에서 실제로 막히는가, 막힌다면 언제 막히는가 | 실측(로컬 kind) |
| Disagreement / Blind-Spot / Enforcement-Gap Rate, 양성·음성 일치율, κ·PABAK | 프로파일이 일치하는 조건에서 정적 판정과 런타임 결과의 차이 | 실측(로컬 kind) |
| Invalid Rate | 유효성 게이트를 통과했는데 API 검증에서 거부된 비율(0이어야 정상) | 실측(0) |
| NetworkPolicy Matrix Accuracy, False-Open / False-Closed Rate | 기대 연결성 행렬과 관찰 행렬의 일치도 | 실측(kindnet, Calico) |
| Excess Privilege Ratio | 부여된 RBAC 권한 중 필요 없는 권한의 비율 | v0.3 |

## 범위 밖

노드·컨트롤 플레인 구성 점검, 이미지 CVE 스캔, 공급망, 런타임 위협 탐지, 관리형 클라우드 클러스터. LLM 기반 도구 평가도 범위가 아니어서 LLM을 호출하는 코드가 없고, **실제 모델 결과도 없습니다**. 자세한 목록은 DESIGN.md §3.2에 있습니다.

## 윤리와 안전

- 런타임 실험은 **실험자가 소유한 로컬 kind 클러스터에서만** 합니다. 원격 클러스터를 대상으로 하는 실행 경로는 없고, 위의 안전장치를 통과해야만 실행됩니다.
- 실제 시크릿, 자격 증명, 개인정보, 실제 조직의 설정은 쓰지 않습니다.
- privileged/hostPath 변이는 Pod 생성 여부만 관찰하고 호스트에 접근하는 명령을 실행하지 않습니다. NetworkPolicy 프로브는 같은 클러스터 안의 테스트 Pod끼리만 연결을 시도합니다. 실제 공격 코드는 작성하지 않습니다.
- 공개 표준, 공개 도구, 공개 차트, 일반 지식만 사용합니다(클린룸, [CONTRIBUTING.md](CONTRIBUTING.md)).

## 로드맵 요약

| 버전 | 내용 |
|---|---|
| v0.1 | PSS: 변이 케이스, 정적 도구 4개, PSA 런타임, 차이 지표 (v0.2에서 런타임까지 실측 완료) |
| v0.2 | NetworkPolicy: 참조 평가기, 연결성 행렬, CNI 비교(kindnet·Calico 실측; Cilium·대조군·Kyverno 어드미션은 미구현) |
| v0.3 | RBAC 최소권한, 공개 차트 코퍼스, 정적 도구 전체 |
| v0.4 | PSA 정책 버전·클러스터 버전·values 민감도, 정답 일치도 |
| v0.5 | 다중 변이, 집행 공백 원인 분류, Gatekeeper |
| v0.6–v0.9 | 제출 형식(어댑터 + 매핑표), HTML 보고서, 지표 정의 동결 |
| v1.0 | 벤치마크 사양 동결과 기준 결과 공개 |

## 라이선스

이 저장소의 코드와 문서는 [MIT License](LICENSE)를 따릅니다. Copyright (c) 2026 CH015. CH015는 저작권자의 공개 GitHub 핸들(`ch015`)입니다.
외부 도구, 정책 라이브러리, 스키마, 표준 문서(예: CIS Benchmark)는 각자의 라이선스를 따르며 이 저장소에 복사하지 않습니다. `kbt fetch`가 고정 버전을 체크섬과 함께 내려받습니다. 출처와 라이선스는 [NOTICE](NOTICE)에 있습니다. `tests/fixtures/tool-outputs/`에는 이 프로젝트의 픽스처에 도구를 실행한 결과 중 규칙 ID·결과·리소스 키만 남기고 메시지 문구는 지웠습니다. CIS Benchmark 본문은 복사하지 않습니다(PDF판은 CC BY-NC-SA 4.0이고, CIS 비회원 약관은 웹 게시와 2차 저작물 작성을 따로 제한합니다). 자세한 내용은 DESIGN.md §4를 참고하세요.

### v0.2 구현 독립 검토에서 고친 문제

일시적 API 오류에 재시도 없음(부하 호스트에서 error 108건), error 반복을 Flakiness로 셈, 불일치 파싱이 repeat 0만 봄, 안전장치 시간 초과가 traceback으로 끝남, 파일럿 p_d가 범위 차이를 셈, ipBlock `/0`을 실측에 기대 정답에 넣음, REFUSED를 정책 deny로 셈, Calico Pod 대역이 192.168.0.0/16, 부분 실행 표시 없음, 프로브 판정 테스트가 합성 문자열, 기본 ServiceAccount 경합. 지적마다 회귀 테스트가 있습니다(`tests/test_review_v02.py`, DESIGN §16.6). 재시도 경로는 이번 실제 실행에서 일시 오류가 없어 쓰이지 않았고, 오프라인 테스트로만 확인했습니다.
