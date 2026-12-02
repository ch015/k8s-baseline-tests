# k8s-baseline-tests

> **상태: v0.3.0.** 내 매니페스트와 클러스터를 바로 점검하는 `kbt scan`을 추가했습니다. 공개 Helm 차트 4종을 로컬 kind에 설치해 manifests·cluster 두 모드로 끝까지 돌렸고, 같은 대상에서 Polaris·Kubescape·kube-bench와 결과를 비교했습니다([docs/realworld-validation.md](docs/realworld-validation.md)). 연구용 벤치마크(PSS 정적 검사 vs PSA, NetworkPolicy vs CNI)는 그대로 있습니다. 바뀐 점은 [CHANGELOG.md](CHANGELOG.md), 설계는 [DESIGN.md](DESIGN.md)(v0.3-rev7.1, 스캐너는 §17, 독립 검토 반영은 §17.9)에 있습니다.

이 저장소는 두 가지를 제공합니다.

1. **`kbt scan`**: Kubernetes 매니페스트(일반 YAML, Kustomize 출력, `helm template` 출력)나 살아 있는 클러스터를 Pod Security Standards 전 항목, RBAC 위험 권한, NetworkPolicy 누락, 서비스어카운트 토큰, 이미지 고정, 리소스 제한 기준으로 점검합니다. 결과는 Markdown·HTML·JSON·SARIF로 나오고, CI용 종료 코드와 예외 파일을 지원합니다. 클러스터는 **읽기만** 합니다.
2. **연구 벤치마크**: 같은 보안 기준선을 변이 케이스로 만들어, 정적 검사가 "위반"이라고 할 때 **클러스터가 실제로 그렇게 동작하는지** 로컬 kind에서 확인합니다. 아래 [연구 벤치마크](#연구-벤치마크) 절부터가 그 내용입니다.

## 내 데이터로 5분 안에 써 보기

필요한 것: [uv](https://docs.astral.sh/uv/)(또는 pipx), Python 3.12–3.14. 클러스터 점검에는 `kubectl`과 kubeconfig가 더 필요합니다. 매니페스트 점검은 오프라인으로 돕니다.

```sh
# 1) 설치 (CLI 이름: kbt)
uv tool install git+https://github.com/ch015/k8s-baseline-tests
#   pipx install git+https://github.com/ch015/k8s-baseline-tests 도 됩니다.
#   clone해 둔 경로가 있으면: uv tool install ./k8s-baseline-tests
kbt --version

# 2) 내 매니페스트 점검 (디렉터리, 파일, 표준입력)
kbt scan manifests ./k8s/
kubectl kustomize overlays/prod | kbt scan manifests -
helm template my-release ./charts/my-app -n my-ns | kbt scan manifests -

# 3) 보고서 4종을 한 번에 (report.md, report.html, findings.json, findings.sarif)
kbt scan manifests ./k8s/ --out-dir kbt-report

# 4) 살아 있는 클러스터 점검 (get/list만 함, 먼저 대상 context와 서버 주소를 출력)
kbt scan cluster --context my-context --out-dir kbt-cluster-report
```

저장소의 예시로 먼저 보려면(clone한 경우) `kbt scan manifests examples/insecure-app.yaml`(일부러 취약하게 만든 앱, 18건)과 `kbt scan manifests examples/hardened-app.yaml`(같은 앱을 고친 것, 0건)을 비교해 보세요. 실제 출력의 앞부분입니다.

```
kbt 0.3.0 scan: manifests examples/insecure-app.yaml (1 file(s), 5 document(s), 5 object(s))
profile restricted; fail on high; critical 2, high 4, medium 7, low 5, info 0; suppressed 0
CRITICAL KBT-PSS-PRIVILEGED               Deployment/shop/web  Privileged container: container web privileged
CRITICAL KBT-RBAC-WILDCARD                ClusterRole/web-reader  RBAC rule uses wildcards: ClusterRole web-reader
HIGH     KBT-PSS-HOST-NAMESPACES          Deployment/shop/web  Host namespaces shared: hostNetwork=true
...
result: FAIL (6 active finding(s) at or above high)
```

### 무엇을 점검하나

`kbt scan rules`가 전체 목록(41개)을 보여 주고, 보고서는 규칙마다 **왜 위험한지와 고치는 방법, 참고 문서**를 붙입니다.

| 묶음 | 규칙 | 심각도 |
|---|---|---|
| Pod Security Standards | baseline 12개, restricted 7개(19개 통제 전부). 연구 벤치마크에서 PSA와 1,104/1,104 일치한 참조 평가기를 그대로 씁니다 | critical–low |
| 네임스페이스 | Pod Security `enforce` 레이블 없음, `privileged`로 둠 | medium, low |
| NetworkPolicy | 워크로드가 있는데 정책이 하나도 없는 네임스페이스, 정책은 있지만 어느 Ingress 정책에도 선택되지 않는 워크로드 | medium |
| 서비스어카운트 | 토큰 자동 마운트(파드와 ServiceAccount 설정을 함께 봄, 바인딩된 역할을 같이 표시) | low |
| RBAC | 와일드카드, escalate/bind, impersonate, Secrets 읽기, nodes/proxy, pods/exec·attach, 토큰 생성, 익명·전체 사용자·전체 서비스어카운트(`system:serviceaccounts`) 바인딩, cluster-admin 또는 `*/*/*` 역할 바인딩(서비스어카운트 그룹이면 critical) | critical–low |
| 이미지 | `latest`·태그 없음, digest 미고정 | medium, low |
| 리소스·강화 | 메모리 limit 없음, CPU·메모리 request 없음(LimitRange 기본값과 limit→request 기본값 처리 반영), 쓰기 가능한 루트 파일시스템 | medium, low |
| 런타임 탐침 (`--probe`) | PSA가 실제로 거부하는지, 레이블 없는 네임스페이스의 기본 수준, CNI가 NetworkPolicy를 집행하는지 | critical–medium |

- `--profile baseline`이면 restricted 규칙을 끕니다(기본 `restricted`). `--disable KBT-IMG-NO-DIGEST`처럼 규칙을 끌 수 있습니다(glob 가능).
- `kube-system`, `kube-public`, `kube-node-lease`의 객체와 Kubernetes 기본 RBAC는 기본으로 건너뛰고, 건너뛴 수를 터미널 요약 둘째 줄과 보고서에 적습니다. `--include-system`으로 포함합니다. 기본 RBAC는 **정확한 이름 목록**(kind v1.37의 API 서버·kubeadm 기본 ClusterRole 75개·ClusterRoleBinding 62개, [`scan/defaults.py`](src/k8s_baseline_tests/scan/defaults.py))으로만 판단합니다. `system:` 접두어나 bootstrapping 레이블은 누구나 붙일 수 있으므로 믿지 않습니다. cluster-admin(또는 `*/*/*`) 바인딩 검사는 기본 바인딩에도 적용해, 기본 바인딩에 주체가 추가된 경우도 잡습니다. 다른 Kubernetes 버전의 기본 객체가 목록에 없으면 일반 객체처럼 점검합니다(숨기지는 않음).
- `resourceNames`로 좁힌 Secret 읽기는 권장 수정 형태라 보고하지 않습니다. 특정 이름으로 좁힌 impersonate·토큰 발급은 그 대상(예: `system:masters`)으로의 권한 상승이므로 한 단계 낮은 심각도로 보고합니다.
- 컨트롤러가 만든 Pod·ReplicaSet·Job은 소유자(Deployment 등)로 한 번만 봅니다.
- CPU limit은 일부러 점검하지 않습니다(스로틀링 부작용 때문에 권장이 갈립니다).

### 입력

- 파일, 디렉터리(하위의 `.yaml`·`.yml`·`.json`, 숨김 경로 제외), `-`(표준입력). 여러 개를 함께 줄 수 있습니다.
- `kind: List`(예: `kubectl get -o yaml` 결과)는 풀어서 봅니다. `apiVersion`/`kind`가 없는 문서(values 파일 등)와 `kustomization.yaml`은 경고와 함께 건너뜁니다.
- 잘못된 YAML은 **파일:줄**과 함께 모두 나열하고 종료 코드 2로 끝냅니다. Kubernetes 객체가 하나도 없는 입력도 종료 코드 2입니다. 파이프 앞의 `helm template`이 실패해 빈 입력이 들어와도 CI가 통과하지 않게 하려는 것이고, 빈 입력이 정상이면 `--allow-empty`를 줍니다. 렌더링 안 한 Helm 차트 디렉터리나 `{{ }}`가 남은 템플릿은 `helm template`을 쓰라고 알려 줍니다. Kustomize 디렉터리를 그대로 주면 패치가 빠진다는 경고를 냅니다.
- **처리량**(개발 호스트 Apple M4 Pro, Python 3.12, libyaml, 3회): 공개 차트 4종 렌더링 8.5 MB·262 문서 약 0.5초(약 18 MB/s). 그 20배인 170 MB·5,240 문서는 조용한 호스트에서 12초(14 MB/s), 다른 작업이 많을 때 20–63초였고 최대 RSS는 약 1.2 GB. 작은 Deployment 20,000개(21,800 문서, 8 MB)는 3.5–16초(RSS 약 0.9 GB). 시간 대부분은 YAML 파싱이고 메모리는 입력 크기에 비례하므로, 수백 MB 입력은 나눠 넣는 편이 좋습니다. 같은 객체가 여러 파일에 정의되면(예: overlay 두 개를 한 디렉터리에) 경고합니다.

### 출력과 종료 코드

| 옵션 | 결과 |
|---|---|
| (기본) `--format text` | 터미널 요약: 심각도별 건수, 건너뛴 시스템 객체 수, finding 50개까지, PASS/FAIL(목록을 못 읽은 리소스가 있으면 `INCOMPLETE` 표시) |
| `--format md` / `html` | 사람이 읽는 보고서. HTML은 외부 리소스 없는 단일 파일(다크 모드 지원) |
| `--format json` | 기계용. `result`는 `pass`/`fail`, `--fail-on none`이면 `not-evaluated`. 못 읽은 리소스는 `incomplete`. 스키마: [`src/k8s_baseline_tests/scan/scan-result.schema.json`](src/k8s_baseline_tests/scan/scan-result.schema.json) |
| `--format sarif` | SARIF 2.1.0. 매니페스트 모드는 파일·줄 위치가 들어가 GitHub code scanning에 올릴 수 있습니다 |
| `-o FILE` / `--out-dir DIR` | 파일로 쓰기 / 네 형식을 한 번에 쓰기 |

| 종료 코드 | 뜻 |
|---|---|
| 0 | `--fail-on`(기본 `high`) 이상인 활성 finding 없음 |
| 1 | `--fail-on` 이상인 활성 finding 있음 |
| 2 | 입력·사용법 오류(경로 없음, 잘못된 YAML, 객체가 하나도 없는 입력, 잘못된 예외 파일, 쓸 수 없는 출력 경로, `--probe` 확인 없음) |
| 3 | 클러스터 접근 오류(kubectl 없음, context 없음, API 서버 연결 실패, 모든 목록 조회 거부), 또는 `--fail-on-incomplete`일 때 일부 리소스를 못 읽음 |

`--fail-on none`이면 finding이 있어도 0입니다(오류는 그대로 2·3).

### 예외(허용 목록) 파일

```yaml
# kbt scan manifests ./k8s --exceptions kbt-exceptions.yaml
version: 1
exceptions:
  - rules: [KBT-PSS-HOSTPATH, KBT-PSS-HOST-NAMESPACES]   # ID 또는 glob ("KBT-PSS-*")
    kind: DaemonSet                  # 선택, glob
    namespace: monitoring            # 선택, glob
    name: "*-node-exporter"          # 선택, glob
    reason: node-exporter는 호스트 /proc, /sys와 호스트 네트워크가 필요함   # 필수
    expires: 2027-06-30              # 선택. 지나면 무시하고 경고
```

예외에 걸린 finding은 종료 코드에서 빠지지만 JSON·SARIF에 이유와 함께 남습니다(SARIF `suppressions`). 아무것도 걸지 않은 항목과 만료된 항목은 경고로 알려 줍니다. 없는 규칙 ID, 빠진 `reason`, 모르는 키는 오류(종료 코드 2)입니다. 예시는 [examples/exceptions.yaml](examples/exceptions.yaml).

### 클러스터 모드의 안전장치

- kbt는 Python 클라이언트가 아니라 **사용자의 `kubectl`**을 부릅니다. kubeconfig의 인증 방식(exec 플러그인, OIDC, 클라우드 도우미)이 그대로 동작합니다. `--kubeconfig`, `--context`, `--kubectl`로 지정합니다.
- 실행 전에 대상 context, 서버 주소, 사용자를 stderr에 출력합니다. `--context`를 주지 않으면 현재 context를 쓰고 그 이름을 출력하며, 이후 모든 호출을 그 context로 고정합니다(실행 중에 다른 터미널에서 context를 바꿔도 대상이 바뀌지 않음).
- 모든 kubectl 호출은 코드의 가드를 거칩니다. `get`, `version`, `api-resources`, `config view`, `auth can-i` 외의 동사, kubectl 플러그인, `--watch`, `--raw`, `--as`는 프로세스를 띄우기 전에 거부합니다(`tests/test_scan.py`).
- 읽는 리소스: namespaces, pods, deployments, statefulsets, daemonsets, replicasets, replicationcontrollers, jobs, cronjobs, serviceaccounts, networkpolicies, limitranges, roles, rolebindings, clusterroles, clusterrolebindings. **Secret과 ConfigMap은 읽지 않습니다.** 이 권한만 가진 최소 권한 역할은 [examples/kbt-scan-reader-rbac.yaml](examples/kbt-scan-reader-rbac.yaml)에 있고, kind에서 이 권한으로 cluster-admin과 같은 결과가 나오는 것을 확인했습니다.
- 권한이 없는 리소스는 실패로 끝내지 않고 보고서의 "Coverage"에 "not readable"로 적고 계속합니다. 이때 결과 줄에 `INCOMPLETE`가 붙고, CI에서 부분 결과로 통과하면 안 되면 `--fail-on-incomplete`(종료 코드 3)를 줍니다. 일부 네임스페이스만 읽을 수 있으면 `-n <ns>`(반복 가능)를 줍니다. 목록 조회가 모두 거부되면 그 방법을 안내하고 종료 코드 3으로 끝냅니다.
- 큰 클러스터는 API 호출을 `--chunk-size`(기본 500) 단위로 나눠 받습니다. 측정값은 [실사용 검증](#실사용-검증)에 있습니다.

### 런타임 탐침 (`--probe`, 클러스터에 씀)

```sh
kbt scan cluster --context my-context --probe          # 터미널에서 context 이름을 입력해 확인
kbt scan cluster --context my-context --probe --yes    # CI 등 비대화식
kbt scan probe-cleanup --context my-context --yes      # 중단돼 남은 kbt-probe-* 정리
```

- `kbt-probe-<8자리 hex>` 네임스페이스 하나를 만들고(레이블 `app.kubernetes.io/managed-by=kbt-probe`), 그 안에서만 씁니다. 다른 네임스페이스의 객체나 Namespace·Pod·NetworkPolicy가 아닌 종류는 코드에서 거부합니다.
- 점검 세 가지: ① 레이블 없는 네임스페이스에 privileged Pod가 허용되는지(클러스터 기본 수준), ② `enforce=restricted`를 붙이면 거부되는지(PSA가 실제로 동작하는지), ③ 서버·클라이언트 Pod(agnhost, digest 고정, restricted 준수) 사이 연결이 deny-all Ingress 정책 뒤에 막히는지(CNI의 NetworkPolicy 집행). ①②는 `--dry-run=server`라 privileged 컨테이너는 실제로 뜨지 않습니다. ②는 레이블이 실제로 붙은 것을 다시 읽어 확인한 뒤에만 판정하고, 레이블을 붙일 권한이 없으면 `inconclusive`로 적습니다(PSA 고장으로 판정하지 않음). kubectl 시간 초과도 그 점검만 `inconclusive`가 됩니다.
- 끝나면(오류·Ctrl-C 포함) 네임스페이스를 지우고 실제로 사라질 때까지 기다립니다. 지우지 못하면 경고와 정리 명령을 알려 줍니다. 이미지(`registry.k8s.io/e2e-test-images/agnhost`)를 받을 수 없는 환경에서는 `--probe-image`로 바꿉니다.
- **검증 범위**: 탐침과 클러스터 모드는 로컬 kind(kindnet)에서만 실행해 봤습니다. 실제 클라우드 계정이나 원격·운영 클러스터에서는 검증하지 않았습니다.

### CI에서 쓰기 (GitHub Actions 예)

```yaml
- uses: astral-sh/setup-uv@d0cc045d04ccac9d8b7881df0226f9e82c39688e  # v6
- name: kbt scan
  run: |
    uv tool install git+https://github.com/ch015/k8s-baseline-tests
    helm template app ./charts/app > rendered.yaml
    kbt scan manifests rendered.yaml --format sarif -o kbt.sarif --fail-on high
- uses: github/codeql-action/upload-sarif@74c1aea9df7c0f02e9b7bfe4a8935abf2e5e3aa6  # v3
  if: always()
  with:
    sarif_file: kbt.sarif
```

SARIF의 위치는 넘긴 파일 경로와 줄입니다(표준입력으로 넣으면 위치가 비어 코드 스캐닝에서 파일로 연결되지 않습니다). 액션은 태그가 아니라 커밋 SHA로 고정했습니다(이 저장소 CI와 같은 방식, 2026-12-02에 GitHub API로 확인). kbt도 재현성을 위해 `git+...@<커밋>`으로 고정하는 것을 권합니다. 이 워크플로 예시 자체는 돌려 보지 않았습니다. `kbt scan`의 종료 코드, SARIF 생성, `uv tool install`로 설치한 CLI 실행은 이 저장소 CI의 `test` job에 넣었고, 같은 명령을 로컬의 새 clone에서 실행해 확인했습니다.

### 컨테이너 이미지 (선택)

```sh
docker build -t kbt:0.3.0 .
docker run --rm -i kbt:0.3.0 scan manifests - < rendered.yaml
```

베이스 이미지(`python:3.13-slim`, `ghcr.io/astral-sh/uv:0.12.19`)는 digest로 고정했고, kubectl v1.37.3은 SHA-256을 확인해 넣습니다. 의존성은 `uv.lock` 그대로 설치합니다. 레지스트리에 올린 이미지는 없습니다.

## 실사용 검증

공개 Helm 차트 4종(ingress-nginx 4.15.1, kube-prometheus-stack 94.4.0, argo-cd 10.20.4, cert-manager v1.21.3, 버전·digest 고정)을 렌더링해 manifests 모드로, 로컬 kind(v1.37.0, kindnet)에 설치해 cluster 모드로 끝까지 돌렸습니다. 같은 대상에 Polaris v10.2.7, Kubescape v4.0.21(오프라인 규칙)을 돌려 비교했고 kube-bench v0.17.0도 노드에서 실행했습니다. 대상·버전·명령·출력 일부·비교 표는 **[docs/realworld-validation.md](docs/realworld-validation.md)**에 있고, `scripts/realworld/run.py`로 다시 돌릴 수 있습니다.

- **manifests**: 8.5 MB·262 문서를 약 0.5–1.3초에 스캔, critical 1(argo-cd의 `*/*/*` ClusterRole), high 14, medium 36, low 60.
- **cluster**: 객체 371개를 0.5초에 스캔. get/list만 가진 최소 권한 SA로 돌려도 cluster-admin과 finding이 같았고, 네임스페이스 하나만 읽을 수 있는 SA는 `-n`으로 스캔되며 못 읽은 RBAC 종류를 보고서에 적었습니다. `--probe`는 PSA 집행과 kindnet의 NetworkPolicy 집행을 확인하고 네임스페이스를 지웠습니다.
- **큰 클러스터**: 객체 4,928개 1.1–1.5초, 22,578개 14–15초(RSS 0.6 GB). 같은 클러스터에서 Polaris는 6.8–13.7초, 102초. 시간은 호스트 부하에 따라 달라집니다.
- **비교**: 워크로드 범주(limit, request, SA 토큰, hostPath 등)와 NetworkPolicy 범주는 Polaris의 기본 예외를 끄면 manifests 모드에서 kbt와 완전히 일치했고, Kubescape와도 일치했습니다. 남은 차이는 원인을 확인했습니다. kbt는 hostNetwork에 따른 hostPort 기본값(PSA와 같은 판정)을 반영하고, `resourceNames`로 좁힌 Secret 접근은 보고하지 않습니다. Kubescape는 `runAsGroup`까지 요구합니다. Polaris는 `rules: null`인 Role을 와일드카드로 판정합니다(오탐으로 판단). kube-bench는 노드 설정 점검이고, 겹치는 정책 섹션 34개는 모두 수동 점검(WARN)이라 비교할 자동 판정이 없었습니다.
- **독립 검토에서 고친 정확성 문제**: `system:` 이름으로 위장한 RBAC와 서비스어카운트 전체에 준 cluster-admin을 놓침, 레이블 권한이 없을 때 탐침이 PSA 고장(critical)으로 오판 등 10건([DESIGN.md §17.9](DESIGN.md)).
- **실데이터로 찾아 고친 문제 4가지**: CRD의 `=` 값 파싱 실패, 일부 파드만 고르는 NetworkPolicy를 놓침(워크로드별 규칙 추가), kubeadm 기본 바인딩 오탐, 탐침 정리 완료 전에 "정리됨"으로 적음.

## 안 되는 것 (v0.3.0)

- **실제 클라우드 계정·원격·운영 클러스터에서는 실행해 보지 않았습니다.** 클러스터 모드와 탐침은 로컬 kind v1.37.0(kindnet)에서만 확인했습니다. EKS·GKE·AKS 고유 동작(예: 클라우드 IAM 매핑, 관리형 애드온)은 다루지 않습니다.
- CRD로 만든 워크로드(Argo Rollouts, Knative 등)의 Pod 템플릿, Service·Ingress 노출, Secret 내용, 이미지 취약점(CVE), 노드·컨트롤 플레인 설정(CIS 노드 점검은 kube-bench 영역), 런타임 위협 탐지는 점검하지 않습니다.
- RBAC는 역할 하나의 규칙과 바인딩 하나의 주체만 봅니다. 여러 바인딩을 합친 **실효 권한**, 집계 역할의 확장(cluster 모드에서는 API 서버가 채운 규칙을 그대로 봄), "파드 생성 권한 → 서비스어카운트 탈취" 같은 경로 분석은 하지 않습니다. Excess Privilege Ratio(필요 이상 권한 비율)도 아직 없습니다.
- NetworkPolicy는 "정책이 있는가, 이 워크로드를 Ingress로 선택하는가"까지만 봅니다. 허용 규칙이 너무 넓은지(연구 벤치마크의 `overbroadNamespaceSelector` 같은 경우)는 판단하지 않습니다.
- manifests 모드는 API 서버 기본값 처리 중 PSS 결과를 바꾸는 것(hostNetwork → hostPort)과 LimitRange만 반영합니다. 어드미션 웹훅의 변형(mutating)은 반영하지 않습니다.
- 인라인 예외(어노테이션)는 지원하지 않고 예외 파일만 씁니다.
- 기본 RBAC 이름 목록은 Kubernetes v1.37(kubeadm/kind)에서 수집했습니다. 다른 버전·배포판(EKS, GKE 등)의 기본 객체는 목록에 없어 finding으로 나올 수 있고, 그럴 때는 예외 파일로 정리합니다.
- 컨테이너 이미지는 빌드 정의만 있고 레지스트리에 올린 이미지는 없습니다.
- 연구 벤치마크 쪽 미구현 항목은 아래 [범위](#범위-v03)에 있습니다.

# 연구 벤치마크

Kubernetes 보안 기준선(**Pod Security Standards**, **NetworkPolicy**, **RBAC 최소권한**)을 정책 테스트 케이스로 만들고, 같은 케이스를 **kind 클러스터에서 실제로 배포해 거부·허용 동작까지 검증**하는 연구 부분입니다. 핵심 질문은 하나입니다. **정적 검사가 "통과"나 "위반"이라고 말할 때, 클러스터는 실제로 그렇게 동작하는가?**

## 벤치마크 빠른 시작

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

비밀값은 어느 단계에도 필요하지 않습니다(`.env`는 `.gitignore`로 제외돼 있습니다). 벤치마크 명령에는 실제 클라우드 계정이나 원격 클러스터로 가는 실행 경로가 없습니다(`kbt scan cluster`는 사용자가 고른 context를 읽기 전용으로 읽습니다).

## 범위 (v0.3)

| 구분 | 되는 것 (실제 데이터·도구로 끝까지 실행함) | 안 되는 것 / 하지 않은 것 |
|---|---|---|
| PSS 케이스 | 기준 픽스처 4개 × 변이 연산자 39개 × 리소스 6종 = 1,104개, 음성 대조군 33% | HostProcess 연산자(Windows), 다중 변이(v0.5), Helm 차트 렌더링 |
| PSS 정적 | `ref-pss`(sanity), kubeconform, kube-score, Kyverno CLI + `pod-security-vpol`, §6.1 지표 전부 | Conftest Rego, "전체 규칙 활성" 설정. Polaris·Kubescape는 벤치마크 채점이 아니라 `kbt scan` 실사용 비교에만 씀 |
| PSA 런타임 | 로컬 kind에서 유효성 게이트 + PSA 4환경 실행(1,104 케이스, 5,296 작업), §6.2–6.3 지표, 실제 kubectl·이벤트 출력으로 판정 규칙 검증(`tests/fixtures/kind-v1.37.0`), PSA 차등 대조, 불일치 목록 | 사용자 네임스페이스 Pod의 Running 여부(판정은 Pod 생성까지만 봄), Kyverno 어드미션 런타임 |
| 표본 계획 | 파일럿 p_d·ρ·작업당 시간 실측(`kbt pilot`), DESIGN §6.6·§7.5 갱신 | Connor(1987) 원문 식 대조, Obuchowski 클러스터 McNemar, 순열 검정·Holm의 보고서 연결 |
| NetworkPolicy | 참조 평가기, 9 케이스(위반 3, 과잉 차단 1, 구현 정의 1, 음성 대조 3 + 기준) × 24 셀, kindnet·Calico v3.33.1 실측, 정적 존재 검사 2종과 런타임 격리 비교 | Cilium, 정책 미구현 대조군(flannel), 많은 케이스(현재 9개는 CNI 간 차이 검정에 부족) |
| 사람 판정 | 조정 양식(`adjudication.csv`)과 절차(`docs/adjudication.md`) | **조정 자체, 정답 독립 검토(gold), 외부 검토자 검토, 사람 참가자 실험은 하지 않았습니다(미완)** |
| LLM | — | **LLM 기반 방법은 범위 밖이라 코드가 없고, 실제 모델 결과도 없습니다** |
| RBAC | `kbt scan`의 정적 위험 권한 규칙(역할 단위, §위 "무엇을 점검하나") | 벤치마크 쪽 RBAC 변이 케이스, 실효 권한·EPR 측정(v0.4 이후) |
| CI | 오프라인 테스트, 샘플, NetworkPolicy 오프라인, `kbt scan` 예제·설치 확인, 고정 도구 실행. 런타임·NetworkPolicy·실사용 검증 kind 작업은 수동(`workflow_dispatch`) | CI에서 kind 작업을 실제로 돌린 기록 없음(로컬에서만 실행) |

## 벤치마크 결과 (v0.2, 합성 픽스처 기준)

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
src/k8s_baseline_tests/scan/ kbt scan: 로더, 규칙 목록, 엔진, 예외, 출력(+JSON 스키마), 읽기 전용 클러스터, 탐침
examples/                    kbt scan 예시(취약/강화 앱, 예외 파일, 최소 권한 RBAC)
scripts/realworld/           실사용 검증 스크립트와 도구 간 범주 매핑
docs/realworld-validation.md 실사용 검증 기록(대상·버전·명령·출력 일부·비교 표)
Dockerfile                   kbt scan 컨테이너 이미지 정의(digest 고정)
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
| Excess Privilege Ratio | 부여된 RBAC 권한 중 필요 없는 권한의 비율 | 미구현(v0.4 이후) |

## 범위 밖

노드·컨트롤 플레인 구성 점검, 이미지 CVE 스캔, 공급망, 런타임 위협 탐지, 관리형 클라우드 클러스터. LLM 기반 도구 평가도 범위가 아니어서 LLM을 호출하는 코드가 없고, **실제 모델 결과도 없습니다**. 자세한 목록은 DESIGN.md §3.2에 있습니다.

## 윤리와 안전

- 벤치마크 런타임 실험은 **실험자가 소유한 로컬 kind 클러스터에서만** 합니다. 벤치마크 명령에는 원격 클러스터로 가는 실행 경로가 없고, 위의 안전장치를 통과해야만 실행됩니다.
- `kbt scan cluster`는 사용자가 지정한 context를 **읽기만** 합니다(코드 가드, Secret·ConfigMap 미조회). 쓰기는 `--probe`를 명시하고 확인했을 때 `kbt-probe-*` 네임스페이스 안에서만 하고 끝나면 지웁니다. 이 저장소의 개발과 검증은 로컬 kind에서만 했습니다.
- 실제 시크릿, 자격 증명, 개인정보, 실제 조직의 설정은 쓰지 않습니다.
- privileged/hostPath 변이는 Pod 생성 여부만 관찰하고 호스트에 접근하는 명령을 실행하지 않습니다. NetworkPolicy 프로브는 같은 클러스터 안의 테스트 Pod끼리만 연결을 시도합니다. 실제 공격 코드는 작성하지 않습니다.
- 공개 표준, 공개 도구, 공개 차트, 일반 지식만 사용합니다(클린룸, [CONTRIBUTING.md](CONTRIBUTING.md)).

## 로드맵 요약

| 버전 | 내용 |
|---|---|
| v0.1 | PSS: 변이 케이스, 정적 도구 4개, PSA 런타임, 차이 지표 (v0.2에서 런타임까지 실측 완료) |
| v0.2 | NetworkPolicy: 참조 평가기, 연결성 행렬, CNI 비교(kindnet·Calico 실측; Cilium·대조군·Kyverno 어드미션은 미구현) |
| v0.3 | **실제로는** 사용자용 스캐너 `kbt scan`(manifests·cluster·탐침, 보고서·SARIF·종료 코드·예외)과 공개 차트 4종 실사용 검증. 원래 계획의 RBAC 변이·EPR·차트 코퍼스는 v0.4 이후 |
| v0.4 | RBAC 변이·실효 권한, 공개 차트 코퍼스, PSA 정책 버전·클러스터 버전·values 민감도, 정답 일치도 |
| v0.5 | 다중 변이, 집행 공백 원인 분류, Gatekeeper |
| v0.6–v0.9 | 제출 형식(어댑터 + 매핑표), 벤치마크 HTML 보고서, 지표 정의 동결 |
| v1.0 | 벤치마크 사양 동결과 기준 결과 공개 |

## 라이선스

이 저장소의 코드와 문서는 [MIT License](LICENSE)를 따릅니다. Copyright (c) 2026 CH015. CH015는 저작권자의 공개 GitHub 핸들(`ch015`)입니다.
외부 도구, 정책 라이브러리, 스키마, 표준 문서(예: CIS Benchmark)는 각자의 라이선스를 따르며 이 저장소에 복사하지 않습니다. `kbt fetch`가 고정 버전을 체크섬과 함께 내려받습니다. 출처와 라이선스는 [NOTICE](NOTICE)에 있습니다. `tests/fixtures/tool-outputs/`에는 이 프로젝트의 픽스처에 도구를 실행한 결과 중 규칙 ID·결과·리소스 키만 남기고 메시지 문구는 지웠습니다. CIS Benchmark 본문은 복사하지 않습니다(PDF판은 CC BY-NC-SA 4.0이고, CIS 비회원 약관은 웹 게시와 2차 저작물 작성을 따로 제한합니다). 자세한 내용은 DESIGN.md §4를 참고하세요.

### v0.2 구현 독립 검토에서 고친 문제

일시적 API 오류에 재시도 없음(부하 호스트에서 error 108건), error 반복을 Flakiness로 셈, 불일치 파싱이 repeat 0만 봄, 안전장치 시간 초과가 traceback으로 끝남, 파일럿 p_d가 범위 차이를 셈, ipBlock `/0`을 실측에 기대 정답에 넣음, REFUSED를 정책 deny로 셈, Calico Pod 대역이 192.168.0.0/16, 부분 실행 표시 없음, 프로브 판정 테스트가 합성 문자열, 기본 ServiceAccount 경합. 지적마다 회귀 테스트가 있습니다(`tests/test_review_v02.py`, DESIGN §16.6). 재시도 경로는 이번 실제 실행에서 일시 오류가 없어 쓰이지 않았고, 오프라인 테스트로만 확인했습니다.
