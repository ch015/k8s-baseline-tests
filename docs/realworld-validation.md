# kbt scan 실사용 검증 기록 (v0.3.0)

이 문서는 `kbt scan`을 실제 공개 차트와 로컬 kind 클러스터에 끝까지 돌린 기록입니다. README의 "실사용 검증됨"은 여기 적힌 대상·버전·명령에 한정됩니다. **실제 클라우드 계정이나 원격·운영 클러스터에서는 검증하지 않았습니다.**

## 1. 환경과 대상

| 항목 | 값 |
|---|---|
| 날짜 | 2026-12-02 |
| 호스트 | Apple M4 Pro, macOS 26, Rancher Desktop VM 6 CPU · 11.7 GiB(다른 작업과 공유) |
| kbt | 0.3.0, Python 3.12, PyYAML 6.0.3(libyaml) |
| 클러스터 | kind v0.33.0, `kindest/node:v1.37.0@sha256:a1ed56cf…`, 단일 노드, CNI kindnet |
| Helm | v4.3.2 |
| 차트 | ingress-nginx 4.15.1, kube-prometheus-stack 94.4.0, argo-cd 10.20.4, cert-manager v1.21.3(`crds.enabled=true`), 나머지는 기본 values |
| 비교 도구 | Polaris v10.2.7(기본 설정), Kubescape v4.0.21 + regolibrary v2.0.39(`allcontrols`, 오프라인), kube-bench v0.17.0(공식 Job, 이미지 digest 고정) |

모든 내려받기는 `specs/downloads.yaml`에 URL과 SHA-256으로 고정돼 있습니다. Kubescape는 `--use-artifacts-from`(고정 regolibrary)·`--keep-local`로 돌리고, macOS에서는 루프백 외 외부 연결을 막은 `sandbox-exec` 안에서 실행해 ARMO 백엔드에 요청하지 않게 했습니다.

## 2. 재현 명령

```sh
uv sync --locked
uv run kbt fetch runtime-tools      # kind, kubectl
uv run kbt fetch realworld          # helm + 차트 4종
uv run kbt fetch compare-tools      # Polaris, Kubescape, regolibrary
export PATH="$HOME/.rd/bin:$PATH"   # Rancher Desktop일 때만
uv run python scripts/realworld/run.py render manifests throughput compare --out <dir>          # 오프라인
uv run python scripts/realworld/run.py cluster scale compare down --out <dir>                    # kind + Docker
```

단계마다 `<dir>/.<단계>.done` 표시를 남기므로 중단되면 같은 명령으로 이어서 돌립니다(`--force`로 다시 실행). 아래 수치는 별도로 표시한 것 외에는 **독립 검토 반영 뒤 새로 clone한 저장소(커밋 `3cfbaa1`)에서** `render manifests throughput compare`와 `cluster scale compare --sizes 100x20`을 돌린 결과입니다. 2만 객체 규모 측정과 §6.1의 조용한 호스트 처리량은 그 전에 개발 사본에서 돌린 값입니다(이후 수정은 판정 규칙만 바꾸고 조회·파싱 경로는 바꾸지 않음).

## 3. manifests 모드: 렌더링한 차트 4종

`helm template <이름> <tgz> -n <ns> --kube-version 1.37.0 --include-crds`로 렌더링한 결과(합계 8.5 MB, 262 문서)를 한 번에 스캔했습니다.

| 차트 | 크기 | critical | high | medium | low |
|---|---|---|---|---|---|
| ingress-nginx 4.15.1 | 22 KB, 18 문서 | 0 | 1 | 6 | 6 |
| kube-prometheus-stack 94.4.0 | 5.3 MB, 145 문서(CRD 포함) | 0 | 5 | 10 | 20 |
| argo-cd 10.20.4 | 2.1 MB, 57 문서 | 1 | 2 | 15 | 22 |
| cert-manager v1.21.3 | 1.0 MB, 49 문서 | 0 | 6 | 5 | 12 |
| 합계(한 번에 스캔) | 8.5 MB, 262 문서, 워크로드 22 | 1 | 14 | 36 | 60 |

실제 출력 일부(`kbt scan manifests <dir> --fail-on none`):

```
CRITICAL KBT-RBAC-WILDCARD                ClusterRole/argo-cd-argocd-application-controller  RBAC rule uses wildcards: ClusterRole argo-cd-argocd-application-controller
HIGH     KBT-PSS-HOST-NAMESPACES          DaemonSet/monitoring/kube-prometheus-stack-prometheus-node-exporter  Host namespaces shared: hostNetwork=true (+1 more)
HIGH     KBT-PSS-HOSTPATH                 DaemonSet/monitoring/kube-prometheus-stack-prometheus-node-exporter  hostPath volume: volume proc is hostPath (+2 more)
HIGH     KBT-RBAC-SECRETS                 ClusterRole/cert-manager-cainjector  RBAC allows reading Secrets: ClusterRole cert-manager-cainjector
MEDIUM   KBT-NETPOL-MISSING               Namespace/cert-manager  Namespace with workloads has no NetworkPolicy: cert-manager
MEDIUM   KBT-NETPOL-POD-UNSELECTED        Deployment/argocd/argo-cd-argocd-applicationset-controller  ...
```

와일드카드 finding의 세부에는 그 규칙이 함축하는 위험이 붙습니다. 예: `rules[0] verbs=['*'] resources=['*'] apiGroups=['*'] (implies: KBT-RBAC-ESCALATE-BIND, KBT-RBAC-IMPERSONATE, KBT-RBAC-SECRETS, KBT-RBAC-NODE-PROXY, KBT-RBAC-POD-EXEC, KBT-RBAC-TOKEN-CREATE)`, 이어서 `bound by ClusterRoleBinding argo-cd-argocd-application-controller: ServiceAccount argocd/argocd-application-controller`.

**실데이터에서 찾아 고친 문제**: kube-prometheus-stack의 CRD에 있는 `enum: [..., =, ...]`를 PyYAML이 YAML 1.1 `value` 태그로 읽어 스캔이 실패했습니다(`invalid YAML: could not determine a constructor for the tag 'tag:yaml.org,2002:value'`). 로더에서 그 해석을 빼고 회귀 테스트를 넣었습니다.

## 4. cluster 모드: kind에 설치한 같은 차트

`helm install`(cert-manager 28초, ingress-nginx 11초, kube-prometheus-stack 18초, argo-cd 46초) 뒤 모든 Deployment가 Available이 된 상태에서 스캔했습니다.

| 실행 | 결과 | 소요 |
|---|---|---|
| cluster-admin(kind 기본 사용자) | 객체 371개, 점검 워크로드 18, 시스템 객체 224개·컨트롤러 소유 32개 건너뜀(건너뛴 수는 터미널 요약에도 표시). critical 1, high 14, medium 39, low 52 | 0.53초 |
| `--include-system` | 워크로드 25, critical 5, high 47, medium 86, low 85 | 0.49초 |
| 최소 권한 SA(`examples/kbt-scan-reader-rbac.yaml`, get/list 16종, Secret 없음) | cluster-admin과 **finding 집합이 같음**(차이 0건) | 0.49초 |
| `monitoring`만 읽을 수 있는 SA, `-n` 없이 | 종료 코드 3: `every list call was forbidden; ... pass -n <namespace>` | — |
| 같은 SA, `-n monitoring` | 워크로드 6, high 2, medium 10, low 16. 읽지 못한 RBAC 4종을 Coverage에 `not readable`로 표시하고 결과에 `INCOMPLETE`를 붙임 | 0.29초(조회) |
| `--probe --yes` | psa-default `admitted`(kind 기본은 privileged → medium finding), psa-enforce `rejected-by-pod-security`, netpol `enforced`(kindnet). 탐침 네임스페이스는 삭제 완료까지 확인(`cleaned_up: true`), 이후 남은 `kbt-probe-*` 없음 | 17.6초 |
| 없는 context | `error: cannot resolve kubeconfig context does-not-exist`, 종료 코드 3 | — |

탐침 증거(보고서 발췌): `pods "kbt-priv-enforced" is forbidden: violates PodSecurity "restricted:latest": privileged (container "c" must not set securityContext.privileged=true), ...`, `before: open; after deny-all: blocked (TIMEOUT ...)`.

**manifests 모드와 cluster 모드의 차이**(같은 차트, 같은 values):
- manifests에만 있음: Helm hook Job 6개(`*-admission-create/patch`, `cert-manager-startupapicheck`, `argo-cd-argocd-redis-secret-init`)와 테스트 Pod 1개. 완료된 hook Job은 실행마다 클러스터에 남기도 하고 지워지기도 했습니다. 설치 뒤 hook 정책에 따라 지워져 클러스터에는 없습니다.
- cluster에만 있음: `prometheus-…-prometheus`, `alertmanager-…-alertmanager` StatefulSet. Prometheus·Alertmanager CR을 보고 오퍼레이터가 런타임에 만들기 때문에 렌더링 결과에는 없습니다. 즉 manifests 모드만으로는 오퍼레이터가 만드는 워크로드를 볼 수 없습니다.
- cluster 모드에서만 나오는 네임스페이스 레이블 finding(`KBT-NS-PSS-UNLABELED` 6건): 차트가 Namespace 객체를 만들지 않으므로(`--create-namespace`) 렌더링 결과에는 없습니다.

**실데이터에서 찾아 고친 문제**: kind(kubeadm)가 만드는 `kubeadm:cluster-admins` ClusterRoleBinding을 cluster-admin 바인딩(high)으로 보고했습니다. 배포판 기본 객체이므로 `system:`과 같이 기본으로 건너뛰게 했습니다. 탐침 직후 네임스페이스가 아직 Terminating인데 `cleaned_up: true`라고 적던 것도, 실제로 사라질 때까지 기다리도록 고쳤습니다.

## 5. 다른 도구와의 비교

`scripts/realworld/mapping.yaml`의 범주로 세 도구의 결과를 같은 단위(워크로드, 네임스페이스, 역할, 바인딩)에 맞춰 비교했습니다. 범위는 차트의 네임스페이스 4개와 차트가 만든 클러스터 범위 객체입니다. 정답이 없는 **도구 간 일치도**이며, 아래 원인은 객체를 직접 열어 확인한 것입니다.

### 5.1 manifests 모드 (Polaris는 기본 설정 / 기본 예외 끔)

| 범주 | 단위 | kbt | Polaris 기본 | Polaris 예외 끔 | 둘 다(예외 끔) | Kubescape | kbt∩Kubescape |
|---|---|---|---|---|---|---|---|
| host 네임스페이스 | 워크로드 | 1 | 1 | 1 | 1 | 1 | 1 |
| hostPath | 워크로드 | 1 | 1 | 1 | 1 | 1 | 1 |
| hostPort | 워크로드 | 1 | 0 | 0 | 0 | 0 | 0 |
| root 실행 가능 | 워크로드 | 0 | 0 | 0 | 0 | 12 | 0 |
| 쓰기 가능 루트 FS | 워크로드 | 1 | 1 | 1 | 1 | 1 | 1 |
| 메모리 limit 없음 | 워크로드 | 22 | 18 | 22 | 22 | 22 | 22 |
| request 없음 | 워크로드 | 21 | 17 | 21 | 21 | 21 | 21 |
| SA 토큰 자동 마운트 | 워크로드 | 19 | 14 | 19 | 19 | 19 | 19 |
| NetworkPolicy 없음 | 네임스페이스 | 4 | 3 | 4 | 4 | 4 | 4 |
| Secrets 읽기 | 역할 | 19 | — | — | — | 22 | 19 |
| 와일드카드 | 역할 | 2 | — | — | — | 1 | 1 |
| exec/attach | 역할 | 2 | 3 | 3 | 2 | 1 | 1 |
| escalate·bind·impersonate | 역할 | 1 | — | — | — | 1 | 1 |
| nodes/proxy | 역할 | 2 | — | — | — | 2 | 2 |
| 토큰 생성 | 역할 | 1 | — | — | — | 1 | 1 |
| cluster-admin·`*/*/*` 바인딩 | 바인딩 | 1 | 2 | 2 | 1 | 1 | 1 |

privileged, privilege escalation, capabilities, seccomp, latest 태그는 세 도구 모두 0건이었습니다(차트들이 이미 지킴). "—"는 그 도구에 해당 검사가 없다는 뜻입니다.

### 5.2 cluster 모드

| 범주 | kbt | Polaris 기본 | Polaris 예외 끔 | Kubescape | kbt∩Kubescape |
|---|---|---|---|---|---|
| 메모리 limit 없음 | 17 | 12 | 15 | 17 | 17 |
| request 없음 | 16 | 11 | 14 | 16 | 16 |
| SA 토큰 자동 마운트 | 13 | 8 | 12 | 13 | 13 |
| NetworkPolicy 없음(네임스페이스) | 4 | 2 | 4 | 4 | 4 |
| Secrets 읽기(역할) | 18 | — | — | 20 | 18 |
| root 실행 가능 | 0 | 0 | 0 | 10 | 0 |
| cluster-admin·`*/*/*` 바인딩 | 1 | 3 | 3 | 1 | 1 |

나머지 범주는 manifests 모드와 같습니다(전체 표는 `compare.md`로 다시 만들 수 있습니다).

### 5.3 차이의 원인

| 차이 | 원인(확인 방법) | 판단 |
|---|---|---|
| Polaris가 cert-manager·ingress-nginx 컨트롤러의 limit·request·SA 토큰·NetworkPolicy를 덜 보고 | Polaris 기본 설정의 **예외 목록**. `--disallow-config-exemptions`로 다시 돌리면 manifests 모드에서 이 범주들이 kbt와 22/22, 21/21, 19/19, 4/4 일치 | 규칙 차이 아님 |
| cluster 모드에서 예외를 꺼도 Polaris가 1–2건 적음 | Prometheus·Alertmanager CR이 소유한 StatefulSet 2개를 Polaris가 보지 않음. 이전 실행에서는 클러스터에 남은 완료된 hook Job(`argo-cd-argocd-redis-secret-init`)을 Polaris·Kubescape 모두 보지 않았음. kbt는 남아 있는 Job을 그대로 보고, 소유자가 kbt가 아는 컨트롤러(Deployment 등)가 아니면 그 객체를 직접 봄 | 범위 차이 |
| kbt만 hostPort 보고(node-exporter) | 매니페스트에는 hostPort가 없고 `hostNetwork: true` + containerPort 9100. API 서버가 Pod 기본값 처리에서 hostPort를 채우고 PSA는 그 Pod로 판정함(연구 벤치마크에서 PSA와 대조해 확인, README "PSA 차등 대조") | kbt가 PSA와 같은 판정 |
| Kubescape만 "root 실행 가능" 10–12건 | argo-cd·cert-manager 컨테이너는 `runAsNonRoot: true`인데 `runAsGroup`이 없음. Kubescape C-0013의 수정 경로가 `securityContext.runAsGroup`을 요구 | PSS(restricted)보다 엄격한 기준 |
| Kubescape만 Secrets 읽기 3건 | `argo-cd-argocd-redis-secret-init`, `cert-manager-webhook:dynamic-serving`, `kube-prometheus-stack-admission` Role은 `resourceNames`로 특정 Secret만 허용. kbt는 이것을 권장 수정 형태로 보고 finding을 내지 않음 | 설계 차이(kbt 문서화) |
| kbt만 와일드카드·exec(argo-cd-argocd-server) | `verbs: [delete, get, patch]`, `resources: ["*"]`. Kubescape C-0187은 이 형태를 와일드카드로 보지 않음. `*` 리소스에 대한 get은 Secrets·pods/exec(get) 등을 포함하므로 kbt는 와일드카드로 보고 함축을 적음 | 설계 차이 |
| Polaris만 exec와 "cluster-admin 상당" (`Role/argocd/argo-cd-argocd-repo-server`와 그 RoleBinding) | 이 Role은 `rules: null`(권한 없음). Polaris가 빈 규칙을 와일드카드·exec 허용으로 판정. 검증용으로 만든 `RoleBinding/monitoring/kbt-ns-reader`(ClusterRole `view` 참조)도 같은 이유로 보고됨 | Polaris 오탐으로 판단 |
| (검토 반영 전) Polaris·Kubescape만 cluster-admin 상당 바인딩(`argo-cd-argocd-application-controller`) | 참조 역할이 `cluster-admin`이 아니라 `*/*/*` ClusterRole. kbt는 역할의 `KBT-RBAC-WILDCARD`로만 보고했음 → 독립 검토(M-1) 반영으로 `*/*/*` 역할 바인딩도 `KBT-RBAC-CLUSTER-ADMIN-BINDING`으로 보고, 이제 세 도구가 일치 | 고침 |
| (수정 전) kbt만 NetworkPolicy 누락을 argocd에서 놓침 | argo-cd 차트는 일부 컴포넌트만 고르는 NetworkPolicy를 넣음. kbt가 "네임스페이스에 정책이 있는가"만 봐서 놓쳤음 → 워크로드별 선택 규칙 `KBT-NETPOL-POD-UNSELECTED` 추가 후 4/4 일치 | 실데이터로 찾아 고침 |

### 5.4 kube-bench

kube-bench v0.17.0을 공식 Job으로 kind 노드에서 돌렸습니다(PASS 63, FAIL 12, WARN 56). 섹션 1·2·4(컨트롤 플레인·etcd·워커 노드 설정)는 kbt가 다루지 않는 노드 파일·플래그 점검입니다. kbt와 주제가 겹치는 섹션 5(정책: RBAC, Pod Security, NetworkPolicy, Secrets 등) 34개는 **모두 WARN(수동 점검)**이라 자동 판정이 없습니다. 따라서 kube-bench와는 finding 단위로 비교할 공통 항목이 없고, 두 도구는 겹치지 않는 영역을 맡습니다. CIS 조항 제목은 라이선스 때문에 옮기지 않았습니다(DESIGN §3.3).

처음 실행에서 kube-bench Job이 파드를 하나도 만들지 못했습니다. 같은 실행에서 적용한 최소 권한 예시가 `kbt-system`에 `enforce=restricted`를 붙였고, hostPID·hostPath를 쓰는 kube-bench 파드를 PSA가 거부했기 때문입니다. kube-bench는 레이블 없는 전용 네임스페이스로 옮겼습니다.

## 6. 처리량과 큰 클러스터

### 6.1 manifests 모드 처리량 (`kbt scan manifests <파일> --format json`, 3회)

| 입력 | 크기 | 조용한 호스트(개발 사본) | 새 clone 검증 때 | 큰 kind 클러스터가 떠 있을 때 | 최대 RSS |
|---|---|---|---|---|---|
| 차트 4종 렌더링 | 8.5 MB, 262 문서 | 0.45–0.48초(약 18 MB/s) | 0.47–0.50초, 0.93–1.19초 | 1.37–1.48초 | 약 105 MB |
| 위를 20번 이어 붙임 | 170 MB, 5,240 문서 | 12.3초(13.8 MB/s) | 20–25초, 34–38초 | 54–63초 | 0.65–1.2 GB |
| 작은 Deployment 20,000개 | 8 MB, 21,800 문서 | 3.5초(약 6,200 문서/s) | 4.5–6.1초, 6.9–10.9초 | 15–16초 | 약 0.9 GB |

시간 대부분은 YAML 파싱입니다(분석은 2만 워크로드에서도 0.5–3초). 호스트 부하에 따라 3–5배까지 달라졌습니다. 메모리는 입력 크기에 비례하므로 수백 MB 입력은 나눠 넣는 것이 좋습니다.

### 6.2 cluster 모드 (kind, 차트 4종 + 합성 객체)

합성 객체는 네임스페이스마다 ServiceAccount·Role·RoleBinding, 절반에 NetworkPolicy, Deployment(replicas 0, 10개 중 1개 privileged)이며, deployment 컨트롤러가 ReplicaSet을 모두 만든 뒤에 측정했습니다.

| 규모 | 객체 수(조회) | `--chunk-size 500`(기본) | `--chunk-size 100` | 최대 RSS | Polaris(같은 클러스터) |
|---|---|---|---|---|---|
| 100 ns × Deployment 20 | 4,928 | 1.05–1.30초(이전 clone), 1.42–1.53초(검토 반영 후 clone) | 2.9–4.6초 | 약 160 MB | 6.8–13.7초 |
| 400 ns × Deployment 25 | 22,578 | 14.4–15.1초(조회 6–9초, 분석 1–2초) | 29.8–32.4초 | 0.6–0.67 GB | 102초 |

**이 시간은 호스트 부하에 따라 달라집니다.** 독립 검토에서 같은 4,928객체 측정이 1.9–2.1초(chunk 500)로 나왔고, 원인은 그 시점의 호스트 부하로 보지만 확인하지는 않았습니다. kbt는 리소스 종류마다 `kubectl get -o json`을 4개씩 병렬로 부르고 페이지 크기는 `--chunk-size`입니다. 2만 객체에서는 시간의 절반 이상이 조회(kubectl의 JSON 직렬화·전송)이고, 나머지는 JSON 파싱·분석·보고서 쓰기입니다. 원격 클러스터에서는 네트워크 지연이 더해지며, 이 수치는 로컬 kind 기준입니다.

## 7. 정리

- 쓴 kind 클러스터 `kbt-rw`는 각 실행 끝에 지웠습니다(`run.py down`). 탐침 네임스페이스는 남지 않았습니다.
- 컨테이너 이미지 빌드 확인(`docker build`, 이미지 안에서 `kbt scan manifests -`, `kubectl version --client` v1.37.3, uid 65532) 뒤 이미지를 지웠습니다.
