"""Rule catalog of `kbt scan`: ID, severity, why it matters and how to fix it.

The PSS rules reuse the reference evaluator (k8s_baseline_tests.pss), the
same code the benchmark checks against PSA on kind (DESIGN §5, §16). The
other rules are written here from the Kubernetes documentation linked in
each rule; DESIGN §17 lists what is deliberately left out.
"""

from __future__ import annotations

from dataclasses import dataclass

PSS_DOC = "https://kubernetes.io/docs/concepts/security/pod-security-standards/"
RBAC_GOOD = "https://kubernetes.io/docs/concepts/security/rbac-good-practices/"
SA_DOC = "https://kubernetes.io/docs/tasks/configure-pod-container/configure-service-account/"
NP_DOC = "https://kubernetes.io/docs/concepts/services-networking/network-policies/"
PSA_DOC = "https://kubernetes.io/docs/concepts/security/pod-security-admission/"
IMG_DOC = "https://kubernetes.io/docs/concepts/containers/images/"
RES_DOC = "https://kubernetes.io/docs/concepts/configuration/manage-resources-containers/"
SC_DOC = "https://kubernetes.io/docs/tasks/configure-pod-container/security-context/"


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: str
    category: str
    rationale: str
    remediation: str
    references: tuple[str, ...]
    pss_control: str | None = None   # PSA check ID for PSS rules
    pss_level: str | None = None     # baseline | restricted
    mode: str = "both"               # both | cluster | probe


def _pss(rid: str, control: str, level: str, severity: str, title: str, rationale: str, fix: str) -> Rule:
    return Rule(rid, title, severity, f"pss-{level}", rationale, fix, (PSS_DOC, SC_DOC),
                pss_control=control, pss_level=level)


RULES: tuple[Rule, ...] = (
    # ------------------------------------------------------------ PSS baseline
    _pss("KBT-PSS-PRIVILEGED", "privileged", "baseline", "critical", "Privileged container",
         "A privileged container gets every capability and access to all host devices; escaping to the node "
         "is trivial.",
         "Remove securityContext.privileged or set it to false. Grant only the specific capability the "
         "container needs."),
    _pss("KBT-PSS-HOST-PROCESS", "windowsHostProcess", "baseline", "critical", "Windows HostProcess container",
         "HostProcess containers run directly on the Windows host with host-level access.",
         "Remove securityContext.windowsOptions.hostProcess or set it to false."),
    _pss("KBT-PSS-HOST-NAMESPACES", "hostNamespaces", "baseline", "high", "Host namespaces shared",
         "hostNetwork, hostPID or hostIPC let the pod see and reach host processes, interfaces and IPC; "
         "with hostNetwork it also bypasses NetworkPolicy.",
         "Remove hostNetwork, hostPID and hostIPC (or set them to false). Node agents that truly need them "
         "belong in a namespace with an explicit exception."),
    _pss("KBT-PSS-CAPABILITIES-BASELINE", "capabilities_baseline", "baseline", "high",
         "Capability outside the baseline set added",
         "Capabilities such as SYS_ADMIN, NET_ADMIN or SYS_PTRACE give the container kernel-level powers "
         "that make breaking out of the container much easier.",
         "Remove the capability from securityContext.capabilities.add; keep only the baseline set "
         "(AUDIT_WRITE, CHOWN, DAC_OVERRIDE, FOWNER, FSETID, KILL, MKNOD, NET_BIND_SERVICE, SETFCAP, SETGID, "
         "SETPCAP, SETUID, SYS_CHROOT)."),
    _pss("KBT-PSS-HOSTPATH", "hostPathVolumes", "baseline", "high", "hostPath volume",
         "A hostPath volume exposes the node filesystem; write access to paths such as /var/run or /etc "
         "is a direct route to the node.",
         "Use emptyDir, a ConfigMap/Secret, or a PersistentVolumeClaim instead. If a node agent needs host "
         "files, mount read-only and allow it by exception."),
    _pss("KBT-PSS-HOST-PORTS", "hostPorts", "baseline", "medium", "hostPort used",
         "hostPort binds a port on the node's interfaces, bypassing Services and widening exposure. Note: "
         "with hostNetwork the API server copies containerPort into hostPort.",
         "Remove hostPort and expose the container through a Service."),
    _pss("KBT-PSS-HOST-PROBES", "hostProbesAndHostLifecycle", "baseline", "medium",
         "Probe or lifecycle hook targets another host",
         "Setting host on an httpGet/tcpSocket probe or hook makes the kubelet connect to an arbitrary "
         "address from the node (SSRF from the node's network position).",
         "Remove the host field so the probe targets the pod itself."),
    _pss("KBT-PSS-APPARMOR", "appArmorProfile", "baseline", "medium", "AppArmor disabled or overridden",
         "An Unconfined AppArmor profile removes a mandatory access control layer.",
         "Remove the override or use RuntimeDefault/Localhost (securityContext.appArmorProfile.type)."),
    _pss("KBT-PSS-SELINUX", "seLinuxOptions", "baseline", "medium", "Custom SELinux user, role or type",
         "Setting a custom SELinux type, user or role can give the container a less confined domain.",
         "Remove seLinuxOptions.user/role and use only the container_* types allowed by PSS."),
    _pss("KBT-PSS-PROC-MOUNT", "procMount", "baseline", "medium", "Unmasked /proc mount",
         "procMount: Unmasked exposes /proc paths that are normally masked from containers.",
         "Remove procMount or set it to Default (allowed for user-namespace pods with hostUsers: false)."),
    _pss("KBT-PSS-SECCOMP-BASELINE", "seccompProfile_baseline", "baseline", "medium",
         "Seccomp explicitly Unconfined",
         "Seccomp Unconfined removes the syscall filter that blocks many kernel attack paths.",
         "Set securityContext.seccompProfile.type to RuntimeDefault (pod level covers all containers)."),
    _pss("KBT-PSS-SYSCTLS", "sysctls", "baseline", "medium", "Unsafe sysctl",
         "Sysctls outside the safe set can affect the whole node or other pods.",
         "Remove the sysctl from securityContext.sysctls or keep to the safe set listed in the PSS page."),
    # ------------------------------------------------------------ PSS restricted
    _pss("KBT-PSS-VOLUME-TYPES", "restrictedVolumes", "restricted", "medium", "Volume type not allowed by restricted",
         "Restricted allows only configMap, csi, downwardAPI, emptyDir, ephemeral, image, "
         "persistentVolumeClaim, projected and secret volumes; other types reach node or network storage directly.",
         "Use a PersistentVolumeClaim (or another allowed type) instead of the inline volume source."),
    _pss("KBT-PSS-PRIVILEGE-ESCALATION", "allowPrivilegeEscalation", "restricted", "medium",
         "Privilege escalation not disabled",
         "Without allowPrivilegeEscalation: false a process can gain more privileges than its parent "
         "(setuid binaries, file capabilities).",
         "Set securityContext.allowPrivilegeEscalation: false on every container."),
    _pss("KBT-PSS-RUN-AS-NON-ROOT", "runAsNonRoot", "restricted", "medium", "May run as root",
         "If runAsNonRoot is not true the container may run as UID 0, so any escape lands as root.",
         "Set securityContext.runAsNonRoot: true (pod level) and run the image as a non-zero UID."),
    _pss("KBT-PSS-RUN-AS-USER", "runAsUser", "restricted", "medium", "Runs as UID 0",
         "runAsUser: 0 explicitly runs the container as root.",
         "Set runAsUser to a non-zero UID or remove it and use an image with a non-root USER."),
    _pss("KBT-PSS-SECCOMP-RESTRICTED", "seccompProfile_restricted", "restricted", "low", "Seccomp profile not set",
         "Restricted requires an explicit RuntimeDefault or Localhost seccomp profile; without it the "
         "container may run unfiltered depending on the node's defaults.",
         "Set securityContext.seccompProfile.type: RuntimeDefault at pod level."),
    _pss("KBT-PSS-CAPABILITIES-RESTRICTED", "capabilities_restricted", "restricted", "low",
         "Capabilities not dropped",
         "Restricted requires dropping ALL capabilities and adding back at most NET_BIND_SERVICE.",
         'Set securityContext.capabilities.drop: ["ALL"] and add back only NET_BIND_SERVICE if needed.'),
    _pss("KBT-PSS-PROC-MOUNT-RESTRICTED", "procMount_restricted", "restricted", "medium",
         "Unmasked /proc mount (restricted)",
         "Restricted does not allow an unmasked /proc even for user-namespace pods.",
         "Remove procMount or set it to Default."),
    # ------------------------------------------------------------ namespaces / PSA
    Rule("KBT-NS-PSS-UNLABELED", "Namespace has no Pod Security enforce label", "medium", "namespace",
         "Without pod-security.kubernetes.io/enforce the namespace gets the cluster-wide default, which is "
         "privileged unless the API server sets an AdmissionConfiguration. kbt cannot read that file.",
         "Label the namespace, e.g. `kubectl label ns <ns> pod-security.kubernetes.io/enforce=baseline "
         "pod-security.kubernetes.io/warn=restricted`.",
         (PSA_DOC,)),
    Rule("KBT-NS-PSS-PRIVILEGED", "Namespace enforces the privileged Pod Security level", "low", "namespace",
         "enforce=privileged turns Pod Security admission off for the namespace; any pod spec is admitted.",
         "Use baseline or restricted. Keep privileged only for namespaces whose workloads need it, and "
         "record the reason in the exceptions file.",
         (PSA_DOC,)),
    Rule("KBT-NETPOL-MISSING", "Namespace with workloads has no NetworkPolicy", "medium", "network",
         "Pods are non-isolated until a NetworkPolicy selects them: every pod in the cluster can reach them, "
         "and they can reach everything.",
         "Add a default-deny policy (podSelector: {} with policyTypes [Ingress, Egress]) and allow only the "
         "needed flows. Check that your CNI enforces NetworkPolicy (`kbt scan cluster --probe`).",
         (NP_DOC,)),
    Rule("KBT-NETPOL-POD-UNSELECTED", "Workload not selected by any ingress NetworkPolicy", "medium", "network",
         "The namespace has NetworkPolicies, but none selects this workload's pods for Ingress, so the pods "
         "still accept connections from every pod in the cluster.",
         "Add a namespace-wide default deny (podSelector: {}, policyTypes: [Ingress]) or extend a policy's "
         "podSelector to these pods.",
         (NP_DOC,)),
    # ------------------------------------------------------------ service accounts
    Rule("KBT-SA-TOKEN-AUTOMOUNT", "Service account token mounted automatically", "low", "service-account",
         "A mounted token lets anyone who compromises the container call the API server with the service "
         "account's permissions. Most application pods never call the API.",
         "Set automountServiceAccountToken: false on the pod spec (or the ServiceAccount) unless the pod "
         "talks to the API server.",
         (SA_DOC, RBAC_GOOD)),
    # ------------------------------------------------------------ RBAC
    Rule("KBT-RBAC-WILDCARD", "RBAC rule uses wildcards", "high", "rbac",
         "A '*' in verbs or resources grants every current and future permission in that scope, including "
         "ones added by CRDs later.",
         "List the exact verbs and resources the subject needs.",
         (RBAC_GOOD,)),
    Rule("KBT-RBAC-ESCALATE-BIND", "RBAC allows escalate or bind", "high", "rbac",
         "escalate and bind on roles let the subject grant itself (or others) permissions it does not hold.",
         "Remove escalate/bind; grant role management only to cluster administrators.",
         (RBAC_GOOD, "https://kubernetes.io/docs/reference/access-authn-authz/rbac/#privilege-escalation-prevention-and-bootstrapping")),
    Rule("KBT-RBAC-IMPERSONATE", "RBAC allows impersonation", "high", "rbac",
         "impersonate on users, groups or service accounts lets the subject act as any of them.",
         "Remove impersonate, or restrict it with resourceNames to specific identities.",
         (RBAC_GOOD,)),
    Rule("KBT-RBAC-SECRETS", "RBAC allows reading Secrets", "high", "rbac",
         "get, list or watch on secrets returns secret values (list and watch return all of them, "
         "resourceNames cannot narrow list).",
         "Grant get on specific secrets with resourceNames, or mount the secret into the pod instead.",
         (RBAC_GOOD,)),
    Rule("KBT-RBAC-NODE-PROXY", "RBAC allows nodes/proxy", "high", "rbac",
         "nodes/proxy reaches the kubelet API, which can run commands in any pod on the node and bypasses "
         "audit logging and admission.",
         "Remove nodes/proxy; use the metrics or logs APIs that the tool actually needs.",
         (RBAC_GOOD,)),
    Rule("KBT-RBAC-POD-EXEC", "RBAC allows exec or attach into pods", "medium", "rbac",
         "create on pods/exec or pods/attach runs commands in running containers and reads their secrets.",
         "Grant exec only to people who debug workloads, preferably time-limited.",
         (RBAC_GOOD,)),
    Rule("KBT-RBAC-TOKEN-CREATE", "RBAC allows creating service account tokens", "medium", "rbac",
         "create on serviceaccounts/token mints tokens for any service account in scope.",
         "Restrict with resourceNames or remove.",
         (RBAC_GOOD,)),
    Rule("KBT-RBAC-ANONYMOUS-BINDING", "Role bound to anonymous users, all users or all service accounts",
         "critical", "rbac",
         "Binding to system:anonymous or system:unauthenticated grants the role to everyone who can reach the "
         "API server (critical); system:authenticated to everyone with any credential and system:serviceaccounts "
         "to every pod's token in the cluster (high).",
         "Bind the role to specific users, groups or service accounts.",
         (RBAC_GOOD,)),
    Rule("KBT-RBAC-CLUSTER-ADMIN-BINDING", "cluster-admin (or a */*/* role) bound to a non-system subject", "high",
         "rbac",
         "cluster-admin, or any role granting every verb on every resource, is full control over the cluster. "
         "Every extra subject bound to it is a full compromise if its credentials leak; a group of service "
         "accounts (system:serviceaccounts[:<ns>]) makes every pod in scope a cluster admin (critical).",
         "Bind a narrower role. Keep cluster-admin to a break-glass group.",
         (RBAC_GOOD,)),
    # ------------------------------------------------------------ images / resources / hardening
    Rule("KBT-IMG-LATEST", "Image uses latest or no tag", "medium", "supply-chain",
         "latest (or no tag) changes under you: what runs is not what was reviewed, and rollbacks are not "
         "reproducible.",
         "Use an explicit version tag, ideally with a digest (image:tag@sha256:...).",
         (IMG_DOC,)),
    Rule("KBT-IMG-NO-DIGEST", "Image not pinned by digest", "low", "supply-chain",
         "Tags are mutable; a registry or tag compromise changes the image without changing the manifest.",
         "Append the digest: image:tag@sha256:<digest>.",
         (IMG_DOC,)),
    Rule("KBT-RES-MEMORY-LIMIT", "Container without a memory limit", "medium", "resources",
         "Without a memory limit one container can exhaust node memory and get other pods evicted "
         "(denial of service). A LimitRange default in the namespace counts as a limit.",
         "Set resources.limits.memory (or a namespace LimitRange default). kbt does not ask for CPU limits.",
         (RES_DOC,)),
    Rule("KBT-RES-REQUESTS", "Container without CPU or memory requests", "low", "resources",
         "Without requests the scheduler cannot place the pod sensibly and it is evicted first under pressure.",
         "Set resources.requests.cpu and resources.requests.memory (or a LimitRange defaultRequest).",
         (RES_DOC,)),
    Rule("KBT-POD-READONLY-ROOTFS", "Root filesystem is writable", "low", "hardening",
         "A writable root filesystem lets an attacker drop tools or modify binaries inside the container.",
         "Set securityContext.readOnlyRootFilesystem: true and mount emptyDir where the app needs to write.",
         (SC_DOC,)),
    # ------------------------------------------------------------ runtime probe (cluster --probe)
    Rule("KBT-PROBE-PSA-NOT-ENFORCED", "Pod Security admission did not reject a privileged pod", "critical",
         "probe",
         "In a namespace labelled enforce=restricted the API server admitted a privileged pod: Pod Security "
         "admission is disabled or overridden, so every PSS label in the cluster is decorative.",
         "Enable the PodSecurity admission plugin (default since v1.25) and check admission webhooks that "
         "mutate or bypass it.",
         (PSA_DOC,), mode="probe"),
    Rule("KBT-PROBE-PSA-DEFAULT-PRIVILEGED", "Unlabelled namespaces admit privileged pods", "medium", "probe",
         "A privileged pod was admitted in a namespace with no Pod Security labels, so the cluster-wide "
         "default level is privileged.",
         "Set cluster-wide defaults with an AdmissionConfiguration (PodSecurity defaults.enforce: baseline) "
         "or label every namespace.",
         (PSA_DOC,), mode="probe"),
    Rule("KBT-PROBE-NETPOL-NOT-ENFORCED", "CNI does not enforce NetworkPolicy", "high", "probe",
         "A connection still succeeded after a deny-all ingress NetworkPolicy selected the server pod: the "
         "network plugin ignores NetworkPolicy, so policies in this cluster have no effect.",
         "Use a CNI that implements NetworkPolicy (e.g. Calico, Cilium, or kindnet with network policies).",
         (NP_DOC,), mode="probe"),
)

BY_ID = {r.id: r for r in RULES}
PSS_BY_CONTROL = {r.pss_control: r for r in RULES if r.pss_control}
# Restricted variants that repeat what the baseline control already reported.
PSS_OVERLAP = {"procMount_restricted": "procMount", "seccompProfile_restricted": "seccompProfile_baseline",
               "capabilities_restricted": "capabilities_baseline"}
CATEGORIES = tuple(dict.fromkeys(r.category for r in RULES))
