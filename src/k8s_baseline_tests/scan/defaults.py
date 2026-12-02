"""Names of the RBAC objects a fresh cluster ships with (Kubernetes v1.37 via kubeadm/kind).

Captured from a kind v0.33.0 cluster (kindest/node v1.37.0) on 2026-12-02: every ClusterRole and
ClusterRoleBinding labelled kubernetes.io/bootstrapping=rbac-defaults (created by the API server),
plus the kubeadm:* objects and system:coredns that kubeadm adds. kind-only objects (kindnet,
local-path-provisioner) are not included.

 skips these by default. It does not trust a name prefix or the bootstrapping label,
because anyone who can create RBAC objects can choose both (IMPL-REVIEW v0.3 M-1). Other
Kubernetes versions may ship a few names that are missing here; those are then scanned like any
other object, which can add findings but never hides one.
"""

DEFAULT_CLUSTERROLES = frozenset({
    'admin', 'cluster-admin', 'edit', 'kubeadm:get-nodes', 'system:aggregate-to-admin',
    'system:aggregate-to-edit', 'system:aggregate-to-view', 'system:auth-delegator', 'system:basic-user',
    'system:certificates.k8s.io:certificatesigningrequests:nodeclient',
    'system:certificates.k8s.io:certificatesigningrequests:selfnodeclient',
    'system:certificates.k8s.io:kube-apiserver-client-approver',
    'system:certificates.k8s.io:kube-apiserver-client-kubelet-approver',
    'system:certificates.k8s.io:kubelet-serving-approver',
    'system:certificates.k8s.io:legacy-unknown-approver', 'system:cluster-trust-bundle-discovery',
    'system:controller:attachdetach-controller', 'system:controller:certificate-controller',
    'system:controller:clusterrole-aggregation-controller', 'system:controller:cronjob-controller',
    'system:controller:daemon-set-controller', 'system:controller:deployment-controller',
    'system:controller:device-taint-eviction-controller', 'system:controller:disruption-controller',
    'system:controller:endpoint-controller', 'system:controller:endpointslice-controller',
    'system:controller:endpointslicemirroring-controller', 'system:controller:ephemeral-volume-controller',
    'system:controller:expand-controller', 'system:controller:generic-garbage-collector',
    'system:controller:horizontal-pod-autoscaler', 'system:controller:job-controller',
    'system:controller:kube-apiserver-serving-clustertrustbundle-publisher',
    'system:controller:legacy-service-account-token-cleaner', 'system:controller:namespace-controller',
    'system:controller:node-controller', 'system:controller:persistent-volume-binder',
    'system:controller:pod-garbage-collector', 'system:controller:podcertificaterequestcleaner',
    'system:controller:pv-protection-controller', 'system:controller:pvc-protection-controller',
    'system:controller:replicaset-controller', 'system:controller:replication-controller',
    'system:controller:resource-claim-controller', 'system:controller:resourcequota-controller',
    'system:controller:root-ca-cert-publisher', 'system:controller:route-controller',
    'system:controller:selinux-warning-controller', 'system:controller:service-account-controller',
    'system:controller:service-cidrs-controller', 'system:controller:service-controller',
    'system:controller:statefulset-controller', 'system:controller:storage-version-migrator-controller',
    'system:controller:ttl-after-finished-controller', 'system:controller:ttl-controller',
    'system:controller:validatingadmissionpolicy-status-controller',
    'system:controller:volumeattributesclass-protection-controller', 'system:coredns', 'system:discovery',
    'system:heapster', 'system:kube-aggregator', 'system:kube-controller-manager', 'system:kube-dns',
    'system:kube-scheduler', 'system:kubelet-api-admin', 'system:monitoring', 'system:node',
    'system:node-bootstrapper', 'system:node-problem-detector', 'system:node-proxier',
    'system:persistent-volume-provisioner', 'system:public-info-viewer',
    'system:service-account-issuer-discovery', 'system:volume-scheduler', 'view',
})

DEFAULT_CLUSTERROLEBINDINGS = frozenset({
    'cluster-admin', 'kubeadm:apiserver-kubelet-client', 'kubeadm:cluster-admins', 'kubeadm:get-nodes',
    'kubeadm:kubelet-bootstrap', 'kubeadm:node-autoapprove-bootstrap',
    'kubeadm:node-autoapprove-certificate-rotation', 'kubeadm:node-proxier', 'system:basic-user',
    'system:cluster-trust-bundle-discovery', 'system:controller:attachdetach-controller',
    'system:controller:certificate-controller', 'system:controller:clusterrole-aggregation-controller',
    'system:controller:cronjob-controller', 'system:controller:daemon-set-controller',
    'system:controller:deployment-controller', 'system:controller:device-taint-eviction-controller',
    'system:controller:disruption-controller', 'system:controller:endpoint-controller',
    'system:controller:endpointslice-controller', 'system:controller:endpointslicemirroring-controller',
    'system:controller:ephemeral-volume-controller', 'system:controller:expand-controller',
    'system:controller:generic-garbage-collector', 'system:controller:horizontal-pod-autoscaler',
    'system:controller:job-controller',
    'system:controller:kube-apiserver-serving-clustertrustbundle-publisher',
    'system:controller:legacy-service-account-token-cleaner', 'system:controller:namespace-controller',
    'system:controller:node-controller', 'system:controller:persistent-volume-binder',
    'system:controller:pod-garbage-collector', 'system:controller:podcertificaterequestcleaner',
    'system:controller:pv-protection-controller', 'system:controller:pvc-protection-controller',
    'system:controller:replicaset-controller', 'system:controller:replication-controller',
    'system:controller:resource-claim-controller', 'system:controller:resourcequota-controller',
    'system:controller:root-ca-cert-publisher', 'system:controller:route-controller',
    'system:controller:selinux-warning-controller', 'system:controller:service-account-controller',
    'system:controller:service-cidrs-controller', 'system:controller:service-controller',
    'system:controller:statefulset-controller', 'system:controller:storage-version-migrator-controller',
    'system:controller:ttl-after-finished-controller', 'system:controller:ttl-controller',
    'system:controller:validatingadmissionpolicy-status-controller',
    'system:controller:volumeattributesclass-protection-controller', 'system:coredns', 'system:discovery',
    'system:kube-controller-manager', 'system:kube-dns', 'system:kube-scheduler', 'system:monitoring',
    'system:node', 'system:node-proxier', 'system:public-info-viewer',
    'system:service-account-issuer-discovery', 'system:volume-scheduler',
})

# Subjects that the defaults above bind and that are not ordinary identities.
SYSTEM_GROUPS = frozenset({"system:masters", "system:nodes", "system:bootstrappers", "system:monitoring",
                           "kubeadm:cluster-admins"})
