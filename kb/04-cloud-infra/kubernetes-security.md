# Kubernetes Security

## What
Kubernetes security is the protection of a cluster's API, nodes, workloads and network so that one compromised pod does not become control of the cluster or the cloud account. This file goes deeper than the overview in `kb/04-cloud-infra/containers-kubernetes-iac.md`, which also covers images, the Docker runtime and infrastructure as code.

## Why it matters
- The API server is the single control point: whoever can create a pod or read secrets in the right namespace often owns much more than that namespace.
- Defaults favor ease of use. Pods can talk to all other pods, secrets are only base64-encoded in etcd unless you turn on encryption, and pod security is not enforced until you label namespaces.
- Clusters hold cloud credentials, so cluster compromise tends to become cloud compromise.

## Attacks
*How attackers abuse clusters, for authorized testing only. Each item lists the defense. K-numbers refer to the OWASP Kubernetes Top 10 (2025).*

| Attack | How it works | Defense |
|--------|--------------|---------|
| Insecure workload settings (K01) | Privileged pod, host namespaces or `hostPath` lead to the node | Pod Security `restricted`, user namespaces |
| RBAC escalation (K02) | See the list below | Least-privilege roles, review of risky verbs |
| Secret theft (K03) | `list secrets`, etcd or backup access, environment dumps | Encryption at rest, external secret store, narrow access |
| Missing policy (K04) | Anything that parses is admitted | Admission policy, namespace labels |
| Flat network (K05) | A web pod reaches the database, the kubelet or the metadata service | Default-deny network policies |
| Exposed components (K06) | Public API server, dashboard, kubelet or etcd | Private endpoints, no anonymous access |
| Vulnerable components (K07) | An old controller, CNI or ingress has a known flaw | Upgrade plan, inventory of add-ons |
| Cluster to cloud movement (K08) | A pod uses the node's or an over-broad workload identity | Per-workload identity, block metadata access |
| Weak authentication (K09) | Long-lived tokens, shared admin kubeconfig | OIDC single sign-on, short-lived tokens |
| No useful logs (K10) | Exec sessions and role changes go unseen | Audit policy, runtime detection |

**RBAC permissions that amount to escalation**: `list` or `watch` on secrets; creating pods or other workloads (they can mount any secret and use any service account in the namespace); creating PersistentVolumes with `hostPath`; `nodes/proxy`; the verbs `escalate`, `bind` and `impersonate`; approving certificate signing requests; creating service account tokens; editing admission webhooks; and changing namespace labels, which can switch off pod security.

## Defenses
### 1. Lock the control plane
- Private API endpoint or an allowlist of source addresses; no anonymous access except health checks, which can be limited to named paths.
- Human access through your identity provider with MFA. Keep the `system:masters` certificate offline for emergencies, since RBAC cannot restrict it.
- Encrypt secrets in etcd with a KMS provider; restrict and encrypt etcd backups.
- Stay on a supported minor version, and upgrade add-ons with the cluster.

### 2. Enforce pod security
```yaml
apiVersion: v1
kind: Namespace
metadata:
  name: shop
  labels:
    pod-security.kubernetes.io/enforce: restricted
    pod-security.kubernetes.io/warn: restricted
```
Begin with `warn` and `audit`, fix the workloads, then enforce. Set `hostUsers: false` so that root in the container is not root on the node; user namespaces are stable since Kubernetes 1.36.

### 3. Add admission policy
Use the built-in ValidatingAdmissionPolicy (CEL rules, no webhook to run), or Kyverno or Gatekeeper, to require approved registries, image digests, signatures, resource limits and no `latest` tag. Decide for every webhook whether a failure should block or allow.

### 4. Make RBAC boring
- One service account per workload with `automountServiceAccountToken: false` unless it calls the API.
- Roles in a namespace instead of ClusterRoles. No wildcards.
- Treat the namespace as the trust boundary: do not mix teams or trust levels in one.
- Use separate clusters for tenants who do not trust each other.

### 5. Deny traffic by default
```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: { name: default-deny, namespace: shop }
spec:
  podSelector: {}
  policyTypes: [Ingress, Egress]
```
Then allow DNS and the flows each app needs, and block the metadata address. A policy does nothing if the network plugin does not support it.

### 6. Replace retired ingress software
The community **ingress-nginx** controller was retired in March 2026 and gets no more fixes, including for security. Move to a maintained controller. The Ingress API still works but is frozen; the project recommends the Gateway API.

### 7. Watch the cluster
Audit logs off the cluster, with metadata only for secrets so that values are not logged. Alert on `exec` into pods, new ClusterRoleBindings, secret listing by a workload, privileged pods, anonymous requests and changed webhooks. Add runtime detection such as Falco.

## How to verify
```sh
kubectl auth can-i --list --as=system:serviceaccount:shop:web -n shop   # should be close to empty
kubectl get clusterrolebindings -o wide | grep cluster-admin            # every line needs a known owner
kubectl get ns -L pod-security.kubernetes.io/enforce                    # no blank values
kubectl get networkpolicy -A
kubectl get pods -A | grep -i ingress-nginx                             # should return nothing
```
- Apply a privileged pod in a test namespace: it must be rejected.
- From a debug pod, try the metadata service, the kubelet on 10250 and a database in another namespace.
- Run `kube-bench` (CIS benchmark) and Trivy or Kubescape on clusters you own.
- Restore etcd to a scratch cluster and confirm that secrets are not readable in the backup.

## References
- Kubernetes docs: [Security checklist](https://kubernetes.io/docs/concepts/security/security-checklist/) · [Pod Security Standards](https://kubernetes.io/docs/concepts/security/pod-security-standards/) · [RBAC good practices](https://kubernetes.io/docs/concepts/security/rbac-good-practices/) · [Network policies](https://kubernetes.io/docs/concepts/services-networking/network-policies/) · [Encrypting data at rest](https://kubernetes.io/docs/tasks/administer-cluster/encrypt-data/) · [User namespaces](https://kubernetes.io/docs/concepts/workloads/pods/user-namespaces/)
- [ingress-nginx retirement](https://kubernetes.io/blog/2025/11/11/ingress-nginx-retirement/) · [Gateway API](https://gateway-api.sigs.k8s.io/)
- [OWASP Kubernetes Top 10](https://github.com/OWASP/www-project-kubernetes-top-ten) · [OWASP Kubernetes Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Kubernetes_Security_Cheat_Sheet.html)
- See also `kb/04-cloud-infra/containers-kubernetes-iac.md`, `kb/04-cloud-infra/cloud-security.md`, `kb/08-defensive/cloud-incident-response.md`
