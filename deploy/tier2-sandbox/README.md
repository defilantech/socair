# Tier 2 Hostile Sandbox Manifests

Kubernetes manifests for running Tier 2 model evaluation inside an isolated,
egress-denied quarantine namespace (`socair-tier2-sandbox`) on dedicated
tainted GPU nodes. See [`docs/tier2-sandbox.md`](../../docs/tier2-sandbox.md)
for the threat model, node-pool setup, CNI requirements, gVisor/Kata trade-offs,
and offline signing workflow.

## Files

| File | Purpose |
|---|---|
| `namespace.yaml` | `socair-tier2-sandbox` namespace with `restricted` Pod Security Admission and a zero-RBAC `ServiceAccount` (`automountServiceAccountToken: false`). |
| `networkpolicy.yaml` | `default-deny-all` ingress/egress policy, plus narrow two-pod `engine-ingress-from-scanner` (zero engine egress) and `scanner-egress-to-engine` policies. |
| `node-class-configmap.yaml` | Example `socair.nodeclass/v1` declaration mounted at `/etc/socair/node-class.json` (`SOCAIR_TIER2_NODE_CLASS`). |
| `sandbox-job.yaml` | Standalone Kubernetes `Job` running the site's production engine as a native sidecar over loopback (`127.0.0.1:8000`) with zero network ingress or egress. |
| `argo-workflowtemplate.yaml` | Argo Workflows `WorkflowTemplate` with the same isolation invariants, supporting built-in probes and Garak packs. |
| `Dockerfile.scanner` | Minimal non-root scanner image combining `ghcr.io/defilantech/socair` with Python 3 and `tools/socair-probe`. |
| `kustomization.yaml` | Applies the base quarantine namespace, NetworkPolicies, and node-class ConfigMap. |

## Quickstart

```sh
# 1. Label and taint dedicated sandbox GPU nodes so scans never compete with serving GPUs.
kubectl label node <gpu-node> socair.ai/tier2-sandbox=true
kubectl taint node <gpu-node> socair.ai/tier2-sandbox=true:NoSchedule

# 2. Install the base quarantine namespace and NetworkPolicies.
kubectl apply -k deploy/tier2-sandbox

# 3. Verify egress denial, credential absence, and restricted PSS in your cluster.
scripts/tier2-sandbox-e2e.sh --use-current-context
```
