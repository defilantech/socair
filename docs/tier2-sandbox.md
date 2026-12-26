# Tier 2 Hostile Sandbox on Kubernetes

Tier 2 executes untrusted model bytes inside an inference engine on the site's
own GPUs ([tier2.md](tier2.md)). Unlike Tier 1, which reads bytes without
running code, Tier 2 exercises format parsers, tokenizers, chat templates,
Python/C++ loaders, and GPU kernels. Treat every Tier 2 run as hostile code
execution.

The manifests in [`deploy/tier2-sandbox`](../deploy/tier2-sandbox) stand up a
quarantine namespace (`socair-tier2-sandbox`) that enforces five isolation
properties:

1. **Deny-all network egress.** Neither the model engine nor a single-pod scan
   job can reach the internet, cloud metadata services, the Kubernetes API
   server, or production serving namespaces.
2. **No cluster credentials.** The sandbox `ServiceAccount` sets
   `automountServiceAccountToken: false` and carries zero RBAC roles. Every
   pod spec sets `automountServiceAccountToken: false` as well.
3. **Dedicated tainted GPU pool.** Sandbox pods schedule only onto nodes
   labeled and tainted `socair.ai/tier2-sandbox=true:NoSchedule`, so Tier 2
   runs never compete with production serving GPUs.
4. **Restricted container hardening.** The namespace enforces Kubernetes
   `restricted` Pod Security Admission (`runAsNonRoot: true`,
   `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true`,
   `capabilities.drop: [ALL]`, `seccompProfile.type: RuntimeDefault`), disables
   `trust_remote_code`, and mounts staged weights read-only from `incoming/`.
5. **Full capture and offline signing.** All container stdout/stderr logs, the
   report JSON/HTML, and optional Garak HTML/JSONL artifacts are captured for
   audit. No private signing key enters the sandbox namespace; the node
   operator signs the resulting report offline with `socair sign`.

## Threat model and limits

A Kubernetes sandbox raises the cost of an artifact exploit, but it is not
magic:

- **Shared GPU driver and host kernel.** Under standard runc containers, GPU
  passthrough exposes the host NVIDIA/AMD kernel driver and GPU firmware to
  the engine container. Dedicated sandbox nodes prevent lateral movement into
  production serving pods, and resetting/rebooting nodes between high-risk
  runs (or using Kata/VFIO passthrough) narrows driver persistence risks.
- **Node trustworthiness.** A Tier 2 result is only as trustworthy as the node
  and engine that produced it. Declare the node's hardware and serving-stack
  facts in `node-class-configmap.yaml` (`SOCAIR_TIER2_NODE_CLASS`,
  [tier2.md](tier2.md#the-node-class-record)) and sign the finished report
  with the node operator's key. Socair never implies a Tier 2 run proves
  honest execution.
- **CNI enforcement is mandatory.** Kubernetes `NetworkPolicy` objects are
  enforced by the cluster CNI, not the API server. **Flannel and kind's
  default `kindnetd` do not enforce `NetworkPolicy`.** Run the sandbox only on
  a cluster with a NetworkPolicy-enforcing CNI (Cilium, Calico, Antrea, or a
  cloud CNI with policy enforcement enabled) and run the falsification check
  (`scripts/tier2-sandbox-e2e.sh`) before trusting the namespace.

## 1. Dedicate a tainted GPU node pool

Isolate at least one GPU node (or autoscaling node group) for Tier 2 scans so
workloads cannot evict or contend with production inference:

```sh
kubectl label node <sandbox-gpu-node> socair.ai/tier2-sandbox=true
kubectl taint node <sandbox-gpu-node> socair.ai/tier2-sandbox=true:NoSchedule
```

Production serving workloads without a matching toleration will not schedule
onto these nodes, and sandbox pods carrying `nodeSelector: {socair.ai/tier2-sandbox: "true"}`
will never land on production GPU nodes.

## 2. Install the base quarantine environment

Review and edit
[`deploy/tier2-sandbox/node-class-configmap.yaml`](../deploy/tier2-sandbox/node-class-configmap.yaml)
to match the sandbox GPU hardware, driver, CUDA libraries, and pinned serving
engine image digest, then apply the base kustomization:

```sh
kubectl apply -k deploy/tier2-sandbox
```

This creates:

- Namespace `socair-tier2-sandbox` with `pod-security.kubernetes.io/enforce: restricted`
- ServiceAccount `socair-tier2-sandbox` (`automountServiceAccountToken: false`, zero RBAC)
- ConfigMap `socair-tier2-node-class` (`node-class.json`)
- Three `NetworkPolicy` resources:
  - `default-deny-all`: blocks all ingress and egress for every pod in the
    namespace. Single-pod Jobs (`socair.ai/sandbox-role: isolated-job`) match
    only this policy and have zero ingress and zero egress, including DNS.
  - `engine-ingress-from-scanner`: for two-pod or differential runs, allows
    ingress on TCP `8000` to pods labeled `socair.ai/sandbox-role: engine` or
    `reference-engine` only from `socair.ai/sandbox-role: scanner` in the same
    namespace. Engine pods keep zero egress (not even DNS).
  - `scanner-egress-to-engine`: for two-pod runs, allows `scanner` pods to
    reach `engine` / `reference-engine` on TCP `8000` and `kube-dns` in
    `kube-system` on UDP/TCP `53`, and nothing else.

## 3. Build the scanner image

The release image `ghcr.io/defilantech/socair` is distroless with no shell or
Python runtime. Build a minimal non-root Tier 2 scanner image from
[`deploy/tier2-sandbox/Dockerfile.scanner`](../deploy/tier2-sandbox/Dockerfile.scanner)
that pairs the verified `socair` binary with Python 3 and `tools/socair-probe`:

```sh
docker build -f deploy/tier2-sandbox/Dockerfile.scanner \
  --build-arg SOCAIR_IMAGE=ghcr.io/defilantech/socair:0.1.0-rc.17 \
  -t registry.example.internal/socair-tier2-scanner:0.1.0-rc.17 .
docker push registry.example.internal/socair-tier2-scanner:0.1.0-rc.17
```

If you run `garak:quick` or `garak:enterprise` probe packs, bake a pinned
offline wheelhouse of `garak` into your site scanner image before pushing to
your internal registry so nothing attempts network downloads inside the
sandbox.

## 4. Run a Tier 2 scan

### Option A: Single-pod Kubernetes Job (zero network egress)

[`deploy/tier2-sandbox/sandbox-job.yaml`](../deploy/tier2-sandbox/sandbox-job.yaml)
runs the site's production OpenAI-compatible serving engine (vLLM, llama.cpp,
Dluth, etc.) as a Kubernetes native sidecar (`initContainers` with
`restartPolicy: Always`, Kubernetes 1.29+) bound strictly to `127.0.0.1:8000`.
The `scanner` container runs `socair scan` against `http://127.0.0.1:8000`:

- Because the pod is labeled `socair.ai/sandbox-role: isolated-job`, it gets
  **zero ingress and zero egress** (no DNS exfiltration channel).
- When `scanner` exits, Kubernetes automatically terminates the `engine`
  sidecar and releases the GPU.
- `incoming-weights` is mounted `readOnly: true` on both containers; `/output`
  is mounted only on `scanner`, never on `engine`.
- `--trust-remote-code` is never passed, and `HF_HUB_OFFLINE=1`,
  `TRANSFORMERS_OFFLINE=1`, `NO_PROXY=*`, and `SOCAIR_EGRESS=deny` are set.

### Option B: Argo Workflows pipeline

[`deploy/tier2-sandbox/argo-workflowtemplate.yaml`](../deploy/tier2-sandbox/argo-workflowtemplate.yaml)
wraps the same zero-egress native-sidecar pod in an Argo `WorkflowTemplate`
parameterized by `model-subpath`, `probe-pack`, `engine-image`, and
`scanner-image`. Submit a run against a staged artifact:

```sh
kubectl apply -f deploy/tier2-sandbox/argo-workflowtemplate.yaml
argo submit -n socair-tier2-sandbox --from workflowtemplate/socair-tier2-sandbox \
  -p model-subpath=candidate-model \
  -p probe-pack=builtin:trigger-confirmation
```

### Option C: Two-pod differential or LLMKube-managed engine

Checks that compare two models (`builtin:refusal-regression`,
`builtin:quant-differential`) or setups where LLMKube starts the candidate
engine in `socair-tier2-sandbox` use separate pods:

- Label the candidate engine pod `socair.ai/sandbox-role: engine` (and the
  base/reference engine pod `socair.ai/sandbox-role: reference-engine`), both
  listening on TCP `8000` with zero egress.
- Label the Socair scanner pod `socair.ai/sandbox-role: scanner` and pass
  `SOCAIR_TIER2_ENDPOINT` and `SOCAIR_TIER2_REFERENCE_ENDPOINT` pointing at
  the cluster-local Services in `socair-tier2-sandbox`.

## 5. Runtime isolation: Kata Containers and gVisor trade-offs

Both `sandbox-job.yaml` and `argo-workflowtemplate.yaml` accept an optional
`runtimeClassName` when stronger kernel isolation is available on the sandbox
GPU pool:

| Runtime | Isolation boundary | GPU support trade-offs |
|---|---|---|
| `runc` + `restricted` PSS + `RuntimeDefault` seccomp (default) | Linux namespaces, cgroups, seccomp | Works with every NVIDIA/AMD GPU and serving engine out of the box; shares host kernel and GPU driver. |
| **gVisor (`runsc` + `nvproxy`)** | Userspace application kernel intercepting syscalls | Supports selected NVIDIA GPUs and CUDA/driver versions via `nvproxy`; adds syscall/memory-copy overhead and rejects unsupported ioctls on newer drivers or custom kernels. Test your exact engine and driver version before relying on it. |
| **Kata Containers (VFIO / Confidential Containers)** | Hardware-virtualized microVM with dedicated guest kernel | Strongest boundary against host kernel and driver exploits; requires full PCIe GPU passthrough (VFIO) or SR-IOV/MIG passthrough and adds VM cold-start latency. |

Measure the engine under the exact `runtimeClassName` you intend to use and
record any runtime or driver differences in `node-class.json`.

## 6. Activity logging and egress-drop capture

To satisfy full-capture auditing:

1. **Pod logs:** Ship stdout/stderr from all pods in `socair-tier2-sandbox`
   (both `engine` and `scanner` containers) to your cluster log sink before
   `ttlSecondsAfterFinished` cleans up completed Jobs.
2. **CNI egress-drop logs:** Enable denied-packet logging on your CNI for
   `socair-tier2-sandbox`:
   - **Cilium / Hubble:** monitor `hubble observe --namespace socair-tier2-sandbox --verdict DROPPED`
     (or configure Hubble export to SIEM) so any egress attempt from an
     untrusted model is both blocked and logged with source pod and destination.
   - **Calico:** add a `Log` action rule ahead of default deny or enable
     Calico Enterprise/Tigera flow logs for `socair-tier2-sandbox`.
3. **Kubernetes audit logs:** Capture admission denials (`restricted` PSS
   violations) and pod lifecycle events in `socair-tier2-sandbox`.
4. **Tier 2 artifacts:** Archive `/output/report.json`, `/output/report.html`,
   and `/output/tier2-artifacts/` (native Garak HTML/JSONL outputs when Garak
   packs run) alongside the signed attestation.

## 7. Sign offline and promote

No private key ever enters `socair-tier2-sandbox`. After retrieving
`report.json` from the output volume:

```sh
socair sign --key node-operator.key --report report.json --out report.dsse.json
socair verify report.dsse.json --trusted node-operator.pub --artifact /path/to/staged-model
```

Any Tier 2 `lead` or `fail` outcome is embedded as an ordinary `... (Tier 2)`
check row in `report.json` and automatically withholds promotion in
`socair airlock promote`, Kyverno policies, and LLMKube's `socair-verify`
admission gate.

## 8. Falsification: verify egress is blocked

Run the included end-to-end falsification script to prove that your cluster's
CNI and admission controls actually enforce the sandbox boundaries:

```sh
# Against a dedicated kind cluster with Calico CNI (creates and deletes its own cluster):
scripts/tier2-sandbox-e2e.sh

# Or against an existing NetworkPolicy-enforcing cluster (creates a temporary
# canary namespace and cleans up its test pods on exit):
scripts/tier2-sandbox-e2e.sh --use-current-context
```

The script fails if any of the following occur:

- A sandbox `engine` or `isolated-job` pod can open a TCP connection to the
  internet (`1.1.1.1:443`) or resolve external DNS (`huggingface.co`).
- A sandbox pod finds a mounted service account token or can reach the
  Kubernetes API server (`$KUBERNETES_SERVICE_HOST:$KUBERNETES_SERVICE_PORT`).
- A sandbox pod can reach a serving-plane canary HTTP service in another
  namespace (`socair-serving-canary`).
- The API server admits a privileged or root pod in `socair-tier2-sandbox`.
- A two-pod `scanner` cannot reach `engine:8000/v1/models` or pod activity
  logs cannot be collected.
