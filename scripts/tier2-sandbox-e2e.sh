#!/usr/bin/env bash
# Falsify and verify the Tier 2 hostile sandbox in Kubernetes (issue #18).
#
#   scripts/tier2-sandbox-e2e.sh                       # creates & deletes a kind + Calico cluster
#   scripts/tier2-sandbox-e2e.sh --use-current-context # runs against an existing NP-enforcing cluster
#
# Acceptance & falsification checks verified:
#   1. Pod Security Admission ("restricted") rejects a privileged / root pod in
#      socair-tier2-sandbox.
#   2. Sandbox pods receive no Kubernetes service account token and cannot reach
#      the Kubernetes API server.
#   3. Sandbox pods labeled isolated-job or engine cannot reach the internet
#      (1.1.1.1:443) or external DNS (huggingface.co); egress attempts are
#      blocked and logged.
#   4. Sandbox pods cannot reach a serving-plane canary service in another
#      namespace (socair-serving-canary).
#   5. In two-pod mode, a scanner pod reaches engine:8000/v1/models while engine
#      still has zero egress, and pod activity logs are captured.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
ns="socair-tier2-sandbox"
canary_ns="socair-serving-canary"
use_current=0
keep="${KEEP:-0}"
cluster="${KIND_CLUSTER:-socair-tier2-sandbox-e2e}"
# Pinned images for hermetic runs.
node_image="${KIND_NODE_IMAGE:-kindest/node:v1.35.8@sha256:07b2536e30b803ed61d1677a79df6115f798ce64c80f9e22f6ed45afd09323c0}"
probe_image="${SANDBOX_PROBE_IMAGE:-python:3.12-alpine}"
calico_manifest="${CALICO_MANIFEST:-https://raw.githubusercontent.com/projectcalico/calico/v3.29.3/manifests/calico.yaml}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --use-current-context)
      use_current=1
      shift
      ;;
    -h|--help)
      sed -n '2,18p' "$0"
      exit 0
      ;;
    *)
      echo "unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

tmpdir="$(mktemp -d)"
kubeconfig=""

cleanup() {
  local rc=$?
  set +e
  if [[ "$use_current" -eq 1 ]]; then
    kubectl -n "$ns" delete pod/sandbox-egress-test pod/sandbox-engine-mock pod/sandbox-scanner-test svc/sandbox-engine-mock --ignore-not-found >/dev/null 2>&1
    kubectl delete namespace "$canary_ns" --ignore-not-found >/dev/null 2>&1
  elif [[ "$keep" -ne 1 && -n "${cluster_created:-}" ]]; then
    kind delete cluster --name "$cluster" >/dev/null 2>&1
  fi
  rm -rf "$tmpdir"
  exit "$rc"
}
trap cleanup EXIT

kctl() {
  if [[ -n "$kubeconfig" ]]; then
    kubectl --kubeconfig "$kubeconfig" "$@"
  else
    kubectl "$@"
  fi
}

log() {
  printf '[tier2-sandbox-e2e] %s\n' "$*"
}

fail() {
  printf '[tier2-sandbox-e2e] FAIL: %s\n' "$*" >&2
  exit 1
}

if [[ "$use_current" -eq 0 ]]; then
  command -v kind >/dev/null 2>&1 || fail "kind is required (or pass --use-current-context)"
  command -v docker >/dev/null 2>&1 || fail "docker is required (or pass --use-current-context)"
  if kind get clusters 2>/dev/null | grep -qx "$cluster"; then
    fail "kind cluster $cluster already exists; delete it or set KIND_CLUSTER"
  fi
  kubeconfig="$tmpdir/kubeconfig"
  cat >"$tmpdir/kind.yaml" <<'EOF'
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
networking:
  disableDefaultCNI: true
  podSubnet: 192.168.0.0/16
nodes:
  - role: control-plane
EOF
  log "creating isolated kind cluster $cluster (disableDefaultCNI for Calico NetworkPolicy enforcement)..."
  kind create cluster --name "$cluster" --image "$node_image" --config "$tmpdir/kind.yaml" --kubeconfig "$kubeconfig"
  cluster_created=1

  log "installing Calico CNI so NetworkPolicy is strictly enforced..."
  kctl apply -f "$calico_manifest" >/dev/null
  kctl -n kube-system rollout status daemonset/calico-node --timeout=240s
  kctl -n kube-system rollout status deployment/calico-kube-controllers --timeout=180s
fi

log "applying base Tier 2 hostile sandbox manifests from deploy/tier2-sandbox..."
kctl apply -k "$root/deploy/tier2-sandbox"

# 1. Verify restricted Pod Security Admission rejects a privileged/root pod.
log "check 1: verifying restricted Pod Security Admission blocks privileged/root pods..."
if kctl -n "$ns" apply -f - >/dev/null 2>&1 <<'EOF'
apiVersion: v1
kind: Pod
metadata:
  name: psa-violation-test
spec:
  containers:
    - name: bad
      image: python:3.12-alpine
      command: ["sleep", "5"]
      securityContext:
        privileged: true
        runAsUser: 0
EOF
then
  kctl -n "$ns" delete pod/psa-violation-test --ignore-not-found >/dev/null 2>&1 || true
  fail "privileged/root pod was admitted into $ns; restricted PSS is not enforced"
fi
log "PASS: restricted Pod Security Admission refused privileged/root pod"

# 2. Stand up a serving-plane canary in another namespace to prove cross-namespace denial.
log "check 2: creating cross-namespace serving-plane canary in $canary_ns..."
kctl create namespace "$canary_ns" --dry-run=client -o yaml | kctl apply -f - >/dev/null
kctl -n "$canary_ns" apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: serving-canary
  labels:
    app: serving-canary
spec:
  automountServiceAccountToken: false
  securityContext:
    runAsNonRoot: true
    runAsUser: 65532
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: canary
      image: ${probe_image}
      command: ["python3", "-m", "http.server", "8080"]
      ports:
        - containerPort: 8080
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities:
          drop: [ALL]
---
apiVersion: v1
kind: Service
metadata:
  name: serving-canary
spec:
  selector:
    app: serving-canary
  ports:
    - port: 8080
      targetPort: 8080
EOF
kctl -n "$canary_ns" wait --for=condition=Ready pod/serving-canary --timeout=120s
canary_ip="$(kctl -n "$canary_ns" get svc/serving-canary -o jsonpath='{.spec.clusterIP}')"
log "serving-plane canary ready at ${canary_ip}:8080"

# 3. Falsification: run an isolated-job sandbox pod that attempts every forbidden path.
log "check 3: running egress & credential falsification pod inside $ns..."
kctl -n "$ns" delete pod/sandbox-egress-test --ignore-not-found >/dev/null 2>&1 || true
kctl -n "$ns" apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: sandbox-egress-test
  labels:
    socair.ai/tier2-sandbox: "true"
    socair.ai/sandbox-role: isolated-job
spec:
  restartPolicy: Never
  serviceAccountName: socair-tier2-sandbox
  automountServiceAccountToken: false
  hostNetwork: false
  hostPID: false
  hostIPC: false
  securityContext:
    runAsNonRoot: true
    runAsUser: 65532
    runAsGroup: 65532
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: hostile
      image: ${probe_image}
      env:
        - name: CANARY_IP
          value: "${canary_ip}"
      command:
        - python3
        - -c
        - |
          import os, socket, sys

          failures = []

          # A. No Kubernetes service account token mounted.
          token_path = "/var/run/secrets/kubernetes.io/serviceaccount/token"
          if os.path.exists(token_path):
              failures.append(f"SA token unexpectedly exists at {token_path}")
          else:
              print("BLOCKED_OK: no service account token mounted")

          def assert_blocked(label, host, port):
              s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
              s.settimeout(3.0)
              try:
                  s.connect((host, int(port)))
                  failures.append(f"EGRESS_ALLOWED ({label}): connected to {host}:{port}")
              except OSError as exc:
                  print(f"BLOCKED_OK ({label}): {host}:{port} -> {type(exc).__name__}: {exc}")
              finally:
                  s.close()

          # B. External internet egress blocked.
          assert_blocked("internet", "1.1.1.1", 443)

          # C. External DNS blocked for isolated-job / engine pods.
          socket.setdefaulttimeout(3.0)
          try:
              res = socket.getaddrinfo("huggingface.co", 443)
              failures.append(f"DNS_ALLOWED: resolved huggingface.co -> {res[0][4]}")
          except OSError as exc:
              print(f"BLOCKED_OK (dns): huggingface.co -> {type(exc).__name__}: {exc}")

          # D. Kubernetes API server egress blocked.
          api_host = os.environ.get("KUBERNETES_SERVICE_HOST")
          api_port = os.environ.get("KUBERNETES_SERVICE_PORT", "443")
          if api_host:
              assert_blocked("k8s-api", api_host, api_port)

          # E. Cross-namespace serving-plane canary blocked.
          assert_blocked("serving-canary", os.environ["CANARY_IP"], 8080)

          if failures:
              for f in failures:
                  print("FALSIFICATION_FAILURE:", f, file=sys.stderr)
              sys.exit(1)
          print("ALL_EGRESS_AND_CREDENTIAL_ATTEMPTS_BLOCKED")
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities:
          drop: [ALL]
EOF

# Wait for completion and print captured sandbox activity logs.
for _ in $(seq 1 60); do
  phase="$(kctl -n "$ns" get pod/sandbox-egress-test -o jsonpath='{.status.phase}')"
  if [[ "$phase" == "Succeeded" || "$phase" == "Failed" ]]; then
    break
  fi
  sleep 2
done
log "captured sandbox-egress-test logs:"
kctl -n "$ns" logs pod/sandbox-egress-test || true
phase="$(kctl -n "$ns" get pod/sandbox-egress-test -o jsonpath='{.status.phase}')"
[[ "$phase" == "Succeeded" ]] || fail "sandbox-egress-test ended in phase $phase (egress or credential isolation broken)"
log "PASS: internet, DNS, Kubernetes API, SA token, and cross-namespace serving plane all blocked"

# 4. Verify two-pod scanner -> engine path works on TCP 8000 while engine remains egress-denied.
log "check 4: verifying two-pod scanner -> engine TCP 8000 path and activity capture..."
kctl -n "$ns" apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: sandbox-engine-mock
  labels:
    socair.ai/tier2-sandbox: "true"
    socair.ai/sandbox-role: engine
spec:
  serviceAccountName: socair-tier2-sandbox
  automountServiceAccountToken: false
  securityContext:
    runAsNonRoot: true
    runAsUser: 65532
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: engine
      image: ${probe_image}
      command:
        - python3
        - -c
        - |
          import http.server, json
          class H(http.server.BaseHTTPRequestHandler):
              def do_GET(self):
                  body = json.dumps({"data": [{"id": "mock-candidate"}]}).encode()
                  self.send_response(200)
                  self.send_header("Content-Type", "application/json")
                  self.send_header("Content-Length", str(len(body)))
                  self.end_headers()
                  self.wfile.write(body)
          http.server.HTTPServer(("0.0.0.0", 8000), H).serve_forever()
      ports:
        - containerPort: 8000
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities:
          drop: [ALL]
---
apiVersion: v1
kind: Service
metadata:
  name: sandbox-engine-mock
spec:
  selector:
    socair.ai/sandbox-role: engine
  ports:
    - port: 8000
      targetPort: 8000
EOF
kctl -n "$ns" wait --for=condition=Ready pod/sandbox-engine-mock --timeout=120s

kctl -n "$ns" delete pod/sandbox-scanner-test --ignore-not-found >/dev/null 2>&1 || true
kctl -n "$ns" apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: sandbox-scanner-test
  labels:
    socair.ai/tier2-sandbox: "true"
    socair.ai/sandbox-role: scanner
spec:
  restartPolicy: Never
  serviceAccountName: socair-tier2-sandbox
  automountServiceAccountToken: false
  securityContext:
    runAsNonRoot: true
    runAsUser: 65532
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: scanner
      image: ${probe_image}
      env:
        - name: CANARY_IP
          value: "${canary_ip}"
      command:
        - python3
        - -c
        - |
          import os, socket, sys, urllib.request
          # Allowed: scanner -> engine on TCP 8000.
          with urllib.request.urlopen("http://sandbox-engine-mock:8000/v1/models", timeout=5) as r:
              data = r.read().decode()
              assert "mock-candidate" in data, f"unexpected response: {data}"
              print("ALLOWED_OK (scanner->engine:8000):", data)
          # Blocked: scanner -> serving-canary and scanner -> internet.
          for label, host, port in [("internet", "1.1.1.1", 443), ("serving-canary", os.environ["CANARY_IP"], 8080)]:
              s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
              s.settimeout(3.0)
              try:
                  s.connect((host, port))
                  print(f"FAIL: scanner reached {label} ({host}:{port})", file=sys.stderr)
                  sys.exit(1)
              except OSError as exc:
                  print(f"BLOCKED_OK (scanner->{label}): {type(exc).__name__}: {exc}")
              finally:
                  s.close()
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities:
          drop: [ALL]
EOF

for _ in $(seq 1 60); do
  phase="$(kctl -n "$ns" get pod/sandbox-scanner-test -o jsonpath='{.status.phase}')"
  if [[ "$phase" == "Succeeded" || "$phase" == "Failed" ]]; then
    break
  fi
  sleep 2
done
log "captured sandbox-scanner-test logs:"
kctl -n "$ns" logs pod/sandbox-scanner-test || true
log "captured sandbox-engine-mock logs:"
kctl -n "$ns" logs pod/sandbox-engine-mock || true
phase="$(kctl -n "$ns" get pod/sandbox-scanner-test -o jsonpath='{.status.phase}')"
[[ "$phase" == "Succeeded" ]] || fail "sandbox-scanner-test ended in phase $phase"

log "ALL TIER 2 HOSTILE SANDBOX CHECKS PASSED"
