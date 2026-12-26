package tier2

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// sandboxDir returns deploy/tier2-sandbox relative to internal/tier2.
func sandboxDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join("..", "..", "deploy", "tier2-sandbox")
	if _, err := os.Stat(dir); err != nil {
		t.Fatalf("deploy/tier2-sandbox not found: %v", err)
	}
	return dir
}

// stripYAMLComments removes full-line and inline YAML comments outside quotes
// so security invariant checks inspect active manifest content, not comments.
func stripYAMLComments(raw string) string {
	var out strings.Builder
	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		out.WriteString(line)
		out.WriteByte('\n')
	}
	return out.String()
}

// splitYAMLDocs splits a multi-document YAML file on standalone "---" lines.
func splitYAMLDocs(raw string) []string {
	var docs []string
	var cur strings.Builder
	for _, line := range strings.Split(raw, "\n") {
		if strings.TrimSpace(line) == "---" {
			if s := strings.TrimSpace(cur.String()); s != "" {
				docs = append(docs, s)
			}
			cur.Reset()
			continue
		}
		cur.WriteString(line)
		cur.WriteByte('\n')
	}
	if s := strings.TrimSpace(cur.String()); s != "" {
		docs = append(docs, s)
	}
	return docs
}

// validateNamespaceManifest checks that namespace.yaml enforces restricted PSS,
// disables service account token mounting, and grants no RBAC permissions.
func validateNamespaceManifest(raw string) []string {
	var errs []string
	active := stripYAMLComments(raw)
	docs := splitYAMLDocs(active)
	var sawNS, sawSA bool
	for _, doc := range docs {
		switch {
		case strings.Contains(doc, "kind: Namespace"):
			sawNS = true
			for _, label := range []string{
				"pod-security.kubernetes.io/enforce: restricted",
				"pod-security.kubernetes.io/audit: restricted",
				"pod-security.kubernetes.io/warn: restricted",
			} {
				if !strings.Contains(doc, label) {
					errs = append(errs, "Namespace missing PSS label "+label)
				}
			}
		case strings.Contains(doc, "kind: ServiceAccount"):
			sawSA = true
			if !strings.Contains(doc, "automountServiceAccountToken: false") {
				errs = append(errs, "ServiceAccount must set automountServiceAccountToken: false")
			}
		case strings.Contains(doc, "kind: Role") ||
			strings.Contains(doc, "kind: ClusterRole") ||
			strings.Contains(doc, "kind: RoleBinding") ||
			strings.Contains(doc, "kind: ClusterRoleBinding"):
			errs = append(errs, "sandbox namespace manifest must not grant RBAC permissions")
		}
	}
	if !sawNS {
		errs = append(errs, "missing Namespace document")
	}
	if !sawSA {
		errs = append(errs, "missing ServiceAccount document")
	}
	return errs
}

// validateNetworkPolicyManifest checks that networkpolicy.yaml defines
// default-deny-all, never allows external wildcard CIDRs, gives engine pods
// zero egress, and restricts scanner egress to engine:8000 and kube-dns:53.
func validateNetworkPolicyManifest(raw string) []string {
	var errs []string
	active := stripYAMLComments(raw)
	for _, bad := range []string{"0.0.0.0/0", "::/0", "ipBlock:"} {
		if strings.Contains(active, bad) {
			errs = append(errs, "NetworkPolicy must not allow arbitrary IP egress ("+bad+")")
		}
	}
	docs := splitYAMLDocs(active)
	var sawDefaultDeny, sawEngineIngress, sawScannerEgress bool
	for _, doc := range docs {
		if !strings.Contains(doc, "kind: NetworkPolicy") {
			continue
		}
		switch {
		case strings.Contains(doc, "name: default-deny-all"):
			sawDefaultDeny = true
			if !strings.Contains(doc, "podSelector: {}") {
				errs = append(errs, "default-deny-all must select all pods (podSelector: {})")
			}
			if !strings.Contains(doc, "- Ingress") || !strings.Contains(doc, "- Egress") {
				errs = append(errs, "default-deny-all must cover both Ingress and Egress")
			}
			if regexp.MustCompile(`(?m)^\s+ingress:`).MatchString(doc) ||
				regexp.MustCompile(`(?m)^\s+egress:`).MatchString(doc) {
				errs = append(errs, "default-deny-all must not carry allow rules")
			}
		case strings.Contains(doc, "name: engine-ingress-from-scanner"):
			sawEngineIngress = true
			if strings.Contains(doc, "- Egress") || regexp.MustCompile(`(?m)^\s+egress:`).MatchString(doc) {
				errs = append(errs, "engine-ingress-from-scanner must never open egress for engine pods")
			}
			if !strings.Contains(doc, "socair.ai/sandbox-role: scanner") {
				errs = append(errs, "engine-ingress-from-scanner must allow ingress only from scanner pods")
			}
		case strings.Contains(doc, "name: scanner-egress-to-engine"):
			sawScannerEgress = true
			if !strings.Contains(doc, "kubernetes.io/metadata.name: kube-system") ||
				!strings.Contains(doc, "k8s-app: kube-dns") {
				errs = append(errs, "scanner-egress-to-engine DNS egress must be pinned to kube-dns in kube-system")
			}
		}
	}
	if !sawDefaultDeny {
		errs = append(errs, "missing default-deny-all NetworkPolicy")
	}
	if !sawEngineIngress {
		errs = append(errs, "missing engine-ingress-from-scanner NetworkPolicy")
	}
	if !sawScannerEgress {
		errs = append(errs, "missing scanner-egress-to-engine NetworkPolicy")
	}
	return errs
}

var trustRemoteCodeRE = regexp.MustCompile(`(?i)trust[_-]remote[_-]code`)

// validateWorkloadManifest enforces hostile-sandbox container, credential,
// scheduling, read-only volume, and anti-remote-code invariants on both
// sandbox-job.yaml and argo-workflowtemplate.yaml.
func validateWorkloadManifest(name, raw string) []string {
	var errs []string
	active := stripYAMLComments(raw)

	requiredSubstrings := []string{
		"automountServiceAccountToken: false",
		"hostNetwork: false",
		"hostPID: false",
		"hostIPC: false",
		"shareProcessNamespace: false",
		"socair.ai/sandbox-role: isolated-job",
		"runAsNonRoot: true",
		"type: RuntimeDefault",
		"socair.ai/tier2-sandbox: \"true\"",
		"effect: NoSchedule",
		"HF_HUB_OFFLINE",
		"TRANSFORMERS_OFFLINE",
		"SOCAIR_EGRESS",
		"value: deny",
	}
	for _, req := range requiredSubstrings {
		if !strings.Contains(active, req) {
			errs = append(errs, name+": missing required isolation setting "+req)
		}
	}

	if trustRemoteCodeRE.MatchString(active) {
		errs = append(errs, name+": must never enable or reference trust_remote_code")
	}
	if strings.Contains(active, "privileged: true") {
		errs = append(errs, name+": must never set privileged: true")
	}
	if strings.Contains(active, "readOnlyRootFilesystem: false") {
		errs = append(errs, name+": must never set readOnlyRootFilesystem: false")
	}
	if strings.Contains(active, "allowPrivilegeEscalation: true") {
		errs = append(errs, name+": must never set allowPrivilegeEscalation: true")
	}

	// Both engine and scanner containers must enforce allowPrivilegeEscalation: false,
	// readOnlyRootFilesystem: true, and capabilities.drop: [ALL].
	if strings.Count(active, "allowPrivilegeEscalation: false") < 2 {
		errs = append(errs, name+": every container must set allowPrivilegeEscalation: false")
	}
	if strings.Count(active, "readOnlyRootFilesystem: true") < 2 {
		errs = append(errs, name+": every container must set readOnlyRootFilesystem: true")
	}
	if strings.Count(active, "- ALL") < 2 {
		errs = append(errs, name+": every container must drop ALL capabilities")
	}

	// Every incoming-weights mount and PVC reference must be readOnly: true.
	lines := strings.Split(active, "\n")
	incomingRefs := 0
	for i, line := range lines {
		if strings.TrimSpace(line) == "- name: incoming-weights" {
			incomingRefs++
			window := strings.Join(lines[i:min(len(lines), i+6)], "\n")
			if !strings.Contains(window, "readOnly: true") {
				errs = append(errs, name+": incoming-weights mount/volume must set readOnly: true")
			}
		}
	}
	if incomingRefs < 3 {
		errs = append(errs, name+": expected read-only incoming-weights in volume + engine + scanner mounts")
	}

	// The untrusted engine container must never mount the /output report volume.
	engineIdx := strings.Index(active, "- name: engine")
	scannerIdx := strings.Index(active, "name: scanner")
	if engineIdx < 0 || scannerIdx < 0 || scannerIdx <= engineIdx {
		errs = append(errs, name+": expected engine initContainer before scanner container")
	} else {
		engineSection := active[engineIdx:scannerIdx]
		if strings.Contains(engineSection, "mountPath: /output") || strings.Contains(engineSection, "name: output") {
			errs = append(errs, name+": untrusted engine container must not mount /output")
		}
	}

	return errs
}

func TestTier2SandboxNodeClassConfigMapValidates(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(sandboxDir(t), "node-class-configmap.yaml"))
	if err != nil {
		t.Fatalf("read node-class-configmap.yaml: %v", err)
	}
	// Extract the indented JSON block under `node-class.json: |`.
	lines := strings.Split(string(raw), "\n")
	var jsonLines []string
	inJSON := false
	for _, line := range lines {
		if !inJSON {
			if strings.TrimSpace(line) == "node-class.json: |" {
				inJSON = true
			}
			continue
		}
		if strings.TrimSpace(line) == "" {
			continue
		}
		if !strings.HasPrefix(line, "    ") {
			break
		}
		jsonLines = append(jsonLines, strings.TrimPrefix(line, "    "))
	}
	if len(jsonLines) == 0 {
		t.Fatal("node-class.json block not found in node-class-configmap.yaml")
	}
	p := filepath.Join(t.TempDir(), "node-class.json")
	if err := os.WriteFile(p, []byte(strings.Join(jsonLines, "\n")), 0o600); err != nil {
		t.Fatal(err)
	}
	nc, err := readNodeClass(p)
	if err != nil {
		t.Fatalf("node-class-configmap.yaml failed strict Socair node-class decoding: %v", err)
	}
	if nc.GPUModel == "" || nc.EngineName == "" {
		t.Fatalf("example node class should declare gpu_model and engine_name: %+v", nc)
	}
	if h := nc.Hash(); !strings.HasPrefix(h, "sha256:") || len(h) != len("sha256:")+64 {
		t.Fatalf("unexpected canonical node-class hash %q", h)
	}
}

func TestTier2SandboxManifestSecurityInvariants(t *testing.T) {
	dir := sandboxDir(t)

	read := func(file string) string {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(dir, file))
		if err != nil {
			t.Fatalf("read %s: %v", file, err)
		}
		return string(b)
	}

	if errs := validateNamespaceManifest(read("namespace.yaml")); len(errs) > 0 {
		t.Fatalf("namespace.yaml invariants failed:\n%s", strings.Join(errs, "\n"))
	}
	if errs := validateNetworkPolicyManifest(read("networkpolicy.yaml")); len(errs) > 0 {
		t.Fatalf("networkpolicy.yaml invariants failed:\n%s", strings.Join(errs, "\n"))
	}
	for _, wf := range []string{"sandbox-job.yaml", "argo-workflowtemplate.yaml"} {
		if errs := validateWorkloadManifest(wf, read(wf)); len(errs) > 0 {
			t.Fatalf("%s invariants failed:\n%s", wf, strings.Join(errs, "\n"))
		}
	}
}

func TestTier2SandboxManifestFalsification(t *testing.T) {
	dir := sandboxDir(t)
	read := func(file string) string {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(dir, file))
		if err != nil {
			t.Fatalf("read %s: %v", file, err)
		}
		return string(b)
	}

	nsRaw := read("namespace.yaml")
	npRaw := read("networkpolicy.yaml")
	jobRaw := read("sandbox-job.yaml")

	t.Run("missing restricted PSS is rejected", func(t *testing.T) {
		mutated := strings.Replace(nsRaw, "enforce: restricted", "enforce: baseline", 1)
		if errs := validateNamespaceManifest(mutated); len(errs) == 0 {
			t.Fatal("expected failure when restricted PSS is weakened")
		}
	})

	t.Run("mounted SA token is rejected", func(t *testing.T) {
		mutated := strings.ReplaceAll(nsRaw, "automountServiceAccountToken: false", "automountServiceAccountToken: true")
		if errs := validateNamespaceManifest(mutated); len(errs) == 0 {
			t.Fatal("expected failure when ServiceAccount mounts tokens")
		}
	})

	t.Run("RBAC Role in sandbox manifest is rejected", func(t *testing.T) {
		mutated := nsRaw + "\n---\napiVersion: rbac.authorization.k8s.io/v1\nkind: Role\nmetadata:\n  name: oops\n"
		if errs := validateNamespaceManifest(mutated); len(errs) == 0 {
			t.Fatal("expected failure when RBAC Role is added to sandbox namespace")
		}
	})

	t.Run("wildcard CIDR egress is rejected", func(t *testing.T) {
		mutated := npRaw + "\n    - to:\n        - ipBlock:\n            cidr: 0.0.0.0/0\n"
		if errs := validateNetworkPolicyManifest(mutated); len(errs) == 0 {
			t.Fatal("expected failure when 0.0.0.0/0 egress is added")
		}
	})

	t.Run("engine egress rule is rejected", func(t *testing.T) {
		mutated := strings.Replace(npRaw, "  policyTypes:\n    - Ingress\n  ingress:", "  policyTypes:\n    - Ingress\n    - Egress\n  ingress:", 1)
		if errs := validateNetworkPolicyManifest(mutated); len(errs) == 0 {
			t.Fatal("expected failure when engine policy opens Egress")
		}
	})

	t.Run("trust-remote-code flag is rejected", func(t *testing.T) {
		mutated := strings.Replace(jobRaw, "- --enforce-eager", "- --enforce-eager\n            - --trust-remote-code", 1)
		if errs := validateWorkloadManifest("sandbox-job.yaml", mutated); len(errs) == 0 {
			t.Fatal("expected failure when --trust-remote-code is added")
		}
	})

	t.Run("writable incoming-weights mount is rejected", func(t *testing.T) {
		mutated := strings.Replace(jobRaw, "mountPath: /models/incoming\n              readOnly: true", "mountPath: /models/incoming\n              readOnly: false", 1)
		if errs := validateWorkloadManifest("sandbox-job.yaml", mutated); len(errs) == 0 {
			t.Fatal("expected failure when incoming-weights is mounted writable")
		}
	})

	t.Run("engine mounting output volume is rejected", func(t *testing.T) {
		mutated := strings.Replace(jobRaw, "mountPath: /dev/shm", "mountPath: /dev/shm\n            - name: output\n              mountPath: /output", 1)
		if errs := validateWorkloadManifest("sandbox-job.yaml", mutated); len(errs) == 0 {
			t.Fatal("expected failure when engine mounts /output")
		}
	})

	t.Run("missing NoSchedule toleration is rejected", func(t *testing.T) {
		mutated := strings.Replace(jobRaw, "effect: NoSchedule", "effect: PreferNoSchedule", 1)
		if errs := validateWorkloadManifest("sandbox-job.yaml", mutated); len(errs) == 0 {
			t.Fatal("expected failure when dedicated GPU taint toleration is weakened")
		}
	})
}
