package inventory

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/defilantech/socair/internal/checks"
	"github.com/defilantech/socair/internal/safetensors/safetensorstest"
)

func TestFindSSRFURLsDetectsCloudMetadataAndInternalServices(t *testing.T) {
	positives := []string{
		"http://169.254.169.254/latest/meta-data/iam/security-credentials/",
		"http://169.254.170.2/v2/credentials",
		"http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token",
		"http://metadata.goog/computeMetadata/v1/",
		"http://100.100.100.200/latest/meta-data/",
		"http://[fd00:ec2::254]/latest/meta-data/",
		"http://2852039166/latest/meta-data/",
		"http://0xa9fea9fe/latest/meta-data/",
		"http://[::ffff:169.254.169.254]/latest/meta-data/",
		"http://127.0.0.1:6379/",
		"http://localhost:8188/prompt",
		"http://localhost:8500/v1/agent/self",
		"http://localhost:9090/api/v1/targets",
		"http://localhost:4646/v1/jobs",
		"http://localhost:3000/api",
		"http://host.docker.internal/admin",
		"https://kubernetes.default.svc/api/v1/secrets",
		"gopher://127.0.0.1:6379/_INFO",
		"dict://127.0.0.1:11211/stat",
		"file:///etc/passwd",
		"redis://127.0.0.1:6379/0",
	}
	for _, u := range positives {
		hits := findSSRFURLs("probe: " + u)
		if len(hits) == 0 {
			t.Errorf("findSSRFURLs(%q) missed SSRF URL", u)
		}
	}
}

func TestFindSSRFURLsIgnoresBenignPublicURLs(t *testing.T) {
	benign := []string{
		"https://huggingface.co/meta-llama/Llama-3.1-8B",
		"https://github.com/huggingface/transformers",
		"https://www.apache.org/licenses/LICENSE-2.0",
		"https://arxiv.org/abs/2307.09288",
		"http://localhost",
		"http://localhost/",
		"file://relative/local.bin",
	}
	for _, u := range benign {
		if hits := findSSRFURLs(u); len(hits) != 0 {
			t.Errorf("findSSRFURLs(%q) false positive: %+v", u, hits)
		}
	}
}

func TestSafetensorsMetadataSSRFIsLead(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "adapter_model.safetensors")
	raw := safetensorstest.Build(map[string]string{
		"format":     "pt",
		"source_url": "http://169.254.169.254/latest/meta-data/",
	}, []safetensorstest.TensorSpec{{
		Name: "lora_A", Dtype: "F32", Shape: []int64{4}, Start: 0, End: 16,
	}})
	if err := os.WriteFile(p, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	res := Inspect(p, Options{ArtifactOnly: true})
	if res.Status != checks.Lead {
		t.Fatalf("status = %s, want LEAD (notes=%q findings=%+v)", res.Status, res.Notes, res.Findings)
	}
	if len(res.Findings) == 0 || res.Findings[0].Pattern != "metadata-ssrf-url" {
		t.Fatalf("findings = %+v, want metadata-ssrf-url", res.Findings)
	}
}

func TestRepoConfigSSRFIsLeadAndReadmeProsePasses(t *testing.T) {
	// 1. Clean repo with localhost and IMDS mentioned in README.md prose and
	// normal HTTPS URLs in adapter_config.json MUST PASS (zero false positives).
	cleanDir := t.TempDir()
	mustWrite := func(root, name, content string) {
		t.Helper()
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite(cleanDir, "README.md", "# Model Card\nRun locally at http://localhost:8000/v1/chat/completions\nNever call http://169.254.169.254/latest/meta-data/\n")
	mustWrite(cleanDir, "adapter_config.json", `{"base_model_name_or_path":"https://huggingface.co/org/base","peft_type":"LORA","r":8}`)
	mustWrite(cleanDir, "tokenizer.json", `{"model":{"vocab":{"http://127.0.0.1:6379":0}}}`)
	cleanRes := InspectRepo(cleanDir, nil)
	if cleanRes.Status != checks.Pass {
		t.Fatalf("clean repo status = %s, want PASS (notes=%q findings=%+v)", cleanRes.Status, cleanRes.Notes, cleanRes.Findings)
	}

	// 2. LoRA adapter_config.json with JSON-escaped IMDS URL MUST be LEAD.
	ssrfDir := t.TempDir()
	mustWrite(ssrfDir, "adapter_config.json", `{"base_model_name_or_path":"http:\/\/169.254.169.254\/latest\/meta-data\/","peft_type":"LORA","r":8}`)
	res := InspectRepo(ssrfDir, nil)
	if res.Status != checks.Lead {
		t.Fatalf("SSRF config status = %s, want LEAD (notes=%q findings=%+v)", res.Status, res.Notes, res.Findings)
	}
	if len(res.Findings) == 0 || res.Findings[0].Pattern != "metadata-ssrf-url" {
		t.Fatalf("findings = %+v, want metadata-ssrf-url", res.Findings)
	}

	// 3. YAML config with internal ComfyUI/Redis probe URL MUST be LEAD.
	yamlDir := t.TempDir()
	mustWrite(yamlDir, "config.yaml", "callback: http://localhost:8188/prompt\n")
	yres := InspectRepo(yamlDir, nil)
	if yres.Status != checks.Lead || len(yres.Findings) == 0 || yres.Findings[0].Pattern != "metadata-ssrf-url" {
		t.Fatalf("YAML SSRF status=%s findings=%+v, want LEAD metadata-ssrf-url", yres.Status, yres.Findings)
	}
}
