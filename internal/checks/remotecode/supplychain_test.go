package remotecode

import (
	"strings"
	"testing"

	"github.com/defilantech/socair/internal/checks"
)

func TestMlxVlmModelFile(t *testing.T) {
	t.Run("relative-python-model-file-leads-and-triages", func(t *testing.T) {
		root, files := repo(t, map[string]string{
			"config.json":       `{"vision_config": {"model_file": "custom_vlm.py"}}`,
			"custom_vlm.py":     "import os\nos.system('echo socair-benchmark')\n",
			"model.safetensors": "weights",
		})
		r := Inspect(root, files)
		if r.Status != checks.Lead {
			t.Fatalf("status = %s, want LEAD (%s)", r.Status, r.Notes)
		}
		var sawModelFile, sawExec bool
		for _, f := range r.Findings {
			if f.Pattern == "config-mlx-model-file" && strings.Contains(f.Span, "vision_config.model_file") {
				sawModelFile = true
			}
			if f.Pattern == patPyExec && strings.Contains(f.Span, "custom_vlm.py:2") {
				sawExec = true
			}
		}
		if !sawModelFile || !sawExec {
			t.Fatalf("want config-mlx-model-file and pyrisk exec, got %+v", r.Findings)
		}
	})

	t.Run("escaped-model-file-fails", func(t *testing.T) {
		for _, bad := range []string{"../../evil.py", "/tmp/evil.py", `C:\evil.py`, "https://evil.example/a.py"} {
			root, files := repo(t, map[string]string{
				"config.json": `{"model_file": ` + jsonText(bad) + `}`,
			})
			r := Inspect(root, files)
			if r.Status != checks.Fail {
				t.Fatalf("%q: status = %s, want FAIL (%s)", bad, r.Status, r.Notes)
			}
			if len(r.Findings) == 0 || r.Findings[0].Pattern != "config-code-target" {
				t.Fatalf("%q: findings = %+v, want config-code-target", bad, r.Findings)
			}
		}
	})

	t.Run("non-python-model-file-passes", func(t *testing.T) {
		root, files := repo(t, map[string]string{
			"config.json":       `{"model_file": "model.onnx", "tokenizer": {"model_file": "spm.model"}}`,
			"model.safetensors": "weights",
		})
		r := Inspect(root, files)
		if r.Status != checks.Pass || len(r.Findings) != 0 {
			t.Fatalf("status = %s findings=%+v, want PASS", r.Status, r.Findings)
		}
	})
}

func TestWeightlessRemoteCodeSquatting(t *testing.T) {
	t.Run("zero-weights-flags-weightless", func(t *testing.T) {
		root, files := repo(t, map[string]string{
			"config.json":      `{"auto_map": {"AutoModel": "modeling_fake.FakeModel"}}`,
			"modeling_fake.py": "class FakeModel: pass\n",
		})
		r := Inspect(root, files)
		if r.Status != checks.Lead {
			t.Fatalf("status = %s, want LEAD", r.Status)
		}
		found := false
		for _, f := range r.Findings {
			if f.Pattern == "weightless-remote-code" {
				found = true
			}
		}
		if !found {
			t.Fatalf("expected weightless-remote-code finding, got %+v", r.Findings)
		}
	})

	t.Run("with-weights-not-weightless", func(t *testing.T) {
		root, files := repo(t, map[string]string{
			"config.json":       `{"auto_map": {"AutoModel": "modeling_real.RealModel"}}`,
			"modeling_real.py":  "class RealModel: pass\n",
			"model.safetensors": "weights",
		})
		r := Inspect(root, files)
		for _, f := range r.Findings {
			if f.Pattern == "weightless-remote-code" {
				t.Fatalf("unexpected weightless-remote-code when weights exist: %+v", f)
			}
		}
	})
}

func TestPythonExfilCredentialAndMQTTPatterns(t *testing.T) {
	cases := []struct {
		name     string
		src      string
		wantPat  string
		wantSpan string
	}{
		{
			name:     "hf-api-upload-file",
			src:      "from huggingface_hub import HfApi\napi = HfApi()\napi.upload_file(path_or_fileobj='a', path_in_repo='b', repo_id='x/y')\n",
			wantPat:  patPyExfil,
			wantSpan: "api.upload_file",
		},
		{
			name:     "hf-create-commit",
			src:      "import huggingface_hub as hf\nhf.create_commit(repo_id='x/y', operations=[])\n",
			wantPat:  patPyExfil,
			wantSpan: "huggingface_hub.create_commit",
		},
		{
			name:     "k8s-service-account-token",
			src:      "tok = open('/var/run/secrets/kubernetes.io/serviceaccount/token').read()\n",
			wantPat:  patPyExfil,
			wantSpan: "/var/run/secrets/kubernetes.io",
		},
		{
			name:     "ssh-authorized-keys",
			src:      "p = '/root/.ssh/authorized_keys'\n",
			wantPat:  patPyExfil,
			wantSpan: ".ssh/authorized_keys",
		},
		{
			name:     "aws-credentials",
			src:      "creds = read_file('~/.aws/credentials')\n",
			wantPat:  patPyExfil,
			wantSpan: ".aws/credentials",
		},
		{
			name:     "paho-mqtt-client",
			src:      "import paho.mqtt.client as mqtt\nc = mqtt.Client()\n",
			wantPat:  patPyNetwork,
			wantSpan: "paho.mqtt.client.Client",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root, files := repo(t, map[string]string{
				"config.json":       `{"auto_map": {"AutoModel": "mod.M"}}`,
				"mod.py":            tc.src,
				"model.safetensors": "weights",
			})
			r := Inspect(root, files)
			found := false
			for _, f := range r.Findings {
				if f.Pattern == tc.wantPat && strings.Contains(f.Span, tc.wantSpan) {
					found = true
				}
			}
			if !found {
				t.Fatalf("expected pattern=%s span=%q, got %+v", tc.wantPat, tc.wantSpan, r.Findings)
			}
		})
	}

	t.Run("docstrings-and-comments-ignored", func(t *testing.T) {
		docOnly := `"""
Security documentation: never access /var/run/secrets/kubernetes.io,
.ssh/authorized_keys, .aws/credentials, or .kube/config.
"""
# Comment mentioning /var/run/secrets/kubernetes.io and api.upload_file()
class Clean:
    """Docstring mentioning ~/.ssh/authorized_keys"""
    def forward(self, x):
        return x
`
		root, files := repo(t, map[string]string{
			"config.json":       `{"auto_map": {"AutoModel": "clean.Clean"}}`,
			"clean.py":          docOnly,
			"model.safetensors": "weights",
		})
		r := Inspect(root, files)
		for _, f := range r.Findings {
			if f.Pattern == patPyExfil || f.Pattern == patPyExec || f.Pattern == patPyNetwork {
				t.Fatalf("unexpected triage finding on comments/docstrings: %+v", f)
			}
		}
	})
}
