package intake

import (
	"strings"
	"testing"

	"github.com/defilantech/socair/internal/checks"
)

func TestAllowedBaseModelsPolicyParseAndCheck(t *testing.T) {
	p, err := Parse("base.json", []byte(`{`+header+`, "allowed_base_models": ["Meta-Llama/Llama-3.1-8B", "Qwen/*"]}`))
	if err != nil {
		t.Fatalf("Parse valid allowed_base_models: %v", err)
	}

	// Non-adapter artifact: rule is not applicable -> PASS.
	if r := p.Check(Facts{IsAdapter: false}); r.Status != checks.Pass {
		t.Errorf("non-adapter status = %s, want PASS (notes=%s)", r.Status, r.Notes)
	}

	// Exact match (case-insensitive) and Hugging Face URL form -> PASS.
	for _, base := range []string{
		"meta-llama/llama-3.1-8b",
		"https://huggingface.co/Meta-Llama/Llama-3.1-8B",
		"Qwen/Qwen3-32B",
		"https://huggingface.co/qwen/Qwen3-32B/",
	} {
		r := p.Check(Facts{IsAdapter: true, AdapterBase: base})
		if r.Status != checks.Pass {
			t.Errorf("allowed base %q: status = %s, want PASS (notes=%s)", base, r.Status, r.Notes)
		}
	}

	// Disallowed base model -> FAIL base-model-not-allowed.
	for _, base := range []string{"", "untrusted-org/Some-Model", "meta-llama/Llama-3.3-70B"} {
		r := p.Check(Facts{IsAdapter: true, AdapterBase: base})
		if r.Status != checks.Fail {
			t.Errorf("disallowed base %q: status = %s, want FAIL (notes=%s)", base, r.Status, r.Notes)
			continue
		}
		found := false
		for _, f := range r.Findings {
			if f.Pattern == "base-model-not-allowed" {
				found = true
			}
		}
		if !found {
			t.Errorf("disallowed base %q: missing base-model-not-allowed finding: %+v", base, r.Findings)
		}
	}
}

func TestAllowedBaseModelsParseRejectsInvalidEntries(t *testing.T) {
	bad := []string{
		`{` + header + `, "allowed_base_models": ["meta-llama"]}`,
		`{` + header + `, "allowed_base_models": ["https://huggingface.co/meta-llama/x"]}`,
		`{` + header + `, "allowed_base_models": ["*/model"]}`,
		`{` + header + `, "allowed_base_models": []}`,
	}
	for _, raw := range bad {
		if _, err := Parse("bad.json", []byte(raw)); err == nil {
			t.Errorf("Parse(%s) succeeded, want error", raw)
		} else if !strings.HasPrefix(err.Error(), "bad.json: ") {
			t.Errorf("error %q should name policy file", err)
		}
	}
}
