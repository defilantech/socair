package chattemplate

import (
	"testing"

	"github.com/defilantech/socair/internal/checks"
)

// TestHardeningM8TemplateNamePathFails covers CVE-2026-9856: named templates
// whose name is not a safe filename (traversal, separator, or special chars)
// must FAIL whether stored in tokenizer_config.json or GGUF metadata.
func TestHardeningM8TemplateNamePathFails(t *testing.T) {
	safeTmpl := "{% for m in messages %}{{ m.content }}{% endfor %}"
	for _, key := range []string{
		"tokenizer_config.json#../../evil",
		"tokenizer_config.json#sub/dir",
		"tokenizer_config.json#..",
		"tokenizer_config.json#foo:bar",
		"../escape",
		"sub/name",
	} {
		r := InspectAll(map[string]string{key: safeTmpl}, nil)
		if r.Status != checks.Fail {
			t.Errorf("%q: status %s, want FAIL", key, r.Status)
			continue
		}
		found := false
		for _, f := range r.Findings {
			if f.Pattern == "template-name-path" {
				found = true
			}
		}
		if !found {
			t.Errorf("%q: findings %+v lack template-name-path", key, r.Findings)
		}
	}

	for _, key := range []string{
		"default",
		"tool_use",
		"rag-v2.1",
		"tokenizer_config.json#tool_use",
		"additional_chat_templates/tool_use.jinja",
	} {
		r := InspectAll(map[string]string{key: safeTmpl}, nil)
		if r.Status == checks.Fail {
			t.Errorf("safe key %q: unexpected FAIL (%v)", key, r.Findings)
		}
	}
}
