package tokenizer

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/defilantech/socair/internal/checks"
	"github.com/defilantech/socair/internal/gguf/gguftest"
	"github.com/defilantech/socair/internal/modeldir"
)

// TestHardeningM9BPEMergeValidation covers CVE-2026-85670: a BPE merge whose
// concatenated result is absent from the vocabulary or exceeds the longest
// vocabulary token must FAIL. Valid string and tuple merges must PASS.
func TestHardeningM9BPEMergeValidation(t *testing.T) {
	t.Run("valid string and tuple merges pass", func(t *testing.T) {
		for name, merges := range map[string]any{
			"string": []any{"▁ h", "▁h i"},
			"tuple":  []any{[]any{"▁", "h"}, []any{"▁h", "i"}},
		} {
			f := cleanTokenizer()
			vocab := tj(f)["model"].(map[string]any)["vocab"].(map[string]any)
			vocab["▁"] = 6
			vocab["h"] = 7
			vocab["i"] = 8
			vocab["▁h"] = 9
			tj(f)["model"].(map[string]any)["merges"] = merges
			if r := inspect(t, f); r.Status != checks.Pass {
				t.Errorf("%s: status %s findings %v, want PASS", name, r.Status, r.Findings)
			}
		}
	})

	t.Run("merge producing out-of-vocab or overlong token fails", func(t *testing.T) {
		for name, merges := range map[string]any{
			"missing string merge": []any{"▁hi ▁there"},
			"missing tuple merge":  []any{[]any{"▁hi", "▁there"}},
		} {
			f := cleanTokenizer()
			tj(f)["model"].(map[string]any)["merges"] = merges
			r := inspect(t, f)
			if r.Status != checks.Fail || !hasPattern(r.Findings, "tokenizer-merge-invalid") {
				t.Errorf("%s: status %s findings %v, want FAIL tokenizer-merge-invalid", name, r.Status, r.Findings)
			}
		}
	})
}

// TestHardeningBijectionDuplicateTokensFail verifies reference-free bijection
// checks: duplicate token strings in HF JSON vocab, Unigram vocab, added_tokens,
// or GGUF vocab must FAIL.
func TestHardeningBijectionDuplicateTokensFail(t *testing.T) {
	t.Run("duplicate JSON key in HF vocab", func(t *testing.T) {
		dir := t.TempDir()
		raw := `{"model":{"type":"BPE","vocab":{"<unk>":0,"<s>":1,"dup":2,"dup":3}},"added_tokens":[]}`
		if err := os.WriteFile(filepath.Join(dir, "tokenizer.json"), []byte(raw), 0o644); err != nil {
			t.Fatal(err)
		}
		root, fs, _, cleanup, err := modeldir.Snapshot(dir, t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		defer cleanup()
		r := InspectHF(root, fs)
		if r.Status != checks.Fail || !hasPattern(r.Findings, "tokenizer-duplicate-token") {
			t.Fatalf("status %s findings %v, want FAIL tokenizer-duplicate-token", r.Status, r.Findings)
		}
	})

	t.Run("duplicate piece in Unigram vocab", func(t *testing.T) {
		f := map[string]any{
			"tokenizer.json": map[string]any{
				"model": map[string]any{
					"type":  "Unigram",
					"vocab": []any{[]any{"<unk>", 0.0}, []any{"▁hi", -1.0}, []any{"▁hi", -2.0}},
				},
				"added_tokens": []any{},
			},
		}
		r := inspect(t, f)
		if r.Status != checks.Fail || !hasPattern(r.Findings, "tokenizer-duplicate-token") {
			t.Fatalf("status %s findings %v, want FAIL tokenizer-duplicate-token", r.Status, r.Findings)
		}
	})

	t.Run("added token duplicates vocab token under different id", func(t *testing.T) {
		f := cleanTokenizer()
		tj(f)["added_tokens"] = append(tj(f)["added_tokens"].([]any), map[string]any{"id": 9, "content": "▁hi", "special": false})
		r := inspect(t, f)
		if r.Status != checks.Fail || !hasPattern(r.Findings, "tokenizer-duplicate-token") {
			t.Fatalf("status %s findings %v, want FAIL tokenizer-duplicate-token", r.Status, r.Findings)
		}
	})

	t.Run("duplicate non-empty token in GGUF vocab", func(t *testing.T) {
		kvs := replace(gguftest.Vocab(), gguftest.StrArray("tokenizer.ggml.tokens", "<s>", "</s>", "hello", "hello"))
		r := InspectGGUF("llama", tokenizerOf(t, kvs), nil)
		if r.Status != checks.Fail || !hasPattern(r.Findings, "tokenizer-duplicate-token") {
			t.Fatalf("status %s findings %v, want FAIL tokenizer-duplicate-token", r.Status, r.Findings)
		}
	})
}

// TestHardeningURLShapedTokensLead verifies the HiddenLayer 2026
// tokenizer-tampering check: URL/host:port/query tokens are a LEAD, while
// ordinary BPE fragments like "://" and "https://" pass cleanly.
func TestHardeningURLShapedTokensLead(t *testing.T) {
	t.Run("benign scheme fragments pass", func(t *testing.T) {
		f := cleanTokenizer()
		vocab := tj(f)["model"].(map[string]any)["vocab"].(map[string]any)
		vocab["://"] = 6
		vocab["http://"] = 7
		vocab["https://"] = 8
		vocab["https://www."] = 9
		if r := inspect(t, f); r.Status != checks.Pass {
			t.Fatalf("benign URL fragments flagged: status %s findings %v", r.Status, r.Findings)
		}
	})

	t.Run("host:port/query token in HF tokenizer is LEAD", func(t *testing.T) {
		f := cleanTokenizer()
		tj(f)["model"].(map[string]any)["vocab"].(map[string]any)["://localhost:6000/?new=https://"] = 6
		r := inspect(t, f)
		if r.Status != checks.Lead || !hasPattern(r.Findings, "tokenizer-url-token") {
			t.Fatalf("status %s findings %v, want LEAD tokenizer-url-token", r.Status, r.Findings)
		}
	})

	t.Run("host:port/query token in GGUF tokenizer is LEAD", func(t *testing.T) {
		kvs := replace(gguftest.Vocab(), gguftest.StrArray("tokenizer.ggml.tokens", "<s>", "</s>", "://localhost:6000/?new=https://", "world"))
		r := InspectGGUF("llama", tokenizerOf(t, kvs), nil)
		if r.Status != checks.Lead || !hasPattern(r.Findings, "tokenizer-url-token") {
			t.Fatalf("status %s findings %v, want LEAD tokenizer-url-token", r.Status, r.Findings)
		}
	})

	t.Run("BPE continuing_subword_prefix merges pass", func(t *testing.T) {
		f := cleanTokenizer()
		model := tj(f)["model"].(map[string]any)
		model["continuing_subword_prefix"] = "##"
		vocab := model["vocab"].(map[string]any)
		vocab["un"] = 6
		vocab["##able"] = 7
		vocab["unable"] = 8
		model["merges"] = []any{"un ##able"}
		if r := inspect(t, f); r.Status != checks.Pass {
			t.Fatalf("valid prefixed BPE merge flagged: status %s findings %v", r.Status, r.Findings)
		}
	})
}
