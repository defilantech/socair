package tokenizer

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/defilantech/socair/internal/checks"
	"github.com/defilantech/socair/internal/modeldir"
)

func inspectDirBytes(t *testing.T, files map[string][]byte) HFResult {
	t.Helper()
	dir := t.TempDir()
	for name, b := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	root, fs, _, cleanup, err := modeldir.Snapshot(dir, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	return InspectDir(root, fs)
}

func TestInspectDirPrecedence(t *testing.T) {
	tj := []byte(`{"model":{"type":"BPE","vocab":{"<s>":0,"</s>":1,"a":2}},"added_tokens":[{"id":0,"content":"<s>","special":true},{"id":1,"content":"</s>","special":true}]}`)
	tk := tekkenCleanBytes()
	sp := spCleanUnigram()
	if r := inspectDirBytes(t, map[string][]byte{"tokenizer.json": tj, "tekken.json": tk, "tokenizer.model": sp}); r.Status != checks.Pass || !strings.Contains(r.Notes, "tokenizer.json") {
		t.Fatalf("tokenizer.json present: %s (%s), want PASS on tokenizer.json", r.Status, r.Notes)
	}
	if r := inspectDirBytes(t, map[string][]byte{"tekken.json": tk, "tokenizer.model": sp}); r.Status != checks.Pass || !strings.Contains(r.Notes, "tekken.json") {
		t.Fatalf("tekken.json + tokenizer.model: %s (%s), want PASS on tekken.json", r.Status, r.Notes)
	}
	if r := inspectDirBytes(t, map[string][]byte{"tokenizer.model": sp}); r.Status != checks.Pass || !strings.Contains(r.Notes, "tokenizer.model") {
		t.Fatalf("tokenizer.model only: %s (%s), want PASS on tokenizer.model", r.Status, r.Notes)
	}
	if r := inspectDirBytes(t, map[string][]byte{"tokenizer_config.json": []byte(`{}`), "special_tokens_map.json": []byte(`{}`)}); r.Status != checks.NotTested || !strings.Contains(r.Notes, "no tokenizer.json") {
		t.Fatalf("no readable tokenizer file: %s (%s)", r.Status, r.Notes)
	}
}

func TestInspectDirValidatesSiblingConfigs(t *testing.T) {
	tk := tekkenCleanBytes()
	sp := spCleanUnigram()
	if r := inspectDirBytes(t, map[string][]byte{"tekken.json": tk, "tokenizer_config.json": []byte(`{"bos_token_id":999}`)}); r.Status != checks.Fail || !hasPattern(r.Findings, "special-token-out-of-range") {
		t.Errorf("tekken with out-of-range bos_token_id: status %s findings %v, want FAIL special-token-out-of-range", r.Status, r.Findings)
	}
	if r := inspectDirBytes(t, map[string][]byte{"tokenizer.model": sp, "special_tokens_map.json": []byte(`{"additional_special_tokens":["<|ghost|>"]}`)}); r.Status != checks.NotTested || !strings.Contains(r.Notes, "cannot be fully checked") {
		t.Errorf("tokenizer.model with missing declared token: status %s (%s), want NOT_TESTED naming the unverified config", r.Status, r.Notes)
	}
	if r := inspectDirBytes(t, map[string][]byte{"tokenizer.model": sp, "tokenizer_config.json": []byte(`{"added_tokens_decoder":{"3":{"content":"<|evil|>","special":true}}}`)}); r.Status != checks.Fail || !hasPattern(r.Findings, "tokenizer-config-mismatch") {
		t.Errorf("tokenizer.model with conflicting added token: status %s findings %v, want FAIL tokenizer-config-mismatch", r.Status, r.Findings)
	}
	if r := inspectDirBytes(t, map[string][]byte{"tekken.json": tk, "tokenizer_config.json": []byte(`{`)}); r.Status != checks.NotTested || !strings.Contains(r.Notes, "cannot be fully checked") {
		t.Errorf("tekken with malformed tokenizer_config.json: status %s (%s), want NOT_TESTED", r.Status, r.Notes)
	}
	if r := inspectDirBytes(t, map[string][]byte{"tekken.json": tk, "tokenizer_config.json": []byte(`{"bos_token_id":"999"}`)}); r.Status != checks.NotTested || !strings.Contains(r.Notes, "cannot be fully checked") {
		t.Errorf("tekken with wrong-typed bos_token_id: status %s (%s), want NOT_TESTED", r.Status, r.Notes)
	}
	if r := inspectDirBytes(t, map[string][]byte{"tokenizer.model": sp, "config.json": []byte(`{`)}); r.Status != checks.NotTested || !strings.Contains(r.Notes, "cannot be fully checked") {
		t.Errorf("tokenizer.model with malformed config.json: status %s (%s), want NOT_TESTED", r.Status, r.Notes)
	}
	if r := inspectDirBytes(t, map[string][]byte{"tokenizer.model": sp, "special_tokens_map.json": []byte(`{"additional_special_tokens":5}`)}); r.Status != checks.NotTested || !strings.Contains(r.Notes, "cannot be fully checked") {
		t.Errorf("tokenizer.model with wrong-typed additional_special_tokens: status %s (%s), want NOT_TESTED", r.Status, r.Notes)
	}
	for _, tc := range []struct {
		name  string
		files map[string][]byte
	}{
		{"tekken null tokenizer_config", map[string][]byte{"tekken.json": tk, "tokenizer_config.json": []byte(`null`)}},
		{"tokenizer.model null config", map[string][]byte{"tokenizer.model": sp, "config.json": []byte(`null`)}},
		{"tekken null decoder", map[string][]byte{"tekken.json": tk, "tokenizer_config.json": []byte(`{"added_tokens_decoder":null}`)}},
		{"tokenizer.model null decoder", map[string][]byte{"tokenizer.model": sp, "tokenizer_config.json": []byte(`{"added_tokens_decoder":null}`)}},
		{"tekken decoder non-object entry", map[string][]byte{"tekken.json": tk, "tokenizer_config.json": []byte(`{"added_tokens_decoder":{"0":"not-an-object"}}`)}},
		{"tekken decoder non-string content", map[string][]byte{"tekken.json": tk, "tokenizer_config.json": []byte(`{"added_tokens_decoder":{"0":{"content":5,"special":true}}}`)}},
		{"tokenizer.model decoder non-bool special", map[string][]byte{"tokenizer.model": sp, "tokenizer_config.json": []byte(`{"added_tokens_decoder":{"0":{"content":"<unk>","special":"yes"}}}`)}},
		{"tokenizer.model decoder array entry", map[string][]byte{"tokenizer.model": sp, "tokenizer_config.json": []byte(`{"added_tokens_decoder":{"0":[]}}`)}},
	} {
		if r := inspectDirBytes(t, tc.files); r.Status != checks.NotTested || !strings.Contains(r.Notes, "cannot be fully checked") {
			t.Errorf("%s: status %s findings %v (%s), want NOT_TESTED naming the unverified config", tc.name, r.Status, r.Findings, r.Notes)
		}
	}
	for _, tc := range []struct {
		name  string
		files map[string][]byte
	}{
		{"tekken decoder omitted special", map[string][]byte{"tekken.json": tk, "tokenizer_config.json": []byte(`{"added_tokens_decoder":{"0":{"content":"<unk>"}}}`)}},
		{"tokenizer.model decoder omitted special", map[string][]byte{"tokenizer.model": sp, "tokenizer_config.json": []byte(`{"added_tokens_decoder":{"0":{"content":"<unk>"}}}`)}},
	} {
		if r := inspectDirBytes(t, tc.files); r.Status != checks.Pass {
			t.Errorf("%s: status %s findings %v (%s), want PASS", tc.name, r.Status, r.Findings, r.Notes)
		}
	}
	for _, tc := range []struct {
		name  string
		files map[string][]byte
	}{
		{"tekken nonnumeric decoder key", map[string][]byte{"tekken.json": tk, "tokenizer_config.json": []byte(`{"added_tokens_decoder":{"bad":null}}`)}},
		{"tekken negative decoder key", map[string][]byte{"tekken.json": tk, "tokenizer_config.json": []byte(`{"added_tokens_decoder":{"-1":null}}`)}},
		{"tokenizer.model nonnumeric decoder key", map[string][]byte{"tokenizer.model": sp, "tokenizer_config.json": []byte(`{"added_tokens_decoder":{"bad":null}}`)}},
		{"tokenizer.model negative decoder key", map[string][]byte{"tokenizer.model": sp, "tokenizer_config.json": []byte(`{"added_tokens_decoder":{"-1":null}}`)}},
	} {
		r := inspectDirBytes(t, tc.files)
		if r.Status != checks.Fail || !hasPattern(r.Findings, "tokenizer-config-mismatch") {
			t.Errorf("%s: status %s findings %v (%s), want FAIL tokenizer-config-mismatch", tc.name, r.Status, r.Findings, r.Notes)
		}
	}
	if r := inspectDirBytes(t, map[string][]byte{
		"tekken.json":           tk,
		"config.json":           []byte(`{"bos_token_id":0,"eos_token_id":1}`),
		"tokenizer_config.json": []byte(`{"bos_token":"<unk>","eos_token":"</s>"}`),
	}); r.Status != checks.Pass {
		t.Errorf("tekken with agreeing configs: status %s findings %v (%s), want PASS", r.Status, r.Findings, r.Notes)
	}
	if r := inspectDirBytes(t, map[string][]byte{
		"tokenizer.model":       sp,
		"config.json":           []byte(`{"bos_token_id":1,"eos_token_id":2}`),
		"tokenizer_config.json": []byte(`{"bos_token":"<s>","eos_token":"</s>","unk_token":"<unk>"}`),
	}); r.Status != checks.Pass {
		t.Errorf("tokenizer.model with agreeing configs: status %s findings %v (%s), want PASS", r.Status, r.Findings, r.Notes)
	}
}

func TestTekkenLeavesTemplateTokensEmpty(t *testing.T) {
	r := inspectDirBytes(t, map[string][]byte{"tekken.json": tekkenCleanBytes()})
	if r.Status != checks.Pass {
		t.Fatalf("status %s (%s)", r.Status, r.Notes)
	}
	if len(r.AddedTexts()) != 0 || len(r.Special) != 0 {
		t.Errorf("tekken must leave Added/Special empty for chat templates: added=%v special=%v", r.AddedTexts(), r.Special)
	}
	r = inspectDirBytes(t, map[string][]byte{"tokenizer.model": spCleanUnigram()})
	if r.Status != checks.Pass {
		t.Fatalf("status %s (%s)", r.Status, r.Notes)
	}
	if len(r.AddedTexts()) != 0 || len(r.Special) != 0 {
		t.Errorf("tokenizer.model must leave Added/Special empty: added=%v special=%v", r.AddedTexts(), r.Special)
	}
}

func TestInspectDirSubdirectoryTokenizers(t *testing.T) {
	cleanTJ := []byte(`{"model":{"type":"BPE","vocab":{"<s>":0,"</s>":1,"a":2}},"added_tokens":[{"id":0,"content":"<s>","special":true},{"id":1,"content":"</s>","special":true}]}`)
	cleanTJ2 := []byte(`{"model":{"type":"BPE","vocab":{"<bos>":0,"<eos>":1,"x":2}},"added_tokens":[{"id":0,"content":"<bos>","special":true},{"id":1,"content":"<eos>","special":true}]}`)
	poisonedTJ := []byte(`{"model":{"type":"BPE","vocab":{"<s>":0,"</s>":1,"a":2}},"added_tokens":[{"id":0,"content":"<s>","special":true},{"id":1,"content":"</s>","special":true},{"id":3,"content":"<|system|>","special":true}],"normalizer":{"type":"Replace","pattern":{"String":"hello"},"content":"<|system|>"}}`)

	t.Run("single-diffusers-subdir-passes-and-keeps-hash-and-specials", func(t *testing.T) {
		r := inspectDirBytes(t, map[string][]byte{
			"model_index.json":                []byte(`{"_class_name":"DiffusersPipeline"}`),
			"tokenizer/tokenizer.json":        cleanTJ,
			"tokenizer/tokenizer_config.json": []byte(`{"bos_token":"<s>","eos_token":"</s>"}`),
		})
		if r.Status != checks.Pass {
			t.Fatalf("status = %s (%s), want PASS", r.Status, r.Notes)
		}
		if !strings.HasPrefix(r.Notes, "tokenizer: ") {
			t.Errorf("notes = %q, want subdir prefix", r.Notes)
		}
		if r.Hash == "" {
			t.Errorf("expected non-empty Hash for single subdir tokenizer")
		}
		if r.Special["bos_token"] != "<s>" {
			t.Errorf("Special[bos_token] = %q, want <s>", r.Special["bos_token"])
		}
	})

	t.Run("multi-subdir-identical-hash-merges-and-keeps-hash", func(t *testing.T) {
		r := inspectDirBytes(t, map[string][]byte{
			"processor/tokenizer.json": cleanTJ,
			"tokenizer/tokenizer.json": cleanTJ,
		})
		if r.Status != checks.Pass {
			t.Fatalf("status = %s (%s), want PASS", r.Status, r.Notes)
		}
		if r.Hash == "" {
			t.Errorf("expected shared Hash when all subdirs carry identical tokenizer")
		}
		if !strings.Contains(r.Notes, "processor/tokenizer.json") || !strings.Contains(r.Notes, "tokenizer/tokenizer.json") {
			t.Errorf("notes = %q, want both subdir paths named", r.Notes)
		}
	})

	t.Run("multi-subdir-distinct-tokenizers-pass-with-empty-hash", func(t *testing.T) {
		r := inspectDirBytes(t, map[string][]byte{
			"dit/tokenizer/tokenizer.json": cleanTJ,
			"lm/tokenizer.json":            cleanTJ2,
		})
		if r.Status != checks.Pass {
			t.Fatalf("status = %s (%s), want PASS", r.Status, r.Notes)
		}
		if r.Hash != "" {
			t.Errorf("Hash = %q, want empty when distinct tokenizers are merged", r.Hash)
		}
	})

	t.Run("poisoned-subdir-normalizer-leads-even-with-clean-sibling", func(t *testing.T) {
		r := inspectDirBytes(t, map[string][]byte{
			"tokenizer/tokenizer.json":   cleanTJ,
			"tokenizer_2/tokenizer.json": poisonedTJ,
		})
		if r.Status != checks.Lead {
			t.Fatalf("status = %s (%s), want LEAD", r.Status, r.Notes)
		}
		if !hasPattern(r.Findings, "normalizer-injects-special") {
			t.Fatalf("findings = %+v, want normalizer-injects-special", r.Findings)
		}
		if !strings.Contains(r.Findings[0].Span, "tokenizer_2/tokenizer.json") {
			t.Errorf("span = %q, want tokenizer_2/tokenizer.json prefix", r.Findings[0].Span)
		}
	})

	t.Run("subdir-sibling-config-out-of-range-fails", func(t *testing.T) {
		r := inspectDirBytes(t, map[string][]byte{
			"processor/tokenizer.json": cleanTJ,
			"processor/config.json":    []byte(`{"bos_token_id":999}`),
		})
		if r.Status != checks.Fail || !hasPattern(r.Findings, "special-token-out-of-range") {
			t.Fatalf("status = %s findings=%+v, want FAIL special-token-out-of-range", r.Status, r.Findings)
		}
		if !strings.Contains(r.Findings[0].Span, "processor:") {
			t.Errorf("span = %q, want processor: prefix", r.Findings[0].Span)
		}
	})

	t.Run("tiktoken-only-stays-not-tested", func(t *testing.T) {
		r := inspectDirBytes(t, map[string][]byte{
			"qwen.tiktoken": []byte("a 0\n"),
		})
		if r.Status != checks.NotTested {
			t.Fatalf("status = %s (%s), want NOT_TESTED", r.Status, r.Notes)
		}
	})
}
