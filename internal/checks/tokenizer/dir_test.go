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
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o644); err != nil {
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
