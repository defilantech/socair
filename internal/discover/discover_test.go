package discover

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/defilantech/socair/internal/gguf/gguftest"
	"github.com/defilantech/socair/internal/ollama"
)

func TestDiscoverAcrossOllamaHFCacheAndLocal(t *testing.T) {
	// 1. Ollama fixture store.
	ollamaDir := t.TempDir()
	blobs := filepath.Join(ollamaDir, "blobs")
	if err := os.MkdirAll(blobs, 0o755); err != nil {
		t.Fatal(err)
	}
	ggufBytes := gguftest.BuildGGUF(gguftest.Clean())
	sum := sha256.Sum256(ggufBytes)
	h := hex.EncodeToString(sum[:])
	if err := os.WriteFile(filepath.Join(blobs, "sha256-"+h), ggufBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	m := ollama.Manifest{
		SchemaVersion: 2,
		Layers: []ollama.Layer{{
			MediaType: ollama.MediaModel,
			Digest:    "sha256:" + h,
			Size:      int64(len(ggufBytes)),
		}},
	}
	raw, _ := json.Marshal(m)
	ref, _ := ollama.ParseRef("qwen4:q4")
	mp, _ := ollama.ManifestPath(ollamaDir, ref)
	if err := os.MkdirAll(filepath.Dir(mp), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mp, raw, 0o644); err != nil {
		t.Fatal(err)
	}

	// 2. Hugging Face cache fixture with auto_map + pickle hint.
	hfDir := t.TempDir()
	commit := "0123456789abcdef0123456789abcdef01234567"
	snap := filepath.Join(hfDir, "models--acme--demo-llm", "snapshots", commit)
	refs := filepath.Join(hfDir, "models--acme--demo-llm", "refs")
	if err := os.MkdirAll(snap, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(refs, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(refs, "main"), []byte(commit+"\n"), 0o644)
	_ = os.WriteFile(filepath.Join(snap, "config.json"), []byte(`{"model_type":"llama","auto_map":{"AutoModel":"modeling.Demo"}}`), 0o644)
	_ = os.WriteFile(filepath.Join(snap, "pytorch_model.bin"), []byte("not-empty"), 0o644)

	// 3. Local root with a standalone GGUF and a nested model directory.
	localDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(localDir, "standalone.gguf"), ggufBytes, 0o644)
	nestedDir := filepath.Join(localDir, "org", "nested-st")
	if err := os.MkdirAll(nestedDir, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(nestedDir, "config.json"), []byte(`{"model_type":"qwen2"}`), 0o644)
	_ = os.WriteFile(filepath.Join(nestedDir, "model.safetensors"), []byte{2, 0, 0, 0, 0, 0, 0, 0, '{', '}'}, 0o644)

	entries, err := Discover(Options{
		IncludeDefaults: false,
		OllamaDir:       ollamaDir,
		HFCacheDir:      hfDir,
		Roots:           []string{localDir},
	})
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	if len(entries) != 4 {
		t.Fatalf("got %d entries, want 4: %+v", len(entries), entries)
	}

	bySource := map[string]int{}
	foundAutoMap := false
	for _, e := range entries {
		bySource[e.Source]++
		if e.Source == "hf-cache" && e.Name == "acme/demo-llm" {
			for _, hint := range e.Hints {
				if hint == "auto_map remote code" {
					foundAutoMap = true
				}
			}
		}
	}
	if bySource["ollama"] != 1 || bySource["hf-cache"] != 1 || bySource["local"] != 2 {
		t.Fatalf("unexpected source counts: %+v (%+v)", bySource, entries)
	}
	if !foundAutoMap {
		t.Fatalf("expected auto_map remote code hint on hf-cache entry: %+v", entries)
	}
}
