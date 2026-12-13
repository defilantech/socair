package ollama

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/defilantech/socair/internal/gguf/gguftest"
)

func TestParseRef(t *testing.T) {
	cases := []struct {
		in   string
		want Ref
		str  string
	}{
		{"llama3.2", Ref{DefaultRegistry, DefaultNamespace, "llama3.2", "latest"}, "llama3.2:latest"},
		{"llama3.2:3b", Ref{DefaultRegistry, DefaultNamespace, "llama3.2", "3b"}, "llama3.2:3b"},
		{"org/qwen4:Q4_K_M", Ref{DefaultRegistry, "org", "qwen4", "Q4_K_M"}, "org/qwen4:Q4_K_M"},
		{"hf.co/unsloth/Qwen4:UD-Q4_K_XL", Ref{"hf.co", "unsloth", "Qwen4", "UD-Q4_K_XL"}, "hf.co/unsloth/Qwen4:UD-Q4_K_XL"},
		{"localhost:5000/team/model:v1", Ref{"localhost:5000", "team", "model", "v1"}, "localhost:5000/team/model:v1"},
		{"localhost:5000/team/model", Ref{"localhost:5000", "team", "model", "latest"}, "localhost:5000/team/model:latest"},
	}
	for _, tc := range cases {
		got, err := ParseRef(tc.in)
		if err != nil {
			t.Fatalf("ParseRef(%q) err = %v", tc.in, err)
		}
		if got != tc.want {
			t.Errorf("ParseRef(%q) = %+v, want %+v", tc.in, got, tc.want)
		}
		if got.String() != tc.str {
			t.Errorf("ParseRef(%q).String() = %q, want %q", tc.in, got.String(), tc.str)
		}
	}

	for _, bad := range []string{"", "../etc/passwd", "a/b/c/d", "model:", "a\\b", "reg/ns/../m:t"} {
		if _, err := ParseRef(bad); err == nil {
			t.Errorf("ParseRef(%q) unexpectedly succeeded", bad)
		}
	}
}

func writeFixtureStore(t *testing.T, modelBytes, tmplBytes, sysBytes, paramsBytes, licenseBytes []byte) (string, Ref, string) {
	t.Helper()
	root := t.TempDir()
	blobs := filepath.Join(root, "blobs")
	if err := os.MkdirAll(blobs, 0o755); err != nil {
		t.Fatal(err)
	}
	addBlob := func(media string, b []byte) (Layer, string) {
		sum := sha256.Sum256(b)
		h := hex.EncodeToString(sum[:])
		bp := filepath.Join(blobs, "sha256-"+h)
		if err := os.WriteFile(bp, b, 0o644); err != nil {
			t.Fatal(err)
		}
		return Layer{MediaType: media, Digest: "sha256:" + h, Size: int64(len(b))}, bp
	}

	cfgLayer, _ := addBlob("application/vnd.docker.container.image.v1+json", []byte(`{"model_format":"gguf"}`))
	modelLayer, modelBlobPath := addBlob(MediaModel, modelBytes)
	layers := []Layer{modelLayer}
	if tmplBytes != nil {
		l, _ := addBlob(MediaTemplate, tmplBytes)
		layers = append(layers, l)
	}
	if sysBytes != nil {
		l, _ := addBlob(MediaSystem, sysBytes)
		layers = append(layers, l)
	}
	if paramsBytes != nil {
		l, _ := addBlob(MediaParams, paramsBytes)
		layers = append(layers, l)
	}
	if licenseBytes != nil {
		l, _ := addBlob(MediaLicense, licenseBytes)
		layers = append(layers, l)
	}

	m := Manifest{
		SchemaVersion: 2,
		MediaType:     "application/vnd.docker.distribution.manifest.v2+json",
		Config:        &cfgLayer,
		Layers:        layers,
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	ref, err := ParseRef("testmodel:q4")
	if err != nil {
		t.Fatal(err)
	}
	mp, err := ManifestPath(root, ref)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(mp), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mp, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	return root, ref, modelBlobPath
}

func TestMaterializeAndList(t *testing.T) {
	ggufBytes := gguftest.BuildGGUF(gguftest.Clean())
	root, ref, _ := writeFixtureStore(t,
		ggufBytes,
		[]byte(`{{- if .System }}<|system|>{{ .System }}<|end|>{{- end }}{{ .Prompt }}`),
		[]byte(`You are a helpful assistant.`),
		[]byte(`{"temperature":0.7,"stop":["<|end|>"]}`),
		[]byte("MIT License\n"),
	)

	entries, err := List(root)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(entries) != 1 || entries[0].Ref != ref || !entries[0].HasTemplate || !entries[0].HasSystem || entries[0].MissingBlobs != 0 {
		t.Fatalf("unexpected List result: %+v", entries)
	}

	dst := filepath.Join(t.TempDir(), "staged")
	mat, err := Materialize(root, ref, dst)
	if err != nil {
		t.Fatalf("Materialize: %v", err)
	}
	wantNames := map[string]bool{
		"ollama_manifest.json":   true,
		"ollama_config.json":     true,
		"model.gguf":             true,
		"ollama_template.gotmpl": true,
		"ollama_system.txt":      true,
		"ollama_params.json":     true,
		"LICENSE":                true,
	}
	for _, f := range mat.Files {
		delete(wantNames, f.Name)
		if _, err := os.Stat(filepath.Join(dst, f.Name)); err != nil {
			t.Errorf("missing materialized file %s: %v", f.Name, err)
		}
	}
	if len(wantNames) != 0 {
		t.Errorf("unmaterialized expected files: %v", wantNames)
	}
}

// Falsification (#76): a blob whose content does not match its manifest digest
// is refused.
func TestMaterializeRefusesTamperedBlob(t *testing.T) {
	ggufBytes := gguftest.BuildGGUF(gguftest.Clean())
	root, ref, modelBlobPath := writeFixtureStore(t, ggufBytes, []byte("{{ .Prompt }}"), nil, nil, nil)

	// Flip 1 byte in the model blob while keeping the same file size so only
	// SHA-256 verification catches it.
	tampered := append([]byte(nil), ggufBytes...)
	tampered[len(tampered)-1] ^= 0xFF
	if err := os.WriteFile(modelBlobPath, tampered, 0o644); err != nil {
		t.Fatal(err)
	}

	dst := filepath.Join(t.TempDir(), "staged")
	_, err := Materialize(root, ref, dst)
	if err == nil {
		t.Fatal("Materialize succeeded on a tampered blob; want digest mismatch error")
	}
	if !strings.Contains(err.Error(), "digest mismatch") {
		t.Fatalf("unexpected error: %v", err)
	}
}
