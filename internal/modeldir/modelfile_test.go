package modeldir

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseModelfileAndChatTemplates(t *testing.T) {
	dir := t.TempDir()
	modelfile := `# Standalone Ollama Modelfile shipped in a GGUF repo
FROM ./model.gguf
PARAMETER temperature 0.7
LICENSE """
Apache 2.0
TEMPLATE not a real directive inside license
SYSTEM not a real directive inside license
"""
SYSTEM """You are a helpful coding assistant."""
MESSAGE system "Always respond concisely."
TEMPLATE """{{- if .System }}<|im_start|>system
{{ .System }}<|im_end|>
{{ end }}{{- range .Messages }}<|im_start|>{{ .Role }}
{{ .Content }}<|im_end|>
{{ end }}<|im_start|>assistant
"""
`
	if err := os.WriteFile(filepath.Join(dir, "Modelfile"), []byte(modelfile), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "alt.Modelfile"), []byte("FROM ./model.gguf\nPARAMETER num_ctx 4096\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	snap, files, _, cleanup, err := Snapshot(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()

	for _, f := range files {
		if f.Path == "Modelfile" || f.Path == "alt.Modelfile" {
			if f.Role != RoleTemplate {
				t.Errorf("%s role = %q, want %q", f.Path, f.Role, RoleTemplate)
			}
		}
	}

	tmpls, nonString, unread := ChatTemplates(snap, files)
	if len(nonString) != 0 || len(unread) != 0 {
		t.Fatalf("unexpected nonString=%v unread=%v", nonString, unread)
	}
	if got := tmpls["Modelfile#template.gotmpl"]; !strings.Contains(got, "{{ .System }}") {
		t.Fatalf("missing Modelfile TEMPLATE, got %q", got)
	}
	if got := tmpls["Modelfile#ollama_system.txt"]; got != "You are a helpful coding assistant." {
		t.Fatalf("Modelfile SYSTEM = %q", got)
	}
	if got := tmpls["Modelfile#system_2#ollama_system.txt"]; got != "Always respond concisely." {
		t.Fatalf("Modelfile MESSAGE = %q", got)
	}
	if len(tmpls) != 3 {
		t.Fatalf("expected exactly 3 sections (ignoring LICENSE fake directives and alt.Modelfile), got %d: %v", len(tmpls), tmpls)
	}
}

func TestParseModelfileUnterminatedRecordedUnread(t *testing.T) {
	dir := t.TempDir()
	bad := "FROM ./model.gguf\nTEMPLATE \"\"\"unterminated\n"
	if err := os.WriteFile(filepath.Join(dir, "Modelfile"), []byte(bad), 0o600); err != nil {
		t.Fatal(err)
	}
	snap, files, _, cleanup, err := Snapshot(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()

	_, _, unread := ChatTemplates(snap, files)
	if len(unread) != 1 || !strings.Contains(unread[0], "Modelfile") {
		t.Fatalf("expected unread error for unterminated Modelfile, got %v", unread)
	}
}
