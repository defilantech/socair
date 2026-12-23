package modeldir

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestHardeningM12SymlinkEscapeFlagged verifies that symlinks inside the model
// directory or into the Hugging Face cache's sibling blobs/ directory are
// followed, while a symlink escaping outside both is flagged Escape=true and
// never copied into the snapshot.
func TestHardeningM12SymlinkEscapeFlagged(t *testing.T) {
	outside := t.TempDir()
	secret := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(secret, []byte("top-secret-host-data"), 0o600); err != nil {
		t.Fatal(err)
	}

	root := t.TempDir()
	write(t, root, "blobs/abc", "good-weights")
	snapDir := filepath.Join(root, "snapshots", "rev")
	write(t, snapDir, "config.json", `{"model_type":"llama"}`)
	if err := os.Symlink(filepath.Join(root, "blobs", "abc"), filepath.Join(snapDir, "model.safetensors")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(snapDir, "config.json"), filepath.Join(snapDir, "config_link.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, filepath.Join(snapDir, "escape.txt")); err != nil {
		t.Fatal(err)
	}

	snap, files, excluded, cleanup, err := Snapshot(snapDir, t.TempDir())
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	defer cleanup()

	// config.json, config_link.json, and model.safetensors are copied; escape.txt is not.
	if len(files) != 3 {
		t.Fatalf("files = %+v, want 3 safe files", files)
	}
	if _, err := os.Stat(filepath.Join(snap, "escape.txt")); !os.IsNotExist(err) {
		t.Fatalf("escaped symlink must not be copied into snapshot")
	}
	if len(excluded) != 1 || !excluded[0].Escape || excluded[0].Path != "escape.txt" {
		t.Fatalf("excluded = %+v, want Escape=true for escape.txt", excluded)
	}
	if strings.Contains(excluded[0].Reason, outside) {
		t.Fatalf("escape reason leaked host path: %q", excluded[0].Reason)
	}
}

// TestDictChatTemplatesDecoded verifies M8: a dict-valued chat_template in
// tokenizer_config.json is decoded into named templates so path-traversal keys
// are inspected rather than silently treated as non-string.
func TestDictChatTemplatesDecoded(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "tokenizer_config.json", `{"chat_template":{"default":"{{ messages[0].content }}","../../evil":"hi"}}`)
	snap, files, _, cleanup, err := Snapshot(dir, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	tmpls, nonString, unread := ChatTemplates(snap, files)
	if len(nonString) != 0 || len(unread) != 0 {
		t.Fatalf("nonString=%v unread=%v, want empty", nonString, unread)
	}
	if tmpls["tokenizer_config.json#../../evil"] != "hi" || tmpls["tokenizer_config.json#default"] == "" {
		t.Fatalf("decoded templates = %+v", tmpls)
	}
}
