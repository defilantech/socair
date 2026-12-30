package inventory

import (
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/defilantech/socair/internal/checks"
)

func TestInspectRepoEntriesMatchesInspectRepo(t *testing.T) {
	root := t.TempDir()
	files := map[string][]byte{
		"config.json":       []byte(`{"url":"http://169.254.169.254/latest"}`),
		"sub/script.py":     []byte("print('hi')\n"),
		"bin/helper":        append([]byte("\x7fELF\x02\x01\x01"), make([]byte, 64)...),
		"archive.zip":       []byte("PK\x03\x04not really a zip but zip magic enough"),
		"model.safetensors": []byte("weights"),
	}
	for rel, body := range files {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, body, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	read := map[string]checks.ArchiveRead{
		"archive.zip": {By: "test", Read: "all entries"},
	}
	oracle := InspectRepo(root, read)
	var entries []RepoEntry
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		entries = append(entries, ListFile(p, filepath.ToSlash(rel)))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	got := InspectRepoEntries(root, entries, read)
	if got.Status != oracle.Status || got.Notes != oracle.Notes || len(got.Findings) != len(oracle.Findings) {
		t.Fatalf("entries listing differs\n got: %+v\nwant: %+v", got, oracle)
	}
	for i := range got.Findings {
		if got.Findings[i] != oracle.Findings[i] {
			t.Fatalf("finding %d: %+v, want %+v", i, got.Findings[i], oracle.Findings[i])
		}
	}
}
