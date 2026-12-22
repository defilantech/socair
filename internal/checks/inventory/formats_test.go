package inventory

import (
	"archive/zip"
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/defilantech/socair/internal/checks"
)

// TestCompressedWrappersAndCodeBundles covers #165: compressed wrappers
// (7z/xz/bzip2/zstd/tar), llamafile, and TorchServe .mar archives (with LEAD
// when carrying .py handlers) are explicitly named and never pass silently.
func TestCompressedWrappersAndCodeBundles(t *testing.T) {
	t.Run("7z and xz wrappers are named as unscanned archives (NOT_TESTED)", func(t *testing.T) {
		for name, head := range map[string][]byte{
			"weights.7z":  {0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c, 0x00, 0x04},
			"weights.xz":  {0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, 0x00, 0x00},
			"weights.bz2": []byte("BZh91AY&SY"),
			"weights.zst": {0x28, 0xb5, 0x2f, 0xfd, 0x00, 0x00},
		} {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, name), head, 0o600); err != nil {
				t.Fatal(err)
			}
			r := InspectRepo(dir, nil)
			if r.Status != checks.NotTested || !strings.Contains(r.Notes, name) {
				t.Errorf("%s: status %s notes %q, want NOT_TESTED naming archive", name, r.Status, r.Notes)
			}
		}
	})

	t.Run("llamafile is named as code and weights (NOT_TESTED)", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "model.llamafile"), []byte("MZqFpD='#!/bin/sh'\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		r := InspectRepo(dir, nil)
		if r.Status != checks.NotTested || !strings.Contains(r.Notes, "code and weights") {
			t.Fatalf("status %s notes %q, want NOT_TESTED naming llamafile code and weights", r.Status, r.Notes)
		}
	})

	t.Run("TorchServe .mar with .py handler is LEAD", func(t *testing.T) {
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		m, _ := zw.Create("MAR-INF/MANIFEST.json")
		_, _ = m.Write([]byte(`{"model":{"handler":"handler.py"}}`))
		h, _ := zw.Create("handler.py")
		_, _ = h.Write([]byte("def handle(data, ctx): pass\n"))
		_ = zw.Close()

		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "model.mar"), buf.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
		r := InspectRepo(dir, nil)
		if r.Status != checks.Lead || len(r.Findings) == 0 || r.Findings[0].Pattern != "torchserve-mar-handler" {
			t.Fatalf("status %s findings %+v (%s), want LEAD torchserve-mar-handler", r.Status, r.Findings, r.Notes)
		}
	})
}
