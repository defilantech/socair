package modeldir

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/defilantech/socair/internal/diskfree"
)

func hexDigest(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func TestPlanDirMatchesSnapshotWalk(t *testing.T) {
	dir := t.TempDir()
	for rel, body := range map[string]string{
		"config.json":          `{"model_type":"llama"}`,
		"model.safetensors":    "weights",
		"sub/extra.bin":        "more",
		".cache/huggingface/x": "metadata",
	} {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	plan, err := PlanDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Files) != 3 || len(plan.Order) != 3 {
		t.Fatalf("plan files %d order %d, want 3 each", len(plan.Files), len(plan.Order))
	}
	for i := 1; i < len(plan.Files); i++ {
		if plan.Files[i-1].Path >= plan.Files[i].Path {
			t.Fatalf("plan Files not sorted: %q >= %q", plan.Files[i-1].Path, plan.Files[i].Path)
		}
	}
	for _, f := range plan.Files {
		if f.SHA256 != "" || f.Size == 0 || f.Role == "" {
			t.Fatalf("plan file %+v: want size and role, empty hash", f)
		}
	}
	excluded, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range excluded {
		if e.Name() == ".cache" {
			if len(plan.Excluded) == 0 || plan.Excluded[0].Path != ".cache/" {
				t.Fatalf("plan excluded = %+v, want .cache/", plan.Excluded)
			}
		}
	}
}

func TestCreateSnapshotRefusesShortVolume(t *testing.T) {
	prev := diskfree.Available
	diskfree.Available = func(string) (uint64, bool) { return 10, true }
	t.Cleanup(func() { diskfree.Available = prev })
	tmp := t.TempDir()
	_, _, err := CreateSnapshot(tmp, 100)
	var short *diskfree.ShortError
	if !errors.As(err, &short) {
		t.Fatalf("err = %v, want *diskfree.ShortError", err)
	}
	if left, _ := os.ReadDir(tmp); len(left) != 0 {
		t.Fatalf("a refused CreateSnapshot must not create a directory: %v", left)
	}
}

func TestCopyAndRemoveFile(t *testing.T) {
	dir := t.TempDir()
	body := "weights"
	if err := os.WriteFile(filepath.Join(dir, "model.safetensors"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	root, cleanup, err := CreateSnapshot(t.TempDir(), 100)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	plan, err := PlanDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	cp, err := NewCopier(dir, root, plan)
	if err != nil {
		t.Fatal(err)
	}
	sha, size, err := cp.Copy(File{Path: "model.safetensors"})
	if err != nil {
		t.Fatal(err)
	}
	if sha != hexDigest(body) || size != int64(len(body)) {
		t.Fatalf("sha %s size %d, want %s %d", sha, size, hexDigest(body), len(body))
	}
	p := filepath.Join(root, "model.safetensors")
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if perm := fi.Mode().Perm(); perm&0o222 != 0 || (runtime.GOOS != "windows" && perm != 0o400) {
		t.Fatalf("copy perm %o, want read-only", perm)
	}
	if err := RemoveFile(root, "model.safetensors"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Fatalf("copy remains after RemoveFile: %v", err)
	}
}

func TestStreamDigestMatchesSnapshotDigest(t *testing.T) {
	dir := t.TempDir()
	for rel, body := range map[string]string{
		"a.safetensors": "one",
		"config.json":   `{}`,
		"sub/b.bin":     "two",
	} {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	_, oracle, _, oracleCleanup, err := Snapshot(dir, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer oracleCleanup()

	plan, err := PlanDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var need int64
	for _, f := range plan.Files {
		need += f.Size
	}
	root, cleanup, err := CreateSnapshot(t.TempDir(), need)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	cp, err := NewCopier(dir, root, plan)
	if err != nil {
		t.Fatal(err)
	}
	byPath := map[string]File{}
	for _, pf := range plan.Order {
		sha, size, err := cp.Copy(pf)
		if err != nil {
			t.Fatal(err)
		}
		f := pf
		f.SHA256, f.Size = sha, size
		byPath[f.Path] = f
	}
	var files []File
	for _, f := range plan.Files {
		files = append(files, byPath[f.Path])
	}
	if Digest(files) != Digest(oracle) {
		t.Fatalf("stream digest %s, snapshot digest %s", Digest(files), Digest(oracle))
	}
	if Diff(oracle, files) != nil {
		t.Fatalf("files differ: %v", Diff(oracle, files))
	}
}

func TestCopierRefusesReplacedOrResizedFile(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(t *testing.T, p string, body string)
	}{
		{"resized", func(t *testing.T, p, _ string) {
			if err := os.WriteFile(p, []byte("much longer than before"), 0o644); err != nil {
				t.Fatal(err)
			}
		}},
		{"replaced", func(t *testing.T, p, body string) {
			if err := os.Rename(p, p+".old"); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			body := "salt"
			p := filepath.Join(dir, "model.safetensors")
			if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
			plan, err := PlanDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			root, cleanup, err := CreateSnapshot(t.TempDir(), 100)
			if err != nil {
				t.Fatal(err)
			}
			defer cleanup()
			cp, err := NewCopier(dir, root, plan)
			if err != nil {
				t.Fatal(err)
			}
			tc.change(t, p, body)
			_, _, err = cp.Copy(File{Path: "model.safetensors"})
			if err == nil || !strings.Contains(err.Error(), "changed since planning") {
				t.Fatalf("Copy err = %v, want a refusal naming the changed file", err)
			}
			if _, err := os.Stat(filepath.Join(root, "model.safetensors")); !os.IsNotExist(err) {
				t.Fatalf("refused copy left scratch file: %v", err)
			}
		})
	}
}

func TestCopierRefusesChangeAfterOpen(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(t *testing.T, p, body string)
	}{
		{"grow during copy", func(t *testing.T, p, _ string) {
			if err := os.WriteFile(p, []byte("grown after open"), 0o644); err != nil {
				t.Fatal(err)
			}
		}},
		{"shrink during copy", func(t *testing.T, p, _ string) {
			if err := os.WriteFile(p, []byte("s"), 0o644); err != nil {
				t.Fatal(err)
			}
		}},
		{"replace during copy", func(t *testing.T, p, body string) {
			if err := os.Rename(p, p+".open"); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			body := "salt"
			p := filepath.Join(dir, "model.safetensors")
			if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
			plan, err := PlanDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			root, cleanup, err := CreateSnapshot(t.TempDir(), 100)
			if err != nil {
				t.Fatal(err)
			}
			defer cleanup()
			cp, err := NewCopier(dir, root, plan)
			if err != nil {
				t.Fatal(err)
			}
			afterCopyOpen = func(rel string) {
				if rel == "model.safetensors" {
					tc.change(t, p, body)
				}
			}
			t.Cleanup(func() { afterCopyOpen = nil })
			_, _, err = cp.Copy(File{Path: "model.safetensors"})
			if err == nil || !strings.Contains(err.Error(), "changed since planning") {
				t.Fatalf("Copy err = %v, want a refusal naming the changed file", err)
			}
			if _, err := os.Stat(filepath.Join(root, "model.safetensors")); !os.IsNotExist(err) {
				t.Fatalf("refused copy left scratch file: %v", err)
			}
		})
	}
}

func TestCopierReadRefusesChangeAfterOpen(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(t *testing.T, p, body string)
	}{
		{"grow", func(t *testing.T, p, _ string) {
			if err := os.WriteFile(p, []byte("grown after open"), 0o644); err != nil {
				t.Fatal(err)
			}
		}},
		{"shrink", func(t *testing.T, p, _ string) {
			if err := os.WriteFile(p, []byte("s"), 0o644); err != nil {
				t.Fatal(err)
			}
		}},
		{"replace", func(t *testing.T, p, body string) {
			if err := os.Rename(p, p+".open"); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			body := "salt"
			p := filepath.Join(dir, "model.sig")
			if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
			plan, err := PlanDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			cp, err := NewCopier(dir, t.TempDir(), plan)
			if err != nil {
				t.Fatal(err)
			}
			afterCopyOpen = func(rel string) {
				if rel == "model.sig" {
					tc.change(t, p, body)
				}
			}
			t.Cleanup(func() { afterCopyOpen = nil })
			if _, err := cp.Read(File{Path: "model.sig"}, 1000); err == nil || !strings.Contains(err.Error(), "changed since planning") {
				t.Fatalf("Read err = %v, want a refusal naming the changed file", err)
			}
		})
	}
}
