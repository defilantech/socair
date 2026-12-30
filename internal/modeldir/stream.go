package modeldir

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"github.com/defilantech/socair/internal/diskfree"
)

// Plan is a model directory walked in the scan's rules before anything is
// copied: each File holds its path, size, and role, with SHA256 empty. Files
// is sorted by path for the manifest; Order is the order WalkDir visits the
// files, which the scan copies and reports copy errors in.
type Plan struct {
	Files    []File
	Excluded []Excluded
	Order    []File
}

// PlanDir walks dir without reading any file.
func PlanDir(dir string) (*Plan, error) {
	if err := isDir(dir); err != nil {
		return nil, err
	}
	order, excluded, err := walkOrder(dir, func(src, rel string) (string, int64, error) {
		st, err := os.Stat(src)
		if err != nil {
			return "", 0, err
		}
		return "", st.Size(), nil
	})
	if err != nil {
		return nil, err
	}
	files := append([]File(nil), order...)
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	return &Plan{Files: files, Excluded: excluded, Order: order}, nil
}

// CreateSnapshot refuses when tmpRoot's volume cannot hold need bytes, then
// creates a private snapshot root under a new temporary directory there. The
// cleanup clears read-only permissions and removes the whole tree.
func CreateSnapshot(tmpRoot string, need int64) (string, func(), error) {
	room := tmpRoot
	if room == "" {
		room = os.TempDir()
	}
	if err := diskfree.Need(room, need); err != nil {
		return "", nil, err
	}
	snap, err := os.MkdirTemp(tmpRoot, "socair-dir-")
	if err != nil {
		return "", nil, fmt.Errorf("create scan snapshot directory (set SOCAIR_SCAN_TMP to a volume with room): %w", err)
	}
	return snap, func() { removeWritable(snap) }, nil
}

// CopyFile copies src into root at rel, hashing the private copy's bytes while
// it copies and making the copy read-only before any check reads it.
func CopyFile(root, src, rel string) (string, int64, error) {
	return copyHashed(src, filepath.Join(root, filepath.FromSlash(rel)))
}

// RemoveFile clears the read-only permission on root/rel and removes it, so
// the scratch it held is free for the next streamed file.
func RemoveFile(root, rel string) error {
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.Chmod(p, 0o600); err != nil && !os.IsNotExist(err) {
		return err
	}
	return os.Remove(p)
}
