package modeldir

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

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

// Copier copies files from a model directory into a private root, rechecking
// at copy time that each source is still a regular file whose symlink target
// stays in the model directory or its Hugging Face cache blobs directory. The
// planning and copying passes therefore cannot observe different file types or
// an escape that appeared after the plan.
type Copier struct {
	dir, root, realDir, blobsDir string
}

// NewCopier prepares to copy files from dir into root.
func NewCopier(dir, root string) (*Copier, error) {
	realDir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return nil, err
	}
	return &Copier{dir: dir, root: root, realDir: realDir, blobsDir: hfBlobsDir(realDir)}, nil
}

func pathErrorAt(err error, src string) error {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return &fs.PathError{Op: "open", Path: src, Err: pe.Err}
	}
	return err
}

func (c *Copier) open(rel string) (*os.File, error) {
	src := filepath.Join(c.dir, filepath.FromSlash(rel))
	li, err := os.Lstat(src)
	if err != nil {
		return nil, pathErrorAt(err, src)
	}
	target, err := filepath.EvalSymlinks(src)
	if err != nil {
		return nil, pathErrorAt(err, src)
	}
	var base string
	switch {
	case withinDir(c.realDir, target):
		base = c.realDir
	case withinDir(c.blobsDir, target):
		base = c.blobsDir
	default:
		if li.Mode()&fs.ModeSymlink != 0 {
			return nil, errors.New("symlink target escapes the model directory and Hugging Face cache blobs")
		}
		return nil, errors.New("path escapes the model directory and Hugging Face cache blobs")
	}
	if li.Mode()&fs.ModeSymlink == 0 && !li.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	relIn, err := filepath.Rel(base, target)
	if err != nil || relIn == "." || relIn == ".." || strings.HasPrefix(relIn, ".."+string(filepath.Separator)) {
		return nil, errors.New("path escapes the model directory and Hugging Face cache blobs")
	}
	root, err := os.OpenRoot(base)
	if err != nil {
		return nil, pathErrorAt(err, src)
	}
	f, err := root.Open(relIn)
	root.Close()
	if err != nil {
		return nil, pathErrorAt(err, src)
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, pathErrorAt(err, src)
	}
	if !st.Mode().IsRegular() {
		f.Close()
		return nil, errors.New("not a regular file")
	}
	return f, nil
}

// Check validates rel as Copy would, without copying it.
func (c *Copier) Check(rel string) error {
	f, err := c.open(rel)
	if err != nil {
		return err
	}
	return f.Close()
}

// Copy copies rel into root, hashing the private copy's bytes while it copies
// and making the copy read-only before any check reads it.
func (c *Copier) Copy(rel string) (string, int64, error) {
	f, err := c.open(rel)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	return copyOpenHashed(f, filepath.Join(c.root, filepath.FromSlash(rel)))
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
