package modeldir

import (
	"errors"
	"fmt"
	"io"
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

	identities map[string]os.FileInfo
}

// statPlanned opens and stats src so Windows loads the file ID eagerly while
// the file is still at its planned path, making os.SameFile detect replacement.
func statPlanned(src string) (os.FileInfo, error) {
	f, err := os.Open(src)
	if err != nil {
		return os.Stat(src)
	}
	st, err := f.Stat()
	_ = f.Close()
	if err != nil {
		return os.Stat(src)
	}
	return st, nil
}

// PlanDir walks dir without reading any file.
func PlanDir(dir string) (*Plan, error) {
	if err := isDir(dir); err != nil {
		return nil, err
	}
	ids := map[string]os.FileInfo{}
	order, excluded, err := walkOrder(dir, func(src, rel string) (string, int64, error) {
		st, err := statPlanned(src)
		if err != nil {
			return "", 0, err
		}
		ids[rel] = st
		return "", st.Size(), nil
	})
	if err != nil {
		return nil, err
	}
	files := append([]File(nil), order...)
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	return &Plan{Files: files, Excluded: excluded, Order: order, identities: ids}, nil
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
// at copy time that each source is still the planned file: a regular file
// whose symlink target stays in the model directory or its Hugging Face cache
// blobs directory, with the planned identity and size. The planning and
// copying passes therefore cannot observe a different file type, escape, or
// size that would exceed the scratch bound.
type Copier struct {
	dir, root, realDir, blobsDir string
	identities                   map[string]os.FileInfo
}

// NewCopier prepares to copy files from dir into root against plan.
func NewCopier(dir, root string, plan *Plan) (*Copier, error) {
	realDir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return nil, err
	}
	c := &Copier{dir: dir, root: root, realDir: realDir, blobsDir: hfBlobsDir(realDir)}
	if plan != nil {
		c.identities = plan.identities
	}
	return c, nil
}

func pathErrorAt(err error, src string) error {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return &fs.PathError{Op: "open", Path: src, Err: pe.Err}
	}
	return err
}

func fileChanged(want, now os.FileInfo) error {
	if want == nil {
		return nil
	}
	if now.Size() != want.Size() {
		return fmt.Errorf("file changed since planning: size %d to %d", want.Size(), now.Size())
	}
	if !os.SameFile(want, now) {
		return errors.New("file changed since planning: replaced")
	}
	return nil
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
	if err := fileChanged(c.identities[rel], st); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// Check validates f as Copy would, without copying it.
func (c *Copier) Check(f File) error {
	fh, err := c.open(f.Path)
	if err != nil {
		return err
	}
	return fh.Close()
}

// afterCopyOpen is a test hook called with the relative path after Copy or
// Read opens and validates its source, before it copies or reads the bytes.
var afterCopyOpen func(rel string)

func removeCopy(dst string, cause error) error {
	if err := os.Chmod(dst, 0o600); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("%w (clear copy permissions: %v)", cause, err)
	}
	if err := os.Remove(dst); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("%w (remove copy: %v)", cause, err)
	}
	return cause
}

// Copy copies f into root, hashing the private copy's bytes while it copies
// and making the copy read-only before any check reads it. It bounds the copy
// to the planned size and verifies the source path still names the planned
// file afterward.
func (c *Copier) Copy(f File) (string, int64, error) {
	want := c.identities[f.Path]
	if want == nil {
		return "", 0, errors.New("file was not in the plan")
	}
	fh, err := c.open(f.Path)
	if err != nil {
		return "", 0, err
	}
	if afterCopyOpen != nil {
		afterCopyOpen(f.Path)
	}
	dst := filepath.Join(c.root, filepath.FromSlash(f.Path))
	sha, n, err := copyOpenHashedLimit(fh, dst, want.Size())
	cerr := fh.Close()
	if err != nil {
		return "", 0, err
	}
	if cerr != nil {
		return "", 0, removeCopy(dst, cerr)
	}
	after, err := c.open(f.Path)
	if err != nil {
		return "", 0, removeCopy(dst, err)
	}
	if err := after.Close(); err != nil {
		return "", 0, removeCopy(dst, err)
	}
	return sha, n, nil
}

// Read returns the bytes of f, refused if it changed from its planned
// identity or size, or is longer than maxBytes. It reads through the same
// contained open as Copy, so a replaced symlink or non-regular file is not
// followed.
func (c *Copier) Read(f File, maxBytes int64) ([]byte, error) {
	want := c.identities[f.Path]
	if want == nil {
		return nil, errors.New("file was not in the plan")
	}
	fh, err := c.open(f.Path)
	if err != nil {
		return nil, err
	}
	if afterCopyOpen != nil {
		afterCopyOpen(f.Path)
	}
	b, err := io.ReadAll(io.LimitReader(fh, maxBytes+1))
	if cerr := fh.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > maxBytes {
		return nil, fmt.Errorf("file is over %d bytes", maxBytes)
	}
	if int64(len(b)) != want.Size() {
		return nil, fmt.Errorf("file changed since planning: read %d bytes, want %d", len(b), want.Size())
	}
	after, err := c.open(f.Path)
	if err != nil {
		return nil, err
	}
	if err := after.Close(); err != nil {
		return nil, err
	}
	return b, nil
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
