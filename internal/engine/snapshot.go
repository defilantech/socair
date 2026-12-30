package engine

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"

	"github.com/defilantech/socair/internal/diskfree"
)

// snapshots counts artifacts read into a snapshot, so a test can hold a full
// scan to one read.
var snapshots atomic.Int64

// afterSnapshot is a test hook, called with the original path after every
// file's private copy has been taken and hashed, and before any cross-file
// check reads the retained root. A streamed copy may already have been
// released by then.
var afterSnapshot func(original string)

// afterShardCopy is a test hook, called with the relative path of a
// directory scan's streamed file just after its private copy exists and
// before any check reads it; the original path is no longer authoritative.
var afterShardCopy func(rel string)

// beforeFileCopy is a test hook, called with the relative path just before a
// directory scan copies that file into its private root, after the scan's
// planning and preflight checks.
var beforeFileCopy func(rel string)

// beforeSignaturePreflight is a test hook, called with the directory before
// a short-volume scan reads a directory signature to choose its refusal.
var beforeSignaturePreflight func(dir string)

// snapshot copies the artifact into a private, read-only file, hashing the
// bytes as it copies them, and returns the copy's path, the digest, and a
// cleanup function.
//
// This is what makes an attestation describe one artifact. Hashing a path and
// then letting each check re-open it lets a file swapped or rewritten in
// between earn a clean report under the hash of other bytes. The checks read
// the snapshot, so the bytes hashed are the bytes checked. The copy keeps the
// original's base name, because the quant row reads the declared quant from
// it. It costs one extra write of the artifact's size; SOCAIR_SCAN_TMP points
// it at a volume with room.
func snapshot(path string) (string, string, func(), error) {
	src, err := os.Open(path)
	if err != nil {
		return "", "", nil, err
	}
	defer src.Close()
	fi, err := src.Stat()
	if err != nil {
		return "", "", nil, err
	}
	if !fi.Mode().IsRegular() {
		return "", "", nil, fmt.Errorf("%s is not a regular file", path)
	}

	dir := strings.TrimSpace(os.Getenv("SOCAIR_SCAN_TMP"))
	room := dir
	if room == "" {
		room = os.TempDir()
	}
	if err := diskfree.Need(room, fi.Size()); err != nil {
		return "", "", nil, fmt.Errorf("snapshot %s (set SOCAIR_SCAN_TMP to a volume with room): %w", path, err)
	}
	tmp, err := os.MkdirTemp(dir, "socair-scan-")
	if err != nil {
		return "", "", nil, fmt.Errorf("create scan snapshot directory (set SOCAIR_SCAN_TMP to a volume with room): %w", err)
	}
	dst := filepath.Join(tmp, filepath.Base(path))
	cleanup := func() {
		// On Windows, a 0400 file has the read-only attribute set, which
		// causes os.RemoveAll to fail with "Access is denied" unless cleared.
		_ = os.Chmod(dst, 0o600)
		_ = os.RemoveAll(tmp)
	}
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		cleanup()
		return "", "", nil, err
	}
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(out, h), src); err != nil {
		out.Close()
		cleanup()
		return "", "", nil, fmt.Errorf("snapshot %s (set SOCAIR_SCAN_TMP to a volume with room): %w", path, err)
	}
	if err := out.Close(); err != nil {
		cleanup()
		return "", "", nil, err
	}
	if err := os.Chmod(dst, 0o400); err != nil {
		cleanup()
		return "", "", nil, err
	}
	snapshots.Add(1)
	return dst, hex.EncodeToString(h.Sum(nil)), cleanup, nil
}
