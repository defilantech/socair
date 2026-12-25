package pickle

import (
	"bufio"
	"bytes"
	"compress/bzip2"
	"compress/gzip"
	"compress/zlib"
	"errors"
	"fmt"
	"io"
	"os"
)

// compressedKind identifies a compressed wrapper that joblib and pickled
// checkpoints use (gzip, zlib, bzip2).
func compressedKind(head []byte) string {
	switch {
	case len(head) >= 4 && head[0] == 0x1f && head[1] == 0x8b && head[2] == 0x08 && head[3]&0xe0 == 0:
		return "gzip"
	case len(head) >= 3 && head[0] == 'B' && head[1] == 'Z' && head[2] == 'h' && (len(head) < 4 || (head[3] >= '1' && head[3] <= '9')):
		return "bzip2"
	case isZlibHeader(head):
		return "zlib"
	}
	return ""
}

// isZlibHeader checks Python's zlib framing (32 KiB window, CMF=0x78, valid
// RFC 1950 FLG checksum, no preset dictionary). Restricting to CMF=0x78
// avoids colliding with protocol 0 pickle opcodes such as MARK+INST ("(i",
// 0x28 0x69, whose 16-bit value is also a multiple of 31).
func isZlibHeader(head []byte) bool {
	if len(head) < 2 || head[0] != 0x78 {
		return false
	}
	cmf, flg := head[0], head[1]
	if flg&0x20 != 0 { // preset dictionary not used by joblib/python zlib
		return false
	}
	return (uint16(cmf)*256+uint16(flg))%31 == 0
}

// openCompressed returns a reader over the decompressed stream of f.
func openCompressed(f io.Reader, kind string) (io.ReadCloser, error) {
	switch kind {
	case "gzip":
		return gzip.NewReader(f)
	case "zlib":
		return zlib.NewReader(f)
	case "bzip2":
		return io.NopCloser(bzip2.NewReader(f)), nil
	default:
		return nil, fmt.Errorf("unsupported compression %q", kind)
	}
}

// scanCompressed unwraps a gzip, zlib, or bzip2 stream (such as a compressed
// joblib file or .pkl.gz / .tar.gz checkpoint) up to maxScanBytes and scans
// the contained tar archive or pickle opcode stream. Compressed wrappers never
// earn a tensors-only PASS.
func scanCompressed(f *os.File, compKind string, s *scan) {
	rc, err := openCompressed(f, compKind)
	if err != nil {
		s.unreadable = append(s.unreadable, compKind+": "+err.Error())
		return
	}
	defer rc.Close()

	br := bufio.NewReaderSize(rc, 64<<10)
	peek, perr := br.Peek(512)
	if perr != nil && !errors.Is(perr, io.EOF) && len(peek) == 0 {
		s.unreadable = append(s.unreadable, compKind+": "+perr.Error())
		return
	}
	if isTar(peek) {
		scanTar(br, s)
		s.gaps = append(s.gaps, compKind+"-compressed tar archive is outside the tensors-only grammar")
		return
	}
	w, truncated := walkCapped(br)
	if errors.Is(w.err, errNotPickle) && !truncated {
		s.gaps = append(s.gaps, compKind+" wrapper holds no pickle opcode stream")
		return
	}
	s.addWalk(compKind+" stream", w)
	if truncated {
		s.truncated = append(s.truncated, fmt.Sprintf("%s stream (first %d bytes)", compKind, maxScanBytes))
	} else if w.err != nil && w.pickles == 0 {
		s.unreadable = append(s.unreadable, compKind+" stream: "+w.err.Error())
	}
	s.gaps = append(s.gaps, compKind+"-compressed/joblib pickle is outside the tensors-only grammar")
}

// sniffCompressed reports whether f (already rewound to 0) decompresses to a
// protocol 2-5 pickle stream within sniffBytes.
func sniffCompressed(f *os.File, compKind string) bool {
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return false
	}
	rc, err := openCompressed(f, compKind)
	if err != nil {
		return false
	}
	defer rc.Close()
	br := bufio.NewReaderSize(io.LimitReader(rc, sniffBytes), 32<<10)
	head, err := br.Peek(2)
	if err != nil && len(head) < 2 {
		return false
	}
	if !startsProto(head) {
		return false
	}
	return walksAsPickle(br)
}

// isZlibOrCompressedStream avoids false-positive sniffing of non-pickle zlib
// data (such as PNG/PDF streams) by requiring a valid protocol 2-5 pickle
// inside.
var _ = bytes.Equal
