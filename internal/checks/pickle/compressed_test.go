package pickle

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/defilantech/socair/internal/checks"
)

func buildPickleSystemP4() []byte {
	// Protocol 4: SHORT_BINUNICODE "os", SHORT_BINUNICODE "system",
	// STACK_GLOBAL, SHORT_BINUNICODE "echo socair", TUPLE1, REDUCE, STOP.
	var b []byte
	b = append(b, 0x80, 0x04)
	b = append(b, 0x8c, 2, 'o', 's')
	b = append(b, 0x8c, 6, 's', 'y', 's', 't', 'e', 'm')
	b = append(b, 0x93)
	b = append(b, 0x8c, 11)
	b = append(b, []byte("echo socair")...)
	b = append(b, 0x85, 'R', '.')
	return b
}

func buildPickleBenignDictP4() []byte {
	// Protocol 4 empty dict: PROTO 4, EMPTY_DICT, STOP.
	return []byte{0x80, 0x04, '}', '.'}
}

func compressGzip(data []byte) []byte {
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	_, _ = w.Write(data)
	_ = w.Close()
	return buf.Bytes()
}

func compressZlib(data []byte) []byte {
	var buf bytes.Buffer
	w := zlib.NewWriter(&buf)
	_, _ = w.Write(data)
	_ = w.Close()
	return buf.Bytes()
}

// TestCompressedAndJoblibPickles covers #165: gzip and zlib compressed pickles
// (joblib's formats) catch dangerous gadgets with FAIL, sniff by content even
// when renamed, and never earn a tensors-only PASS.
func TestCompressedAndJoblibPickles(t *testing.T) {
	t.Run("gzip-compressed joblib payload FAILs", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "model.joblib")
		if err := os.WriteFile(p, compressGzip(buildPickleSystemP4()), 0o600); err != nil {
			t.Fatal(err)
		}
		if kind := Sniff(p); !strings.Contains(kind, "gzip") {
			t.Fatalf("Sniff = %q, want gzip-compressed pickle", kind)
		}
		r := Inspect(p)
		if r.Status != checks.Fail {
			t.Fatalf("status %s (%s), want FAIL", r.Status, r.Notes)
		}
	})

	t.Run("zlib-compressed joblib payload FAILs", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "classifier.joblib")
		if err := os.WriteFile(p, compressZlib(buildPickleSystemP4()), 0o600); err != nil {
			t.Fatal(err)
		}
		if kind := Sniff(p); !strings.Contains(kind, "zlib") {
			t.Fatalf("Sniff = %q, want zlib-compressed pickle", kind)
		}
		r := Inspect(p)
		if r.Status != checks.Fail {
			t.Fatalf("status %s (%s), want FAIL", r.Status, r.Notes)
		}
	})

	t.Run("benign joblib never earns tensors-only PASS", func(t *testing.T) {
		for name, raw := range map[string][]byte{
			"raw.joblib":  buildPickleBenignDictP4(),
			"zlib.joblib": compressZlib(buildPickleBenignDictP4()),
			"gzip.joblib": compressGzip(buildPickleBenignDictP4()),
		} {
			p := filepath.Join(t.TempDir(), name)
			if err := os.WriteFile(p, raw, 0o600); err != nil {
				t.Fatal(err)
			}
			r := Inspect(p)
			if r.Status == checks.Pass {
				t.Errorf("%s: earned PASS (%s), joblib must never earn a tensors-only PASS", name, r.Notes)
			}
		}
	})

	t.Run("truncated 3-byte gzip header does not panic", func(t *testing.T) {
		if got := compressedKind([]byte{0x1f, 0x8b, 0x08}); got != "" {
			t.Fatalf("compressedKind(3-byte gzip) = %q, want empty", got)
		}
	})
}
