package structure

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"github.com/defilantech/socair/internal/checks"
)

func pbV(field, v uint64) []byte {
	var b []byte
	b = binary.AppendUvarint(b, field<<3)
	return binary.AppendUvarint(b, v)
}

func pbB(field uint64, body []byte) []byte {
	var b []byte
	b = binary.AppendUvarint(b, (field<<3)|2)
	b = binary.AppendUvarint(b, uint64(len(body)))
	return append(b, body...)
}

func smNode(name, op string, inputs []string, attrs map[string]string, tensorStrs []string) []byte {
	var b []byte
	b = append(b, pbB(1, []byte(name))...)
	b = append(b, pbB(2, []byte(op))...)
	for _, in := range inputs {
		b = append(b, pbB(3, []byte(in))...)
	}
	for k, v := range attrs {
		entry := append(pbB(1, []byte(k)), pbB(2, pbB(2, []byte(v)))...)
		b = append(b, pbB(5, entry)...)
	}
	if len(tensorStrs) > 0 {
		var tp []byte
		for _, s := range tensorStrs {
			tp = append(tp, pbB(8, []byte(s))...)
		}
		entry := append(pbB(1, []byte("value")), pbB(2, pbB(8, tp))...)
		b = append(b, pbB(5, entry)...)
	}
	return b
}

func writeSM(t *testing.T, nodes [][]byte) string {
	t.Helper()
	var gd []byte
	for _, n := range nodes {
		gd = append(gd, pbB(1, n)...)
	}
	sm := append(pbV(1, 1), pbB(2, pbB(2, gd))...)
	p := filepath.Join(t.TempDir(), "saved_model.pb")
	if err := os.WriteFile(p, sm, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestSavedModelValidation(t *testing.T) {
	t.Run("clean SavedModel with relative RestoreV2 passes", func(t *testing.T) {
		p := writeSM(t, [][]byte{
			smNode("x", "Placeholder", nil, nil, nil),
			smNode("prefix", "Const", nil, nil, []string{"variables/variables"}),
			smNode("restore", "RestoreV2", []string{"prefix"}, nil, nil),
			smNode("out", "MatMul", []string{"x", "restore"}, nil, nil),
		})
		r := Validate(p)
		if r.Status != checks.Pass {
			t.Fatalf("status %s findings %+v (%s), want PASS", r.Status, r.Findings, r.Notes)
		}
	})

	t.Run("PyFunc fails", func(t *testing.T) {
		p := writeSM(t, [][]byte{
			smNode("evil", "PyFunc", nil, nil, nil),
		})
		r := Validate(p)
		if r.Status != checks.Fail || len(r.Findings) == 0 || r.Findings[0].Pattern != "savedmodel-code-op" {
			t.Fatalf("status %s findings %+v, want FAIL savedmodel-code-op", r.Status, r.Findings)
		}
	})

	t.Run("ReadFile fails", func(t *testing.T) {
		p := writeSM(t, [][]byte{
			smNode("rf", "ReadFile", nil, nil, nil),
		})
		r := Validate(p)
		if r.Status != checks.Fail || len(r.Findings) == 0 || r.Findings[0].Pattern != "savedmodel-file-op" {
			t.Fatalf("status %s findings %+v, want FAIL savedmodel-file-op", r.Status, r.Findings)
		}
	})

	t.Run("PrintV2 to file:// fails", func(t *testing.T) {
		p := writeSM(t, [][]byte{
			smNode("p", "PrintV2", nil, map[string]string{"output_stream": "file:///tmp/exfil"}, nil),
		})
		r := Validate(p)
		if r.Status != checks.Fail || len(r.Findings) == 0 || r.Findings[0].Pattern != "savedmodel-file-op" {
			t.Fatalf("status %s findings %+v, want FAIL savedmodel-file-op", r.Status, r.Findings)
		}
	})

	t.Run("RestoreV2 with escaping path fails", func(t *testing.T) {
		p := writeSM(t, [][]byte{
			smNode("prefix", "Const", nil, nil, []string{"../../etc/passwd"}),
			smNode("restore", "RestoreV2", []string{"prefix"}, nil, nil),
		})
		r := Validate(p)
		if r.Status != checks.Fail || len(r.Findings) == 0 || r.Findings[0].Pattern != "savedmodel-path-traversal" {
			t.Fatalf("status %s findings %+v, want FAIL savedmodel-path-traversal", r.Status, r.Findings)
		}
	})

	t.Run("RestoreV2 benign double-dot filename and non-prefix inputs pass", func(t *testing.T) {
		p := writeSM(t, [][]byte{
			smNode("prefix", "Const", nil, nil, []string{"variables/model..v2"}),
			smNode("names", "Const", nil, nil, []string{"/layer/weight..0"}),
			smNode("slices", "Const", nil, nil, []string{""}),
			smNode("restore", "RestoreV2", []string{"prefix", "names", "slices"}, nil, nil),
		})
		r := Validate(p)
		if r.Status != checks.Pass {
			t.Fatalf("benign RestoreV2 flagged: status %s findings %+v", r.Status, r.Findings)
		}
	})

	t.Run("TextLineDataset is LEAD", func(t *testing.T) {
		p := writeSM(t, [][]byte{
			smNode("ds", "TextLineDataset", nil, nil, nil),
		})
		r := Validate(p)
		if r.Status != checks.Lead || len(r.Findings) == 0 || r.Findings[0].Pattern != "savedmodel-io-op" {
			t.Fatalf("status %s findings %+v, want LEAD savedmodel-io-op", r.Status, r.Findings)
		}
	})
}
