package engine

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/defilantech/socair/internal/checks/lineage"
	"github.com/defilantech/socair/internal/checks/tensorref"
	"github.com/defilantech/socair/internal/feed"
	"github.com/defilantech/socair/internal/gguf/gguftest"
	"github.com/defilantech/socair/internal/report"
	"github.com/defilantech/socair/internal/safetensors/safetensorstest"
	"github.com/defilantech/socair/internal/tensors"
)

func testGauss(n int, seed uint64) []float32 {
	out := make([]float32, n)
	s := seed
	nextU := func() float64 {
		s += 0x9e3779b97f4a7c15
		z := s
		z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
		z = (z ^ (z >> 27)) * 0x94d049bb133111eb
		z ^= z >> 31
		return (float64(z>>11) + 0.5) / float64(uint64(1)<<53)
	}
	for i := 0; i < n; i += 2 {
		u1, u2 := nextU(), nextU()
		r := math.Sqrt(-2.0*math.Log(u1)) * 0.5
		th := 2.0 * math.Pi * u2
		out[i] = float32(r * math.Cos(th))
		if i+1 < n {
			out[i+1] = float32(r * math.Sin(th))
		}
	}
	return out
}

func f32Raw(vals []float32) []byte {
	b := make([]byte, len(vals)*4)
	for i, v := range vals {
		binary.LittleEndian.PutUint32(b[i*4:], math.Float32bits(v))
	}
	return b
}

func writeEngineGGUF(t *testing.T, path string, baseName string, ws [4][]float32) {
	t.Helper()
	names := []string{"token_embd.weight", "blk.0.attn_v.weight", "blk.0.attn_output.weight", "blk.0.ffn_down.weight"}
	var ts []gguftest.Tensor
	var data []byte
	for i, name := range names {
		raw := f32Raw(ws[i])
		ts = append(ts, gguftest.Tensor{
			Name:   name,
			Dims:   []uint64{32, 32},
			Type:   0,
			Offset: uint64(len(data)),
		})
		data = append(data, raw...)
	}
	kvs := []gguftest.KV{
		gguftest.Str("general.architecture", "llama"),
		gguftest.Str("general.base_model.0.name", baseName),
	}
	buf := gguftest.BuildWithTensors(kvs, ts, len(data))
	copy(buf[len(buf)-len(data):], data)
	if err := os.WriteFile(path, buf, 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestFeedLineageEndToEnd verifies #162 end-to-end through a signed feed:
//   - matching declared base -> Base-model lineage PASS
//   - mismatched declared base -> Base-model lineage LEAD (withheld).
func TestFeedLineageEndToEnd(t *testing.T) {
	dir := t.TempDir()

	baseGGUF := filepath.Join(dir, "base.gguf")
	writeEngineGGUF(t, baseGGUF, "Demo-Base-1B", [4][]float32{
		testGauss(1024, 1), testGauss(1024, 2), testGauss(1024, 3), testGauss(1024, 4),
	})

	fp, err := tensors.ExtractLineageFingerprint(baseGGUF, tensors.FingerprintOptions{
		Name:             "demo-base-1b",
		Aliases:          []string{"Demo-Base-1B"},
		SamplesPerTensor: 256,
	})
	if err != nil {
		t.Fatal(err)
	}
	fpRaw, err := json.Marshal(fp)
	if err != nil {
		t.Fatal(err)
	}

	signedFeed(t, map[string]string{
		feed.LineageDir + "/demo-base-1b.json": string(fpRaw),
	})

	// 1. Matching artifact -> Base-model lineage PASS.
	doc, err := Scan(baseGGUF)
	if err != nil {
		t.Fatalf("Scan(matching): %v", err)
	}
	if probs := report.Validate(doc); len(probs) != 0 {
		t.Fatalf("Validate(matching): %v", probs)
	}
	r := findCheck(t, doc, lineage.Name)
	if r.Status != report.StatusPass || !strings.Contains(r.Notes, "origin consistent with declared base demo-base-1b") {
		t.Fatalf("expected Base-model lineage PASS, got %s (%s)", r.Status, r.Notes)
	}

	// 2. Unrelated weights claiming Demo-Base-1B -> Base-model lineage LEAD + withheld.
	spoofGGUF := filepath.Join(dir, "spoof.gguf")
	writeEngineGGUF(t, spoofGGUF, "Demo-Base-1B", [4][]float32{
		testGauss(1024, 91), testGauss(1024, 92), testGauss(1024, 93), testGauss(1024, 94),
	})
	doc, err = Scan(spoofGGUF)
	if err != nil {
		t.Fatalf("Scan(spoof): %v", err)
	}
	if probs := report.Validate(doc); len(probs) != 0 {
		t.Fatalf("Validate(spoof): %v", probs)
	}
	r = findCheck(t, doc, lineage.Name)
	if r.Status != report.StatusLead {
		t.Fatalf("expected Base-model lineage LEAD on spoofed base, got %s (%s)", r.Status, r.Notes)
	}
	if doc.PromotionAuthorization.State != report.StateWithheld {
		t.Fatalf("spoofed base must withhold promotion, got %s", doc.PromotionAuthorization.State)
	}
}

// TestProvenanceLineageClaimFalsification verifies #163 end-to-end:
// derive a model from a base with 2 tensors changed under a provenance claim
// of max_changed=1 -> Tensor reference FAIL (weight-claim-violated).
func TestProvenanceLineageClaimFalsification(t *testing.T) {
	dir := t.TempDir()
	w0 := testGauss(64, 10)
	w1 := testGauss(64, 20)
	w2 := testGauss(64, 30)

	writeST := func(name string, a, b, c []float32) (string, string) {
		ra, rb, rc := f32Raw(a), f32Raw(b), f32Raw(c)
		n := int64(len(ra))
		specs := []safetensorstest.TensorSpec{
			{Name: "t0", Start: 0, End: n, Dtype: "F32", Shape: []int64{8, 8}},
			{Name: "t1", Start: n, End: 2 * n, Dtype: "F32", Shape: []int64{8, 8}},
			{Name: "t2", Start: 2 * n, End: 3 * n, Dtype: "F32", Shape: []int64{8, 8}},
		}
		buf := safetensorstest.Build(nil, specs)
		dataStart := len(buf) - int(3*n)
		copy(buf[dataStart:], ra)
		copy(buf[dataStart+int(n):], rb)
		copy(buf[dataStart+int(2*n):], rc)
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, buf, 0o644); err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(buf)
		return p, hex.EncodeToString(sum[:])
	}

	basePath, _ := writeST("base.safetensors", w0, w1, w2)
	oneChangedPath, oneSHA := writeST("one.safetensors", testGauss(64, 99), w1, w2)
	twoChangedPath, twoSHA := writeST("two.safetensors", testGauss(64, 99), testGauss(64, 100), w2)

	writeProv := func(name, sha string) string {
		p := filepath.Join(dir, name)
		body := map[string]any{
			"artifact_sha256": sha,
			"publisher":       "test-org",
			"signing_status":  "unsigned",
			"repo_url":        "https://huggingface.co/test-org/demo",
			"commit_sha":      strings.Repeat("a", 40),
			"lineage_claim": map[string]any{
				"kind":        "frozen-except",
				"max_changed": 1,
			},
		}
		raw, _ := json.Marshal(body)
		if err := os.WriteFile(p, raw, 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}

	// 1. Without SOCAIR_TENSOR_REFERENCE, a lineage_claim produces Tensor reference NOT_TESTED.
	provOne := writeProv("prov-one.json", oneSHA)
	t.Setenv("SOCAIR_PROVENANCE", provOne)
	doc, err := Scan(oneChangedPath)
	if err != nil {
		t.Fatal(err)
	}
	if r := findCheck(t, doc, tensorref.Name); r.Status != report.StatusNotTested {
		t.Fatalf("claim without base expected NOT_TESTED, got %s (%s)", r.Status, r.Notes)
	}

	// 2. With base + 1 tensor changed under max_changed=1 -> PASS.
	t.Setenv("SOCAIR_TENSOR_REFERENCE", basePath)
	doc, err = Scan(oneChangedPath)
	if err != nil {
		t.Fatal(err)
	}
	if probs := report.Validate(doc); len(probs) != 0 {
		t.Fatalf("Validate(oneChanged): %v", probs)
	}
	if r := findCheck(t, doc, tensorref.Name); r.Status != report.StatusPass {
		t.Fatalf("1 changed under max_changed=1 expected PASS, got %s (%s)", r.Status, r.Notes)
	}

	// 3. Falsification: 2 tensors changed under max_changed=1 -> FAIL (weight-claim-violated).
	provTwo := writeProv("prov-two.json", twoSHA)
	t.Setenv("SOCAIR_PROVENANCE", provTwo)
	doc, err = Scan(twoChangedPath)
	if err != nil {
		t.Fatal(err)
	}
	if probs := report.Validate(doc); len(probs) != 0 {
		t.Fatalf("Validate(twoChanged): %v", probs)
	}
	r := findCheck(t, doc, tensorref.Name)
	if r.Status != report.StatusFail || !strings.Contains(r.Evidence, "weight-claim-violated") {
		t.Fatalf("2 changed under max_changed=1 expected FAIL weight-claim-violated, got %s (evidence=%q notes=%s)",
			r.Status, r.Evidence, r.Notes)
	}
	if doc.PromotionAuthorization.State != report.StateWithheld {
		t.Fatalf("violated claim must withhold promotion, got %s", doc.PromotionAuthorization.State)
	}
}

func findCheck(t *testing.T, doc *report.Document, name string) report.CheckResult {
	t.Helper()
	for _, c := range doc.Checks {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("check row %q not found in report", name)
	return report.CheckResult{}
}
