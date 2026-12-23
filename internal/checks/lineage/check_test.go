package lineage

import (
	"encoding/binary"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/defilantech/socair/internal/checks"
	"github.com/defilantech/socair/internal/safetensors/safetensorstest"
	"github.com/defilantech/socair/internal/tensors"
)

func genGauss(n int, seed uint64, std float64) []float32 {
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
		r := math.Sqrt(-2.0*math.Log(u1)) * std
		th := 2.0 * math.Pi * u2
		out[i] = float32(r * math.Cos(th))
		if i+1 < n {
			out[i+1] = float32(r * math.Sin(th))
		}
	}
	return out
}

func makeModel(t *testing.T, path string, seed uint64) {
	t.Helper()
	names := []string{
		"model.embed_tokens.weight",
		"model.layers.0.self_attn.v_proj.weight",
		"model.layers.0.self_attn.o_proj.weight",
		"model.layers.0.mlp.down_proj.weight",
	}
	var specs []safetensorstest.TensorSpec
	var data []byte
	var off int64
	for i, name := range names {
		vals := genGauss(1024, seed+uint64(i), 0.5)
		raw := make([]byte, len(vals)*4)
		for j, v := range vals {
			binary.LittleEndian.PutUint32(raw[j*4:], math.Float32bits(v))
		}
		specs = append(specs, safetensorstest.TensorSpec{
			Name: name, Start: off, End: off + int64(len(raw)), Dtype: "F32", Shape: []int64{32, 32},
		})
		data = append(data, raw...)
		off += int64(len(raw))
	}
	buf := safetensorstest.Build(nil, specs)
	copy(buf[len(buf)-len(data):], data)
	if err := os.WriteFile(path, buf, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestInspectLineageStates(t *testing.T) {
	dir := t.TempDir()
	baseAPath := filepath.Join(dir, "baseA.safetensors")
	baseBPath := filepath.Join(dir, "baseB.safetensors")
	makeModel(t, baseAPath, 1000)
	makeModel(t, baseBPath, 5000)

	fpA, err := tensors.ExtractLineageFingerprint(baseAPath, tensors.FingerprintOptions{
		Name: "base-a", Aliases: []string{"org/Base-A"}, SamplesPerTensor: 256,
	})
	if err != nil {
		t.Fatal(err)
	}
	fpB, err := tensors.ExtractLineageFingerprint(baseBPath, tensors.FingerprintOptions{
		Name: "base-b", Aliases: []string{"org/Base-B"}, SamplesPerTensor: 256,
	})
	if err != nil {
		t.Fatal(err)
	}
	fps := []*tensors.LineageFingerprint{fpA, fpB}

	// 1. Declared base matches -> PASS with honest wording.
	r := Inspect(baseAPath, true, []DeclaredBase{{Repo: "org/Base-A"}}, fps, "feed test 1")
	if r.Status != checks.Pass {
		t.Fatalf("matching declared base: got %s (%s)", r.Status, r.Notes)
	}
	if !strings.Contains(r.Notes, "origin consistent with declared base base-a") {
		t.Errorf("PASS note missing expected wording: %s", r.Notes)
	}

	// 2. Declared base A, actual weights are base B -> LEAD naming base-b.
	r = Inspect(baseBPath, true, []DeclaredBase{{Repo: "org/Base-A"}}, fps, "feed test 1")
	if r.Status != checks.Lead || len(r.Findings) == 0 || r.Findings[0].Pattern != "lineage-base-mismatch" {
		t.Fatalf("mislabeled base expected LEAD lineage-base-mismatch, got %s (%+v, %s)", r.Status, r.Findings, r.Notes)
	}
	if !strings.Contains(r.Notes, "base-b") {
		t.Errorf("mislabeled note should name better matching base-b: %s", r.Notes)
	}

	// 3. Declared base A, actual weights unrelated -> LEAD.
	unrelPath := filepath.Join(dir, "unrelated.safetensors")
	makeModel(t, unrelPath, 9999)
	r = Inspect(unrelPath, true, []DeclaredBase{{Name: "base-a"}}, []*tensors.LineageFingerprint{fpA}, "feed test 1")
	if r.Status != checks.Lead || len(r.Findings) == 0 || r.Findings[0].Pattern != "lineage-base-mismatch" {
		t.Fatalf("unrelated weights under declared base expected LEAD, got %s (%s)", r.Status, r.Notes)
	}

	// 4. Declared base not in feed -> NOT_TESTED (never FAIL).
	r = Inspect(baseAPath, true, []DeclaredBase{{Name: "unknown-base"}}, fps, "feed test 1")
	if r.Status != checks.NotTested {
		t.Fatalf("declared base not in feed expected NOT_TESTED, got %s (%s)", r.Status, r.Notes)
	}

	// 5. Header-only scan -> NOT_TESTED.
	r = Inspect(baseAPath, false, []DeclaredBase{{Name: "base-a"}}, fps, "feed test 1")
	if r.Status != checks.NotTested {
		t.Fatalf("header-only scan expected NOT_TESTED, got %s (%s)", r.Status, r.Notes)
	}

	// 6. No declared base -> NOT_TESTED (even when feed base matches).
	r = Inspect(baseAPath, true, nil, fps, "feed test 1")
	if r.Status != checks.NotTested {
		t.Fatalf("no declared base expected NOT_TESTED, got %s (%s)", r.Status, r.Notes)
	}
}
