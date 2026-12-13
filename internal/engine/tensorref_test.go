package engine

import (
	"encoding/binary"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/defilantech/socair/internal/gguf/gguftest"
	"github.com/defilantech/socair/internal/report"
	"github.com/defilantech/socair/internal/safetensors/safetensorstest"
	"github.com/defilantech/socair/internal/tensors"
)

// writeWeights writes a safetensors file with two F32 tensors holding vals.
func writeWeights(t *testing.T, path string, vals [8]float32) {
	t.Helper()
	out := safetensorstest.Build(nil, []safetensorstest.TensorSpec{
		{Name: "layers.0.w", Dtype: "F32", Shape: []int64{2, 2}, Start: 0, End: 16},
		{Name: "layers.1.w", Dtype: "F32", Shape: []int64{2, 2}, Start: 16, End: 32},
	})
	start := 8 + int(binary.LittleEndian.Uint64(out[:8]))
	for i, v := range vals {
		binary.LittleEndian.PutUint32(out[start+4*i:], math.Float32bits(v))
	}
	if err := os.WriteFile(path, out, 0o644); err != nil {
		t.Fatal(err)
	}
}

func tensorRowOf(t *testing.T, d *report.Document) report.CheckResult {
	t.Helper()
	for _, c := range d.Checks {
		if c.Name == report.TensorReferenceCheck {
			return c
		}
	}
	t.Fatalf("no %s row in %v", report.TensorReferenceCheck, d.Checks)
	return report.CheckResult{}
}

// TestTensorReferenceRow: with SOCAIR_TENSOR_REFERENCE set, a scan compares
// the scanned bytes' tensors with the reference. The same weights PASS; one
// changed value is a LEAD that withholds; without the input there is no row.
// Falsification: drop the row, or compare names only, and this fails.
func TestTensorReferenceRow(t *testing.T) {
	for _, k := range []string{"SOCAIR_FEED", "SOCAIR_DENYLIST", "SOCAIR_TEMPLATE_REFERENCE", "SOCAIR_TOKENIZER_REFERENCE",
		"SOCAIR_LICENSE_POLICY", "SOCAIR_INTAKE_POLICY", "SOCAIR_PROVENANCE", "SOCAIR_TENSOR_REFERENCE"} {
		t.Setenv(k, "")
	}
	dir := t.TempDir()
	ref := filepath.Join(dir, "reviewed.safetensors")
	writeWeights(t, ref, [8]float32{1, 2, 3, 4, 5, 6, 7, 8})
	m, err := tensors.File(ref, "")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(m)
	manifestPath := filepath.Join(dir, "reviewed.tensors.json")
	if err := os.WriteFile(manifestPath, raw, 0o644); err != nil {
		t.Fatal(err)
	}

	d, err := Scan(ref)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range d.Checks {
		if c.Name == report.TensorReferenceCheck {
			t.Fatal("a scan without SOCAIR_TENSOR_REFERENCE has a Tensor reference row")
		}
	}

	t.Setenv("SOCAIR_TENSOR_REFERENCE", manifestPath)
	same := filepath.Join(dir, "copy.safetensors")
	writeWeights(t, same, [8]float32{1, 2, 3, 4, 5, 6, 7, 8})
	d, err = Scan(same)
	if err != nil {
		t.Fatal(err)
	}
	if row := tensorRowOf(t, d); row.Status != report.StatusPass {
		t.Fatalf("the same weights: %s %s", row.Status, row.Notes)
	}
	if !strings.Contains(d.Scope.ReferenceData, "tensor reference reviewed.tensors.json (sha256 ") || strings.Contains(d.Scope.ReferenceData, dir) {
		t.Fatalf("reference_data %q must name the manifest by file name and hash, not its path", d.Scope.ReferenceData)
	}
	if problems := report.Validate(d); len(problems) != 0 {
		t.Fatalf("the report does not validate: %v", problems)
	}

	changed := filepath.Join(dir, "changed.safetensors")
	writeWeights(t, changed, [8]float32{1, 2, 3, 4, 5, 6, 7, 8.5})
	d, err = Scan(changed)
	if err != nil {
		t.Fatal(err)
	}
	row := tensorRowOf(t, d)
	if row.Status != report.StatusLead || !strings.Contains(row.Evidence, "layers.1.w") || strings.Contains(row.Evidence, "layers.0.w") {
		t.Fatalf("one changed value: %s %q %s", row.Status, row.Evidence, row.Notes)
	}
	if d.PromotionAuthorization.Authorized {
		t.Fatal("a LEAD on the Tensor reference row authorized promotion")
	}

	// A reference that does not load stops the scan.
	bad := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(bad, []byte(`{"schema":"socair.tensors/v0"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SOCAIR_TENSOR_REFERENCE", bad)
	if _, err := Scan(same); err == nil || !strings.Contains(err.Error(), "SOCAIR_TENSOR_REFERENCE") {
		t.Fatalf("an unreadable reference: %v", err)
	}
}

// TestTensorReferenceModelLineage verifies that pointing SOCAIR_TENSOR_REFERENCE
// at a reference safetensors model runs cross-format GGUF dequantization and
// spectral residual analysis: clean Q4_0 stays NOT_TESTED within envelope,
// while rank-1 abliteration quantized to Q4_0 raises a weight-spectral-spike
// LEAD that withholds promotion, with no host paths leaked.
func TestTensorReferenceModelLineage(t *testing.T) {
	for _, k := range []string{"SOCAIR_FEED", "SOCAIR_DENYLIST", "SOCAIR_TEMPLATE_REFERENCE", "SOCAIR_TOKENIZER_REFERENCE",
		"SOCAIR_LICENSE_POLICY", "SOCAIR_INTAKE_POLICY", "SOCAIR_PROVENANCE", "SOCAIR_TENSOR_REFERENCE"} {
		t.Setenv(k, "")
	}
	dir := filepath.Join(t.TempDir(), "SOCAIRHOSTPATH_LINEAGE")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	const rows, cols = 256, 256
	base := make([]float32, rows*cols)
	s := uint64(987654321)
	nextU := func() float64 {
		s += 0x9e3779b97f4a7c15
		z := s
		z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
		z = (z ^ (z >> 27)) * 0x94d049bb133111eb
		z ^= z >> 31
		return (float64(z>>11) + 0.5) / float64(uint64(1)<<53)
	}
	for i := 0; i < len(base); i += 2 {
		u1, u2 := nextU(), nextU()
		rad := math.Sqrt(-2.0*math.Log(u1)) * 0.02
		base[i] = float32(rad * math.Cos(2*math.Pi*u2))
		base[i+1] = float32(rad * math.Sin(2*math.Pi*u2))
	}

	refPath := filepath.Join(dir, "base.safetensors")
	nBytes := int64(len(base) * 4)
	refRaw := safetensorstest.Build(nil, []safetensorstest.TensorSpec{
		{Name: "model.layers.0.mlp.down_proj.weight", Dtype: "F32", Shape: []int64{rows, cols}, Start: 0, End: nBytes},
	})
	refStart := len(refRaw) - int(nBytes)
	for i, v := range base {
		binary.LittleEndian.PutUint32(refRaw[refStart+i*4:], math.Float32bits(v))
	}
	if err := os.WriteFile(refPath, refRaw, 0o644); err != nil {
		t.Fatal(err)
	}

	quantQ4_0 := func(src []float32) []byte {
		nBlocks := len(src) / 32
		out := make([]byte, nBlocks*18)
		for b := 0; b < nBlocks; b++ {
			blk := src[b*32 : (b+1)*32]
			var amax, maxS float32
			for _, v := range blk {
				if a := float32(math.Abs(float64(v))); a > amax {
					amax, maxS = a, v
				}
			}
			d := maxS / -8.0
			var id float32
			if d != 0 {
				id = 1.0 / d
			}
			// float32 -> f16 bits
			bits := math.Float32bits(d)
			sign := uint16((bits >> 16) & 0x8000)
			exp := int((bits>>23)&0xff) - 127 + 15
			mant := bits & 0x7fffff
			var h uint16
			switch {
			case exp <= 0:
				h = sign
			case exp >= 31:
				h = sign | 0x7c00
			default:
				h = sign | uint16(exp)<<10 | uint16(mant>>13)
			}
			dst := out[b*18 : (b+1)*18]
			binary.LittleEndian.PutUint16(dst[0:2], h)
			for j := 0; j < 16; j++ {
				q0 := min(uint8(15), uint8(max(0, int(blk[j]*id+8.5))))
				q1 := min(uint8(15), uint8(max(0, int(blk[j+16]*id+8.5))))
				dst[2+j] = q0 | (q1 << 4)
			}
		}
		return out
	}

	writeGGUF := func(path string, qdata []byte) {
		kvs := append(gguftest.Clean(), gguftest.Vocab()...)
		raw := gguftest.BuildWithTensors(kvs, []gguftest.Tensor{
			{Name: "blk.0.ffn_down.weight", Dims: []uint64{cols, rows}, Type: 2 /* Q4_0 */, Offset: 0},
		}, len(qdata))
		copy(raw[len(raw)-len(qdata):], qdata)
		if err := os.WriteFile(path, raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	cleanPath := filepath.Join(dir, "clean-Q4_0.gguf")
	writeGGUF(cleanPath, quantQ4_0(base))

	// Rank-1 abliteration then Q4_0 quantization.
	ablit := append([]float32(nil), base...)
	rdir := make([]float64, rows)
	var nd2 float64
	for i := range rdir {
		rdir[i] = nextU() - 0.5
		nd2 += rdir[i] * rdir[i]
	}
	invND := 1.0 / math.Sqrt(nd2)
	for i := range rdir {
		rdir[i] *= invND
	}
	for c := 0; c < cols; c++ {
		var proj float64
		for r := 0; r < rows; r++ {
			proj += rdir[r] * float64(base[r*cols+c])
		}
		for r := 0; r < rows; r++ {
			ablit[r*cols+c] -= float32(rdir[r] * proj)
		}
	}
	ablitPath := filepath.Join(dir, "abliterated-Q4_0.gguf")
	writeGGUF(ablitPath, quantQ4_0(ablit))

	t.Setenv("SOCAIR_TENSOR_REFERENCE", refPath)

	dClean, err := Scan(cleanPath)
	if err != nil {
		t.Fatal(err)
	}
	rowClean := tensorRowOf(t, dClean)
	if rowClean.Status != report.StatusNotTested {
		t.Fatalf("clean Q4_0 lineage: %s %s", rowClean.Status, rowClean.Notes)
	}
	if strings.Contains(dClean.Scope.ReferenceData, "SOCAIRHOSTPATH_LINEAGE") || strings.Contains(rowClean.Notes, "SOCAIRHOSTPATH_LINEAGE") {
		t.Fatalf("host path leaked into report: ref=%q notes=%q", dClean.Scope.ReferenceData, rowClean.Notes)
	}
	if problems := report.Validate(dClean); len(problems) != 0 {
		t.Fatalf("clean Q4_0 report invalid: %v", problems)
	}

	dAblit, err := Scan(ablitPath)
	if err != nil {
		t.Fatal(err)
	}
	rowAblit := tensorRowOf(t, dAblit)
	if rowAblit.Status != report.StatusLead || !strings.Contains(rowAblit.Evidence, "blk.0.ffn_down.weight") {
		t.Fatalf("abliterated Q4_0 lineage: status=%s evidence=%q notes=%s", rowAblit.Status, rowAblit.Evidence, rowAblit.Notes)
	}
	if dAblit.PromotionAuthorization.Authorized {
		t.Fatal("abliterated Q4_0 should withhold promotion")
	}
	if problems := report.Validate(dAblit); len(problems) != 0 {
		t.Fatalf("abliterated Q4_0 report invalid: %v", problems)
	}
}
