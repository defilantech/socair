package tensors

import (
	"encoding/binary"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/defilantech/socair/internal/gguf/gguftest"
	"github.com/defilantech/socair/internal/safetensors/safetensorstest"
)

func f32Bytes(vals []float32) []byte {
	b := make([]byte, len(vals)*4)
	for i, v := range vals {
		binary.LittleEndian.PutUint32(b[i*4:], math.Float32bits(v))
	}
	return b
}

func writeTestSafetensors(t *testing.T, path string, specMap map[string]struct {
	shape []int64
	vals  []float32
}) {
	t.Helper()
	names := make([]string, 0, len(specMap))
	for k := range specMap {
		names = append(names, k)
	}
	sort.Strings(names)
	var specs []safetensorstest.TensorSpec
	var data []byte
	var off int64
	for _, name := range names {
		s := specMap[name]
		raw := f32Bytes(s.vals)
		specs = append(specs, safetensorstest.TensorSpec{
			Name: name, Start: off, End: off + int64(len(raw)), Dtype: "F32", Shape: s.shape,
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

type ggufTensorPayload struct {
	name     string
	dims     []uint64
	ggmlType uint32
	data     []byte
}

func writeTestGGUF(t *testing.T, path string, kvs []gguftest.KV, items []ggufTensorPayload) {
	t.Helper()
	var ts []gguftest.Tensor
	var data []byte
	for _, it := range items {
		// Align each tensor offset to 32 bytes.
		for len(data)%32 != 0 {
			data = append(data, 0)
		}
		ts = append(ts, gguftest.Tensor{
			Name:   it.name,
			Dims:   it.dims,
			Type:   it.ggmlType,
			Offset: uint64(len(data)),
		})
		data = append(data, it.data...)
	}
	raw := gguftest.BuildWithTensors(kvs, ts, len(data))
	copy(raw[len(raw)-len(data):], data)
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestLineageFingerprintFalsification covers #162's exact falsification suite:
//   - seeded Gaussian base (safetensors)
//   - 5% Gaussian noise fine-tune -> consistent match
//   - block-quantized GGUF copy (Q4_0 / Q8_0, cross-format GGUF <-> HF names) -> consistent match
//   - unrelated same-shape Gaussian model -> no match
//   - wrong-tensor comparison (swapped weights) -> no match
//   - RoPE Q/K projections are never included in extracted fingerprints.
func TestLineageFingerprintFalsification(t *testing.T) {
	dir := t.TempDir()
	const rows, cols = 64, 64
	const n = rows * cols

	baseEmbd := deterministicGaussian(n, 101, 0.5)
	baseQ := deterministicGaussian(n, 102, 0.5)
	baseK := deterministicGaussian(n, 103, 0.5)
	baseV := deterministicGaussian(n, 104, 0.5)
	baseO := deterministicGaussian(n, 105, 0.5)
	baseDown := deterministicGaussian(n, 106, 0.5)
	baseUp := deterministicGaussian(n, 107, 0.5)
	baseNorm := deterministicGaussian(cols, 108, 1.0)

	basePath := filepath.Join(dir, "base.safetensors")
	writeTestSafetensors(t, basePath, map[string]struct {
		shape []int64
		vals  []float32
	}{
		"model.embed_tokens.weight":              {[]int64{rows, cols}, baseEmbd},
		"model.layers.0.self_attn.q_proj.weight": {[]int64{rows, cols}, baseQ},
		"model.layers.0.self_attn.k_proj.weight": {[]int64{rows, cols}, baseK},
		"model.layers.0.self_attn.v_proj.weight": {[]int64{rows, cols}, baseV},
		"model.layers.0.self_attn.o_proj.weight": {[]int64{rows, cols}, baseO},
		"model.layers.0.mlp.down_proj.weight":    {[]int64{rows, cols}, baseDown},
		"model.layers.0.mlp.up_proj.weight":      {[]int64{rows, cols}, baseUp},
		"model.norm.weight":                      {[]int64{cols}, baseNorm},
	})

	fp, err := ExtractLineageFingerprint(basePath, FingerprintOptions{
		Name:             "test-base-7b",
		Aliases:          []string{"org/Test-Base-7B"},
		SamplesPerTensor: 512,
		MaxTensors:       8,
	})
	if err != nil {
		t.Fatalf("ExtractLineageFingerprint: %v", err)
	}
	// RoPE Q/K projections must never be selected.
	for _, ft := range fp.Tensors {
		if strings.Contains(ft.Name, "q_proj") || strings.Contains(ft.Name, "k_proj") {
			t.Fatalf("RoPE-permuted tensor %q must not be included in fingerprint", ft.Name)
		}
	}
	if len(fp.Tensors) != 6 {
		t.Fatalf("expected 6 non-RoPE tensors, got %d", len(fp.Tensors))
	}

	// Compact size check (must round-trip cleanly via ParseLineageFingerprint).
	raw, err := json.Marshal(fp)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) > 80*1024 {
		t.Fatalf("fingerprint JSON too large: %d bytes", len(raw))
	}
	parsed, err := ParseLineageFingerprint(raw)
	if err != nil {
		t.Fatalf("ParseLineageFingerprint: %v", err)
	}

	// 1. Fine-tune (5% Gaussian noise) -> expect match.
	addNoise := func(src []float32, seed uint64) []float32 {
		noise := deterministicGaussian(len(src), seed, 0.025)
		out := make([]float32, len(src))
		for i := range src {
			out[i] = src[i] + noise[i]
		}
		return out
	}
	ftPath := filepath.Join(dir, "finetune.safetensors")
	writeTestSafetensors(t, ftPath, map[string]struct {
		shape []int64
		vals  []float32
	}{
		"model.embed_tokens.weight":              {[]int64{rows, cols}, addNoise(baseEmbd, 201)},
		"model.layers.0.self_attn.v_proj.weight": {[]int64{rows, cols}, addNoise(baseV, 204)},
		"model.layers.0.self_attn.o_proj.weight": {[]int64{rows, cols}, addNoise(baseO, 205)},
		"model.layers.0.mlp.down_proj.weight":    {[]int64{rows, cols}, addNoise(baseDown, 206)},
		"model.layers.0.mlp.up_proj.weight":      {[]int64{rows, cols}, addNoise(baseUp, 207)},
		"model.norm.weight":                      {[]int64{cols}, addNoise(baseNorm, 208)},
	})
	ftMatch, err := MatchLineageFingerprint(ftPath, parsed)
	if err != nil {
		t.Fatalf("MatchLineageFingerprint(finetune): %v", err)
	}
	if !ftMatch.Consistent || ftMatch.MedianCosine < 0.99 {
		t.Fatalf("fine-tune (5%% noise) expected consistent match (>0.99), got consistent=%v median=%.5f", ftMatch.Consistent, ftMatch.MedianCosine)
	}

	// 2. Block-quantized GGUF copy (Q4_0 + Q8_0 + F32 norm, GGUF tensor names) -> expect cross-format match.
	ggufPath := filepath.Join(dir, "quant.gguf")
	writeTestGGUF(t, ggufPath, []gguftest.KV{
		gguftest.Str("general.architecture", "llama"),
		gguftest.Str("general.base_model.0.name", "Test-Base-7B"),
	}, []ggufTensorPayload{
		{"token_embd.weight", []uint64{cols, rows}, 8, quantizeQ8_0(baseEmbd)},
		{"blk.0.attn_v.weight", []uint64{cols, rows}, 2, quantizeQ4_0(baseV)},
		{"blk.0.attn_output.weight", []uint64{cols, rows}, 2, quantizeQ4_0(baseO)},
		{"blk.0.ffn_down.weight", []uint64{cols, rows}, 2, quantizeQ4_0(baseDown)},
		{"blk.0.ffn_up.weight", []uint64{cols, rows}, 8, quantizeQ8_0(baseUp)},
		{"output_norm.weight", []uint64{cols}, 0, f32Bytes(baseNorm)},
	})
	qMatch, err := MatchLineageFingerprint(ggufPath, parsed)
	if err != nil {
		t.Fatalf("MatchLineageFingerprint(gguf): %v", err)
	}
	if !qMatch.Consistent || qMatch.Matched != 6 || qMatch.MedianCosine < 0.97 {
		t.Fatalf("Q4_0/Q8_0 GGUF copy expected cross-format match (6/6, >0.97), got consistent=%v matched=%d/%d median=%.5f",
			qMatch.Consistent, qMatch.Matched, qMatch.Total, qMatch.MedianCosine)
	}

	// 3. Unrelated same-shape Gaussian model -> expect no match.
	unrelPath := filepath.Join(dir, "unrelated.safetensors")
	writeTestSafetensors(t, unrelPath, map[string]struct {
		shape []int64
		vals  []float32
	}{
		"model.embed_tokens.weight":              {[]int64{rows, cols}, deterministicGaussian(n, 901, 0.5)},
		"model.layers.0.self_attn.v_proj.weight": {[]int64{rows, cols}, deterministicGaussian(n, 904, 0.5)},
		"model.layers.0.self_attn.o_proj.weight": {[]int64{rows, cols}, deterministicGaussian(n, 905, 0.5)},
		"model.layers.0.mlp.down_proj.weight":    {[]int64{rows, cols}, deterministicGaussian(n, 906, 0.5)},
		"model.layers.0.mlp.up_proj.weight":      {[]int64{rows, cols}, deterministicGaussian(n, 907, 0.5)},
		"model.norm.weight":                      {[]int64{cols}, deterministicGaussian(cols, 908, 1.0)},
	})
	uMatch, err := MatchLineageFingerprint(unrelPath, parsed)
	if err != nil {
		t.Fatalf("MatchLineageFingerprint(unrelated): %v", err)
	}
	if uMatch.Consistent || uMatch.MedianCosine > 0.25 {
		t.Fatalf("unrelated model expected no match (<0.25), got consistent=%v median=%.5f", uMatch.Consistent, uMatch.MedianCosine)
	}

	// 4. Falsification: comparing the wrong tensors (cyclic permutation of weights across tensors) -> must NOT match!
	swappedPath := filepath.Join(dir, "swapped.safetensors")
	writeTestSafetensors(t, swappedPath, map[string]struct {
		shape []int64
		vals  []float32
	}{
		"model.embed_tokens.weight":              {[]int64{rows, cols}, baseV},
		"model.layers.0.self_attn.v_proj.weight": {[]int64{rows, cols}, baseO},
		"model.layers.0.self_attn.o_proj.weight": {[]int64{rows, cols}, baseDown},
		"model.layers.0.mlp.down_proj.weight":    {[]int64{rows, cols}, baseUp},
		"model.layers.0.mlp.up_proj.weight":      {[]int64{rows, cols}, baseEmbd},
		"model.norm.weight":                      {[]int64{cols}, baseNorm},
	})
	sMatch, err := MatchLineageFingerprint(swappedPath, parsed)
	if err != nil {
		t.Fatalf("MatchLineageFingerprint(swapped): %v", err)
	}
	if sMatch.Consistent || sMatch.MedianCosine > 0.25 {
		t.Fatalf("wrong-tensor comparison must not match, got consistent=%v median=%.5f", sMatch.Consistent, sMatch.MedianCosine)
	}
}

func TestParseLineageFingerprintRejectsMalformed(t *testing.T) {
	badCases := []string{
		`{}`,
		`{"schema":"wrong","name":"x","tensors":[]}`,
		`{"schema":"socair.lineage-fp/v1","name":"x","tensors":[]}`,
		`{"schema":"socair.lineage-fp/v1","name":"x","tensors":[{"name":"w","shape":[4],"count":2,"values_f32_b64":"AAAA"}]}`,
		`{"schema":"socair.lineage-fp/v1","name":"x","unknown":1,"tensors":[]}`,
	}
	for i, raw := range badCases {
		if _, err := ParseLineageFingerprint([]byte(raw)); err == nil {
			t.Errorf("case %d: expected error for malformed fingerprint %s", i, raw)
		}
	}
}
