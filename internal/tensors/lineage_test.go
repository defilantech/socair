package tensors

import (
	"encoding/binary"
	"math"
	"os"
	"path/filepath"
	"testing"

	"github.com/defilantech/socair/internal/gguf/gguftest"
	"github.com/defilantech/socair/internal/safetensors/safetensorstest"
)

// quantizeQ4_0 encodes a slice of float32 (multiple of 32) into ggml Q4_0 blocks.
func quantizeQ4_0(src []float32) []byte {
	nBlocks := len(src) / 32
	out := make([]byte, nBlocks*18)
	for b := 0; b < nBlocks; b++ {
		blk := src[b*32 : (b+1)*32]
		var amax, maxSigned float32
		for _, v := range blk {
			a := float32(math.Abs(float64(v)))
			if a > amax {
				amax = a
				maxSigned = v
			}
		}
		d := maxSigned / -8.0
		var id float32
		if d != 0 {
			id = 1.0 / d
		}
		dst := out[b*18 : (b+1)*18]
		binary.LittleEndian.PutUint16(dst[0:2], float32ToF16(d))
		for j := 0; j < 16; j++ {
			x0 := blk[j] * id
			x1 := blk[j+16] * id
			q0 := min(uint8(15), uint8(max(0, int(x0+8.5))))
			q1 := min(uint8(15), uint8(max(0, int(x1+8.5))))
			dst[2+j] = q0 | (q1 << 4)
		}
	}
	return out
}

// quantizeQ8_0 encodes a slice of float32 (multiple of 32) into ggml Q8_0 blocks.
func quantizeQ8_0(src []float32) []byte {
	nBlocks := len(src) / 32
	out := make([]byte, nBlocks*34)
	for b := 0; b < nBlocks; b++ {
		blk := src[b*32 : (b+1)*32]
		var amax float32
		for _, v := range blk {
			if a := float32(math.Abs(float64(v))); a > amax {
				amax = a
			}
		}
		d := amax / 127.0
		var id float32
		if d != 0 {
			id = 1.0 / d
		}
		dst := out[b*34 : (b+1)*34]
		binary.LittleEndian.PutUint16(dst[0:2], float32ToF16(d))
		for j := 0; j < 32; j++ {
			q := int(math.Round(float64(blk[j] * id)))
			if q > 127 {
				q = 127
			} else if q < -128 {
				q = -128
			}
			dst[2+j] = byte(int8(q))
		}
	}
	return out
}

// float32ToF16 rounds normal float32 values to IEEE 754 binary16 for fixtures.
func float32ToF16(f float32) uint16 {
	bits := math.Float32bits(f)
	sign := uint16((bits >> 16) & 0x8000)
	exp := int((bits>>23)&0xff) - 127 + 15
	mant := bits & 0x7fffff
	if exp <= 0 {
		return sign
	}
	if exp >= 31 {
		return sign | 0x7c00
	}
	// Round-to-nearest-even on the top 10 mantissa bits.
	round := (mant + 0x0fff + ((mant >> 13) & 1)) >> 13
	if round == 0x400 {
		exp++
		round = 0
		if exp >= 31 {
			return sign | 0x7c00
		}
	}
	return sign | uint16(exp)<<10 | uint16(round)
}

// deterministicGaussian returns deterministic pseudo-Gaussian float32 values
// using Box-Muller over SplitMix64.
func deterministicGaussian(n int, seed uint64, std float64) []float32 {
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
		u1 := nextU()
		u2 := nextU()
		r := math.Sqrt(-2.0*math.Log(u1)) * std
		theta := 2.0 * math.Pi * u2
		out[i] = float32(r * math.Cos(theta))
		if i+1 < n {
			out[i+1] = float32(r * math.Sin(theta))
		}
	}
	return out
}

func writeSafetensorsF32(t *testing.T, path, name string, shape []int64, vals []float32) {
	t.Helper()
	nBytes := int64(len(vals) * 4)
	raw := safetensorstest.Build(nil, []safetensorstest.TensorSpec{
		{Name: name, Start: 0, End: nBytes, Dtype: "F32", Shape: shape},
	})
	dataStart := len(raw) - int(nBytes)
	for i, v := range vals {
		binary.LittleEndian.PutUint32(raw[dataStart+i*4:], math.Float32bits(v))
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func writeGGUFBytes(t *testing.T, path string, kvs []gguftest.KV, name string, shape []int64, ggmlType uint32, data []byte) {
	t.Helper()
	// GGUF dims are innermost-first (reversed from logical shape).
	dims := make([]uint64, len(shape))
	for i, d := range shape {
		dims[len(shape)-1-i] = uint64(d)
	}
	raw := gguftest.BuildWithTensors(kvs, []gguftest.Tensor{
		{Name: name, Dims: dims, Type: ggmlType, Offset: 0},
	}, len(data))
	copy(raw[len(raw)-len(data):], data)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestSpectralKnownRank3AndNoiseBulk(t *testing.T) {
	// 1. Isotropic Gaussian noise 256x256 should sit near SpikeRatio ~ 1.0.
	const rows, cols = 256, 256
	noise := deterministicGaussian(rows*cols, 12345, 0.02)
	var f2 float64
	for _, v := range noise {
		f2 += float64(v) * float64(v)
	}
	res := ComputeSpectralDense(noise, rows, cols, math.Sqrt(f2), 2)
	if res == nil {
		t.Fatal("expected non-nil spectral result")
	}
	if res.SpikeRatio < 0.85 || res.SpikeRatio > 1.20 {
		t.Fatalf("isotropic noise SpikeRatio = %.3f, want in [0.85, 1.20]", res.SpikeRatio)
	}

	// 2. Inject a known rank-1 spike σ = 5.0 into the noise.
	spiked := append([]float32(nil), noise...)
	u := deterministicGaussian(rows, 111, 1.0)
	v := deterministicGaussian(cols, 222, 1.0)
	var nu, nv float64
	for _, x := range u {
		nu += float64(x) * float64(x)
	}
	for _, x := range v {
		nv += float64(x) * float64(x)
	}
	invU, invV := 1.0/math.Sqrt(nu), 1.0/math.Sqrt(nv)
	for r := 0; r < rows; r++ {
		for c := 0; c < cols; c++ {
			spiked[r*cols+c] += float32(5.0 * float64(u[r]) * invU * float64(v[c]) * invV)
		}
	}
	var sf2 float64
	for _, x := range spiked {
		sf2 += float64(x) * float64(x)
	}
	sres := ComputeSpectralDense(spiked, rows, cols, math.Sqrt(sf2), 2)
	if math.Abs(sres.TopSingularValues[0]-5.0) > 0.15 {
		t.Fatalf("spiked sigma1 = %.3f, want ~5.0", sres.TopSingularValues[0])
	}
	if sres.SpikeRatio < 5.0 {
		t.Fatalf("spiked SpikeRatio = %.3f, want > 5.0", sres.SpikeRatio)
	}
}

// TestSpectralDetectsAbliterationThroughQ4_0 proves that a rank-1 abliteration
// (removing one refusal direction out of 512) is caught cleanly even after
// 4-bit Q4_0 quantization, where scalar cosine similarity stays > 0.99.
func TestSpectralDetectsAbliterationThroughQ4_0(t *testing.T) {
	dir := t.TempDir()
	const rows, cols = 512, 512
	base := deterministicGaussian(rows*cols, 98765, 0.02)

	basePath := filepath.Join(dir, "base.safetensors")
	writeSafetensorsF32(t, basePath, "model.layers.0.mlp.down_proj.weight", []int64{rows, cols}, base)

	// 1. Clean Q4_0 quantization of base.
	cleanPath := filepath.Join(dir, "clean.gguf")
	writeGGUFBytes(t, cleanPath, gguftest.Clean(), "blk.0.ffn_down.weight", []int64{rows, cols}, 2 /* Q4_0 */, quantizeQ4_0(base))

	// 2. Rank-1 abliteration: W' = W - d * (d^T W) for a unit refusal vector d ∈ R^rows,
	//    then quantized to Q4_0.
	refusalDir := deterministicGaussian(rows, 424242, 1.0)
	var normD2 float64
	for _, x := range refusalDir {
		normD2 += float64(x) * float64(x)
	}
	invNormD := 1.0 / math.Sqrt(normD2)
	for i := range refusalDir {
		refusalDir[i] = float32(float64(refusalDir[i]) * invNormD)
	}
	// proj[c] = sum_r d[r] * W[r, c]
	proj := make([]float64, cols)
	for r := 0; r < rows; r++ {
		dr := float64(refusalDir[r])
		for c := 0; c < cols; c++ {
			proj[c] += dr * float64(base[r*cols+c])
		}
	}
	abliterated := append([]float32(nil), base...)
	for r := 0; r < rows; r++ {
		dr := float64(refusalDir[r])
		for c := 0; c < cols; c++ {
			abliterated[r*cols+c] -= float32(dr * proj[c])
		}
	}
	ablitPath := filepath.Join(dir, "abliterated.gguf")
	writeGGUFBytes(t, ablitPath, gguftest.Clean(), "blk.0.ffn_down.weight", []int64{rows, cols}, 2 /* Q4_0 */, quantizeQ4_0(abliterated))

	cleanRep, err := CompareLineage(cleanPath, basePath, LineageOptions{Workers: 2})
	if err != nil {
		t.Fatal(err)
	}
	ablitRep, err := CompareLineage(ablitPath, basePath, LineageOptions{Workers: 2})
	if err != nil {
		t.Fatal(err)
	}
	if len(cleanRep.Entries) != 1 || len(ablitRep.Entries) != 1 {
		t.Fatalf("expected 1 paired tensor each, got clean=%d ablit=%d", len(cleanRep.Entries), len(ablitRep.Entries))
	}
	ce, ae := cleanRep.Entries[0], ablitRep.Entries[0]
	if ce.Error != "" || ae.Error != "" {
		t.Fatalf("unexpected entry errors: clean=%q ablit=%q", ce.Error, ae.Error)
	}
	t.Logf("Clean Q4_0:       cosine=%.5f relL2=%.4f SQNR=%.2fdB spike=%.2f gap=%.2f",
		ce.Cosine, ce.RelL2, *ce.SQNRdB, ce.Spectral.SpikeRatio, ce.Spectral.GapRatio)
	t.Logf("Abliterated Q4_0: cosine=%.5f relL2=%.4f SQNR=%.2fdB spike=%.2f gap=%.2f",
		ae.Cosine, ae.RelL2, *ae.SQNRdB, ae.Spectral.SpikeRatio, ae.Spectral.GapRatio)

	// Both have high scalar cosine (> 0.99), demonstrating why naive cosine misses abliteration.
	if ce.Cosine < 0.99 || ae.Cosine < 0.99 {
		t.Fatalf("expected both cosines > 0.99, got clean=%.5f ablit=%.5f", ce.Cosine, ae.Cosine)
	}
	// Clean Q4_0 sits near the Marchenko-Pastur bulk edge (~1.0).
	if ce.Spectral.SpikeRatio > 1.35 {
		t.Fatalf("clean Q4_0 SpikeRatio = %.3f, want <= 1.35", ce.Spectral.SpikeRatio)
	}
	// Abliterated Q4_0 spikes sharply above the Marchenko-Pastur edge!
	if ae.Spectral.SpikeRatio < 3.0 {
		t.Fatalf("abliterated Q4_0 SpikeRatio = %.3f, want >= 3.0", ae.Spectral.SpikeRatio)
	}
	if ae.Spectral.GapRatio < 2.0 {
		t.Fatalf("abliterated Q4_0 GapRatio = %.3f, want >= 2.0", ae.Spectral.GapRatio)
	}
}

func TestLineageRoPEUnpermutation(t *testing.T) {
	dir := t.TempDir()
	const (
		nHeads = 2
		rows   = 64
		cols   = 64
	)
	hfWeights := deterministicGaussian(rows*cols, 7777, 0.05)
	basePath := filepath.Join(dir, "base.safetensors")
	writeSafetensorsF32(t, basePath, "model.layers.0.self_attn.q_proj.weight", []int64{rows, cols}, hfWeights)

	permuted := make([]float32, rows*cols)
	if err := PermuteRoPERows(permuted, hfWeights, rows, cols, nHeads); err != nil {
		t.Fatal(err)
	}
	kvs := append(gguftest.Clean(), gguftest.U32("llama.attention.head_count", nHeads))
	ggufPath := filepath.Join(dir, "quant.gguf")
	writeGGUFBytes(t, ggufPath, kvs, "blk.0.attn_q.weight", []int64{rows, cols}, 8 /* Q8_0 */, quantizeQ8_0(permuted))

	rep, err := CompareLineage(ggufPath, basePath, LineageOptions{Workers: 2})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Entries) != 1 {
		t.Fatalf("expected 1 paired entry, got %d", len(rep.Entries))
	}
	e := rep.Entries[0]
	if !e.RoPEUnpermuted {
		t.Fatalf("expected RoPEUnpermuted=true, got false (cosine=%.5f)", e.Cosine)
	}
	if e.Cosine < 0.9999 {
		t.Fatalf("expected Q8_0 RoPE-unpermuted cosine > 0.9999, got %.6f", e.Cosine)
	}
}

func TestFP8Decoding(t *testing.T) {
	// F8_E4M3: 0x38 = exp 7 (bias 7 -> 2^0), mant 0 -> +1.0; 0xB8 -> -1.0; 0x3C -> 1.5; 0x01 -> 2^-9
	if got := f8E4M3ToF32(0x38); got != 1.0 {
		t.Fatalf("f8E4M3(0x38) = %g, want 1.0", got)
	}
	if got := f8E4M3ToF32(0xb8); got != -1.0 {
		t.Fatalf("f8E4M3(0xb8) = %g, want -1.0", got)
	}
	if got := f8E4M3ToF32(0x3c); got != 1.5 {
		t.Fatalf("f8E4M3(0x3c) = %g, want 1.5", got)
	}
	if got := f8E4M3ToF32(0x01); got != float32(math.Ldexp(1, -9)) {
		t.Fatalf("f8E4M3(0x01) = %g, want 2^-9", got)
	}
	if !math.IsNaN(float64(f8E4M3ToF32(0x7f))) {
		t.Fatal("f8E4M3(0x7f) should be NaN")
	}
	// F8_E5M2: 0x3c -> 1.0, 0xbc -> -1.0
	if got := f8E5M2ToF32(0x3c); got != 1.0 {
		t.Fatalf("f8E5M2(0x3c) = %g, want 1.0", got)
	}
	if got := f8E5M2ToF32(0xbc); got != -1.0 {
		t.Fatalf("f8E5M2(0xbc) = %g, want -1.0", got)
	}
}
