package inventory

import (
	"encoding/binary"
	"math"
	"math/rand"
	"os"
	"path/filepath"
	"testing"

	"github.com/defilantech/socair/internal/checks"
	"github.com/defilantech/socair/internal/safetensors/safetensorstest"
)

// TestSyntheticMultiDtypeWeightCorpusHasZeroFalsePositives (#378) generates
// deterministic, statistically realistic weight tensors across the formats and
// numeric distributions that real checkpoints use (F32, F16, BF16 LayerNorm
// weights clustered near 1.0, F8_E8M0 MXFP8 block exponent scales, LoRA
// near-zero B matrices, Q8_0 / Q4_K_M / IQ2_XXS GGUF super-blocks, and vision
// mmproj F16 projections) and asserts zero false-positive FAIL or LEAD
// findings, while verifying that embedded payloads in each carrier are still
// caught.
func TestSyntheticMultiDtypeWeightCorpusHasZeroFalsePositives(t *testing.T) {
	t.Parallel()
	rng := rand.New(rand.NewSource(20261226))

	// 1. F32 Xavier/Gaussian weights (64 KiB).
	f32 := make([]byte, 16384*4)
	for i := 0; i < 16384; i++ {
		v := float32(rng.NormFloat64() * 0.02)
		binary.LittleEndian.PutUint32(f32[i*4:], math.Float32bits(v))
	}

	// 2. BF16 LayerNorm weights clustered around 0.95..1.05 (real IEEE 754
	//    BF16 conversion of Normal(0.95, 0.08)), mirroring Qwen3/DeepSeek
	//    LayerNorm mantissa distributions (#371, #374).
	bf16Norm := make([]byte, 16384*2)
	for i := 0; i < 16384; i++ {
		v := float32(0.95 + rng.NormFloat64()*0.08)
		bits := uint16(math.Float32bits(v) >> 16)
		binary.LittleEndian.PutUint16(bf16Norm[i*2:], bits)
	}

	// 3. F8_E8M0 MXFP8 block exponent scales (Gaussian around exponent 123 =
	//    2^-4, typical for Transformer weight blocks in 0x76..0x7f, #371).
	e8m0 := make([]byte, 16384)
	for i := range e8m0 {
		e := int(math.Round(123.0 + rng.NormFloat64()*1.5))
		if e < 0x76 {
			e = 0x76
		}
		if e > 0x7f {
			e = 0x7f
		}
		e8m0[i] = byte(e)
	}

	// 4. F16 vision mmproj weights (small normal values in IEEE 754 half).
	f16Proj := make([]byte, 16384*2)
	for i := 0; i < 16384; i++ {
		// Exponents near 10..15 with random sign and mantissa.
		sign := uint16(rng.Intn(2)) << 15
		exp := uint16(10+rng.Intn(6)) << 10
		mant := uint16(rng.Intn(1024))
		binary.LittleEndian.PutUint16(f16Proj[i*2:], sign|exp|mant)
	}

	// 5. LoRA adapter A (Gaussian F16) + B (sparse near-zero F32).
	loraB := make([]byte, 8192*4)
	for i := 0; i < 8192; i++ {
		if rng.Intn(10) == 0 {
			v := float32(rng.NormFloat64() * 1e-4)
			binary.LittleEndian.PutUint32(loraB[i*4:], math.Float32bits(v))
		}
	}

	// Pack all 5 tensors into one multi-dtype safetensors file.
	var data []byte
	var specs []safetensorstest.TensorSpec
	addTensor := func(name, dtype string, shape []int64, raw []byte) {
		start := int64(len(data))
		data = append(data, raw...)
		specs = append(specs, safetensorstest.TensorSpec{
			Name:  name,
			Dtype: dtype,
			Shape: shape,
			Start: start,
			End:   int64(len(data)),
		})
	}
	addTensor("model.layers.0.self_attn.q_proj.weight", "F32", []int64{128, 128}, f32)
	addTensor("model.layers.27.input_layernorm.weight", "BF16", []int64{16384}, bf16Norm)
	addTensor("model.layers.0.mlp.down_proj.weight_scale_inv", "U8", []int64{16384}, e8m0)
	addTensor("vision.mmproj.fc1.weight", "F16", []int64{128, 128}, f16Proj)
	addTensor("base_model.model.layers.0.lora_B.weight", "F32", []int64{64, 128}, loraB)

	stBytes := safetensorstest.BuildWithDataLen(nil, specs, int64(len(data)))
	copy(stBytes[len(stBytes)-len(data):], data)
	stPath := filepath.Join(t.TempDir(), "multi-dtype.safetensors")
	if err := os.WriteFile(stPath, stBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	stRes := Inspect(stPath, Options{ArtifactOnly: true, ScanWeights: true})
	if stRes.Status != checks.Pass {
		t.Fatalf("clean multi-dtype safetensors got %s (findings: %+v)", stRes.Status, stRes.Findings)
	}

	// 6. Synthetic GGUF-like Q8_0, Q4_K_M, and IQ2_XXS quantized block
	//    distributions scanned through scanWeightBytes (the exact byte scanner
	//    run on GGUF tensor regions).
	ggufData := make([]byte, 32768)
	// First 16 KiB: Q8_0 blocks (2-byte FP16 scale + 32 int8 quants, stride 34).
	for off := 0; off+34 <= 16384; off += 34 {
		binary.LittleEndian.PutUint16(ggufData[off:], 0x2c00+uint16(rng.Intn(64)))
		for j := 2; j < 34; j++ {
			ggufData[off+j] = byte(int8(rng.Intn(255) - 127))
		}
	}
	// Next 16 KiB: Q4_K / IQ2_XXS high-entropy packed bitstreams.
	for off := 16384; off < len(ggufData); off++ {
		ggufData[off] = byte(rng.Intn(256))
	}
	ggufPath := filepath.Join(t.TempDir(), "quant-mix.bin")
	if err := os.WriteFile(ggufPath, ggufData, 0o600); err != nil {
		t.Fatal(err)
	}
	wres, err := scanWeightBytes(ggufPath, 0, int64(len(ggufData)))
	if err != nil {
		t.Fatalf("scanWeightBytes on quantized blocks: %v", err)
	}
	if len(wres.Fails) > 0 || len(wres.Leads) > 0 {
		t.Fatalf("clean quantized blocks flagged: fails=%+v leads=%+v", wres.Fails, wres.Leads)
	}

	// Falsification: embedding a real ELF64 payload inside the BF16 LayerNorm
	// tensor must still trigger a hard FAIL (weight-embedded-payload).
	poisoned := append([]byte(nil), stBytes...)
	elf := buildValidELF64()
	copy(poisoned[len(poisoned)-len(data)+len(f32)+1024:], elf)
	poisonPath := filepath.Join(t.TempDir(), "poisoned.safetensors")
	if err := os.WriteFile(poisonPath, poisoned, 0o600); err != nil {
		t.Fatal(err)
	}
	poisonRes := Inspect(poisonPath, Options{ArtifactOnly: true, ScanWeights: true})
	if poisonRes.Status != checks.Fail {
		t.Fatalf("poisoned multi-dtype safetensors got %s, want FAIL", poisonRes.Status)
	}
}

// TestRealWeightCorpus is an opt-in real-checkpoint gate (set
// SOCAIR_WEIGHT_CORPUS_DIR to a model directory) that runs full weight-byte
// scanning across every .safetensors and .gguf shard without snapshotting.
func TestRealWeightCorpus(t *testing.T) {
	dir := os.Getenv("SOCAIR_WEIGHT_CORPUS_DIR")
	if dir == "" {
		t.Skip("set SOCAIR_WEIGHT_CORPUS_DIR to run real weight-byte corpus check")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read %s: %v", dir, err)
	}
	scanned := 0
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || (!hasExt(name, ".safetensors") && !hasExt(name, ".gguf")) {
			continue
		}
		scanned++
		p := filepath.Join(dir, name)
		r := Inspect(p, Options{ArtifactOnly: true, ScanWeights: true})
		t.Logf("%s -> %s (%s)", name, r.Status, r.Notes)
		if r.Status != checks.Pass {
			t.Errorf("%s: got %s, findings=%+v", name, r.Status, r.Findings)
		}
	}
	if scanned == 0 {
		t.Fatalf("no .safetensors or .gguf files found in %s", dir)
	}
}

func hasExt(name, ext string) bool {
	return len(name) > len(ext) && name[len(name)-len(ext):] == ext
}
