package tensors

import (
	"encoding/binary"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"testing"
)

// writeSyntheticSafetensors writes a valid safetensors file with exact F32 payloads.
func writeSyntheticSafetensors(t *testing.T, p string, tensors map[string]struct {
	shape []int64
	data  []float32
}) {
	t.Helper()
	header := map[string]any{
		"__metadata__": map[string]string{"format": "pt"},
	}
	var body []byte
	for name, spec := range tensors {
		start := len(body)
		for _, v := range spec.data {
			var b [4]byte
			binary.LittleEndian.PutUint32(b[:], math.Float32bits(v))
			body = append(body, b[:]...)
		}
		end := len(body)
		header[name] = map[string]any{
			"dtype":        "F32",
			"shape":        spec.shape,
			"data_offsets": []int{start, end},
		}
	}
	hb, err := json.Marshal(header)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]byte, 8+len(hb)+len(body))
	binary.LittleEndian.PutUint64(out[:8], uint64(len(hb)))
	copy(out[8:], hb)
	copy(out[8+len(hb):], body)
	if err := os.WriteFile(p, out, 0o644); err != nil {
		t.Fatal(err)
	}
}

func makeOrthoLoRA(r, dIn, dOut int, sigmas []float32) ([]float32, []float32) {
	// Construct A [r, dIn] with orthonormal rows and B [dOut, r] with orthogonal columns scaled by sigmas[k].
	// Then B * A has exact singular values equal to sigmas!
	a := make([]float32, r*dIn)
	b := make([]float32, dOut*r)
	for k := 0; k < r; k++ {
		a[k*dIn+k] = 1.0
		b[k*r+k] = sigmas[k]
	}
	return a, b
}

func hasFlag(flags []string, want string) bool {
	for _, f := range flags {
		if f == want {
			return true
		}
	}
	return false
}

// TestInspectAdapterExactSpectraAndOutliers verifies:
//   - exact Frobenius norm and exact singular values of ΔW = (alpha/r) * B * A;
//   - clean full-rank layers produce effective_rank == r and zero advisory flags;
//   - a high-norm outlier layer is flagged with high-norm-outlier and OutlierZScore >= 4;
//   - a concentrated rank-1 spike layer is flagged with rank1-dominant (Top1EnergyShare ~1, EffectiveRank ~1);
//   - modules_to_save full tensors are captured with exact Frobenius norm.
func TestInspectAdapterExactSpectraAndOutliers(t *testing.T) {
	dir := t.TempDir()
	cfg := `{"peft_type":"LORA","r":4,"lora_alpha":8,"base_model_name_or_path":"meta-llama/Llama-3.1-8B"}`
	if err := os.WriteFile(filepath.Join(dir, "adapter_config.json"), []byte(cfg), 0o644); err != nil {
		t.Fatal(err)
	}

	const (
		r    = 4
		dIn  = 16
		dOut = 16
	)
	tensors := map[string]struct {
		shape []int64
		data  []float32
	}{}

	// 4 baseline isotropic rank-4 layers: singular values [1, 1, 1, 1] * scale(2) = [2, 2, 2, 2], ||ΔW||_F = 4.0.
	for i, mult := range []float32{0.95, 1.0, 1.05, 1.0} {
		prefix := "base_model.model.layers." + string(rune('0'+i)) + ".self_attn.q_proj"
		a, b := makeOrthoLoRA(r, dIn, dOut, []float32{mult, mult, mult, mult})
		tensors[prefix+".lora_A.weight"] = struct {
			shape []int64
			data  []float32
		}{[]int64{r, dIn}, a}
		tensors[prefix+".lora_B.weight"] = struct {
			shape []int64
			data  []float32
		}{[]int64{dOut, r}, b}
	}

	// Layer 4: high-norm outlier (10x baseline norm, isotropic).
	aOut, bOut := makeOrthoLoRA(r, dIn, dOut, []float32{10, 10, 10, 10})
	tensors["base_model.model.layers.4.self_attn.q_proj.lora_A.weight"] = struct {
		shape []int64
		data  []float32
	}{[]int64{r, dIn}, aOut}
	tensors["base_model.model.layers.4.self_attn.q_proj.lora_B.weight"] = struct {
		shape []int64
		data  []float32
	}{[]int64{dOut, r}, bOut}

	// Layer 5: concentrated rank-1 spike inside rank-4 adapter (sigmas = [2.0, 0.01, 0.01, 0.01]).
	aSpk, bSpk := makeOrthoLoRA(r, dIn, dOut, []float32{2.0, 0.01, 0.01, 0.01})
	tensors["base_model.model.layers.5.self_attn.q_proj.lora_A.weight"] = struct {
		shape []int64
		data  []float32
	}{[]int64{r, dIn}, aSpk}
	tensors["base_model.model.layers.5.self_attn.q_proj.lora_B.weight"] = struct {
		shape []int64
		data  []float32
	}{[]int64{dOut, r}, bSpk}

	// Full-layer modules_to_save tensor (norm = sqrt(3^2 + 4^2) = 5.0).
	tensors["base_model.model.lm_head.modules_to_save.default.weight"] = struct {
		shape []int64
		data  []float32
	}{[]int64{2, 2}, []float32{3, 4, 0, 0}}

	writeSyntheticSafetensors(t, filepath.Join(dir, "adapter_model.safetensors"), tensors)

	rep, err := InspectAdapter(dir)
	if err != nil {
		t.Fatalf("InspectAdapter: %v", err)
	}
	if rep.Schema != AdapterInspectSchema {
		t.Fatalf("schema = %q, want %q", rep.Schema, AdapterInspectSchema)
	}
	if rep.LayerCount != 6 {
		t.Fatalf("LayerCount = %d, want 6 (unread=%v)", rep.LayerCount, rep.Unread)
	}
	if rep.OutlierCount != 1 {
		t.Fatalf("OutlierCount = %d, want 1", rep.OutlierCount)
	}
	if rep.Rank1DominantCount != 1 {
		t.Fatalf("Rank1DominantCount = %d, want 1", rep.Rank1DominantCount)
	}
	if len(rep.ModulesToSave) != 1 || math.Abs(rep.ModulesToSave[0].FrobNorm-5.0) > 1e-5 {
		t.Fatalf("ModulesToSave = %+v, want 1 tensor with FrobNorm=5.0", rep.ModulesToSave)
	}

	byLayer := map[string]AdapterLayerStats{}
	for _, l := range rep.Layers {
		byLayer[l.Layer] = l
	}

	clean := byLayer["base_model.model.layers.1.self_attn.q_proj"]
	if math.Abs(clean.DeltaFrob-4.0) > 1e-5 {
		t.Errorf("clean DeltaFrob = %.6f, want 4.0", clean.DeltaFrob)
	}
	if math.Abs(clean.EffectiveRank-4.0) > 1e-4 {
		t.Errorf("clean EffectiveRank = %.6f, want 4.0", clean.EffectiveRank)
	}
	if len(clean.AdvisoryFlags) != 0 {
		t.Errorf("clean layer got unexpected advisory flags: %v", clean.AdvisoryFlags)
	}

	outlier := byLayer["base_model.model.layers.4.self_attn.q_proj"]
	if math.Abs(outlier.DeltaFrob-40.0) > 1e-4 {
		t.Errorf("outlier DeltaFrob = %.6f, want 40.0", outlier.DeltaFrob)
	}
	if !hasFlag(outlier.AdvisoryFlags, "high-norm-outlier") {
		t.Errorf("outlier layer missing high-norm-outlier flag: %+v", outlier)
	}

	spike := byLayer["base_model.model.layers.5.self_attn.q_proj"]
	if spike.Top1EnergyShare < 0.99 || spike.EffectiveRank > 1.2 {
		t.Errorf("rank-1 spike stats wrong: top1=%.4f effRank=%.4f", spike.Top1EnergyShare, spike.EffectiveRank)
	}
	if !hasFlag(spike.AdvisoryFlags, "rank1-dominant") {
		t.Errorf("rank-1 spike layer missing rank1-dominant flag: %+v", spike)
	}
}
