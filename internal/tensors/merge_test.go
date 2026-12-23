package tensors

import (
	"math"
	"path/filepath"
	"testing"
)

func TestCheckMergeLinearFrankenmergeAndNonLinear(t *testing.T) {
	dir := t.TempDir()
	shape := []int64{16, 16}
	n := 256

	a0 := deterministicGaussian(n, 11, 1.0)
	a1 := deterministicGaussian(n, 12, 1.0)
	b0 := deterministicGaussian(n, 21, 1.0)
	b1 := deterministicGaussian(n, 22, 1.0)

	parentA := filepath.Join(dir, "a.safetensors")
	parentB := filepath.Join(dir, "b.safetensors")
	writeTestSafetensors(t, parentA, map[string]struct {
		shape []int64
		vals  []float32
	}{
		"w0": {shape, a0},
		"w1": {shape, a1},
	})
	writeTestSafetensors(t, parentB, map[string]struct {
		shape []int64
		vals  []float32
	}{
		"w0": {shape, b0},
		"w1": {shape, b1},
	})

	blend := func(x, y []float32, alpha float64) []float32 {
		out := make([]float32, len(x))
		for i := range x {
			out[i] = float32(alpha*float64(x[i]) + (1.0-alpha)*float64(y[i]))
		}
		return out
	}

	// 1. Uniform linear merge (alpha = 0.35).
	linPath := filepath.Join(dir, "linear.safetensors")
	writeTestSafetensors(t, linPath, map[string]struct {
		shape []int64
		vals  []float32
	}{
		"w0": {shape, blend(a0, b0, 0.35)},
		"w1": {shape, blend(a1, b1, 0.35)},
	})
	rep, err := CheckMerge(linPath, parentA, parentB)
	if err != nil {
		t.Fatalf("CheckMerge(linear): %v", err)
	}
	if rep.Classification != "linear-merge" || rep.LinearCount != 2 || rep.MeanAlpha == nil || math.Abs(*rep.MeanAlpha-0.35) > 1e-4 {
		t.Fatalf("expected linear-merge alpha=0.35, got %+v", rep)
	}

	// 2. Layerwise linear merge (alpha = 0.2 on w0, 0.8 on w1).
	lwPath := filepath.Join(dir, "layerwise.safetensors")
	writeTestSafetensors(t, lwPath, map[string]struct {
		shape []int64
		vals  []float32
	}{
		"w0": {shape, blend(a0, b0, 0.2)},
		"w1": {shape, blend(a1, b1, 0.8)},
	})
	rep, err = CheckMerge(lwPath, parentA, parentB)
	if err != nil {
		t.Fatalf("CheckMerge(layerwise): %v", err)
	}
	if rep.Classification != "layerwise-linear-merge" || rep.LinearCount != 2 {
		t.Fatalf("expected layerwise-linear-merge, got %+v", rep)
	}

	// 3. Frankenmerge (w0 exact from A, w1 exact from B).
	frankenPath := filepath.Join(dir, "franken.safetensors")
	writeTestSafetensors(t, frankenPath, map[string]struct {
		shape []int64
		vals  []float32
	}{
		"w0": {shape, a0},
		"w1": {shape, b1},
	})
	rep, err = CheckMerge(frankenPath, parentA, parentB)
	if err != nil {
		t.Fatalf("CheckMerge(franken): %v", err)
	}
	if rep.Classification != "frankenmerge" || rep.ParentACount != 1 || rep.ParentBCount != 1 {
		t.Fatalf("expected frankenmerge (1 A, 1 B), got %+v", rep)
	}

	// 4. Non-linear / unrelated artifact.
	nonLinPath := filepath.Join(dir, "unrelated.safetensors")
	writeTestSafetensors(t, nonLinPath, map[string]struct {
		shape []int64
		vals  []float32
	}{
		"w0": {shape, deterministicGaussian(n, 99, 1.0)},
		"w1": {shape, deterministicGaussian(n, 100, 1.0)},
	})
	rep, err = CheckMerge(nonLinPath, parentA, parentB)
	if err != nil {
		t.Fatalf("CheckMerge(unrelated): %v", err)
	}
	if rep.Classification != "not-a-linear-merge" || rep.NonLinearCount != 2 {
		t.Fatalf("expected not-a-linear-merge, got %+v", rep)
	}
}
