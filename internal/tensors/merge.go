package tensors

import (
	"fmt"
	"math"
	"os"
	"sort"
)

// MergeSchema names the exact-merge and frankenmerge decomposition format (B3).
const MergeSchema = "socair.merge-check/v1"

// MergeTensorClass classifies one tensor relative to two parent models A and B.
const (
	MergeParentA          = "parent_a"
	MergeParentB          = "parent_b"
	MergeIdenticalParents = "identical_parents"
	MergeLinear           = "linear"
	MergeNonLinear        = "non_linear"
	MergeError            = "error"
)

// MergeReport summarizes B3 exact-merge and frankenmerge decomposition of an
// artifact against two parent models A and B.
type MergeReport struct {
	Schema         string       `json:"schema"`
	Artifact       Artifact     `json:"artifact"`
	ParentA        Artifact     `json:"parent_a"`
	ParentB        Artifact     `json:"parent_b"`
	Classification string       `json:"classification"`
	MeanAlpha      *float64     `json:"mean_alpha,omitempty"`
	Paired         int          `json:"paired"`
	ParentACount   int          `json:"parent_a_exact"`
	ParentBCount   int          `json:"parent_b_exact"`
	IdenticalCount int          `json:"identical_parents"`
	LinearCount    int          `json:"linear_interpolated"`
	NonLinearCount int          `json:"non_linear"`
	Entries        []MergeEntry `json:"entries"`
	Unmatched      []string     `json:"unmatched,omitempty"`
}

// MergeEntry holds the per-tensor decomposition W ~= alpha*A + (1-alpha)*B.
type MergeEntry struct {
	Tensor         string  `json:"tensor"`
	Shape          []int64 `json:"shape"`
	Dtype          string  `json:"dtype"`
	Class          string  `json:"class"`
	Alpha          float64 `json:"alpha"`
	RelResidual    float64 `json:"rel_residual"`
	MaxAbsResidual float64 `json:"max_abs_residual"`
	Error          string  `json:"error,omitempty"`
}

// CheckMerge decomposes an artifact against two parent models A and B:
//   - exact parent identity (frankenmerge detection: W == A or W == B);
//   - closed-form optimal linear interpolation W ~= alpha*A + (1-alpha)*B
//     with least-squares alpha = <W-B, A-B> / <A-B, A-B> computed in streaming
//     row chunks.
func CheckMerge(artifactPath, parentAPath, parentBPath string) (*MergeReport, error) {
	art, err := indexModel(artifactPath)
	if err != nil {
		return nil, fmt.Errorf("artifact: %w", err)
	}
	pa, err := indexModel(parentAPath)
	if err != nil {
		return nil, fmt.Errorf("parent A: %w", err)
	}
	pb, err := indexModel(parentBPath)
	if err != nil {
		return nil, fmt.Errorf("parent B: %w", err)
	}

	byA := indexByNameAndAliases(pa.tensors)
	byB := indexByNameAndAliases(pb.tensors)

	openFiles := map[string]*os.File{}
	defer func() {
		for _, f := range openFiles {
			_ = f.Close()
		}
	}()
	getFile := func(p string) (*os.File, error) {
		if f, ok := openFiles[p]; ok {
			return f, nil
		}
		f, err := os.Open(p)
		if err != nil {
			return nil, err
		}
		openFiles[p] = f
		return f, nil
	}

	rep := &MergeReport{
		Schema:   MergeSchema,
		Artifact: art.artifact,
		ParentA:  pa.artifact,
		ParentB:  pb.artifact,
	}

	var alphas []float64
	for _, w := range art.tensors {
		a, okA := findMatchingTensor(byA, w)
		b, okB := findMatchingTensor(byB, w)
		if !okA || !okB {
			rep.Unmatched = append(rep.Unmatched, w.label())
			continue
		}
		fw, err := getFile(w.absPath)
		if err != nil {
			return nil, err
		}
		fa, err := getFile(a.absPath)
		if err != nil {
			return nil, err
		}
		fb, err := getFile(b.absPath)
		if err != nil {
			return nil, err
		}
		entry := decomposeTensor(fw, w, fa, a, fb, b)
		rep.Entries = append(rep.Entries, entry)
		rep.Paired++
		switch entry.Class {
		case MergeParentA:
			rep.ParentACount++
		case MergeParentB:
			rep.ParentBCount++
		case MergeIdenticalParents:
			rep.IdenticalCount++
		case MergeLinear:
			rep.LinearCount++
			alphas = append(alphas, entry.Alpha)
		case MergeNonLinear:
			rep.NonLinearCount++
		}
	}

	sort.Slice(rep.Entries, func(i, j int) bool { return rep.Entries[i].Tensor < rep.Entries[j].Tensor })
	sort.Strings(rep.Unmatched)

	if len(alphas) > 0 {
		var sum float64
		for _, a := range alphas {
			sum += a
		}
		mean := sum / float64(len(alphas))
		rep.MeanAlpha = &mean
	}

	rep.Classification = classifyMerge(rep, alphas)
	return rep, nil
}

func classifyMerge(rep *MergeReport, alphas []float64) string {
	if rep.Paired == 0 {
		return "incomplete"
	}
	if rep.NonLinearCount > 0 {
		return "not-a-linear-merge"
	}
	if rep.LinearCount == 0 {
		switch {
		case rep.ParentACount > 0 && rep.ParentBCount > 0:
			return "frankenmerge"
		case rep.ParentACount > 0 && rep.ParentBCount == 0:
			return "identical-to-a"
		case rep.ParentBCount > 0 && rep.ParentACount == 0:
			return "identical-to-b"
		default:
			return "identical-parents"
		}
	}
	// Check whether all linear tensors share one global alpha within 0.02.
	if len(alphas) > 0 && rep.ParentACount == 0 && rep.ParentBCount == 0 {
		minA, maxA := alphas[0], alphas[0]
		for _, a := range alphas[1:] {
			if a < minA {
				minA = a
			}
			if a > maxA {
				maxA = a
			}
		}
		if maxA-minA <= 0.02 {
			return "linear-merge"
		}
	}
	return "layerwise-linear-merge"
}

func indexByNameAndAliases(ts []tensorMeta) map[string][]tensorMeta {
	m := make(map[string][]tensorMeta, len(ts))
	for _, t := range ts {
		m[t.name] = append(m[t.name], t)
		if t.format == "GGUF" {
			for _, cand := range GGUFToHFCandidates(t.name) {
				m[cand] = append(m[cand], t)
			}
		}
	}
	return m
}

func findMatchingTensor(byName map[string][]tensorMeta, target tensorMeta) (tensorMeta, bool) {
	cands := []string{target.name}
	if target.format == "GGUF" {
		cands = append(cands, GGUFToHFCandidates(target.name)...)
	}
	for _, cn := range cands {
		for _, t := range byName[cn] {
			if sameShape(t.shape, target.shape) {
				return t, true
			}
		}
	}
	return tensorMeta{}, false
}

func decomposeTensor(
	fw *os.File, w tensorMeta,
	fa *os.File, a tensorMeta,
	fb *os.File, b tensorMeta,
) MergeEntry {
	e := MergeEntry{
		Tensor: w.label(),
		Shape:  append([]int64(nil), w.shape...),
		Dtype:  w.dtype,
	}
	if !canReadFloat(w) || !canReadFloat(a) || !canReadFloat(b) {
		e.Class = MergeError
		e.Error = fmt.Sprintf("unsupported dtype (%s, %s, %s)", w.dtype, a.dtype, b.dtype)
		return e
	}

	total := shapeElems(w.shape)
	if total <= 0 {
		e.Class = MergeIdenticalParents
		return e
	}
	cols := w.shape[len(w.shape)-1]
	rows := total / cols

	rw, errW := rowByteSize(w, cols)
	ra, errA := rowByteSize(a, cols)
	rb, errB := rowByteSize(b, cols)
	if errW != nil || errA != nil || errB != nil {
		e.Class = MergeError
		e.Error = fmt.Sprintf("row layout error: %v %v %v", errW, errA, errB)
		return e
	}

	const targetChunkElems = 1 << 18 // 256k floats per chunk
	chunkRows := max(int64(1), targetChunkElems/cols)
	if chunkRows > rows {
		chunkRows = rows
	}
	bufW := make([]float32, chunkRows*cols)
	bufA := make([]float32, chunkRows*cols)
	bufB := make([]float32, chunkRows*cols)
	rawW := make([]byte, chunkRows*rw)
	rawA := make([]byte, chunkRows*ra)
	rawB := make([]byte, chunkRows*rb)

	// Pass 1: accumulate <W-B, A-B>, <A-B, A-B>, ||W-A||^2, ||W-B||^2, ||W||^2.
	var dotRD, dotDD, normWA2, normWB2, normW2 float64
	for r0 := int64(0); r0 < rows; r0 += chunkRows {
		r1 := min(rows, r0+chunkRows)
		n := int((r1 - r0) * cols)
		if err := readRows(fw, w, r0, r1, cols, rw, rawW, bufW); err != nil {
			e.Class = MergeError
			e.Error = err.Error()
			return e
		}
		if err := readRows(fa, a, r0, r1, cols, ra, rawA, bufA); err != nil {
			e.Class = MergeError
			e.Error = err.Error()
			return e
		}
		if err := readRows(fb, b, r0, r1, cols, rb, rawB, bufB); err != nil {
			e.Class = MergeError
			e.Error = err.Error()
			return e
		}
		for i := 0; i < n; i++ {
			wv, av, bv := float64(bufW[i]), float64(bufA[i]), float64(bufB[i])
			d := av - bv
			r := wv - bv
			dotRD += r * d
			dotDD += d * d
			da := wv - av
			normWA2 += da * da
			normWB2 += r * r
			normW2 += wv * wv
		}
	}

	normW := math.Sqrt(normW2)
	tol := mergeTolerance(w.dtype, a.dtype, b.dtype)
	exactTol := 1e-6

	// Parents identical?
	if dotDD == 0 {
		rel := 0.0
		if normW > 0 {
			rel = math.Sqrt(normWA2) / normW
		}
		e.RelResidual = rel
		if rel <= tol {
			e.Class = MergeIdenticalParents
			e.Alpha = 1.0
		} else {
			e.Class = MergeNonLinear
		}
		return e
	}

	// Exact parent A or parent B match (frankenmerge)?
	relA := math.Sqrt(normWA2) / maxFloat(normW, 1e-12)
	relB := math.Sqrt(normWB2) / maxFloat(normW, 1e-12)
	if relA <= exactTol {
		e.Class = MergeParentA
		e.Alpha = 1.0
		e.RelResidual = relA
		return e
	}
	if relB <= exactTol {
		e.Class = MergeParentB
		e.Alpha = 0.0
		e.RelResidual = relB
		return e
	}

	alpha := dotRD / dotDD
	e.Alpha = alpha

	// Pass 2: compute exact residual ||W - (alpha*A + (1-alpha)*B)||_2 and max abs.
	var res2, maxAbs float64
	for r0 := int64(0); r0 < rows; r0 += chunkRows {
		r1 := min(rows, r0+chunkRows)
		n := int((r1 - r0) * cols)
		if err := readRows(fw, w, r0, r1, cols, rw, rawW, bufW); err != nil {
			e.Class = MergeError
			e.Error = err.Error()
			return e
		}
		if err := readRows(fa, a, r0, r1, cols, ra, rawA, bufA); err != nil {
			e.Class = MergeError
			e.Error = err.Error()
			return e
		}
		if err := readRows(fb, b, r0, r1, cols, rb, rawB, bufB); err != nil {
			e.Class = MergeError
			e.Error = err.Error()
			return e
		}
		for i := 0; i < n; i++ {
			pred := alpha*float64(bufA[i]) + (1.0-alpha)*float64(bufB[i])
			diff := float64(bufW[i]) - pred
			res2 += diff * diff
			if ad := math.Abs(diff); ad > maxAbs {
				maxAbs = ad
			}
		}
	}

	e.RelResidual = math.Sqrt(res2) / maxFloat(normW, 1e-12)
	e.MaxAbsResidual = maxAbs
	if alpha >= -0.01 && alpha <= 1.01 && e.RelResidual <= tol {
		e.Class = MergeLinear
	} else {
		e.Class = MergeNonLinear
	}
	return e
}

func mergeTolerance(d1, d2, d3 string) float64 {
	for _, d := range []string{d1, d2, d3} {
		switch d {
		case "F32", "F16", "BF16":
		default:
			// Quantized or FP8 inputs have larger rounding error.
			return 0.08
		}
	}
	for _, d := range []string{d1, d2, d3} {
		if d == "BF16" || d == "F16" {
			return 0.01
		}
	}
	return 1e-3
}

func maxFloat(a, b float64) float64 {
	if a > b {
		return a
	}
	return b
}
