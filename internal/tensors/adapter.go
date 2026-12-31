package tensors

import (
	"errors"
	"fmt"
	"math"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/defilantech/socair/internal/checks/pyjson"
	"github.com/defilantech/socair/internal/modeldir"
	"github.com/defilantech/socair/internal/safetensors"
)

// AdapterInspectSchema names the JSON schema emitted by InspectAdapter and
// `socair tensors adapter-inspect`.
const AdapterInspectSchema = "socair.adapter-inspect/v1"

// maxAdapterRank caps the exact r x r Gram/Jacobi computation so pathological
// tensors cannot cause super-cubic CPU time. Real LoRAs have r in 4..256.
const maxAdapterRank = 512

// AdapterReport holds static weight-space spectral and norm diagnostics for a
// LoRA / PEFT adapter (pure Go, no GPU or base model required).
type AdapterReport struct {
	Schema             string              `json:"schema"`
	Path               string              `json:"path"`
	PEFTType           string              `json:"peft_type,omitempty"`
	BaseModel          string              `json:"base_model_name_or_path,omitempty"`
	DeclaredRank       int                 `json:"declared_rank,omitempty"`
	LoRAAlpha          *float64            `json:"lora_alpha,omitempty"`
	LayerCount         int                 `json:"layer_count"`
	MedianDeltaFrob    float64             `json:"median_delta_frob"`
	MADDeltaFrob       float64             `json:"mad_delta_frob"`
	MaxDeltaFrob       float64             `json:"max_delta_frob"`
	OutlierCount       int                 `json:"outlier_count"`
	Rank1DominantCount int                 `json:"rank1_dominant_count"`
	Layers             []AdapterLayerStats `json:"layers"`
	ModulesToSave      []AdapterFullTensor `json:"modules_to_save,omitempty"`
	Unread             []string            `json:"unread,omitempty"`
}

// AdapterLayerStats holds exact Frobenius and spectral statistics for one
// LoRA pair ΔW = scale * (B * A), computed via r x r Gram matrices without
// materializing the full d_out x d_in product matrix.
type AdapterLayerStats struct {
	Layer             string    `json:"layer"`
	TensorA           string    `json:"tensor_a"`
	TensorB           string    `json:"tensor_b"`
	Dtype             string    `json:"dtype"`
	Rank              int       `json:"rank"`
	InFeatures        int64     `json:"in_features"`
	OutFeatures       int64     `json:"out_features"`
	Scale             float64   `json:"scale"`
	AFrob             float64   `json:"a_frob"`
	BFrob             float64   `json:"b_frob"`
	DeltaFrob         float64   `json:"delta_frob"`
	TopSingularValues []float64 `json:"top_singular_values,omitempty"`
	Top1EnergyShare   float64   `json:"top1_energy_share"`
	EffectiveRank     float64   `json:"effective_rank"`
	SpectralGap       float64   `json:"spectral_gap,omitempty"`
	OutlierZScore     float64   `json:"outlier_z_score"`
	NonFinite         bool      `json:"non_finite,omitempty"`
	AdvisoryFlags     []string  `json:"advisory_flags,omitempty"`
}

// AdapterFullTensor summarizes a full-layer modules_to_save tensor found in
// the adapter's safetensors weights.
type AdapterFullTensor struct {
	File      string  `json:"file"`
	Name      string  `json:"name"`
	Dtype     string  `json:"dtype"`
	Shape     []int64 `json:"shape"`
	FrobNorm  float64 `json:"frob_norm"`
	NonFinite bool    `json:"non_finite,omitempty"`
}

type loraWeightRef struct {
	filePath string
	relPath  string
	info     safetensors.TensorInfo
	dataBase int64
}

type adapterConfigMeta struct {
	PEFTType     string         `json:"peft_type"`
	BaseModel    string         `json:"base_model_name_or_path"`
	R            *float64       `json:"r"`
	LoRAAlpha    *float64       `json:"lora_alpha"`
	AlphaPattern map[string]any `json:"alpha_pattern"`
	UseRSLoRA    bool           `json:"use_rslora"`
}

// InspectAdapter computes per-layer LoRA A/B Frobenius norms, exact ΔW = scale·BA
// singular values, effective rank, top-1 energy concentration, and robust
// cross-layer outlier scores from safetensors weights (file or directory).
func InspectAdapter(target string) (*AdapterReport, error) {
	fi, err := os.Stat(target)
	if err != nil {
		return nil, err
	}
	rep := &AdapterReport{
		Schema: AdapterInspectSchema,
		Path:   filepath.Base(target),
	}

	var stFiles []struct{ abs, rel string }
	var cfg adapterConfigMeta
	if fi.IsDir() {
		cfgPath := filepath.Join(target, "adapter_config.json")
		if raw, err := os.ReadFile(cfgPath); err == nil && len(raw) <= 4<<20 {
			if err := pyjson.Unmarshal(raw, &cfg); err == nil {
				rep.PEFTType = strings.ToUpper(strings.TrimSpace(cfg.PEFTType))
				rep.BaseModel = strings.TrimSpace(cfg.BaseModel)
				if cfg.R != nil && *cfg.R > 0 && *cfg.R == math.Trunc(*cfg.R) {
					rep.DeclaredRank = int(*cfg.R)
				}
				if cfg.LoRAAlpha != nil && !math.IsNaN(*cfg.LoRAAlpha) && !math.IsInf(*cfg.LoRAAlpha, 0) && *cfg.LoRAAlpha >= 0 {
					v := *cfg.LoRAAlpha
					rep.LoRAAlpha = &v
				}
			}
		}
		files, _, err := modeldir.List(target, func(string) string { return "" })
		if err != nil {
			return nil, err
		}
		for _, f := range files {
			if strings.ToLower(path.Ext(f.Path)) == ".safetensors" {
				stFiles = append(stFiles, struct{ abs, rel string }{
					abs: filepath.Join(target, filepath.FromSlash(f.Path)),
					rel: f.Path,
				})
			}
		}
	} else {
		stFiles = append(stFiles, struct{ abs, rel string }{
			abs: target,
			rel: filepath.Base(target),
		})
	}
	if len(stFiles) == 0 {
		return nil, errors.New("no .safetensors files found in adapter path")
	}

	type pairRef struct {
		a *loraWeightRef
		b *loraWeightRef
	}
	pairs := map[string]*pairRef{}
	var mtsRefs []loraWeightRef

	for _, sf := range stFiles {
		m, err := safetensors.ReadHeader(sf.abs)
		if err != nil {
			rep.Unread = append(rep.Unread, fmt.Sprintf("%s: %v", sf.rel, err))
			continue
		}
		for _, ti := range m.Entries {
			ref := loraWeightRef{
				filePath: sf.abs,
				relPath:  sf.rel,
				info:     ti,
				dataBase: m.DataStart,
			}
			if strings.Contains(ti.Name, ".modules_to_save.") || strings.HasPrefix(ti.Name, "modules_to_save.") {
				mtsRefs = append(mtsRefs, ref)
			}
			if len(ti.Shape) != 2 {
				continue
			}
			prefix, side, ok := splitLoRAName(ti.Name)
			if !ok {
				continue
			}
			p := pairs[prefix]
			if p == nil {
				p = &pairRef{}
				pairs[prefix] = p
			}
			rCopy := ref
			if side == "A" {
				p.a = &rCopy
			} else {
				p.b = &rCopy
			}
		}
	}

	// Inspect modules_to_save full tensors (Frobenius norm).
	sort.Slice(mtsRefs, func(i, j int) bool { return mtsRefs[i].info.Name < mtsRefs[j].info.Name })
	for _, ref := range mtsRefs {
		frob, nonFinite, err := tensorFrobNorm(ref)
		if err != nil {
			rep.Unread = append(rep.Unread, fmt.Sprintf("%s (%s): %v", ref.info.Name, ref.relPath, err))
			continue
		}
		rep.ModulesToSave = append(rep.ModulesToSave, AdapterFullTensor{
			File:      ref.relPath,
			Name:      ref.info.Name,
			Dtype:     ref.info.Dtype,
			Shape:     append([]int64(nil), ref.info.Shape...),
			FrobNorm:  frob,
			NonFinite: nonFinite,
		})
	}

	prefixes := make([]string, 0, len(pairs))
	for k := range pairs {
		prefixes = append(prefixes, k)
	}
	sort.Strings(prefixes)

	for _, prefix := range prefixes {
		pr := pairs[prefix]
		if pr.a == nil || pr.b == nil {
			rep.Unread = append(rep.Unread, fmt.Sprintf("%s: unpaired LoRA tensor", prefix))
			continue
		}
		rank := int(pr.a.info.Shape[0])
		if rank <= 0 || int64(rank) != pr.b.info.Shape[1] {
			rep.Unread = append(rep.Unread, fmt.Sprintf("%s: A shape %v incompatible with B shape %v", prefix, pr.a.info.Shape, pr.b.info.Shape))
			continue
		}
		if rank > maxAdapterRank {
			rep.Unread = append(rep.Unread, fmt.Sprintf("%s: rank %d exceeds inspection cap %d", prefix, rank, maxAdapterRank))
			continue
		}
		scale := loraScale(rank, rep.LoRAAlpha, cfg.UseRSLoRA)
		stats, err := analyzeLoRAPair(prefix, *pr.a, *pr.b, scale)
		if err != nil {
			rep.Unread = append(rep.Unread, fmt.Sprintf("%s: %v", prefix, err))
			continue
		}
		rep.Layers = append(rep.Layers, stats)
	}

	rep.LayerCount = len(rep.Layers)
	scoreAdapterOutliers(rep)
	return rep, nil
}

func loraScale(rank int, alpha *float64, rsLoRA bool) float64 {
	if alpha == nil || rank <= 0 {
		return 1.0
	}
	if rsLoRA {
		return *alpha / math.Sqrt(float64(rank))
	}
	return *alpha / float64(rank)
}

func splitLoRAName(name string) (prefix, side string, ok bool) {
	for _, m := range []struct {
		marker string
		side   string
	}{
		{".lora_A.", "A"},
		{".lora_B.", "B"},
		{".lora_embedding_A.", "A"},
		{".lora_embedding_B.", "B"},
	} {
		if idx := strings.LastIndex(name, m.marker); idx >= 0 {
			suffix := strings.TrimSuffix(name[idx+len(m.marker):], ".weight")
			if suffix != "" && suffix != "weight" {
				return name[:idx] + "#" + suffix, m.side, true
			}
			return name[:idx], m.side, true
		}
	}
	switch {
	case strings.HasSuffix(name, ".lora_A"):
		return strings.TrimSuffix(name, ".lora_A"), "A", true
	case strings.HasSuffix(name, ".lora_B"):
		return strings.TrimSuffix(name, ".lora_B"), "B", true
	case strings.HasSuffix(name, ".lora_embedding_A"):
		return strings.TrimSuffix(name, ".lora_embedding_A"), "A", true
	case strings.HasSuffix(name, ".lora_embedding_B"):
		return strings.TrimSuffix(name, ".lora_embedding_B"), "B", true
	}
	return "", "", false
}

func metaForRef(ref loraWeightRef) tensorMeta {
	return tensorMeta{
		name:   ref.info.Name,
		dtype:  ref.info.Dtype,
		shape:  ref.info.Shape,
		offset: ref.dataBase + ref.info.Begin,
		format: "safetensors",
	}
}

func tensorFrobNorm(ref loraWeightRef) (float64, bool, error) {
	m := metaForRef(ref)
	total := int64(1)
	for _, d := range ref.info.Shape {
		total *= d
	}
	if total == 0 {
		return 0, false, nil
	}
	elemBytes, err := rowByteSize(m, 1)
	if err != nil {
		return 0, false, err
	}
	f, err := os.Open(ref.filePath)
	if err != nil {
		return 0, false, err
	}
	defer f.Close()

	const chunkElems = int64(65536)
	rawBuf := make([]byte, min(total, chunkElems)*elemBytes)
	vals := make([]float32, min(total, chunkElems))
	var sumSq float64
	nonFinite := false
	for off := int64(0); off < total; off += chunkElems {
		n := min(chunkElems, total-off)
		want := n * elemBytes
		if _, err := f.ReadAt(rawBuf[:want], m.offset+off*elemBytes); err != nil {
			return 0, false, err
		}
		if err := decodeFloatSlice(m, vals[:n], rawBuf[:want]); err != nil {
			return 0, false, err
		}
		for i := int64(0); i < n; i++ {
			v := float64(vals[i])
			if math.IsNaN(v) || math.IsInf(v, 0) {
				nonFinite = true
				continue
			}
			sumSq += v * v
		}
	}
	return math.Sqrt(sumSq), nonFinite, nil
}

// analyzeLoRAPair computes exact norms and singular values of scale * (B * A)
// where A has shape [r, d_in] and B has shape [d_out, r].
func analyzeLoRAPair(layer string, refA, refB loraWeightRef, scale float64) (AdapterLayerStats, error) {
	r := int(refA.info.Shape[0])
	dIn := refA.info.Shape[1]
	dOut := refB.info.Shape[0]

	gA, aFrob, aNF, err := gramRowRow(refA, r, dIn) // G_A = A * A^T (r x r)
	if err != nil {
		return AdapterLayerStats{}, fmt.Errorf("read A (%s): %w", refA.info.Name, err)
	}
	gB, bFrob, bNF, err := gramColCol(refB, dOut, r) // G_B = B^T * B (r x r)
	if err != nil {
		return AdapterLayerStats{}, fmt.Errorf("read B (%s): %w", refB.info.Name, err)
	}

	nonFinite := aNF || bNF
	st := AdapterLayerStats{
		Layer:       layer,
		TensorA:     refA.info.Name,
		TensorB:     refB.info.Name,
		Dtype:       refA.info.Dtype,
		Rank:        r,
		InFeatures:  dIn,
		OutFeatures: dOut,
		Scale:       scale,
		AFrob:       aFrob,
		BFrob:       bFrob,
		NonFinite:   nonFinite,
	}
	if nonFinite {
		st.AdvisoryFlags = append(st.AdvisoryFlags, "non-finite")
		return st, nil
	}

	// Exact ||B * A||_F^2 = Tr(G_B * G_A) = sum_{i,j} G_B[i,j] * G_A[i,j].
	var tr float64
	for i := 0; i < r*r; i++ {
		tr += gB[i] * gA[i]
	}
	if tr < 0 {
		tr = 0
	}
	deltaFrob := scale * math.Sqrt(tr)
	st.DeltaFrob = deltaFrob
	if deltaFrob == 0 {
		return st, nil
	}

	// Exact singular values of B * A via symmetric r x r eigendecomposition:
	//   G_B = V Λ V^T  =>  S_B = Λ^{1/2} V^T  =>  M = S_B G_A S_B^T.
	// Eigenvalues of M are the exact squared singular values of B * A.
	evalsB, vecsB := jacobiEigen(gB, r)
	sB := make([]float64, r*r)
	for i := 0; i < r; i++ {
		if evalsB[i] <= 0 {
			continue
		}
		rt := math.Sqrt(evalsB[i])
		for j := 0; j < r; j++ {
			// vecsB stores eigenvector i in column i: vecsB[j*r + i].
			sB[i*r+j] = rt * vecsB[j*r+i]
		}
	}
	// tmp = S_B * G_A (r x r)
	tmp := make([]float64, r*r)
	for i := 0; i < r; i++ {
		for k := 0; k < r; k++ {
			sik := sB[i*r+k]
			if sik == 0 {
				continue
			}
			for j := 0; j < r; j++ {
				tmp[i*r+j] += sik * gA[k*r+j]
			}
		}
	}
	// M = tmp * S_B^T (r x r, symmetric)
	symM := make([]float64, r*r)
	for i := 0; i < r; i++ {
		for j := i; j < r; j++ {
			var sum float64
			for k := 0; k < r; k++ {
				sum += tmp[i*r+k] * sB[j*r+k]
			}
			symM[i*r+j] = sum
			symM[j*r+i] = sum
		}
	}
	evalsM := jacobiEigenvalues(symM, r)
	sigmas := make([]float64, r)
	var sumSigma, sumSigmaSq float64
	for i := 0; i < r; i++ {
		if evalsM[i] > 0 {
			s := scale * math.Sqrt(evalsM[i])
			sigmas[i] = s
			sumSigma += s
			sumSigmaSq += s * s
		}
	}
	topK := min(8, r)
	st.TopSingularValues = sigmas[:topK]
	if sumSigmaSq > 0 {
		st.Top1EnergyShare = (sigmas[0] * sigmas[0]) / sumSigmaSq
	}
	if sumSigma > 0 {
		var h float64
		for _, s := range sigmas {
			if s <= 0 {
				continue
			}
			p := s / sumSigma
			h -= p * math.Log(p)
		}
		st.EffectiveRank = math.Exp(h)
	}
	if r > 1 && sigmas[1] > 0 {
		st.SpectralGap = sigmas[0] / sigmas[1]
	}
	if r >= 4 && st.Top1EnergyShare >= 0.85 && st.EffectiveRank <= 1.5 {
		st.AdvisoryFlags = append(st.AdvisoryFlags, "rank1-dominant")
	}
	return st, nil
}

// gramRowRow computes G = A * A^T (r x r) and ||A||_F for row-major A [r, dIn].
func gramRowRow(ref loraWeightRef, r int, dIn int64) ([]float64, float64, bool, error) {
	m := metaForRef(ref)
	rowBytes, err := rowByteSize(m, dIn)
	if err != nil {
		return nil, 0, false, err
	}
	f, err := os.Open(ref.filePath)
	if err != nil {
		return nil, 0, false, err
	}
	defer f.Close()

	rows := make([][]float32, r)
	rawBuf := make([]byte, rowBytes)
	nonFinite := false
	for i := 0; i < r; i++ {
		row := make([]float32, dIn)
		if err := readRows(f, m, int64(i), int64(i+1), dIn, rowBytes, rawBuf, row); err != nil {
			return nil, 0, false, err
		}
		for _, v := range row {
			if math.IsNaN(float64(v)) || math.IsInf(float64(v), 0) {
				nonFinite = true
			}
		}
		rows[i] = row
	}
	g := make([]float64, r*r)
	var sumSq float64
	for i := 0; i < r; i++ {
		ri := rows[i]
		for j := i; j < r; j++ {
			rj := rows[j]
			var dot float64
			for c := int64(0); c < dIn; c++ {
				dot += float64(ri[c]) * float64(rj[c])
			}
			g[i*r+j] = dot
			g[j*r+i] = dot
			if i == j {
				sumSq += dot
			}
		}
	}
	return g, math.Sqrt(math.Max(0, sumSq)), nonFinite, nil
}

// gramColCol computes G = B^T * B (r x r) and ||B||_F for row-major B [dOut, r],
// streaming rows in bounded chunks.
func gramColCol(ref loraWeightRef, dOut int64, r int) ([]float64, float64, bool, error) {
	m := metaForRef(ref)
	rowBytes, err := rowByteSize(m, int64(r))
	if err != nil {
		return nil, 0, false, err
	}
	f, err := os.Open(ref.filePath)
	if err != nil {
		return nil, 0, false, err
	}
	defer f.Close()

	const batchRows = int64(1024)
	nBatch := min(dOut, batchRows)
	rawBuf := make([]byte, nBatch*rowBytes)
	vals := make([]float32, nBatch*int64(r))

	g := make([]float64, r*r)
	nonFinite := false
	for r0 := int64(0); r0 < dOut; r0 += batchRows {
		r1 := min(dOut, r0+batchRows)
		if err := readRows(f, m, r0, r1, int64(r), rowBytes, rawBuf, vals); err != nil {
			return nil, 0, false, err
		}
		n := int(r1 - r0)
		for rowIdx := 0; rowIdx < n; rowIdx++ {
			row := vals[rowIdx*r : (rowIdx+1)*r]
			for i := 0; i < r; i++ {
				vi := float64(row[i])
				if math.IsNaN(vi) || math.IsInf(vi, 0) {
					nonFinite = true
					continue
				}
				for j := i; j < r; j++ {
					vj := float64(row[j])
					if math.IsNaN(vj) || math.IsInf(vj, 0) {
						nonFinite = true
						continue
					}
					g[i*r+j] += vi * vj
				}
			}
		}
	}
	var sumSq float64
	for i := 0; i < r; i++ {
		sumSq += g[i*r+i]
		for j := 0; j < i; j++ {
			g[i*r+j] = g[j*r+i]
		}
	}
	return g, math.Sqrt(math.Max(0, sumSq)), nonFinite, nil
}

// jacobiEigen computes eigenvalues and corresponding unit eigenvectors (stored
// as columns of an n x n row-major matrix V) of a small real symmetric matrix.
func jacobiEigen(a []float64, n int) ([]float64, []float64) {
	m := append([]float64(nil), a...)
	v := make([]float64, n*n)
	for i := 0; i < n; i++ {
		v[i*n+i] = 1.0
	}
	const maxSweeps = 50
	for sweep := 0; sweep < maxSweeps; sweep++ {
		var maxOff float64
		for p := 0; p < n; p++ {
			for q := p + 1; q < n; q++ {
				apq := m[p*n+q]
				if abs := math.Abs(apq); abs > maxOff {
					maxOff = abs
				}
				if math.Abs(apq) <= 1e-15 {
					continue
				}
				app := m[p*n+p]
				aqq := m[q*n+q]
				tau := (aqq - app) / (2 * apq)
				var t float64
				if tau >= 0 {
					t = 1.0 / (tau + math.Sqrt(1+tau*tau))
				} else {
					t = -1.0 / (-tau + math.Sqrt(1+tau*tau))
				}
				c := 1.0 / math.Sqrt(1+t*t)
				s := t * c

				m[p*n+p] = app - t*apq
				m[q*n+q] = aqq + t*apq
				m[p*n+q] = 0
				m[q*n+p] = 0
				for r := 0; r < n; r++ {
					if r != p && r != q {
						arp := m[r*n+p]
						arq := m[r*n+q]
						nrp := c*arp - s*arq
						nrq := s*arp + c*arq
						m[r*n+p], m[p*n+r] = nrp, nrp
						m[r*n+q], m[q*n+r] = nrq, nrq
					}
					vrp := v[r*n+p]
					vrq := v[r*n+q]
					v[r*n+p] = c*vrp - s*vrq
					v[r*n+q] = s*vrp + c*vrq
				}
			}
		}
		if maxOff <= 1e-14 {
			break
		}
	}
	evals := make([]float64, n)
	for i := 0; i < n; i++ {
		evals[i] = m[i*n+i]
	}
	return evals, v
}

func scoreAdapterOutliers(rep *AdapterReport) {
	if len(rep.Layers) == 0 {
		return
	}
	norms := make([]float64, 0, len(rep.Layers))
	for _, l := range rep.Layers {
		if !l.NonFinite {
			norms = append(norms, l.DeltaFrob)
			if l.DeltaFrob > rep.MaxDeltaFrob {
				rep.MaxDeltaFrob = l.DeltaFrob
			}
		}
	}
	if len(norms) == 0 {
		return
	}
	med := medianFloat64(norms)
	devs := make([]float64, len(norms))
	for i, x := range norms {
		devs[i] = math.Abs(x - med)
	}
	mad := medianFloat64(devs)
	rep.MedianDeltaFrob = med
	rep.MADDeltaFrob = mad

	for i := range rep.Layers {
		l := &rep.Layers[i]
		if !l.NonFinite {
			if mad > 1e-12 {
				l.OutlierZScore = 0.6745 * (l.DeltaFrob - med) / mad
			} else if med > 1e-12 && l.DeltaFrob > med {
				l.OutlierZScore = (l.DeltaFrob - med) / med * 10.0
			}
			if len(norms) >= 4 && l.OutlierZScore >= 4.0 && (med == 0 || l.DeltaFrob >= 2.5*med) {
				l.AdvisoryFlags = append(l.AdvisoryFlags, "high-norm-outlier")
				rep.OutlierCount++
			}
		}
		for _, fl := range l.AdvisoryFlags {
			if fl == "rank1-dominant" {
				rep.Rank1DominantCount++
			}
		}
	}
}

func medianFloat64(xs []float64) float64 {
	if len(xs) == 0 {
		return 0
	}
	cp := append([]float64(nil), xs...)
	sort.Float64s(cp)
	n := len(cp)
	if n%2 == 1 {
		return cp[n/2]
	}
	return 0.5 * (cp[n/2-1] + cp[n/2])
}
