package tensors

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"sort"
	"strings"

	"github.com/defilantech/socair/internal/gguf"
)

const (
	// LineageFingerprintSchema names the compact feed-carried base-model
	// lineage fingerprint format.
	LineageFingerprintSchema = "socair.lineage-fp/v1"

	// DefaultFingerprintSamples is the default number of deterministic float
	// samples drawn per selected tensor (1024 samples * 4 bytes = 4 KiB raw,
	// ~5.5 KiB base64 per tensor -> ~44 KiB for 8 tensors).
	DefaultFingerprintSamples = 1024

	// DefaultFingerprintTensors is the default number of unpermuted tensors
	// sampled per base model (within the 6-10 tensor design target).
	DefaultFingerprintTensors = 8

	// DefaultFingerprintSeed is the default SplitMix64 seed for sampling.
	DefaultFingerprintSeed uint64 = 0x534f434149523136

	// MaxFingerprintBytes caps a lineage fingerprint JSON file loaded from a
	// feed (2 MiB, well above the 12-80 KiB typical size).
	MaxFingerprintBytes = 2 << 20

	// LineageMatchCosine is the minimum median cosine across matched tensors
	// to consider an artifact's weight origin consistent with a base model.
	// Measured base vs fine-tune / Q4_0 copies stay above 0.98; 0.85 leaves
	// wide headroom for aggressive quantization while staying far above
	// unrelated same-shape models (~0.00).
	LineageMatchCosine = 0.85

	// LineageMismatchCosine is the median cosine below which a declared base
	// whose tensor shapes matched cleanly is flagged as a LEAD mismatch.
	// Values in [0.50, 0.85) without a clearly better feed match stay
	// NOT_TESTED to avoid false positives on heavy retrains or distills.
	LineageMismatchCosine = 0.50

	// LineageBetterBaseMargin is the minimum cosine margin by which another
	// feed base (itself >= LineageMatchCosine) must beat a declared base to
	// flag a LEAD mismatch.
	LineageBetterBaseMargin = 0.15
)

// LineageFingerprint is a compact, feed-carried weight fingerprint for one
// reference base model. It records deterministic float samples from 6-10
// tensors that GGUF conversion does not permute (embeddings, v_proj, o_proj,
// MLP projections, norms — never RoPE-permuted Q/K projections).
type LineageFingerprint struct {
	Schema           string                     `json:"schema"`
	Name             string                     `json:"name"`
	Aliases          []string                   `json:"aliases,omitempty"`
	Architecture     string                     `json:"architecture,omitempty"`
	Seed             uint64                     `json:"seed"`
	SamplesPerTensor int                        `json:"samples_per_tensor"`
	Tensors          []LineageFingerprintTensor `json:"tensors"`
}

// LineageFingerprintTensor holds the sampled float32 values for one unpermuted
// tensor of a reference base model.
type LineageFingerprintTensor struct {
	Name      string   `json:"name"`
	Aliases   []string `json:"aliases,omitempty"`
	Shape     []int64  `json:"shape"`
	Dtype     string   `json:"dtype"`
	Seed      uint64   `json:"seed"`
	Count     int      `json:"count"`
	ValuesB64 string   `json:"values_f32_b64"`
}

// FingerprintOptions configures ExtractLineageFingerprint.
type FingerprintOptions struct {
	Name             string
	Aliases          []string
	Architecture     string
	Seed             uint64
	SamplesPerTensor int
	MaxTensors       int
}

// LineageMatch is the result of matching one artifact against one
// LineageFingerprint.
type LineageMatch struct {
	BaseName      string         `json:"base_name"`
	Matched       int            `json:"matched"`
	Total         int            `json:"total"`
	ShapeMismatch []string       `json:"shape_mismatch,omitempty"`
	Unsupported   []string       `json:"unsupported,omitempty"`
	Missing       []string       `json:"missing,omitempty"`
	MedianCosine  float64        `json:"median_cosine"`
	MinCosine     float64        `json:"min_cosine"`
	MeanCosine    float64        `json:"mean_cosine"`
	Consistent    bool           `json:"consistent"`
	Tensors       []TensorCosine `json:"tensors,omitempty"`
}

// TensorCosine records the sampled cosine similarity for one paired tensor.
type TensorCosine struct {
	FingerprintTensor string  `json:"fingerprint_tensor"`
	ArtifactTensor    string  `json:"artifact_tensor"`
	ArtifactDtype     string  `json:"artifact_dtype"`
	Samples           int     `json:"samples"`
	Cosine            float64 `json:"cosine"`
}

// SampleIndices returns count sorted, unique deterministic element indices in
// [0, total) generated from seed using SplitMix64. If count >= total, it
// returns [0, 1, ..., total-1].
func SampleIndices(seed uint64, total int64, count int) []int64 {
	if total <= 0 || count <= 0 {
		return nil
	}
	if int64(count) >= total {
		out := make([]int64, int(total))
		for i := range out {
			out[i] = int64(i)
		}
		return out
	}
	state := seed
	next := func() uint64 {
		state += 0x9e3779b97f4a7c15
		z := state
		z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
		z = (z ^ (z >> 27)) * 0x94d049bb133111eb
		return z ^ (z >> 31)
	}
	seen := make(map[int64]struct{}, count)
	out := make([]int64, 0, count)
	utotal := uint64(total)
	for len(out) < count {
		idx := int64(next() % utotal)
		if _, dup := seen[idx]; dup {
			continue
		}
		seen[idx] = struct{}{}
		out = append(out, idx)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// ExtractLineageFingerprint builds a compact LineageFingerprint for a GGUF,
// safetensors file, or model directory by drawing deterministic samples from
// unpermuted tensors.
func ExtractLineageFingerprint(path string, opts FingerprintOptions) (*LineageFingerprint, error) {
	if strings.TrimSpace(opts.Name) == "" {
		return nil, errors.New("a lineage fingerprint requires a base model name")
	}
	seed := opts.Seed
	if seed == 0 {
		seed = DefaultFingerprintSeed
	}
	samples := opts.SamplesPerTensor
	if samples <= 0 {
		samples = DefaultFingerprintSamples
	}
	if samples < 16 || samples > 16384 {
		return nil, fmt.Errorf("samples_per_tensor %d out of range [16, 16384]", samples)
	}
	maxTensors := opts.MaxTensors
	if maxTensors <= 0 {
		maxTensors = DefaultFingerprintTensors
	}
	if maxTensors > 32 {
		return nil, fmt.Errorf("max_tensors %d out of range [1, 32]", maxTensors)
	}

	idx, err := indexModel(path)
	if err != nil {
		return nil, err
	}
	selected := selectFingerprintTensors(idx.tensors, maxTensors)
	if len(selected) == 0 {
		return nil, errors.New("no readable unpermuted float or quantized tensors found for lineage fingerprinting")
	}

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

	fp := &LineageFingerprint{
		Schema:           LineageFingerprintSchema,
		Name:             strings.TrimSpace(opts.Name),
		Aliases:          cleanStrings(opts.Aliases),
		Architecture:     strings.TrimSpace(opts.Architecture),
		Seed:             seed,
		SamplesPerTensor: samples,
		Tensors:          make([]LineageFingerprintTensor, 0, len(selected)),
	}
	for i, tm := range selected {
		total := shapeElems(tm.shape)
		if total <= 0 {
			continue
		}
		tSeed := splitMix64(seed ^ uint64(i+1)*0x9e3779b97f4a7c15)
		indices := SampleIndices(tSeed, total, samples)
		f, err := getFile(tm.absPath)
		if err != nil {
			return nil, err
		}
		vals, err := sampleTensor(f, tm, indices)
		if err != nil {
			return nil, fmt.Errorf("sampling %s: %w", tm.name, err)
		}
		fp.Tensors = append(fp.Tensors, LineageFingerprintTensor{
			Name:      tm.name,
			Aliases:   tensorAliases(tm),
			Shape:     append([]int64(nil), tm.shape...),
			Dtype:     tm.dtype,
			Seed:      tSeed,
			Count:     len(vals),
			ValuesB64: encodeF32B64(vals),
		})
	}
	if len(fp.Tensors) == 0 {
		return nil, errors.New("no non-empty tensors sampled for lineage fingerprint")
	}
	return fp, nil
}

// ParseLineageFingerprint strictly parses and validates a LineageFingerprint JSON.
func ParseLineageFingerprint(raw []byte) (*LineageFingerprint, error) {
	if len(raw) > MaxFingerprintBytes {
		return nil, fmt.Errorf("lineage fingerprint exceeds %d bytes", MaxFingerprintBytes)
	}
	var fp LineageFingerprint
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&fp); err != nil {
		return nil, fmt.Errorf("invalid lineage fingerprint JSON: %w", err)
	}
	if fp.Schema != LineageFingerprintSchema {
		return nil, fmt.Errorf("unsupported lineage fingerprint schema %q (want %q)", fp.Schema, LineageFingerprintSchema)
	}
	if strings.TrimSpace(fp.Name) == "" {
		return nil, errors.New("lineage fingerprint has no name")
	}
	if len(fp.Tensors) == 0 {
		return nil, errors.New("lineage fingerprint holds no tensors")
	}
	for i, t := range fp.Tensors {
		if t.Name == "" {
			return nil, fmt.Errorf("tensor %d has no name", i)
		}
		if len(t.Shape) == 0 || shapeElems(t.Shape) <= 0 {
			return nil, fmt.Errorf("tensor %q has invalid shape", t.Name)
		}
		if t.Count <= 0 {
			return nil, fmt.Errorf("tensor %q has invalid sample count %d", t.Name, t.Count)
		}
		vals, err := decodeF32B64(t.ValuesB64, t.Count)
		if err != nil {
			return nil, fmt.Errorf("tensor %q: %w", t.Name, err)
		}
		for _, v := range vals {
			if math.IsNaN(float64(v)) || math.IsInf(float64(v), 0) {
				return nil, fmt.Errorf("tensor %q contains non-finite sample value", t.Name)
			}
		}
	}
	return &fp, nil
}

// MatchLineageFingerprint compares an artifact (GGUF, safetensors, or model
// directory) against one compact LineageFingerprint by sampling the exact same
// deterministic indices from each paired unpermuted tensor.
func MatchLineageFingerprint(artifactPath string, fp *LineageFingerprint) (*LineageMatch, error) {
	idx, err := indexModel(artifactPath)
	if err != nil {
		return nil, err
	}
	return matchModelIndex(idx, fp)
}

// MatchLineageFeed indexes artifactPath once and matches it against every
// fingerprint in fps, returning results in the same order as fps.
func MatchLineageFeed(artifactPath string, fps []*LineageFingerprint) ([]*LineageMatch, error) {
	idx, err := indexModel(artifactPath)
	if err != nil {
		return nil, err
	}
	out := make([]*LineageMatch, 0, len(fps))
	for _, fp := range fps {
		m, err := matchModelIndex(idx, fp)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, nil
}

func matchModelIndex(idx *modelIndex, fp *LineageFingerprint) (*LineageMatch, error) {
	byName := make(map[string][]tensorMeta, len(idx.tensors))
	for _, t := range idx.tensors {
		byName[t.name] = append(byName[t.name], t)
		if t.format == "GGUF" {
			for _, alias := range GGUFToHFCandidates(t.name) {
				byName[alias] = append(byName[alias], t)
			}
		}
	}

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

	res := &LineageMatch{
		BaseName: fp.Name,
		Total:    len(fp.Tensors),
	}
	var cosines []float64

	for _, ft := range fp.Tensors {
		// Find matching artifact tensor by primary name, then aliases, then GGUF->HF candidates.
		candNames := make([]string, 0, 1+len(ft.Aliases)+4)
		candNames = append(candNames, ft.Name)
		candNames = append(candNames, ft.Aliases...)
		candNames = append(candNames, GGUFToHFCandidates(ft.Name)...)

		var matched *tensorMeta
		shapeDiff := false
		for _, cn := range candNames {
			list := byName[cn]
			if len(list) == 0 {
				continue
			}
			for i := range list {
				if sameShape(list[i].shape, ft.Shape) {
					tm := list[i]
					matched = &tm
					break
				}
				shapeDiff = true
			}
			if matched != nil {
				break
			}
		}
		if matched == nil {
			if shapeDiff {
				res.ShapeMismatch = append(res.ShapeMismatch, ft.Name)
			} else {
				res.Missing = append(res.Missing, ft.Name)
			}
			continue
		}
		if !canReadFloat(*matched) {
			res.Unsupported = append(res.Unsupported, fmt.Sprintf("%s (%s)", matched.name, matched.dtype))
			continue
		}
		refVals, err := decodeF32B64(ft.ValuesB64, ft.Count)
		if err != nil {
			return nil, fmt.Errorf("fingerprint %s tensor %s: %w", fp.Name, ft.Name, err)
		}
		total := shapeElems(ft.Shape)
		indices := SampleIndices(ft.Seed, total, ft.Count)
		f, err := getFile(matched.absPath)
		if err != nil {
			return nil, err
		}
		artVals, err := sampleTensor(f, *matched, indices)
		if err != nil {
			res.Unsupported = append(res.Unsupported, fmt.Sprintf("%s (%v)", matched.name, err))
			continue
		}
		cos := sliceCosine(artVals, refVals)
		cosines = append(cosines, cos)
		res.Tensors = append(res.Tensors, TensorCosine{
			FingerprintTensor: ft.Name,
			ArtifactTensor:    matched.name,
			ArtifactDtype:     matched.dtype,
			Samples:           len(artVals),
			Cosine:            cos,
		})
	}

	res.Matched = len(cosines)
	if len(cosines) > 0 {
		sorted := append([]float64(nil), cosines...)
		sort.Float64s(sorted)
		res.MinCosine = sorted[0]
		if len(sorted)%2 == 1 {
			res.MedianCosine = sorted[len(sorted)/2]
		} else {
			res.MedianCosine = (sorted[len(sorted)/2-1] + sorted[len(sorted)/2]) / 2
		}
		var sum float64
		for _, c := range sorted {
			sum += c
		}
		res.MeanCosine = sum / float64(len(sorted))
		minRequired := min(3, res.Total)
		if res.Matched >= minRequired && res.MedianCosine >= LineageMatchCosine {
			res.Consistent = true
		}
	}
	return res, nil
}

// isRoPEPermutedName returns true if name is a Q or K attention projection
// that llama.cpp permutes on GGUF export. Those tensors are never selected for
// compact base-model lineage fingerprints.
func isRoPEPermutedName(name string) bool {
	if _, ok := IsRoPEQOrK(name); ok {
		return true
	}
	lower := strings.ToLower(name)
	for _, pat := range []string{
		".q_proj.weight", ".q_proj.bias",
		".k_proj.weight", ".k_proj.bias",
		".qkv_proj.weight", ".qkv_proj.bias",
		".attn_qkv.weight", ".attn_qkv.bias",
	} {
		if strings.HasSuffix(lower, pat) {
			return true
		}
	}
	return false
}

// selectFingerprintTensors picks up to maxTensors readable, non-RoPE tensors
// favoring embeddings, v_proj, o_proj, MLP projections, and norms spread across
// the model's depth.
func selectFingerprintTensors(all []tensorMeta, maxTensors int) []tensorMeta {
	var eligible []tensorMeta
	for _, t := range all {
		if !canReadFloat(t) || isRoPEPermutedName(t.name) || shapeElems(t.shape) <= 0 {
			continue
		}
		eligible = append(eligible, t)
	}
	if len(eligible) <= maxTensors {
		return eligible
	}

	// Group by role to ensure spread across embeddings, v/o_proj, MLP, norms.
	var embd, norms, vo, mlp, other []tensorMeta
	for _, t := range eligible {
		n := strings.ToLower(t.name)
		switch {
		case n == "token_embd.weight" || strings.HasSuffix(n, "embed_tokens.weight") || strings.HasSuffix(n, "wte.weight") || strings.HasSuffix(n, "embed_in.weight"):
			embd = append(embd, t)
		case n == "output_norm.weight" || strings.HasSuffix(n, ".norm.weight") || strings.HasSuffix(n, "ln_f.weight") || strings.HasSuffix(n, "layernorm.weight") || strings.HasSuffix(n, "attn_norm.weight") || strings.HasSuffix(n, "ffn_norm.weight"):
			norms = append(norms, t)
		case strings.Contains(n, "v_proj.weight") || strings.Contains(n, "o_proj.weight") || strings.HasSuffix(n, "attn_v.weight") || strings.HasSuffix(n, "attn_output.weight"):
			vo = append(vo, t)
		case strings.Contains(n, "down_proj.weight") || strings.Contains(n, "up_proj.weight") || strings.Contains(n, "gate_proj.weight") ||
			strings.HasSuffix(n, "ffn_down.weight") || strings.HasSuffix(n, "ffn_up.weight") || strings.HasSuffix(n, "ffn_gate.weight"):
			mlp = append(mlp, t)
		default:
			other = append(other, t)
		}
	}

	picked := make([]tensorMeta, 0, maxTensors)
	seen := map[string]bool{}
	add := func(t tensorMeta) {
		if len(picked) >= maxTensors || seen[t.name] {
			return
		}
		seen[t.name] = true
		picked = append(picked, t)
	}
	pickSpread := func(list []tensorMeta, want int) {
		if len(list) == 0 || want <= 0 {
			return
		}
		if len(list) <= want {
			for _, t := range list {
				add(t)
			}
			return
		}
		if want == 1 {
			add(list[0])
			return
		}
		for i := 0; i < want; i++ {
			pos := i * (len(list) - 1) / (want - 1)
			add(list[pos])
		}
	}

	// Target mix for 8 tensors: 1 embedding, 3 v/o_proj, 3 MLP, 1 norm.
	pickSpread(embd, 1)
	pickSpread(vo, max(1, (maxTensors-2)/2))
	pickSpread(mlp, max(1, maxTensors-len(picked)-1))
	pickSpread(norms, 1)
	// Fill any remaining slots deterministically.
	for _, list := range [][]tensorMeta{vo, mlp, norms, other, embd} {
		for _, t := range list {
			if len(picked) >= maxTensors {
				break
			}
			add(t)
		}
	}
	sort.Slice(picked, func(i, j int) bool { return picked[i].name < picked[j].name })
	return picked
}

// sampleTensor reads and decodes ONLY the blocks/elements needed for the sorted
// element indices in indices, so even 70B+ models sample in milliseconds.
func sampleTensor(f *os.File, m tensorMeta, indices []int64) ([]float32, error) {
	out := make([]float32, len(indices))
	if len(indices) == 0 {
		return out, nil
	}
	if m.format == "GGUF" {
		be, bb, ok := gguf.BlockLayout(m.dtype)
		if !ok {
			return nil, fmt.Errorf("unknown GGUF dtype %q", m.dtype)
		}
		blockElems := int64(be)
		blockBytes := int64(bb)
		raw := make([]byte, blockBytes)
		decoded := make([]float32, blockElems)
		var lastBlock int64 = -1
		for i, idx := range indices {
			bIdx := idx / blockElems
			inBlock := idx % blockElems
			if bIdx != lastBlock {
				off := m.offset + bIdx*blockBytes
				if off+blockBytes > m.offset+m.bytes {
					return nil, fmt.Errorf("sample index %d exceeds tensor byte range", idx)
				}
				if _, err := f.ReadAt(raw, off); err != nil {
					return nil, err
				}
				if err := gguf.Dequantize(m.dtype, decoded, raw); err != nil {
					return nil, err
				}
				lastBlock = bIdx
			}
			out[i] = decoded[inBlock]
		}
		return out, nil
	}

	var elemBytes int64
	switch m.dtype {
	case "F32":
		elemBytes = 4
	case "F16", "BF16":
		elemBytes = 2
	case "F8_E4M3", "F8_E5M2":
		elemBytes = 1
	default:
		return nil, fmt.Errorf("unsupported dtype %q", m.dtype)
	}

	// Coalesce sorted indices whose byte offsets are within 4 KiB into one ReadAt.
	const maxCoalesce = 4096
	var buf []byte
	var elemBuf [1]float32
	for i := 0; i < len(indices); {
		j := i + 1
		startOff := m.offset + indices[i]*elemBytes
		for j < len(indices) {
			endOff := m.offset + (indices[j]+1)*elemBytes
			if endOff-startOff > maxCoalesce {
				break
			}
			j++
		}
		endOff := m.offset + (indices[j-1]+1)*elemBytes
		if endOff > m.offset+m.bytes {
			return nil, fmt.Errorf("sample index %d exceeds tensor byte range", indices[j-1])
		}
		span := int(endOff - startOff)
		if cap(buf) < span {
			buf = make([]byte, span)
		}
		chunk := buf[:span]
		if _, err := f.ReadAt(chunk, startOff); err != nil {
			return nil, err
		}
		for k := i; k < j; k++ {
			rel := int((m.offset + indices[k]*elemBytes) - startOff)
			if err := decodeFloatSlice(m, elemBuf[:], chunk[rel:rel+int(elemBytes)]); err != nil {
				return nil, err
			}
			out[k] = elemBuf[0]
		}
		i = j
	}
	return out, nil
}

func shapeElems(shape []int64) int64 {
	if len(shape) == 0 {
		return 0
	}
	n := int64(1)
	for _, d := range shape {
		if d <= 0 {
			return 0
		}
		n *= d
	}
	return n
}

func splitMix64(x uint64) uint64 {
	x += 0x9e3779b97f4a7c15
	x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9
	x = (x ^ (x >> 27)) * 0x94d049bb133111eb
	return x ^ (x >> 31)
}

func encodeF32B64(vals []float32) string {
	raw := make([]byte, len(vals)*4)
	for i, v := range vals {
		binary.LittleEndian.PutUint32(raw[i*4:], math.Float32bits(v))
	}
	return base64.StdEncoding.EncodeToString(raw)
}

func decodeF32B64(s string, count int) ([]float32, error) {
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("invalid values_f32_b64: %w", err)
	}
	if len(raw) != count*4 {
		return nil, fmt.Errorf("values_f32_b64 has %d bytes, want %d for %d samples", len(raw), count*4, count)
	}
	out := make([]float32, count)
	for i := range out {
		out[i] = math.Float32frombits(binary.LittleEndian.Uint32(raw[i*4:]))
	}
	return out, nil
}

func sliceCosine(a, b []float32) float64 {
	var dot, na, nb float64
	for i := range a {
		av, bv := float64(a[i]), float64(b[i])
		if math.IsNaN(av) || math.IsInf(av, 0) || math.IsNaN(bv) || math.IsInf(bv, 0) {
			return 0
		}
		dot += av * bv
		na += av * av
		nb += bv * bv
	}
	if na == 0 && nb == 0 {
		return 1
	}
	if na == 0 || nb == 0 {
		return 0
	}
	return dot / (math.Sqrt(na) * math.Sqrt(nb))
}

func tensorAliases(tm tensorMeta) []string {
	if tm.format == "GGUF" {
		return GGUFToHFCandidates(tm.name)
	}
	return nil
}

func cleanStrings(in []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
