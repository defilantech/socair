package tensors

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/defilantech/socair/internal/gguf"
	"github.com/defilantech/socair/internal/modeldir"
	"github.com/defilantech/socair/internal/safetensors"
)

// Empirically calibrated lineage thresholds (see docs/false-positive-baseline.md).
//
// Measured against 200 benign Unsloth imatrix tensors (all 40 layers of
// Qwen4-35B-A3B UD-Q4_K_XL, max spike 2.63, max top1 0.0304) and real modified
// models (rank-2 Cyber LoRA in Q3_K/IQ4_XS/Q4_K/Q8_0, spike 5.17–10.83, top1
// 0.117–0.515; real abliteration in Qwen3.8-27B and Qwen3.8-Flash-Next, spike
// 16.54–37.29, top1 0.962–0.994).
const (
	// SpectralSpikeThreshold is the minimum σ_1(Δ)/σ_MP(Δ) ratio for a
	// coherent low-rank edit signal (abliteration, ROME/MEMIT, merged LoRA).
	SpectralSpikeThreshold = 4.0
	// SpectralTop1Threshold is the minimum fraction of residual Frobenius
	// energy σ_1(Δ)^2 / ||Δ||_F^2 required alongside SpectralSpikeThreshold.
	SpectralTop1Threshold = 0.08
	// BulkCosineThreshold flags wholesale weight divergence or model swap.
	BulkCosineThreshold = 0.90
	// BulkSQNRThreshold flags severe bulk noise (< 8 dB, below even 2-bit
	// quantization envelopes) on tensors with at least BulkMinElems elements.
	BulkSQNRThreshold = 8.0
	// BulkMinElems is the minimum element count for bulk divergence grading,
	// avoiding noisy low-dimensional bias/norm vectors.
	BulkMinElems = 256
)

// LineageFinding is one calibrated anomaly on a paired tensor.
type LineageFinding struct {
	Pattern string `json:"pattern"` // "weight-spectral-spike" or "weight-bulk-divergence"
	Span    string `json:"span"`
	Detail  string `json:"detail"`
}

// EvaluateLineage inspects a LineageReport against the calibrated quantization
// envelope and returns any spectral-spike or bulk-divergence findings.
func EvaluateLineage(rep *LineageReport) []LineageFinding {
	if rep == nil {
		return nil
	}
	var out []LineageFinding
	for _, e := range rep.Entries {
		if e.Error != "" {
			continue
		}
		nElems := int64(1)
		for _, d := range e.Shape {
			nElems *= d
		}
		if e.NonFinite {
			out = append(out, LineageFinding{
				Pattern: "weight-bulk-divergence",
				Span:    e.Artifact,
				Detail:  fmt.Sprintf("%s vs %s (%s -> %s): non-finite values (NaN or Inf) in weights", e.Artifact, e.Reference, e.ArtifactDtype, e.ReferenceDtype),
			})
			continue
		}
		if e.Spectral != nil && e.Spectral.SpikeRatio >= SpectralSpikeThreshold && e.Spectral.Top1EnergyShare >= SpectralTop1Threshold {
			sliceNote := ""
			if e.SpectralSlice != "" {
				sliceNote = " " + e.SpectralSlice
			}
			sqnrNote := ""
			if e.SQNRdB != nil {
				sqnrNote = fmt.Sprintf(", SQNR %.2f dB", *e.SQNRdB)
			}
			gapNote := ""
			if e.Spectral.GapRatio > 0 {
				gapNote = fmt.Sprintf(", σ1/σ2 %.2f", e.Spectral.GapRatio)
			}
			out = append(out, LineageFinding{
				Pattern: "weight-spectral-spike",
				Span:    e.Artifact,
				Detail: fmt.Sprintf("%s%s (%s vs %s): coherent low-rank residual above quantization bulk (spike %.2f× MP edge, top-1 energy %.1f%%%s, cos %.5f%s)",
					e.Artifact, sliceNote, e.ArtifactDtype, e.ReferenceDtype,
					e.Spectral.SpikeRatio, e.Spectral.Top1EnergyShare*100, gapNote, e.Cosine, sqnrNote),
			})
			continue
		}
		if nElems >= BulkMinElems && e.RefL2Norm > 0 && !e.Exact {
			lowCos := e.Cosine < BulkCosineThreshold
			lowSQNR := e.SQNRdB != nil && *e.SQNRdB < BulkSQNRThreshold
			if lowCos || lowSQNR {
				sqnrStr := "n/a"
				if e.SQNRdB != nil {
					sqnrStr = fmt.Sprintf("%.2f dB", *e.SQNRdB)
				}
				out = append(out, LineageFinding{
					Pattern: "weight-bulk-divergence",
					Span:    e.Artifact,
					Detail: fmt.Sprintf("%s (%s vs %s): bulk weight divergence outside quantization envelope (cos %.5f, rel L2 %.4f, SQNR %s)",
						e.Artifact, e.ArtifactDtype, e.ReferenceDtype, e.Cosine, e.RelL2, sqnrStr),
				})
			}
		}
	}
	return out
}

// LineageSchema names the cross-format weight-lineage comparison format.
const LineageSchema = "socair.lineage/v1"

// maxSpectralDenseElems caps the in-memory residual matrix Δ (float32) for
// dense randomized SVD (64M floats = 256 MiB). Covers up to 8192×8192 and
// 4096×14336 transformer projections while preventing huge vocab embeddings
// from blowing memory.
const maxSpectralDenseElems = 64 << 20

// LineageOptions configures a weight-level lineage comparison.
type LineageOptions struct {
	// NoSpectral skips randomized SVD spectral residual analysis (bulk metrics only).
	NoSpectral bool
	// Filter, when non-empty, compares only paired tensors whose artifact or
	// reference name contains Filter (case-sensitive).
	Filter string
	// Workers controls concurrency for spectral matvecs (0 = runtime.NumCPU()).
	Workers int
}

// LineageReport is the result of a weight-level comparison between an artifact
// and a reference model (same format or cross-format GGUF ↔ safetensors).
type LineageReport struct {
	Schema            string         `json:"schema"`
	Artifact          Artifact       `json:"artifact"`
	Reference         Artifact       `json:"reference"`
	CrossFormat       bool           `json:"cross_format"`
	Paired            int            `json:"paired"`
	ExactMatches      int            `json:"exact_matches"`
	RoPEUnpermuted    int            `json:"rope_unpermuted"`
	SpectralAnalyzed  int            `json:"spectral_analyzed"`
	Entries           []LineageEntry `json:"entries"`
	UnmatchedArtifact []string       `json:"unmatched_artifact,omitempty"`
	UnmatchedRef      []string       `json:"unmatched_reference,omitempty"`
	UnreadArtifact    []string       `json:"unread_artifact,omitempty"`
	UnreadRef         []string       `json:"unread_reference,omitempty"`
}

// LineageEntry holds bulk and spectral residual measurements for one paired tensor.
type LineageEntry struct {
	Artifact       string          `json:"artifact"`
	Reference      string          `json:"reference"`
	ArtifactDtype  string          `json:"artifact_dtype"`
	ReferenceDtype string          `json:"reference_dtype"`
	Shape          []int64         `json:"shape"`
	RoPEUnpermuted bool            `json:"rope_unpermuted,omitempty"`
	Exact          bool            `json:"exact,omitempty"`
	Cosine         float64         `json:"cosine"`
	RelL2          float64         `json:"rel_l2"`
	SQNRdB         *float64        `json:"sqnr_db,omitempty"`
	MaxAbsDiff     float64         `json:"max_abs_diff"`
	RefL2Norm      float64         `json:"ref_l2_norm"`
	DiffL2Norm     float64         `json:"diff_l2_norm"`
	NonFinite      bool            `json:"non_finite,omitempty"`
	Spectral       *SpectralResult `json:"spectral,omitempty"`
	// SpectralSlice names which slice of a 3D packed expert tensor was
	// spectrally analyzed (e.g. "expert[17]"), empty for 2D matrices.
	SpectralSlice   string `json:"spectral_slice,omitempty"`
	SpectralSkipped string `json:"spectral_skipped,omitempty"`
	Error           string `json:"error,omitempty"`
}

type tensorMeta struct {
	file        string // relative path within dir (empty for single file)
	absPath     string
	format      string // "GGUF" or "safetensors"
	name        string
	dtype       string
	shape       []int64
	offset      int64
	bytes       int64
	headCount   int
	headCountKV int
}

func (m tensorMeta) label() string {
	if m.file == "" {
		return m.name
	}
	return m.file + ":" + m.name
}

type modelIndex struct {
	artifact Artifact
	formats  map[string]bool
	tensors  []tensorMeta
	unread   []string
}

func indexModel(path string) (*modelIndex, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	idx := &modelIndex{
		artifact: Artifact{Name: filepath.Base(path)},
		formats:  map[string]bool{},
	}
	if info.IsDir() {
		idx.artifact.Format = "model directory"
		files, _, err := modeldir.List(path, func(string) string { return "" })
		if err != nil {
			return nil, err
		}
		for _, mf := range files {
			rel := mf.Path
			abs := filepath.Join(path, filepath.FromSlash(rel))
			if !isTensorFile(abs) {
				continue
			}
			f, ts, unread, err := indexOneFile(abs, rel)
			if err != nil {
				idx.unread = append(idx.unread, rel+": "+err.Error())
				continue
			}
			idx.formats[f] = true
			idx.tensors = append(idx.tensors, ts...)
			idx.unread = append(idx.unread, unread...)
		}
	} else {
		f, ts, unread, err := indexOneFile(path, "")
		if err != nil {
			return nil, err
		}
		idx.artifact.Format = f
		idx.formats[f] = true
		idx.tensors = ts
		idx.unread = unread
	}
	sort.Slice(idx.tensors, func(i, j int) bool {
		if idx.tensors[i].name != idx.tensors[j].name {
			return idx.tensors[i].name < idx.tensors[j].name
		}
		return idx.tensors[i].file < idx.tensors[j].file
	})
	sort.Strings(idx.unread)
	return idx, nil
}

func indexOneFile(absPath, rel string) (format string, out []tensorMeta, unread []string, err error) {
	label := rel
	if label == "" {
		label = filepath.Base(absPath)
	}
	if ok, gerr := gguf.IsGGUF(absPath); gerr == nil && ok {
		h, err := gguf.ReadHeader(absPath)
		if err != nil {
			return "", nil, nil, err
		}
		if l := h.ValidateLayout(); len(l.Violations) > 0 || l.Truncated != "" {
			return "", nil, nil, errors.New("the GGUF tensor layout is invalid, so its tensors were not read")
		}
		for _, t := range h.Tensors {
			off, n, err := h.Span(t)
			if err != nil {
				unread = append(unread, label+": "+err.Error())
				continue
			}
			shape := make([]int64, len(t.Dims))
			valid := true
			for i, d := range t.Dims {
				if d > math.MaxInt64 {
					unread = append(unread, fmt.Sprintf("%s: tensor %q dimension %d is out of range", label, t.Name, d))
					valid = false
					break
				}
				shape[len(t.Dims)-1-i] = int64(d)
			}
			if !valid {
				continue
			}
			out = append(out, tensorMeta{
				file:        rel,
				absPath:     absPath,
				format:      "GGUF",
				name:        t.Name,
				dtype:       gguf.TypeName(t.Type),
				shape:       shape,
				offset:      off,
				bytes:       n,
				headCount:   int(h.HeadCount),
				headCountKV: int(h.HeadCountKV),
			})
		}
		return "GGUF", out, unread, nil
	}
	if safetensors.IsSafetensors(absPath) {
		h, err := safetensors.ReadHeader(absPath)
		if err != nil {
			return "", nil, nil, err
		}
		if len(h.Malformed) > 0 || len(h.Layout) > 0 || len(h.Duplicates) > 0 {
			return "", nil, nil, errors.New("the safetensors header is malformed or its layout is invalid, so its tensors were not read")
		}
		for _, e := range h.Entries {
			out = append(out, tensorMeta{
				file:    rel,
				absPath: absPath,
				format:  "safetensors",
				name:    e.Name,
				dtype:   e.Dtype,
				shape:   append([]int64(nil), e.Shape...),
				offset:  h.DataStart + e.Begin,
				bytes:   e.End - e.Begin,
			})
		}
		return "safetensors", out, unread, nil
	}
	return "", nil, nil, errors.New("not a GGUF or safetensors file")
}

// CompareLineage compares two models (GGUF or safetensors, single file or
// directory) weight-by-weight, dequantizing GGUF blocks and mapping GGUF↔HF
// names and RoPE permutations automatically.
func CompareLineage(artifactPath, refPath string, opts LineageOptions) (*LineageReport, error) {
	art, err := indexModel(artifactPath)
	if err != nil {
		return nil, fmt.Errorf("artifact: %w", err)
	}
	ref, err := indexModel(refPath)
	if err != nil {
		return nil, fmt.Errorf("reference: %w", err)
	}
	workers := opts.Workers
	if workers <= 0 {
		workers = runtime.NumCPU()
	}

	rep := &LineageReport{
		Schema:         LineageSchema,
		Artifact:       art.artifact,
		Reference:      ref.artifact,
		UnreadArtifact: art.unread,
		UnreadRef:      ref.unread,
	}
	for f := range art.formats {
		if !ref.formats[f] {
			rep.CrossFormat = true
		}
	}
	for f := range ref.formats {
		if !art.formats[f] {
			rep.CrossFormat = true
		}
	}

	refByName := make(map[string][]int, len(ref.tensors))
	for j, t := range ref.tensors {
		refByName[t.name] = append(refByName[t.name], j)
	}
	usedRef := make([]bool, len(ref.tensors))
	type pair struct {
		a, r tensorMeta
	}
	var pairs []pair

	findRef := func(name string, shape []int64) int {
		for _, j := range refByName[name] {
			if !usedRef[j] && sameShape(ref.tensors[j].shape, shape) {
				return j
			}
		}
		return -1
	}

	// Pass 1: exact name + shape match.
	usedArt := make([]bool, len(art.tensors))
	for i, a := range art.tensors {
		if j := findRef(a.name, a.shape); j >= 0 {
			usedArt[i] = true
			usedRef[j] = true
			pairs = append(pairs, pair{a, ref.tensors[j]})
		}
	}

	// Pass 2: GGUF -> HF name mapping (when artifact is GGUF).
	for i, a := range art.tensors {
		if usedArt[i] || a.format != "GGUF" {
			continue
		}
		for _, cand := range GGUFToHFCandidates(a.name) {
			if j := findRef(cand, a.shape); j >= 0 {
				usedArt[i] = true
				usedRef[j] = true
				pairs = append(pairs, pair{a, ref.tensors[j]})
				break
			}
		}
	}

	// Pass 3: HF -> GGUF reverse mapping (when reference is GGUF and artifact is safetensors).
	artByName := make(map[string][]int, len(art.tensors))
	for i, t := range art.tensors {
		if !usedArt[i] {
			artByName[t.name] = append(artByName[t.name], i)
		}
	}
	for j, r := range ref.tensors {
		if usedRef[j] || r.format != "GGUF" {
			continue
		}
		for _, cand := range GGUFToHFCandidates(r.name) {
			for _, i := range artByName[cand] {
				if !usedArt[i] && sameShape(art.tensors[i].shape, r.shape) {
					usedArt[i] = true
					usedRef[j] = true
					pairs = append(pairs, pair{art.tensors[i], r})
					goto nextRef
				}
			}
		}
	nextRef:
	}

	for i, a := range art.tensors {
		if !usedArt[i] {
			rep.UnmatchedArtifact = append(rep.UnmatchedArtifact, a.label())
		}
	}
	for j, r := range ref.tensors {
		if !usedRef[j] {
			rep.UnmatchedRef = append(rep.UnmatchedRef, r.label())
		}
	}

	// Reuse open file handles across tensors to avoid repeated open/close syscalls.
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

	// Reusable dense residual buffer for 2D spectral analysis.
	var deltaBuf []float32

	for _, pr := range pairs {
		if opts.Filter != "" && !strings.Contains(pr.a.name, opts.Filter) && !strings.Contains(pr.r.name, opts.Filter) {
			continue
		}
		fa, err := getFile(pr.a.absPath)
		if err != nil {
			return nil, err
		}
		fr, err := getFile(pr.r.absPath)
		if err != nil {
			return nil, err
		}
		entry := compareTensorPair(fa, pr.a, fr, pr.r, opts.NoSpectral, workers, &deltaBuf)
		rep.Entries = append(rep.Entries, entry)
		rep.Paired++
		if entry.Exact {
			rep.ExactMatches++
		}
		if entry.RoPEUnpermuted {
			rep.RoPEUnpermuted++
		}
		if entry.Spectral != nil {
			rep.SpectralAnalyzed++
		}
	}

	sort.Slice(rep.Entries, func(i, j int) bool {
		return rep.Entries[i].Artifact < rep.Entries[j].Artifact
	})
	return rep, nil
}

func sameShape(a, b []int64) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func canReadFloat(m tensorMeta) bool {
	if m.format == "GGUF" {
		return gguf.CanDequantize(m.dtype)
	}
	switch m.dtype {
	case "F32", "F16", "BF16", "F8_E4M3", "F8_E5M2":
		return true
	}
	return false
}

// f8E4M3ToF32 converts an IEEE/OCP FP8 E4M3FN byte (1 sign, 4 exp bias 7,
// 3 mantissa, no Inf, 0x7f/0xff = NaN) to float32.
func f8E4M3ToF32(b uint8) float32 {
	sign := uint32(b>>7) << 31
	exp := uint32((b >> 3) & 0x0f)
	mant := uint32(b & 0x07)
	if exp == 0x0f && mant == 0x07 {
		return math.Float32frombits(sign | 0x7fc00000)
	}
	if exp == 0 {
		if mant == 0 {
			return math.Float32frombits(sign)
		}
		// Subnormal: mant * 2^(-9)
		e := uint32(127 - 6)
		for mant&0x08 == 0 {
			mant <<= 1
			e--
		}
		return math.Float32frombits(sign | (e << 23) | ((mant & 0x07) << 20))
	}
	return math.Float32frombits(sign | ((exp + 127 - 7) << 23) | (mant << 20))
}

// f8E5M2ToF32 converts an FP8 E5M2 byte (1 sign, 5 exp bias 15, 2 mantissa)
// to float32.
func f8E5M2ToF32(b uint8) float32 {
	// E5M2 shares the exact exponent layout of IEEE binary16 (top 8 bits of f16!).
	return gguf.F16ToF32(uint16(b) << 8)
}

func decodeFloatSlice(m tensorMeta, dst []float32, src []byte) error {
	if m.format == "GGUF" {
		return gguf.Dequantize(m.dtype, dst, src)
	}
	switch m.dtype {
	case "F32":
		if len(src) != len(dst)*4 {
			return fmt.Errorf("F32 byte length %d != %d", len(src), len(dst)*4)
		}
		for i := range dst {
			dst[i] = math.Float32frombits(binary.LittleEndian.Uint32(src[i*4:]))
		}
	case "F16":
		if len(src) != len(dst)*2 {
			return fmt.Errorf("F16 byte length %d != %d", len(src), len(dst)*2)
		}
		for i := range dst {
			dst[i] = gguf.F16ToF32(binary.LittleEndian.Uint16(src[i*2:]))
		}
	case "BF16":
		if len(src) != len(dst)*2 {
			return fmt.Errorf("BF16 byte length %d != %d", len(src), len(dst)*2)
		}
		for i := range dst {
			dst[i] = gguf.BF16ToF32(binary.LittleEndian.Uint16(src[i*2:]))
		}
	case "F8_E4M3":
		if len(src) != len(dst) {
			return fmt.Errorf("F8_E4M3 byte length %d != %d", len(src), len(dst))
		}
		for i, b := range src {
			dst[i] = f8E4M3ToF32(b)
		}
	case "F8_E5M2":
		if len(src) != len(dst) {
			return fmt.Errorf("F8_E5M2 byte length %d != %d", len(src), len(dst))
		}
		for i, b := range src {
			dst[i] = f8E5M2ToF32(b)
		}
	default:
		return fmt.Errorf("unsupported safetensors float dtype %q", m.dtype)
	}
	return nil
}

// rowByteSize returns the exact byte width of a row of cols elements in m,
// or an error if cols does not align to the dtype's block size.
func rowByteSize(m tensorMeta, cols int64) (int64, error) {
	if m.format == "GGUF" {
		be, bb, ok := gguf.BlockLayout(m.dtype)
		if !ok {
			return 0, fmt.Errorf("unknown GGUF dtype %q", m.dtype)
		}
		if cols%int64(be) != 0 {
			return 0, fmt.Errorf("row width %d is not a multiple of %s block %d", cols, m.dtype, be)
		}
		return (cols / int64(be)) * int64(bb), nil
	}
	switch m.dtype {
	case "F32":
		return cols * 4, nil
	case "F16", "BF16":
		return cols * 2, nil
	case "F8_E4M3", "F8_E5M2":
		return cols, nil
	default:
		return 0, fmt.Errorf("unsupported dtype %q", m.dtype)
	}
}

func readRows(f *os.File, m tensorMeta, r0, r1, cols, rowBytes int64, rawBuf []byte, dst []float32) error {
	nRows := r1 - r0
	wantBytes := nRows * rowBytes
	if int64(len(rawBuf)) < wantBytes {
		return fmt.Errorf("internal buffer too small: %d < %d", len(rawBuf), wantBytes)
	}
	off := m.offset + r0*rowBytes
	if _, err := f.ReadAt(rawBuf[:wantBytes], off); err != nil {
		return err
	}
	return decodeFloatSlice(m, dst[:nRows*cols], rawBuf[:wantBytes])
}

func compareTensorPair(
	fa *os.File, a tensorMeta,
	fr *os.File, r tensorMeta,
	noSpectral bool,
	workers int,
	deltaBuf *[]float32,
) LineageEntry {
	e := LineageEntry{
		Artifact:       a.label(),
		Reference:      r.label(),
		ArtifactDtype:  a.dtype,
		ReferenceDtype: r.dtype,
		Shape:          a.shape,
	}
	if !canReadFloat(a) {
		e.Error = fmt.Sprintf("artifact dtype %s (%s) is not supported for dequantization", a.dtype, a.format)
		return e
	}
	if !canReadFloat(r) {
		e.Error = fmt.Sprintf("reference dtype %s (%s) is not supported for dequantization", r.dtype, r.format)
		return e
	}

	var rows, cols int64
	is2D := len(a.shape) == 2
	switch len(a.shape) {
	case 0:
		rows, cols = 1, 1
	case 1:
		rows, cols = 1, a.shape[0]
	case 2:
		rows, cols = a.shape[0], a.shape[1]
	default:
		// Flatten leading dims into rows, keep innermost dim as cols so block
		// alignment on the innermost dimension is preserved.
		cols = a.shape[len(a.shape)-1]
		rows = 1
		for _, d := range a.shape[:len(a.shape)-1] {
			rows *= d
		}
	}
	if rows == 0 || cols == 0 {
		e.Exact = true
		e.Cosine = 1
		return e
	}

	rowBytesA, err := rowByteSize(a, cols)
	if err != nil {
		e.Error = "artifact: " + err.Error()
		return e
	}
	rowBytesR, err := rowByteSize(r, cols)
	if err != nil {
		e.Error = "reference: " + err.Error()
		return e
	}

	// Determine whether RoPE unpermutation applies (cross-format GGUF attn_q/attn_k).
	ropeUnpermute := false
	ropeHeadDim := 0
	ropeOnArtifact := false
	if a.format != r.format && (is2D || len(a.shape) == 1) {
		ggufSide := a
		ropeOnArtifact = true
		if r.format == "GGUF" {
			ggufSide = r
			ropeOnArtifact = false
		}
		if kind, ok := IsRoPEQOrK(ggufSide.name); ok {
			nHeads := ggufSide.headCount
			if kind == "k" && ggufSide.headCountKV > 0 {
				nHeads = ggufSide.headCountKV
			}
			outDim := rows
			if len(a.shape) == 1 {
				outDim = cols
			}
			if nHeads > 0 && outDim%int64(nHeads) == 0 && (outDim/int64(nHeads))%2 == 0 {
				headDim := int(outDim / int64(nHeads))
				if is2D && shouldUnpermuteRoPE2D(fa, a, fr, r, cols, rowBytesA, rowBytesR, headDim, ropeOnArtifact) {
					ropeUnpermute = true
					ropeHeadDim = headDim
					e.RoPEUnpermuted = true
				} else if len(a.shape) == 1 && shouldUnpermuteRoPE1D(fa, a, fr, r, cols, rowBytesA, rowBytesR, headDim, ropeOnArtifact) {
					ropeUnpermute = true
					ropeHeadDim = headDim
					e.RoPEUnpermuted = true
				}
			}
		}
	}

	// Fast exact-bytes check for same-format, same-dtype tensors without RoPE
	// permutation: untouched layers skip float conversion completely.
	if a.format == r.format && a.dtype == r.dtype && !ropeUnpermute && a.bytes == r.bytes {
		if eq, err := equalFileRanges(fa, a.offset, fr, r.offset, a.bytes); err == nil && eq {
			e.Exact = true
			e.Cosine = 1
			return e
		}
	}

	// Special path for 3D packed MoE expert tensors [experts, rows, cols]:
	// stream expert-by-expert for exact bulk metrics, and run spectral analysis
	// on the expert slice with the highest relative L2 error.
	if len(a.shape) == 3 && a.shape[0] > 0 && a.shape[1] >= 32 && a.shape[2] >= 32 {
		return compare3DExperts(fa, a, fr, r, rowBytesA, rowBytesR, noSpectral, workers, deltaBuf, e)
	}

	// Decide whether to materialize Δ for dense spectral analysis.
	totalElems := rows * cols
	wantSpectral := !noSpectral && is2D && rows >= 32 && cols >= 32 && totalElems <= maxSpectralDenseElems
	if !noSpectral && is2D && rows >= 32 && cols >= 32 && totalElems > maxSpectralDenseElems {
		e.SpectralSkipped = fmt.Sprintf("matrix has %d elements, over the %d in-memory spectral cap", totalElems, maxSpectralDenseElems)
	}
	if wantSpectral {
		if int64(cap(*deltaBuf)) < totalElems {
			*deltaBuf = make([]float32, totalElems)
		} else {
			*deltaBuf = (*deltaBuf)[:totalElems]
		}
	}

	// Choose streaming chunk size (~4 MiB of float32 per side, aligned to headDim if RoPE).
	chunkRows := max(int64(1), (1<<20)/max(cols, 1))
	if ropeUnpermute && is2D {
		chunkRows = int64(ropeHeadDim)
	}
	if chunkRows > rows {
		chunkRows = rows
	}

	rawA := make([]byte, chunkRows*rowBytesA)
	rawR := make([]byte, chunkRows*rowBytesR)
	bufA := make([]float32, chunkRows*cols)
	bufR := make([]float32, chunkRows*cols)
	var permScratch []float32
	if ropeUnpermute {
		permScratch = make([]float32, chunkRows*cols)
	}

	var normA2, normR2, dot, diff2, maxAbs float64
	nonFinite := false

	for r0 := int64(0); r0 < rows; r0 += chunkRows {
		r1 := min(r0+chunkRows, rows)
		nRows := r1 - r0
		nElems := int(nRows * cols)

		if err := readRows(fa, a, r0, r1, cols, rowBytesA, rawA, bufA); err != nil {
			if errors.Is(err, io.EOF) {
				err = io.ErrUnexpectedEOF
			}
			e.Error = "reading artifact: " + err.Error()
			return e
		}
		if err := readRows(fr, r, r0, r1, cols, rowBytesR, rawR, bufR); err != nil {
			if errors.Is(err, io.EOF) {
				err = io.ErrUnexpectedEOF
			}
			e.Error = "reading reference: " + err.Error()
			return e
		}

		curA, curR := bufA[:nElems], bufR[:nElems]
		if ropeUnpermute {
			if is2D {
				if ropeOnArtifact {
					_ = UnpermuteRoPERows(permScratch[:nElems], curA, int(nRows), int(cols), 1)
					curA = permScratch[:nElems]
				} else {
					_ = UnpermuteRoPERows(permScratch[:nElems], curR, int(nRows), int(cols), 1)
					curR = permScratch[:nElems]
				}
			} else {
				// 1D bias vector: shape [outDim], unpermute in place via permScratch.
				nHeads := int(cols) / ropeHeadDim
				if ropeOnArtifact {
					_ = UnpermuteRoPERows(permScratch[:nElems], curA, int(cols), 1, nHeads)
					curA = permScratch[:nElems]
				} else {
					_ = UnpermuteRoPERows(permScratch[:nElems], curR, int(cols), 1, nHeads)
					curR = permScratch[:nElems]
				}
			}
		}

		var dSlice []float32
		if wantSpectral {
			dSlice = (*deltaBuf)[r0*cols : r1*cols]
		}
		for i := 0; i < nElems; i++ {
			av := float64(curA[i])
			rv := float64(curR[i])
			if math.IsNaN(av) || math.IsInf(av, 0) || math.IsNaN(rv) || math.IsInf(rv, 0) {
				nonFinite = true
				if wantSpectral {
					dSlice[i] = 0
				}
				continue
			}
			diff := av - rv
			normA2 += av * av
			normR2 += rv * rv
			dot += av * rv
			diff2 += diff * diff
			if ad := math.Abs(diff); ad > maxAbs {
				maxAbs = ad
			}
			if wantSpectral {
				dSlice[i] = float32(diff)
			}
		}
	}

	e.NonFinite = nonFinite
	e.RefL2Norm = math.Sqrt(normR2)
	e.DiffL2Norm = math.Sqrt(diff2)
	e.MaxAbsDiff = maxAbs
	if normA2 > 0 && normR2 > 0 {
		e.Cosine = dot / math.Sqrt(normA2*normR2)
	}
	if normR2 > 0 {
		e.RelL2 = e.DiffL2Norm / e.RefL2Norm
	}
	if diff2 == 0 && !nonFinite {
		e.Exact = true
		if normA2 == 0 && normR2 == 0 {
			e.Cosine = 1
		}
		return e
	}
	if diff2 > 0 && normR2 > 0 {
		sqnr := 10.0 * math.Log10(normR2/diff2)
		e.SQNRdB = &sqnr
	}
	if wantSpectral && diff2 > 0 && !nonFinite {
		e.Spectral = ComputeSpectralDense(*deltaBuf, int(rows), int(cols), e.DiffL2Norm, workers)
	}
	return e
}

func shouldUnpermuteRoPE2D(
	fa *os.File, a tensorMeta,
	fr *os.File, r tensorMeta,
	cols, rowBytesA, rowBytesR int64,
	headDim int,
	ropeOnArtifact bool,
) bool {
	nRows := int64(headDim)
	rawA := make([]byte, nRows*rowBytesA)
	rawR := make([]byte, nRows*rowBytesR)
	bufA := make([]float32, nRows*cols)
	bufR := make([]float32, nRows*cols)
	if err := readRows(fa, a, 0, nRows, cols, rowBytesA, rawA, bufA); err != nil {
		return false
	}
	if err := readRows(fr, r, 0, nRows, cols, rowBytesR, rawR, bufR); err != nil {
		return false
	}
	direct := cosineSlice(bufA, bufR)
	perm := make([]float32, nRows*cols)
	var unperm float64
	if ropeOnArtifact {
		_ = UnpermuteRoPERows(perm, bufA, headDim, int(cols), 1)
		unperm = cosineSlice(perm, bufR)
	} else {
		_ = UnpermuteRoPERows(perm, bufR, headDim, int(cols), 1)
		unperm = cosineSlice(bufA, perm)
	}
	return unperm > direct+0.05 && unperm > 0.5
}

func shouldUnpermuteRoPE1D(
	fa *os.File, a tensorMeta,
	fr *os.File, r tensorMeta,
	cols, rowBytesA, rowBytesR int64,
	headDim int,
	ropeOnArtifact bool,
) bool {
	rawA := make([]byte, rowBytesA)
	rawR := make([]byte, rowBytesR)
	bufA := make([]float32, cols)
	bufR := make([]float32, cols)
	if err := readRows(fa, a, 0, 1, cols, rowBytesA, rawA, bufA); err != nil {
		return false
	}
	if err := readRows(fr, r, 0, 1, cols, rowBytesR, rawR, bufR); err != nil {
		return false
	}
	direct := cosineSlice(bufA, bufR)
	perm := make([]float32, cols)
	nHeads := int(cols) / headDim
	var unperm float64
	if ropeOnArtifact {
		_ = UnpermuteRoPERows(perm, bufA, int(cols), 1, nHeads)
		unperm = cosineSlice(perm, bufR)
	} else {
		_ = UnpermuteRoPERows(perm, bufR, int(cols), 1, nHeads)
		unperm = cosineSlice(bufA, perm)
	}
	return unperm > direct+0.05 && unperm > 0.5
}

func cosineSlice(a, b []float32) float64 {
	var na, nb, dot float64
	for i := range a {
		av, bv := float64(a[i]), float64(b[i])
		if math.IsNaN(av) || math.IsInf(av, 0) || math.IsNaN(bv) || math.IsInf(bv, 0) {
			continue
		}
		na += av * av
		nb += bv * bv
		dot += av * bv
	}
	if na == 0 || nb == 0 {
		return 0
	}
	return dot / math.Sqrt(na*nb)
}

func equalFileRanges(fa *os.File, offA int64, fr *os.File, offR int64, length int64) (bool, error) {
	const bufSize = 1 << 20
	sz := int(min(length, bufSize))
	if sz == 0 {
		return true, nil
	}
	ba, br := make([]byte, sz), make([]byte, sz)
	for pos := int64(0); pos < length; pos += int64(sz) {
		n := int(min(int64(sz), length-pos))
		if _, err := fa.ReadAt(ba[:n], offA+pos); err != nil {
			return false, err
		}
		if _, err := fr.ReadAt(br[:n], offR+pos); err != nil {
			return false, err
		}
		if !bytes.Equal(ba[:n], br[:n]) {
			return false, nil
		}
	}
	return true, nil
}

func compare3DExperts(
	fa *os.File, a tensorMeta,
	fr *os.File, r tensorMeta,
	rowBytesA, rowBytesR int64,
	noSpectral bool,
	workers int,
	deltaBuf *[]float32,
	e LineageEntry,
) LineageEntry {
	nExperts := a.shape[0]
	eRows := a.shape[1]
	cols := a.shape[2]
	sliceElems := eRows * cols

	rawA := make([]byte, eRows*rowBytesA)
	rawR := make([]byte, eRows*rowBytesR)
	bufA := make([]float32, sliceElems)
	bufR := make([]float32, sliceElems)

	var normA2, normR2, dot, diff2, maxAbs float64
	nonFinite := false
	worstExpert := int64(-1)
	worstRelL2 := -1.0
	var worstDiff2 float64

	for ex := int64(0); ex < nExperts; ex++ {
		r0 := ex * eRows
		r1 := r0 + eRows
		if err := readRows(fa, a, r0, r1, cols, rowBytesA, rawA, bufA); err != nil {
			if errors.Is(err, io.EOF) {
				err = io.ErrUnexpectedEOF
			}
			e.Error = "reading artifact: " + err.Error()
			return e
		}
		if err := readRows(fr, r, r0, r1, cols, rowBytesR, rawR, bufR); err != nil {
			if errors.Is(err, io.EOF) {
				err = io.ErrUnexpectedEOF
			}
			e.Error = "reading reference: " + err.Error()
			return e
		}
		var sRef2, sDiff2 float64
		for i := 0; i < int(sliceElems); i++ {
			av, rv := float64(bufA[i]), float64(bufR[i])
			if math.IsNaN(av) || math.IsInf(av, 0) || math.IsNaN(rv) || math.IsInf(rv, 0) {
				nonFinite = true
				continue
			}
			d := av - rv
			normA2 += av * av
			normR2 += rv * rv
			dot += av * rv
			diff2 += d * d
			sRef2 += rv * rv
			sDiff2 += d * d
			if ad := math.Abs(d); ad > maxAbs {
				maxAbs = ad
			}
		}
		if sDiff2 > 0 && sRef2 > 0 {
			rel := math.Sqrt(sDiff2 / sRef2)
			if rel > worstRelL2 {
				worstRelL2 = rel
				worstExpert = ex
				worstDiff2 = sDiff2
			}
		}
	}

	e.NonFinite = nonFinite
	e.RefL2Norm = math.Sqrt(normR2)
	e.DiffL2Norm = math.Sqrt(diff2)
	e.MaxAbsDiff = maxAbs
	if normA2 > 0 && normR2 > 0 {
		e.Cosine = dot / math.Sqrt(normA2*normR2)
	}
	if normR2 > 0 {
		e.RelL2 = e.DiffL2Norm / e.RefL2Norm
	}
	if diff2 == 0 && !nonFinite {
		e.Exact = true
		if normA2 == 0 && normR2 == 0 {
			e.Cosine = 1
		}
		return e
	}
	if diff2 > 0 && normR2 > 0 {
		sqnr := 10.0 * math.Log10(normR2/diff2)
		e.SQNRdB = &sqnr
	}
	if !noSpectral && worstExpert >= 0 && !nonFinite && sliceElems <= maxSpectralDenseElems {
		r0 := worstExpert * eRows
		r1 := r0 + eRows
		if err := readRows(fa, a, r0, r1, cols, rowBytesA, rawA, bufA); err == nil {
			if err := readRows(fr, r, r0, r1, cols, rowBytesR, rawR, bufR); err == nil {
				if int64(cap(*deltaBuf)) < sliceElems {
					*deltaBuf = make([]float32, sliceElems)
				} else {
					*deltaBuf = (*deltaBuf)[:sliceElems]
				}
				dSlice := *deltaBuf
				for i := 0; i < int(sliceElems); i++ {
					dSlice[i] = bufA[i] - bufR[i]
				}
				e.Spectral = ComputeSpectralDense(dSlice, int(eRows), int(cols), math.Sqrt(worstDiff2), workers)
				e.SpectralSlice = fmt.Sprintf("expert[%d]", worstExpert)
			}
		}
	}
	return e
}
