package engine

import (
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/defilantech/socair/internal/checks"
	"github.com/defilantech/socair/internal/checks/chattemplate"
	"github.com/defilantech/socair/internal/checks/intake"
	"github.com/defilantech/socair/internal/checks/inventory"
	"github.com/defilantech/socair/internal/checks/pickle"
	"github.com/defilantech/socair/internal/checks/provenance"
	"github.com/defilantech/socair/internal/checks/pyjson"
	"github.com/defilantech/socair/internal/checks/remotecode"
	"github.com/defilantech/socair/internal/checks/structure"
	"github.com/defilantech/socair/internal/checks/tokenizer"
	"github.com/defilantech/socair/internal/diskfree"
	"github.com/defilantech/socair/internal/gguf"
	"github.com/defilantech/socair/internal/modeldir"
	"github.com/defilantech/socair/internal/openvino"
	"github.com/defilantech/socair/internal/report"
	"github.com/defilantech/socair/internal/safetensors"
	"github.com/defilantech/socair/internal/savedmodel"
	"github.com/defilantech/socair/internal/tensors"
	"github.com/defilantech/socair/internal/tier2"
)

// dirNeedsFullSnapshot names the directory scan classes whose checks read the
// whole directory themselves or need multiple large files at once, so they
// keep scanDirFull's full snapshot. It returns "" when the directory can be
// streamed.
func dirNeedsFullSnapshot(plan *modeldir.Plan, refs *references, t2 *tier2.Config) string {
	if t2 != nil {
		return "Tier 2 helper reads the directory"
	}
	if refs.tensorRef != nil && refs.tensorRef.modelPath != "" {
		return "tensor reference is a model path"
	}
	if len(refs.lineageFPs) > 0 {
		return "feed lineage fingerprints read every tensor"
	}
	for _, f := range plan.Files {
		weights := f.Role == modeldir.RoleWeights || f.Role == modeldir.RoleAdapter
		if weights && strings.ToLower(path.Ext(f.Path)) == ".onnx" {
			return "ONNX external data may reference another file"
		}
	}
	return ""
}

type indexShardCapture struct {
	tensors []string
	err     error
}

// fileOutcome is everything a directory scan's per-file checks produced while
// the file was at hand, so report assembly can run after streamed files are
// released.
type fileOutcome struct {
	structPart  *checks.Part
	picklePart  *checks.Part
	invPart     *checks.Part
	gguf        *ggufHeader
	archiveRead *checks.ArchiveRead
	unparsed    []string
	tensorFP    *tensors.FileFingerprints
	intakeID    *intake.File
	listing     *inventory.RepoEntry
}

type adapterHeaderCapture struct {
	m   *safetensors.Manifest
	err error
}

type dirCap struct {
	streaming     bool
	preview       bool
	wantIndex     bool
	wantAdapter   bool
	indexNeeded   map[string]bool
	captureTensor bool
	captureIntake bool
	licenseHeads  map[string]ggufHeader
	indexHeads    map[string]indexShardCapture
	adapterHeads  map[string]adapterHeaderCapture
	xmlResults    map[string]checks.Result
	outcomes      map[string]*fileOutcome
	listing       map[string]inventory.RepoEntry
}

// streamRetains decides whether a file stays in the private root for the whole
// scan: every non-weight file, top-level license files, and any file
// SOCAIR_OMS_SIGNATURE names inside the directory.
func streamRetains(dir string, f modeldir.File) bool {
	if !strings.Contains(f.Path, "/") {
		n := strings.ToLower(f.Path)
		if strings.HasPrefix(n, "license") || strings.HasPrefix(n, "licence") {
			return true
		}
	}
	if p := strings.TrimSpace(os.Getenv("SOCAIR_OMS_SIGNATURE")); p != "" {
		if rel := relInside(dir, p); rel != "" && rel == f.Path {
			return true
		}
	}
	for _, n := range dirSignatureNames {
		if f.Path == n {
			return true
		}
	}
	if f.Role == modeldir.RoleWeights {
		return false
	}
	if f.Role == modeldir.RoleAdapter && modeldir.HasWeightExt(f.Path) {
		return false
	}
	return true
}

// indexShardRefs returns the slash paths relative to root that the shard
// index at indexPath names in its weight_map and that stay inside its
// directory, as ValidateIndex resolves them.
func indexShardRefs(indexPath, indexRel string) []string {
	fi, err := os.Stat(indexPath)
	if err != nil || fi.Size() > 64<<20 {
		return nil
	}
	raw, err := os.ReadFile(indexPath)
	if err != nil {
		return nil
	}
	var idx struct {
		WeightMap map[string]string `json:"weight_map"`
	}
	if err := pyjson.Unmarshal(raw, &idx); err != nil || len(idx.WeightMap) == 0 {
		return nil
	}
	dir := path.Dir(indexRel)
	seen := map[string]bool{}
	var out []string
	for _, shard := range idx.WeightMap {
		clean := path.Clean(shard)
		if shard == "" || path.IsAbs(shard) || clean == ".." || strings.HasPrefix(clean, "../") || strings.Contains(shard, "\\") {
			continue
		}
		rel := path.Join(dir, clean)
		if !seen[rel] {
			seen[rel] = true
			out = append(out, rel)
		}
	}
	return out
}

func (c *dirCap) captureBefore(f modeldir.File, at func(modeldir.File) string, out *fileOutcome) {
	if !c.streaming {
		return
	}
	if c.captureTensor {
		fp := tensors.FingerprintDirFile(at(f), f.Path)
		out.tensorFP = &fp
	}
	if c.captureIntake {
		id := intake.Identify(at(f))
		out.intakeID = &id
	}
	if c.wantIndex && c.indexNeeded[f.Path] {
		m, err := safetensors.ReadHeader(at(f))
		cap := indexShardCapture{err: err}
		if err == nil {
			cap.tensors = append([]string(nil), m.Tensors...)
		}
		c.indexHeads[f.Path] = cap
	}
	if c.wantAdapter && strings.ToLower(path.Ext(f.Path)) == ".safetensors" {
		m, err := safetensors.ReadHeader(at(f))
		c.adapterHeads[f.Path] = adapterHeaderCapture{m: m, err: err}
	}
	if f.Role == modeldir.RoleWeights && strings.ToLower(path.Ext(f.Path)) == ".gguf" {
		m, err := gguf.ReadHeader(at(f))
		c.licenseHeads[f.Path] = ggufHeader{path: f.Path, m: m, err: err}
	}
	e := inventory.ListFile(at(f), f.Path)
	out.listing = &e
	c.listing[f.Path] = e
}

func (c *dirCap) markInventory(f modeldir.File, at func(modeldir.File) string, out *fileOutcome) {
	res := inventory.Inspect(at(f), inventory.Options{ArtifactOnly: true, ScanWeights: !c.preview})
	out.invPart = &checks.Part{File: f.Path, Result: res}
}

func (c *dirCap) inspectPickle(f modeldir.File, at func(modeldir.File) string) (checks.Result, *checks.ArchiveRead) {
	if c.preview {
		return headersOnly(pickle.CheckName, pickle.LooksFor, "the Pickle opcode scan reads the whole file"), nil
	}
	return pickle.InspectArchive(at(f), pickle.Options{})
}

func (c *dirCap) xmlValidation(f modeldir.File, root string) checks.Result {
	if c.streaming {
		if res, ok := c.xmlResults[f.Path]; ok {
			return res
		}
	}
	return structure.ValidateOpenVINO(root, f.Path)
}

// processFile runs every per-file I/O check on f while its private copy (or
// retained root file) is at hand, and records the parts and data report
// assembly needs.
func (c *dirCap) processFile(f modeldir.File, root string, at func(modeldir.File) string, irXML, irBin map[string]bool) *fileOutcome {
	out := &fileOutcome{}
	c.captureBefore(f, at, out)

	ext := strings.ToLower(path.Ext(f.Path))
	weights := f.Role == modeldir.RoleWeights || f.Role == modeldir.RoleAdapter
	disguisedContainer := false
	if ext == ".safetensors" && !safetensors.IsSafetensors(at(f)) {
		disguisedContainer = true
	} else if ext == ".gguf" {
		if ok, err := gguf.IsGGUF(at(f)); err == nil && !ok {
			disguisedContainer = true
		}
	}
	if !weights || (!pickleExt[ext] && ext != ".safetensors" && ext != ".gguf") || disguisedContainer {
		kind := pickle.Sniff(at(f))
		if kind == "" && disguisedContainer && pickle.Holds(at(f)) {
			kind = "pickle or archive payload"
		}
		if kind != "" {
			r, a := c.inspectPickle(f, at)
			out.archiveRead = a
			if disguisedContainer {
				r.Notes = fmt.Sprintf("disguised under %s extension: found by its bytes, a %s, not a %s file; %s",
					ext, kind, strings.TrimPrefix(ext, "."), r.Notes)
				out.structPart = &checks.Part{File: f.Path, Result: checks.Result{
					Status: checks.NotTested,
					Notes:  fmt.Sprintf("file has %s extension, but its bytes are a %s (inspected by Pickle opcode scan)", ext, kind),
				}}
			} else {
				r.Notes = "found by its bytes, a " + kind + ", not its name; " + r.Notes
			}
			out.picklePart = &checks.Part{File: f.Path, Result: r}
			return out
		}
	}
	if irXML[f.Path] {
		out.structPart = &checks.Part{File: f.Path, Result: c.xmlValidation(f, root)}
		c.markInventory(f, at, out)
		return out
	}
	if irBin[f.Path] {
		return out
	}
	if !weights {
		return out
	}
	switch {
	case ext == ".safetensors" || ext == ".gguf":
		out.structPart = &checks.Part{File: f.Path, Result: structure.Validate(at(f))}
		c.markInventory(f, at, out)
		if ext == ".gguf" {
			var h ggufHeader
			if cached, ok := c.licenseHeads[f.Path]; ok {
				h = cached
			} else {
				m, err := gguf.ReadHeader(at(f))
				h = ggufHeader{path: f.Path, m: m, err: err}
			}
			h.path = f.Path
			out.gguf = &h
			out.unparsed = append(out.unparsed, f.Path+": GGUF quant check runs when the file is scanned on its own")
		}
	case c.preview && (ext == ".onnx" || kerasExt[ext]):
		out.structPart = &checks.Part{File: f.Path, Result: headersOnly("", "", "an "+strings.TrimPrefix(ext, ".")+" file is read whole")}
	case ext == ".onnx":
		out.structPart = &checks.Part{File: f.Path, Result: structure.ValidateONNX(root, f.Path)}
		c.markInventory(f, at, out)
	case kerasExt[ext] && isKeras(at(f)):
		res, a := structure.ValidateKeras(root, f.Path)
		out.archiveRead = a
		out.structPart = &checks.Part{File: f.Path, Result: res}
		c.markInventory(f, at, out)
	case ext == ".pb" && savedmodel.Sniff(at(f)):
		if c.preview {
			out.structPart = &checks.Part{File: f.Path, Result: headersOnly("", "", "a TensorFlow SavedModel is read whole")}
		} else {
			out.structPart = &checks.Part{File: f.Path, Result: structure.ValidateSavedModel(at(f))}
		}
	case pickleExt[ext]:
		r, a := c.inspectPickle(f, at)
		out.archiveRead = a
		out.picklePart = &checks.Part{File: f.Path, Result: r}
	case f.Role == modeldir.RoleAdapter:
		// adapter_config.json and friends: config, not weights.
	default:
		out.unparsed = append(out.unparsed, f.Path+": "+ext+" weights are not a format this scanner parses")
		out.structPart = &checks.Part{File: f.Path, Result: checks.Result{Status: checks.NotTested,
			Notes: ext + " is not a container this scanner parses"}}
	}
	return out
}

func copyStreamed(c *modeldir.Copier, f modeldir.File) (string, int64, error) {
	if beforeFileCopy != nil {
		beforeFileCopy(f.Path)
	}
	return c.Copy(f)
}

// scanDirStreaming scans dir holding its non-weight, license, and signature
// files plus one other weight file copy at a time. A verified OMS signature
// covering shard ranges copies the remaining files into the same private root
// and runs the full-snapshot report path, passing the signature decision
// through so verification runs once.
func scanDirStreaming(dir string, start time.Time, refs *references, in Inputs, t2 *tier2.Config, plan *modeldir.Plan) (*report.Document, error) {
	tmpRoot := strings.TrimSpace(os.Getenv("SOCAIR_SCAN_TMP"))
	retains := map[string]bool{}
	var retainedTotal, maxShard, total int64
	for _, f := range plan.Files {
		total += f.Size
		r := streamRetains(dir, f)
		retains[f.Path] = r
		if r {
			retainedTotal += f.Size
		} else if f.Size > maxShard {
			maxShard = f.Size
		}
	}
	peak := retainedTotal + maxShard
	room := tmpRoot
	if room == "" {
		room = os.TempDir()
	}
	totalRefusal := diskfree.Need(room, total)
	var pre *signaturePreflight
	preDone := false
	if totalRefusal != nil {
		if beforeSignaturePreflight != nil {
			beforeSignaturePreflight(dir)
		}
		preCopier, perr := modeldir.NewCopier(dir, "", plan)
		if perr != nil {
			return nil, fmt.Errorf("snapshot %s: %w", dir, totalRefusal)
		}
		pf, perr := preflightSignature(dir, plan.Files, preCopier, start)
		if perr != nil {
			return nil, fmt.Errorf("snapshot %s: %w", dir, totalRefusal)
		}
		if pf.decisionErr != nil || pf.revalErr != nil {
			return nil, fmt.Errorf("snapshot %s: %w", dir, totalRefusal)
		}
		if !pf.changed && pf.dec != nil && pf.dec.sig == nil && pf.dec.o.Manifest != nil && pf.dec.o.Manifest.Method == "shards" {
			return nil, fmt.Errorf("snapshot %s: %w", dir, totalRefusal)
		}
		pre, preDone = pf, true
	}
	root, cleanup, err := modeldir.CreateSnapshot(tmpRoot, peak)
	if err != nil {
		var short *diskfree.ShortError
		if errors.As(err, &short) {
			err = fmt.Errorf("snapshot %s: %w", dir, err)
		}
		return nil, err
	}
	defer cleanup()

	copier, err := modeldir.NewCopier(dir, root, plan)
	if err != nil {
		return nil, fmt.Errorf("snapshot %s: %w", dir, err)
	}
	// Validate every planned source in walk order before copying anything, so a
	// file that became unreadable or escaped after planning fails with the copy
	// error order Snapshot would give.
	for _, pf := range plan.Order {
		if err := copier.Check(pf); err != nil {
			return nil, fmt.Errorf("snapshot %s (set SOCAIR_SCAN_TMP to a volume with room): %w", pf.Path, err)
		}
	}
	byPath := map[string]modeldir.File{}
	for _, pf := range plan.Order {
		if !retains[pf.Path] {
			continue
		}
		sha, size, err := copyStreamed(copier, pf)
		if err != nil {
			return nil, fmt.Errorf("snapshot %s (set SOCAIR_SCAN_TMP to a volume with room): %w", pf.Path, err)
		}
		f := pf
		f.SHA256, f.Size = sha, size
		byPath[f.Path] = f
	}

	indexNeeded := map[string]bool{}
	wantIndex := false
	for _, pf := range plan.Files {
		if !strings.HasSuffix(pf.Path, ".safetensors.index.json") {
			continue
		}
		wantIndex = true
		if _, ok := byPath[pf.Path]; !ok {
			continue
		}
		for _, rel := range indexShardRefs(filepath.Join(root, filepath.FromSlash(pf.Path)), pf.Path) {
			indexNeeded[rel] = true
		}
	}

	// Verify a directory signature before streaming shards: a verified
	// shards-method manifest hashes ranges of every file, so it keeps the full
	// snapshot path. No file comparison runs yet, and its decision is passed
	// through fallback so verification runs once.
	lookupFiles := append([]modeldir.File(nil), plan.Files...)
	var sigDec *dirSignatureDecision
	var sigErr error
	reusePreflight := false
	if preDone && pre != nil && !pre.changed && pre.decisionErr == nil && pre.revalErr == nil {
		switch {
		case pre.noCandidate:
			reusePreflight = true
		case len(pre.planHashes) > 0:
			reusePreflight = true
			for rel, hash := range pre.planHashes {
				f, ok := byPath[rel]
				if !ok || f.SHA256 != hash {
					reusePreflight = false
					break
				}
			}
		case pre.externalPath != "":
			changed, err := revalidateExternalFile(pre.externalPath, pre.externalSHA)
			reusePreflight = err == nil && !changed
		}
	}
	if reusePreflight {
		sigDec = pre.dec
	} else {
		sigDec, sigErr = dirSignatureDecisionAt(dir, root, lookupFiles, start)
	}
	if sigErr != nil {
		if totalRefusal != nil {
			return nil, fmt.Errorf("snapshot %s: %w", dir, totalRefusal)
		}
		for _, pf := range plan.Order {
			if retains[pf.Path] {
				continue
			}
			if _, _, err := copyStreamed(copier, pf); err != nil {
				return nil, fmt.Errorf("snapshot %s (set SOCAIR_SCAN_TMP to a volume with room): %w", pf.Path, err)
			}
			if err := modeldir.RemoveFile(root, pf.Path); err != nil {
				return nil, fmt.Errorf("release snapshot %s (set SOCAIR_SCAN_TMP to a volume with room): %w", pf.Path, err)
			}
		}
		return nil, sigErr
	}
	if sigDec != nil && sigDec.sig == nil && sigDec.o.Manifest != nil && sigDec.o.Manifest.Method == "shards" {
		if totalRefusal != nil {
			return nil, fmt.Errorf("snapshot %s: %w", dir, totalRefusal)
		}
		for _, pf := range plan.Order {
			if retains[pf.Path] {
				continue
			}
			sha, size, err := copyStreamed(copier, pf)
			if err != nil {
				return nil, fmt.Errorf("snapshot %s (set SOCAIR_SCAN_TMP to a volume with room): %w", pf.Path, err)
			}
			f := pf
			f.SHA256, f.Size = sha, size
			byPath[f.Path] = f
		}
		files := make([]modeldir.File, 0, len(plan.Files))
		for _, pf := range plan.Files {
			f, ok := byPath[pf.Path]
			if !ok {
				return nil, fmt.Errorf("snapshot %s: file was not copied", pf.Path)
			}
			files = append(files, f)
		}
		return scanDirSnapshot(dir, start, refs, in, t2, root, files, plan.Excluded, false, sigDec)
	}

	xmls := map[string]bool{}
	xmlByBin := map[string][]string{}
	for _, f := range plan.Files {
		if strings.ToLower(path.Ext(f.Path)) != ".xml" {
			continue
		}
		if _, ok := byPath[f.Path]; !ok {
			continue
		}
		if openvino.Sniff(filepath.Join(root, filepath.FromSlash(f.Path))) {
			xmls[f.Path] = true
			bin := openvino.WeightsPath(f.Path)
			xmlByBin[bin] = append(xmlByBin[bin], f.Path)
		}
	}

	wantAdapter := false
	for _, pf := range plan.Files {
		if pf.Path == "adapter_config.json" {
			wantAdapter = true
			break
		}
	}
	c := &dirCap{
		streaming:     true,
		preview:       false,
		wantIndex:     wantIndex,
		wantAdapter:   wantAdapter,
		indexNeeded:   indexNeeded,
		captureTensor: refs.tensorRef != nil && refs.tensorRef.modelPath == "",
		captureIntake: refs.intake != nil,
		licenseHeads:  map[string]ggufHeader{},
		indexHeads:    map[string]indexShardCapture{},
		adapterHeads:  map[string]adapterHeaderCapture{},
		xmlResults:    map[string]checks.Result{},
		outcomes:      map[string]*fileOutcome{},
		listing:       map[string]inventory.RepoEntry{},
	}
	irBin := map[string]bool{}
	at := func(f modeldir.File) string { return filepath.Join(root, filepath.FromSlash(f.Path)) }

	for _, f := range plan.Files {
		if !retains[f.Path] {
			continue
		}
		if _, ok := byPath[f.Path]; !ok {
			continue
		}
		if len(xmlByBin[f.Path]) > 0 && !pickle.Holds(at(f)) {
			irBin[f.Path] = true
		}
	}

	for _, pf := range plan.Order {
		if retains[pf.Path] {
			continue
		}
		sha, size, err := copyStreamed(copier, pf)
		if err != nil {
			return nil, fmt.Errorf("snapshot %s (set SOCAIR_SCAN_TMP to a volume with room): %w", pf.Path, err)
		}
		f := pf
		f.SHA256, f.Size = sha, size
		byPath[f.Path] = f
		if afterShardCopy != nil {
			afterShardCopy(f.Path)
		}
		if xmlsForBin, ok := xmlByBin[f.Path]; ok {
			for _, xml := range xmlsForBin {
				c.xmlResults[xml] = structure.ValidateOpenVINO(root, xml)
			}
			if !pickle.Holds(at(f)) {
				irBin[f.Path] = true
			}
		}
		c.outcomes[f.Path] = c.processFile(f, root, at, xmls, irBin)
		if err := modeldir.RemoveFile(root, f.Path); err != nil {
			return nil, fmt.Errorf("release snapshot %s (set SOCAIR_SCAN_TMP to a volume with room): %w", f.Path, err)
		}
	}

	files := make([]modeldir.File, 0, len(plan.Files))
	for _, pf := range plan.Files {
		f, ok := byPath[pf.Path]
		if !ok {
			return nil, fmt.Errorf("snapshot %s: file was not copied", pf.Path)
		}
		files = append(files, f)
	}
	if afterSnapshot != nil {
		afterSnapshot(dir)
	}
	for _, f := range files {
		if _, ok := c.outcomes[f.Path]; ok {
			continue
		}
		c.outcomes[f.Path] = c.processFile(f, root, at, xmls, irBin)
	}

	id := report.Identity{
		FileName: filepath.Base(filepath.Clean(dir)),
		SHA256:   modeldir.Digest(files),
		Format:   "model directory",
	}
	for _, f := range files {
		id.SizeBytes += f.Size
		id.Files = append(id.Files, report.ArtifactFile{Path: f.Path, SHA256: f.SHA256, SizeBytes: f.Size, Role: f.Role})
	}
	cfg := readConfig(root, files)
	id.Name, id.Architecture = displayName(dir, cfg.name), cfg.architecture
	var unparsed []string
	for _, e := range plan.Excluded {
		unparsed = append(unparsed, e.Path+": excluded ("+e.Reason+")")
	}
	adapterBase := ""
	adapterCfgPath := ""
	if f, ok := find(files, "adapter_config.json"); ok {
		adapterCfgPath = f.Path
		adapterBase = readAdapterBase(at(f))
		id.Name = "adapter " + id.Name
		base := adapterBase
		if base == "" {
			base = "the base model (adapter_config.json does not name one)"
		}
		unparsed = append(unparsed, "base model "+base+": an adapter runs only on its base, which is a separate artifact and needs its own attestation")
	}

	tok := tokenizer.InspectDir(root, files)
	id.TokenizerSHA256 = tok.Hash

	var sig *provenance.Signature
	if sigDec != nil {
		if sigDec.sig != nil {
			sig = sigDec.sig
		} else {
			sig = sigDec.finish(root, files)
		}
	}
	d, provOpts, expires, err := begin(start, id, dir, sig, in)
	if err != nil {
		return nil, err
	}
	provOpts.Root, provOpts.Files = root, files
	d.Scope.ReferenceData = refs.scope()
	ident := dirLicense(root, files, func(f modeldir.File) (*gguf.Manifest, error) {
		if h, ok := c.licenseHeads[f.Path]; ok {
			return h.m, h.err
		}
		return gguf.ReadHeader(at(f))
	})
	d.Artifact.License, d.Artifact.BaseModels = licenseIdentity(ident)
	tokRow := tok.Result
	tokRow.Notes += refs.tokenizerNote(tok.Hash)
	tokRow = refs.compareTokenizer(tokRow, tok.Tokens, tok.HFSpecial())
	d.Verification.RerunInstructions = "socair scan <directory>"

	var structParts, invParts, pickleParts []checks.Part
	read := map[string]checks.ArchiveRead{}
	var ggufHeads []ggufHeader
	for _, f := range files {
		o := c.outcomes[f.Path]
		if o == nil {
			continue
		}
		if o.structPart != nil {
			structParts = append(structParts, *o.structPart)
		}
		if o.picklePart != nil {
			pickleParts = append(pickleParts, *o.picklePart)
		}
		if o.invPart != nil {
			invParts = append(invParts, *o.invPart)
		}
		if o.gguf != nil {
			ggufHeads = append(ggufHeads, *o.gguf)
		}
		if o.archiveRead != nil {
			read[f.Path] = *o.archiveRead
		}
		unparsed = append(unparsed, o.unparsed...)
	}
	for _, f := range files {
		if strings.HasSuffix(f.Path, ".safetensors.index.json") {
			indexRel := f.Path
			structParts = append(structParts, checks.Part{File: indexRel, Result: structure.ValidateIndexWith(root, indexRel, func(shardRel string) ([]string, error) {
				if cap, ok := c.indexHeads[shardRel]; ok {
					return cap.tensors, cap.err
				}
				m, err := safetensors.ReadHeader(filepath.Join(root, filepath.FromSlash(shardRel)))
				if err != nil {
					return nil, err
				}
				return append([]string(nil), m.Tensors...), nil
			})})
		}
	}
	if adapterCfgPath != "" {
		var stPaths []string
		for _, f := range files {
			if strings.ToLower(path.Ext(f.Path)) == ".safetensors" {
				stPaths = append(stPaths, f.Path)
			}
		}
		structParts = append(structParts, checks.Part{File: adapterCfgPath, Result: structure.ValidateAdapterWith(root, adapterCfgPath, stPaths, func(rel string) (*safetensors.Manifest, error) {
			if cap, ok := c.adapterHeads[rel]; ok {
				return cap.m, cap.err
			}
			return safetensors.ReadHeader(filepath.Join(root, filepath.FromSlash(rel)))
		})})
	}
	for _, f := range files {
		if v, ok := kerasObject(root, f); ok {
			structParts = append(structParts, checks.Part{File: f.Path, Result: structure.KerasConfig(f.Path, v)})
		}
	}
	structRow := checks.Merge("Format and structure", "Malformed container structure, unexpected tensors", structParts)
	if len(structParts) == 0 {
		structRow.Notes = "the directory holds no weight file (an incomplete download, or config only)"
		if len(pickleParts) > 0 {
			structRow.Notes = "weights are pickle checkpoints; their structure is read by the pickle row"
		}
	}
	for _, e := range plan.Excluded {
		if e.Escape {
			invParts = append(invParts, checks.Part{
				File: e.Path,
				Result: checks.Result{
					Status: checks.Fail,
					Notes:  e.Reason,
					Findings: []checks.Finding{{
						Pattern: "symlink-escape",
						Span:    e.Path,
						Detail:  e.Reason,
					}},
				},
			})
		}
	}
	entries := make([]inventory.RepoEntry, 0, len(files))
	for _, pf := range plan.Order {
		if e, ok := c.listing[pf.Path]; ok {
			entries = append(entries, e)
		}
	}
	listing := inventory.InspectRepoEntries(root, entries, read)
	invRow := checks.Merge("File inventory and payloads", "Hidden files, embedded payloads, unexpected executables",
		append([]checks.Part{{File: "directory listing", Result: listing}}, invParts...))
	if len(invParts) == 0 {
		invRow = listing
	}
	if len(pickleParts) == 0 {
		if invRow.Notes != "" {
			invRow.Notes += "; "
		}
		invRow.Notes += "no pickle file: none is named as one or begins as one (a protocol 2 to 5 stream, or a zip holding a pickle), so no Pickle opcode scan row"
		if len(irBin) > 0 {
			invRow.Notes += " (an OpenVINO IR's .bin whose bytes hold no pickle of any protocol and no archive is its tensor data, read through its .xml, not a pickle by its name)"
		}
	}

	var notRun []report.NotRunCheck
	results := []checks.Result{
		structRow,
		invRow,
		provenance.Inspect(provOpts),
	}
	if refs.knownBadSupplied() {
		results = append(results, denylistRow(files, id.SHA256, refs))
	} else {
		notRun = append(notRun, knownBadNotRun)
	}

	templates, nonString, unreadTemplates := modeldir.ChatTemplates(root, files)
	ggufParts, ggufNote := ggufTemplateParts(ggufHeads, refs)
	var triggers []tier2.Trigger
	hfTemplates := len(templates) > 0 || len(nonString) > 0 || len(unreadTemplates) > 0
	switch {
	case !hfTemplates && len(ggufParts) == 0:
		where := "none in tokenizer_config.json, chat_template.json, or a .jinja file"
		if len(ggufHeads) > 0 {
			where += ", and none in a GGUF file's metadata"
		}
		notRun = append(notRun, noChatTemplate(where))
	case !hfTemplates:
		row := checks.Merge(ggufParts[0].Result.Name, ggufParts[0].Result.LooksFor, ggufParts)
		row.Notes = joinNote(row.Notes, ggufNote)
		results = append(results, row)
	default:
		opts := refs.templateOptions(chattemplate.TokensFromHF(tok.Special, tok.AddedTexts()))
		tmplRow := chattemplate.InspectAllWith(templates, nonString, opts)
		triggers = templateTriggers(t2, templates, opts)
		if len(templates) == 0 && len(nonString) == 0 {
			tmplRow.Notes = "no chat template that could be read"
		}
		if len(unreadTemplates) > 0 && tmplRow.Status == checks.Pass {
			tmplRow.Status = checks.NotTested
		}
		if len(unreadTemplates) > 0 {
			tmplRow.Notes += "; could not read: " + strings.Join(unreadTemplates, "; ")
		}
		if len(ggufParts) > 0 {
			tmplRow = checks.Merge(tmplRow.Name, tmplRow.LooksFor,
				append([]checks.Part{{File: "Hugging Face configs", Result: tmplRow}}, ggufParts...))
			tmplRow.Notes = joinNote(tmplRow.Notes, ggufNote)
		}
		results = append(results, tmplRow)
	}
	triggers = append(triggers, tokenizerTriggers(t2, tokRow, templates, refs.templateOptions(chattemplate.TokensFromHF(tok.Special, tok.AddedTexts())), len(triggers))...)
	if tokRow.Status == checks.NotTested && tokRow.Notes == "no tokenizer file in the directory" && len(ggufHeads) > 0 {
		if gTokParts, gTokNote := ggufTokenizerParts(ggufHeads, refs); len(gTokParts) > 0 {
			tokRow = checks.Merge(tokRow.Name, tokRow.LooksFor, gTokParts)
			tokRow.Notes = joinNote(tokRow.Notes, gTokNote)
		}
	}
	results = append(results, tokRow, remotecode.Inspect(root, files))
	if len(pickleParts) > 0 {
		results = append(results, checks.Merge(pickleParts[0].Result.Name, pickleParts[0].Result.LooksFor, pickleParts))
	}
	if row, ok := refs.licenseRow(ident, "A model directory states its license in the model card's front matter (README.md), a LICENSE file, or a GGUF's general.license; this one has none that names a license."); ok {
		results = append(results, row)
	}
	if row, ok := refs.intakeRow(d, func() intake.Facts {
		ids := map[string]intake.File{}
		for rel, o := range c.outcomes {
			if o.intakeID != nil {
				ids[rel] = *o.intakeID
			}
		}
		facts := intakeFacts(intake.DirFilesFrom(files, ids), provOpts, sig, true)
		facts.IsAdapter = adapterCfgPath != ""
		facts.AdapterBase = adapterBase
		return facts
	}); ok {
		results = append(results, row)
	}
	if row, ok := refs.tensorRow(root, !c.preview, boundClaim(provOpts), func() (*tensors.Manifest, error) {
		b := tensors.NewDirBuilder(filepath.Base(root), id.SHA256)
		for _, f := range files {
			o := c.outcomes[f.Path]
			if o == nil || o.tensorFP == nil {
				continue
			}
			if err := b.Add(f.Path, *o.tensorFP); err != nil {
				return nil, err
			}
		}
		return b.Manifest(), nil
	}); ok {
		results = append(results, row)
	}
	if row, ok := refs.lineageRow(root, !c.preview, ident.BaseModels); ok {
		results = append(results, row)
	}
	d.OutOfScope.NotRun = append(d.OutOfScope.NotRun, notRun...)
	measureTier2(d, t2, root, triggers)
	d = finish(d, results, unparsed, expires)
	nameSnapshot(d, root, false)
	return d, nil
}
