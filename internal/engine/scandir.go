package engine

import (
	"errors"
	"fmt"
	"github.com/defilantech/socair/internal/checks/pyjson"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/defilantech/socair/internal/checks"
	"github.com/defilantech/socair/internal/checks/chattemplate"
	"github.com/defilantech/socair/internal/checks/intake"
	"github.com/defilantech/socair/internal/checks/inventory"
	"github.com/defilantech/socair/internal/checks/pickle"
	"github.com/defilantech/socair/internal/checks/provenance"
	"github.com/defilantech/socair/internal/checks/remotecode"
	"github.com/defilantech/socair/internal/checks/structure"
	"github.com/defilantech/socair/internal/checks/tokenizer"
	"github.com/defilantech/socair/internal/diskfree"
	"github.com/defilantech/socair/internal/gguf"
	"github.com/defilantech/socair/internal/keras"
	"github.com/defilantech/socair/internal/modeldir"
	"github.com/defilantech/socair/internal/openvino"
	"github.com/defilantech/socair/internal/report"
	"github.com/defilantech/socair/internal/safetensors"
	"github.com/defilantech/socair/internal/savedmodel"
	"github.com/defilantech/socair/internal/tensors"
	"github.com/defilantech/socair/internal/tier2"
)

// pickleExt are weight files that are pickle streams, zip/tar containers of
// them, or NumPy arrays, whose object data is a pickle; the pickle check reads
// them all.
var pickleExt = map[string]bool{".bin": true, ".pt": true, ".pth": true, ".ckpt": true, ".pkl": true, ".pickle": true, ".joblib": true,
	".npy": true, ".npz": true}

// scanDir scans a model directory as one artifact (see internal/modeldir).
// Every file is snapshotted and hashed; the subject is the manifest digest.
// Each per-file check runs on every file it applies to and reports one merged
// row, so one bad shard withholds the whole directory.
//
// With stated hashes it is a preview instead (PreviewDir), and only then:
// every scan passes nil. The files are read in place, as far as each check
// reads them, and never hashed, and a check that would read a whole file
// (the pickle scan, ONNX and Keras) is NOT_TESTED, named as the preview's.
//
// A full scan streams weight files through the private root one at a time
// (scanDirStreaming); classes that read the whole directory themselves keep
// the full copy path (scanDirFull).
func scanDir(dir string, start time.Time, refs *references, in Inputs, t2 *tier2.Config, stated map[string]string) (*report.Document, error) {
	if stated != nil {
		return scanDirFull(dir, start, refs, in, t2, stated)
	}
	plan, err := modeldir.PlanDir(dir)
	if err != nil {
		return nil, err
	}
	if dirNeedsFullSnapshot(plan, refs, t2) != "" {
		return scanDirFull(dir, start, refs, in, t2, stated)
	}
	d, err := scanDirStreaming(dir, start, refs, in, t2, plan)
	return d, shortErr(err)
}

// scanDirFull is the full-snapshot directory scan path, also the oracle the
// streaming path is held to. It copies every file into its private root.
func scanDirFull(dir string, start time.Time, refs *references, in Inputs, t2 *tier2.Config, stated map[string]string) (*report.Document, error) {
	preview := stated != nil
	root, files, excluded, cleanup, err := snapshotOrList(dir, stated)
	if err != nil {
		return nil, shortErr(err)
	}
	defer cleanup()
	return scanDirSnapshot(dir, start, refs, in, t2, root, files, excluded, preview, nil)
}

// shortErr adds the SOCAIR_SCAN_TMP hint to a disk-space refusal.
func shortErr(err error) error {
	var short *diskfree.ShortError
	if errors.As(err, &short) {
		return fmt.Errorf("%w (set SOCAIR_SCAN_TMP to a volume with room)", err)
	}
	return err
}

// scanDirSnapshot runs the directory checks on a private root that holds the
// files' immutable copies. sigDec carries a signature decision already made
// from a streaming attempt that fell back to the full copy.
func scanDirSnapshot(dir string, start time.Time, refs *references, in Inputs, t2 *tier2.Config, root string, files []modeldir.File, excluded []modeldir.Excluded, preview bool, sigDec *dirSignatureDecision) (*report.Document, error) {
	if afterSnapshot != nil && !preview {
		afterSnapshot(dir)
	}
	at := func(f modeldir.File) string { return filepath.Join(root, filepath.FromSlash(f.Path)) }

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
	for _, e := range excluded {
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
	} else {
		var serr error
		if sig, serr = dirSignature(dir, root, files, start); serr != nil {
			return nil, serr
		}
	}
	d, provOpts, expires, err := begin(start, id, dir, sig, in)
	if err != nil {
		return nil, err
	}
	// The uploader's checksum lists are among the files, so the provenance
	// row reads them, and the files they list, from the snapshot.
	provOpts.Root, provOpts.Files = root, files
	d.Scope.ReferenceData = refs.scope()
	ident := dirLicense(root, files, func(f modeldir.File) (*gguf.Manifest, error) { return gguf.ReadHeader(at(f)) })
	d.Artifact.License, d.Artifact.BaseModels = licenseIdentity(ident)
	tokRow := tok.Result
	tokRow.Notes += refs.tokenizerNote(tok.Hash)
	tokRow = refs.compareTokenizer(tokRow, tok.Tokens, tok.HFSpecial())
	d.Verification.RerunInstructions = "socair scan <directory>"

	// Per-file rows. A file is a pickle by its extension or by its bytes: a
	// pickle under any other name (notes.txt, a torch zip named weights.dat)
	// is found by content, so no name keeps it from the pickle check.
	var structParts, invParts, pickleParts []checks.Part
	// read holds the torch zips the pickle check PASSed, with what it read of
	// each, entry by entry. The inventory lists the same snapshot, so it
	// counts such an archive as read instead of re-reading it.
	read := map[string]checks.ArchiveRead{}
	inspectPickle := func(f modeldir.File) checks.Result {
		if preview {
			return headersOnly(pickle.CheckName, pickle.LooksFor, "the Pickle opcode scan reads the whole file")
		}
		r, a := pickle.InspectArchive(at(f), pickle.Options{})
		if a != nil {
			read[f.Path] = *a
		}
		return r
	}
	var invFiles []modeldir.File
	var ggufHeads []ggufHeader
	irXML, irBin := openvinoIRs(files, at)
	for _, f := range files {
		ext := strings.ToLower(path.Ext(f.Path))
		weights := f.Role == modeldir.RoleWeights || f.Role == modeldir.RoleAdapter
		// A file named .safetensors or .gguf whose bytes do not match that
		// container is checked for a disguised pickle payload (e.g., TOCTOU
		// swap-pkl), including protocol 0/1 text pickles via pickle.Holds.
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
				r := inspectPickle(f)
				if disguisedContainer {
					r.Notes = fmt.Sprintf("disguised under %s extension: found by its bytes, a %s, not a %s file; %s",
						ext, kind, strings.TrimPrefix(ext, "."), r.Notes)
					structParts = append(structParts, checks.Part{File: f.Path, Result: checks.Result{
						Status: checks.NotTested,
						Notes:  fmt.Sprintf("file has %s extension, but its bytes are a %s (inspected by Pickle opcode scan)", ext, kind),
					}})
				} else {
					r.Notes = "found by its bytes, a " + kind + ", not its name; " + r.Notes
				}
				pickleParts = append(pickleParts, checks.Part{File: f.Path, Result: r})
				continue
			}
		}
		if irXML[f.Path] {
			// Its .bin is located and sized in the snapshot, beside it.
			structParts = append(structParts, checks.Part{File: f.Path, Result: structure.ValidateOpenVINO(root, f.Path)})
			invFiles = append(invFiles, f)
			continue
		}
		if irBin[f.Path] {
			// Raw tensor data, read through its .xml: its bytes hold
			// nothing the pickle check reads (pickle.Holds).
			continue
		}
		if !weights {
			continue
		}
		switch {
		case ext == ".safetensors" || ext == ".gguf":
			structParts = append(structParts, checks.Part{File: f.Path, Result: structure.Validate(at(f))})
			invFiles = append(invFiles, f)
			if ext == ".gguf" {
				m, err := gguf.ReadHeader(at(f))
				ggufHeads = append(ggufHeads, ggufHeader{path: f.Path, m: m, err: err})
				unparsed = append(unparsed, f.Path+": GGUF quant check runs when the file is scanned on its own")
			}
		case preview && (ext == ".onnx" || kerasExt[ext]):
			structParts = append(structParts, checks.Part{File: f.Path, Result: headersOnly("", "", "an "+strings.TrimPrefix(ext, ".")+" file is read whole")})
		case ext == ".onnx":
			// Its external data is resolved in the snapshot, beside it.
			structParts = append(structParts, checks.Part{File: f.Path, Result: structure.ValidateONNX(root, f.Path)})
			invFiles = append(invFiles, f)
		case kerasExt[ext] && isKeras(at(f)):
			res, a := structure.ValidateKeras(root, f.Path)
			if a != nil {
				read[f.Path] = *a
			}
			structParts = append(structParts, checks.Part{File: f.Path, Result: res})
			invFiles = append(invFiles, f)
		case ext == ".pb" && savedmodel.Sniff(at(f)):
			if preview {
				structParts = append(structParts, checks.Part{File: f.Path, Result: headersOnly("", "", "a TensorFlow SavedModel is read whole")})
			} else {
				structParts = append(structParts, checks.Part{File: f.Path, Result: structure.ValidateSavedModel(at(f))})
			}
		case pickleExt[ext]:
			pickleParts = append(pickleParts, checks.Part{File: f.Path, Result: inspectPickle(f)})
		case f.Role == modeldir.RoleAdapter:
			// adapter_config.json and friends: config, not weights.
		default:
			unparsed = append(unparsed, f.Path+": "+ext+" weights are not a format this scanner parses")
			structParts = append(structParts, checks.Part{File: f.Path, Result: checks.Result{Status: checks.NotTested,
				Notes: ext + " is not a container this scanner parses"}})
		}
	}
	for _, f := range files {
		if strings.HasSuffix(f.Path, ".safetensors.index.json") {
			structParts = append(structParts, checks.Part{File: f.Path, Result: structure.ValidateIndex(root, f.Path)})
		}
	}
	if adapterCfgPath != "" {
		var stPaths []string
		for _, f := range files {
			if strings.ToLower(path.Ext(f.Path)) == ".safetensors" {
				stPaths = append(stPaths, f.Path)
			}
		}
		structParts = append(structParts, checks.Part{File: adapterCfgPath, Result: structure.ValidateAdapter(root, adapterCfgPath, stPaths)})
	}
	// A KerasHub preset keeps its backbone and tokenizer as Keras serialized
	// objects in JSON files at its root, which its loader deserializes.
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
	// The inventory runs after every pickle check, so it sees what each read.
	// Each file's metadata is graded on its own, and the directory's listing
	// once, as its own part: the files share it, and grading it with each
	// file repeated its note, and its reads, once per file.
	for _, f := range invFiles {
		invParts = append(invParts, checks.Part{File: f.Path, Result: inventory.Inspect(at(f), inventory.Options{ArtifactOnly: true, ScanWeights: !preview})})
	}
	for _, e := range excluded {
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
	invRow := checks.Merge("File inventory and payloads", "Hidden files, embedded payloads, unexpected executables",
		append([]checks.Part{{File: "directory listing", Result: inventory.InspectRepo(root, read)}}, invParts...))
	if len(invParts) == 0 {
		invRow = inventory.InspectRepo(root, read)
	}
	if len(pickleParts) == 0 {
		// Say why there is no Pickle opcode scan row, so "none present" is not
		// read as "not run".
		if invRow.Notes != "" {
			invRow.Notes += "; "
		}
		invRow.Notes += "no pickle file: none is named as one or begins as one (a protocol 2 to 5 stream, or a zip holding a pickle), so no Pickle opcode scan row"
		if len(irBin) > 0 {
			invRow.Notes += " (an OpenVINO IR's .bin whose bytes hold no pickle of any protocol and no archive is its tensor data, read through its .xml, not a pickle by its name)"
		}
	}

	// Checks whose input was not supplied are named, not run (notrun.go).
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

	// A directory with no chat template where a loader looks for one, and
	// no template file it could not read, has none to check.
	templates, nonString, unread := modeldir.ChatTemplates(root, files)
	// Each GGUF carries its own template in its metadata, read beside them.
	ggufParts, ggufNote := ggufTemplateParts(ggufHeads, refs)
	var triggers []tier2.Trigger
	hfTemplates := len(templates) > 0 || len(nonString) > 0 || len(unread) > 0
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
		if len(unread) > 0 && tmplRow.Status == checks.Pass {
			tmplRow.Status = checks.NotTested
		}
		if len(unread) > 0 {
			tmplRow.Notes += "; could not read: " + strings.Join(unread, "; ")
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
		facts := intakeFacts(intake.DirFiles(root, files), provOpts, sig, true)
		facts.IsAdapter = adapterCfgPath != ""
		facts.AdapterBase = adapterBase
		return facts
	}); ok {
		results = append(results, row)
	}
	if row, ok := refs.tensorRow(root, !preview, boundClaim(provOpts), func() (*tensors.Manifest, error) {
		paths := make([]string, len(files))
		for i, f := range files {
			paths[i] = f.Path
		}
		return tensors.Dir(root, paths, id.SHA256)
	}); ok {
		results = append(results, row)
	}
	if row, ok := refs.lineageRow(root, !preview, ident.BaseModels); ok {
		results = append(results, row)
	}
	d.OutOfScope.NotRun = append(d.OutOfScope.NotRun, notRun...)
	measureTier2(d, t2, root, triggers)
	d = finish(d, results, unparsed, expires)
	// root is the scan's own snapshot directory, named by the directory's
	// name; its parent is the operator's temp volume, left alone.
	nameSnapshot(d, root, false)
	return d, nil
}

// snapshotOrList is a scan's private snapshot of dir, or, for a preview, the
// directory itself with the hashes its source states, every file needing one.
func snapshotOrList(dir string, stated map[string]string) (string, []modeldir.File, []modeldir.Excluded, func(), error) {
	if stated == nil {
		return modeldir.Snapshot(dir, strings.TrimSpace(os.Getenv("SOCAIR_SCAN_TMP")))
	}
	files, excluded, err := modeldir.List(dir, func(rel string) string { return stated[rel] })
	if err != nil {
		return "", nil, nil, nil, err
	}
	var missing []string
	for _, f := range files {
		if !sha256Hex.MatchString(f.SHA256) {
			missing = append(missing, f.Path)
		}
	}
	if len(missing) > 0 {
		return "", nil, nil, nil, fmt.Errorf("a preview needs every file's SHA-256 from its source; none stated for %s", strings.Join(missing, ", "))
	}
	return dir, files, excluded, func() {}, nil
}

// kerasExt are the extensions of Keras models: HDF5 files and .keras
// archives. A file of one is read as Keras when its bytes are HDF5 or a
// .keras archive (isKeras), whichever its extension names; otherwise it is
// a weight file in a format this scanner does not parse.
var kerasExt = map[string]bool{".h5": true, ".hdf5": true, ".keras": true}

func isKeras(path string) bool {
	k, _ := keras.Sniff(path)
	return k != keras.None
}

// kerasObject decodes a JSON file at the directory's root that is a Keras
// serialized object (a top-level class_name and module), as a KerasHub
// preset's config.json, tokenizer.json, and preprocessor.json are.
func kerasObject(root string, f modeldir.File) (any, bool) {
	if strings.Contains(f.Path, "/") || path.Ext(f.Path) != ".json" || f.Size > 16<<20 {
		return nil, false
	}
	b, err := os.ReadFile(filepath.Join(root, f.Path))
	if err != nil {
		return nil, false
	}
	v, err := keras.DecodeJSON(b)
	if err != nil || !structure.IsKerasObject(v) {
		return nil, false
	}
	return v, true
}

// openvinoIRs finds the OpenVINO IRs in a directory: every .xml whose root
// element is net, by its bytes, and the .bin OpenVINO reads beside each (the
// same path with the extension replaced by .bin) when the directory holds
// it and its bytes hold nothing the pickle check reads (pickle.Holds). Such
// a .bin is raw tensor data, read through its .xml, so it does not reach the
// pickle check by its name. One that holds a pickle of any protocol, or an
// archive, still does: a loader that reads the file by its name as a torch
// checkpoint would run it.
func openvinoIRs(files []modeldir.File, at func(modeldir.File) string) (xmls, bins map[string]bool) {
	xmls, bins = map[string]bool{}, map[string]bool{}
	byPath := make(map[string]modeldir.File, len(files))
	for _, f := range files {
		byPath[f.Path] = f
	}
	for _, f := range files {
		if strings.ToLower(path.Ext(f.Path)) != ".xml" || !openvino.Sniff(at(f)) {
			continue
		}
		xmls[f.Path] = true
		if b, ok := byPath[openvino.WeightsPath(f.Path)]; ok && !pickle.Holds(at(b)) {
			bins[b.Path] = true
		}
	}
	return xmls, bins
}

// denylistRow checks the manifest digest and every file's hash. With no list
// loaded it is one NOT_TESTED, not one per file, and a configured list that
// could not be read is named once on the merged row.
func denylistRow(files []modeldir.File, digest string, refs *references) checks.Result {
	whole := refs.match(digest)
	if !refs.loaded() {
		return whole
	}
	parts := []checks.Part{{File: "(directory manifest)", Result: whole}}
	for _, f := range files {
		parts = append(parts, checks.Part{File: f.Path, Result: refs.match(f.SHA256)})
	}
	return refs.withUnread(checks.Merge(whole.Name, whole.LooksFor, parts))
}

// repoName matches a Hugging Face repo id, org/name.
var repoName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9][A-Za-z0-9_.-]*$`)

// displayName names the model for the identity section. A Hugging Face cache
// snapshot (models--org--name/snapshots/<commit>) is named by its repo; else
// config.json's _name_or_path when it is a repo id (it is often a training
// machine's local path); else the directory. It is a label, never provenance:
// origin comes only from a provenance manifest bound to the digest.
func displayName(dir, nameOrPath string) string {
	clean := filepath.Clean(dir)
	parent := filepath.Dir(clean)
	if filepath.Base(parent) == "snapshots" {
		if repo, ok := strings.CutPrefix(filepath.Base(filepath.Dir(parent)), "models--"); ok && strings.Contains(repo, "--") {
			return strings.Replace(repo, "--", "/", 1)
		}
	}
	if repoName.MatchString(nameOrPath) {
		return nameOrPath
	}
	return filepath.Base(clean)
}

// hubRepo returns the org/name a provenance repo URL names, or "" when its
// path is not one.
func hubRepo(repoURL string) string {
	u, err := url.Parse(repoURL)
	if err != nil || u.Host == "" {
		return ""
	}
	if p := strings.Trim(u.Path, "/"); repoName.MatchString(p) {
		return p
	}
	return ""
}

type modelConfig struct{ name, architecture string }

// readConfig takes the model's name and architecture from config.json, for
// the identity section only; nothing is judged from it.
func readConfig(root string, files []modeldir.File) modelConfig {
	f, ok := find(files, "config.json")
	if !ok || f.Size > 16<<20 {
		return modelConfig{}
	}
	b, err := os.ReadFile(filepath.Join(root, "config.json"))
	if err != nil {
		return modelConfig{}
	}
	var c struct {
		NameOrPath    string   `json:"_name_or_path"`
		Architectures []string `json:"architectures"`
		ModelType     string   `json:"model_type"`
	}
	if pyjson.Unmarshal(b, &c) != nil {
		return modelConfig{}
	}
	m := modelConfig{name: c.NameOrPath, architecture: c.ModelType}
	if len(c.Architectures) > 0 {
		m.architecture = strings.Join(c.Architectures, ", ")
	}
	return m
}

func readAdapterBase(p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	var c struct {
		Base string `json:"base_model_name_or_path"`
	}
	if pyjson.Unmarshal(b, &c) != nil {
		return ""
	}
	return c.Base
}

// find returns the top-level file with this exact path.
func find(files []modeldir.File, rel string) (modeldir.File, bool) {
	for _, f := range files {
		if f.Path == rel {
			return f, true
		}
	}
	return modeldir.File{}, false
}
