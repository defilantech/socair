// Package engine runs the Tier 1 checks over an artifact and produces the
// report document. It is the single path the CLI and the click-ops wizard both
// call.
package engine

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/defilantech/socair/internal/checks"
	"github.com/defilantech/socair/internal/checks/chattemplate"
	"github.com/defilantech/socair/internal/checks/intake"
	"github.com/defilantech/socair/internal/checks/inventory"
	"github.com/defilantech/socair/internal/checks/license"
	"github.com/defilantech/socair/internal/checks/pickle"
	"github.com/defilantech/socair/internal/checks/provenance"
	"github.com/defilantech/socair/internal/checks/quant"
	"github.com/defilantech/socair/internal/checks/structure"
	"github.com/defilantech/socair/internal/checks/tokenizer"
	"github.com/defilantech/socair/internal/feed"
	"github.com/defilantech/socair/internal/gguf"
	"github.com/defilantech/socair/internal/keras"
	"github.com/defilantech/socair/internal/onnx"
	"github.com/defilantech/socair/internal/openvino"
	"github.com/defilantech/socair/internal/report"
	"github.com/defilantech/socair/internal/safetensors"
	"github.com/defilantech/socair/internal/savedmodel"
	"github.com/defilantech/socair/internal/tensors"
	"github.com/defilantech/socair/internal/tier2"
)

// CheckSetVersion names the set of checks this engine runs.
const CheckSetVersion = "tier1/0.21"

// Version is the socair version: "dev" in a source build, the release tag
// in a release build (scripts/build-release.sh sets it with -ldflags -X).
// Reports record it in scope.tool_versions.
var Version = "dev"

// Mode selects how much of the artifact a scan reads.
type Mode int

const (
	// ModeFull hashes the whole file. Use it for any attestation.
	ModeFull Mode = iota
	// ModeHeaders reads container metadata only. Use it for baseline sweeps
	// across many models, where hashing gigabytes per file buys nothing.
	ModeHeaders
)

// Scan reads the artifact at path and returns a filled report document, hashing
// the full file. It is the attestation path.
func Scan(path string) (*report.Document, error) { return ScanMode(path, ModeFull) }

// Inputs are scan inputs a caller passes directly instead of through the
// environment, for a long-running process that scans many artifacts. An empty
// field falls back to its environment variable.
type Inputs struct {
	// Provenance is the provenance manifest path (SOCAIR_PROVENANCE).
	Provenance string
	// Feed, when set, is called with the verified feed before the scan
	// reads the artifact, when SOCAIR_FEED names one. An error stops the
	// scan, as a feed that does not verify does: a store's rollback check
	// (airlock.Store.CheckFeed) is passed here. It never changes a row.
	Feed func(*feed.Feed) error

	// noEnv keeps an empty field from falling back to the environment, for
	// a preview, which reads nothing of the organization's.
	noEnv bool
}

func (in Inputs) provenancePath() string {
	if in.Provenance != "" || in.noEnv {
		return in.Provenance
	}
	return os.Getenv("SOCAIR_PROVENANCE")
}

// ScanMode reads the artifact at path in the given mode and returns a filled
// report document.
func ScanMode(path string, mode Mode) (*report.Document, error) {
	return ScanWith(path, mode, Inputs{})
}

// ScanWith is ScanMode with explicit inputs.
func ScanWith(path string, mode Mode, in Inputs) (*report.Document, error) {
	start := time.Now().UTC()
	// Reference data first: a feed that does not verify stops the scan before
	// any snapshot is copied.
	refs, err := loadReferences(start)
	if err != nil {
		return nil, err
	}
	if refs.feed != nil && in.Feed != nil {
		if err := in.Feed(refs.feed); err != nil {
			return nil, err
		}
	}
	// Tier 2 is opt-in, and only an attestation runs it. A configuration
	// error stops the scan here, before any snapshot is copied.
	var t2 *tier2.Config
	if mode == ModeFull {
		if t2, err = tier2.FromEnv(); err != nil {
			return nil, err
		}
	}
	if fi, err := os.Stat(path); err == nil && fi.IsDir() {
		if mode != ModeFull {
			return nil, fmt.Errorf("%s is a directory; a directory scan always reads every file in full", path)
		}
		return scanDir(path, start, refs, in, t2, nil)
	}
	return scanFile(path, mode, start, refs, in, t2)
}

// scanFile scans one file. In ModeHeaders it reads in place and hashes
// nothing, so the report has no subject and attest.Sign refuses it.
func scanFile(path string, mode Mode, start time.Time, refs *references, in Inputs, t2 *tier2.Config) (*report.Document, error) {
	// A full scan is an attestation, so it checks a private snapshot whose
	// bytes it hashed while copying (see snapshot). A header-only sweep
	// attests nothing and reads in place.
	original := path
	sha := ""
	if mode == ModeFull {
		snap, digest, cleanup, err := snapshot(path)
		if err != nil {
			return nil, err
		}
		defer cleanup()
		path, sha = snap, digest
		if afterSnapshot != nil {
			afterSnapshot(original)
		}
	}

	var id report.Identity
	var ggufErr error
	var chatTemplates map[string]string
	var triggers []tier2.Trigger
	var chatTemplateNonString []string
	var tokenizerModel string
	var tok gguf.Tokenizer
	var quantDeclared string
	var fileType *uint32
	var observedTypes []gguf.TypeShare
	var licClaims []license.Claim
	var licBases []license.BaseModel
	userBlock := false

	if safetensors.IsSafetensors(path) {
		m, err := safetensors.ReadHeader(path)
		if err != nil {
			return nil, err
		}
		id = report.Identity{
			Name:      "",
			FileName:  m.FileName,
			SHA256:    m.SHA256,
			Format:    m.Format,
			SizeBytes: m.SizeBytes,
		}
	} else if isGGUF, err := gguf.IsGGUF(path); err != nil {
		return nil, err
	} else if !isGGUF && onnx.Sniff(path) {
		// An ONNX model, recognised by its bytes. It has no name or
		// architecture field to identify it by; the structure and inventory
		// rows read it.
		o, err := readOpaque(path)
		if err != nil {
			return nil, err
		}
		o.Format = "ONNX"
		id = o
	} else if kind, off := keras.Sniff(path); !isGGUF && kind != keras.None {
		// A Keras model or other HDF5 file, recognised by its bytes; the
		// structure and inventory rows read it.
		o, err := readOpaque(path)
		if err != nil {
			return nil, err
		}
		o.Format = kerasFormat(path, kind)
		id = o
		userBlock = off > 0
	} else if !isGGUF && openvino.Sniff(path) {
		// An OpenVINO IR's XML, recognised by its bytes (a root element
		// net). Its weights are a separate .bin, which a single-file scan
		// does not hold; the structure and inventory rows read the XML.
		o, err := readOpaque(path)
		if err != nil {
			return nil, err
		}
		o.Format = "OpenVINO IR"
		id = o
	} else if !isGGUF && savedmodel.Sniff(path) {
		o, err := readOpaque(path)
		if err != nil {
			return nil, err
		}
		o.Format = "TensorFlow SavedModel"
		id = o
	} else if !isGGUF {
		// Not a container this engine parses: pickle checkpoints and anything
		// unrecognized. The scan still reports, so the pickle check runs on the
		// format it exists for and every unparsed surface is NOT_TESTED rather
		// than an aborted scan.
		o, err := readOpaque(path)
		if err != nil {
			return nil, err
		}
		id = o
	} else if m, err := gguf.ReadHeader(path); err != nil {
		// A GGUF that does not parse (truncated, an unsupported version, a
		// malformed header) still gets a report: the artifact is identified
		// and hashed, the structure row names the parse error, and the rows
		// that read metadata say the metadata was not read. An aborted scan
		// would leave the operator with nothing to file.
		o, oerr := readOpaque(path)
		if oerr != nil {
			return nil, oerr
		}
		o.Format = "GGUF"
		id = o
		ggufErr = err
	} else {
		id = report.Identity{
			Name:               m.Name,
			Architecture:       m.Architecture,
			FileName:           m.FileName,
			SHA256:             m.SHA256,
			Format:             m.Format,
			SizeBytes:          m.SizeBytes,
			QuantDeclared:      m.Quant.Declared,
			ChatTemplateSHA256: m.ChatTemplateSHA256,
		}
		observedTypes = m.TypeHistogram()
		if h := gguf.HistogramString(observedTypes); h != "" {
			id.QuantObserved = h + " (tensor data by type)"
		} else if m.Quant.FileType != nil {
			id.QuantObserved = fmt.Sprintf("file_type=%d (metadata label; no tensor data)", *m.Quant.FileType)
		}
		if m.MultiPart() {
			id.Split = fmt.Sprintf("part %d of %d", m.Split.No+1, m.Split.Count)
		}
		id.TokenizerSHA256 = tokenizer.VocabHash(m.Tokenizer.Tokens)
		chatTemplates = m.ChatTemplates
		chatTemplateNonString = m.ChatTemplateNonString
		tokenizerModel = m.TokenizerModel
		tok = m.Tokenizer
		quantDeclared = m.Quant.Declared
		fileType = m.Quant.FileType
		licClaims, licBases = ggufLicense(m, "")
	}

	if id.Name == "" {
		id.Name = id.FileName
	}
	id.SHA256 = sha

	var sig *provenance.Signature
	if mode == ModeFull {
		var err error
		if sig, err = fileSignature(original, id.SHA256, start); err != nil {
			return nil, err
		}
	}
	d, provOpts, expires, err := begin(start, id, original, sig, in)
	if err != nil {
		return nil, err
	}
	d.Scope.ReferenceData = refs.scope()
	ident := license.Identify(licClaims, licBases)
	d.Artifact.License, d.Artifact.BaseModels = licenseIdentity(ident)

	// The check set is per format: a GGUF carries metadata checks that a pickle
	// checkpoint does not, and vice versa. The report lists only what ran.
	results := []checks.Result{
		structure.Validate(path),
		inventory.Inspect(path, inventory.Options{RepoMirror: os.Getenv("SOCAIR_REPO_MIRROR"), ScanWeights: mode == ModeFull}),
		// Provenance reads signature sidecars and checksum lists beside the
		// artifact, so it looks next to the original, not the snapshot.
		provenance.Inspect(provOpts),
	}
	// Checks whose input was not supplied are named, not run (notrun.go).
	var notRun []report.NotRunCheck
	if refs.knownBadSupplied() {
		results = append(results, refs.denylist(id.SHA256))
	} else {
		notRun = append(notRun, knownBadNotRun)
	}
	if id.Format == "GGUF" {
		tokRow := tokenizer.InspectGGUF(tokenizerModel, tok, chatTemplates)
		tokRow.Notes += refs.tokenizerNote(id.TokenizerSHA256)
		tokRow = refs.compareTokenizer(tokRow, tok.Tokens, tokenizer.GGUFSpecial(tok))
		var meta []checks.Result
		// A GGUF whose metadata read and holds no template (a base model)
		// has none to check; one that did not read is NOT_TESTED below.
		if ggufErr == nil && len(chatTemplates) == 0 && len(chatTemplateNonString) == 0 {
			notRun = append(notRun, noChatTemplate("no tokenizer.chat_template in its metadata"))
		} else {
			opts := refs.templateOptions(chattemplate.TokensFromGGUF(tok))
			meta = append(meta, chattemplate.InspectAllWith(chatTemplates, chatTemplateNonString, opts))
			triggers = templateTriggers(t2, chatTemplates, opts)
		}
		if ggufErr == nil {
			triggers = append(triggers, tokenizerTriggers(t2, tokRow, chatTemplates, refs.templateOptions(chattemplate.TokensFromGGUF(tok)), len(triggers))...)
		}
		meta = append(meta, tokRow, quant.CompareObserved(quantDeclared, fileType, observedTypes))
		if ggufErr != nil {
			for i := range meta {
				meta[i] = checks.Result{Name: meta[i].Name, LooksFor: meta[i].LooksFor, Status: checks.NotTested,
					Notes: "GGUF metadata could not be read, so this was not inspected: " + ggufErr.Error()}
			}
		}
		results = append(results, meta...)
	}
	// A pickle check runs on what is not a format the engine reads, and on
	// an HDF5 file with a user block: its first bytes are not HDF5, and a
	// pickle loader reads them first.
	if !parsedFormats[id.Format] || userBlock {
		results = append(results, pickle.Inspect(path))
	}
	if row, ok := refs.licenseRow(ident, singleFileLicenseNote(id.Format, ggufErr)); ok {
		results = append(results, row)
	}
	if row, ok := refs.tensorRow(path, mode == ModeFull, boundClaim(provOpts), func() (*tensors.Manifest, error) {
		if mode != ModeFull {
			return nil, errors.New("a header-only scan reads no tensor data")
		}
		return tensors.File(path, id.SHA256)
	}); ok {
		results = append(results, row)
	}
	if id.Format == "GGUF" || id.Format == "safetensors" {
		if row, ok := refs.lineageRow(path, mode == ModeFull, ident.BaseModels); ok {
			results = append(results, row)
		}
	}
	if row, ok := refs.intakeRow(d, func() intake.Facts {
		f := intake.Identify(path)
		f.Path = id.FileName
		return intakeFacts([]intake.File{f}, provOpts, sig, mode == ModeFull)
	}); ok {
		results = append(results, row)
	}
	d.OutOfScope.NotRun = append(d.OutOfScope.NotRun, notRun...)
	measureTier2(d, t2, path, triggers)
	d = finish(d, results, unparsedFormats(id), expires)
	nameSnapshot(d, path, mode == ModeFull)
	return d, nil
}

// parsedFormats are the formats the structure and inventory rows read; the
// Pickle opcode scan does not run on them.
var parsedFormats = map[string]bool{"GGUF": true, "safetensors": true, "ONNX": true, "OpenVINO IR": true,
	"Keras (HDF5)": true, "HDF5": true, "Keras": true, "TensorFlow SavedModel": true}

// kerasFormat names a file keras.Sniff recognised: a .keras archive, an HDF5
// file with Keras attributes, or other HDF5. A file that does not read is
// named by its container.
func kerasFormat(path string, kind keras.Kind) string {
	if kind == keras.Archive {
		return "Keras"
	}
	if m, err := keras.Read(path); err == nil && !strings.HasPrefix(m.Layout, "HDF5 with no Keras") {
		return "Keras (HDF5)"
	}
	return "HDF5"
}

// singleFileLicenseNote says where a single file would state its license, for
// a License policy row that identified none.
func singleFileLicenseNote(format string, ggufErr error) string {
	switch {
	case ggufErr != nil:
		return "GGUF metadata could not be read, so general.license was not inspected: " + ggufErr.Error()
	case format == "GGUF":
		return "A GGUF states its license in general.license; this one has none that names a license."
	default:
		return "A single " + format + " file has no license field; scan the model directory to read its model card and LICENSE file."
	}
}

// begin seeds the document every scan path fills: header, re-scan policy,
// scope, and identity fields from a provenance manifest bound to id's hash.
func begin(start time.Time, id report.Identity, original string, sig *provenance.Signature, in Inputs) (*report.Document, provenance.Options, string, error) {
	d := report.NewFromIdentity(id)
	d.Header.DocumentID = fmt.Sprintf("SOCAIR-%s-%s", start.Format("20060102"), shortHashOr(id.SHA256, "headers"))
	d.Header.IssuedUTC = start.Format(time.RFC3339)
	rescanDue, expires, err := acceptancePolicy(start, os.Getenv("SOCAIR_RESCAN_DAYS"), os.Getenv("SOCAIR_ACCEPTANCE_EXPIRES"))
	if err != nil {
		return nil, provenance.Options{}, "", err
	}
	d.Header.RescanDue = rescanDue
	d.Header.ArtifactShort = id.Name
	d.AssuranceLevel = report.Tier1Assurance()
	d.Header.AssuranceLevelAwarded = d.AssuranceLevel.Awarded
	d.Scope.CheckSetVersion = CheckSetVersion
	d.Scope.ScanStartUTC = start.Format(time.RFC3339)
	d.Scope.ToolVersions = "socair " + Version
	d.Verification.RerunInstructions = "socair scan <path>"

	// Provenance comes only from the manifest the operator names. A
	// provenance.json found beside the artifact is not read: whoever controls
	// that directory could write one claiming any origin for these bytes.
	provOpts := provenance.Options{ArtifactPath: original, ArtifactSHA256: id.SHA256, ManifestPath: in.provenancePath(), Signature: sig}
	if m, unbound := provenance.Bind(provOpts); m != nil && unbound == "" {
		d.Artifact.RepoURL = m.RepoURL
		d.Artifact.CommitOrTag = m.CommitOrTag
		d.Artifact.CommitSHA = m.CommitSHA
		d.Artifact.Publisher = m.Publisher
		d.Artifact.PublisherSigningState = publisherSigning(m.SigningStatus)
		if m.Source != "" {
			d.Scope.InputPath = m.Source
		}
		// A directory's label otherwise comes from config.json, which the
		// publisher writes; the repo it was pulled from outranks it.
		if repo := hubRepo(m.RepoURL); repo != "" && d.Artifact.Format == "model directory" {
			if strings.HasPrefix(d.Artifact.Name, "adapter ") {
				repo = "adapter " + repo
			}
			d.Artifact.Name, d.Header.ArtifactShort = repo, repo
		}
	}
	// A checked publisher signature outranks a manifest's claim about one.
	if sig != nil {
		d.Artifact.PublisherSigningState = signingState(sig)
		if sig.State == provenance.SignatureVerified && d.Artifact.Publisher == "" {
			d.Artifact.Publisher = sig.Signer
		}
	}

	return d, provOpts, expires, nil
}

// finish records the check rows, picks the bounded statement they support,
// and computes the promotion state. The Tier 2 rows follow the Tier 1 rows;
// only a LEAD or FAIL measurement has one, so a measurement reaches promotion
// only to withhold it.
func finish(d *report.Document, results []checks.Result, unparsed []string, expires string) *report.Document {
	applyResults(d, results)
	d.Checks = append(d.Checks, report.Tier2Rows(d.Tier2)...)
	d.BoundedStatement = report.BoundedStatementOf(d)
	d.OutOfScope.UnparsedFormats = unparsed
	d.Scope.ScanEndUTC = time.Now().UTC().Format(time.RFC3339)
	finalizeFindings(d)
	d.PromotionAuthorization = promotion(d, os.Getenv("SOCAIR_ACCEPTED_BY"), expires)
	return d
}

// readOpaque identifies an artifact in no container this engine parses. The
// format is named from the leading bytes, never from the extension. The hash
// comes from the snapshot, not from here.
func readOpaque(path string) (report.Identity, error) {
	f, err := os.Open(path)
	if err != nil {
		return report.Identity{}, err
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return report.Identity{}, err
	}
	id := report.Identity{
		FileName:  filepath.Base(path),
		SizeBytes: st.Size(),
		Format:    "unknown",
	}

	var head [6]byte
	n, _ := io.ReadFull(f, head[:])
	switch {
	case n >= 1 && head[0] == 0x80:
		id.Format = "pickle"
	case n >= 4 && string(head[:4]) == "PK\x03\x04":
		id.Format = "zip"
	case n == 6 && string(head[:]) == "\x93NUMPY":
		id.Format = "npy"
	}
	return id, nil
}

// DefaultRescanDays is how long a Tier 1 result stands before the artifact is
// due a re-scan, absent SOCAIR_RESCAN_DAYS. Detectors and allowlists move.
const DefaultRescanDays = 90

// acceptancePolicy computes when the artifact is due a re-scan and when an
// acceptance of its gaps lapses. An acceptance always expires: absent
// SOCAIR_ACCEPTANCE_EXPIRES it lapses at the re-scan. A value that is not RFC
// 3339, or already past, is an error rather than an acceptance that cannot be
// enforced.
func acceptancePolicy(start time.Time, rescanDays, expiresEnv string) (rescanDue, expires string, err error) {
	days := DefaultRescanDays
	if v := strings.TrimSpace(rescanDays); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 3650 {
			return "", "", fmt.Errorf("SOCAIR_RESCAN_DAYS %q: want a whole number of days from 1 to 3650", v)
		}
		days = n
	}
	rescanDue = start.UTC().AddDate(0, 0, days).Format(time.RFC3339)

	v := strings.TrimSpace(expiresEnv)
	if v == "" {
		return rescanDue, rescanDue, nil
	}
	t, err := time.Parse(time.RFC3339, v)
	if err != nil {
		return "", "", fmt.Errorf("SOCAIR_ACCEPTANCE_EXPIRES %q is not an RFC 3339 time, e.g. 2027-01-31T00:00:00Z", v)
	}
	if !t.After(start) {
		return "", "", fmt.Errorf("SOCAIR_ACCEPTANCE_EXPIRES %s is already past", t.UTC().Format(time.RFC3339))
	}
	return rescanDue, t.UTC().Format(time.RFC3339), nil
}

// promotion computes the promotion state. A FAIL or a LEAD withholds, and no
// acceptance clears it; Socair has no override, so it needs a person's review
// outside Socair. A gap (NOT_TESTED) withholds until a named acceptance is
// supplied, and the accepted surfaces travel with the artifact.
func promotion(d *report.Document, acceptedBy, expires string) report.PromotionAuthorization {
	var fails, leads, gaps []string
	for _, c := range d.Checks {
		switch c.Status {
		case report.StatusFail:
			fails = append(fails, c.Name)
		case report.StatusLead:
			leads = append(leads, c.Name)
		case report.StatusNotTested:
			gaps = append(gaps, c.Name)
		}
	}

	// Only an acceptance fills accepted_surfaces and its expiry. A withheld
	// report's gaps are named in its conditions and findings.not_tested, never
	// as surfaces someone accepted.
	pa := report.PromotionAuthorization{Level: "Tier 1 only"}

	switch {
	case len(fails) > 0 || len(leads) > 0:
		var why []string
		if len(fails) > 0 {
			why = append(why, "positive evidence on "+report.RowNames(fails))
		}
		if len(leads) > 0 {
			why = append(why, "a suspicious lead on "+report.RowNames(leads))
		}
		pa.State = report.StateWithheld
		pa.Authorized = false
		pa.Conditions = "Withheld: " + strings.Join(why, "; ") +
			". A FAIL or a LEAD withholds promotion, and no acceptance clears it: it needs a person's review outside Socair."
	case len(gaps) == 0:
		pa.State = report.StateAuthorized
		pa.Authorized = true
		pa.Conditions = "Every Tier 1 check PASSed."
	case strings.TrimSpace(acceptedBy) == "":
		pa.State = report.StateWithheld
		pa.Authorized = false
		pa.Conditions = "Withheld: " + report.RowsAre(gaps) +
			" NOT_TESTED and no acceptance has been recorded. An acceptor accepts them by signing an acceptance of the signed report (socair accept); " +
			"a name in SOCAIR_ACCEPTED_BY records an unsigned acceptance, which the airlock does not promote."
	default:
		pa.State = report.StateAuthorizedWithConditions
		pa.Authorized = true
		pa.AcceptedSurfaces = gaps
		pa.AcceptanceExpires = expires
		pa.AcceptedBy = acceptedBy
		pa.AcceptedAt = time.Now().UTC().Format(time.RFC3339)
		pa.Conditions = "Authorized with conditions: " + report.RowsAre(gaps) +
			" NOT_TESTED and were accepted by " + acceptedBy + " until " + expires +
			". The acceptance is unsigned (named at scan time): the airlock promotes only an acceptance the acceptor signs (socair accept)."
	}
	return pa
}

func applyResults(d *report.Document, results []checks.Result) {
	d.Checks = make([]report.CheckResult, 0, len(results))
	for _, res := range results {
		d.Checks = append(d.Checks, report.CheckResult{
			Name:      res.Name,
			LooksFor:  res.LooksFor,
			Status:    report.Status(res.Status),
			Evidence:  evidence(res),
			Notes:     res.Notes,
			PassMeans: report.PassMeaning(res.Name),
			Severity:  report.RowSeverity(report.Status(res.Status), patterns(res.Findings)),
			MapsTo:    report.MapsTo(res.Name),
		})
	}
}

func patterns(fs []checks.Finding) []string {
	out := make([]string, 0, len(fs))
	for _, f := range fs {
		out = append(out, f.Pattern)
	}
	return out
}

func evidence(res checks.Result) string {
	if len(res.Findings) == 0 {
		return ""
	}
	parts := make([]string, 0, len(res.Findings))
	for _, f := range res.Findings {
		s := f.Pattern
		if f.Span != "" {
			s += ": " + f.Span
		}
		if f.Detail != "" {
			s += " (" + f.Detail + ")"
		}
		parts = append(parts, s)
	}
	return strings.Join(parts, "; ")
}

// finalizeFindings lists the rows by status. fails and not_tested are arrays
// in the schema, so an empty one is written [], never null; leads is omitted
// when empty.
func finalizeFindings(d *report.Document) {
	d.Findings.Fails = []string{}
	d.Findings.Leads = nil
	d.Findings.NotTested = []string{}
	for _, c := range d.Checks {
		switch c.Status {
		case report.StatusFail:
			d.Findings.Fails = append(d.Findings.Fails, c.Name)
		case report.StatusLead:
			d.Findings.Leads = append(d.Findings.Leads, c.Name)
		case report.StatusNotTested:
			d.Findings.NotTested = append(d.Findings.NotTested, c.Name)
		}
	}
}

func shortHashOr(sha, fallback string) string {
	if len(sha) >= 8 {
		return sha[:8]
	}
	return fallback
}

// publisherSigning states a manifest's signing claim for the identity
// section. It is the manifest's claim; verifying a publisher signature is a
// separate check.
func publisherSigning(status string) string {
	switch s := strings.ToLower(strings.TrimSpace(status)); s {
	case "":
		return "not established"
	case "unsigned":
		return "unsigned"
	default:
		return s + " (claimed by the provenance manifest, not verified)"
	}
}

// unparsedFormats names what this scan did not parse: an artifact in no
// format it reads, the other shards of a split model, and, when a repo
// mirror is supplied, the model and serialization files beside the artifact.
func unparsedFormats(id report.Identity) []string {
	var out []string
	if id.Format == "unknown" {
		out = append(out, "artifact "+id.FileName+": not GGUF, safetensors, ONNX, OpenVINO IR, HDF5, Keras, or pickle, so no format check ran")
	}
	if id.Split != "" {
		out = append(out, "the other shards of this split model (this file is "+id.Split+"); each shard needs its own attestation")
	}
	if mirror := os.Getenv("SOCAIR_REPO_MIRROR"); mirror != "" {
		if formats, err := inventory.UnparsedFormats(mirror, id.FileName); err == nil {
			out = append(out, formats...)
		}
	}
	return out
}
