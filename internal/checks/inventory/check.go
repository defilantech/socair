// Package inventory answers the signed claim "no hidden files": does the
// artifact, or the repo mirror when one is provided, carry an embedded payload
// or an unexpected executable.
//
// The artifact side is high-confidence and can FAIL. The repo side is
// deliberately conservative: model repos legitimately ship config.py and
// tokenizer files, so those are inventoried, not failed. Only a native
// executable in the repo is a FAIL; an archive such as a zip-format PyTorch
// checkpoint is named as unscanned, which leaves the row NOT_TESTED, unless
// another check read every entry in it (Options.Read).
package inventory

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/defilantech/socair/internal/checks"
	"github.com/defilantech/socair/internal/gguf"
	"github.com/defilantech/socair/internal/keras"
	"github.com/defilantech/socair/internal/onnx"
	"github.com/defilantech/socair/internal/openvino"
	"github.com/defilantech/socair/internal/safetensors"
)

// Options configures the inventory check.
type Options struct {
	// RepoMirror is a local directory holding the source repo listing. Empty
	// means the repo side is NOT_TESTED, not a pass.
	RepoMirror string
	// Read are archives in the listing that another check read entry by
	// entry, keyed by slash-separated path relative to RepoMirror. An archive
	// here with nothing unread is counted as read, not as unscanned. Only the
	// engine sets it, and only when the listing and that check read the same
	// bytes: a directory scan's snapshot.
	Read map[string]checks.ArchiveRead
	// ArtifactOnly grades the artifact's own metadata and leaves the repo
	// listing to the caller, which grades it once with InspectRepo: a
	// directory scan, whose files share one listing. RepoMirror is ignored.
	ArtifactOnly bool
	// ScanWeights streams tensor data regions of safetensors and GGUF files
	// for validated executable, archive, or script structures across raw
	// bytes, low-order byte lanes, and bit-planes 0-2. Off in header-only
	// mode so header sweeps never stream gigabytes of weights.
	ScanWeights bool
}

// payload patterns are high-confidence indicators of an embedded executable or
// archive inside artifact metadata.
var (
	scriptTag  = regexp.MustCompile(`(?i)<script\b|#!/bin/(sh|bash)|powershell\s+-|Invoke-Expression`)
	base64Blob = regexp.MustCompile(`[A-Za-z0-9+/]{512,}={0,2}`)
)

// strongMagics are four-byte executable and archive headers, distinctive
// enough to count anywhere inside a metadata value.
var strongMagics = []struct {
	name  string
	magic []byte
}{
	{"ELF", []byte{0x7f, 'E', 'L', 'F'}},
	{"zip", []byte{0x50, 0x4b, 0x03, 0x04}},
	{"Mach-O", []byte{0xfe, 0xed, 0xfa, 0xce}},
	{"Mach-O", []byte{0xce, 0xfa, 0xed, 0xfe}},
	{"Mach-O", []byte{0xfe, 0xed, 0xfa, 0xcf}},
	{"Mach-O", []byte{0xcf, 0xfa, 0xed, 0xfe}},
}

// containerIn names an executable or archive embedded in a metadata value.
// Two-byte magics ("MZ", gzip's 1f 8b) are ordinary byte pairs in text, as in
// "AMZ Corp", so they count only at the start of the value and only with the
// structure that confirms them: a PE signature at e_lfanew, or a gzip header
// with deflate and no reserved flags.
func containerIn(v []byte) string {
	for _, m := range strongMagics {
		if bytes.Contains(v, m.magic) {
			return m.name
		}
	}
	if isPE(v) {
		return "PE"
	}
	if len(v) >= 10 && v[0] == 0x1f && v[1] == 0x8b && v[2] == 0x08 && v[3]&0xe0 == 0 {
		return "gzip"
	}
	return ""
}

// isPE reports whether b starts with a DOS header whose e_lfanew points at a
// "PE\0\0" signature.
func isPE(b []byte) bool {
	if len(b) < 0x40 || b[0] != 'M' || b[1] != 'Z' {
		return false
	}
	off := int64(binary.LittleEndian.Uint32(b[0x3c:0x40]))
	return off >= 0x40 && off+4 <= int64(len(b)) && bytes.Equal(b[off:off+4], []byte("PE\x00\x00"))
}

// executableIn names a native executable at the start of a repo file. Only
// these are a FAIL on the repo side: an archive is not an executable.
func executableIn(head []byte) string {
	for _, m := range strongMagics {
		if m.name != "zip" && bytes.HasPrefix(head, m.magic) {
			return m.name
		}
	}
	if isPE(head) {
		return "PE"
	}
	return ""
}

// archiveIn names an archive at the start of a repo file. Its contents are not
// scanned here, so it makes the repo side NOT_TESTED rather than a pass.
func archiveIn(head []byte) string {
	switch {
	case bytes.HasPrefix(head, []byte{0x50, 0x4b, 0x03, 0x04}):
		return "zip"
	case len(head) >= 3 && head[0] == 0x1f && head[1] == 0x8b && head[2] == 0x08:
		return "gzip"
	case bytes.HasPrefix(head, []byte{0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c}):
		return "7z"
	case bytes.HasPrefix(head, []byte{0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00}):
		return "xz"
	case len(head) >= 4 && head[0] == 'B' && head[1] == 'Z' && head[2] == 'h' && head[3] >= '1' && head[3] <= '9':
		return "bzip2"
	case bytes.HasPrefix(head, []byte{0x28, 0xb5, 0x2f, 0xfd}):
		return "zstd"
	case bytes.HasPrefix(head, []byte{'R', 'a', 'r', '!', 0x1a, 0x07}):
		return "rar"
	case len(head) >= 262 && string(head[257:262]) == "ustar":
		return "tar"
	}
	return ""
}

// isLlamafile reports whether a file is an Actually Portable Executable (APE)
// llamafile bundle (code and weights, not weights alone).
func isLlamafile(rel string, head []byte) bool {
	if strings.EqualFold(filepath.Ext(rel), ".llamafile") {
		return true
	}
	return bytes.HasPrefix(head, []byte("MZqFpD")) || bytes.HasPrefix(head, []byte("jartsr"))
}

// torchServeMAR inspects a ZIP file to see if it is a TorchServe .mar archive
// (contains MAR-INF/MANIFEST.json) and returns any .py handler entries inside.
func torchServeMAR(path string) (isMAR bool, pyHandlers []string) {
	zr, err := zip.OpenReader(path)
	if err != nil {
		return false, nil
	}
	defer zr.Close()
	for _, f := range zr.File {
		if f.Name == "MAR-INF/MANIFEST.json" {
			isMAR = true
		}
		if strings.HasSuffix(strings.ToLower(f.Name), ".py") {
			pyHandlers = append(pyHandlers, f.Name)
		}
	}
	sort.Strings(pyHandlers)
	return isMAR, pyHandlers
}

// Inspect runs the inventory check over an artifact and an optional repo
// mirror.
func Inspect(path string, opts Options) checks.Result {
	r := checks.Result{
		Name:     "File inventory and payloads",
		LooksFor: "Hidden files, embedded payloads, unexpected executables",
	}

	var values []string
	var invNote string
	// unscanned says why some values were not scanned; any keeps the row
	// from passing.
	var unscanned []string
	var weightStart, weightEnd int64
	switch {
	case safetensors.IsSafetensors(path):
		sm, err := safetensors.ReadHeader(path)
		if err != nil {
			r.Status = checks.NotTested
			r.Notes = "could not read safetensors header: " + err.Error()
			return r
		}
		for _, v := range sm.Metadata {
			values = append(values, v)
		}
		invNote = fmt.Sprintf("artifact: safetensors header, %d tensors, %d metadata keys", sm.TensorCount, len(sm.MetadataKeys))
		if opts.ScanWeights && sm.DataBytes > 0 {
			weightStart, weightEnd = sm.DataStart, sm.SizeBytes
		}
	case onnx.Sniff(path):
		m, err := onnx.Read(path)
		if err != nil {
			r.Status = checks.NotTested
			r.Notes = "could not read the ONNX model's text: " + reason(err)
			return r
		}
		values = m.Text
		invNote = fmt.Sprintf("artifact: ONNX model, %d text values (%d bytes) from its producer, doc strings, metadata_props, and string attributes, "+
			"and string elements of %d+ bytes; %d shorter string elements counted, not scanned",
			len(m.Text), m.TextBytes, onnx.ArrayScanMin, m.ShortElements)
		if m.TextTruncated {
			unscanned = append(unscanned, "Some text was past the reader's caps, so it was not scanned")
		}
		for _, ep := range m.EPContexts {
			if ep.EmbedMode != 0 && ep.ContextBytes > 0 {
				unscanned = append(unscanned, fmt.Sprintf("%s embeds an execution-provider context of %d bytes (compiled code), which was not scanned", ep.Where, ep.ContextBytes))
			}
		}
	case kerasFile(path) && !isGGUF(path):
		m, err := keras.Read(path)
		if err != nil {
			r.Status = checks.NotTested
			r.Notes = "could not read the Keras model's text: " + reason(err)
			return r
		}
		values = m.Text
		invNote = kerasNote(m)
		if m.TextTruncated {
			unscanned = append(unscanned, "Some text was past the reader's caps, so it was not scanned")
		}
		if m.H5Unread != "" {
			unscanned = append(unscanned, "The weights file's attributes were not read ("+m.H5Unread+")")
		}
	case openvino.Sniff(path):
		m, err := openvino.Read(path)
		if err != nil {
			r.Status = checks.NotTested
			r.Notes = "could not read the OpenVINO IR's text: " + reason(err)
			return r
		}
		values = m.Text
		invNote = fmt.Sprintf("artifact: OpenVINO IR XML, %d distinct text values (%d bytes): every attribute value, element and attribute name, "+
			"text, and comment, rt_info included (its .bin holds tensor data, which is not scanned)", len(m.Text), m.TextBytes)
		if m.TextTruncated {
			unscanned = append(unscanned, "Some text was past the reader's caps, so it was not scanned")
		}
	default:
		inv, err := gguf.Inventory(path)
		if err != nil {
			r.Status = checks.NotTested
			if errors.Is(err, gguf.ErrNotGGUF) {
				r.Notes = "not a GGUF, safetensors, ONNX, OpenVINO IR, HDF5, or .keras artifact; cannot inventory"
			} else {
				r.Notes = "could not read artifact metadata: " + err.Error()
			}
			return r
		}
		values = append(inv.Strings, inv.ArrayStrings...)
		invNote = fmt.Sprintf("artifact: %d metadata keys, %d string bytes, %d string-array elements (%d of %d+ bytes scanned)",
			len(inv.Keys), inv.TotalStrings, inv.ArrayElements, len(inv.ArrayStrings), gguf.ArrayScanMin)
		if inv.Truncated {
			unscanned = append(unscanned, "The metadata inventory reached its cap, so some values were not scanned")
		}
		if opts.ScanWeights {
			if gm, err := gguf.ReadHeader(path); err == nil && gm.SizeBytes > gm.DataOffset {
				weightStart, weightEnd = gm.DataOffset, gm.SizeBytes
			}
		}
	}

	for _, s := range values {
		if m := scriptTag.FindString(s); m != "" {
			r.Findings = append(r.Findings, checks.Finding{
				Pattern: "embedded-script",
				Span:    excerpt(m),
				Detail:  "artifact metadata carries script or shell content",
			})
		}
		if m := base64Blob.FindString(s); m != "" {
			r.Findings = append(r.Findings, checks.Finding{
				Pattern: "embedded-base64-blob",
				Span:    excerpt(m),
				Detail:  "artifact metadata carries a large base64 blob",
			})
		}
		if kind := containerIn([]byte(s)); kind != "" {
			r.Findings = append(r.Findings, checks.Finding{
				Pattern: "embedded-binary",
				Detail:  "artifact metadata contains a " + kind + " container",
			})
		}
	}
	var weightLeads []checks.Finding
	metaLeads := ssrfFindingsInValues(values)
	if opts.ScanWeights && weightEnd > weightStart {
		ws, err := scanWeightBytes(path, weightStart, weightEnd)
		if err != nil {
			unscanned = append(unscanned, "tensor bytes could not be scanned: "+reason(err))
		} else {
			if len(ws.Fails) > 0 {
				r.Findings = append(r.Findings, ws.Fails...)
			}
			weightLeads = ws.Leads
			if len(ws.Fails) == 0 && len(ws.Leads) == 0 {
				invNote += fmt.Sprintf("; tensor bytes scanned (%d bytes across raw, low-order byte lanes, and bit-planes 0-2)", ws.BytesScanned)
			}
		}
	}
	if len(r.Findings) > 0 {
		r.Status = checks.Fail
		r.Notes = fmt.Sprintf("%d embedded payload indicator(s) (%s)", len(r.Findings), invNote)
		return r
	}
	if len(metaLeads) > 0 || len(weightLeads) > 0 {
		r.Status = checks.Lead
		r.Findings = append(metaLeads, weightLeads...)
		switch {
		case len(metaLeads) > 0 && len(weightLeads) > 0:
			r.Notes = fmt.Sprintf("%d metadata SSRF URL lead(s) and %d printable payload lead(s) in tensor bytes (%s). Needs review.", len(metaLeads), len(weightLeads), invNote)
		case len(metaLeads) > 0:
			r.Notes = fmt.Sprintf("%d suspicious SSRF URL lead(s) in artifact metadata (%s). Needs review.", len(metaLeads), invNote)
		default:
			r.Notes = fmt.Sprintf("%d printable payload lead(s) in tensor bytes (%s). Needs review.", len(weightLeads), invNote)
		}
		return r
	}

	// A FAIL above stands on its evidence; without one, an inventory cut off
	// at a cap did not see every value, so it cannot pass.
	if len(unscanned) > 0 {
		r.Status = checks.NotTested
		r.Notes = invNote + ". " + capped(unscanned, 5) + "."
		return r
	}

	artifactNote := invNote + ", no payload indicator"

	if opts.ArtifactOnly {
		r.Status = checks.Pass
		r.Notes = artifactNote
		return r
	}
	if opts.RepoMirror == "" {
		r.Status = checks.NotTested
		r.Notes = artifactNote + ". Repo mirror not provided, so the repo file listing was not inspected."
		return r
	}

	listing, err := scanRepo(opts.RepoMirror, opts.Read)
	if err != nil {
		r.Status = checks.NotTested
		r.Notes = artifactNote + ". Could not read repo mirror " + filepath.Base(opts.RepoMirror) + ": " + reason(err)
		return r
	}
	return listing.grade(r, artifactNote+". ")
}

// isGGUF keeps a GGUF file, which could also hold the HDF5 signature at an
// offset a user block would end at, with the GGUF reader.
func isGGUF(path string) bool {
	ok, err := gguf.IsGGUF(path)
	return ok && err == nil
}

func kerasFile(path string) bool {
	k, _ := keras.Sniff(path)
	return k != keras.None
}

// kerasNote says what the inventory read of a Keras model.
func kerasNote(m *keras.Model) string {
	from := "string attributes and object comments"
	if len(m.Configs) > 0 {
		from = "string attributes, the model config, and object comments"
	}
	what := "Keras HDF5"
	if m.Kind == keras.Archive {
		what = ".keras archive"
		from = "config.json, metadata.json, assets, members Keras does not read, comments, and the weights file's string attributes"
	}
	if m.UserBlock > 0 && m.Kind == keras.HDF5 {
		from += ", and the user block before the HDF5 data"
	}
	return fmt.Sprintf("artifact: %s, %d text values (%d bytes) from %s; %d string-array elements under %d bytes counted, not scanned",
		what, len(m.Text), m.TextBytes, from, m.ShortElements, keras.ArrayScanMin)
}

// repoListing is what scanRepo found in a repo mirror.
type repoListing struct {
	root           string
	findings       []checks.Finding
	leads          []checks.Finding
	archives       []string // archives whose contents were not scanned
	read           []string // archives another check read entry by entry, with what it read
	unread         []string // entries that could not be read, with the reason
	files, scripts int
}

func (l repoListing) note() string {
	n := fmt.Sprintf("repo: %d files, %d scripts inventoried (scripts are expected, not a finding)", l.files, l.scripts)
	if len(l.read) > 0 {
		n += fmt.Sprintf(". %d archive(s) read entry by entry by another check, with no entry left unread: %s", len(l.read), capped(l.read, 5))
	}
	return n
}

// grade sets r from the listing. A native executable is a FAIL on its
// evidence, whatever else went unread. Otherwise a listing that saw no file,
// or left an archive or an entry unread, did not inspect the whole repo, so it
// is NOT_TESTED with each named.
func (l repoListing) grade(r checks.Result, prefix string) checks.Result {
	var unseen []string
	if len(l.archives) > 0 {
		unseen = append(unseen, "Archive contents were not scanned: "+strings.Join(l.archives, ", "))
	}
	if len(l.unread) > 0 {
		unseen = append(unseen, "Could not read: "+capped(l.unread, 10))
	}
	switch {
	case len(l.findings) > 0:
		r.Status = checks.Fail
		r.Findings = append(l.findings, l.leads...)
		r.Notes = prefix + strings.Join(append([]string{l.note()}, unseen...), ". ")
	case len(l.leads) > 0:
		r.Status = checks.Lead
		r.Findings = l.leads
		r.Notes = prefix + strings.Join(append([]string{l.note()}, unseen...), ". ")
	case l.files == 0 && len(l.unread) == 0:
		r.Status = checks.NotTested
		r.Notes = prefix + "Repo mirror " + filepath.Base(l.root) + " holds no files, so the repo file listing was not inspected"
	case len(unseen) > 0:
		r.Status = checks.NotTested
		r.Notes = prefix + strings.Join(append([]string{l.note()}, unseen...), ". ")
	default:
		r.Status = checks.Pass
		r.Notes = prefix + l.note()
	}
	return r
}

// capped joins items, naming at most max and counting the rest.
func capped(items []string, max int) string {
	if len(items) <= max {
		return strings.Join(items, "; ")
	}
	return strings.Join(items[:max], "; ") + fmt.Sprintf("; and %d more", len(items)-max)
}

// scanRepo lists a repo mirror, reading the start of every file whatever its
// name: a script name says nothing about the bytes. A native executable is a
// FAIL. An archive, including every zip-format PyTorch checkpoint, is named as
// unscanned: it is not an executable, but its contents (a pickle, for a
// checkpoint) were not inspected here. The exception is a zip another check
// read entry by entry (read, keyed by slash path): with nothing unread it is
// counted as read, and otherwise it stays unscanned with its unread entries
// named. An entry that cannot be read is named, never skipped. Scripts and
// config files are counted, not failed. A root that is missing, unreadable,
// or not a directory is an error.
// RepoEntry is what the listing rules read of one file: its slash path
// relative to the directory, its first 4 KiB, an error reading them, the
// TorchServe .mar answer when a zip's name or head says it may be one, and
// the SSRF findings when the file is a config those rules scan. A caller that
// holds a file only briefly captures its entry while the file is at hand.
type RepoEntry struct {
	Path   string
	Head   []byte
	Err    error
	MAR    *MARCheck
	Config []checks.Finding
}

// MARCheck is the listing's TorchServe .mar answer for one zip file.
type MARCheck struct {
	IsMAR    bool
	Handlers []string
}

// ListFile reads path as scanRepo reads one file, rel its slash path in the
// directory: its first 4 KiB, and the whole-file checks only a .mar zip or
// an SSRF config needs.
func ListFile(path, rel string) RepoEntry {
	e := RepoEntry{Path: rel}
	head, err := readHead(path)
	if err != nil {
		e.Err = err
		return e
	}
	e.Head = head
	if isLlamafile(rel, head) || executableIn(head) != "" {
		return e
	}
	if kind := archiveIn(head); kind != "" {
		if kind == "zip" && (strings.EqualFold(filepath.Ext(rel), ".mar") || strings.Contains(string(head), "MAR-INF/")) {
			isMAR, handlers := torchServeMAR(path)
			e.MAR = &MARCheck{IsMAR: isMAR, Handlers: handlers}
		}
		return e
	}
	if isConfigForSSRF(rel) {
		e.Config = scanConfigForSSRF(path, rel)
	}
	return e
}

// InspectRepoEntries grades a directory listing from per-file entries in the
// order filepath.WalkDir would visit them. root is named only in the
// empty-listing note, as InspectRepo names it.
func InspectRepoEntries(root string, entries []RepoEntry, read map[string]checks.ArchiveRead) checks.Result {
	r := checks.Result{
		Name:     "File inventory and payloads",
		LooksFor: "Hidden files, embedded payloads, unexpected executables",
	}
	return gradeEntries(root, entries, nil, read).grade(r, "")
}

func gradeEntries(root string, entries []RepoEntry, walkUnread []string, read map[string]checks.ArchiveRead) repoListing {
	l := repoListing{root: root, unread: append([]string(nil), walkUnread...)}
	for _, e := range entries {
		rel := e.Path
		if e.Err != nil {
			l.unread = append(l.unread, rel+": "+reason(e.Err))
			continue
		}
		head := e.Head
		l.files++
		if isLlamafile(rel, head) {
			l.archives = append(l.archives, fmt.Sprintf("%s (llamafile: code and weights, not weights alone)", rel))
			continue
		}
		if kind := executableIn(head); kind != "" {
			l.findings = append(l.findings, checks.Finding{
				Pattern: "repo-binary",
				Span:    rel,
				Detail:  fmt.Sprintf("repo file %q is a native executable (%s)", rel, kind),
			})
			continue
		}
		if kind := archiveIn(head); kind != "" {
			if kind == "zip" && (strings.EqualFold(filepath.Ext(rel), ".mar") || strings.Contains(string(head), "MAR-INF/")) &&
				e.MAR != nil && e.MAR.IsMAR {
				if len(e.MAR.Handlers) > 0 {
					l.leads = append(l.leads, checks.Finding{
						Pattern: "torchserve-mar-handler",
						Span:    fmt.Sprintf("%s (%s)", rel, strings.Join(e.MAR.Handlers, ", ")),
						Detail:  "TorchServe .mar archive carries Python handler code (code and weights, not weights alone)",
					})
				}
				l.archives = append(l.archives, fmt.Sprintf("%s (TorchServe .mar: code and weights, not weights alone)", rel))
				continue
			}
			a, ok := read[rel]
			switch {
			case !ok || kind != "zip":
				l.archives = append(l.archives, fmt.Sprintf("%s (%s)", rel, kind))
			case len(a.Unread) > 0:
				l.archives = append(l.archives, fmt.Sprintf("%s (%s; the %s did not read %s)", rel, kind, a.By, capped(a.Unread, 5)))
			default:
				l.read = append(l.read, fmt.Sprintf("%s (%s: %s)", rel, a.By, a.Read))
			}
			continue
		}
		switch strings.ToLower(filepath.Ext(rel)) {
		case ".py", ".sh", ".js", ".rb":
			l.scripts++ // inventoried, not a failure: model repos ship these
		}
		l.leads = append(l.leads, e.Config...)
	}
	sort.Strings(l.archives)
	sort.Strings(l.read)
	sort.Strings(l.unread)
	return l
}

func scanRepo(root string, read map[string]checks.ArchiveRead) (repoListing, error) {
	l := repoListing{root: root}
	resolved, err := filepath.EvalSymlinks(root)
	if err != nil {
		return l, err
	}
	if fi, err := os.Stat(resolved); err != nil {
		return l, err
	} else if !fi.IsDir() {
		return l, errors.New("not a directory")
	}

	var entries []RepoEntry
	var walkUnread []string
	err = filepath.WalkDir(resolved, func(path string, d fs.DirEntry, err error) error {
		rel, _ := filepath.Rel(resolved, path)
		rel = filepath.ToSlash(rel)
		if err != nil {
			if path == resolved {
				return err
			}
			walkUnread = append(walkUnread, rel+": "+reason(err))
			return nil
		}
		if d.IsDir() {
			return nil
		}
		entries = append(entries, ListFile(path, rel))
		return nil
	})
	if err != nil {
		return l, err
	}
	return gradeEntries(root, entries, walkUnread, read), nil
}

// readHead reads the first 4 KiB of a regular file, following a symlink. A
// named pipe or device is not read: opening one can block, and it holds no
// file a loader would load.
func readHead(path string) ([]byte, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	head := make([]byte, 4096)
	n, err := io.ReadFull(f, head)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, err
	}
	return head[:n], nil
}

// reason is an error's cause without the path the note already names.
func reason(err error) string {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Err.Error()
	}
	return err.Error()
}

func excerpt(s string) string {
	const max = 60
	if len(s) > max {
		return s[:max] + "..."
	}
	return s
}

// unparsedExt maps the extensions of model and serialization formats Socair
// does not parse to a format name. These are the files that can carry
// weights or code and that no check examined.
var unparsedExt = map[string]string{
	".onnx": "ONNX (not this artifact)", ".h5": "Keras/HDF5 (not this artifact)", ".hdf5": "Keras/HDF5 (not this artifact)", ".keras": "Keras (not this artifact)",
	".pb": "TensorFlow graph or SavedModel", ".tflite": "TensorFlow Lite", ".nemo": "NeMo archive",
	".npy": "NumPy", ".npz": "NumPy", ".joblib": "joblib", ".msgpack": "Flax msgpack",
	".pkl": "pickle (not this artifact)", ".pickle": "pickle (not this artifact)",
	".pt": "PyTorch checkpoint (not this artifact)", ".pth": "PyTorch checkpoint (not this artifact)",
	".bin": "binary weights or PyTorch checkpoint (not this artifact)", ".ckpt": "checkpoint (not this artifact)",
	".llamafile": "llamafile", ".mlmodel": "Core ML", ".engine": "TensorRT engine", ".plan": "TensorRT engine",
	".gguf": "GGUF (not this artifact)", ".safetensors": "safetensors (not this artifact)",
}

// UnparsedFormats lists the files in a repo mirror, other than the attested
// artifact, whose format can carry weights or code and that this scan did not
// parse, grouped by format and sorted. The attestation covers one artifact;
// this is what a reader needs to know sits beside it unexamined.
func UnparsedFormats(root, artifactName string) ([]string, error) {
	byFormat := map[string][]string{}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if d.Name() == artifactName {
			return nil
		}
		if f, ok := unparsedExt[strings.ToLower(filepath.Ext(path))]; ok {
			rel, _ := filepath.Rel(root, path)
			byFormat[f] = append(byFormat[f], filepath.ToSlash(rel))
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(byFormat))
	for f, files := range byFormat {
		sort.Strings(files)
		shown := files
		more := ""
		if len(files) > 5 {
			shown, more = files[:5], fmt.Sprintf(" and %d more", len(files)-5)
		}
		out = append(out, fmt.Sprintf("%s: %s%s", f, strings.Join(shown, ", "), more))
	}
	sort.Strings(out)
	return out, nil
}

// InspectRepo is the repo side alone: the file listing of a model directory,
// for a directory scan whose weights have no metadata to inventory (pickle
// checkpoints, for example). A native executable FAILs; an archive is named
// as unscanned unless read holds it with nothing unread, as for Options.Read.
func InspectRepo(root string, read map[string]checks.ArchiveRead) checks.Result {
	r := checks.Result{
		Name:     "File inventory and payloads",
		LooksFor: "Hidden files, embedded payloads, unexpected executables",
	}
	listing, err := scanRepo(root, read)
	if err != nil {
		r.Status = checks.NotTested
		r.Notes = "could not list the directory: " + reason(err)
		return r
	}
	return listing.grade(r, "")
}
