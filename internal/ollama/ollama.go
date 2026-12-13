// Package ollama resolves, verifies, and materializes models from an Ollama
// local store (<root>/manifests/... and <root>/blobs/sha256-<hex>).
//
// Ollama stores each pulled model as an OCI-style JSON manifest pointing to
// content-addressed blobs: weights (GGUF or safetensors), a Go text/template
// chat template, optional system prompt, parameters JSON, license, projector,
// and adapter layers. Every blob's size and SHA-256 digest are verified
// against the manifest while copying, so a tampered or truncated blob is
// refused before any scan or staging completes.
package ollama

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

const (
	DefaultRegistry  = "registry.ollama.ai"
	DefaultNamespace = "library"
	DefaultTag       = "latest"

	// Media types Ollama writes in its OCI manifests.
	MediaModel     = "application/vnd.ollama.image.model"
	MediaTemplate  = "application/vnd.ollama.image.template"
	MediaSystem    = "application/vnd.ollama.image.system"
	MediaParams    = "application/vnd.ollama.image.params"
	MediaLicense   = "application/vnd.ollama.image.license"
	MediaProjector = "application/vnd.ollama.image.projector"
	MediaAdapter   = "application/vnd.ollama.image.adapter"
	MediaMessages  = "application/vnd.ollama.image.messages"

	// maxManifestBytes bounds an Ollama manifest JSON read.
	maxManifestBytes = 1 << 20
)

var (
	sha256DigestRe = regexp.MustCompile(`^sha256:([0-9a-f]{64})$`)
	segRe          = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	tagRe          = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$`)
)

// Ref is a normalized Ollama model reference: registry/namespace/model:tag.
type Ref struct {
	Registry  string `json:"registry"`
	Namespace string `json:"namespace"`
	Model     string `json:"model"`
	Tag       string `json:"tag"`
}

// String formats Ref in Ollama's canonical shorthand (omitting the default
// registry and library namespace).
func (r Ref) String() string {
	base := r.Model
	if r.Registry == DefaultRegistry && r.Namespace == DefaultNamespace {
		return base + ":" + r.Tag
	}
	if r.Registry == DefaultRegistry {
		return r.Namespace + "/" + base + ":" + r.Tag
	}
	return r.Registry + "/" + r.Namespace + "/" + base + ":" + r.Tag
}

// FullString returns registry/namespace/model:tag.
func (r Ref) FullString() string {
	return r.Registry + "/" + r.Namespace + "/" + r.Model + ":" + r.Tag
}

// SafeDirName returns a single filesystem-safe directory name for staging.
func (r Ref) SafeDirName() string {
	s := strings.NewReplacer("/", "_", ":", "_", " ", "_").Replace(r.String())
	if s == "" || s == "." || s == ".." {
		return "ollama-model"
	}
	return s
}

// ParseRef parses an Ollama model name such as "llama3.2", "llama3.2:3b",
// "org/model:tag", or "hf.co/org/model:Q4_K_M".
func ParseRef(raw string) (Ref, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return Ref{}, errors.New("empty Ollama model reference")
	}
	if strings.ContainsAny(s, "\\\x00 \t\r\n") {
		return Ref{}, fmt.Errorf("invalid Ollama model reference %q", raw)
	}

	// Split optional :tag on the last path component only (a registry host may
	// carry a :port, e.g. localhost:5000/org/model:v1).
	tag := DefaultTag
	lastSlash := strings.LastIndex(s, "/")
	if colon := strings.LastIndex(s, ":"); colon > lastSlash {
		tag = s[colon+1:]
		s = s[:colon]
		if tag == "" {
			return Ref{}, fmt.Errorf("empty tag in Ollama model reference %q", raw)
		}
	}

	parts := strings.Split(s, "/")
	var r Ref
	switch len(parts) {
	case 1:
		r = Ref{Registry: DefaultRegistry, Namespace: DefaultNamespace, Model: parts[0], Tag: tag}
	case 2:
		r = Ref{Registry: DefaultRegistry, Namespace: parts[0], Model: parts[1], Tag: tag}
	case 3:
		r = Ref{Registry: parts[0], Namespace: parts[1], Model: parts[2], Tag: tag}
	default:
		return Ref{}, fmt.Errorf("invalid Ollama model reference %q: expected [registry/][namespace/]model[:tag]", raw)
	}

	if err := validateSegment("registry", r.Registry, true); err != nil {
		return Ref{}, err
	}
	if err := validateSegment("namespace", r.Namespace, false); err != nil {
		return Ref{}, err
	}
	if err := validateSegment("model", r.Model, false); err != nil {
		return Ref{}, err
	}
	if !tagRe.MatchString(r.Tag) || r.Tag == "." || r.Tag == ".." {
		return Ref{}, fmt.Errorf("invalid tag %q in Ollama model reference", r.Tag)
	}
	return r, nil
}

func validateSegment(kind, val string, allowColon bool) error {
	if val == "" || val == "." || val == ".." || strings.Contains(val, "..") {
		return fmt.Errorf("invalid %s %q in Ollama model reference", kind, val)
	}
	if !allowColon && strings.Contains(val, ":") {
		return fmt.Errorf("invalid %s %q in Ollama model reference", kind, val)
	}
	if !segRe.MatchString(val) {
		return fmt.Errorf("invalid %s %q in Ollama model reference", kind, val)
	}
	return nil
}

// DefaultDir resolves the Ollama models root directory.
func DefaultDir() string {
	if d := strings.TrimSpace(os.Getenv("SOCAIR_OLLAMA_MODELS")); d != "" {
		return d
	}
	if d := strings.TrimSpace(os.Getenv("OLLAMA_MODELS")); d != "" {
		return d
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".ollama", "models")
}

// Manifest is an Ollama OCI-style model manifest.
type Manifest struct {
	SchemaVersion int     `json:"schemaVersion"`
	MediaType     string  `json:"mediaType"`
	Config        *Layer  `json:"config,omitempty"`
	Layers        []Layer `json:"layers"`
}

// Layer is one content-addressed blob descriptor in an Ollama manifest.
type Layer struct {
	MediaType string `json:"mediaType"`
	Digest    string `json:"digest"`
	Size      int64  `json:"size"`
	From      string `json:"from,omitempty"`
}

// ManifestPath resolves the on-disk manifest path for ref under root, refusing
// any path that escapes <root>/manifests.
func ManifestPath(root string, ref Ref) (string, error) {
	if strings.TrimSpace(root) == "" {
		return "", errors.New("no Ollama models directory (set OLLAMA_MODELS or SOCAIR_OLLAMA_MODELS)")
	}
	base := filepath.Join(root, "manifests")
	p := filepath.Join(base, ref.Registry, ref.Namespace, ref.Model, ref.Tag)
	if !inside(base, p) {
		return "", fmt.Errorf("ollama manifest path for %s escapes %s", ref.String(), base)
	}
	return p, nil
}

// BlobPath resolves a sha256:<hex> digest to <root>/blobs/sha256-<hex>,
// refusing malformed digests or paths escaping <root>/blobs.
func BlobPath(root, digest string) (string, string, error) {
	m := sha256DigestRe.FindStringSubmatch(strings.TrimSpace(digest))
	if m == nil {
		return "", "", fmt.Errorf("invalid blob digest %q (want sha256:<64 hex>)", digest)
	}
	hexSum := m[1]
	base := filepath.Join(root, "blobs")
	p := filepath.Join(base, "sha256-"+hexSum)
	if !inside(base, p) {
		return "", "", fmt.Errorf("blob path for %s escapes %s", digest, base)
	}
	return p, hexSum, nil
}

// ReadManifest reads and validates the manifest for ref under root, returning
// the parsed manifest, its raw bytes, and the manifest's own SHA-256 hex.
func ReadManifest(root string, ref Ref) (*Manifest, []byte, string, error) {
	p, err := ManifestPath(root, ref)
	if err != nil {
		return nil, nil, "", err
	}
	fi, err := os.Stat(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil, "", fmt.Errorf("no Ollama manifest for %s under %s", ref.String(), root)
		}
		return nil, nil, "", fmt.Errorf("read Ollama manifest %s: %w", ref.String(), err)
	}
	if !fi.Mode().IsRegular() {
		return nil, nil, "", fmt.Errorf("ollama manifest for %s is not a regular file", ref.String())
	}
	if fi.Size() > maxManifestBytes {
		return nil, nil, "", fmt.Errorf("ollama manifest for %s is %d bytes, over the %d-byte limit", ref.String(), fi.Size(), maxManifestBytes)
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return nil, nil, "", fmt.Errorf("read Ollama manifest %s: %w", ref.String(), err)
	}
	var m Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, nil, "", fmt.Errorf("parse Ollama manifest %s: %w", ref.String(), err)
	}
	if len(m.Layers) == 0 {
		return nil, nil, "", fmt.Errorf("ollama manifest %s has no layers", ref.String())
	}
	if m.Config != nil && m.Config.Digest != "" {
		if _, _, err := BlobPath(root, m.Config.Digest); err != nil {
			return nil, nil, "", fmt.Errorf("ollama manifest %s config: %w", ref.String(), err)
		}
		if m.Config.Size < 0 {
			return nil, nil, "", fmt.Errorf("ollama manifest %s config has negative size %d", ref.String(), m.Config.Size)
		}
	}
	for i, l := range m.Layers {
		if _, _, err := BlobPath(root, l.Digest); err != nil {
			return nil, nil, "", fmt.Errorf("ollama manifest %s layer %d (%s): %w", ref.String(), i, l.MediaType, err)
		}
		if l.Size < 0 {
			return nil, nil, "", fmt.Errorf("ollama manifest %s layer %d (%s) has negative size %d", ref.String(), i, l.MediaType, l.Size)
		}
	}
	sum := sha256.Sum256(raw)
	return &m, raw, hex.EncodeToString(sum[:]), nil
}

// Materialized describes an Ollama model verified and materialized into a
// directory suitable for Socair's model-directory scanner.
type Materialized struct {
	Ref            Ref
	ManifestSHA256 string
	Files          []MaterializedFile
	TotalBytes     int64
}

// MaterializedFile maps one materialized file in the staged directory back to
// its Ollama manifest layer.
type MaterializedFile struct {
	Name      string
	MediaType string
	SHA256    string
	Size      int64
}

// Materialize reads the manifest for ref under root, verifies every blob's
// size and SHA-256 digest while copying into dstDir, and writes the verified
// layers under deterministic names that Socair's directory scanner inspects:
//   - weights (model / projector / adapter) with format extension from magic bytes
//   - template layer as ollama_template.gotmpl (or .jinja if Jinja syntax)
//   - system layer as ollama_system.txt
//   - params layer as ollama_params.json
//   - license layer as LICENSE
//   - config blob as ollama_config.json
//   - manifest JSON as ollama_manifest.json
//   - any other media type as ollama_layer_<n>_<short>.bin (never skipped)
//
// If any blob is missing, escapes the blobs directory, or fails its size or
// SHA-256 check, Materialize fails immediately without leaving partial state
// unmarked.
func Materialize(root string, ref Ref, dstDir string) (*Materialized, error) {
	m, rawManifest, manifestSHA, err := ReadManifest(root, ref)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dstDir, 0o755); err != nil {
		return nil, fmt.Errorf("create Ollama staging dir: %w", err)
	}

	out := &Materialized{
		Ref:            ref,
		ManifestSHA256: manifestSHA,
	}

	// Write the manifest itself so it is part of the model directory inventory.
	manifestDst := filepath.Join(dstDir, "ollama_manifest.json")
	if err := os.WriteFile(manifestDst, rawManifest, 0o444); err != nil {
		return nil, fmt.Errorf("write ollama_manifest.json: %w", err)
	}
	out.Files = append(out.Files, MaterializedFile{
		Name:      "ollama_manifest.json",
		MediaType: m.MediaType,
		SHA256:    manifestSHA,
		Size:      int64(len(rawManifest)),
	})
	out.TotalBytes += int64(len(rawManifest))

	// Verify and copy optional config blob.
	if m.Config != nil && m.Config.Digest != "" {
		mf, err := copyVerifiedBlob(root, *m.Config, dstDir, "ollama_config.json")
		if err != nil {
			return nil, fmt.Errorf("ollama %s config blob: %w", ref.String(), err)
		}
		out.Files = append(out.Files, mf)
		out.TotalBytes += mf.Size
	}

	// Verify and copy every layer in order, disambiguating duplicate media types.
	counts := map[string]int{}
	for i, l := range m.Layers {
		srcPath, hexSum, err := BlobPath(root, l.Digest)
		if err != nil {
			return nil, fmt.Errorf("ollama %s layer %d (%s): %w", ref.String(), i, l.MediaType, err)
		}
		name, err := layerFileName(srcPath, l.MediaType, hexSum, i, counts)
		if err != nil {
			return nil, fmt.Errorf("ollama %s layer %d (%s): %w", ref.String(), i, l.MediaType, err)
		}
		mf, err := copyVerifiedBlob(root, l, dstDir, name)
		if err != nil {
			return nil, fmt.Errorf("ollama %s layer %d (%s): %w", ref.String(), i, l.MediaType, err)
		}
		out.Files = append(out.Files, mf)
		out.TotalBytes += mf.Size
	}

	return out, nil
}

// copyVerifiedBlob copies one blob from <root>/blobs/sha256-<hex> into
// dstDir/name, hashing while copying and refusing any size or SHA-256 mismatch.
func copyVerifiedBlob(root string, l Layer, dstDir, name string) (MaterializedFile, error) {
	srcPath, wantHex, err := BlobPath(root, l.Digest)
	if err != nil {
		return MaterializedFile{}, err
	}
	fi, err := os.Lstat(srcPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return MaterializedFile{}, fmt.Errorf("missing blob %s", l.Digest)
		}
		return MaterializedFile{}, fmt.Errorf("stat blob %s: %w", l.Digest, err)
	}
	if !fi.Mode().IsRegular() {
		return MaterializedFile{}, fmt.Errorf("blob %s is not a regular file", l.Digest)
	}
	if l.Size > 0 && fi.Size() != l.Size {
		return MaterializedFile{}, fmt.Errorf("blob %s size mismatch: manifest declares %d bytes, blob has %d bytes", l.Digest, l.Size, fi.Size())
	}

	in, err := os.Open(srcPath)
	if err != nil {
		return MaterializedFile{}, fmt.Errorf("open blob %s: %w", l.Digest, err)
	}
	defer in.Close()

	dstPath := filepath.Join(dstDir, name)
	out, err := os.OpenFile(dstPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o444)
	if err != nil {
		return MaterializedFile{}, fmt.Errorf("create staged file %s: %w", name, err)
	}

	h := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(out, h), in)
	closeErr := out.Close()
	if copyErr != nil {
		_ = os.Remove(dstPath)
		return MaterializedFile{}, fmt.Errorf("copy blob %s: %w", l.Digest, copyErr)
	}
	if closeErr != nil {
		_ = os.Remove(dstPath)
		return MaterializedFile{}, fmt.Errorf("close %s: %w", name, closeErr)
	}
	if l.Size > 0 && n != l.Size {
		_ = os.Remove(dstPath)
		return MaterializedFile{}, fmt.Errorf("blob %s size mismatch while reading: manifest declares %d bytes, read %d bytes", l.Digest, l.Size, n)
	}
	gotHex := hex.EncodeToString(h.Sum(nil))
	if gotHex != wantHex {
		_ = os.Remove(dstPath)
		return MaterializedFile{}, fmt.Errorf("blob digest mismatch for %s: manifest declares sha256:%s, actual bytes are sha256:%s", l.MediaType, wantHex, gotHex)
	}
	return MaterializedFile{
		Name:      name,
		MediaType: l.MediaType,
		SHA256:    gotHex,
		Size:      n,
	}, nil
}

// layerFileName picks a deterministic filename for an Ollama layer so Socair's
// directory scanner routes weights, templates, params, system prompts, and
// licenses to the right checks without losing unexpected layers.
func layerFileName(srcPath, mediaType, hexSum string, idx int, counts map[string]int) (string, error) {
	counts[mediaType]++
	n := counts[mediaType]
	suffix := func(base, ext string) string {
		if n == 1 {
			return base + ext
		}
		return fmt.Sprintf("%s-%d%s", base, n, ext)
	}

	switch mediaType {
	case MediaModel:
		ext, err := detectWeightExt(srcPath)
		if err != nil {
			return "", err
		}
		return suffix("model", ext), nil
	case MediaProjector:
		ext, err := detectWeightExt(srcPath)
		if err != nil {
			return "", err
		}
		return suffix("projector", ext), nil
	case MediaAdapter:
		ext, err := detectWeightExt(srcPath)
		if err != nil {
			return "", err
		}
		return suffix("adapter_model", ext), nil
	case MediaTemplate:
		return suffix("ollama_template", ".gotmpl"), nil
	case MediaSystem:
		return suffix("ollama_system", ".txt"), nil
	case MediaParams:
		return suffix("ollama_params", ".json"), nil
	case MediaLicense:
		if n == 1 {
			return "LICENSE", nil
		}
		return fmt.Sprintf("LICENSE-%d", n), nil
	case MediaMessages:
		return suffix("ollama_messages", ".json"), nil
	default:
		short := hexSum
		if len(short) > 12 {
			short = short[:12]
		}
		return fmt.Sprintf("ollama_layer_%d_%s.bin", idx, short), nil
	}
}

// detectWeightExt inspects the first 16 bytes of a weight blob to assign its
// container extension accurately (.gguf, .safetensors, or .bin fallback).
func detectWeightExt(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	var head [16]byte
	n, err := f.Read(head[:])
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	if n >= 4 && string(head[:4]) == "GGUF" {
		return ".gguf", nil
	}
	// Safetensors begins with a little-endian uint64 header length followed by '{'.
	if n >= 9 && head[8] == '{' {
		return ".safetensors", nil
	}
	return ".bin", nil
}

// ModelEntry summarizes one model found in an Ollama store's manifests tree.
type ModelEntry struct {
	Ref            Ref
	ManifestPath   string
	ManifestSHA256 string
	TotalBytes     int64
	LayerCount     int
	HasTemplate    bool
	HasSystem      bool
	MissingBlobs   int
}

// List enumerates every manifest under <root>/manifests. If the manifests
// directory does not exist, List returns an empty slice and nil error.
func List(root string) ([]ModelEntry, error) {
	if strings.TrimSpace(root) == "" {
		return nil, nil
	}
	manifestsRoot := filepath.Join(root, "manifests")
	fi, err := os.Stat(manifestsRoot)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	if !fi.IsDir() {
		return nil, nil
	}

	var entries []ModelEntry
	err = filepath.WalkDir(manifestsRoot, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil || d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(manifestsRoot, p)
		if err != nil {
			return nil
		}
		parts := strings.Split(filepath.ToSlash(rel), "/")
		if len(parts) != 4 {
			return nil
		}
		ref := Ref{Registry: parts[0], Namespace: parts[1], Model: parts[2], Tag: parts[3]}
		m, _, msha, err := ReadManifest(root, ref)
		if err != nil {
			return nil
		}
		e := ModelEntry{
			Ref:            ref,
			ManifestPath:   p,
			ManifestSHA256: msha,
			LayerCount:     len(m.Layers),
		}
		for _, l := range m.Layers {
			e.TotalBytes += l.Size
			switch l.MediaType {
			case MediaTemplate:
				e.HasTemplate = true
			case MediaSystem:
				e.HasSystem = true
			}
			if bp, _, berr := BlobPath(root, l.Digest); berr != nil {
				e.MissingBlobs++
			} else if _, serr := os.Stat(bp); serr != nil {
				e.MissingBlobs++
			}
		}
		entries = append(entries, e)
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Ref.FullString() < entries[j].Ref.FullString()
	})
	return entries, nil
}

func inside(base, target string) bool {
	absBase, err1 := filepath.Abs(base)
	absTarget, err2 := filepath.Abs(target)
	if err1 != nil || err2 != nil {
		return false
	}
	rel, err := filepath.Rel(absBase, absTarget)
	if err != nil {
		return false
	}
	return rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator))
}
