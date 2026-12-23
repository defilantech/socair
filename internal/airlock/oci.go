package airlock

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/defilantech/socair/internal/attest"
	"github.com/defilantech/socair/internal/ociattest"
	"github.com/defilantech/socair/internal/registry"
	"github.com/defilantech/socair/internal/report"
)

// OCI serves the clean store's admitted models over a read-only subset of the
// OCI Distribution Specification v1.1 and the Referrers API
// (docs/oci-endpoint.md).
//
//	GET|HEAD /v2/                                 API version check
//	GET|HEAD /v2/_catalog                         admitted repositories
//	GET|HEAD /v2/{name}/tags/list                 admitted tags
//	GET|HEAD /v2/{name}/manifests/{reference}     ModelPack or referrer manifest (and referrers tag fallback)
//	GET|HEAD /v2/{name}/blobs/{digest}            model file, config, or attestation blob (Range supported)
//	GET|HEAD /v2/{name}/referrers/{digest}        OCI Referrers API (?artifactType=...)
//	GET|HEAD /api/health                          store readiness check
//
// Like Hub, it serves an entry only while the store admits it (AdmittedEntry,
// re-derived on every request), opens only attested files beneath clean/<id>/
// via os.Root, verifies file hashes while streaming, and never writes to the
// store or activity log.
type OCI struct {
	store *Store
	opts  OCIOptions
	now   func() time.Time

	mu    sync.Mutex
	index []ociIndexEntry
	built time.Time

	vmu      sync.Mutex
	verified map[hubFileKey]hubFileState
}

// OCIOptions configures an OCI clean-store endpoint.
type OCIOptions struct {
	// AuthorizedOnly serves authorized entries only, never one promoted with
	// conditions.
	AuthorizedOnly bool
	// AllowAnyHost serves requests whatever their Host header. Off, only a
	// loopback Host is served, preventing DNS rebinding from a web page.
	// ServeOCI sets it for a non-loopback bind.
	AllowAnyHost bool
	// Refresh is how long the repo-id index is reused before it is rebuilt.
	// Admission itself is re-derived on every request. Zero means
	// DefaultOCIRefresh.
	Refresh time.Duration
	// Log receives one line per request and why a model was not served.
	// Nil discards them.
	Log io.Writer
}

const (
	// DefaultOCIAddr is where the OCI endpoint binds unless told otherwise.
	DefaultOCIAddr = "127.0.0.1:8082"
	// DefaultOCIRefresh is how long the repo-id index is reused.
	DefaultOCIRefresh = 5 * time.Second

	// ModelPack artifact and layer media types (CNCF ModelPack v1; matched by
	// ociattest.MatchLayers).
	ociModelManifestArtifactType = "application/vnd.cncf.model.manifest.v1+json"
	ociModelConfigMediaType      = "application/vnd.cncf.model.config.v1+json"
	ociLayerWeight               = "application/vnd.cncf.model.weight.v1.raw"
	ociLayerConfig               = "application/vnd.cncf.model.weight.config.v1.raw"
	ociLayerDoc                  = "application/vnd.cncf.model.doc.v1.raw"
	ociLayerCode                 = "application/vnd.cncf.model.code.v1.raw"

	// Annotation keys written on synthesized manifests and referrers.
	ociAnnotationSubject        = "ai.socair.subject"
	ociAnnotationPromotionState = "ai.socair.promotion-state"
)

var (
	ociComponent = regexp.MustCompile(`^[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*$`)
	ociTag       = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`)
)

// NewOCI returns a read-only OCI distribution endpoint over the store s.
func NewOCI(s *Store, o OCIOptions) *OCI {
	if o.Refresh <= 0 {
		o.Refresh = DefaultOCIRefresh
	}
	if o.Log == nil {
		o.Log = io.Discard
	}
	return &OCI{store: s, opts: o, now: func() time.Time { return now() }, verified: map[hubFileKey]hubFileState{}}
}

// CheckOCIAddr reports whether the OCI endpoint may bind addr. It has no
// authentication, so a non-loopback address requires allowPublic.
func CheckOCIAddr(addr string, allowPublic bool) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("oci address %q: %v", addr, err)
	}
	if loopbackName(host) || allowPublic {
		return nil
	}
	return fmt.Errorf("refusing to bind %s: the OCI endpoint has no authentication. Bind loopback, or pass --allow-public and let a network policy decide who reaches it", addr)
}

// ServeOCI runs the OCI endpoint on addr. It refuses a non-loopback address
// unless allowPublic is set, and logs which models it serves.
func ServeOCI(addr string, s *Store, o OCIOptions, allowPublic bool) error {
	if err := CheckOCIAddr(addr, allowPublic); err != nil {
		return err
	}
	host, _, _ := net.SplitHostPort(addr)
	if !loopbackName(host) {
		o.AllowAnyHost = true
	}
	h := NewOCI(s, o)
	h.Announce()
	srv := &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		IdleTimeout:       120 * time.Second,
		// No WriteTimeout: a multi-GB model blob that keeps moving must finish.
	}
	return srv.ListenAndServe()
}

// Announce logs every clean entry: how each admitted one is addressed over
// OCI, and why each other one is not served.
func (o *OCI) Announce() {
	ok, not, err := o.store.AdmittedEntries(o.now())
	if err != nil {
		fmt.Fprintf(o.opts.Log, "oci: %v\n", err)
		return
	}
	fmt.Fprintf(o.opts.Log, "oci: %d admitted model(s) in %s\n", len(ok), o.store.cleanRoot())
	for _, a := range ok {
		names := HashNamespace + "/" + a.ID
		if r := ociRepoID(a); r != "" {
			names = r + " and " + names
		}
		state := strings.ReplaceAll(a.State, "_", " ")
		if !a.Expires.IsZero() {
			state += " until " + a.Expires.UTC().Format(time.RFC3339)
		}
		if o.opts.AuthorizedOnly && a.State != report.StateAuthorized {
			fmt.Fprintf(o.opts.Log, "oci:   not served: %s (%s; --authorized-only)\n", names, state)
			continue
		}
		fmt.Fprintf(o.opts.Log, "oci:   %s at revision %s, %d file(s), %s\n", names, a.Revision(), len(a.Files), state)
	}
	for _, n := range not {
		fmt.Fprintf(o.opts.Log, "oci:   not served: %v\n", n)
	}
}

func (o *OCI) logf(format string, args ...any) {
	fmt.Fprintf(o.opts.Log, "oci: "+format+"\n", args...)
}

// ociRepoID returns the lowercased OCI repository name (org/name) for an
// admitted entry, or "" if its attestation records none or cannot be
// represented as a valid two-segment OCI repository name outside sha256/.
func ociRepoID(a *Admitted) string {
	r := strings.ToLower(a.RepoID())
	if r == "" {
		return ""
	}
	org, name, ok := strings.Cut(r, "/")
	if !ok || org == HashNamespace || !ociComponent.MatchString(org) || !ociComponent.MatchString(name) {
		return ""
	}
	return org + "/" + name
}

type ociIndexEntry struct {
	id   string
	repo string
}

// candidates returns entry IDs last seen admitted under repo (a lowercased
// org/name). Admission is re-derived per request.
func (o *OCI) candidates(repo string, at time.Time) []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.index == nil || at.Sub(o.built) >= o.opts.Refresh || at.Before(o.built) {
		ok, _, err := o.store.AdmittedEntries(at)
		if err != nil {
			o.logf("index: %v", err)
		} else {
			idx := make([]ociIndexEntry, 0, len(ok))
			for _, a := range ok {
				if r := ociRepoID(a); r != "" {
					idx = append(idx, ociIndexEntry{id: a.ID, repo: r})
				}
			}
			o.index, o.built = idx, at
		}
	}
	var ids []string
	for _, e := range o.index {
		if e.repo == repo {
			ids = append(ids, e.id)
		}
	}
	return ids
}

// repoEntries resolves an OCI repository name (org/name or sha256/<hash>) to
// its currently admitted entries, re-deriving each entry's admission at at.
func (o *OCI) repoEntries(repo string, at time.Time) []*Admitted {
	org, name, ok := strings.Cut(repo, "/")
	if !ok || !ociComponent.MatchString(org) || !ociComponent.MatchString(name) {
		return nil
	}
	var ids []string
	if org == HashNamespace {
		if hexSHA256.MatchString(name) {
			ids = []string{name}
		}
	} else {
		ids = o.candidates(repo, at)
	}
	var entries []*Admitted
	for _, id := range ids {
		a, err := o.store.AdmittedEntry(id, at)
		switch {
		case err != nil:
			if !errors.Is(err, ErrNoModel) {
				o.logf("not served: %s: %v", repo, err)
			}
			continue
		case org != HashNamespace && ociRepoID(a) != repo:
			continue
		case o.opts.AuthorizedOnly && a.State != report.StateAuthorized:
			o.logf("not served: %s: clean entry %s is %s, and --authorized-only is set", repo, shortSHA(a.ID), a.State)
			continue
		}
		entries = append(entries, a)
	}
	return entries
}

// ServeHTTP answers one OCI distribution or health request. Only GET and HEAD
// are allowed.
func (o *OCI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rec := &hubRecorder{ResponseWriter: w, status: http.StatusOK}
	defer func() {
		o.logf("%s %q %d %d", r.Method, r.URL.EscapedPath(), rec.status, rec.n)
	}()
	rec.Header().Set("X-Content-Type-Options", "nosniff")
	if !o.opts.AllowAnyHost && !loopbackHost(r.Host) {
		writeOCIError(rec, r, http.StatusForbidden, "DENIED", "host "+r.Host+" is not a loopback address")
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		rec.Header().Set("Allow", "GET, HEAD")
		rec.Header().Set("Docker-Distribution-API-Version", "registry/2.0")
		writeOCIError(rec, r, http.StatusMethodNotAllowed, "UNSUPPORTED", r.Method+" is not allowed here; the OCI endpoint is read-only")
		return
	}
	raw := r.URL.EscapedPath()
	if !strings.HasPrefix(raw, "/") {
		writeOCIError(rec, r, http.StatusBadRequest, "UNSUPPORTED", "bad request path")
		return
	}
	if raw == "/api/health" {
		o.health(rec, r)
		return
	}
	rec.Header().Set("Docker-Distribution-API-Version", "registry/2.0")
	if raw == "/v2" || raw == "/v2/" {
		writeOCIBytes(rec, r, http.StatusOK, "application/json", []byte("{}"))
		return
	}
	if raw == "/v2/_catalog" {
		o.catalog(rec, r)
		return
	}
	if !strings.HasPrefix(raw, "/v2/") {
		writeOCIError(rec, r, http.StatusNotFound, "NAME_UNKNOWN", "no such route")
		return
	}

	repo, op, ref, ok := parseOCIPath(raw[len("/v2/"):])
	if !ok {
		writeOCIError(rec, r, http.StatusNotFound, "NAME_UNKNOWN", "repository name not known to registry")
		return
	}
	switch op {
	case "tags/list":
		o.tagsList(rec, r, repo)
	case "manifests":
		o.manifest(rec, r, repo, ref)
	case "blobs":
		o.blob(rec, r, repo, ref)
	case "referrers":
		o.referrers(rec, r, repo, ref)
	default:
		writeOCIError(rec, r, http.StatusNotFound, "NAME_UNKNOWN", "no such route")
	}
}

// parseOCIPath decodes and validates a raw escaped path beneath /v2/.
// Every segment is unescaped on its own so encoded separators or traversal
// segments (%2e%2e, %2f) are rejected outright.
func parseOCIPath(rest string) (repo, op, ref string, ok bool) {
	rawSegs := strings.Split(rest, "/")
	if len(rawSegs) < 4 {
		return "", "", "", false
	}
	segs := make([]string, len(rawSegs))
	for i, s := range rawSegs {
		u, err := url.PathUnescape(s)
		if err != nil || u == "" || u == "." || u == ".." || strings.ContainsAny(u, `/\`) || strings.IndexFunc(u, unicode.IsControl) >= 0 {
			return "", "", "", false
		}
		segs[i] = u
	}
	n := len(segs)
	// Repositories in Socair are always two components: <org>/<name> or sha256/<hash>.
	if n != 4 {
		return "", "", "", false
	}
	org, name := segs[0], segs[1]
	if !ociComponent.MatchString(org) || !ociComponent.MatchString(name) {
		return "", "", "", false
	}
	repo = org + "/" + name
	switch {
	case segs[2] == "tags" && segs[3] == "list":
		return repo, "tags/list", "", true
	case segs[2] == "manifests":
		return repo, "manifests", segs[3], true
	case segs[2] == "blobs":
		return repo, "blobs", segs[3], true
	case segs[2] == "referrers":
		return repo, "referrers", segs[3], true
	default:
		return "", "", "", false
	}
}

func (o *OCI) health(w http.ResponseWriter, r *http.Request) {
	if fi, err := os.Stat(o.store.cleanRoot()); err != nil || !fi.IsDir() {
		writeOCIJSON(w, r, http.StatusServiceUnavailable, map[string]string{"status": "unavailable", "error": "the clean store cannot be read"})
		return
	}
	if _, _, err := o.store.TrustedIssuers(); err != nil {
		writeOCIJSON(w, r, http.StatusServiceUnavailable, map[string]string{"status": "unavailable", "error": "the store trusts no signing key, so it admits nothing"})
		return
	}
	writeOCIJSON(w, r, http.StatusOK, map[string]string{"status": "ok"})
}

func (o *OCI) catalog(w http.ResponseWriter, r *http.Request) {
	ok, _, err := o.store.AdmittedEntries(o.now())
	if err != nil {
		o.logf("catalog: %v", err)
		writeOCIError(w, r, http.StatusInternalServerError, "UNKNOWN", "the clean store cannot be read")
		return
	}
	seen := map[string]bool{}
	var repos []string
	add := func(name string) {
		if name != "" && !seen[name] {
			seen[name] = true
			repos = append(repos, name)
		}
	}
	for _, a := range ok {
		if o.opts.AuthorizedOnly && a.State != report.StateAuthorized {
			continue
		}
		add(HashNamespace + "/" + a.ID)
		add(ociRepoID(a))
	}
	sort.Strings(repos)
	page, more := paginateStrings(repos, r.URL.Query().Get("last"), r.URL.Query().Get("n"))
	if more && len(page) > 0 {
		q := url.Values{}
		q.Set("last", page[len(page)-1])
		if n := r.URL.Query().Get("n"); n != "" {
			q.Set("n", n)
		}
		w.Header().Set("Link", "</v2/_catalog?"+q.Encode()+`>; rel="next"`)
	}
	writeOCIJSON(w, r, http.StatusOK, map[string]any{"repositories": page})
}

func (o *OCI) tagsList(w http.ResponseWriter, r *http.Request, repo string) {
	entries := o.repoEntries(repo, o.now())
	if len(entries) == 0 {
		writeOCIError(w, r, http.StatusNotFound, "NAME_UNKNOWN", "repository name not known to registry")
		return
	}
	tags := ociRepoTags(entries)
	page, more := paginateStrings(tags, r.URL.Query().Get("last"), r.URL.Query().Get("n"))
	if more && len(page) > 0 {
		q := url.Values{}
		q.Set("last", page[len(page)-1])
		if n := r.URL.Query().Get("n"); n != "" {
			q.Set("n", n)
		}
		w.Header().Set("Link", "</v2/"+repo+"/tags/list?"+q.Encode()+`>; rel="next"`)
	}
	writeOCIJSON(w, r, http.StatusOK, map[string]any{"name": repo, "tags": page})
}

// ociRepoTags returns the unambiguous tags served for entries in one repo:
// each entry's 64-hex hash, each revision that names a single entry, and
// "latest" when the repo has exactly one admitted entry.
func ociRepoTags(entries []*Admitted) []string {
	revCount := map[string]int{}
	for _, a := range entries {
		revCount[a.Revision()]++
	}
	seen := map[string]bool{}
	var tags []string
	add := func(t string) {
		if t != "" && !seen[t] {
			seen[t] = true
			tags = append(tags, t)
		}
	}
	if len(entries) == 1 {
		add("latest")
	}
	for _, a := range entries {
		add(a.ID)
		if revCount[a.Revision()] == 1 {
			add(a.Revision())
		}
	}
	sort.Strings(tags)
	return tags
}

// ociModelArtifact holds the deterministically synthesized OCI ModelPack
// manifest and config blob for one admitted entry.
type ociModelArtifact struct {
	entry          *Admitted
	configBytes    []byte
	configDigest   string
	manifest       registry.Manifest
	manifestBytes  []byte
	manifestDigest string
}

type ociModelConfig struct {
	Descriptor ociModelDescriptor `json:"descriptor"`
	Config     ociModelFormat     `json:"config"`
	Socair     ociModelSocair     `json:"socair"`
}

type ociModelDescriptor struct {
	CreatedAt string `json:"createdAt,omitempty"`
	Name      string `json:"name"`
}

type ociModelFormat struct {
	Format string `json:"format,omitempty"`
}

type ociModelSocair struct {
	Subject           string `json:"subject"`
	PromotionState    string `json:"promotion_state"`
	AcceptanceExpires string `json:"acceptance_expires,omitempty"`
	Issuer            string `json:"issuer,omitempty"`
	Revision          string `json:"revision"`
	DocumentID        string `json:"document_id"`
	CheckSetVersion   string `json:"check_set_version"`
}

func buildOCIModel(a *Admitted) (*ociModelArtifact, error) {
	cfg := ociModelConfig{
		Descriptor: ociModelDescriptor{
			CreatedAt: a.Document.Header.IssuedUTC,
			Name:      a.Name,
		},
		Config: ociModelFormat{
			Format: a.Document.Artifact.Format,
		},
		Socair: ociModelSocair{
			Subject:         a.ID,
			PromotionState:  a.State,
			Issuer:          a.Issuer,
			Revision:        a.Revision(),
			DocumentID:      a.Document.Header.DocumentID,
			CheckSetVersion: a.Document.Scope.CheckSetVersion,
		},
	}
	if !a.Expires.IsZero() {
		cfg.Socair.AcceptanceExpires = a.Expires.UTC().Format(time.RFC3339)
	}
	cfgBytes, err := json.Marshal(cfg)
	if err != nil {
		return nil, err
	}
	cfgDigest := registry.Digest(cfgBytes)

	layers := make([]registry.Descriptor, 0, len(a.Files))
	for _, f := range a.Files {
		layers = append(layers, registry.Descriptor{
			MediaType: ociLayerMediaType(f.Path),
			Digest:    "sha256:" + f.SHA256,
			Size:      f.Size,
			Annotations: map[string]string{
				ociattest.AnnotationFilepath: f.Path,
				ociattest.AnnotationTitle:    f.Path,
			},
		})
	}
	ann := map[string]string{
		"org.opencontainers.image.revision": a.Revision(),
		ociAnnotationSubject:                a.ID,
		ociAnnotationPromotionState:         a.State,
	}
	if a.Document.Header.IssuedUTC != "" {
		ann["org.opencontainers.image.created"] = a.Document.Header.IssuedUTC
	}
	if a.RepoID() != "" {
		ann["org.opencontainers.image.source"] = strings.TrimSpace(a.Document.Artifact.RepoURL)
	}
	m := registry.Manifest{
		SchemaVersion: 2,
		MediaType:     registry.MediaTypeImageManifest,
		ArtifactType:  ociModelManifestArtifactType,
		Config: registry.Descriptor{
			MediaType: ociModelConfigMediaType,
			Digest:    cfgDigest,
			Size:      int64(len(cfgBytes)),
		},
		Layers:      layers,
		Annotations: ann,
	}
	mBytes, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	return &ociModelArtifact{
		entry:          a,
		configBytes:    cfgBytes,
		configDigest:   cfgDigest,
		manifest:       m,
		manifestBytes:  mBytes,
		manifestDigest: registry.Digest(mBytes),
	}, nil
}

// ociLayerMediaType assigns a CNCF ModelPack v1 raw layer media type to a
// model file. Every returned media type is matched as one raw file by
// ociattest.MatchLayers.
func ociLayerMediaType(p string) string {
	base := strings.ToLower(path.Base(p))
	ext := strings.ToLower(path.Ext(base))
	switch {
	case strings.HasPrefix(base, "readme"), strings.HasPrefix(base, "license"), strings.HasPrefix(base, "notice"), ext == ".md":
		return ociLayerDoc
	case ext == ".py":
		return ociLayerCode
	case ext == ".json", ext == ".jinja", ext == ".model", ext == ".tiktoken", base == "vocab.txt", base == "merges.txt":
		return ociLayerConfig
	case ext == ".txt":
		return ociLayerDoc
	default:
		return ociLayerWeight
	}
}

// ociAttestationReferrer holds the synthesized OCI referrer manifest carrying
// an admitted entry's verified DSSE attestation envelope.
type ociAttestationReferrer struct {
	envBytes       []byte
	envDigest      string
	manifest       registry.Manifest
	manifestBytes  []byte
	manifestDigest string
	descriptor     registry.Descriptor
}

func (o *OCI) buildAttestationReferrer(art *ociModelArtifact, at time.Time) (*ociAttestationReferrer, error) {
	envBytes, err := o.readVerifiedEnvelope(art.entry.ID, at)
	if err != nil {
		return nil, err
	}
	envDigest := registry.Digest(envBytes)
	ann := map[string]string{
		ociattest.AnnotationPredicateType: attest.PredicateType,
		ociAnnotationSubject:              art.entry.ID,
		ociAnnotationPromotionState:       art.entry.State,
	}
	if art.entry.Document.Header.IssuedUTC != "" {
		ann["org.opencontainers.image.created"] = art.entry.Document.Header.IssuedUTC
	}
	subject := registry.Descriptor{
		MediaType: registry.MediaTypeImageManifest,
		Digest:    art.manifestDigest,
		Size:      int64(len(art.manifestBytes)),
	}
	rm := registry.Manifest{
		SchemaVersion: 2,
		MediaType:     registry.MediaTypeImageManifest,
		ArtifactType:  ociattest.EnvelopeMediaType,
		Config:        registry.EmptyDescriptor(),
		Layers: []registry.Descriptor{{
			MediaType: ociattest.EnvelopeMediaType,
			Digest:    envDigest,
			Size:      int64(len(envBytes)),
			Annotations: map[string]string{
				ociattest.AnnotationPredicateType: attest.PredicateType,
				ociattest.AnnotationTitle:         art.entry.ID + ".dsse.json",
			},
		}},
		Subject:     &subject,
		Annotations: ann,
	}
	rmBytes, err := json.Marshal(rm)
	if err != nil {
		return nil, err
	}
	rmDigest := registry.Digest(rmBytes)
	return &ociAttestationReferrer{
		envBytes:       envBytes,
		envDigest:      envDigest,
		manifest:       rm,
		manifestBytes:  rmBytes,
		manifestDigest: rmDigest,
		descriptor: registry.Descriptor{
			MediaType:    registry.MediaTypeImageManifest,
			ArtifactType: ociattest.EnvelopeMediaType,
			Digest:       rmDigest,
			Size:         int64(len(rmBytes)),
			Annotations:  ann,
		},
	}, nil
}

// readVerifiedEnvelope reads clean/<id>/attestation.dsse.json via os.Root and
// re-verifies it against the store's trust policy before serving.
func (o *OCI) readVerifiedEnvelope(id string, at time.Time) ([]byte, error) {
	root, err := os.OpenRoot(o.store.CleanPath(id))
	if err != nil {
		return nil, err
	}
	defer root.Close()
	fi, err := noSymlinks(root, attestationEnvelope)
	if err != nil {
		return nil, err
	}
	f, err := openBeneath(root, attestationEnvelope, fi)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxAPIResponse))
	if err != nil {
		return nil, err
	}
	as, err := o.store.Assess(b, at)
	if err != nil {
		return nil, err
	}
	if as.SHA256 != id {
		return nil, errors.New("the attestation is for another entry")
	}
	return b, nil
}

func (o *OCI) manifest(w http.ResponseWriter, r *http.Request, repo, ref string) {
	at := o.now()
	entries := o.repoEntries(repo, at)
	if len(entries) == 0 {
		writeOCIError(w, r, http.StatusNotFound, "NAME_UNKNOWN", "repository name not known to registry")
		return
	}

	// Digest reference: check model manifests and their attestation referrers.
	if strings.Contains(ref, ":") {
		if err := registry.ValidDigest(ref); err != nil {
			writeOCIError(w, r, http.StatusBadRequest, "DIGEST_INVALID", err.Error())
			return
		}
		for _, a := range entries {
			art, err := buildOCIModel(a)
			if err != nil {
				continue
			}
			if art.manifestDigest == ref {
				o.writeManifest(w, r, registry.MediaTypeImageManifest, art.manifestDigest, art.manifestBytes, a)
				return
			}
			rr, err := o.buildAttestationReferrer(art, at)
			if err == nil && rr.manifestDigest == ref {
				o.writeManifest(w, r, registry.MediaTypeImageManifest, rr.manifestDigest, rr.manifestBytes, a)
				return
			}
		}
		writeOCIError(w, r, http.StatusNotFound, "MANIFEST_UNKNOWN", "manifest unknown")
		return
	}

	if !ociTag.MatchString(ref) {
		writeOCIError(w, r, http.StatusNotFound, "MANIFEST_UNKNOWN", "manifest unknown")
		return
	}

	// Referrers tag schema fallback: sha256-<64-hex> returns the referrers index.
	if hexPart, ok := strings.CutPrefix(ref, "sha256-"); ok && hexSHA256.MatchString(hexPart) {
		target := "sha256:" + hexPart
		for _, a := range entries {
			art, err := buildOCIModel(a)
			if err != nil || art.manifestDigest != target {
				continue
			}
			idxBytes, idxDigest, err := o.referrersIndex(art, "", at)
			if err != nil {
				o.logf("referrers tag %s for %s: %v", ref, repo, err)
				writeOCIError(w, r, http.StatusInternalServerError, "UNKNOWN", "cannot build referrers index")
				return
			}
			o.writeManifest(w, r, registry.MediaTypeImageIndex, idxDigest, idxBytes, a)
			return
		}
		writeOCIError(w, r, http.StatusNotFound, "MANIFEST_UNKNOWN", "manifest unknown")
		return
	}

	// Tag reference: "latest", a 40-hex revision, or a 64-hex entry hash.
	var matches []*Admitted
	switch {
	case ref == "latest":
		matches = entries
	case hexSHA256.MatchString(ref):
		for _, a := range entries {
			if a.ID == ref {
				matches = append(matches, a)
			}
		}
	case commitID.MatchString(ref):
		for _, a := range entries {
			if a.Revision() == ref {
				matches = append(matches, a)
			}
		}
	}
	if len(matches) == 0 {
		writeOCIError(w, r, http.StatusNotFound, "MANIFEST_UNKNOWN", "manifest unknown")
		return
	}
	if len(matches) > 1 {
		ids := make([]string, len(matches))
		for i, a := range matches {
			ids[i] = shortSHA(a.ID)
		}
		writeOCIError(w, r, http.StatusConflict, "MANIFEST_UNKNOWN",
			fmt.Sprintf("%s:%s matches %d admitted entries (%s); address one by its 64-hex hash tag or %s/<hash>", repo, ref, len(matches), strings.Join(ids, ", "), HashNamespace))
		return
	}
	art, err := buildOCIModel(matches[0])
	if err != nil {
		o.logf("manifest %s:%s: %v", repo, ref, err)
		writeOCIError(w, r, http.StatusInternalServerError, "UNKNOWN", "cannot build manifest")
		return
	}
	o.writeManifest(w, r, registry.MediaTypeImageManifest, art.manifestDigest, art.manifestBytes, matches[0])
}

func (o *OCI) writeManifest(w http.ResponseWriter, r *http.Request, mediaType, digest string, data []byte, a *Admitted) {
	hdr := w.Header()
	hdr.Set("Docker-Content-Digest", digest)
	hdr.Set("ETag", `"`+digest+`"`)
	hdr.Set("X-Socair-Subject", a.ID)
	hdr.Set("X-Socair-Promotion-State", a.State)
	writeOCIBytes(w, r, http.StatusOK, mediaType, data)
}

func (o *OCI) referrers(w http.ResponseWriter, r *http.Request, repo, digest string) {
	if err := registry.ValidDigest(digest); err != nil {
		writeOCIError(w, r, http.StatusBadRequest, "DIGEST_INVALID", err.Error())
		return
	}
	at := o.now()
	entries := o.repoEntries(repo, at)
	if len(entries) == 0 {
		writeOCIError(w, r, http.StatusNotFound, "NAME_UNKNOWN", "repository name not known to registry")
		return
	}
	wantType := r.URL.Query().Get("artifactType")
	if wantType != "" {
		w.Header().Set("OCI-Filters-Applied", "artifactType")
	}
	for _, a := range entries {
		art, err := buildOCIModel(a)
		if err != nil || art.manifestDigest != digest {
			continue
		}
		idxBytes, _, err := o.referrersIndex(art, wantType, at)
		if err != nil {
			o.logf("referrers %s@%s: %v", repo, digest, err)
			writeOCIError(w, r, http.StatusInternalServerError, "UNKNOWN", "cannot build referrers index")
			return
		}
		writeOCIBytes(w, r, http.StatusOK, registry.MediaTypeImageIndex, idxBytes)
		return
	}
	// Per OCI Distribution Spec v1.1, a valid digest with no referrers in an
	// existing repository returns an empty image index.
	emptyIdx, _ := json.Marshal(registry.Index{
		SchemaVersion: 2,
		MediaType:     registry.MediaTypeImageIndex,
		Manifests:     []registry.Descriptor{},
	})
	writeOCIBytes(w, r, http.StatusOK, registry.MediaTypeImageIndex, emptyIdx)
}

func (o *OCI) referrersIndex(art *ociModelArtifact, wantType string, at time.Time) ([]byte, string, error) {
	rr, err := o.buildAttestationReferrer(art, at)
	if err != nil {
		return nil, "", err
	}
	list := []registry.Descriptor{}
	if wantType == "" || rr.descriptor.ArtifactType == wantType {
		list = append(list, rr.descriptor)
	}
	idx := registry.Index{
		SchemaVersion: 2,
		MediaType:     registry.MediaTypeImageIndex,
		Manifests:     list,
	}
	b, err := json.Marshal(idx)
	if err != nil {
		return nil, "", err
	}
	return b, registry.Digest(b), nil
}

func (o *OCI) blob(w http.ResponseWriter, r *http.Request, repo, digest string) {
	if err := registry.ValidDigest(digest); err != nil {
		writeOCIError(w, r, http.StatusBadRequest, "DIGEST_INVALID", err.Error())
		return
	}
	at := o.now()
	entries := o.repoEntries(repo, at)
	if len(entries) == 0 {
		writeOCIError(w, r, http.StatusNotFound, "NAME_UNKNOWN", "repository name not known to registry")
		return
	}
	hexPart := registry.Hex(digest)

	// 1. OCI empty descriptor ("{}") used as referrer config.
	if digest == registry.EmptyDescriptor().Digest {
		o.serveMemoryBlob(w, r, digest, registry.EmptyJSON, nil)
		return
	}

	// 2. Model files, synthesized ModelPack configs, and attestation envelopes
	// belonging to this repository's admitted entries.
	for _, a := range entries {
		for _, f := range a.Files {
			if f.SHA256 == hexPart {
				o.serveFileBlob(w, r, a, f, digest)
				return
			}
		}
		if art, err := buildOCIModel(a); err == nil {
			if art.configDigest == digest {
				o.serveMemoryBlob(w, r, digest, art.configBytes, a)
				return
			}
		}
		if envBytes, err := o.readVerifiedEnvelope(a.ID, at); err == nil {
			if registry.Digest(envBytes) == digest {
				o.serveMemoryBlob(w, r, digest, envBytes, a)
				return
			}
		}
	}
	writeOCIError(w, r, http.StatusNotFound, "BLOB_UNKNOWN", "blob unknown to registry")
}

func (o *OCI) serveMemoryBlob(w http.ResponseWriter, r *http.Request, digest string, data []byte, a *Admitted) {
	hdr := w.Header()
	hdr.Set("Docker-Content-Digest", digest)
	hdr.Set("ETag", `"`+digest+`"`)
	hdr.Set("Accept-Ranges", "bytes")
	hdr.Set("Content-Type", "application/octet-stream")
	if a != nil {
		hdr.Set("X-Socair-Subject", a.ID)
		hdr.Set("X-Socair-Promotion-State", a.State)
	}
	if r.Method == http.MethodHead {
		hdr.Set("Content-Length", strconv.Itoa(len(data)))
		w.WriteHeader(http.StatusOK)
		return
	}
	if r.Header.Get("Range") != "" {
		http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(data))
		return
	}
	hdr.Set("Content-Length", strconv.Itoa(len(data)))
	w.WriteHeader(http.StatusOK)
	w.Write(data)
}

func (o *OCI) serveFileBlob(w http.ResponseWriter, r *http.Request, a *Admitted, f AdmittedFile, digest string) {
	file, err := o.store.OpenAdmitted(a, f.Path)
	if err != nil {
		o.logf("cannot serve %s from clean entry %s: %v", f.Path, a.ID, err)
		writeOCIError(w, r, http.StatusInternalServerError, "UNKNOWN", "the clean store's copy of this file cannot be served")
		return
	}
	defer file.Close()
	fi, err := file.Stat()
	if err != nil || fi.Size() != f.Size {
		o.logf("%s in clean entry %s is not the attested %d bytes", f.Path, a.ID, f.Size)
		writeOCIError(w, r, http.StatusInternalServerError, "UNKNOWN", "the clean store's copy of this file does not match its attestation")
		return
	}

	key := hubFileKey{id: a.ID, path: f.Path}
	good, known := o.checked(key, fi)
	if f.Size == 0 {
		good, known = hashMatches(file, 0, f.SHA256), true
	}
	if known && !good {
		writeOCIError(w, r, http.StatusInternalServerError, "UNKNOWN", "the clean store's copy of this file does not match its attestation")
		return
	}

	hdr := w.Header()
	hdr.Set("Docker-Content-Digest", digest)
	hdr.Set("ETag", `"`+digest+`"`)
	hdr.Set("Accept-Ranges", "bytes")
	hdr.Set("Content-Type", "application/octet-stream")
	hdr.Set("X-Socair-Subject", a.ID)
	hdr.Set("X-Socair-Promotion-State", a.State)

	switch {
	case r.Method == http.MethodHead:
		hdr.Set("Content-Length", strconv.FormatInt(f.Size, 10))
		w.WriteHeader(http.StatusOK)
	case r.Header.Get("Range") != "":
		if !known {
			good = hashMatches(file, f.Size, f.SHA256)
			o.record(key, fi, good)
			if !good {
				o.logf("%s in clean entry %s does not hash to its attestation; not served", f.Path, a.ID)
				hdr.Del("ETag")
				hdr.Del("Docker-Content-Digest")
				writeOCIError(w, r, http.StatusInternalServerError, "UNKNOWN", "the clean store's copy of this file does not match its attestation")
				return
			}
		}
		http.ServeContent(w, r, "", time.Time{}, io.NewSectionReader(file, 0, f.Size))
	default:
		hdr.Set("Content-Length", strconv.FormatInt(f.Size, 10))
		w.WriteHeader(http.StatusOK)
		ok, err := streamVerified(w, file, f.Size, f.SHA256)
		if err == nil {
			o.record(key, fi, ok)
		}
		if !ok || err != nil {
			if err == nil {
				o.logf("%s in clean entry %s does not hash to its attestation; the download was cut short of its last byte", f.Path, a.ID)
			}
			panic(http.ErrAbortHandler)
		}
	}
}

func (o *OCI) checked(k hubFileKey, fi os.FileInfo) (good, known bool) {
	o.vmu.Lock()
	defer o.vmu.Unlock()
	st, found := o.verified[k]
	if !found || !os.SameFile(st.fi, fi) || st.fi.Size() != fi.Size() || !st.fi.ModTime().Equal(fi.ModTime()) {
		return false, false
	}
	return st.ok, true
}

func (o *OCI) record(k hubFileKey, fi os.FileInfo, ok bool) {
	o.vmu.Lock()
	defer o.vmu.Unlock()
	o.verified[k] = hubFileState{fi: fi, ok: ok}
}

func paginateStrings(all []string, last, nRaw string) (page []string, more bool) {
	start := 0
	if last != "" {
		start = sort.SearchStrings(all, last)
		if start < len(all) && all[start] == last {
			start++
		}
	}
	rest := all[start:]
	if nRaw != "" {
		if n, err := strconv.Atoi(nRaw); err == nil && n >= 0 && n < len(rest) {
			return append([]string{}, rest[:n]...), true
		}
	}
	if len(rest) == 0 {
		return []string{}, false
	}
	return append([]string{}, rest...), false
}

func writeOCIBytes(w http.ResponseWriter, r *http.Request, status int, contentType string, body []byte) {
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(status)
	if r.Method != http.MethodHead {
		w.Write(body)
	}
}

func writeOCIJSON(w http.ResponseWriter, r *http.Request, status int, v any) {
	b, _ := json.Marshal(v)
	writeOCIBytes(w, r, status, "application/json", b)
}

func writeOCIError(w http.ResponseWriter, r *http.Request, status int, code, msg string) {
	b, _ := json.Marshal(map[string]any{
		"errors": []map[string]string{{"code": code, "message": msg}},
	})
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(b)))
	w.WriteHeader(status)
	if r == nil || r.Method != http.MethodHead {
		w.Write(b)
	}
}
