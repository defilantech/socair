package airlock

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/defilantech/socair/internal/attest"
	"github.com/defilantech/socair/internal/ociattest"
	"github.com/defilantech/socair/internal/registry"
	"github.com/defilantech/socair/internal/report"
)

type ociFixture struct {
	*hubFixture
	oci    *OCI
	ociSrv *httptest.Server
	host   string
}

func newOCIFixture(t *testing.T, opts OCIOptions) *ociFixture {
	t.Helper()
	hf := newHubFixture(t)
	o := NewOCI(hf.s, opts)
	srv := httptest.NewServer(o)
	t.Cleanup(srv.Close)
	return &ociFixture{
		hubFixture: hf,
		oci:        o,
		ociSrv:     srv,
		host:       strings.TrimPrefix(srv.URL, "http://"),
	}
}

func TestOCIPullAndVerifyWithRegistryClient(t *testing.T) {
	f := newOCIFixture(t, OCIOptions{})
	client := registry.New(registry.Options{})
	keys, _, err := f.s.TrustedIssuers()
	if err != nil {
		t.Fatal(err)
	}

	// Pull both the model directory (org/tiny) and the single file (by sha256/<hash>).
	cases := []struct {
		name      string
		refStr    string
		wantID    string
		wantMatch string
		wantFiles int
	}{
		{"model-directory-by-repo", f.host + "/org/tiny:latest", f.dir, ociattest.MatchDirectory, 4},
		{"model-directory-by-commit", f.host + "/org/tiny:" + hubCommit, f.dir, ociattest.MatchDirectory, 4},
		{"model-directory-by-hash-tag", f.host + "/org/tiny:" + f.dir, f.dir, ociattest.MatchDirectory, 4},
		{"model-directory-by-hash-repo", f.host + "/sha256/" + f.dir + ":latest", f.dir, ociattest.MatchDirectory, 4},
		{"single-file-by-repo", f.host + "/example/model:latest", f.file, ociattest.MatchFile, 1},
		{"single-file-by-hash-repo", f.host + "/sha256/" + f.file + ":latest", f.file, ociattest.MatchFile, 1},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ref, err := registry.ParseReference(tc.refStr)
			if err != nil {
				t.Fatalf("ParseReference(%q): %v", tc.refStr, err)
			}
			repo := client.Repo(ref)
			ctx := context.Background()

			fetched, err := repo.Manifest(ctx, ref.Ref())
			if err != nil {
				t.Fatalf("Manifest: %v", err)
			}
			if fetched.Descriptor.MediaType != registry.MediaTypeImageManifest {
				t.Fatalf("mediaType = %q", fetched.Descriptor.MediaType)
			}

			// Re-fetch by manifest digest directly.
			byDigest, err := repo.Manifest(ctx, fetched.Descriptor.Digest)
			if err != nil {
				t.Fatalf("Manifest by digest: %v", err)
			}
			if !bytes.Equal(byDigest.Bytes, fetched.Bytes) {
				t.Fatalf("manifest bytes differ between tag and digest fetch")
			}

			var m registry.Manifest
			if err := json.Unmarshal(fetched.Bytes, &m); err != nil {
				t.Fatal(err)
			}
			if m.ArtifactType != ociModelManifestArtifactType {
				t.Fatalf("artifactType = %q", m.ArtifactType)
			}
			if len(m.Layers) != tc.wantFiles {
				t.Fatalf("layers = %d, want %d", len(m.Layers), tc.wantFiles)
			}

			// Fetch config blob and verify digest.
			cfgBytes, err := repo.Blob(ctx, m.Config.Digest, registry.MaxBlob)
			if err != nil {
				t.Fatalf("config blob: %v", err)
			}
			if registry.Digest(cfgBytes) != m.Config.Digest {
				t.Fatalf("config digest mismatch")
			}

			// Fetch every layer blob and verify digest.
			for _, l := range m.Layers {
				b, err := repo.Blob(ctx, l.Digest, registry.MaxBlob)
				if err != nil {
					t.Fatalf("layer blob %s: %v", l.Digest, err)
				}
				if int64(len(b)) != l.Size {
					t.Fatalf("layer %s size = %d, want %d", l.Digest, len(b), l.Size)
				}
			}

			// Discover the attestation via the OCI Referrers API.
			refs, via, err := repo.Referrers(ctx, fetched.Descriptor.Digest, ociattest.EnvelopeMediaType)
			if err != nil {
				t.Fatalf("Referrers: %v", err)
			}
			if via != "referrers API" {
				t.Fatalf("via = %q, want referrers API", via)
			}
			if len(refs) != 1 {
				t.Fatalf("referrers = %d, want 1", len(refs))
			}

			// Fetch the referrer manifest and its DSSE attestation envelope.
			rmFetched, err := repo.Manifest(ctx, refs[0].Digest)
			if err != nil {
				t.Fatalf("referrer manifest: %v", err)
			}
			var rm registry.Manifest
			if err := json.Unmarshal(rmFetched.Bytes, &rm); err != nil {
				t.Fatal(err)
			}
			if rm.Subject == nil || rm.Subject.Digest != fetched.Descriptor.Digest {
				t.Fatalf("referrer subject = %+v, want %s", rm.Subject, fetched.Descriptor.Digest)
			}
			if len(rm.Layers) != 1 || rm.Layers[0].MediaType != ociattest.EnvelopeMediaType {
				t.Fatalf("referrer layers = %+v", rm.Layers)
			}
			envBytes, err := repo.Blob(ctx, rm.Layers[0].Digest, registry.MaxBlob)
			if err != nil {
				t.Fatalf("attestation blob: %v", err)
			}

			// Verify the downloaded DSSE envelope against trusted keys and match the OCI manifest layers.
			v, err := attest.Verify(envBytes, keys)
			if err != nil {
				t.Fatalf("attest.Verify: %v", err)
			}
			if v.SHA256 != tc.wantID {
				t.Fatalf("attestation subject = %s, want %s", v.SHA256, tc.wantID)
			}
			match, err := ociattest.MatchLayers(fetched.Descriptor.MediaType, m, v.Document.Artifact)
			if err != nil {
				t.Fatalf("MatchLayers: %v", err)
			}
			if match.Kind != tc.wantMatch {
				t.Fatalf("match kind = %q, want %q", match.Kind, tc.wantMatch)
			}

			// Referrers tag schema fallback (sha256-<hex>) returns the same index.
			tagFetched, err := repo.Manifest(ctx, registry.ReferrersTag(fetched.Descriptor.Digest))
			if err != nil {
				t.Fatalf("referrers tag fallback: %v", err)
			}
			if tagFetched.Descriptor.MediaType != registry.MediaTypeImageIndex {
				t.Fatalf("referrers tag mediaType = %q", tagFetched.Descriptor.MediaType)
			}
			var idx registry.Index
			if err := json.Unmarshal(tagFetched.Bytes, &idx); err != nil {
				t.Fatal(err)
			}
			if len(idx.Manifests) != 1 || idx.Manifests[0].Digest != refs[0].Digest {
				t.Fatalf("referrers tag index = %+v, want [%s]", idx.Manifests, refs[0].Digest)
			}
		})
	}
}

func TestOCICatalogTagsAndPagination(t *testing.T) {
	f := newOCIFixture(t, OCIOptions{})

	// /v2/ ping.
	resp, body := raw(t, f.ociSrv, http.MethodGet, "/v2/")
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Docker-Distribution-API-Version") != "registry/2.0" {
		t.Fatalf("/v2/: status=%d hdr=%q body=%s", resp.StatusCode, resp.Header.Get("Docker-Distribution-API-Version"), body)
	}

	// /v2/_catalog lists only admitted repos, never staged.
	resp, body = raw(t, f.ociSrv, http.MethodGet, "/v2/_catalog")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("_catalog: %d %s", resp.StatusCode, body)
	}
	var cat struct {
		Repositories []string `json:"repositories"`
	}
	if err := json.Unmarshal(body, &cat); err != nil {
		t.Fatal(err)
	}
	wantRepos := []string{"example/model", "org/tiny", "sha256/" + f.dir, "sha256/" + f.file}
	slices.Sort(wantRepos)
	if !slices.Equal(cat.Repositories, wantRepos) {
		t.Fatalf("catalog = %v, want %v", cat.Repositories, wantRepos)
	}
	if slices.Contains(cat.Repositories, "org/staged") || slices.Contains(cat.Repositories, "sha256/"+f.staged) {
		t.Fatalf("staged repo leaked into catalog: %v", cat.Repositories)
	}

	// Pagination (?n=1 and ?last=...) works and sets Link header.
	resp, body = raw(t, f.ociSrv, http.MethodGet, "/v2/_catalog?n=1")
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Link") == "" {
		t.Fatalf("paginated catalog: status=%d link=%q", resp.StatusCode, resp.Header.Get("Link"))
	}
	cat.Repositories = nil
	if err := json.Unmarshal(body, &cat); err != nil || len(cat.Repositories) != 1 {
		t.Fatalf("paginated page 1: %v %v", cat.Repositories, err)
	}
	resp, body = raw(t, f.ociSrv, http.MethodGet, "/v2/_catalog?n=10&last="+cat.Repositories[0])
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Link") != "" {
		t.Fatalf("paginated page 2: status=%d link=%q", resp.StatusCode, resp.Header.Get("Link"))
	}

	// /v2/org/tiny/tags/list
	resp, body = raw(t, f.ociSrv, http.MethodGet, "/v2/org/tiny/tags/list")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("tags/list: %d %s", resp.StatusCode, body)
	}
	var tl struct {
		Name string   `json:"name"`
		Tags []string `json:"tags"`
	}
	if err := json.Unmarshal(body, &tl); err != nil {
		t.Fatal(err)
	}
	wantTags := []string{"latest", hubCommit, f.dir}
	slices.Sort(wantTags)
	if tl.Name != "org/tiny" || !slices.Equal(tl.Tags, wantTags) {
		t.Fatalf("tags/list = %+v, want %v", tl, wantTags)
	}
}

func TestOCIHeadAndRangeAndReferrerFiltering(t *testing.T) {
	f := newOCIFixture(t, OCIOptions{})
	resp, body := raw(t, f.ociSrv, http.MethodGet, "/v2/sha256/"+f.file+"/manifests/latest")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET manifest: %d %s", resp.StatusCode, body)
	}
	manifestDigest := resp.Header.Get("Docker-Content-Digest")
	var m registry.Manifest
	if err := json.Unmarshal(body, &m); err != nil {
		t.Fatal(err)
	}
	layerDigest := m.Layers[0].Digest

	// HEAD manifest returns headers with empty body.
	resp, body = raw(t, f.ociSrv, http.MethodHead, "/v2/sha256/"+f.file+"/manifests/latest")
	if resp.StatusCode != http.StatusOK || len(body) != 0 || resp.Header.Get("Docker-Content-Digest") != manifestDigest {
		t.Fatalf("HEAD manifest: status=%d len=%d digest=%q", resp.StatusCode, len(body), resp.Header.Get("Docker-Content-Digest"))
	}

	// HEAD blob returns digest and size with empty body.
	resp, body = raw(t, f.ociSrv, http.MethodHead, "/v2/sha256/"+f.file+"/blobs/"+layerDigest)
	if resp.StatusCode != http.StatusOK || len(body) != 0 || resp.Header.Get("Docker-Content-Digest") != layerDigest {
		t.Fatalf("HEAD blob: status=%d len=%d digest=%q", resp.StatusCode, len(body), resp.Header.Get("Docker-Content-Digest"))
	}

	// Range GET on file blob verifies whole file once and serves 206.
	resp, full := raw(t, f.ociSrv, http.MethodGet, "/v2/sha256/"+f.file+"/blobs/"+layerDigest)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("full blob: %d", resp.StatusCode)
	}
	resp, part := raw(t, f.ociSrv, http.MethodGet, "/v2/sha256/"+f.file+"/blobs/"+layerDigest, "Range", "bytes=0-15")
	if resp.StatusCode != http.StatusPartialContent || !bytes.Equal(part, full[:16]) {
		t.Fatalf("range blob: status=%d got=%x want=%x", resp.StatusCode, part, full[:16])
	}

	// Referrers artifactType filtering sets OCI-Filters-Applied.
	resp, body = raw(t, f.ociSrv, http.MethodGet, "/v2/sha256/"+f.file+"/referrers/"+manifestDigest+"?artifactType=application/vnd.other")
	if resp.StatusCode != http.StatusOK || resp.Header.Get("OCI-Filters-Applied") != "artifactType" {
		t.Fatalf("filtered referrers: status=%d hdr=%q", resp.StatusCode, resp.Header.Get("OCI-Filters-Applied"))
	}
	var idx registry.Index
	if err := json.Unmarshal(body, &idx); err != nil || len(idx.Manifests) != 0 {
		t.Fatalf("filtered referrers expected empty, got %+v", idx.Manifests)
	}

	// Cross-repo blob isolation: requesting f.file's unique config blob under org/tiny returns 404.
	resp, _ = raw(t, f.ociSrv, http.MethodGet, "/v2/org/tiny/blobs/"+m.Config.Digest)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("cross-repo blob served: status=%d", resp.StatusCode)
	}
}

func TestOCIAdmissionGatesLive(t *testing.T) {
	f := newOCIFixture(t, OCIOptions{})

	// 1. --authorized-only hides conditional org/tiny, keeps authorized f.file.
	authOnly := NewOCI(f.s, OCIOptions{AuthorizedOnly: true})
	authSrv := httptest.NewServer(authOnly)
	t.Cleanup(authSrv.Close)

	resp, _ := raw(t, authSrv, http.MethodGet, "/v2/org/tiny/manifests/latest")
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("conditional model served under --authorized-only: %d", resp.StatusCode)
	}
	resp, _ = raw(t, authSrv, http.MethodGet, "/v2/sha256/"+f.file+"/manifests/latest")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("authorized model refused under --authorized-only: %d", resp.StatusCode)
	}

	// 2. Advancing clock past acceptance expiry immediately stops serving org/tiny.
	f.oci.now = func() time.Time { return time.Now().Add(48 * time.Hour) }
	resp, _ = raw(t, f.ociSrv, http.MethodGet, "/v2/org/tiny/manifests/latest")
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expired conditional model still served: %d", resp.StatusCode)
	}
	f.oci.now = func() time.Time { return time.Now() }

	// 3. Flagging a model via recheck.json immediately stops serving it.
	recheckPath := filepath.Join(f.s.CleanPath(f.file), RecheckFile)
	if err := os.WriteFile(recheckPath, []byte(`{"outcome":"flagged","reason":"new denylist hit"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	resp, _ = raw(t, f.ociSrv, http.MethodGet, "/v2/sha256/"+f.file+"/manifests/latest")
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("flagged model still served: %d", resp.StatusCode)
	}
}

func TestOCISecurityAndFalsification(t *testing.T) {
	f := newOCIFixture(t, OCIOptions{})
	before := snapshotStore(t, f.s.Root)

	// Staged model is never reachable by repo, hash, or blob digest.
	stagedPaths := []string{
		"/v2/org/staged/manifests/latest",
		"/v2/org/staged/tags/list",
		"/v2/sha256/" + f.staged + "/manifests/latest",
		"/v2/sha256/" + f.staged + "/blobs/sha256:" + f.staged,
		"/v2/org/tiny/blobs/sha256:" + f.staged,
	}
	for _, p := range stagedPaths {
		resp, body := raw(t, f.ociSrv, http.MethodGet, p)
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("staged path %q: status=%d body=%s", p, resp.StatusCode, body)
		}
		if bytes.Contains(body, []byte(stagedSecret)) || bytes.Contains(body, []byte(outsideSecret)) {
			t.Fatalf("staged path %q leaked secret", p)
		}
	}

	// Path traversal and encoding tricks never escape clean/.
	tricks := []string{
		"/v2/../../incoming/" + f.staged + "/manifests/latest",
		"/v2/%2e%2e/incoming/manifests/latest",
		"/v2/org%2ftiny/manifests/latest",
		"/v2/sha256/..%2f..%2fincoming/blobs/sha256:" + f.staged,
		"/v2/org/tiny/blobs/../../outside.bin",
		"/v2/org/tiny/manifests/..%2f..%2flog.jsonl",
		"/v2/Org/Tiny/manifests/latest",
		"/v2/org/tiny/extra/manifests/latest",
		"/v2/org/tiny/blobs/sha256:not-a-valid-hex",
	}
	for _, p := range tricks {
		resp, body := raw(t, f.ociSrv, http.MethodGet, p)
		if resp.StatusCode == http.StatusOK {
			t.Fatalf("trick path %q succeeded (200)", p)
		}
		if bytes.Contains(body, []byte(stagedSecret)) || bytes.Contains(body, []byte(outsideSecret)) {
			t.Fatalf("trick path %q leaked secret", p)
		}
	}

	// All write methods are refused with 405 Method Not Allowed.
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch} {
		resp, _ := raw(t, f.ociSrv, method, "/v2/org/tiny/blobs/uploads/")
		if resp.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("%s /blobs/uploads/: status=%d, want 405", method, resp.StatusCode)
		}
		if resp.Header.Get("Allow") != "GET, HEAD" {
			t.Fatalf("%s Allow=%q", method, resp.Header.Get("Allow"))
		}
	}

	// Host header DNS-rebinding guard.
	req, err := http.NewRequest(http.MethodGet, f.ociSrv.URL+"/v2/", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "evil.example"
	hresp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	hresp.Body.Close()
	if hresp.StatusCode != http.StatusForbidden {
		t.Fatalf("evil Host: status=%d, want 403", hresp.StatusCode)
	}

	// CheckOCIAddr refuses non-loopback unless allowPublic.
	if err := CheckOCIAddr("0.0.0.0:8082", false); err == nil {
		t.Fatal("CheckOCIAddr allowed 0.0.0.0 without allowPublic")
	}
	if err := CheckOCIAddr("0.0.0.0:8082", true); err != nil {
		t.Fatalf("CheckOCIAddr refused 0.0.0.0 with allowPublic: %v", err)
	}
	if err := CheckOCIAddr("127.0.0.1:8082", false); err != nil {
		t.Fatalf("CheckOCIAddr refused loopback: %v", err)
	}

	// /api/health reports 200 ok.
	resp, body := raw(t, f.ociSrv, http.MethodGet, "/api/health")
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"ok"`) {
		t.Fatalf("/api/health: %d %s", resp.StatusCode, body)
	}

	// Endpoint never wrote anything to the store or log.jsonl.
	after := snapshotStore(t, f.s.Root)
	if before != after {
		t.Fatalf("OCI endpoint modified store:\nbefore:\n%s\nafter:\n%s", before, after)
	}
}

func TestOCITamperedCleanFileNotServed(t *testing.T) {
	f := newOCIFixture(t, OCIOptions{})
	a, err := f.s.AdmittedEntry(f.file, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(f.s.CleanPath(f.file), a.Name)
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	data[0] ^= 0xff
	if err := os.Chmod(p, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, data, 0o400); err != nil {
		t.Fatal(err)
	}

	// Range request must fail with 500 rather than serving tampered bytes.
	resp, body := raw(t, f.ociSrv, http.MethodGet, "/v2/sha256/"+f.file+"/blobs/sha256:"+f.file, "Range", "bytes=0-3")
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("tampered range: status=%d body=%x", resp.StatusCode, body)
	}

	// Full GET on a fresh server instance aborts before sending the last byte.
	fresh := httptest.NewServer(NewOCI(f.s, OCIOptions{}))
	t.Cleanup(fresh.Close)
	r, err := http.Get(fresh.URL + "/v2/sha256/" + f.file + "/blobs/sha256:" + f.file)
	if err == nil {
		got, readErr := io.ReadAll(r.Body)
		r.Body.Close()
		if readErr == nil && len(got) == len(data) {
			t.Fatalf("tampered full download completed with all %d bytes", len(got))
		}
	}
}

func TestOCISymlinkInsideCleanRefused(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating file symlinks requires Developer Mode or elevation on Windows")
	}
	f := newOCIFixture(t, OCIOptions{})
	a, err := f.s.AdmittedEntry(f.file, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(f.s.CleanPath(f.file), a.Name)
	if err := os.Chmod(f.s.CleanPath(f.file), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(f.outside, p); err != nil {
		t.Fatal(err)
	}
	resp, body := raw(t, f.ociSrv, http.MethodGet, "/v2/sha256/"+f.file+"/blobs/sha256:"+f.file)
	if resp.StatusCode == http.StatusOK || bytes.Contains(body, []byte(outsideSecret)) {
		t.Fatalf("symlink escape served: status=%d body=%s", resp.StatusCode, body)
	}
}

func TestOCIMixedCaseRepoLowercased(t *testing.T) {
	a := &Admitted{
		ID: strings.Repeat("a", 64),
		Document: &report.Document{
			Artifact: report.ArtifactIdentity{
				RepoURL: "https://huggingface.co/Qwen/Qwen3-8B",
			},
		},
	}
	if got := ociRepoID(a); got != "qwen/qwen3-8b" {
		t.Fatalf("ociRepoID = %q, want qwen/qwen3-8b", got)
	}
	// Hash namespace cannot be shadowed by a repo URL.
	a.Document.Artifact.RepoURL = "https://huggingface.co/SHA256/" + strings.Repeat("b", 64)
	if got := ociRepoID(a); got != "" {
		t.Fatalf("ociRepoID allowed sha256 shadow: %q", got)
	}
}

func snapshotStore(t *testing.T, root string) string {
	t.Helper()
	var lines []string
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			lines = append(lines, "D "+rel)
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(b)
		lines = append(lines, "F "+rel+" "+hex.EncodeToString(sum[:]))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(lines)
	return strings.Join(lines, "\n")
}
