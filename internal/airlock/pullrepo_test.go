package airlock

import (
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/defilantech/socair/internal/checks/provenance"
	"github.com/defilantech/socair/internal/engine"
	"github.com/defilantech/socair/internal/modeldir"
	"github.com/defilantech/socair/internal/report"
	"github.com/defilantech/socair/internal/safetensors/safetensorstest"
)

const hubCommit = "71034c5d8bde858ff824298bdedc65515b97d2b9"

// fakeHub serves a repo the way the Hugging Face hub does: the revision and
// tree APIs (two entries per page, linked), and resolve URLs, with large
// files redirected to a CDN path.
type fakeHub struct {
	files   map[string]string
	lfs     map[string]bool
	serve   map[string]string // path -> bytes served instead, to corrupt
	extra   []treeEntry       // listing entries added verbatim
	nextURL string            // overrides the Link of the first page
}

func newFakeHub() *fakeHub {
	return &fakeHub{
		files: map[string]string{
			"config.json":           `{"model_type":"llama"}`,
			"model.safetensors":     string(safetensorstest.Clean()),
			"tokenizer_config.json": `{"chat_template":"{% for m in messages %}{{ m['content'] }}{% endfor %}"}`,
			"sub/notes.txt":         "hello",
		},
		lfs:   map[string]bool{"model.safetensors": true},
		serve: map[string]string{},
	}
}

func (h *fakeHub) entries() []treeEntry {
	var out []treeEntry
	for p, body := range h.files {
		e := treeEntry{Type: "file", Path: p, Size: int64(len(body))}
		blob := sha1.Sum([]byte(fmt.Sprintf("blob %d\x00%s", len(body), body)))
		e.OID = hex.EncodeToString(blob[:])
		if h.lfs[p] {
			sum := sha256.Sum256([]byte(body))
			e.LFS = &struct {
				OID  string `json:"oid"`
				Size int64  `json:"size"`
			}{hex.EncodeToString(sum[:]), int64(len(body))}
		}
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	out = append(out, h.extra...)
	out = append(out, treeEntry{Type: "directory", Path: "sub"})
	return out
}

func (h *fakeHub) start(t *testing.T) *httptest.Server {
	t.Helper()
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/api/models/org/tiny/revision/"):
			json.NewEncoder(w).Encode(map[string]string{"sha": hubCommit})
		case r.URL.Path == "/api/models/org/tiny/tree/"+hubCommit:
			all := h.entries()
			page := 0
			fmt.Sscan(r.URL.Query().Get("cursor"), &page)
			end := min(page*2+2, len(all))
			if end < len(all) {
				next := fmt.Sprintf("%s%s?recursive=true&cursor=%d", srv.URL, r.URL.Path, page+1)
				if page == 0 && h.nextURL != "" {
					next = h.nextURL
				}
				w.Header().Set("Link", "<"+next+`>; rel="next"`)
			}
			json.NewEncoder(w).Encode(all[page*2 : end])
		case strings.HasPrefix(r.URL.Path, "/org/tiny/resolve/"+hubCommit+"/"):
			p := strings.TrimPrefix(r.URL.Path, "/org/tiny/resolve/"+hubCommit+"/")
			if h.lfs[p] {
				http.Redirect(w, r, "/cdn/"+p, http.StatusFound)
				return
			}
			h.write(w, p)
		case strings.HasPrefix(r.URL.Path, "/cdn/"):
			h.write(w, strings.TrimPrefix(r.URL.Path, "/cdn/"))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func (h *fakeHub) write(w http.ResponseWriter, p string) {
	if body, ok := h.serve[p]; ok {
		w.Write([]byte(body))
		return
	}
	body, ok := h.files[p]
	if !ok {
		http.NotFound(w, nil)
		return
	}
	w.Write([]byte(body))
}

func hubPolicy(srv *httptest.Server) EgressPolicy {
	return EgressPolicy{Allow: []string{"127.0.0.1"}, Endpoint: srv.URL, Timeout: 5 * time.Second}
}

// TestPullScanPromoteADirectory is the whole path: a pinned pull stages the
// tree with a bound provenance manifest, a scan of it attests the same
// digest, and the signed attestation carries it into clean.
func TestPullScanPromoteADirectory(t *testing.T) {
	t.Setenv("SOCAIR_EGRESS", "")
	srv := newFakeHub().start(t)
	s := trustedStore(t)

	e, staged, err := PullRepo(context.Background(), s, "org/tiny", hubCommit, "", hubPolicy(srv))
	if err != nil {
		t.Fatalf("pull: %v", err)
	}
	if filepath.Base(staged) != "tiny" || filepath.Dir(staged) != s.StagingPath(e.SHA256) {
		t.Errorf("staged at %s", staged)
	}
	digest, files, err := modeldir.Hash(staged)
	if err != nil || digest != e.SHA256 || len(files) != 4 {
		t.Fatalf("staged tree digest %s (%d files, %v), pull logged %s", digest, len(files), err, e.SHA256)
	}
	manifest := filepath.Join(s.StagingPath(digest), "provenance.json")
	if r := provenance.Inspect(provenance.Options{ArtifactPath: staged, ArtifactSHA256: digest, ManifestPath: manifest}); r.Status != "PASS" {
		t.Fatalf("the pull's manifest must bind the digest at a pinned commit: %s (%s)", r.Status, r.Notes)
	}

	for _, k := range []string{"SOCAIR_REPO_MIRROR", "SOCAIR_DENYLIST"} {
		t.Setenv(k, "")
	}
	t.Setenv("SOCAIR_PROVENANCE", manifest)
	t.Setenv("SOCAIR_ACCEPTED_BY", "")
	d, err := engine.Scan(staged)
	if err != nil {
		t.Fatal(err)
	}
	if d.Artifact.SHA256 != digest || d.Artifact.CommitSHA != hubCommit || d.Artifact.Name != "org/tiny" {
		t.Fatalf("scan subject %s commit %q name %q", d.Artifact.SHA256, d.Artifact.CommitSHA, d.Artifact.Name)
	}
	if d.PromotionAuthorization.State != report.StateWithheld {
		t.Fatalf("state %s", d.PromotionAuthorization.State)
	}
	if _, err := Promote(s, staged, acceptedTicket(t, s, d, 24*time.Hour)); err != nil {
		t.Fatalf("promote: %v", err)
	}
	if got, _, _ := modeldir.Hash(filepath.Join(s.CleanPath(digest), "tiny")); got != digest {
		t.Fatal("the clean tree must be the pulled tree")
	}
}

// Falsification: drop either hash comparison in fetchVerified and its case
// passes.
func TestPullRepoRefusesBytesTheHubDidNotList(t *testing.T) {
	t.Setenv("SOCAIR_EGRESS", "")
	for name, corrupt := range map[string]map[string]string{
		"large file, same size": {"model.safetensors": strings.Repeat("x", len(safetensorstest.Clean()))},
		"small file, same size": {"config.json": `{"model_type":"evils"}`},
		"short body":            {"config.json": "{}"},
	} {
		hub := newFakeHub()
		hub.serve = corrupt
		srv := hub.start(t)
		s, _ := Init(t.TempDir())
		_, _, err := PullRepo(context.Background(), s, "org/tiny", hubCommit, "", hubPolicy(srv))
		for p := range corrupt {
			if err == nil || !strings.Contains(err.Error(), p) {
				t.Errorf("%s: want a refusal naming %s, got %v", name, p, err)
			}
		}
		if entries, _ := os.ReadDir(filepath.Join(s.Root, stagingDir)); len(entries) != 0 {
			t.Errorf("%s: nothing may be staged on a refusal", name)
		}
	}
}

// Each unsafe listing is refused for its own reason, before any download.
// Falsification: drop a guard and its case reaches the download instead.
func TestPullRepoRefusesUnsafeListings(t *testing.T) {
	t.Setenv("SOCAIR_EGRESS", "")
	oid := strings.Repeat("a", 40)
	for name, c := range map[string]struct {
		e    treeEntry
		want string
	}{
		"parent escape": {treeEntry{Type: "file", Path: "../evil", Size: 1, OID: oid}, "unsafe path"},
		"absolute":      {treeEntry{Type: "file", Path: "/etc/evil", Size: 1, OID: oid}, "unsafe path"},
		"dot segment":   {treeEntry{Type: "file", Path: "sub/./x", Size: 1, OID: oid}, "unsafe path"},
		"backslash":     {treeEntry{Type: "file", Path: `sub\..\x`, Size: 1, OID: oid}, "unsafe path"},
		"case fold":     {treeEntry{Type: "file", Path: "CONFIG.json", Size: 1, OID: oid}, "differ only in case"},
		"no hash":       {treeEntry{Type: "file", Path: "unhashed.bin", Size: 1}, "no hash the hub vouches for"},
		"file and dir":  {treeEntry{Type: "file", Path: "config.json/x", Size: 1, OID: oid}, "both a file and a directory"},
	} {
		hub := newFakeHub()
		hub.extra = []treeEntry{c.e}
		srv := hub.start(t)
		s, _ := Init(t.TempDir())
		_, _, err := PullRepo(context.Background(), s, "org/tiny", hubCommit, "", hubPolicy(srv))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: want a refusal for %q, got %v", name, c.want, err)
		}
	}
}

func TestPullRepoMustBePinned(t *testing.T) {
	t.Setenv("SOCAIR_EGRESS", "")
	srv := newFakeHub().start(t)
	s, _ := Init(t.TempDir())
	if _, _, err := PullRepo(context.Background(), s, "org/tiny", "main", "", hubPolicy(srv)); err == nil || !strings.Contains(err.Error(), "pin") {
		t.Fatalf("a branch with no expected digest must be refused, got %v", err)
	}
	e, _, err := PullRepo(context.Background(), s, "org/tiny", hubCommit, "", hubPolicy(srv))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := PullRepo(context.Background(), s, "org/tiny", "main", e.SHA256, hubPolicy(srv)); err != nil {
		t.Fatalf("a branch pinned by digest pulls: %v", err)
	}
	if _, _, err := PullRepo(context.Background(), s, "org/tiny", "main", strings.Repeat("0", 64), hubPolicy(srv)); err == nil {
		t.Fatal("a digest the files do not have must be refused")
	}
}

// Every request, including a pagination link, goes through the policy.
func TestPullRepoFollowsPaginationOnlyWithinPolicy(t *testing.T) {
	t.Setenv("SOCAIR_EGRESS", "")
	hub := newFakeHub()
	hub.nextURL = "http://elsewhere.invalid/page2"
	srv := hub.start(t)
	s, _ := Init(t.TempDir())
	_, _, err := PullRepo(context.Background(), s, "org/tiny", hubCommit, "", hubPolicy(srv))
	if err == nil || !strings.Contains(err.Error(), "denied") {
		t.Fatalf("a next page on another host must be denied, got %v", err)
	}
	t.Setenv("SOCAIR_EGRESS", "deny")
	if _, _, err := PullRepo(context.Background(), s, "org/tiny", hubCommit, "", hubPolicy(newFakeHub().start(t))); err == nil {
		t.Fatal("SOCAIR_EGRESS=deny must stop a repo pull")
	}
}

// A repo is staged nested, as incoming/<digest>/<repo name>/..., so only the
// repo name sits beside the entry's evidence: a repo named like evidence is
// refused, while a top-level repo file named report.dsse.json stays inside the
// tree and cannot collide. Falsification: drop notEvidenceName in PullRepo
// and the first case reaches the hub.
func TestPullRepoRefusesAnEvidenceName(t *testing.T) {
	t.Setenv("SOCAIR_EGRESS", "")
	srv := newFakeHub().start(t)
	s := trustedStore(t)
	_, _, err := PullRepo(context.Background(), s, "org/"+StagedAttestation, hubCommit, "", hubPolicy(srv))
	if err == nil || !strings.Contains(err.Error(), StagedAttestation) || !strings.Contains(err.Error(), "evidence") {
		t.Fatalf("a repo named %s must be refused by name: %v", StagedAttestation, err)
	}

	hub := newFakeHub()
	hub.files[StagedAttestation] = `{"not":"evidence"}`
	e, staged, err := PullRepo(context.Background(), s, "org/tiny", hubCommit, "", hubPolicy(hub.start(t)))
	if err != nil {
		t.Fatalf("a repo file named %s is nested, not evidence: %v", StagedAttestation, err)
	}
	if _, err := os.Stat(filepath.Join(staged, StagedAttestation)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(s.StagingPath(e.SHA256), StagedAttestation)); !os.IsNotExist(err) {
		t.Fatal("the repo's file must not land beside the entry's evidence")
	}
	if p, err := s.stagedArtifact(e.SHA256); err != nil || p != staged {
		t.Fatalf("staged artifact %q %v", p, err)
	}
}

// boundedConcurrentPull runs a whole-repo pull against a fake hub that holds
// every /resolve/ request open until want requests are in flight and no
// further request starts in a quiet window, then releases them. It fails the
// test unless exactly want requests were in flight at the peak, so a bound
// cannot pass as an unbounded worker pool.
func boundedConcurrentPull(t *testing.T, opts PullOptions, want int) (Event, string, error) {
	t.Helper()
	hub := newFakeHub()
	if want > len(hub.files) {
		want = len(hub.files)
	}
	srv := hub.start(t)
	inner := srv.Config.Handler
	requests := make(chan struct{}, 64)
	release := make(chan struct{})
	var mu sync.Mutex
	inFlight, peak := 0, 0
	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/resolve/") {
			mu.Lock()
			inFlight++
			if inFlight > peak {
				peak = inFlight
			}
			mu.Unlock()
			requests <- struct{}{}
			<-release
			defer func() {
				mu.Lock()
				inFlight--
				mu.Unlock()
			}()
		}
		inner.ServeHTTP(w, r)
	})
	s, _ := Init(t.TempDir())
	type result struct {
		e      Event
		staged string
		err    error
	}
	done := make(chan result, 1)
	go func() {
		e, staged, err := PullRepoSelectedWith(context.Background(), s, "org/tiny", hubCommit, "", Selection{}, hubPolicy(srv), opts)
		done <- result{e, staged, err}
	}()
	for i := 0; i < want; i++ {
		select {
		case <-requests:
		case <-time.After(5 * time.Second):
			close(release)
			t.Fatalf("only %d of %d requests started", i, want)
		}
	}
	// Every request is held open: a pool bounded to want cannot start another
	// until one finishes, while an unbounded pool starts the rest at once.
	select {
	case <-requests:
		close(release)
		t.Fatal("more requests started than the configured bound")
	case <-time.After(100 * time.Millisecond):
	}
	mu.Lock()
	gotPeak := peak
	mu.Unlock()
	if gotPeak != want {
		close(release)
		t.Fatalf("peak simultaneous requests = %d, want %d", gotPeak, want)
	}
	close(release)
	select {
	case res := <-done:
		return res.e, res.staged, res.err
	case <-time.After(10 * time.Second):
		t.Fatal("the pull did not finish")
	}
	return Event{}, "", nil
}

// A whole-repo pull fetches files concurrently, four at a time by default.
// Falsification: force workers to 1 and the peak simultaneous request count
// is 1; spawn workers unbounded and a concurrency-2 pull exceeds its bound.
func TestPullRepoFetchesFilesConcurrently(t *testing.T) {
	t.Setenv("SOCAIR_EGRESS", "")
	t.Setenv("SOCAIR_PULL_CONCURRENCY", "")
	e, staged, err := boundedConcurrentPull(t, PullOptions{}, DefaultPullConcurrency)
	if err != nil {
		t.Fatalf("pull: %v", err)
	}
	if digest, _, err := modeldir.Hash(staged); err != nil || digest != e.SHA256 {
		t.Fatalf("staged digest %s (%v), pull logged %s", digest, err, e.SHA256)
	}
}

// Concurrency comes from the option when set, else SOCAIR_PULL_CONCURRENCY
// when it is a positive integer, else 4. One is sequential in listing
// order; invalid environment values fall back to the default; a count above
// the file count clamps to it.
func TestPullRepoConcurrencyConfiguration(t *testing.T) {
	t.Setenv("SOCAIR_EGRESS", "")
	for _, c := range []struct {
		name string
		env  string
		opts PullOptions
		want int // exact peak simultaneous requests expected
	}{
		{"default", "", PullOptions{}, 4},
		{"env one is sequential", "1", PullOptions{}, 1},
		{"option one is sequential", "", PullOptions{Concurrency: 1}, 1},
		{"option wins over env", "1", PullOptions{Concurrency: 4}, 4},
		{"env value is trimmed", " 2 ", PullOptions{}, 2},
		{"invalid env zero falls back", "0", PullOptions{}, 4},
		{"invalid env negative falls back", "-3", PullOptions{}, 4},
		{"invalid env text falls back", "two", PullOptions{}, 4},
		{"large option clamps to file count", "", PullOptions{Concurrency: 1000}, 4},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Setenv("SOCAIR_PULL_CONCURRENCY", c.env)
			e, staged, err := boundedConcurrentPull(t, c.opts, c.want)
			if err != nil {
				t.Fatalf("pull: %v", err)
			}
			if digest, _, err := modeldir.Hash(staged); err != nil || digest != e.SHA256 {
				t.Fatalf("staged digest %s (%v), pull logged %s", digest, err, e.SHA256)
			}
		})
	}
}

func treeContents(t *testing.T, root string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		out[filepath.ToSlash(rel)] = string(b)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// The staged tree, manifest digest, provenance manifest, and event are the
// same for any concurrency. Falsification: hash a file before writing it (or
// skip sorting) and the concurrency 4 digest differs.
func TestPullRepoConcurrencyOneMatchesConcurrentDigest(t *testing.T) {
	t.Setenv("SOCAIR_EGRESS", "")
	t.Setenv("SOCAIR_PULL_CONCURRENCY", "")
	// Both runs share one hub so the manifest's repo_url is the same.
	hub := newFakeHub()
	srv := hub.start(t)
	run := func(n int) (Event, string) {
		s, _ := Init(t.TempDir())
		e, staged, err := PullRepoSelectedWith(context.Background(), s, "org/tiny", hubCommit, "", Selection{}, hubPolicy(srv), PullOptions{Concurrency: n})
		if err != nil {
			t.Fatalf("pull concurrency %d: %v", n, err)
		}
		return e, staged
	}
	e1, staged1 := run(1)
	e4, staged4 := run(4)
	oracle := hubOracleDigest(hub)
	if e1.SHA256 != oracle || e4.SHA256 != oracle {
		t.Fatalf("digests differ: concurrency 1 = %s, concurrency 4 = %s, want %s", e1.SHA256, e4.SHA256, oracle)
	}
	if e1.Detail != e4.Detail {
		t.Fatalf("the log detail depends on concurrency:\n1: %s\n4: %s", e1.Detail, e4.Detail)
	}
	if got, want := treeContents(t, staged4), treeContents(t, staged1); !equalTrees(got, want) {
		t.Fatalf("staged trees differ: concurrency 4 has %v, concurrency 1 has %v", sortedKeys(got), sortedKeys(want))
	}
	m1, err := os.ReadFile(filepath.Join(filepath.Dir(staged1), ProvenanceFile))
	if err != nil {
		t.Fatal(err)
	}
	m4, err := os.ReadFile(filepath.Join(filepath.Dir(staged4), ProvenanceFile))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(m1, m4) {
		t.Fatalf("provenance manifests differ:\n1: %s\n4: %s", m1, m4)
	}
}

func equalTrees(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if w, ok := b[k]; !ok || v != w {
			return false
		}
	}
	return true
}

func sortedKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// A corrupt transfer refuses the pull with the same message at any
// concurrency, naming the file, and stages nothing.
func TestPullRepoRefusesBytesAtAnyConcurrency(t *testing.T) {
	t.Setenv("SOCAIR_EGRESS", "")
	t.Setenv("SOCAIR_PULL_CONCURRENCY", "")
	for name, corrupt := range map[string]map[string]string{
		"large file, same size": {"model.safetensors": strings.Repeat("x", len(safetensorstest.Clean()))},
		"small file, same size": {"config.json": `{"model_type":"evils"}`},
		"short body":            {"config.json": "{}"},
	} {
		hub := newFakeHub()
		hub.serve = corrupt
		srv := hub.start(t)
		var msg [4 + 1]string
		for _, n := range []int{1, 4} {
			s, _ := Init(t.TempDir())
			_, _, err := PullRepoSelectedWith(context.Background(), s, "org/tiny", hubCommit, "", Selection{}, hubPolicy(srv), PullOptions{Concurrency: n})
			for p := range corrupt {
				if err == nil || !strings.Contains(err.Error(), p) {
					t.Errorf("%s (concurrency %d): want a refusal naming %s, got %v", name, n, p, err)
				}
			}
			if err != nil {
				msg[n] = err.Error()
			}
			if entries, _ := os.ReadDir(filepath.Join(s.Root, stagingDir)); len(entries) != 0 {
				t.Errorf("%s (concurrency %d): nothing may be staged on a refusal", name, n)
			}
		}
		if msg[1] != msg[4] {
			t.Errorf("%s: the refusal depends on concurrency:\n1: %s\n4: %s", name, msg[1], msg[4])
		}
	}
}

// An HTTP error on one file refuses the pull naming that file and status at
// any concurrency, not buried under a sibling's cancellation.
func TestPullRepoRefusesHTTPErrorAtAnyConcurrency(t *testing.T) {
	t.Setenv("SOCAIR_EGRESS", "")
	t.Setenv("SOCAIR_PULL_CONCURRENCY", "")
	hub := newFakeHub()
	srv := hub.start(t)
	inner := srv.Config.Handler
	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/resolve/") && strings.HasSuffix(r.URL.Path, "/config.json") {
			http.Error(w, "boom", http.StatusInternalServerError)
			return
		}
		inner.ServeHTTP(w, r)
	})
	var first string
	for _, n := range []int{1, 4} {
		s, _ := Init(t.TempDir())
		_, _, err := PullRepoSelectedWith(context.Background(), s, "org/tiny", hubCommit, "", Selection{}, hubPolicy(srv), PullOptions{Concurrency: n})
		if err == nil || !strings.Contains(err.Error(), "config.json") || !strings.Contains(err.Error(), "HTTP 500") {
			t.Fatalf("concurrency %d: want a refusal naming config.json and HTTP 500, got %v", n, err)
		}
		if strings.Contains(err.Error(), "context canceled") {
			t.Fatalf("concurrency %d: refusal buried the HTTP error in a cancellation: %v", n, err)
		}
		if n == 1 {
			first = err.Error()
		} else if err.Error() != first {
			t.Errorf("the refusal depends on concurrency:\n1: %s\n4: %s", first, err)
		}
	}
}

// failFastPull runs a pull against hub, whose config.json request blocks
// until cancel and whose tokenizer_config.json request fails through fail
// once config.json's request is in flight. It returns the refusal error.
func failFastPull(t *testing.T, hub *fakeHub, fail func(w http.ResponseWriter, r *http.Request, arrived <-chan struct{})) error {
	t.Helper()
	srv, _, blocked := blockingConfigHub(t, hub, func(w http.ResponseWriter, r *http.Request, arrived <-chan struct{}) bool {
		if !strings.Contains(r.URL.Path, "/resolve/") || !strings.HasSuffix(r.URL.Path, "/tokenizer_config.json") {
			return false
		}
		select {
		case <-arrived:
		case <-time.After(5 * time.Second):
		}
		fail(w, r, arrived)
		return true
	})
	s, _ := Init(t.TempDir())
	pol := hubPolicy(srv)
	pol.Timeout = 30 * time.Second
	start := time.Now()
	_, _, err := PullRepo(context.Background(), s, "org/tiny", hubCommit, "", pol)
	if err == nil {
		t.Fatal("a failed file must refuse the pull")
	}
	select {
	case <-blocked:
	case <-time.After(5 * time.Second):
		t.Fatal("the sibling download was not canceled")
	}
	if el := time.Since(start); el > 5*time.Second {
		t.Fatalf("fail-fast took %s, near the 30s stall budget", el)
	}
	if entries, _ := os.ReadDir(filepath.Join(s.Root, stagingDir)); len(entries) != 0 {
		t.Fatalf("nothing may be staged on a refusal, got %v", entries)
	}
	if entries, _ := os.ReadDir(filepath.Join(s.Root, tmpDir)); len(entries) != 0 {
		t.Fatalf("the refused pull left work directories behind: %v", entries)
	}
	return err
}

// On the first failure the other downloads are canceled promptly, and the
// refusal names the corrupt file, not its canceled sibling. Falsification:
// drop the cancel trigger and the blocked request is never canceled; drop the
// cancellation filter and the refusal names config.json with context canceled.
func TestPullRepoFailFastOnHashMismatch(t *testing.T) {
	t.Setenv("SOCAIR_EGRESS", "")
	t.Setenv("SOCAIR_PULL_CONCURRENCY", "")
	hub := newFakeHub()
	hub.serve["tokenizer_config.json"] = strings.Repeat("x", len(hub.files["tokenizer_config.json"]))
	err := failFastPull(t, hub, func(w http.ResponseWriter, r *http.Request, _ <-chan struct{}) {
		hub.write(w, strings.TrimPrefix(r.URL.Path, "/org/tiny/resolve/"+hubCommit+"/"))
	})
	if !strings.Contains(err.Error(), "tokenizer_config.json") || strings.Contains(err.Error(), "context canceled") {
		t.Fatalf("the refusal must name the corrupt file, not its canceled sibling: %v", err)
	}
}

// An HTTP error on one file cancels the other downloads promptly, and the
// refusal names that file and status.
func TestPullRepoFailFastOnHTTPError(t *testing.T) {
	t.Setenv("SOCAIR_EGRESS", "")
	t.Setenv("SOCAIR_PULL_CONCURRENCY", "")
	hub := newFakeHub()
	err := failFastPull(t, hub, func(w http.ResponseWriter, r *http.Request, _ <-chan struct{}) {
		http.Error(w, "boom", http.StatusInternalServerError)
	})
	if !strings.Contains(err.Error(), "tokenizer_config.json") || !strings.Contains(err.Error(), "HTTP 500") {
		t.Fatalf("the refusal must name the failed file and status: %v", err)
	}
	if strings.Contains(err.Error(), "context canceled") {
		t.Fatalf("the refusal buried the HTTP error in a cancellation: %v", err)
	}
}

// The token reaches the hub only and never crosses the redirect to the CDN,
// at sequential and concurrent counts alike.
func TestPullRepoTokenParityAcrossConcurrency(t *testing.T) {
	t.Setenv("SOCAIR_EGRESS", "")
	t.Setenv("SOCAIR_PULL_CONCURRENCY", "")
	srv, cdnAuth := gatedHub(t)
	for _, n := range []int{1, 4} {
		s, _ := Init(t.TempDir())
		pol := hubPolicy(srv)
		pol.Token = testToken
		if _, _, err := PullRepoSelectedWith(context.Background(), s, "org/tiny", hubCommit, "", Selection{}, pol, PullOptions{Concurrency: n}); err != nil {
			t.Fatalf("concurrency %d: gated repo must pull with its token: %v", n, err)
		}
		if got := cdnAuth(); len(got) != 0 {
			t.Fatalf("concurrency %d: the token crossed a redirect to another host: %q", n, got)
		}
	}
}

// A selected pull stages and logs the same files at sequential and
// concurrent counts.
func TestPullRepoSelectedParityAcrossConcurrency(t *testing.T) {
	t.Setenv("SOCAIR_EGRESS", "")
	t.Setenv("SOCAIR_PULL_CONCURRENCY", "")
	srv := newFakeHub().start(t)
	sel := Selection{Exclude: []string{"model.safetensors"}}
	var digest string
	for _, n := range []int{1, 4} {
		s, _ := Init(t.TempDir())
		e, staged, err := PullRepoSelectedWith(context.Background(), s, "org/tiny", hubCommit, "", sel, hubPolicy(srv), PullOptions{Concurrency: n})
		if err != nil {
			t.Fatalf("concurrency %d: pull: %v", n, err)
		}
		if _, err := os.Stat(filepath.Join(staged, "model.safetensors")); !os.IsNotExist(err) {
			t.Errorf("concurrency %d: an excluded file was fetched", n)
		}
		if got, _, err := modeldir.Hash(staged); err != nil || got != e.SHA256 {
			t.Fatalf("concurrency %d: staged digest %s (%v), pull logged %s", n, got, err, e.SHA256)
		}
		if n == 1 {
			digest = e.SHA256
		} else if e.SHA256 != digest {
			t.Fatalf("the selected digest depends on concurrency: 1 = %s, 4 = %s", digest, e.SHA256)
		}
	}
}

// The error classification separates genuine failures from cancellation
// effects: an error that is a cancellation, or a stall whose timer fired
// after the shared context was canceled, is attributed to the cancellation;
// a stall that fired while the shared context was live stays a stall error
// even if the shared context is canceled before classification.
func TestFetchErrorClassifiesSharedCancellationFirst(t *testing.T) {
	stall := errors.New("stall detail")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	got := fetchError(ctx, false, false, time.Second, context.Canceled)
	if !errors.Is(got, context.Canceled) {
		t.Fatalf("a canceled request error must read as canceled: %v", got)
	}
	if got.Error() != context.Canceled.Error() {
		t.Fatalf("classification changed the message: %q", got.Error())
	}
	if got := fetchError(ctx, true, false, time.Second, stall); !errors.Is(got, context.Canceled) {
		t.Fatalf("a stall that fired after cancellation must read as canceled: %v", got)
	}
	if got := fetchError(ctx, true, true, time.Second, stall); !strings.Contains(got.Error(), "stalled") || errors.Is(got, context.Canceled) {
		t.Fatalf("a stall that fired before cancellation must stay a stall error: %v", got)
	}
	live := context.Background()
	if got := fetchError(live, true, false, time.Second, stall); !strings.Contains(got.Error(), "stalled") || errors.Is(got, context.Canceled) {
		t.Fatalf("a genuine stall must stay a stall error: %v", got)
	}
	if got := fetchError(live, false, false, time.Second, stall); got != stall {
		t.Fatalf("an uncanceled request error must pass through: %v", got)
	}
}

// A genuine stall whose timer fired while the shared pull context was live is
// reported even when the context is canceled before the stalled worker
// classifies its error. Falsification: classify on shared.Err() alone and
// the genuine stall becomes canceledByPull and the refusal loses "stalled".
func TestPullRepoGenuineStallBeatsLaterCancellation(t *testing.T) {
	t.Setenv("SOCAIR_EGRESS", "")
	t.Setenv("SOCAIR_PULL_CONCURRENCY", "")
	hub := &fakeHub{
		files: map[string]string{"a.bin": "partial body that stalls"},
		lfs:   map[string]bool{},
		serve: map[string]string{},
	}
	srv := hub.start(t)
	inner := srv.Config.Handler
	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/resolve/") && strings.HasSuffix(r.URL.Path, "/a.bin") {
			body := hub.files["a.bin"]
			w.Header().Set("Content-Length", fmt.Sprint(len(body)))
			w.Write([]byte(body[:len(body)/2]))
			w.(http.Flusher).Flush()
			select {
			case <-time.After(5 * time.Second):
			case <-r.Context().Done():
			}
			return
		}
		inner.ServeHTTP(w, r)
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var once sync.Once
	ctx = context.WithValue(ctx, fetchErrorHookKey{}, func(shared context.Context) {
		once.Do(cancel)
	})
	s, _ := Init(t.TempDir())
	pol := hubPolicy(srv)
	pol.Timeout = 200 * time.Millisecond
	_, _, err := PullRepo(ctx, s, "org/tiny", hubCommit, "", pol)
	if err == nil || !strings.Contains(err.Error(), "a.bin") || !strings.Contains(err.Error(), "stalled") {
		t.Fatalf("want the genuine stall naming a.bin, got %v", err)
	}
}

// The stall timer snapshots shared liveness before publishing the stall
// state under the reader's lock: a cancellation between the decision and
// the publication cannot turn a genuine first stall into a cancellation
// effect, because classification waits for the decided state. Falsification:
// decide liveness after the hook and the refusal loses "stalled".
func TestPullRepoStallDecisionPrecedesLaterCancellation(t *testing.T) {
	t.Setenv("SOCAIR_EGRESS", "")
	t.Setenv("SOCAIR_PULL_CONCURRENCY", "")
	hub := &fakeHub{
		files: map[string]string{"a.bin": "partial body that stalls"},
		lfs:   map[string]bool{},
		serve: map[string]string{},
	}
	srv := hub.start(t)
	inner := srv.Config.Handler
	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/resolve/") && strings.HasSuffix(r.URL.Path, "/a.bin") {
			body := hub.files["a.bin"]
			w.Header().Set("Content-Length", fmt.Sprint(len(body)))
			w.Write([]byte(body[:len(body)/2]))
			w.(http.Flusher).Flush()
			select {
			case <-time.After(5 * time.Second):
			case <-r.Context().Done():
			}
			return
		}
		inner.ServeHTTP(w, r)
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var once sync.Once
	ctx = context.WithValue(ctx, stallDecisionHookKey{}, func(shared context.Context) {
		once.Do(cancel)
	})
	s, _ := Init(t.TempDir())
	pol := hubPolicy(srv)
	pol.Timeout = 200 * time.Millisecond
	_, _, err := PullRepo(ctx, s, "org/tiny", hubCommit, "", pol)
	if err == nil || !strings.Contains(err.Error(), "a.bin") || !strings.Contains(err.Error(), "stalled") {
		t.Fatalf("want the genuine stall naming a.bin, got %v", err)
	}
}

// The first stall decision wins: a later callback cannot overwrite it, a
// positive read after the decision cannot reset the timer into another
// decision, snapshot reads one consistent state, and a stopped reader never
// reports a stall.
func TestPullStallReaderFirstDecisionWins(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	s := newPullStallReader(strings.NewReader("x"), time.Hour, ctx, func() {})
	s.fire()
	buf := make([]byte, 1)
	if n, err := s.Read(buf); n != 1 || err != nil {
		t.Fatalf("read after decision: n=%d err=%v", n, err)
	}
	cancel()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			s.fire()
		}()
		go func() {
			defer wg.Done()
			if st, first := s.snapshot(); !st || !first {
				t.Errorf("later callback overwrote the first decision: stalled=%v first=%v", st, first)
			}
		}()
	}
	wg.Wait()
	if st, first := s.snapshot(); !st || !first {
		t.Fatalf("stall while shared was live: stalled=%v first=%v", st, first)
	}
	s.stop()

	cctx, ccancel := context.WithCancel(context.Background())
	ccancel()
	s2 := newPullStallReader(strings.NewReader(""), time.Hour, cctx, func() {})
	s2.fire()
	if st, first := s2.snapshot(); !st || first {
		t.Fatalf("stall after cancel: stalled=%v first=%v", st, first)
	}
	s2.stop()

	s3 := newPullStallReader(strings.NewReader(""), time.Hour, context.Background(), func() {})
	s3.stop()
	s3.fire()
	if st, _ := s3.snapshot(); st {
		t.Fatal("a stopped reader must not report a stall")
	}
}

// An HTTP failure on a higher-index file stops a lower-index stalled sibling,
// and the refusal reports the HTTP failure rather than a cancellation effect.
func TestPullRepoFailFastHTTPErrorBeatsStalledSibling(t *testing.T) {
	t.Setenv("SOCAIR_EGRESS", "")
	t.Setenv("SOCAIR_PULL_CONCURRENCY", "")
	hub := &fakeHub{
		files: map[string]string{"a.bin": "partial body that stalls", "b.bin": "fails"},
		lfs:   map[string]bool{},
		serve: map[string]string{},
	}
	srv := hub.start(t)
	inner := srv.Config.Handler
	partial := make(chan struct{})
	blocked := make(chan struct{})
	var partialOnce, blockedOnce sync.Once
	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/resolve/") && strings.HasSuffix(r.URL.Path, "/a.bin"):
			body := hub.files["a.bin"]
			w.Header().Set("Content-Length", fmt.Sprint(len(body)))
			w.Write([]byte(body[:len(body)/2]))
			w.(http.Flusher).Flush()
			partialOnce.Do(func() { close(partial) })
			<-r.Context().Done()
			blockedOnce.Do(func() { close(blocked) })
			return
		case strings.Contains(r.URL.Path, "/resolve/") && strings.HasSuffix(r.URL.Path, "/b.bin"):
			select {
			case <-partial:
			case <-time.After(5 * time.Second):
			}
			http.Error(w, "boom", http.StatusInternalServerError)
			return
		}
		inner.ServeHTTP(w, r)
	})
	s, _ := Init(t.TempDir())
	pol := hubPolicy(srv)
	pol.Timeout = 30 * time.Second
	_, _, err := PullRepo(context.Background(), s, "org/tiny", hubCommit, "", pol)
	if err == nil || !strings.Contains(err.Error(), "b.bin") || !strings.Contains(err.Error(), "HTTP 500") {
		t.Fatalf("want the HTTP failure naming b.bin, got %v", err)
	}
	if strings.Contains(err.Error(), "stalled") || strings.Contains(err.Error(), "context canceled") {
		t.Fatalf("the refusal must not blame the canceled sibling: %v", err)
	}
	select {
	case <-blocked:
	case <-time.After(5 * time.Second):
		t.Fatal("the stalled sibling was not canceled")
	}
}
