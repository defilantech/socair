package airlock

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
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
	"github.com/defilantech/socair/internal/modeldir"
)

// hubOracleDigest computes the manifest digest a scan of the fake hub's
// listing would attest, independent of the pull code.
func hubOracleDigest(h *fakeHub) string {
	files := make([]modeldir.File, 0, len(h.files))
	for p, body := range h.files {
		sum := sha256.Sum256([]byte(body))
		files = append(files, modeldir.File{Path: p, SHA256: hex.EncodeToString(sum[:]), Size: int64(len(body))})
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	return modeldir.Digest(files)
}

// blockingConfigHub serves a fake hub with config.json held open until its
// request is canceled. The other files are served normally unless override
// returns true. arrived closes once config.json's request has reached the
// server, so an override can order the failure after it.
func blockingConfigHub(t *testing.T, hub *fakeHub, override func(w http.ResponseWriter, r *http.Request, arrived <-chan struct{}) bool) (*httptest.Server, <-chan struct{}, <-chan struct{}) {
	t.Helper()
	srv := hub.start(t)
	inner := srv.Config.Handler
	arrived := make(chan struct{})
	blocked := make(chan struct{})
	var arrivedOnce, blockedOnce sync.Once
	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/resolve/") && strings.HasSuffix(r.URL.Path, "/config.json") {
			arrivedOnce.Do(func() { close(arrived) })
			<-r.Context().Done()
			blockedOnce.Do(func() { close(blocked) })
			return
		}
		if override != nil && override(w, r, arrived) {
			return
		}
		inner.ServeHTTP(w, r)
	})
	return srv, arrived, blocked
}

// The digest a default pull stages is the one the hub's listing predicts,
// independent of how many workers ran. Falsification: drop a hash check and
// the staged digest no longer matches the oracle.
func TestPullRepoDigestFromListing(t *testing.T) {
	t.Setenv("SOCAIR_EGRESS", "")
	t.Setenv("SOCAIR_PULL_CONCURRENCY", "")
	hub := newFakeHub()
	srv := hub.start(t)
	s, _ := Init(t.TempDir())
	e, _, err := PullRepo(context.Background(), s, "org/tiny", hubCommit, "", hubPolicy(srv))
	if err != nil {
		t.Fatalf("pull: %v", err)
	}
	if want := hubOracleDigest(hub); e.SHA256 != want {
		t.Fatalf("pull digest %s, want %s", e.SHA256, want)
	}
}

// The provenance manifest bytes a whole-repo pull writes are fixed by its
// inputs and do not depend on concurrency.
func TestPullRepoManifestBytesStable(t *testing.T) {
	t.Setenv("SOCAIR_EGRESS", "")
	t.Setenv("SOCAIR_PULL_CONCURRENCY", "")
	srv := newFakeHub().start(t)
	s, _ := Init(t.TempDir())
	e, staged, err := PullRepo(context.Background(), s, "org/tiny", hubCommit, "", hubPolicy(srv))
	if err != nil {
		t.Fatalf("pull: %v", err)
	}
	want, err := json.MarshalIndent(provenance.Manifest{
		ArtifactSHA256: e.SHA256,
		RepoURL:        srv.URL + "/org/tiny",
		CommitOrTag:    hubCommit,
		CommitSHA:      hubCommit,
		Source:         "airlock pull",
	}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(filepath.Dir(staged), ProvenanceFile))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("provenance manifest changed:\ngot:\n%s\nwant:\n%s", got, want)
	}
}

// Canceling the caller's context refuses the pull and cleans up its work
// directory and staging, whether it is sequential or concurrent.
func TestPullRepoCanceledContextRefusesAndCleansUp(t *testing.T) {
	t.Setenv("SOCAIR_EGRESS", "")
	t.Setenv("SOCAIR_PULL_CONCURRENCY", "")
	hub := newFakeHub()
	srv, arrived, _ := blockingConfigHub(t, hub, nil)
	s, _ := Init(t.TempDir())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pol := hubPolicy(srv)
	pol.Timeout = 30 * time.Second
	done := make(chan error, 1)
	go func() {
		_, _, err := PullRepo(ctx, s, "org/tiny", hubCommit, "", pol)
		done <- err
	}()
	select {
	case <-arrived:
	case <-time.After(5 * time.Second):
		t.Fatal("the pull never requested config.json")
	}
	cancel()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "context canceled") {
			t.Fatalf("a canceled pull must refuse with context canceled, got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the pull did not stop when its context was canceled")
	}
	if entries, _ := os.ReadDir(filepath.Join(s.Root, stagingDir)); len(entries) != 0 {
		t.Fatalf("nothing may be staged on a refusal, got %v", entries)
	}
	if entries, _ := os.ReadDir(filepath.Join(s.Root, tmpDir)); len(entries) != 0 {
		t.Fatalf("the canceled pull left work directories behind: %v", entries)
	}
}

// A stalled stream still fails within the stall budget and refuses the pull,
// and the refusal names the stalled file.
func TestPullRepoStalledStreamFailsWithinBudget(t *testing.T) {
	t.Setenv("SOCAIR_EGRESS", "")
	t.Setenv("SOCAIR_PULL_CONCURRENCY", "")
	hub := newFakeHub()
	body := hub.files["config.json"]
	srv := hub.start(t)
	inner := srv.Config.Handler
	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/resolve/") && strings.HasSuffix(r.URL.Path, "/config.json") {
			w.Header().Set("Content-Length", fmt.Sprint(len(body)))
			w.Write([]byte(body[:len(body)/2]))
			w.(http.Flusher).Flush()
			select {
			case <-time.After(10 * time.Second):
			case <-r.Context().Done():
			}
			return
		}
		inner.ServeHTTP(w, r)
	})
	s, _ := Init(t.TempDir())
	pol := hubPolicy(srv)
	pol.Timeout = 300 * time.Millisecond
	start := time.Now()
	_, _, err := PullRepo(context.Background(), s, "org/tiny", hubCommit, "", pol)
	if err == nil || !strings.Contains(err.Error(), "config.json") || !strings.Contains(err.Error(), "stalled") {
		t.Fatalf("want a refusal naming the stalled file, got %v", err)
	}
	if el := time.Since(start); el > 3*time.Second {
		t.Fatalf("a stalled stream must fail within its budget, took %s", el)
	}
}
