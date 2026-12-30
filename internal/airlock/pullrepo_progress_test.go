package airlock

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

// A multi-file pull reports periodic progress: files verified and bytes
// received in flight. Both responses block after half their bytes, so no
// file has finished when the partial snapshot is read: BytesDone comes only
// from bytes read, not from completed files. Falsification: count bytes
// only when a file finishes and BytesDone stays 0.
func TestPullRepoReportsProgressWhileDownloading(t *testing.T) {
	t.Setenv("SOCAIR_EGRESS", "")
	t.Setenv("SOCAIR_PULL_CONCURRENCY", "")
	a, b := strings.Repeat("a", 1024), strings.Repeat("b", 4096)
	hub := &fakeHub{
		files: map[string]string{"a.bin": a, "b.bin": b},
		lfs:   map[string]bool{},
		serve: map[string]string{},
	}
	srv := hub.start(t)
	inner := srv.Config.Handler
	bothHalf := make(chan struct{})
	release := make(chan struct{})
	var mu sync.Mutex
	arrived := 0
	var bothOnce sync.Once
	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/resolve/") {
			for _, name := range []string{"/a.bin", "/b.bin"} {
				if !strings.HasSuffix(r.URL.Path, name) {
					continue
				}
				body := hub.files[strings.TrimPrefix(name, "/")]
				w.Header().Set("Content-Length", fmt.Sprint(len(body)))
				w.Write([]byte(body[:len(body)/2]))
				w.(http.Flusher).Flush()
				mu.Lock()
				arrived++
				n := arrived
				mu.Unlock()
				if n == 2 {
					bothOnce.Do(func() { close(bothHalf) })
				}
				select {
				case <-release:
				case <-r.Context().Done():
					return
				}
				w.Write([]byte(body[len(body)/2:]))
				return
			}
		}
		inner.ServeHTTP(w, r)
	})
	var callsMu sync.Mutex
	calls := 0
	got := make(chan PullProgress, 32)
	opts := PullOptions{
		Concurrency:      2,
		ProgressInterval: 5 * time.Millisecond,
		Progress: func(p PullProgress) {
			callsMu.Lock()
			calls++
			callsMu.Unlock()
			select {
			case got <- p:
			default:
			}
		},
	}
	s, _ := Init(t.TempDir())
	type result struct {
		e   Event
		err error
	}
	done := make(chan result, 1)
	go func() {
		e, _, err := PullRepoSelectedWith(context.Background(), s, "org/tiny", hubCommit, "", Selection{}, hubPolicy(srv), opts)
		done <- result{e, err}
	}()
	select {
	case <-bothHalf:
	case <-time.After(5 * time.Second):
		t.Fatal("the handlers never sent half of both files")
	}
	wantFiles := 2
	wantBytes := int64(len(a) + len(b))
	var partial PullProgress
	deadline := time.After(5 * time.Second)
	for {
		select {
		case partial = <-got:
		case <-deadline:
			t.Fatalf("no partial progress snapshot arrived (last %+v)", partial)
		}
		if partial.FilesTotal != wantFiles || partial.BytesTotal != wantBytes {
			t.Fatalf("progress totals %+v, want %d files and %d bytes", partial, wantFiles, wantBytes)
		}
		if partial.FilesDone == 0 && partial.BytesDone > 0 && partial.BytesDone < wantBytes {
			break
		}
	}
	close(release)
	select {
	case res := <-done:
		if res.err != nil {
			t.Fatalf("pull: %v", res.err)
		}
		if res.e.SHA256 != hubOracleDigest(hub) {
			t.Fatalf("pull digest %s, want %s", res.e.SHA256, hubOracleDigest(hub))
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the pull did not finish")
	}
	callsMu.Lock()
	before := calls
	callsMu.Unlock()
	time.Sleep(30 * time.Millisecond)
	callsMu.Lock()
	after := calls
	callsMu.Unlock()
	if after != before {
		t.Fatalf("progress callbacks continued after the pull returned: %d then %d", before, after)
	}
}
