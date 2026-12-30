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
// received in flight. Falsification: count bytes only when a file finishes
// and BytesDone stays 0 while b.bin is blocked; drop the reporter stop/join
// and the callback count grows after the pull returns.
func TestPullRepoReportsProgressWhileDownloading(t *testing.T) {
	t.Setenv("SOCAIR_EGRESS", "")
	t.Setenv("SOCAIR_PULL_CONCURRENCY", "")
	a, b := "small file", strings.Repeat("b", 4096)
	hub := &fakeHub{
		files: map[string]string{"a.bin": a, "b.bin": b},
		lfs:   map[string]bool{},
		serve: map[string]string{},
	}
	srv := hub.start(t)
	inner := srv.Config.Handler
	halfSent := make(chan struct{})
	release := make(chan struct{})
	var halfOnce sync.Once
	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/resolve/") && strings.HasSuffix(r.URL.Path, "/b.bin") {
			w.Header().Set("Content-Length", fmt.Sprint(len(b)))
			w.Write([]byte(b[:len(b)/2]))
			w.(http.Flusher).Flush()
			halfOnce.Do(func() { close(halfSent) })
			select {
			case <-release:
			case <-r.Context().Done():
				return
			}
			w.Write([]byte(b[len(b)/2:]))
			return
		}
		inner.ServeHTTP(w, r)
	})
	var mu sync.Mutex
	calls := 0
	got := make(chan PullProgress, 32)
	opts := PullOptions{
		Concurrency:      2,
		ProgressInterval: 5 * time.Millisecond,
		Progress: func(p PullProgress) {
			mu.Lock()
			calls++
			mu.Unlock()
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
	case <-halfSent:
	case <-time.After(5 * time.Second):
		t.Fatal("the handler never sent half of b.bin")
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
		if partial.BytesDone > 0 && partial.BytesDone < wantBytes && partial.FilesDone < wantFiles {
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
	mu.Lock()
	before := calls
	mu.Unlock()
	time.Sleep(30 * time.Millisecond)
	mu.Lock()
	after := calls
	mu.Unlock()
	if after != before {
		t.Fatalf("progress callbacks continued after the pull returned: %d then %d", before, after)
	}
}
