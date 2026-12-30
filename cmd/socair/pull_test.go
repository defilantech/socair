package main

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/defilantech/socair/internal/airlock"
)

// A single-file pull printed where it staged the file but not how to scan it
// with the provenance manifest it wrote, which the provenance row needs; only
// a whole-repo pull did. Both print the same invocation now.
func TestScanHintNamesTheManifestBesideTheArtifact(t *testing.T) {
	for _, staged := range []string{
		filepath.Join("store", "incoming", "abc", "model.gguf"),
		filepath.Join("store", "incoming", "def", "Qwen2.5-0.5B-Instruct"),
	} {
		got := scanHint(staged)
		want := "SOCAIR_PROVENANCE=" + filepath.Join(filepath.Dir(staged), "provenance.json") + " socair scan " + staged
		if !strings.Contains(got, want) {
			t.Errorf("scanHint(%q) = %q, want it to contain %q", staged, got, want)
		}
	}
}

// pullOptions passes --concurrency through, refuses a bad value, and refuses
// the flag on a single-file pull rather than ignoring it. Falsification: drop
// the value check and "0" is accepted; drop the file guard and --file gets
// the option silently.
func TestPullOptionsParsesConcurrency(t *testing.T) {
	for _, c := range []struct {
		name string
		args []string
		file string
		want int
	}{
		{"no flag", nil, "", 0},
		{"value", []string{"--concurrency", "7"}, "", 7},
		{"one", []string{"--concurrency", "1"}, "", 1},
		{"equals form", []string{"--concurrency=3"}, "", 3},
	} {
		opts, err := pullOptions(parseFlags(c.args), c.file)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if opts.Concurrency != c.want {
			t.Errorf("%s: Concurrency = %d, want %d", c.name, opts.Concurrency, c.want)
		}
	}
	for _, c := range []struct {
		name string
		args []string
		file string
		want string
	}{
		{"zero", []string{"--concurrency", "0"}, "", "positive integer"},
		{"negative", []string{"--concurrency", "-3"}, "", "positive integer"},
		{"text", []string{"--concurrency", "two"}, "", "positive integer"},
		{"bare flag", []string{"--concurrency"}, "", "positive integer"},
		{"empty value", []string{"--concurrency="}, "", "positive integer"},
		{"single-file pull", []string{"--concurrency", "2"}, "model.gguf", "whole-repo pull"},
	} {
		if _, err := pullOptions(parseFlags(c.args), c.file); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: want an error containing %q, got %v", c.name, c.want, err)
		}
	}
}

// pullProgressLine prints counts only: files verified and bytes received
// out of the listing's totals.
func TestPullProgressLine(t *testing.T) {
	got := pullProgressLine(airlock.PullProgress{FilesDone: 3, FilesTotal: 53, BytesDone: 123456789, BytesTotal: 566935683072})
	want := "airlock pull: 3/53 files, 123456789/566935683072 bytes"
	if got != want {
		t.Fatalf("pullProgressLine = %q, want %q", got, want)
	}
}
