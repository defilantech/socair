package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/defilantech/socair/internal/discover"
	"github.com/defilantech/socair/internal/engine"
	"github.com/defilantech/socair/internal/ollama"
	"github.com/defilantech/socair/internal/report"
)

type discoverScanResult struct {
	discover.Entry
	PromotionState string   `json:"promotion_state,omitempty"`
	FlaggedRows    []string `json:"flagged_rows,omitempty"`
	ScanError      string   `json:"scan_error,omitempty"`
}

// discoverCmd finds local models across Ollama, Hugging Face cache, LM Studio,
// and operator-supplied directories, and optionally runs a quick scan over each.
func discoverCmd(args []string) error {
	fs := parseFlags(args)
	if err := fs.allow("full", "hf-cache", "json", "no-defaults", "ollama-dir", "root", "scan"); err != nil {
		return err
	}
	roots := append([]string{}, fs.pos...)
	if r := fs.val("root"); r != "" {
		if len(fs.all["root"]) > 0 {
			roots = append(roots, fs.all["root"]...)
		} else {
			roots = append(roots, r)
		}
	}

	opts := discover.Options{
		IncludeDefaults: !fs.has("no-defaults"),
		OllamaDir:       fs.val("ollama-dir"),
		HFCacheDir:      fs.val("hf-cache"),
		Roots:           roots,
	}
	entries, err := discover.Discover(opts)
	if err != nil {
		return err
	}

	doScan := fs.has("scan")
	mode := engine.ModeHeaders
	if fs.has("full") {
		mode = engine.ModeFull
	}

	results := make([]discoverScanResult, 0, len(entries))
	for _, e := range entries {
		r := discoverScanResult{Entry: e}
		if doScan {
			doc, serr := scanDiscovered(e, mode)
			if serr != nil {
				r.ScanError = serr.Error()
			} else {
				r.PromotionState = string(doc.PromotionAuthorization.State)
				for _, c := range doc.Checks {
					if c.Status == report.StatusFail || c.Status == report.StatusLead {
						r.FlaggedRows = append(r.FlaggedRows, fmt.Sprintf("%s=%s", c.Name, c.Status))
					}
				}
			}
		}
		results = append(results, r)
	}

	if fs.has("json") {
		b, err := json.MarshalIndent(results, "", "  ")
		if err != nil {
			return err
		}
		fmt.Println(string(b))
		return nil
	}

	if len(results) == 0 {
		fmt.Println("no local model artifacts discovered")
		return nil
	}
	for _, r := range results {
		hints := "-"
		if len(r.Hints) > 0 {
			hints = strings.Join(r.Hints, ", ")
		}
		line := fmt.Sprintf("%-10s %-36s %-16s %10s  [%s]",
			r.Source, r.Name, r.Format, humanBytes(r.SizeBytes), hints)
		if doScan {
			if r.ScanError != "" {
				line += fmt.Sprintf("  error=%s", r.ScanError)
			} else if len(r.FlaggedRows) > 0 {
				line += fmt.Sprintf("  state=%s  flagged=%s", r.PromotionState, strings.Join(r.FlaggedRows, "; "))
			} else {
				line += fmt.Sprintf("  state=%s", r.PromotionState)
			}
		}
		fmt.Println(line)
	}
	return nil
}

func scanDiscovered(e discover.Entry, mode engine.Mode) (*report.Document, error) {
	if e.Source == "ollama" {
		ref, err := ollama.ParseRef(e.OllamaRef)
		if err != nil {
			return nil, err
		}
		tmp, err := os.MkdirTemp(strings.TrimSpace(os.Getenv("SOCAIR_SCAN_TMP")), "socair-ollama-discover-")
		if err != nil {
			return nil, err
		}
		defer os.RemoveAll(tmp)
		dst := filepath.Join(tmp, ref.SafeDirName())
		if _, err := ollama.Materialize(e.OllamaDir, ref, dst); err != nil {
			return nil, err
		}
		return engine.ScanMode(dst, engine.ModeFull)
	}
	if e.Format == "model directory" {
		return engine.ScanMode(e.Path, engine.ModeFull)
	}
	return engine.ScanMode(e.Path, mode)
}

func humanBytes(n int64) string {
	const (
		kib = 1024
		mib = 1024 * kib
		gib = 1024 * mib
	)
	switch {
	case n >= gib:
		return fmt.Sprintf("%.1f GiB", float64(n)/float64(gib))
	case n >= mib:
		return fmt.Sprintf("%.1f MiB", float64(n)/float64(mib))
	case n >= kib:
		return fmt.Sprintf("%.1f KiB", float64(n)/float64(kib))
	default:
		return fmt.Sprintf("%d B", n)
	}
}
