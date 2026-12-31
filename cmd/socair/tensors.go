package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strconv"

	"github.com/defilantech/socair/internal/tensors"
)

// errNotIdentical is tensors diff's result when the two differ: exit status
// 1, with the comparison printed, and no "error:" line.
var errNotIdentical = errors.New("not identical")

// tensorsCmd writes a model's tensor manifest, or compares two models (or
// manifests) tensor by tensor. docs/tensors.md describes both.
//
//	socair tensors <path> [--out m.json]
//	socair tensors diff <artifact|manifest> <reference artifact|manifest> [--out c.json]
//	socair tensors lineage <artifact> <reference> [--out l.json] [--no-spectral] [--filter <substr>] [--workers <n>]
//	socair tensors merge-check <artifact> <parent-a> <parent-b> [--out m.json]
//	socair tensors adapter-inspect <path> [--out a.json]
func tensorsCmd(args []string) error {
	if len(args) > 0 && args[0] == "lineage" {
		return tensorsLineageCmd(args[1:])
	}
	if len(args) > 0 && args[0] == "merge-check" {
		return tensorsMergeCheckCmd(args[1:])
	}
	if len(args) > 0 && args[0] == "adapter-inspect" {
		return tensorsAdapterInspectCmd(args[1:])
	}
	fs := parseFlags(args)
	if err := fs.allow("out"); err != nil {
		return err
	}
	if len(fs.pos) > 0 && fs.pos[0] == "diff" {
		if len(fs.pos) != 3 {
			return errors.New("usage: socair tensors diff <artifact|manifest> <reference artifact|manifest> [--out <file>]")
		}
		a, err := tensors.Open(fs.pos[1])
		if err != nil {
			return err
		}
		r, err := tensors.Open(fs.pos[2])
		if err != nil {
			return err
		}
		c := tensors.Compare(a, r)
		if err := writeJSON(c, fs.val("out")); err != nil {
			return err
		}
		keys := []tensors.Outcome{tensors.Identical, tensors.SameValues, tensors.Differs, tensors.NotComparable, tensors.OnlyArtifact, tensors.OnlyReference}
		line := ""
		for _, k := range keys {
			if n := c.Counts[k]; n > 0 {
				if line != "" {
					line += ", "
				}
				line += fmt.Sprintf("%d %s", n, k)
			}
		}
		if c.Identical() {
			fmt.Fprintf(os.Stderr, "identical: every tensor matches under its own name (%s)\n", line)
			return nil
		}
		if c.CrossFormat {
			line += "; across file formats, so names were not compared"
		}
		fmt.Fprintf(os.Stderr, "not identical: %s\n", line)
		return errNotIdentical
	}
	if len(fs.pos) != 1 {
		return errors.New("usage: socair tensors <path> [--out <file>]")
	}
	m, err := tensors.Open(fs.pos[0])
	if err != nil {
		return err
	}
	if err := writeJSON(m, fs.val("out")); err != nil {
		return err
	}
	withValues := 0
	for _, t := range m.Tensors {
		if t.Values != "" {
			withValues++
		}
	}
	fmt.Fprintf(os.Stderr, "%d tensors (%d with value hashes), %d unread\n", len(m.Tensors), withValues, len(m.Unread))
	return nil
}

func tensorsLineageCmd(args []string) error {
	fs := parseFlags(args)
	if err := fs.allow("out", "no-spectral", "filter", "workers"); err != nil {
		return err
	}
	if len(fs.pos) != 2 {
		return errors.New("usage: socair tensors lineage <artifact> <reference> [--out <file>] [--no-spectral] [--filter <substr>] [--workers <n>]")
	}
	opts := tensors.LineageOptions{
		NoSpectral: fs.has("no-spectral"),
		Filter:     fs.val("filter"),
	}
	if w := fs.val("workers"); w != "" {
		n, err := strconv.Atoi(w)
		if err != nil || n <= 0 {
			return fmt.Errorf("invalid --workers %q: must be a positive integer", w)
		}
		opts.Workers = n
	}
	rep, err := tensors.CompareLineage(fs.pos[0], fs.pos[1], opts)
	if err != nil {
		return err
	}
	if err := writeJSON(rep, fs.val("out")); err != nil {
		return err
	}

	fmt.Fprintf(os.Stderr, "paired: %d (%d exact, %d RoPE-unpermuted, %d spectral); unmatched: %d artifact, %d reference\n",
		rep.Paired, rep.ExactMatches, rep.RoPEUnpermuted, rep.SpectralAnalyzed,
		len(rep.UnmatchedArtifact), len(rep.UnmatchedRef))

	// Summarize top spectral spikes and lowest-SQNR entries to stderr.
	var withSpectral []tensors.LineageEntry
	var withSQNR []tensors.LineageEntry
	for _, e := range rep.Entries {
		if e.Spectral != nil {
			withSpectral = append(withSpectral, e)
		}
		if e.SQNRdB != nil {
			withSQNR = append(withSQNR, e)
		}
	}
	if len(withSpectral) > 0 {
		sort.Slice(withSpectral, func(i, j int) bool {
			return withSpectral[i].Spectral.SpikeRatio > withSpectral[j].Spectral.SpikeRatio
		})
		fmt.Fprintf(os.Stderr, "top spectral spikes (σ1/σ_MP):\n")
		for i := 0; i < min(10, len(withSpectral)); i++ {
			e := withSpectral[i]
			sqnrStr := "inf"
			if e.SQNRdB != nil {
				sqnrStr = fmt.Sprintf("%.2fdB", *e.SQNRdB)
			}
			fmt.Fprintf(os.Stderr, "  %-42s %-6s->%-5s cos=%.5f sqnr=%-9s spike=%5.2f gap=%4.2f top1=%.4f\n",
				e.Artifact, e.ArtifactDtype, e.ReferenceDtype, e.Cosine, sqnrStr,
				e.Spectral.SpikeRatio, e.Spectral.GapRatio, e.Spectral.Top1EnergyShare)
		}
	} else if len(withSQNR) > 0 {
		sort.Slice(withSQNR, func(i, j int) bool {
			return *withSQNR[i].SQNRdB < *withSQNR[j].SQNRdB
		})
		fmt.Fprintf(os.Stderr, "lowest SQNR tensors:\n")
		for i := 0; i < min(10, len(withSQNR)); i++ {
			e := withSQNR[i]
			fmt.Fprintf(os.Stderr, "  %-42s %-6s->%-5s cos=%.5f relL2=%.4f sqnr=%.2fdB\n",
				e.Artifact, e.ArtifactDtype, e.ReferenceDtype, e.Cosine, e.RelL2, *e.SQNRdB)
		}
	}
	findings := tensors.EvaluateLineage(rep)
	if len(findings) > 0 {
		fmt.Fprintf(os.Stderr, "anomaly: %d tensor(s) fell outside the quantization envelope:\n", len(findings))
		for i := 0; i < min(10, len(findings)); i++ {
			fmt.Fprintf(os.Stderr, "  [%s] %s\n", findings[i].Pattern, findings[i].Detail)
		}
		return errNotIdentical
	}
	return nil
}

func tensorsMergeCheckCmd(args []string) error {
	fs := parseFlags(args)
	if err := fs.allow("out"); err != nil {
		return err
	}
	if len(fs.pos) != 3 {
		return errors.New("usage: socair tensors merge-check <artifact> <parent-a> <parent-b> [--out <file>]")
	}
	rep, err := tensors.CheckMerge(fs.pos[0], fs.pos[1], fs.pos[2])
	if err != nil {
		return err
	}
	if err := writeJSON(rep, fs.val("out")); err != nil {
		return err
	}
	alphaStr := ""
	if rep.MeanAlpha != nil {
		alphaStr = fmt.Sprintf(", mean alpha %.4f", *rep.MeanAlpha)
	}
	fmt.Fprintf(os.Stderr, "merge-check: %s (%d paired: %d parent_a, %d parent_b, %d linear, %d non_linear%s)\n",
		rep.Classification, rep.Paired, rep.ParentACount, rep.ParentBCount, rep.LinearCount, rep.NonLinearCount, alphaStr)
	return nil
}

func tensorsAdapterInspectCmd(args []string) error {
	fs := parseFlags(args)
	if err := fs.allow("out"); err != nil {
		return err
	}
	if len(fs.pos) != 1 {
		return errors.New("usage: socair tensors adapter-inspect <path> [--out <file>]")
	}
	rep, err := tensors.InspectAdapter(fs.pos[0])
	if err != nil {
		return err
	}
	if err := writeJSON(rep, fs.val("out")); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "adapter-inspect: %d LoRA layer(s), %d modules_to_save tensor(s), median ||ΔW||_F=%.4f, max=%.4f, %d norm outlier(s), %d rank-1 dominant\n",
		rep.LayerCount, len(rep.ModulesToSave), rep.MedianDeltaFrob, rep.MaxDeltaFrob, rep.OutlierCount, rep.Rank1DominantCount)
	return nil
}

func writeJSON(v any, out string) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if out == "" {
		_, err = os.Stdout.Write(b)
		return err
	}
	return os.WriteFile(out, b, 0o644)
}
