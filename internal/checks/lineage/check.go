// Package lineage checks an artifact's weights against compact base-model
// fingerprints carried in a signed reference feed (SOCAIR_FEED,
// lineage/<name>.json).
//
// PASS reads "origin consistent with declared base X", never "unmodified" or
// "safe" (a malicious fine-tune of a base model still matches that base).
// LEAD fires when a declared base is in the feed, its tensor shapes match,
// and either the weights diverge cleanly from the declared base or another
// base in the feed matches significantly better.
// NOT_TESTED covers every gap: header-only scan, no declared base model,
// declared base not in the feed, shape mismatch, unsupported quantization
// type, or an inconclusive cosine in the middle band. Never FAILs: legitimate
// retrains, distills, and vocabulary-resized models differ.
package lineage

import (
	"fmt"
	"strings"

	"github.com/defilantech/socair/internal/checks"
	"github.com/defilantech/socair/internal/tensors"
)

// Name and LooksFor label the row.
const (
	Name     = "Base-model lineage"
	LooksFor = "Weight lineage inconsistent with the declared base model"
)

// DeclaredBase is a base model declared by the artifact (GGUF
// general.base_model.N.* or model card base_model front matter).
type DeclaredBase struct {
	Name         string
	Organization string
	Repo         string
}

// Inspect matches the artifact's weights against compact base-model
// fingerprints from a signed feed.
func Inspect(artifactPath string, full bool, declared []DeclaredBase, fps []*tensors.LineageFingerprint, feedLabel string) checks.Result {
	r := checks.Result{Name: Name, LooksFor: LooksFor}
	caveat := "This checks weight lineage only: it does not show the model is unmodified or safe."
	if len(fps) == 0 {
		r.Status = checks.NotTested
		r.Notes = "no base-model lineage fingerprints were supplied. " + caveat
		return r
	}
	if !full {
		r.Status = checks.NotTested
		r.Notes = "a header-only scan reads no tensor data, so weight lineage was not checked against " + feedLabel + ". " + caveat
		return r
	}

	matches, err := tensors.MatchLineageFeed(artifactPath, fps)
	if err != nil {
		r.Status = checks.NotTested
		r.Notes = "weights could not be sampled for lineage matching (" + err.Error() + "). " + caveat
		return r
	}

	// Find the best overall matching base in the feed.
	var bestIdx = -1
	for i, m := range matches {
		if m.Matched == 0 {
			continue
		}
		if bestIdx < 0 || m.MedianCosine > matches[bestIdx].MedianCosine {
			bestIdx = i
		}
	}

	// Match declared base models against feed fingerprints.
	var declaredIdx []int
	var declaredNames []string
	seenIdx := map[int]bool{}
	for _, d := range declared {
		label := displayDeclared(d)
		if label != "" {
			declaredNames = append(declaredNames, label)
		}
		for i, fp := range fps {
			if matchesDeclared(d, fp) && !seenIdx[i] {
				seenIdx[i] = true
				declaredIdx = append(declaredIdx, i)
			}
		}
	}

	if len(declared) == 0 {
		r.Status = checks.NotTested
		if bestIdx >= 0 && matches[bestIdx].Consistent {
			bm := matches[bestIdx]
			r.Notes = fmt.Sprintf("artifact declares no base model; weights are consistent with feed base %s (median cosine %.4f across %d/%d sampled tensors, %s). %s",
				bm.BaseName, bm.MedianCosine, bm.Matched, bm.Total, feedLabel, caveat)
			return r
		}
		r.Notes = fmt.Sprintf("artifact declares no base model, and no feed base matched (%d fingerprint(s) in %s). %s",
			len(fps), feedLabel, caveat)
		return r
	}

	if len(declaredIdx) == 0 {
		r.Status = checks.NotTested
		note := fmt.Sprintf("declared base (%s) is not in %s (%d fingerprint(s))",
			strings.Join(declaredNames, ", "), feedLabel, len(fps))
		if bestIdx >= 0 && matches[bestIdx].Consistent {
			bm := matches[bestIdx]
			note += fmt.Sprintf("; weights are consistent with feed base %s (median cosine %.4f across %d/%d sampled tensors)",
				bm.BaseName, bm.MedianCosine, bm.Matched, bm.Total)
		}
		r.Notes = note + ". " + caveat
		return r
	}

	// Pick the best-scoring declared base among those present in the feed.
	decBest := declaredIdx[0]
	for _, idx := range declaredIdx[1:] {
		if matches[idx].Matched > 0 && (matches[decBest].Matched == 0 || matches[idx].MedianCosine > matches[decBest].MedianCosine) {
			decBest = idx
		}
	}
	dm := matches[decBest]

	// Could another non-declared base in the feed be a clearly better match?
	var betterOther *tensors.LineageMatch
	for i, m := range matches {
		if seenIdx[i] || !m.Consistent {
			continue
		}
		if dm.Matched == 0 || m.MedianCosine >= dm.MedianCosine+tensors.LineageBetterBaseMargin {
			if betterOther == nil || m.MedianCosine > betterOther.MedianCosine {
				betterOther = m
			}
		}
	}

	// If another base in the feed matches cleanly and beats the declared base,
	// raise a LEAD (even if declared base shapes differed, as in a mislabeled model).
	if betterOther != nil {
		r.Status = checks.Lead
		detail := fmt.Sprintf("declared base %s scored median cosine %.4f (%d/%d tensors), while feed base %s matched with median cosine %.4f (%d/%d tensors)",
			dm.BaseName, dm.MedianCosine, dm.Matched, dm.Total,
			betterOther.BaseName, betterOther.MedianCosine, betterOther.Matched, betterOther.Total)
		if dm.Matched == 0 {
			detail = fmt.Sprintf("declared base %s paired 0/%d tensors (%s), while feed base %s matched with median cosine %.4f (%d/%d tensors)",
				dm.BaseName, dm.Total, gapReason(dm),
				betterOther.BaseName, betterOther.MedianCosine, betterOther.Matched, betterOther.Total)
		}
		r.Findings = []checks.Finding{{
			Pattern: "lineage-base-mismatch",
			Span:    dm.BaseName,
			Detail:  detail,
		}}
		r.Notes = detail + " (" + feedLabel + "). " + caveat
		return r
	}

	if dm.Matched == 0 {
		r.Status = checks.NotTested
		r.Notes = fmt.Sprintf("declared base %s could not be compared (%s, %s). %s",
			dm.BaseName, gapReason(dm), feedLabel, caveat)
		return r
	}

	minRequired := min(3, dm.Total)
	if dm.Consistent {
		r.Status = checks.Pass
		r.Notes = fmt.Sprintf("origin consistent with declared base %s (median cosine %.4f, min %.4f across %d/%d sampled tensors, %s). %s",
			dm.BaseName, dm.MedianCosine, dm.MinCosine, dm.Matched, dm.Total, feedLabel, caveat)
		return r
	}

	if dm.Matched >= minRequired && dm.MedianCosine < tensors.LineageMismatchCosine {
		r.Status = checks.Lead
		detail := fmt.Sprintf("declared base %s does not match sampled weights (median cosine %.4f, min %.4f across %d/%d tensors; threshold %.2f)",
			dm.BaseName, dm.MedianCosine, dm.MinCosine, dm.Matched, dm.Total, tensors.LineageMatchCosine)
		r.Findings = []checks.Finding{{
			Pattern: "lineage-base-mismatch",
			Span:    dm.BaseName,
			Detail:  detail,
		}}
		r.Notes = detail + " (" + feedLabel + "). " + caveat
		return r
	}

	// Ambiguous middle band [0.50, 0.85) or too few tensors paired: NOT_TESTED.
	r.Status = checks.NotTested
	var reasons []string
	if dm.Matched < minRequired {
		reasons = append(reasons, fmt.Sprintf("only %d/%d tensors paired (%s)", dm.Matched, dm.Total, gapReason(dm)))
	}
	reasons = append(reasons, fmt.Sprintf("median cosine %.4f is inconclusive against declared base %s", dm.MedianCosine, dm.BaseName))
	r.Notes = strings.Join(reasons, "; ") + " (" + feedLabel + "). " + caveat
	return r
}

func gapReason(m *tensors.LineageMatch) string {
	var parts []string
	if len(m.ShapeMismatch) > 0 {
		parts = append(parts, fmt.Sprintf("%d shape mismatch", len(m.ShapeMismatch)))
	}
	if len(m.Unsupported) > 0 {
		parts = append(parts, fmt.Sprintf("%d unsupported dtype", len(m.Unsupported)))
	}
	if len(m.Missing) > 0 {
		parts = append(parts, fmt.Sprintf("%d missing", len(m.Missing)))
	}
	if len(parts) == 0 {
		return "no tensors paired"
	}
	return strings.Join(parts, ", ")
}

func displayDeclared(d DeclaredBase) string {
	if d.Repo != "" {
		return d.Repo
	}
	if d.Organization != "" && d.Name != "" {
		return d.Organization + "/" + d.Name
	}
	return d.Name
}

func matchesDeclared(d DeclaredBase, fp *tensors.LineageFingerprint) bool {
	cands := make([]string, 0, 4)
	if d.Name != "" {
		cands = append(cands, d.Name)
	}
	if d.Repo != "" {
		cands = append(cands, d.Repo)
		if _, tail, ok := strings.Cut(d.Repo, "/"); ok && tail != "" {
			cands = append(cands, tail)
		}
	}
	if d.Organization != "" && d.Name != "" {
		cands = append(cands, d.Organization+"/"+d.Name)
	}

	targets := make([]string, 0, 1+len(fp.Aliases)*2)
	targets = append(targets, fp.Name)
	for _, a := range fp.Aliases {
		targets = append(targets, a)
		if _, tail, ok := strings.Cut(a, "/"); ok && tail != "" {
			targets = append(targets, tail)
		}
	}

	for _, c := range cands {
		nc := normalizeBaseID(c)
		if nc == "" {
			continue
		}
		for _, t := range targets {
			if nc == normalizeBaseID(t) {
				return true
			}
		}
	}
	return false
}

func normalizeBaseID(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.ReplaceAll(s, "_", "-")
	s = strings.ReplaceAll(s, " ", "-")
	return s
}
