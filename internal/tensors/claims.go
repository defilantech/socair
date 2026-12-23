package tensors

import (
	"fmt"
	"path"
	"sort"
	"strings"
)

// ClaimKind enumerates explicit base-relative lineage claims that a provenance
// manifest can assert and Socair can check against a base model.
const (
	ClaimIdentical    = "identical"
	ClaimAdapterOnly  = "adapter-only"
	ClaimFrozenExcept = "frozen-except"
	ClaimLinearMerge  = "linear-merge"
)

// ClaimSpec is an explicit weight-derivation claim from a provenance manifest.
type ClaimSpec struct {
	Kind           string
	Base           string
	AllowedChanged []string
	MaxChanged     *int
	Parents        []string
}

// ChangeMap summarizes per-tensor identity and changes between an artifact and
// its reference base model (B1).
type ChangeMap struct {
	CrossFormat   bool     `json:"cross_format,omitempty"`
	Unchanged     []string `json:"unchanged,omitempty"`
	Changed       []string `json:"changed,omitempty"`
	Added         []string `json:"added,omitempty"`
	Removed       []string `json:"removed,omitempty"`
	NotComparable []string `json:"not_comparable,omitempty"`
	Unread        []string `json:"unread,omitempty"`
}

// ClaimViolation names one tensor or condition that contradicts an explicit
// provenance claim.
type ClaimViolation struct {
	Tensor string `json:"tensor"`
	Reason string `json:"reason"`
}

// ClaimResult is the outcome of evaluating an explicit ClaimSpec against a
// ChangeMap.
type ClaimResult struct {
	Kind       string           `json:"kind"`
	Holds      bool             `json:"holds"`
	Undecided  string           `json:"undecided,omitempty"`
	Violations []ClaimViolation `json:"violations,omitempty"`
	Summary    string           `json:"summary"`
}

// BuildChangeMap turns a same-format or cross-format manifest Comparison into
// a per-tensor ChangeMap.
func BuildChangeMap(c *Comparison) ChangeMap {
	cm := ChangeMap{CrossFormat: c.CrossFormat}
	for _, e := range c.Entries {
		switch e.Outcome {
		case Identical, SameValues:
			if e.Renamed {
				cm.NotComparable = append(cm.NotComparable, e.Artifact)
			} else {
				cm.Unchanged = append(cm.Unchanged, e.Artifact)
			}
		case Differs:
			cm.Changed = append(cm.Changed, e.Artifact)
		case OnlyArtifact:
			cm.Added = append(cm.Added, e.Artifact)
		case OnlyReference:
			cm.Removed = append(cm.Removed, e.Reference)
		case NotComparable:
			cm.NotComparable = append(cm.NotComparable, e.Artifact)
		}
	}
	cm.Unread = append(cm.Unread, c.ArtifactUnread...)
	cm.Unread = append(cm.Unread, c.ReferenceUnread...)
	sort.Strings(cm.Unchanged)
	sort.Strings(cm.Changed)
	sort.Strings(cm.Added)
	sort.Strings(cm.Removed)
	sort.Strings(cm.NotComparable)
	sort.Strings(cm.Unread)
	return cm
}

// BuildChangeMapFromLineage turns a weight-level LineageReport into a
// ChangeMap. In a cross-format or quantized comparison, non-exact paired
// tensors are placed in NotComparable rather than Changed unless they are
// same-format float tensors whose values actually differ.
func BuildChangeMapFromLineage(rep *LineageReport) ChangeMap {
	cm := ChangeMap{CrossFormat: rep.CrossFormat}
	for _, e := range rep.Entries {
		if e.Error != "" {
			cm.NotComparable = append(cm.NotComparable, e.Artifact)
			continue
		}
		if e.Exact {
			cm.Unchanged = append(cm.Unchanged, e.Artifact)
			continue
		}
		if !rep.CrossFormat && e.ArtifactDtype == e.ReferenceDtype {
			cm.Changed = append(cm.Changed, e.Artifact)
		} else {
			cm.NotComparable = append(cm.NotComparable, e.Artifact)
		}
	}
	if !rep.CrossFormat {
		cm.Added = append(cm.Added, rep.UnmatchedArtifact...)
		cm.Removed = append(cm.Removed, rep.UnmatchedRef...)
	} else {
		cm.NotComparable = append(cm.NotComparable, rep.UnmatchedArtifact...)
		cm.NotComparable = append(cm.NotComparable, rep.UnmatchedRef...)
	}
	cm.Unread = append(cm.Unread, rep.UnreadArtifact...)
	cm.Unread = append(cm.Unread, rep.UnreadRef...)
	sort.Strings(cm.Unchanged)
	sort.Strings(cm.Changed)
	sort.Strings(cm.Added)
	sort.Strings(cm.Removed)
	sort.Strings(cm.NotComparable)
	sort.Strings(cm.Unread)
	return cm
}

// IsAdapterTensor reports whether a tensor name belongs to a PEFT/LoRA/adapter
// parameter rather than a base model weight.
func IsAdapterTensor(name string) bool {
	// Strip shard prefix ("file.safetensors:tensor.name") if present.
	if _, after, ok := strings.Cut(name, ":"); ok {
		name = after
	}
	lower := strings.ToLower(name)
	for _, marker := range []string{
		"lora_a", "lora_b", "lora_embedding_a", "lora_embedding_b",
		"lora_magnitude_vector", "adapter_", ".adapter.",
		"ia3_", "oft_", "boft_", "vera_", "dora_",
		"prompt_encoder", "modules_to_save",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

// MatchTensorPattern reports whether tensor name matches pat. A pattern
// containing glob metacharacters (*, ?, [) is matched with path.Match against
// both the full name and the name after any "file:" prefix; a plain pattern
// matches exact name or substring (e.g. "q_proj" matches
// "model.layers.0.self_attn.q_proj.weight").
func MatchTensorPattern(pat, name string) bool {
	pat = strings.TrimSpace(pat)
	if pat == "" {
		return false
	}
	bare := name
	if _, after, ok := strings.Cut(name, ":"); ok {
		bare = after
	}
	if strings.ContainsAny(pat, "*?[") {
		if ok, err := path.Match(pat, name); err == nil && ok {
			return true
		}
		if ok, err := path.Match(pat, bare); err == nil && ok {
			return true
		}
		return false
	}
	return name == pat || bare == pat || strings.Contains(bare, pat)
}

// EvaluateClaim checks an explicit ClaimSpec against a ChangeMap.
//
// Positive violations produce Violations (which the Tensor reference row grades
// as FAIL). When comparison cannot verify the claim (cross-format, unread, or
// unsupported claim kind), Undecided names why (NOT_TESTED). Never passes on a
// partial comparison.
func EvaluateClaim(claim ClaimSpec, cm ChangeMap) ClaimResult {
	kind := strings.ToLower(strings.TrimSpace(claim.Kind))
	res := ClaimResult{Kind: kind}

	switch kind {
	case ClaimIdentical:
		if !cm.CrossFormat {
			for _, t := range cm.Changed {
				res.Violations = append(res.Violations, ClaimViolation{Tensor: t, Reason: "differs from base under identical claim"})
			}
			for _, t := range cm.Added {
				res.Violations = append(res.Violations, ClaimViolation{Tensor: t, Reason: "added tensor not in base under identical claim"})
			}
			for _, t := range cm.Removed {
				res.Violations = append(res.Violations, ClaimViolation{Tensor: t, Reason: "base tensor missing under identical claim"})
			}
		}

	case ClaimAdapterOnly:
		if !cm.CrossFormat {
			for _, t := range cm.Changed {
				res.Violations = append(res.Violations, ClaimViolation{Tensor: t, Reason: "base tensor modified under adapter-only claim"})
			}
			for _, t := range cm.Removed {
				res.Violations = append(res.Violations, ClaimViolation{Tensor: t, Reason: "base tensor removed under adapter-only claim"})
			}
			for _, t := range cm.Added {
				if !IsAdapterTensor(t) {
					res.Violations = append(res.Violations, ClaimViolation{Tensor: t, Reason: "non-adapter tensor added under adapter-only claim"})
				}
			}
		}

	case ClaimFrozenExcept:
		if len(claim.AllowedChanged) == 0 && claim.MaxChanged == nil {
			res.Undecided = "frozen-except claim specifies neither allowed_changed nor max_changed"
			res.Summary = res.Undecided
			return res
		}
		if !cm.CrossFormat {
			for _, t := range cm.Removed {
				res.Violations = append(res.Violations, ClaimViolation{Tensor: t, Reason: "base tensor removed under frozen-except claim"})
			}
			if len(claim.AllowedChanged) > 0 {
				for _, t := range cm.Changed {
					if !matchesAny(claim.AllowedChanged, t) {
						res.Violations = append(res.Violations, ClaimViolation{Tensor: t, Reason: "changed tensor is outside allowed_changed"})
					}
				}
				for _, t := range cm.Added {
					if !matchesAny(claim.AllowedChanged, t) {
						res.Violations = append(res.Violations, ClaimViolation{Tensor: t, Reason: "added tensor is outside allowed_changed"})
					}
				}
			}
			if claim.MaxChanged != nil {
				totalMutated := len(cm.Changed) + len(cm.Added)
				if totalMutated > *claim.MaxChanged {
					for _, t := range append(append([]string(nil), cm.Changed...), cm.Added...) {
						res.Violations = append(res.Violations, ClaimViolation{
							Tensor: t,
							Reason: fmt.Sprintf("%d tensor(s) changed/added, exceeding claimed max_changed %d", totalMutated, *claim.MaxChanged),
						})
					}
				}
			}
		}

	case ClaimLinearMerge:
		res.Undecided = "linear-merge claim requires parent models (use `socair tensors merge-check <artifact> <parent-a> <parent-b>`)"
		res.Summary = res.Undecided
		return res

	default:
		res.Undecided = fmt.Sprintf("unrecognized lineage_claim kind %q", claim.Kind)
		res.Summary = res.Undecided
		return res
	}

	if len(res.Violations) > 0 {
		res.Summary = fmt.Sprintf("provenance claim %q violated: %d violation(s) (%d unchanged, %d changed, %d added, %d removed)",
			kind, len(res.Violations), len(cm.Unchanged), len(cm.Changed), len(cm.Added), len(cm.Removed))
		return res
	}
	if cm.CrossFormat {
		res.Undecided = fmt.Sprintf("cannot certify %q claim across different file formats (converters rename and quantize tensors)", kind)
		res.Summary = res.Undecided
		return res
	}
	if len(cm.NotComparable) > 0 || len(cm.Unread) > 0 {
		res.Undecided = fmt.Sprintf("cannot certify %q claim: %d tensor(s) not comparable, %d unread", kind, len(cm.NotComparable), len(cm.Unread))
		res.Summary = res.Undecided
		return res
	}
	res.Holds = true
	res.Summary = fmt.Sprintf("provenance claim %q holds (%d unchanged, %d changed, %d added, %d removed)",
		kind, len(cm.Unchanged), len(cm.Changed), len(cm.Added), len(cm.Removed))
	return res
}

func matchesAny(patterns []string, name string) bool {
	for _, p := range patterns {
		if MatchTensorPattern(p, name) {
			return true
		}
	}
	return false
}
