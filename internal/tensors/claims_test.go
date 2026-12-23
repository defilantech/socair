package tensors

import (
	"testing"
)

func intPtr(v int) *int { return &v }

func TestEvaluateClaimIdentical(t *testing.T) {
	clean := ChangeMap{Unchanged: []string{"a", "b"}}
	if r := EvaluateClaim(ClaimSpec{Kind: ClaimIdentical}, clean); !r.Holds || len(r.Violations) != 0 {
		t.Fatalf("clean identical claim should hold: %+v", r)
	}
	changed := ChangeMap{Unchanged: []string{"a"}, Changed: []string{"b"}}
	if r := EvaluateClaim(ClaimSpec{Kind: ClaimIdentical}, changed); r.Holds || len(r.Violations) != 1 {
		t.Fatalf("modified tensor must violate identical claim: %+v", r)
	}
}

func TestEvaluateClaimAdapterOnly(t *testing.T) {
	ok := ChangeMap{
		Unchanged: []string{"model.layers.0.self_attn.v_proj.weight"},
		Added:     []string{"model.layers.0.self_attn.v_proj.lora_A.weight", "model.layers.0.self_attn.v_proj.lora_B.weight"},
	}
	if r := EvaluateClaim(ClaimSpec{Kind: ClaimAdapterOnly}, ok); !r.Holds || len(r.Violations) != 0 {
		t.Fatalf("pure adapter addition should hold: %+v", r)
	}

	// Base weight changed -> violation.
	modBase := ChangeMap{
		Changed: []string{"model.layers.0.self_attn.v_proj.weight"},
		Added:   []string{"model.layers.0.self_attn.v_proj.lora_A.weight"},
	}
	if r := EvaluateClaim(ClaimSpec{Kind: ClaimAdapterOnly}, modBase); r.Holds || len(r.Violations) != 1 {
		t.Fatalf("modified base weight must violate adapter-only claim: %+v", r)
	}

	// Non-adapter tensor added -> violation.
	extraNonAdapter := ChangeMap{
		Unchanged: []string{"model.layers.0.self_attn.v_proj.weight"},
		Added:     []string{"model.layers.99.mlp.down_proj.weight"},
	}
	if r := EvaluateClaim(ClaimSpec{Kind: ClaimAdapterOnly}, extraNonAdapter); r.Holds || len(r.Violations) != 1 {
		t.Fatalf("non-adapter extra tensor must violate adapter-only claim: %+v", r)
	}
}

// TestEvaluateClaimFrozenExceptFalsification covers #163's falsification case:
// derive a model from a base with 2 tensors changed under a claim of 1 -> expect violation.
func TestEvaluateClaimFrozenExceptFalsification(t *testing.T) {
	oneChanged := ChangeMap{
		Unchanged: []string{"model.layers.0.self_attn.o_proj.weight"},
		Changed:   []string{"model.layers.0.self_attn.q_proj.weight"},
	}
	twoChanged := ChangeMap{
		Unchanged: []string{"model.layers.0.self_attn.o_proj.weight"},
		Changed:   []string{"model.layers.0.self_attn.q_proj.weight", "model.layers.0.self_attn.v_proj.weight"},
	}

	// Claim max_changed = 1: 1 changed holds, 2 changed violates.
	if r := EvaluateClaim(ClaimSpec{Kind: ClaimFrozenExcept, MaxChanged: intPtr(1)}, oneChanged); !r.Holds {
		t.Fatalf("1 changed under max_changed=1 should hold: %+v", r)
	}
	if r := EvaluateClaim(ClaimSpec{Kind: ClaimFrozenExcept, MaxChanged: intPtr(1)}, twoChanged); r.Holds || len(r.Violations) != 2 {
		t.Fatalf("2 changed under max_changed=1 must violate: %+v", r)
	}

	// Claim allowed_changed = ["*q_proj*"]: q_proj only holds, q_proj+v_proj violates on v_proj.
	if r := EvaluateClaim(ClaimSpec{Kind: ClaimFrozenExcept, AllowedChanged: []string{"*q_proj*"}}, oneChanged); !r.Holds {
		t.Fatalf("q_proj under allowed *q_proj* should hold: %+v", r)
	}
	r := EvaluateClaim(ClaimSpec{Kind: ClaimFrozenExcept, AllowedChanged: []string{"*q_proj*"}}, twoChanged)
	if r.Holds || len(r.Violations) != 1 || r.Violations[0].Tensor != "model.layers.0.self_attn.v_proj.weight" {
		t.Fatalf("v_proj change outside *q_proj* must violate specifically on v_proj: %+v", r)
	}

	// Cross-format stays undecided (NOT_TESTED), never false violation.
	cross := ChangeMap{CrossFormat: true, NotComparable: []string{"w"}}
	if r := EvaluateClaim(ClaimSpec{Kind: ClaimIdentical}, cross); r.Holds || len(r.Violations) != 0 || r.Undecided == "" {
		t.Fatalf("cross-format claim must be undecided: %+v", r)
	}
}
