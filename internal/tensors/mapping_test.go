package tensors

import (
	"slices"
	"testing"
)

func TestGGUFToHFCandidates(t *testing.T) {
	cases := []struct {
		gguf string
		want string
	}{
		{"token_embd.weight", "model.embed_tokens.weight"},
		{"output_norm.weight", "model.norm.weight"},
		{"output.weight", "lm_head.weight"},
		{"blk.0.attn_q.weight", "model.layers.0.self_attn.q_proj.weight"},
		{"blk.15.attn_k.bias", "model.layers.15.self_attn.k_proj.bias"},
		{"blk.7.attn_output.weight", "model.layers.7.self_attn.o_proj.weight"},
		{"blk.3.attn_q_norm.weight", "model.layers.3.self_attn.q_norm.weight"},
		{"blk.12.ffn_down.weight", "model.layers.12.mlp.down_proj.weight"},
		{"blk.4.ffn_norm.weight", "model.layers.4.pre_feedforward_layernorm.weight"},
		{"blk.2.ffn_gate.5.weight", "model.layers.2.mlp.experts.5.gate_proj.weight"},
		{"blk.0.attn_q.weight", "language_model.model.layers.0.self_attn.q_proj.weight"},
	}
	for _, tc := range cases {
		cands := GGUFToHFCandidates(tc.gguf)
		if !slices.Contains(cands, tc.want) {
			t.Errorf("GGUFToHFCandidates(%q) = %v, missing %q", tc.gguf, cands, tc.want)
		}
	}
	if cands := GGUFToHFCandidates("blk.abc.attn_q.weight"); len(cands) != 0 {
		t.Errorf("expected no candidates for invalid layer, got %v", cands)
	}
}

func TestRoPEPermutationRoundTrip(t *testing.T) {
	// 2 heads, head_dim=6, cols=4 -> 12x4 matrix
	const (
		nHeads = 2
		rows   = 12
		cols   = 4
	)
	hf := make([]float32, rows*cols)
	for i := range hf {
		hf[i] = float32(i + 1)
	}
	ggufBuf := make([]float32, rows*cols)
	if err := PermuteRoPERows(ggufBuf, hf, rows, cols, nHeads); err != nil {
		t.Fatal(err)
	}
	// Verify head 0 row order:
	// HF rows 0,1,2 (re) and 3,4,5 (im) -> GGUF rows 0,3,1,4,2,5
	wantOrder := []int{0, 3, 1, 4, 2, 5, 6, 9, 7, 10, 8, 11}
	for ggufRow, srcRow := range wantOrder {
		gotFirst := ggufBuf[ggufRow*cols]
		wantFirst := hf[srcRow*cols]
		if gotFirst != wantFirst {
			t.Fatalf("ggufRow %d first elem = %g, want %g (from hfRow %d)", ggufRow, gotFirst, wantFirst, srcRow)
		}
	}
	back := make([]float32, rows*cols)
	if err := UnpermuteRoPERows(back, ggufBuf, rows, cols, nHeads); err != nil {
		t.Fatal(err)
	}
	for i := range hf {
		if back[i] != hf[i] {
			t.Fatalf("round-trip mismatch at %d: got %g, want %g", i, back[i], hf[i])
		}
	}
}
