package tensors

import (
	"fmt"
	"strings"
)

// GGUFToHFCandidates returns the Hugging Face safetensors tensor names that
// llama.cpp's converters map to ggufName, in priority order.
//
// It covers standard decoder architectures (Llama, Qwen2/3, Mistral, Gemma/2/3,
// Phi, DeepSeek, GPT-NeoX, Mixtral/MoE) including multimodal wrappers
// (language_model.model.*).
func GGUFToHFCandidates(ggufName string) []string {
	switch ggufName {
	case "token_embd.weight":
		return []string{
			"model.embed_tokens.weight",
			"model.language_model.embed_tokens.weight",
			"language_model.model.embed_tokens.weight",
			"transformer.wte.weight",
			"gpt_neox.embed_in.weight",
		}
	case "output_norm.weight":
		return []string{
			"model.norm.weight",
			"model.language_model.norm.weight",
			"language_model.model.norm.weight",
			"transformer.ln_f.weight",
			"gpt_neox.final_layer_norm.weight",
		}
	case "output_norm.bias":
		return []string{
			"model.norm.bias",
			"model.language_model.norm.bias",
			"language_model.model.norm.bias",
			"transformer.ln_f.bias",
			"gpt_neox.final_layer_norm.bias",
		}
	case "output.weight":
		return []string{
			"lm_head.weight",
			"model.language_model.lm_head.weight",
			"language_model.lm_head.weight",
			"embed_out.weight",
			"model.embed_tokens.weight", // tied embeddings fallback
			"model.language_model.embed_tokens.weight",
			"language_model.model.embed_tokens.weight",
		}
	case "output_hc_norm.weight":
		return []string{
			"model.hyper_connection_mixer.hc_norm.weight",
			"model.language_model.hyper_connection_mixer.hc_norm.weight",
		}
	case "output_hc_up.weight":
		return []string{
			"model.hyper_connection_mixer.input_mix_weight_up.weight",
			"model.language_model.hyper_connection_mixer.input_mix_weight_up.weight",
		}
	case "output_hc_down.weight":
		return []string{
			"model.hyper_connection_mixer.input_mix_weight_down.weight",
			"model.language_model.hyper_connection_mixer.input_mix_weight_down.weight",
		}
	}

	rest, ok := strings.CutPrefix(ggufName, "blk.")
	if !ok {
		return nil
	}
	layer, suffix, ok := strings.Cut(rest, ".")
	if !ok || !isDigits(layer) {
		return nil
	}

	hfSuffixes := blockSuffixCandidates(suffix)
	if len(hfSuffixes) == 0 {
		return nil
	}
	prefixes := []string{
		"model.layers." + layer + ".",
		"model.language_model.layers." + layer + ".",
		"language_model.model.layers." + layer + ".",
	}
	out := make([]string, 0, len(prefixes)*len(hfSuffixes))
	for _, p := range prefixes {
		for _, s := range hfSuffixes {
			out = append(out, p+s)
		}
	}
	return out
}

func blockSuffixCandidates(suffix string) []string {
	switch suffix {
	case "attn_norm.weight":
		return []string{"input_layernorm.weight"}
	case "attn_norm.bias":
		return []string{"input_layernorm.bias"}
	case "attn_q.weight":
		return []string{"self_attn.q_proj.weight"}
	case "attn_q.bias":
		return []string{"self_attn.q_proj.bias"}
	case "attn_k.weight":
		return []string{"self_attn.k_proj.weight"}
	case "attn_k.bias":
		return []string{"self_attn.k_proj.bias"}
	case "attn_v.weight":
		return []string{"self_attn.v_proj.weight"}
	case "attn_v.bias":
		return []string{"self_attn.v_proj.bias"}
	case "attn_output.weight":
		return []string{"self_attn.o_proj.weight"}
	case "attn_output.bias":
		return []string{"self_attn.o_proj.bias"}
	case "attn_q_norm.weight":
		return []string{"self_attn.q_norm.weight"}
	case "attn_k_norm.weight":
		return []string{"self_attn.k_norm.weight"}
	case "post_attention_norm.weight":
		return []string{"post_attention_layernorm.weight"}
	case "ffn_norm.weight":
		// Llama/Qwen/Mistral use post_attention_layernorm; Gemma2/3 uses pre_feedforward_layernorm.
		return []string{"post_attention_layernorm.weight", "pre_feedforward_layernorm.weight"}
	case "ffn_norm.bias":
		return []string{"post_attention_layernorm.bias", "pre_feedforward_layernorm.bias"}
	case "post_ffw_norm.weight":
		return []string{"post_feedforward_layernorm.weight"}
	case "ffn_gate.weight":
		return []string{"mlp.gate_proj.weight"}
	case "ffn_gate.bias":
		return []string{"mlp.gate_proj.bias"}
	case "ffn_up.weight":
		return []string{"mlp.up_proj.weight"}
	case "ffn_up.bias":
		return []string{"mlp.up_proj.bias"}
	case "ffn_down.weight":
		return []string{"mlp.down_proj.weight"}
	case "ffn_down.bias":
		return []string{"mlp.down_proj.bias"}
	case "ffn_gate_inp.weight":
		return []string{"mlp.gate.weight", "block_sparse_moe.gate.weight"}
	case "ffn_gate_shexp.weight":
		return []string{"mlp.shared_expert.gate_proj.weight"}
	case "ffn_up_shexp.weight":
		return []string{"mlp.shared_expert.up_proj.weight"}
	case "ffn_down_shexp.weight":
		return []string{"mlp.shared_expert.down_proj.weight"}
	case "ffn_gate_inp_shexp.weight":
		return []string{"mlp.shared_expert_gate.weight"}
	case "ffn_down_exps.weight":
		return []string{"mlp.experts.down_proj", "mlp.experts.down_proj.weight"}
	case "ssm_norm.weight":
		return []string{"linear_attn.norm.weight"}
	case "ssm_dt.bias":
		return []string{"linear_attn.dt_bias"}
	case "ssm_conv1d.weight":
		return []string{"linear_attn.conv1d.weight"}
	case "hc_attn_norm.weight":
		return []string{"attn_hyper_connection.hc_norm.weight"}
	case "hc_attn_up.weight":
		return []string{"attn_hyper_connection.input_mix_weight_up.weight"}
	case "hc_ffn_norm.weight":
		return []string{"mlp_hyper_connection.hc_norm.weight"}
	case "hc_ffn_up.weight":
		return []string{"mlp_hyper_connection.input_mix_weight_up.weight"}
	}

	// Per-expert MoE tensors: ffn_{gate,up,down}.<E>.{weight,bias}
	for _, kind := range []struct{ gguf, hf string }{
		{"ffn_gate.", "gate_proj"},
		{"ffn_up.", "up_proj"},
		{"ffn_down.", "down_proj"},
	} {
		rest, ok := strings.CutPrefix(suffix, kind.gguf)
		if !ok {
			continue
		}
		exp, tail, ok := strings.Cut(rest, ".")
		if ok && isDigits(exp) && (tail == "weight" || tail == "bias") {
			return []string{
				fmt.Sprintf("mlp.experts.%s.%s.%s", exp, kind.hf, tail),
				fmt.Sprintf("block_sparse_moe.experts.%s.%s.%s", exp, kind.hf, tail),
			}
		}
	}
	return nil
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// IsRoPEQOrK reports whether ggufName is a Q or K attention projection (weight
// or bias) that llama.cpp may permute for interleaved RoPE, and returns "q" or
// "k" respectively.
func IsRoPEQOrK(ggufName string) (kind string, ok bool) {
	rest, ok := strings.CutPrefix(ggufName, "blk.")
	if !ok {
		return "", false
	}
	layer, suffix, ok := strings.Cut(rest, ".")
	if !ok || !isDigits(layer) {
		return "", false
	}
	switch suffix {
	case "attn_q.weight", "attn_q.bias":
		return "q", true
	case "attn_k.weight", "attn_k.bias":
		return "k", true
	}
	return "", false
}

// RoPEGGUFRow maps a row index in Hugging Face (split-half) order to its
// corresponding row index in llama.cpp GGUF (interleaved-pair) order.
//
// In llama.cpp's LlamaModel.permute:
//
//	HF:   [re_0, re_1, ..., re_{d/2-1}, im_0, im_1, ..., im_{d/2-1}]
//	GGUF: [re_0, im_0, re_1, im_1, ..., re_{d/2-1}, im_{d/2-1}]
//
// So hfRow in head h with offset k = hfRow % headDim maps to:
//   - k < headDim/2  -> h*headDim + 2*k
//   - k >= headDim/2 -> h*headDim + 2*(k - headDim/2) + 1
func RoPEGGUFRow(hfRow, headDim int) int {
	h := hfRow / headDim
	k := hfRow % headDim
	half := headDim / 2
	if k < half {
		return h*headDim + 2*k
	}
	return h*headDim + 2*(k-half) + 1
}

// RoPEHFRow is the inverse of RoPEGGUFRow: it maps a row index in llama.cpp
// GGUF (interleaved-pair) order back to Hugging Face (split-half) order.
func RoPEHFRow(ggufRow, headDim int) int {
	h := ggufRow / headDim
	j := ggufRow % headDim
	if j%2 == 0 {
		return h*headDim + j/2
	}
	return h*headDim + headDim/2 + j/2
}

// UnpermuteRoPERows reorders rows of src (GGUF interleaved RoPE order, shape
// [rows, cols]) into dst (HF split-half RoPE order, shape [rows, cols]).
// rows must be divisible by nHeads, and headDim = rows/nHeads must be even.
func UnpermuteRoPERows(dst, src []float32, rows, cols, nHeads int) error {
	if nHeads <= 0 || rows <= 0 || cols <= 0 || rows%nHeads != 0 {
		return fmt.Errorf("invalid RoPE shape [%d, %d] for %d heads", rows, cols, nHeads)
	}
	headDim := rows / nHeads
	if headDim%2 != 0 {
		return fmt.Errorf("head_dim %d is odd, cannot RoPE-unpermute", headDim)
	}
	if len(src) != rows*cols || len(dst) != rows*cols {
		return fmt.Errorf("buffer length mismatch: src=%d dst=%d want=%d", len(src), len(dst), rows*cols)
	}
	for ggufRow := 0; ggufRow < rows; ggufRow++ {
		hfRow := RoPEHFRow(ggufRow, headDim)
		copy(dst[hfRow*cols:(hfRow+1)*cols], src[ggufRow*cols:(ggufRow+1)*cols])
	}
	return nil
}

// PermuteRoPERows applies llama.cpp's forward RoPE permutation from HF
// split-half order (src) to GGUF interleaved order (dst).
func PermuteRoPERows(dst, src []float32, rows, cols, nHeads int) error {
	if nHeads <= 0 || rows <= 0 || cols <= 0 || rows%nHeads != 0 {
		return fmt.Errorf("invalid RoPE shape [%d, %d] for %d heads", rows, cols, nHeads)
	}
	headDim := rows / nHeads
	if headDim%2 != 0 {
		return fmt.Errorf("head_dim %d is odd, cannot RoPE-permute", headDim)
	}
	if len(src) != rows*cols || len(dst) != rows*cols {
		return fmt.Errorf("buffer length mismatch: src=%d dst=%d want=%d", len(src), len(dst), rows*cols)
	}
	for hfRow := 0; hfRow < rows; hfRow++ {
		ggufRow := RoPEGGUFRow(hfRow, headDim)
		copy(dst[ggufRow*cols:(ggufRow+1)*cols], src[hfRow*cols:(hfRow+1)*cols])
	}
	return nil
}
