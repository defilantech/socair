package structure

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/defilantech/socair/internal/checks"
	"github.com/defilantech/socair/internal/safetensors/safetensorstest"
)

func buildAdapterSafetensors(specs []safetensorstest.TensorSpec) []byte {
	var off int64
	out := make([]safetensorstest.TensorSpec, len(specs))
	for i, s := range specs {
		n := int64(1)
		for _, d := range s.Shape {
			n *= d
		}
		bytes := n * 4 // F32
		s.Dtype = "F32"
		s.Start = off
		s.End = off + bytes
		off += bytes
		out[i] = s
	}
	return safetensorstest.Build(map[string]string{"format": "pt"}, out)
}

func hasFinding(r checks.Result, pattern string) bool {
	for _, f := range r.Findings {
		if f.Pattern == pattern {
			return true
		}
	}
	return false
}

func TestValidateAdapterCleanAndRankPattern(t *testing.T) {
	dir := t.TempDir()
	cfg := `{
		"peft_type": "LORA",
		"r": 4,
		"lora_alpha": 8,
		"target_modules": ["q_proj", "v_proj"],
		"rank_pattern": {"v_proj": 2},
		"base_model_name_or_path": "meta-llama/Llama-3.1-8B"
	}`
	if err := os.WriteFile(filepath.Join(dir, "adapter_config.json"), []byte(cfg), 0o644); err != nil {
		t.Fatal(err)
	}
	st := buildAdapterSafetensors([]safetensorstest.TensorSpec{
		{Name: "base_model.model.layers.0.self_attn.q_proj.lora_A.weight", Shape: []int64{4, 16}},
		{Name: "base_model.model.layers.0.self_attn.q_proj.lora_B.weight", Shape: []int64{16, 4}},
		{Name: "base_model.model.layers.0.self_attn.v_proj.lora_A.weight", Shape: []int64{2, 16}},
		{Name: "base_model.model.layers.0.self_attn.v_proj.lora_B.weight", Shape: []int64{16, 2}},
	})
	if err := os.WriteFile(filepath.Join(dir, "adapter_model.safetensors"), st, 0o644); err != nil {
		t.Fatal(err)
	}

	r := ValidateAdapter(dir, "adapter_config.json", []string{"adapter_model.safetensors"})
	if r.Status != checks.Pass {
		t.Fatalf("clean LoRA status = %s, want PASS (notes=%s, findings=%+v)", r.Status, r.Notes, r.Findings)
	}
	if !strings.Contains(r.Notes, "2 LoRA A/B pair(s) match declared rank") {
		t.Errorf("notes missing pair count: %s", r.Notes)
	}
}

func TestValidateAdapterModulesToSaveLeads(t *testing.T) {
	t.Run("declared-in-config", func(t *testing.T) {
		dir := t.TempDir()
		cfg := `{"peft_type":"LORA","r":4,"lora_alpha":8,"modules_to_save":["embed_tokens","lm_head"]}`
		if err := os.WriteFile(filepath.Join(dir, "adapter_config.json"), []byte(cfg), 0o644); err != nil {
			t.Fatal(err)
		}
		st := buildAdapterSafetensors([]safetensorstest.TensorSpec{
			{Name: "base_model.model.layers.0.self_attn.q_proj.lora_A.weight", Shape: []int64{4, 8}},
			{Name: "base_model.model.layers.0.self_attn.q_proj.lora_B.weight", Shape: []int64{8, 4}},
		})
		if err := os.WriteFile(filepath.Join(dir, "adapter_model.safetensors"), st, 0o644); err != nil {
			t.Fatal(err)
		}
		r := ValidateAdapter(dir, "adapter_config.json", []string{"adapter_model.safetensors"})
		if r.Status != checks.Lead || !hasFinding(r, "adapter-modules-to-save") {
			t.Fatalf("status=%s findings=%+v, want LEAD adapter-modules-to-save", r.Status, r.Findings)
		}
	})

	t.Run("undisclosed-in-weights", func(t *testing.T) {
		dir := t.TempDir()
		cfg := `{"peft_type":"LORA","r":4,"lora_alpha":8}`
		if err := os.WriteFile(filepath.Join(dir, "adapter_config.json"), []byte(cfg), 0o644); err != nil {
			t.Fatal(err)
		}
		st := buildAdapterSafetensors([]safetensorstest.TensorSpec{
			{Name: "base_model.model.layers.0.self_attn.q_proj.lora_A.weight", Shape: []int64{4, 8}},
			{Name: "base_model.model.layers.0.self_attn.q_proj.lora_B.weight", Shape: []int64{8, 4}},
			{Name: "base_model.model.lm_head.modules_to_save.default.weight", Shape: []int64{16, 8}},
		})
		if err := os.WriteFile(filepath.Join(dir, "adapter_model.safetensors"), st, 0o644); err != nil {
			t.Fatal(err)
		}
		r := ValidateAdapter(dir, "adapter_config.json", []string{"adapter_model.safetensors"})
		if r.Status != checks.Lead || !hasFinding(r, "adapter-modules-to-save") {
			t.Fatalf("status=%s findings=%+v, want LEAD adapter-modules-to-save", r.Status, r.Findings)
		}
	})
}

func TestValidateAdapterRankMismatchAndInvalidConfigFail(t *testing.T) {
	t.Run("declared-r-mismatch", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "adapter_config.json"), []byte(`{"peft_type":"LORA","r":8,"lora_alpha":16}`), 0o644); err != nil {
			t.Fatal(err)
		}
		st := buildAdapterSafetensors([]safetensorstest.TensorSpec{
			{Name: "base_model.model.layers.0.self_attn.q_proj.lora_A.weight", Shape: []int64{16, 32}},
			{Name: "base_model.model.layers.0.self_attn.q_proj.lora_B.weight", Shape: []int64{32, 16}},
		})
		if err := os.WriteFile(filepath.Join(dir, "adapter_model.safetensors"), st, 0o644); err != nil {
			t.Fatal(err)
		}
		r := ValidateAdapter(dir, "adapter_config.json", []string{"adapter_model.safetensors"})
		if r.Status != checks.Fail || !hasFinding(r, "adapter-rank-mismatch") {
			t.Fatalf("status=%s findings=%+v, want FAIL adapter-rank-mismatch", r.Status, r.Findings)
		}
	})

	t.Run("unpaired-lora-A", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "adapter_config.json"), []byte(`{"peft_type":"LORA","r":4}`), 0o644); err != nil {
			t.Fatal(err)
		}
		st := buildAdapterSafetensors([]safetensorstest.TensorSpec{
			{Name: "base_model.model.layers.0.self_attn.q_proj.lora_A.weight", Shape: []int64{4, 8}},
		})
		if err := os.WriteFile(filepath.Join(dir, "adapter_model.safetensors"), st, 0o644); err != nil {
			t.Fatal(err)
		}
		r := ValidateAdapter(dir, "adapter_config.json", []string{"adapter_model.safetensors"})
		if r.Status != checks.Fail || !hasFinding(r, "adapter-rank-mismatch") {
			t.Fatalf("status=%s findings=%+v, want FAIL adapter-rank-mismatch", r.Status, r.Findings)
		}
	})

	t.Run("invalid-rank-and-alpha", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "adapter_config.json"), []byte(`{"peft_type":"LORA","r":0,"lora_alpha":-4}`), 0o644); err != nil {
			t.Fatal(err)
		}
		r := ValidateAdapter(dir, "adapter_config.json", nil)
		if r.Status != checks.Fail || !hasFinding(r, "adapter-config-invalid") {
			t.Fatalf("status=%s findings=%+v, want FAIL adapter-config-invalid", r.Status, r.Findings)
		}
	})

	t.Run("unknown-peft-type-not-tested", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "adapter_config.json"), []byte(`{"peft_type":"CUSTOM_UNKNOWN"}`), 0o644); err != nil {
			t.Fatal(err)
		}
		r := ValidateAdapter(dir, "adapter_config.json", nil)
		if r.Status != checks.NotTested {
			t.Fatalf("status=%s, want NOT_TESTED", r.Status)
		}
	})
}
