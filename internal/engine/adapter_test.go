package engine

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/defilantech/socair/internal/report"
	"github.com/defilantech/socair/internal/safetensors/safetensorstest"
)

func buildTestLoRAWeights(rankA, rankB int64, withModulesToSave bool) []byte {
	specs := []safetensorstest.TensorSpec{
		{Name: "base_model.model.layers.0.self_attn.q_proj.lora_A.weight", Dtype: "F32", Shape: []int64{rankA, 8}, Start: 0, End: rankA * 8 * 4},
		{Name: "base_model.model.layers.0.self_attn.q_proj.lora_B.weight", Dtype: "F32", Shape: []int64{8, rankB}, Start: rankA * 8 * 4, End: (rankA + rankB) * 8 * 4},
	}
	if withModulesToSave {
		off := (rankA + rankB) * 8 * 4
		specs = append(specs, safetensorstest.TensorSpec{
			Name: "base_model.model.lm_head.modules_to_save.default.weight", Dtype: "F32", Shape: []int64{8, 8}, Start: off, End: off + 8*8*4,
		})
	}
	return safetensorstest.Build(map[string]string{"format": "pt"}, specs)
}

// TestAdapterStaticChecksAndIntakeBaseModelPolicy exercises adapter_config.json
// validation, modules_to_save LEADs, rank mismatch FAILs, and intake policy
// allowed_base_models end to end through engine.Scan (which uses streaming
// directory scans by default).
func TestAdapterStaticChecksAndIntakeBaseModelPolicy(t *testing.T) {
	for _, k := range []string{"SOCAIR_PROVENANCE", "SOCAIR_DENYLIST", "SOCAIR_REPO_MIRROR", "SOCAIR_ACCEPTED_BY", "SOCAIR_FEED", "SOCAIR_INTAKE_POLICY", "SOCAIR_LICENSE_POLICY"} {
		t.Setenv(k, "")
	}

	policyPath := filepath.Join(t.TempDir(), "intake.json")
	if err := os.WriteFile(policyPath, []byte(`{"format":"socair.intake-policy/v1","allowed_formats":["safetensors"],"allowed_base_models":["meta-llama/Llama-3.1-8B"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SOCAIR_INTAKE_POLICY", policyPath)

	t.Run("clean-approved-base", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "adapter_config.json"),
			[]byte(`{"peft_type":"LORA","r":4,"lora_alpha":8,"base_model_name_or_path":"meta-llama/Llama-3.1-8B"}`), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "adapter_model.safetensors"), buildTestLoRAWeights(4, 4, false), 0o644); err != nil {
			t.Fatal(err)
		}
		doc, err := Scan(dir)
		if err != nil {
			t.Fatal(err)
		}
		if r := lookupCheck(doc, "Format and structure"); r == nil || r.Status != report.StatusPass {
			t.Fatalf("structure = %+v, want PASS", r)
		}
		if r := lookupCheck(doc, report.IntakePolicyCheck); r == nil || r.Status != report.StatusPass {
			t.Fatalf("intake policy = %+v, want PASS", r)
		}
	})

	t.Run("modules-to-save-leads", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "adapter_config.json"),
			[]byte(`{"peft_type":"LORA","r":4,"lora_alpha":8,"modules_to_save":["lm_head"],"base_model_name_or_path":"meta-llama/Llama-3.1-8B"}`), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "adapter_model.safetensors"), buildTestLoRAWeights(4, 4, true), 0o644); err != nil {
			t.Fatal(err)
		}
		doc, err := Scan(dir)
		if err != nil {
			t.Fatal(err)
		}
		if r := lookupCheck(doc, "Format and structure"); r == nil || r.Status != report.StatusLead {
			t.Fatalf("structure = %+v, want LEAD", r)
		}
		if doc.PromotionAuthorization.State != report.StateWithheld {
			t.Fatalf("state = %q, want withheld", doc.PromotionAuthorization.State)
		}
	})

	t.Run("rank-mismatch-fails", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "adapter_config.json"),
			[]byte(`{"peft_type":"LORA","r":8,"lora_alpha":16,"base_model_name_or_path":"meta-llama/Llama-3.1-8B"}`), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "adapter_model.safetensors"), buildTestLoRAWeights(4, 4, false), 0o644); err != nil {
			t.Fatal(err)
		}
		doc, err := Scan(dir)
		if err != nil {
			t.Fatal(err)
		}
		if r := lookupCheck(doc, "Format and structure"); r == nil || r.Status != report.StatusFail {
			t.Fatalf("structure = %+v, want FAIL", r)
		}
	})

	t.Run("unapproved-base-model-fails-intake", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "adapter_config.json"),
			[]byte(`{"peft_type":"LORA","r":4,"lora_alpha":8,"base_model_name_or_path":"untrusted/Base-7B"}`), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "adapter_model.safetensors"), buildTestLoRAWeights(4, 4, false), 0o644); err != nil {
			t.Fatal(err)
		}
		doc, err := Scan(dir)
		if err != nil {
			t.Fatal(err)
		}
		if r := lookupCheck(doc, report.IntakePolicyCheck); r == nil || r.Status != report.StatusFail {
			t.Fatalf("intake policy = %+v, want FAIL", r)
		}
		if doc.PromotionAuthorization.State != report.StateWithheld {
			t.Fatalf("state = %q, want withheld", doc.PromotionAuthorization.State)
		}
	})
}
