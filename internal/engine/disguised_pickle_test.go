package engine

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/defilantech/socair/internal/report"
	"github.com/defilantech/socair/internal/safetensors/safetensorstest"
)

// proto4Global builds a defanged protocol-4 pickle stream calling mod.fn(arg).
func proto4Global(mod, fn, arg string) []byte {
	var b bytes.Buffer
	b.Write([]byte{0x80, 0x04}) // PROTO 4
	writeShortUnicode := func(s string) {
		b.WriteByte(0x8c) // SHORT_BINUNICODE
		b.WriteByte(byte(len(s)))
		b.WriteString(s)
	}
	writeShortUnicode(mod)
	writeShortUnicode(fn)
	b.WriteByte(0x93) // STACK_GLOBAL
	writeShortUnicode(arg)
	b.WriteByte(0x85) // TUPLE1
	b.WriteByte('R')  // REDUCE
	b.WriteByte('.')  // STOP
	return b.Bytes()
}

// TestDisguisedPickleUnderSafetensorsAndGGUFExtensionFailsInDirectoryScan is
// the falsification test for #367 (JFrog fal-lora-46089 "swap-pkl" pattern):
// a malicious pickle renamed to .safetensors or .gguf inside a model directory
// MUST produce a hard FAIL on the Pickle opcode scan row (never just NOT_TESTED
// on Format and structure, which could otherwise be cleared by acceptance).
func TestDisguisedPickleUnderSafetensorsAndGGUFExtensionFailsInDirectoryScan(t *testing.T) {
	for _, k := range []string{"SOCAIR_PROVENANCE", "SOCAIR_DENYLIST", "SOCAIR_REPO_MIRROR", "SOCAIR_ACCEPTED_BY", "SOCAIR_FEED", "SOCAIR_INTAKE_POLICY", "SOCAIR_LICENSE_POLICY"} {
		t.Setenv(k, "")
	}

	cases := []struct {
		name     string
		filename string
		payload  []byte
	}{
		{"proto4-as-safetensors", "adapter_model.safetensors", proto4Global("posix", "system", "echo socair-test")},
		{"proto0-as-safetensors", "adapter_model.safetensors", []byte("cposix\nsystem\n(S'echo socair-test'\ntR.")},
		{"proto4-as-gguf", "model.gguf", proto4Global("posix", "system", "echo socair-test")},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "adapter_config.json"), []byte(`{"peft_type":"LORA","r":8}`), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, tc.filename), tc.payload, 0o644); err != nil {
				t.Fatal(err)
			}

			doc, err := Scan(dir)
			if err != nil {
				t.Fatalf("Scan: %v", err)
			}
			if doc.PromotionAuthorization.State != report.StateWithheld {
				t.Fatalf("promotion state = %q, want withheld", doc.PromotionAuthorization.State)
			}
			pickleRow := lookupCheck(doc, "Pickle opcode scan")
			if pickleRow == nil {
				t.Fatalf("missing Pickle opcode scan row; rows = %+v", doc.Checks)
			}
			if pickleRow.Status != report.StatusFail {
				t.Fatalf("Pickle status = %s, want FAIL (notes=%q)", pickleRow.Status, pickleRow.Notes)
			}
			if !strings.Contains(pickleRow.Notes, "disguised under") {
				t.Fatalf("Pickle notes = %q, want disguised extension note", pickleRow.Notes)
			}
			structRow := lookupCheck(doc, "Format and structure")
			if structRow == nil || structRow.Status == report.StatusPass {
				t.Fatalf("Format and structure must not PASS for disguised pickle: %+v", structRow)
			}
		})
	}
}

// TestCleanLoRADirectoryPassesAndSSRFConfigIsLead verifies zero false positives
// on a clean LoRA directory and that an IMDS SSRF probe URL in adapter_config.json
// raises a File inventory and payloads LEAD withholding promotion (#368).
func TestCleanLoRADirectoryPassesAndSSRFConfigIsLead(t *testing.T) {
	for _, k := range []string{"SOCAIR_PROVENANCE", "SOCAIR_DENYLIST", "SOCAIR_REPO_MIRROR", "SOCAIR_ACCEPTED_BY", "SOCAIR_FEED", "SOCAIR_INTAKE_POLICY", "SOCAIR_LICENSE_POLICY"} {
		t.Setenv(k, "")
	}

	validST := safetensorstest.Build(map[string]string{"format": "pt"}, []safetensorstest.TensorSpec{{
		Name: "lora_A", Dtype: "F32", Shape: []int64{4}, Start: 0, End: 16,
	}})

	// 1. Clean LoRA directory: Structure PASS, Inventory PASS, no Pickle row.
	cleanDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(cleanDir, "adapter_config.json"), []byte(`{"peft_type":"LORA","r":8,"base_model_name_or_path":"https://huggingface.co/org/base"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cleanDir, "adapter_model.safetensors"), validST, 0o644); err != nil {
		t.Fatal(err)
	}
	cleanDoc, err := Scan(cleanDir)
	if err != nil {
		t.Fatal(err)
	}
	if r := lookupCheck(cleanDoc, "Format and structure"); r == nil || r.Status != report.StatusPass {
		t.Fatalf("clean LoRA structure = %+v, want PASS", r)
	}
	if r := lookupCheck(cleanDoc, "File inventory and payloads"); r == nil || r.Status != report.StatusPass {
		t.Fatalf("clean LoRA inventory = %+v, want PASS", r)
	}
	if r := lookupCheck(cleanDoc, "Pickle opcode scan"); r != nil {
		t.Fatalf("clean LoRA unexpectedly ran Pickle row: %+v", r)
	}

	// 2. LoRA directory with AWS IMDS SSRF URL in adapter_config.json: Inventory LEAD, withheld.
	ssrfDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(ssrfDir, "adapter_config.json"), []byte(`{"peft_type":"LORA","r":8,"base_model_name_or_path":"http://169.254.169.254/latest/meta-data/iam/security-credentials/"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ssrfDir, "adapter_model.safetensors"), validST, 0o644); err != nil {
		t.Fatal(err)
	}
	ssrfDoc, err := Scan(ssrfDir)
	if err != nil {
		t.Fatal(err)
	}
	if ssrfDoc.PromotionAuthorization.State != report.StateWithheld {
		t.Fatalf("SSRF LoRA state = %q, want withheld", ssrfDoc.PromotionAuthorization.State)
	}
	invRow := lookupCheck(ssrfDoc, "File inventory and payloads")
	if invRow == nil || invRow.Status != report.StatusLead {
		t.Fatalf("SSRF LoRA inventory = %+v, want LEAD", invRow)
	}
}

func lookupCheck(d *report.Document, name string) *report.CheckResult {
	for i := range d.Checks {
		if d.Checks[i].Name == name {
			return &d.Checks[i]
		}
	}
	return nil
}
