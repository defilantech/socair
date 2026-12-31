package spdx

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/defilantech/socair/internal/modeldir"
	"github.com/defilantech/socair/internal/report"
)

func loadGolden(t *testing.T, name string) *report.Document {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	var d report.Document
	if err := json.Unmarshal(b, &d); err != nil {
		t.Fatal(err)
	}
	return &d
}

func TestRenderGoldenReports(t *testing.T) {
	for _, name := range []string{"report.json", "report-tier2.json"} {
		t.Run(name, func(t *testing.T) {
			d := loadGolden(t, name)
			var b1, b2 bytes.Buffer
			if err := Render(&b1, d); err != nil {
				t.Fatalf("Render(%s): %v", name, err)
			}
			if err := Render(&b2, d); err != nil {
				t.Fatalf("Render second(%s): %v", name, err)
			}
			if !bytes.Equal(b1.Bytes(), b2.Bytes()) {
				t.Fatalf("SPDX output is not deterministic for %s", name)
			}

			var doc struct {
				Context string           `json:"@context"`
				Graph   []map[string]any `json:"@graph"`
			}
			if err := json.Unmarshal(b1.Bytes(), &doc); err != nil {
				t.Fatalf("invalid JSON-LD: %v", err)
			}
			if doc.Context != ContextURL {
				t.Fatalf("@context = %q, want %q", doc.Context, ContextURL)
			}
			byType := map[string]int{}
			var hasRootPkg, hasSpdxDoc, hasCreationInfo bool
			for _, el := range doc.Graph {
				tp, _ := el["type"].(string)
				byType[tp]++
				switch tp {
				case "CreationInfo":
					hasCreationInfo = true
					if el["specVersion"] != SpecVersion {
						t.Errorf("specVersion = %v, want %s", el["specVersion"], SpecVersion)
					}
				case "SpdxDocument":
					hasSpdxDoc = true
					profs, _ := el["profileConformance"].([]any)
					if len(profs) != 3 {
						t.Errorf("profileConformance = %v, want [core, software, ai]", profs)
					}
				case "ai_AIPackage":
					if vu, ok := el["verifiedUsing"].([]any); ok && len(vu) > 0 {
						hasRootPkg = true
						h, _ := vu[0].(map[string]any)
						if h["algorithm"] != "sha256" || h["hashValue"] != strings.ToLower(d.Artifact.SHA256) {
							t.Errorf("verifiedUsing = %v, want sha256 %s", h, d.Artifact.SHA256)
						}
					}
				}
			}
			if !hasCreationInfo || !hasSpdxDoc || !hasRootPkg {
				t.Fatalf("missing required SPDX 3.0 elements: creationInfo=%v spdxDoc=%v rootPkg=%v", hasCreationInfo, hasSpdxDoc, hasRootPkg)
			}
			if byType["Annotation"] < len(d.Checks) {
				t.Errorf("annotations = %d, want at least %d (one per check row)", byType["Annotation"], len(d.Checks))
			}
			if byType["software_File"] < 1 {
				t.Errorf("software_File count = %d, want >= 1", byType["software_File"])
			}
		})
	}
}

func TestRenderDirectoryFilesLicenseAndProvenance(t *testing.T) {
	d := loadGolden(t, "report.json")
	d.Artifact.Format = "model directory"
	d.Artifact.RepoURL = "https://huggingface.co/acme/open-model"
	d.Artifact.CommitSHA = strings.Repeat("a", 40)
	d.Artifact.License = &report.License{ID: "apache-2.0", Name: "Apache License 2.0"}
	d.Artifact.BaseModels = []report.BaseModel{{Name: "meta-llama/Llama-3.1-8B", Source: "README.md"}}
	d.Artifact.Files = []report.ArtifactFile{
		{Path: "config.json", SHA256: strings.Repeat("1", 64), SizeBytes: 128, Role: modeldir.RoleConfig},
		{Path: "model.safetensors", SHA256: strings.Repeat("2", 64), SizeBytes: 4096, Role: modeldir.RoleWeights},
	}

	var buf bytes.Buffer
	if err := Render(&buf, d); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{
		`"packageUrl": "pkg:huggingface/acme/open-model@` + strings.Repeat("a", 40) + `"`,
		`"simplelicensing_licenseExpression": "Apache-2.0"`,
		`"relationshipType": "contains"`,
		`"relationshipType": "hasDeclaredLicense"`,
		`"relationshipType": "derivedFrom"`,
		`"name": "model.safetensors"`,
		`"name": "config.json"`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("SPDX output missing %s", want)
		}
	}

	// License disagreement must omit declared license expression (never guess).
	d.Artifact.License.Disagreement = "README says mit, LICENSE says apache-2.0"
	buf.Reset()
	if err := Render(&buf, d); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), "simplelicensing_licenseExpression") {
		t.Fatalf("SPDX emitted a license expression despite license disagreement")
	}
}

func TestBuildRefusesHeaderOnlyReport(t *testing.T) {
	d := loadGolden(t, "report.json")
	d.Artifact.SHA256 = ""
	if _, err := Build(d); err == nil {
		t.Fatalf("Build succeeded without artifact SHA-256; want refusal")
	}
}
