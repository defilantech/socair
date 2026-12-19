// Package policies holds offline tests for the admission policy manifests
// shipped in policies/. They parse the YAML and check the fields the
// admission gate depends on; they need no cluster and no network.
package policies

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// policyDir is where the Sigstore policy-controller manifests live, relative
// to this package.
var policyDir = filepath.Join("..", "..", "policies", "sigstore-policy-controller")

// kyvernoDir is where the Kyverno manifests live, relative to this package.
var kyvernoDir = filepath.Join("..", "..", "policies", "kyverno")

// clusterImagePolicy is the subset of a policy.k8s.io/v1alpha1
// ClusterImagePolicy the tests read.
type clusterImagePolicy struct {
	APIVersion string `yaml:"apiVersion"`
	Kind       string `yaml:"kind"`
	Metadata   struct {
		Name string `yaml:"name"`
	} `yaml:"metadata"`
	Spec struct {
		Images []struct {
			Glob string `yaml:"glob"`
		} `yaml:"images"`
		Authorities []struct {
			Name string `yaml:"name"`
			Key  struct {
				Data string `yaml:"data"`
			} `yaml:"key"`
			Keyless *struct {
				URL        string `yaml:"url"`
				Identities []struct {
					Issuer  string `yaml:"issuer"`
					Subject string `yaml:"subject"`
				} `yaml:"identities"`
			} `yaml:"keyless"`
			Attestations []struct {
				Name          string `yaml:"name"`
				PredicateType string `yaml:"predicateType"`
			} `yaml:"attestations"`
		} `yaml:"authorities"`
		Policy struct {
			Type string `yaml:"type"`
			Data string `yaml:"data"`
		} `yaml:"policy"`
	} `yaml:"spec"`
}

// loadPolicy reads and parses one ClusterImagePolicy manifest, failing the
// test if the file is missing or is not valid YAML.
func loadPolicy(t *testing.T, path string) clusterImagePolicy {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var p clusterImagePolicy
	if err := yaml.Unmarshal(raw, &p); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	return p
}

// kyvernoKey returns the placeholder operator public key the Kyverno
// authorized policy pins, so the Sigstore manifests can be checked to pin the
// same key.
func kyvernoKey(t *testing.T) string {
	t.Helper()
	path := filepath.Join(kyvernoDir, "socair-model-authorized.yaml")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var doc struct {
		Spec struct {
			Attestors []struct {
				Cosign struct {
					Key struct {
						Data string `yaml:"data"`
					} `yaml:"key"`
				} `yaml:"cosign"`
			} `yaml:"attestors"`
		} `yaml:"spec"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	for _, a := range doc.Spec.Attestors {
		if strings.TrimSpace(a.Cosign.Key.Data) != "" {
			return strings.TrimSpace(a.Cosign.Key.Data)
		}
	}
	t.Fatalf("%s: no attestors[].cosign.key.data found", path)
	return ""
}

// TestClusterImagePoliciesMatchKyvernoSemantics checks that both Sigstore
// policy-controller manifests exist, parse, and carry the fields and values
// the Kyverno pair carries: the same pinned operator key, the same model
// repositories, the same predicate type, the same promotion states, and the
// runUnexaminedBase parameter.
func TestClusterImagePoliciesMatchKyvernoSemantics(t *testing.T) {
	key := kyvernoKey(t)

	cases := []struct {
		file      string
		name      string
		states    []string
		forbidden []string
	}{
		{
			file:      "socair-model-authorized.yaml",
			name:      "socair-model-authorized",
			states:    []string{`"authorized"`},
			forbidden: []string{`"authorized_with_conditions"`},
		},
		{
			file:      "socair-model-conditional.yaml",
			name:      "socair-model-conditional",
			states:    []string{`"authorized"`, `"authorized_with_conditions"`, "acceptance_expires"},
			forbidden: nil,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(policyDir, tc.file)
			p := loadPolicy(t, path)

			if p.APIVersion != "policy.k8s.io/v1alpha1" {
				t.Errorf("apiVersion = %q, want policy.k8s.io/v1alpha1", p.APIVersion)
			}
			if p.Kind != "ClusterImagePolicy" {
				t.Errorf("kind = %q, want ClusterImagePolicy", p.Kind)
			}
			if p.Metadata.Name != tc.name {
				t.Errorf("metadata.name = %q, want %q", p.Metadata.Name, tc.name)
			}

			if len(p.Spec.Images) == 0 {
				t.Fatalf("spec.images is empty; the policy must cover the model repositories")
			}
			for _, img := range p.Spec.Images {
				if strings.TrimSpace(img.Glob) == "" {
					t.Errorf("spec.images has an empty glob")
				}
			}

			if len(p.Spec.Authorities) == 0 {
				t.Fatalf("spec.authorities is empty; the policy must pin the operator key")
			}
			foundKey := false
			foundPredicate := false
			for _, a := range p.Spec.Authorities {
				if strings.TrimSpace(a.Key.Data) == key {
					foundKey = true
				}
				for _, att := range a.Attestations {
					if att.PredicateType == "https://socair.ai/oci-binding/v1" {
						foundPredicate = true
					}
				}
			}
			if !foundKey {
				t.Errorf("no authority pins the Kyverno operator key %q", key)
			}
			if !foundPredicate {
				t.Errorf("no authority requires predicateType https://socair.ai/oci-binding/v1")
			}

			if p.Spec.Policy.Type != "cue" {
				t.Errorf("spec.policy.type = %q, want cue", p.Spec.Policy.Type)
			}
			cue := p.Spec.Policy.Data
			if strings.TrimSpace(cue) == "" {
				t.Fatalf("spec.policy.data is empty; the CUE policy expression is required")
			}

			for _, want := range []string{
				"https://socair.ai/oci-binding/v1",
				"runUnexaminedBase",
				"spec.containers",
				"spec.initContainers",
				"spec.ephemeralContainers",
				"oci+native://",
				"oci+fetch://",
			} {
				if !strings.Contains(cue, want) {
					t.Errorf("spec.policy.data does not mention %q", want)
				}
			}
			for _, want := range tc.states {
				if !strings.Contains(cue, want) {
					t.Errorf("spec.policy.data does not mention state %q", want)
				}
			}
			for _, bad := range tc.forbidden {
				if strings.Contains(cue, bad) {
					t.Errorf("spec.policy.data mentions %q, which this variant must not admit", bad)
				}
			}
			if !strings.Contains(cue, "runUnexaminedBase: false") {
				t.Errorf("spec.policy.data does not default runUnexaminedBase to false")
			}
		})
	}
}
