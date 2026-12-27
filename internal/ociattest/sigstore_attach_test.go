package ociattest_test

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/defilantech/socair/internal/attest"
	"github.com/defilantech/socair/internal/ociattest"
	"github.com/defilantech/socair/internal/registry"
	"github.com/defilantech/socair/internal/registry/registrytest"
)

// writeFakeSigstoreHelper creates an executable helper script that speaks
// socair-sigstore's JSON sign protocol and returns a well-formed Sigstore v0.3
// bundle wrapping the exact in-toto binding statement payload.
func writeFakeSigstoreHelper(t *testing.T, signer string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("shell fake sigstore helper runs on unix")
	}
	dir := t.TempDir()
	p := filepath.Join(dir, "fake-socair-sigstore")
	script := `#!/usr/bin/env python3
import base64, json, sys
req = json.loads(sys.stdin.read())
assert req["action"] == "sign"
bundle = {
    "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
    "verificationMaterial": {
        "certificate": {"rawBytes": base64.b64encode(b"fake-fulcio-cert").decode()},
        "tlogEntries": [{"logIndex": "42"}],
    },
    "dsseEnvelope": {
        "payloadType": req["payload_type"],
        "payload": req["payload"],
        "signatures": [{"sig": base64.b64encode(b"fake-keyless-sig").decode()}],
    },
}
out = {
    "bundle": base64.b64encode(json.dumps(bundle).encode()).decode(),
    "signer": "` + signer + `",
}
sys.stdout.write(json.dumps(out))
`
	if err := os.WriteFile(p, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestAttachKeylessSigstoreBundle(t *testing.T) {
	modes(t, func(t *testing.T, o registrytest.Options) {
		hermetic(t)
		srv := registrytest.New(t, o)
		gguf, d := fileFixture(t)
		k := newKey(t, "Acme ML Platform")
		env := sign(t, d, k)
		ref, md := pushArtifact(t, srv, "models/tiny", "q4", []layer{{gguf, "application/vnd.docker.ai.gguf.v3", "tiny.gguf"}}, nil)

		helper := writeFakeSigstoreHelper(t, "https://github.com/acme/models/.github/workflows/intake.yml@refs/heads/main")
		sigOpts := &attest.SigstoreSignOptions{
			Mode:      attest.SigstoreModePublic,
			HelperBin: helper,
			OIDCToken: "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.sig",
		}

		// Mutual exclusion: both Key and Sigstore must fail.
		if _, err := ociattest.Attach(ctx, client(), ref, env, ociattest.AttachOptions{
			Key: k.key, Sigstore: sigOpts, Trusted: k.ring,
		}); err == nil {
			t.Fatal("Attach accepted both Key and Sigstore; want error")
		}

		// Neither Key nor Sigstore must fail.
		if _, err := ociattest.Attach(ctx, client(), ref, env, ociattest.AttachOptions{
			Trusted: k.ring,
		}); err == nil {
			t.Fatal("Attach accepted neither Key and Sigstore; want error")
		}

		// Keyless attach succeeds and pushes a Sigstore v0.3 bundle referrer carrying
		// the binding statement and Fulcio certificate material.
		got, err := ociattest.Attach(ctx, client(), ref, env, ociattest.AttachOptions{
			Sigstore:    sigOpts,
			Trusted:     k.ring,
			ToolVersion: "socair test",
			Now:         func() time.Time { return time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC) },
		})
		if err != nil {
			t.Fatalf("Attach keyless: %v", err)
		}
		if got.SignerIdentity != "https://github.com/acme/models/.github/workflows/intake.yml@refs/heads/main" {
			t.Fatalf("SignerIdentity = %q", got.SignerIdentity)
		}
		if got.Artifact.Digest != md {
			t.Fatalf("artifact digest %s, want %s", got.Artifact.Digest, md)
		}
		if !strings.Contains(got.BundleVia, "referrers") {
			t.Fatalf("BundleVia = %q", got.BundleVia)
		}

		// Fetch the pushed Sigstore bundle referrer back from the registry and
		// verify it carries the keyless certificate material + binding statement.
		repo := client().Repo(ref)
		refs, _, err := repo.Referrers(ctx, md, ociattest.BundleMediaType)
		if err != nil || len(refs) != 1 {
			t.Fatalf("Referrers(%s): len=%d err=%v", ociattest.BundleMediaType, len(refs), err)
		}
		mf, err := repo.Manifest(ctx, refs[0].Digest)
		if err != nil {
			t.Fatal(err)
		}
		var m registry.Manifest
		if err := json.Unmarshal(mf.Bytes, &m); err != nil {
			t.Fatal(err)
		}
		if m.Annotations[ociattest.AnnotationBundlePredicateType] != ociattest.BindingPredicateType {
			t.Fatalf("bundle predicateType annotation = %q, want %q", m.Annotations[ociattest.AnnotationBundlePredicateType], ociattest.BindingPredicateType)
		}
		blob, err := repo.Blob(ctx, m.Layers[0].Digest, registry.MaxBlob)
		if err != nil {
			t.Fatal(err)
		}
		var parsed struct {
			MediaType            string         `json:"mediaType"`
			VerificationMaterial map[string]any `json:"verificationMaterial"`
			DSSEEnvelope         struct {
				PayloadType string `json:"payloadType"`
				Payload     string `json:"payload"`
			} `json:"dsseEnvelope"`
		}
		if err := json.Unmarshal(blob, &parsed); err != nil {
			t.Fatalf("unmarshal pushed bundle: %v", err)
		}
		if parsed.MediaType != ociattest.BundleMediaType {
			t.Fatalf("bundle mediaType %q, want %q", parsed.MediaType, ociattest.BundleMediaType)
		}
		if _, ok := parsed.VerificationMaterial["certificate"]; !ok {
			t.Fatalf("expected keyless certificate verificationMaterial, got %+v", parsed.VerificationMaterial)
		}
		payloadBytes, err := base64.StdEncoding.DecodeString(parsed.DSSEEnvelope.Payload)
		if err != nil {
			t.Fatal(err)
		}
		var st ociattest.Statement
		if err := json.Unmarshal(payloadBytes, &st); err != nil {
			t.Fatal(err)
		}
		if st.PredicateType != ociattest.BindingPredicateType || st.Predicate.Attestation.PromotionState != d.PromotionAuthorization.State {
			t.Fatalf("unexpected binding statement: %+v", st)
		}
		if len(st.Subject) != 1 || "sha256:"+st.Subject[0].Digest["sha256"] != md {
			t.Fatalf("subject %+v != artifact %q", st.Subject, md)
		}

		// SOCAIR_EGRESS=deny must block both keyless attach and SignStatementSigstore.
		t.Setenv("SOCAIR_EGRESS", "deny")
		if _, err := ociattest.Attach(ctx, client(), ref, env, ociattest.AttachOptions{
			Sigstore: sigOpts, Trusted: k.ring,
		}); !errors.Is(err, registry.ErrEgressDenied) {
			t.Fatalf("expected registry.ErrEgressDenied under SOCAIR_EGRESS=deny, got %v", err)
		}
		if _, _, err := attest.SignStatementSigstore(payloadBytes, *sigOpts); err == nil || !strings.Contains(err.Error(), "SOCAIR_EGRESS=deny") {
			t.Fatalf("expected SignStatementSigstore refusal under SOCAIR_EGRESS=deny, got %v", err)
		}
	})
}

func validatePolicyControllerYAML(name, raw string, allowConditions bool) []string {
	var errs []string
	var activeLines []string
	for _, line := range strings.Split(raw, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		activeLines = append(activeLines, line)
	}
	active := strings.Join(activeLines, "\n")
	for _, req := range []string{
		"apiVersion: policy.sigstore.dev/v1beta1",
		"kind: ClusterImagePolicy",
		"signatureFormat: bundle",
		"keyless:",
		"predicateType: https://socair.ai/oci-binding/v1",
		"type: cue",
		`promotion_state: "authorized"`,
		`match: != "model-root"`,
	} {
		if !strings.Contains(active, req) {
			errs = append(errs, name+": missing required policy clause "+req)
		}
	}
	if allowConditions {
		if !strings.Contains(active, `promotion_state: "authorized_with_conditions"`) || !strings.Contains(active, "acceptance_expires:") {
			errs = append(errs, name+": conditional policy must check authorized_with_conditions and acceptance_expires")
		}
	} else {
		if strings.Contains(active, "authorized_with_conditions") {
			errs = append(errs, name+": strict policy must not admit authorized_with_conditions")
		}
	}
	return errs
}

func TestSigstorePolicyControllerManifestsAndFalsification(t *testing.T) {
	dir := filepath.Join("..", "..", "policies", "sigstore-policy-controller")
	strictRaw, err := os.ReadFile(filepath.Join(dir, "socair-model-authorized.yaml"))
	if err != nil {
		t.Fatalf("read strict policy: %v", err)
	}
	condRaw, err := os.ReadFile(filepath.Join(dir, "socair-model-authorized-with-conditions.yaml"))
	if err != nil {
		t.Fatalf("read conditional policy: %v", err)
	}

	if errs := validatePolicyControllerYAML("socair-model-authorized.yaml", string(strictRaw), false); len(errs) > 0 {
		t.Fatalf("strict policy validation failed:\n%s", strings.Join(errs, "\n"))
	}
	if errs := validatePolicyControllerYAML("socair-model-authorized-with-conditions.yaml", string(condRaw), true); len(errs) > 0 {
		t.Fatalf("conditional policy validation failed:\n%s", strings.Join(errs, "\n"))
	}

	// Falsification: mutating critical policy clauses must fail validation.
	for tc, mutated := range map[string]string{
		"missing bundle format":    strings.ReplaceAll(string(strictRaw), "signatureFormat: bundle", "signatureFormat: legacy"),
		"missing promotion check":  strings.ReplaceAll(string(strictRaw), `promotion_state: "authorized"`, `promotion_state: _`),
		"missing model-root guard": strings.ReplaceAll(string(strictRaw), `match: != "model-root"`, `match: _`),
	} {
		if errs := validatePolicyControllerYAML(tc, mutated, false); len(errs) == 0 {
			t.Fatalf("falsification %q unexpectedly passed validation", tc)
		}
	}
	mutCond := strings.ReplaceAll(string(condRaw), "acceptance_expires:", "ignored_field:")
	if errs := validatePolicyControllerYAML("missing acceptance_expires", mutCond, true); len(errs) == 0 {
		t.Fatal("falsification missing acceptance_expires unexpectedly passed")
	}
}
