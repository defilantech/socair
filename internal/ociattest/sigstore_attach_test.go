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
	"github.com/defilantech/socair/internal/report"
)

// writeFakeSigstoreHelper creates an executable helper script that speaks
// socair-sigstore's JSON sign and verify protocols and returns a well-formed
// Sigstore v0.3 bundle wrapping the exact in-toto binding statement payload.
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
action = req.get("action", "verify")
if action == "sign":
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
elif action == "verify":
    raw = base64.b64decode(req["bundle"])
    b = json.loads(raw)
    want_sans = [i.get("san", "") for i in req.get("identities", [])]
    if b.get("mediaType") == "application/vnd.dev.sigstore.bundle.v0.3+json" and "` + signer + `" in want_sans:
        sys.stdout.write(json.dumps({"state": "verified", "signer": "` + signer + `"}))
    else:
        sys.stdout.write(json.dumps({"state": "untrusted", "signer": "` + signer + `", "detail": "identity mismatch"}))
else:
    sys.exit(2)
`
	if err := os.WriteFile(p, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestAttachAndVerifyKeylessSigstoreBundle(t *testing.T) {
	modes(t, func(t *testing.T, o registrytest.Options) {
		hermetic(t)
		srv := registrytest.New(t, o)
		gguf, d := fileFixture(t)
		k := newKey(t, "Acme ML Platform")
		env := sign(t, d, k)
		ref, md := pushArtifact(t, srv, "models/tiny", "q4", []layer{{gguf, "application/vnd.docker.ai.gguf.v3", "tiny.gguf"}}, nil)

		signer := "https://github.com/acme/models/.github/workflows/intake.yml@refs/heads/main"
		helper := writeFakeSigstoreHelper(t, signer)
		rootPath := filepath.Join(t.TempDir(), "trusted_root.json")
		if err := os.WriteFile(rootPath, []byte(`{"mediaType":"application/vnd.dev.sigstore.trustedroot+json;version=0.1"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		sigOpts := &attest.SigstoreSignOptions{
			Mode:      attest.SigstoreModePublic,
			HelperBin: helper,
			OIDCToken: "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.sig",
		}
		sigVerifyOpts := &attest.SigstoreVerifyOptions{
			HelperBin:   helper,
			TrustedRoot: rootPath,
			Identities:  []attest.SigstoreIdentity{{Issuer: "https://token.actions.githubusercontent.com", SAN: signer}},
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
			t.Fatal("Attach accepted neither Key nor Sigstore; want error")
		}

		// Keyless attach succeeds and pushes both the self-contained Socair
		// referrer and the Sigstore v0.3 bundle referrer.
		got, err := ociattest.Attach(ctx, client(), ref, env, ociattest.AttachOptions{
			Sigstore:    sigOpts,
			Trusted:     k.ring,
			ToolVersion: "socair test",
			Now:         func() time.Time { return time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC) },
		})
		if err != nil {
			t.Fatalf("Attach keyless: %v", err)
		}
		if got.SignerIdentity != signer {
			t.Fatalf("SignerIdentity = %q", got.SignerIdentity)
		}
		if got.Artifact.Digest != md {
			t.Fatalf("artifact digest %s, want %s", got.Artifact.Digest, md)
		}

		// Verify without Sigstore trust fails cleanly.
		if _, err := ociattest.Verify(ctx, client(), ref, ociattest.VerifyOptions{Trusted: k.ring}); err == nil {
			t.Fatal("Verify without Sigstore options unexpectedly verified keyless binding")
		}

		// Verify with Sigstore trust succeeds end-to-end and locates the bundle copy.
		res, err := ociattest.Verify(ctx, client(), ref, ociattest.VerifyOptions{
			Trusted:  k.ring,
			Sigstore: sigVerifyOpts,
		})
		if err != nil {
			t.Fatalf("Verify keyless: %v", err)
		}
		verified := res.Verified()
		if len(verified) != 1 {
			t.Fatalf("verified count = %d, want 1", len(verified))
		}
		if verified[0].Binding.SignerIdentity != signer {
			t.Fatalf("verified SignerIdentity = %q, want %q", verified[0].Binding.SignerIdentity, signer)
		}
		if verified[0].Bundle == nil || verified[0].Bundle.Digest != got.Bundle.Digest {
			t.Fatalf("bundle referrer not matched: %+v", verified[0].Bundle)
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

func TestAttachAndVerifyConditionalLeadReview(t *testing.T) {
	hermetic(t)
	srv := registrytest.New(t, registrytest.Options{})
	gguf, d := fileFixture(t)
	// Make all non-LEAD rows PASS and mark Chat template as LEAD so this
	// fixture exercises a pure LEAD-review conditional attestation cleanly.
	var leads []string
	for i := range d.Checks {
		if d.Checks[i].Status == report.StatusNotTested {
			d.Checks[i].Status = report.StatusPass
			d.Checks[i].Evidence = "verified in fixture"
		}
	}
	d.Checks[0].Status = report.StatusLead
	d.Checks[0].Evidence = "suspicious conditional branch"
	leads = append(leads, d.Checks[0].Name)
	d.Findings.Leads = leads
	d.BoundedStatement = report.BoundedStatementOf(&d)
	d.PromotionAuthorization = report.PromotionAuthorization{
		State:      report.StateWithheld,
		Level:      "Tier 1 only",
		Conditions: "Withheld: " + report.RowsAre(leads) + " LEAD.",
	}

	op := newKey(t, "Ops")
	reviewer := newKey(t, "Lead Reviewer")
	stranger := newKey(t, "Stranger")
	baseEnv := sign(t, d, op)
	v, err := attest.Verify(baseEnv, op.ring)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	revExp := now.Add(12 * time.Hour)
	lr, err := attest.ReviewLeads(v, reviewer.key, "Alice Reviewer", revExp, "reviewed lead row", nil, now)
	if err != nil {
		t.Fatalf("ReviewLeads: %v", err)
	}
	cd, err := attest.ConditionalWith(v, nil, nil, lr, reviewer.ring, now)
	if err != nil {
		t.Fatalf("ConditionalWith: %v", err)
	}
	condEnv := sign(t, cd, op)
	ref, _ := pushArtifact(t, srv, "models/lead", "v1", []layer{{gguf, "application/vnd.docker.ai.gguf.v3", "tiny.gguf"}}, nil)

	// Missing --reviewers must be refused.
	o := attachOpts(op)
	o.Now = func() time.Time { return now }
	if _, err := ociattest.Attach(ctx, client(), ref, condEnv, o); err == nil || !strings.Contains(err.Error(), "--reviewers") {
		t.Fatalf("Attach conditional LEAD review without Reviewers = %v, want --reviewers error", err)
	}

	// Untrusted reviewer key must fail verification.
	o.Reviewers = stranger.ring
	if _, err := ociattest.Attach(ctx, client(), ref, condEnv, o); !errors.Is(err, attest.ErrVerify) {
		t.Fatalf("Attach conditional LEAD review with wrong Reviewers = %v, want ErrVerify", err)
	}

	// Valid distinct reviewer key succeeds and binds review_expires.
	o.Reviewers = reviewer.ring
	att, err := ociattest.Attach(ctx, client(), ref, condEnv, o)
	if err != nil {
		t.Fatalf("Attach with valid LEAD review: %v", err)
	}
	wantExp := revExp.Format(time.RFC3339)
	if att.Binding.Attestation.ReviewedBy != "Alice Reviewer" || att.Binding.Attestation.ReviewExpires != wantExp {
		t.Fatalf("binding missing review metadata: %+v", att.Binding.Attestation)
	}

	// Verify with reviewer keys verifies the LEAD review cleanly.
	res, err := ociattest.Verify(ctx, client(), ref, ociattest.VerifyOptions{
		Trusted: op.ring, Reviewers: reviewer.ring, Now: func() time.Time { return now },
	})
	if err != nil || len(res.Verified()) != 1 || res.Verified()[0].LeadReview == nil {
		t.Fatalf("Verify conditional LEAD review: err=%v res=%+v", err, res)
	}

	// Verify fails after review_expires passes.
	if _, err := ociattest.Verify(ctx, client(), ref, ociattest.VerifyOptions{
		Trusted: op.ring, Reviewers: reviewer.ring,
		Now: func() time.Time { return revExp.Add(time.Hour) },
	}); err == nil {
		t.Fatal("Verify admitted expired LEAD review")
	}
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
	} {
		if !strings.Contains(active, req) {
			errs = append(errs, name+": missing required policy clause "+req)
		}
	}
	if allowConditions {
		for _, req := range []string{
			"type: rego",
			`promotion_state == "authorized"`,
			`promotion_state == "authorized_with_conditions"`,
			"acceptance_expires",
			"review_expires",
			"time.now_ns() < time.parse_rfc3339_ns(ts)",
			`match == "file"`,
			`match == "model-directory"`,
		} {
			if !strings.Contains(active, req) {
				errs = append(errs, name+": missing conditional Rego clause "+req)
			}
		}
	} else {
		for _, req := range []string{
			"type: cue",
			`promotion_state: "authorized"`,
			`match: "file" | "model-directory"`,
		} {
			if !strings.Contains(active, req) {
				errs = append(errs, name+": missing strict CUE clause "+req)
			}
		}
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
		"missing bundle format":   strings.ReplaceAll(string(strictRaw), "signatureFormat: bundle", "signatureFormat: legacy"),
		"missing promotion check": strings.ReplaceAll(string(strictRaw), `promotion_state: "authorized"`, `promotion_state: _`),
		"missing match allowlist": strings.ReplaceAll(string(strictRaw), `match: "file" | "model-directory"`, `match: _`),
	} {
		if errs := validatePolicyControllerYAML(tc, mutated, false); len(errs) == 0 {
			t.Fatalf("falsification %q unexpectedly passed validation", tc)
		}
	}
	for tc, mutated := range map[string]string{
		"missing wall-clock check": strings.ReplaceAll(string(condRaw), "time.now_ns() < time.parse_rfc3339_ns(ts)", "true"),
		"missing review_expires":   strings.ReplaceAll(string(condRaw), "review_expires", "ignored_field"),
	} {
		if errs := validatePolicyControllerYAML(tc, mutated, true); len(errs) == 0 {
			t.Fatalf("falsification %q unexpectedly passed validation", tc)
		}
	}
}
