package airlock

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/defilantech/socair/internal/attest"
	"github.com/defilantech/socair/internal/report"
)

const airlockFakeSigstoreSuffix = ".fake-sigstore-airlock"

func TestMain(m *testing.M) {
	if _, err := os.Stat(os.Args[0] + airlockFakeSigstoreSuffix); err == nil {
		runAirlockFakeSigstore()
		return
	}
	os.Exit(m.Run())
}

func runAirlockFakeSigstore() {
	in, _ := io.ReadAll(os.Stdin)
	var req struct {
		Action      string                    `json:"action"`
		PayloadType string                    `json:"payload_type"`
		Payload     string                    `json:"payload"`
		OIDCToken   string                    `json:"oidc_token"`
		SkipTlog    bool                      `json:"skip_tlog"`
		Bundle      string                    `json:"bundle"`
		TrustedRoot string                    `json:"trusted_root"`
		Identities  []attest.SigstoreIdentity `json:"identities"`
		RequireTlog *bool                     `json:"require_tlog"`
	}
	if err := json.Unmarshal(in, &req); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	switch req.Action {
	case "sign":
		parts := strings.Split(req.OIDCToken, ".")
		rawClaims, _ := base64.RawURLEncoding.DecodeString(parts[1])
		var claims struct {
			Iss   string `json:"iss"`
			Email string `json:"email"`
		}
		_ = json.Unmarshal(rawClaims, &claims)
		signer := claims.Email + " (" + claims.Iss + ")"
		vm := map[string]any{
			"certificate": map[string]any{"rawBytes": base64.StdEncoding.EncodeToString([]byte("cert:" + signer))},
		}
		if !req.SkipTlog {
			vm["tlogEntries"] = []map[string]any{{"logIndex": "1", "inclusionProof": map[string]any{"logIndex": "1"}}}
		}
		b, _ := json.Marshal(map[string]any{
			"mediaType":            "application/vnd.dev.sigstore.bundle.v0.3+json",
			"verificationMaterial": vm,
			"dsseEnvelope": map[string]any{
				"payloadType": req.PayloadType,
				"payload":     req.Payload,
				"signatures":  []map[string]string{{"sig": base64.StdEncoding.EncodeToString([]byte("sig"))}},
			},
		})
		out, _ := json.Marshal(map[string]string{"bundle": base64.StdEncoding.EncodeToString(b), "signer": signer})
		fmt.Println(string(out))
		os.Exit(0)

	case "", "verify":
		raw, _ := base64.StdEncoding.DecodeString(req.Bundle)
		var b struct {
			VerificationMaterial struct {
				Certificate struct {
					RawBytes string `json:"rawBytes"`
				} `json:"certificate"`
				TlogEntries []struct {
					InclusionProof json.RawMessage `json:"inclusionProof"`
				} `json:"tlogEntries"`
			} `json:"verificationMaterial"`
		}
		_ = json.Unmarshal(raw, &b)
		cb, _ := base64.StdEncoding.DecodeString(b.VerificationMaterial.Certificate.RawBytes)
		signer := strings.TrimPrefix(string(cb), "cert:")
		matched := false
		for _, id := range req.Identities {
			if signer == id.SAN+" ("+id.Issuer+")" {
				matched = true
				break
			}
		}
		if !matched {
			out, _ := json.Marshal(map[string]string{"state": "unverified", "signer": signer, "detail": "identity not in store trust policy"})
			fmt.Println(string(out))
			os.Exit(0)
		}
		reqTlog := req.RequireTlog == nil || *req.RequireTlog
		hasProof := false
		for _, te := range b.VerificationMaterial.TlogEntries {
			if len(te.InclusionProof) > 0 && string(te.InclusionProof) != "null" {
				hasProof = true
			}
		}
		if reqTlog && !hasProof {
			out, _ := json.Marshal(map[string]string{"state": "invalid", "signer": signer, "detail": "bundle lacks transparency-log inclusion proof"})
			fmt.Println(string(out))
			os.Exit(0)
		}
		out, _ := json.Marshal(map[string]string{"state": "verified", "signer": signer})
		fmt.Println(string(out))
		os.Exit(0)
	}
	os.Exit(2)
}

func makeAirlockFakeSigstore(t *testing.T) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	name := "socair-sigstore"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	dst := filepath.Join(t.TempDir(), name)
	if err := os.Symlink(exe, dst); err != nil {
		if err2 := os.Link(exe, dst); err2 != nil {
			b, rerr := os.ReadFile(exe)
			if rerr != nil {
				t.Fatal(rerr)
			}
			if werr := os.WriteFile(dst, b, 0o755); werr != nil {
				t.Fatal(werr)
			}
		}
	}
	if err := os.WriteFile(dst+airlockFakeSigstoreSuffix, []byte("ok"), 0o600); err != nil {
		t.Fatal(err)
	}
	return dst
}

func makeAirlockJWT(issuer, email string) string {
	h := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`))
	c, _ := json.Marshal(map[string]string{"iss": issuer, "email": email})
	return h + "." + base64.RawURLEncoding.EncodeToString(c) + ".sig"
}

func TestAirlockSigstoreTrustAndPromote(t *testing.T) {
	t.Setenv("SOCAIR_EGRESS", "")
	helper := makeAirlockFakeSigstore(t)
	t.Setenv("SOCAIR_SIGSTORE_VERIFIER", helper)

	s, err := Init(filepath.Join(t.TempDir(), "store"))
	if err != nil {
		t.Fatal(err)
	}
	if s.HasAnyTrust() {
		t.Fatal("fresh store should have no trust")
	}

	rootFile := filepath.Join(t.TempDir(), "trusted-root.json")
	if err := os.WriteFile(rootFile, []byte(`{"mediaType":"application/vnd.dev.sigstore.trustedroot+json;version=0.1"}`), 0o644); err != nil {
		t.Fatal(err)
	}

	const (
		trustedIssuer = "https://oidc.acme.example"
		trustedSAN    = "release@acme.example"
	)
	if err := s.TrustIdentity(trustedIssuer, trustedSAN, rootFile, nil); err != nil {
		t.Fatalf("TrustIdentity: %v", err)
	}
	if !s.HasAnyTrust() {
		t.Fatal("store should report HasAnyTrust after TrustIdentity")
	}

	// Build a minimal valid artifact + authorized report document.
	artBytes := []byte("sigstore-promoted-model-bytes")
	sum := sha256.Sum256(artBytes)
	sha := hex.EncodeToString(sum[:])
	artPath := filepath.Join(t.TempDir(), "tiny.gguf")
	if err := os.WriteFile(artPath, artBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	doc := report.Document{
		SchemaVersion: report.SchemaVersion,
		Header: report.Header{
			DocumentID:            "SOCAIR-SIGSTORE-1",
			TemplateVersion:       "1.0",
			IssuedUTC:             time.Now().UTC().Format(time.RFC3339),
			AssuranceLevelAwarded: "Tier 1",
		},
		Artifact: report.ArtifactIdentity{
			FileName:  "tiny.gguf",
			SHA256:    sha,
			SizeBytes: int64(len(artBytes)),
			Format:    "GGUF",
		},
		Checks: []report.CheckResult{{Name: "Structure", Status: report.StatusPass}},
		OutOfScope: report.OutOfScope{
			DoesNotCertify: report.DoesNotCertify,
			Ceiling:        []string{"Static checks only"},
		},
		Issuer:       report.Issuer{Authority: "pending"},
		Verification: report.Verification{ArtifactSHA256: sha},
		PromotionAuthorization: report.PromotionAuthorization{
			State:      report.StateAuthorized,
			Authorized: true,
		},
	}
	doc.BoundedStatement = report.BoundedStatementOf(&doc)

	// 1. Falsification: bundle from an untrusted identity is refused by Promote.
	untrustedBundle, _, err := attest.SignSigstore(doc, attest.SigstoreSignOptions{
		Mode:      attest.SigstoreModePublic,
		HelperBin: helper,
		OIDCToken: makeAirlockJWT(trustedIssuer, "attacker@evil.example"),
	})
	if err != nil {
		t.Fatal(err)
	}
	untrustedPath := filepath.Join(t.TempDir(), "untrusted.sigstore.json")
	if err := os.WriteFile(untrustedPath, untrustedBundle, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Promote(s, artPath, untrustedPath); !errors.Is(err, ErrRefused) {
		t.Fatalf("untrusted identity promote: err=%v, want ErrRefused", err)
	}

	// 2. Falsification: bundle without tlog inclusion proof is refused by default store policy.
	noTlogBundle, _, err := attest.SignSigstore(doc, attest.SigstoreSignOptions{
		Mode:      attest.SigstoreModePrivate,
		HelperBin: helper,
		OIDCToken: makeAirlockJWT(trustedIssuer, trustedSAN),
		FulcioURL: "https://fulcio.acme.example",
		TSAURL:    "https://tsa.acme.example",
		SkipTlog:  true,
	})
	if err != nil {
		t.Fatal(err)
	}
	noTlogPath := filepath.Join(t.TempDir(), "notlog.sigstore.json")
	if err := os.WriteFile(noTlogPath, noTlogBundle, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Promote(s, artPath, noTlogPath); !errors.Is(err, ErrRefused) {
		t.Fatalf("no-tlog promote: err=%v, want ErrRefused", err)
	}

	// 3. Trusted identity with tlog inclusion proof crosses into clean/ and is admitted!
	trustedBundle, _, err := attest.SignSigstore(doc, attest.SigstoreSignOptions{
		Mode:      attest.SigstoreModePublic,
		HelperBin: helper,
		OIDCToken: makeAirlockJWT(trustedIssuer, trustedSAN),
	})
	if err != nil {
		t.Fatal(err)
	}
	trustedPath := filepath.Join(t.TempDir(), "trusted.sigstore.json")
	if err := os.WriteFile(trustedPath, trustedBundle, 0o644); err != nil {
		t.Fatal(err)
	}
	ev, err := Promote(s, artPath, trustedPath)
	if err != nil {
		t.Fatalf("Promote(trusted sigstore): %v", err)
	}
	if ev.SHA256 != sha || ev.Outcome != OutcomeOK {
		t.Fatalf("event = %+v", ev)
	}

	// Store admits the promoted entry (ready for serve-hub and serve-oci).
	admitted, err := s.AdmittedEntry(sha, time.Now())
	if err != nil {
		t.Fatalf("AdmittedEntry: %v", err)
	}
	if admitted.Issuer != trustedSAN+" ("+trustedIssuer+")" || admitted.State != report.StateAuthorized {
		t.Fatalf("admitted = %+v", admitted)
	}
}
