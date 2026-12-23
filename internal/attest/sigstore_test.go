package attest

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/defilantech/socair/internal/report"
)

const fakeSigstoreSuffix = ".fake-sigstore-attest"

// TestMain lets the attest test binary act as a deterministic fake
// socair-sigstore helper when invoked via a link carrying a sidecar mode file.
// Real cryptographic verification and signing are tested in tools/socair-sigstore.
func TestMain(m *testing.M) {
	if mode, ok := readFakeMode(); ok {
		runFakeSigstoreHelper(mode)
		return
	}
	os.Exit(m.Run())
}

func readFakeMode() (string, bool) {
	b, err := os.ReadFile(os.Args[0] + fakeSigstoreSuffix)
	if err != nil {
		return "", false
	}
	return strings.TrimSpace(string(b)), true
}

func runFakeSigstoreHelper(mode string) {
	in, err := io.ReadAll(os.Stdin)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	var peek struct {
		Action string `json:"action"`
	}
	if err := json.Unmarshal(in, &peek); err != nil {
		fmt.Fprintln(os.Stderr, "bad json:", err)
		os.Exit(2)
	}
	switch peek.Action {
	case "sign":
		var req struct {
			Mode        string `json:"mode"`
			PayloadType string `json:"payload_type"`
			Payload     string `json:"payload"`
			OIDCToken   string `json:"oidc_token"`
			SkipTlog    bool   `json:"skip_tlog"`
		}
		if err := json.Unmarshal(in, &req); err != nil || req.Payload == "" || req.OIDCToken == "" {
			fmt.Fprintln(os.Stderr, "bad sign request")
			os.Exit(2)
		}
		signer := jwtIdentityLabel(req.OIDCToken)
		if signer == "" {
			signer = "ci@example.com (https://oidc.example)"
		}
		bundleObj := map[string]any{
			"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
			"verificationMaterial": map[string]any{
				"certificate": map[string]any{"rawBytes": base64.StdEncoding.EncodeToString([]byte("fake-cert:" + signer))},
			},
			"dsseEnvelope": map[string]any{
				"payloadType": req.PayloadType,
				"payload":     req.Payload,
				"signatures":  []map[string]string{{"sig": base64.StdEncoding.EncodeToString([]byte("fake-sig"))}},
			},
		}
		if !req.SkipTlog {
			bundleObj["verificationMaterial"].(map[string]any)["tlogEntries"] = []map[string]any{{
				"logIndex":       "1",
				"inclusionProof": map[string]any{"logIndex": "1"},
			}}
		}
		rawBundle, _ := json.Marshal(bundleObj)
		out, _ := json.Marshal(map[string]string{
			"bundle": base64.StdEncoding.EncodeToString(rawBundle),
			"signer": signer,
		})
		fmt.Println(string(out))
		os.Exit(0)

	case "", "verify":
		var req struct {
			Bundle      string             `json:"bundle"`
			TrustedRoot string             `json:"trusted_root"`
			Identities  []SigstoreIdentity `json:"identities"`
			RequireTlog *bool              `json:"require_tlog"`
		}
		if err := json.Unmarshal(in, &req); err != nil || req.Bundle == "" || req.TrustedRoot == "" || len(req.Identities) == 0 {
			fmt.Fprintln(os.Stderr, "bad verify request")
			os.Exit(2)
		}
		rawBundle, err := base64.StdEncoding.DecodeString(req.Bundle)
		if err != nil {
			fmt.Fprintln(os.Stderr, "bad base64")
			os.Exit(2)
		}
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
		_ = json.Unmarshal(rawBundle, &b)
		certBytes, _ := base64.StdEncoding.DecodeString(b.VerificationMaterial.Certificate.RawBytes)
		signer := strings.TrimPrefix(string(certBytes), "fake-cert:")

		// Check identity policy match.
		matched := false
		for _, id := range req.Identities {
			want := id.SAN + " (" + id.Issuer + ")"
			if signer == want {
				matched = true
				break
			}
		}
		if !matched {
			out, _ := json.Marshal(map[string]string{
				"state":  "unverified",
				"signer": signer,
				"detail": "signed by an identity that is not in the policy",
			})
			fmt.Println(string(out))
			os.Exit(0)
		}

		// Enforce require_tlog (default true).
		reqTlog := req.RequireTlog == nil || *req.RequireTlog
		hasProof := false
		for _, te := range b.VerificationMaterial.TlogEntries {
			if len(te.InclusionProof) > 0 && string(te.InclusionProof) != "null" {
				hasProof = true
			}
		}
		if reqTlog && !hasProof {
			out, _ := json.Marshal(map[string]string{
				"state":  "invalid",
				"signer": signer,
				"detail": "bundle has no transparency-log inclusion proof (required by policy)",
			})
			fmt.Println(string(out))
			os.Exit(0)
		}

		if mode == "force-invalid" {
			out, _ := json.Marshal(map[string]string{
				"state":  "invalid",
				"signer": signer,
				"detail": "signature invalid",
			})
			fmt.Println(string(out))
			os.Exit(0)
		}

		out, _ := json.Marshal(map[string]string{
			"state":  "verified",
			"signer": signer,
		})
		fmt.Println(string(out))
		os.Exit(0)
	default:
		fmt.Fprintln(os.Stderr, "unknown action")
		os.Exit(2)
	}
}

func fakeSigstoreHelper(t *testing.T, mode string) string {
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
	if err := os.WriteFile(dst+fakeSigstoreSuffix, []byte(mode), 0o600); err != nil {
		t.Fatal(err)
	}
	return dst
}

func makeFakeJWT(issuer, email string) string {
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`))
	bodyJSON, _ := json.Marshal(map[string]any{"iss": issuer, "email": email, "sub": email})
	body := base64.RawURLEncoding.EncodeToString(bodyJSON)
	return hdr + "." + body + ".sig"
}

func writeFakeRoot(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "trusted-root.json")
	if err := os.WriteFile(p, []byte(`{"mediaType":"application/vnd.dev.sigstore.trustedroot+json;version=0.1"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func sigstoreSampleDoc() report.Document {
	sha := strings.Repeat("a", 64)
	d := report.Document{
		SchemaVersion: report.SchemaVersion,
		Header: report.Header{
			DocumentID:            "SOCAIR-TEST-SIGSTORE",
			TemplateVersion:       "1.0",
			IssuedUTC:             "2026-10-12T12:00:00Z",
			AssuranceLevelAwarded: "Tier 1",
		},
		Artifact: report.ArtifactIdentity{
			FileName:  "model.gguf",
			SHA256:    sha,
			SizeBytes: 1024,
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
	d.BoundedStatement = report.BoundedStatementOf(&d)
	return d
}

func TestSigstoreSignAndVerifyRoundTrip(t *testing.T) {
	t.Setenv("SOCAIR_EGRESS", "")
	helper := fakeSigstoreHelper(t, "ok")
	rootPath := writeFakeRoot(t)
	doc := sigstoreSampleDoc()

	const (
		issuer = "https://token.actions.githubusercontent.com"
		san    = "https://github.com/acme/models/.github/workflows/release.yml@refs/heads/main"
	)

	// Public keyless sign -> bundle -> verify succeeds.
	bundle, signer, err := SignSigstore(doc, SigstoreSignOptions{
		Mode:      SigstoreModePublic,
		HelperBin: helper,
		OIDCToken: makeFakeJWT(issuer, san),
	})
	if err != nil {
		t.Fatalf("SignSigstore(public): %v", err)
	}
	if !IsSigstoreBundle(bundle) {
		t.Fatal("SignSigstore did not return a Sigstore bundle")
	}
	if signer != san+" ("+issuer+")" {
		t.Fatalf("signer = %q", signer)
	}

	v, err := VerifySigstore(bundle, SigstoreVerifyOptions{
		HelperBin:   helper,
		TrustedRoot: rootPath,
		Identities:  []SigstoreIdentity{{Issuer: issuer, SAN: san}},
	})
	if err != nil {
		t.Fatalf("VerifySigstore: %v", err)
	}
	if !v.Sigstore || v.SHA256 != doc.Artifact.SHA256 || v.SignerIdentity != signer {
		t.Fatalf("verified = %+v", v)
	}
	iss, confirmed, err := v.Issuer(nil)
	if err != nil || !confirmed || iss != signer {
		t.Fatalf("Issuer = (%q, %v, %v)", iss, confirmed, err)
	}

	// Falsification 1: certificate identity NOT in policy is refused.
	_, err = VerifySigstore(bundle, SigstoreVerifyOptions{
		HelperBin:   helper,
		TrustedRoot: rootPath,
		Identities:  []SigstoreIdentity{{Issuer: issuer, SAN: "someone-else@acme.example"}},
	})
	if !errors.Is(err, ErrVerify) {
		t.Fatalf("wrong identity: err=%v, want ErrVerify", err)
	}

	// Falsification 2: private bundle with skip_tlog (no inclusion proof)
	// is REFUSED by default policy and accepted only with AllowNoTlog=true.
	noTlogBundle, _, err := SignSigstore(doc, SigstoreSignOptions{
		Mode:      SigstoreModePrivate,
		HelperBin: helper,
		OIDCToken: makeFakeJWT(issuer, san),
		FulcioURL: "https://fulcio.corp.example",
		TSAURL:    "https://tsa.corp.example/api/v1/timestamp",
		SkipTlog:  true,
	})
	if err != nil {
		t.Fatalf("SignSigstore(private no-tlog): %v", err)
	}
	_, err = VerifySigstore(noTlogBundle, SigstoreVerifyOptions{
		HelperBin:   helper,
		TrustedRoot: rootPath,
		Identities:  []SigstoreIdentity{{Issuer: issuer, SAN: san}},
	})
	if !errors.Is(err, ErrVerify) || !strings.Contains(err.Error(), "transparency-log inclusion proof") {
		t.Fatalf("no-tlog bundle with default policy: err=%v, want ErrVerify naming inclusion proof", err)
	}
	if _, err := VerifySigstore(noTlogBundle, SigstoreVerifyOptions{
		HelperBin:   helper,
		TrustedRoot: rootPath,
		Identities:  []SigstoreIdentity{{Issuer: issuer, SAN: san}},
		AllowNoTlog: true,
	}); err != nil {
		t.Fatalf("no-tlog bundle with AllowNoTlog=true: %v", err)
	}

	// Tampered document payload inside bundle is caught even if helper approves.
	var rawMap map[string]any
	if err := json.Unmarshal(bundle, &rawMap); err != nil {
		t.Fatal(err)
	}
	envMap := rawMap["dsseEnvelope"].(map[string]any)
	decoded, err := base64.StdEncoding.DecodeString(envMap["payload"].(string))
	if err != nil {
		t.Fatal(err)
	}
	envMap["payload"] = base64.StdEncoding.EncodeToString([]byte(strings.ReplaceAll(string(decoded), doc.Artifact.FileName, "other.gguf")))
	tampered, err := json.Marshal(rawMap)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifySigstore(tampered, SigstoreVerifyOptions{
		HelperBin:   helper,
		TrustedRoot: rootPath,
		Identities:  []SigstoreIdentity{{Issuer: issuer, SAN: san}},
	}); !errors.Is(err, ErrVerify) {
		t.Fatalf("tampered payload: err=%v, want ErrVerify", err)
	}
}

func TestSigstoreBlockedByEgressDenyWhileEd25519StaysOffline(t *testing.T) {
	t.Setenv("SOCAIR_EGRESS", "deny")
	t.Setenv("SOCAIR_SIGSTORE_VERIFIER", "")
	doc := sigstoreSampleDoc()

	if _, _, err := SignSigstore(doc, SigstoreSignOptions{
		Mode:      SigstoreModePublic,
		HelperBin: fakeSigstoreHelper(t, "ok"),
		OIDCToken: makeFakeJWT("https://iss.example", "a@b.com"),
	}); err == nil || !strings.Contains(err.Error(), "SOCAIR_EGRESS=deny") {
		t.Fatalf("SignSigstore under SOCAIR_EGRESS=deny: err=%v", err)
	}

	// Offline Ed25519 signing continues to work with zero network and zero helper.
	prefix := filepath.Join(t.TempDir(), "op")
	if _, err := GenerateKey(prefix); err != nil {
		t.Fatal(err)
	}
	k, err := LoadPrivateKey(prefix + ".key")
	if err != nil {
		t.Fatal(err)
	}
	env, err := Sign(doc, k)
	if err != nil {
		t.Fatalf("offline Ed25519 Sign failed: %v", err)
	}
	ring, err := LoadKeyring(prefix + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(env, ring); err != nil {
		t.Fatalf("offline Ed25519 Verify failed: %v", err)
	}
}

func TestParseSigstoreIdentities(t *testing.T) {
	raw := `
# comment
https://token.actions.githubusercontent.com  https://github.com/acme/m/.github/workflows/ci.yml@refs/heads/main
https://accounts.google.com                  regexp:^releases@acme\.com$
`
	ids, err := ParseSigstoreIdentities([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if len(ids) != 2 || ids[0].Issuer != "https://token.actions.githubusercontent.com" || ids[1].SANRegexp != `^releases@acme\.com$` {
		t.Fatalf("ids = %+v", ids)
	}
	if _, err := ParseSigstoreIdentities([]byte("# only comments\n")); err == nil {
		t.Fatal("expected error for empty identities")
	}
	if _, err := ParseSigstoreIdentities([]byte("https://iss.example regexp:[unclosed\n")); err == nil {
		t.Fatal("expected error for invalid regexp")
	}
	if _, err := ParseSigstoreIdentities([]byte("only-one-field\n")); err == nil {
		t.Fatal("expected error for single field")
	}
	// Ensure report import is exercised cleanly.
	var _ report.Document = sigstoreSampleDoc()
}
