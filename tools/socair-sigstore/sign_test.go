package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/digitorus/timestamp"
	protobundle "github.com/sigstore/protobuf-specs/gen/pb-go/bundle/v1"
	protocommon "github.com/sigstore/protobuf-specs/gen/pb-go/common/v1"
	protodsse "github.com/sigstore/protobuf-specs/gen/pb-go/dsse"
	protorekor "github.com/sigstore/protobuf-specs/gen/pb-go/rekor/v1"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/testing/ca"
	"google.golang.org/protobuf/encoding/protojson"
)

func boolPtr(v bool) *bool { return &v }

// makeTestJWT creates an unsigned JWT carrying iss and email claims for
// local Fulcio mock tests.
func makeTestJWT(issuer, email string) string {
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	claims, _ := json.Marshal(map[string]any{
		"iss":            issuer,
		"sub":            email,
		"email":          email,
		"email_verified": true,
	})
	body := base64.RawURLEncoding.EncodeToString(claims)
	return hdr + "." + body + ".sig"
}

// writeTrustedRoot persists a root.TrustedRoot as JSON.
func writeTrustedRoot(t *testing.T, tr *root.TrustedRoot) string {
	t.Helper()
	raw, err := tr.MarshalJSON()
	if err != nil {
		t.Fatalf("TrustedRoot.MarshalJSON: %v", err)
	}
	p := filepath.Join(t.TempDir(), "trusted_root.json")
	if err := os.WriteFile(p, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// testEntityToBundle serializes a ca.TestEntity into a Sigstore v0.3 bundle JSON.
func testEntityToBundle(t *testing.T, entity *ca.TestEntity) []byte {
	t.Helper()
	vc, err := entity.VerificationContent()
	if err != nil {
		t.Fatal(err)
	}
	sc, err := entity.SignatureContent()
	if err != nil {
		t.Fatal(err)
	}
	env := sc.EnvelopeContent().RawEnvelope()
	payloadBytes, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		t.Fatal(err)
	}
	sigBytes, err := base64.StdEncoding.DecodeString(env.Signatures[0].Sig)
	if err != nil {
		t.Fatal(err)
	}
	tsBytes, err := entity.Timestamps()
	if err != nil {
		t.Fatal(err)
	}
	var rfc3161 []*protocommon.RFC3161SignedTimestamp
	for _, ts := range tsBytes {
		rfc3161 = append(rfc3161, &protocommon.RFC3161SignedTimestamp{SignedTimestamp: ts})
	}
	tlogEntries, err := entity.TlogEntries()
	if err != nil {
		t.Fatal(err)
	}
	var protoEntries []*protorekor.TransparencyLogEntry
	for _, e := range tlogEntries {
		pe := e.TransparencyLogEntry()
		if pe.KindVersion == nil {
			pe.KindVersion = &protorekor.KindVersion{Kind: "dsse", Version: "0.0.1"}
		}
		protoEntries = append(protoEntries, pe)
	}

	pb := &protobundle.Bundle{
		MediaType: "application/vnd.dev.sigstore.bundle.v0.3+json",
		VerificationMaterial: &protobundle.VerificationMaterial{
			Content: &protobundle.VerificationMaterial_Certificate{
				Certificate: &protocommon.X509Certificate{RawBytes: vc.Certificate().Raw},
			},
			TlogEntries: protoEntries,
			TimestampVerificationData: &protobundle.TimestampVerificationData{
				Rfc3161Timestamps: rfc3161,
			},
		},
		Content: &protobundle.Bundle_DsseEnvelope{
			DsseEnvelope: &protodsse.Envelope{
				Payload:     payloadBytes,
				PayloadType: env.PayloadType,
				Signatures:  []*protodsse.Signature{{Sig: sigBytes}},
			},
		},
	}
	raw, err := protojson.Marshal(pb)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// TestVirtualSigstoreVerifyTlogAndIdentityPolicy exercises both falsification
// conditions from #86 against a real cryptographic VirtualSigstore CA/Rekor/TSA:
//  1. A bundle whose certificate identity is not in the trust policy is refused.
//  2. A bundle that verifies cryptographically (valid Fulcio cert + valid
//     RFC 3161 TSA timestamp) but has NO transparency-log inclusion proof is
//     refused when require_tlog is true (the default), and accepted when
//     require_tlog is explicitly false.
func TestVirtualSigstoreVerifyTlogAndIdentityPolicy(t *testing.T) {
	vca, err := ca.NewVirtualSigstore()
	if err != nil {
		t.Fatalf("NewVirtualSigstore: %v", err)
	}
	rekorLogs := map[string]*root.TransparencyLog{}
	for k, tl := range vca.RekorLogs() {
		cp := *tl
		if rawID, err := hex.DecodeString(string(cp.ID)); err == nil && len(rawID) == 32 {
			cp.ID = rawID
		}
		rekorLogs[k] = &cp
	}
	tr, err := root.NewTrustedRoot(
		root.TrustedRootMediaType01,
		vca.FulcioCertificateAuthorities(),
		nil, // VirtualSigstore leaf certs carry no embedded SCT
		vca.TimestampingAuthorities(),
		rekorLogs,
	)
	if err != nil {
		t.Fatalf("NewTrustedRoot: %v", err)
	}
	rootPath := writeTrustedRoot(t, tr)

	const (
		issuer = "https://oidc.private.example"
		san    = "release-bot@private.example"
	)
	stmt := []byte(`{"_type":"https://in-toto.io/Statement/v1","subject":[{"name":"model.gguf","digest":{"sha256":"` + strings.Repeat("a", 64) + `"}}],"predicateType":"https://socair.ai/attestation/v1","predicate":{}}`)

	// 1. Bundle with transparency-log inclusion proof verifies under default policy.
	withTlog, err := vca.AttestAtTime(san, issuer, stmt, time.Now().Add(2*time.Minute), true)
	if err != nil {
		t.Fatalf("AttestAtTime: %v", err)
	}
	rawWithTlog := testEntityToBundle(t, withTlog)

	got, err := Verify(Request{
		Bundle:      base64.StdEncoding.EncodeToString(rawWithTlog),
		TrustedRoot: rootPath,
		Identities:  []Identity{{Issuer: issuer, SAN: san}},
	})
	if err != nil || got.State != stateVerified {
		t.Fatalf("with tlog: got=%+v err=%v, want verified", got, err)
	}

	// 2. Falsification: wrong identity must be refused (unverified).
	got, err = Verify(Request{
		Bundle:      base64.StdEncoding.EncodeToString(rawWithTlog),
		TrustedRoot: rootPath,
		Identities:  []Identity{{Issuer: issuer, SAN: "other@private.example"}},
	})
	if err != nil || got.State != stateUnverified {
		t.Fatalf("wrong identity: got=%+v err=%v, want unverified", got, err)
	}

	// 3. Falsification: strip tlog entries while keeping the valid Fulcio cert
	// and RFC 3161 TSA timestamp. It verifies when require_tlog=false, and MUST
	// be refused when require_tlog is true (default).
	var m map[string]any
	if err := json.Unmarshal(rawWithTlog, &m); err != nil {
		t.Fatal(err)
	}
	vm := m["verificationMaterial"].(map[string]any)
	delete(vm, "tlogEntries")
	noTlogBytes, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}

	got, err = Verify(Request{
		Bundle:      base64.StdEncoding.EncodeToString(noTlogBytes),
		TrustedRoot: rootPath,
		Identities:  []Identity{{Issuer: issuer, SAN: san}},
		RequireTlog: boolPtr(false),
	})
	if err != nil || got.State != stateVerified {
		t.Fatalf("no-tlog bundle with require_tlog=false: got=%+v err=%v, want verified", got, err)
	}

	got, err = Verify(Request{
		Bundle:      base64.StdEncoding.EncodeToString(noTlogBytes),
		TrustedRoot: rootPath,
		Identities:  []Identity{{Issuer: issuer, SAN: san}},
	})
	if err != nil || got.State != stateInvalid || !strings.Contains(got.Detail, "transparency-log inclusion proof") {
		t.Fatalf("no-tlog bundle with default require_tlog: got=%+v err=%v, want invalid naming missing inclusion proof", got, err)
	}

	// 4. Falsification: strip ONLY inclusionProof while leaving inclusionPromise
	// (SET): MUST still be refused when require_tlog=true.
	var mPromiseOnly map[string]any
	if err := json.Unmarshal(rawWithTlog, &mPromiseOnly); err != nil {
		t.Fatal(err)
	}
	entries := mPromiseOnly["verificationMaterial"].(map[string]any)["tlogEntries"].([]any)
	delete(entries[0].(map[string]any), "inclusionProof")
	promiseOnlyBytes, err := json.Marshal(mPromiseOnly)
	if err != nil {
		t.Fatal(err)
	}
	got, err = Verify(Request{
		Bundle:      base64.StdEncoding.EncodeToString(promiseOnlyBytes),
		TrustedRoot: rootPath,
		Identities:  []Identity{{Issuer: issuer, SAN: san}},
		RequireTlog: boolPtr(true),
	})
	if err != nil || got.State == stateVerified || !strings.Contains(got.Detail, "inclusion proof") {
		t.Fatalf("promise-only bundle with require_tlog=true: got=%+v err=%v, want refused naming inclusion proof", got, err)
	}
}

// TestSignPrivateAndVerifyRoundTrip exercises Sign() end-to-end against a local
// mock Fulcio + TSA HTTP server, proving the full sign.Fulcio +
// sign.TimestampAuthority + sign.Bundle -> Verify pipeline.
func TestSignPrivateAndVerifyRoundTrip(t *testing.T) {
	rootCert, rootKey, err := ca.GenerateRootCa()
	if err != nil {
		t.Fatal(err)
	}
	fulcioInter, fulcioInterKey, err := ca.GenerateFulcioIntermediate(rootCert, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	tsaInter, tsaInterKey, err := ca.GenerateTSAIntermediate(rootCert, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	tsaLeafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tsaLeaf, err := ca.GenerateTSALeafCert(time.Now().Add(-5*time.Minute), tsaLeafKey, tsaInter, tsaInterKey)
	if err != nil {
		t.Fatal(err)
	}

	fulcioCA := &root.FulcioCertificateAuthority{
		Root:                rootCert,
		Intermediates:       []*x509.Certificate{fulcioInter},
		URI:                 "https://private.fulcio.example",
		ValidityPeriodStart: time.Now().Add(-time.Hour),
		ValidityPeriodEnd:   time.Now().Add(time.Hour),
	}
	tsaCA := &root.SigstoreTimestampingAuthority{
		Root:                rootCert,
		Intermediates:       []*x509.Certificate{tsaInter},
		Leaf:                tsaLeaf,
		URI:                 "https://private.tsa.example",
		ValidityPeriodStart: time.Now().Add(-time.Hour),
		ValidityPeriodEnd:   time.Now().Add(time.Hour),
	}
	tr, err := root.NewTrustedRoot(
		root.TrustedRootMediaType01,
		[]root.CertificateAuthority{fulcioCA},
		nil,
		[]root.TimestampingAuthority{tsaCA},
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	rootPath := writeTrustedRoot(t, tr)

	const (
		issuer = "https://oidc.corp.example"
		san    = "ci@corp.example"
	)

	// Local mock Fulcio (/api/v2/signingCert) + TSA (/api/v1/timestamp).
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v2/signingCert":
			var body struct {
				PublicKeyRequest struct {
					PublicKey struct {
						Content string `json:"content"`
					} `json:"publicKey"`
				} `json:"publicKeyRequest"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			blk, _ := pem.Decode([]byte(body.PublicKeyRequest.PublicKey.Content))
			if blk == nil {
				http.Error(w, "bad public key pem", http.StatusBadRequest)
				return
			}
			pub, err := x509.ParsePKIXPublicKey(blk.Bytes)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			now := time.Now().UTC()
			tmpl := &x509.Certificate{
				SerialNumber:   big.NewInt(42),
				EmailAddresses: []string{san},
				NotBefore:      now.Add(-time.Minute),
				NotAfter:       now.Add(10 * time.Minute),
				KeyUsage:       x509.KeyUsageDigitalSignature,
				ExtKeyUsage:    []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
				ExtraExtensions: []pkix.Extension{{
					Id:    asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 1},
					Value: []byte(issuer),
				}},
			}
			certDER, err := x509.CreateCertificate(rand.Reader, tmpl, fulcioInter, pub, fulcioInterKey)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}))
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]any{
				"signedCertificateEmbeddedSct": map[string]any{
					"chain": map[string]any{
						"certificates": []string{certPEM},
					},
				},
			})
		case "/api/v1/timestamp":
			reqBytes, err := io.ReadAll(r.Body)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			tsReq, err := timestamp.ParseRequest(reqBytes)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			tsTmpl := timestamp.Timestamp{
				HashAlgorithm: crypto.SHA256,
				HashedMessage: tsReq.HashedMessage,
				Time:          time.Now().UTC(),
				Policy:        asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 2},
				SerialNumber:  big.NewInt(1),
			}
			tsResp, err := tsTmpl.CreateResponseWithOpts(tsaLeaf, tsaLeafKey, crypto.SHA256)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/timestamp-reply")
			w.Write(tsResp)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	stmt := []byte(`{"_type":"https://in-toto.io/Statement/v1","subject":[{"name":"tiny.gguf","digest":{"sha256":"` + hex.EncodeToString(sha256.New().Sum(nil)) + `"}}],"predicateType":"https://socair.ai/attestation/v1","predicate":{"ok":true}}`)
	in, err := json.Marshal(SignRequest{
		Action:      "sign",
		Mode:        "private",
		PayloadType: "application/vnd.in-toto+json",
		Payload:     base64.StdEncoding.EncodeToString(stmt),
		OIDCToken:   makeTestJWT(issuer, san),
		FulcioURL:   srv.URL,
		TSAURL:      srv.URL + "/api/v1/timestamp",
		SkipTlog:    true,
		TrustedRoot: rootPath,
	})
	if err != nil {
		t.Fatal(err)
	}
	out, err := handle(in)
	if err != nil {
		t.Fatalf("handle(sign): %v", err)
	}
	var resp SignResponse
	if err := json.Unmarshal(out, &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Signer != san+" ("+issuer+")" {
		t.Fatalf("signer = %q, want %q", resp.Signer, san+" ("+issuer+")")
	}

	// Verify the freshly signed bundle: passes with require_tlog=false,
	// refused with require_tlog=true (no tlog inclusion proof!).
	verdict, err := Verify(Request{
		Bundle:      resp.Bundle,
		TrustedRoot: rootPath,
		Identities:  []Identity{{Issuer: issuer, SAN: san}},
		RequireTlog: boolPtr(false),
	})
	if err != nil || verdict.State != stateVerified {
		t.Fatalf("verify private TSA bundle: %+v %v", verdict, err)
	}
	verdict, err = Verify(Request{
		Bundle:      resp.Bundle,
		TrustedRoot: rootPath,
		Identities:  []Identity{{Issuer: issuer, SAN: san}},
		RequireTlog: boolPtr(true),
	})
	if err != nil || verdict.State != stateInvalid {
		t.Fatalf("verify private TSA bundle with require_tlog=true: %+v %v, want invalid", verdict, err)
	}
}

func TestSignBadRequests(t *testing.T) {
	payload := base64.StdEncoding.EncodeToString([]byte(`{}`))
	tok := makeTestJWT("https://iss.example", "a@b.com")
	bad := map[string]SignRequest{
		"invalid mode":          {Action: "sign", Mode: "bogus", PayloadType: "application/vnd.in-toto+json", Payload: payload, OIDCToken: tok},
		"missing token":         {Action: "sign", Mode: "public", PayloadType: "application/vnd.in-toto+json", Payload: payload},
		"public with skip_tlog": {Action: "sign", Mode: "public", PayloadType: "application/vnd.in-toto+json", Payload: payload, OIDCToken: tok, SkipTlog: true},
		"private no fulcio":     {Action: "sign", Mode: "private", PayloadType: "application/vnd.in-toto+json", Payload: payload, OIDCToken: tok, RekorURL: "https://rekor.example"},
		"private no rekor/tsa":  {Action: "sign", Mode: "private", PayloadType: "application/vnd.in-toto+json", Payload: payload, OIDCToken: tok, FulcioURL: "https://fulcio.example"},
		"private tsa no skip":   {Action: "sign", Mode: "private", PayloadType: "application/vnd.in-toto+json", Payload: payload, OIDCToken: tok, FulcioURL: "https://fulcio.example", TSAURL: "https://tsa.example"},
		"bad base64 payload":    {Action: "sign", Mode: "public", PayloadType: "application/vnd.in-toto+json", Payload: "!!!", OIDCToken: tok},
	}
	for name, req := range bad {
		if _, err := Sign(req); !errors.Is(err, errConfig) {
			t.Errorf("%s: err=%v, want errConfig", name, err)
		}
	}
}
