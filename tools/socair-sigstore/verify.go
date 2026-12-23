// Command socair-sigstore signs and verifies keyless Sigstore bundles for Socair.
//
// It is a separate module, built and shipped apart from socair, so the
// scanner's default build keeps its small dependency set; the scanner invokes
// it only when configured.
//
// Protocol: one JSON request on stdin, one JSON response on stdout.
//
// Verify (default when "action" is omitted or "verify"):
//
//	request:  {"action": "verify", "bundle": "<base64 bundle bytes>",
//	           "trusted_root": "<path>",
//	           "identities": [{"issuer": "...", "san": "..."}],
//	           "require_tlog": true}
//	          (issuer_regexp and san_regexp may replace issuer and san;
//	           require_tlog defaults to true)
//	verdict:  {"state": "verified" | "invalid" | "unverified",
//	           "signer": "<san> (<issuer>)", "detail": "..."}
//
// Sign ("action": "sign"):
//
//	request:  {"action": "sign", "mode": "public" | "private",
//	           "payload_type": "application/vnd.in-toto+json",
//	           "payload": "<base64 statement bytes>",
//	           "oidc_token": "<JWT>",
//	           "fulcio_url": "...", "rekor_url": "...", "tsa_url": "...",
//	           "trusted_root": "<optional path>", "skip_tlog": false}
//	response: {"bundle": "<base64 Sigstore v0.3 bundle>",
//	           "signer": "<san> (<issuer>)"}
//
// A signer outside the identity policy is unverified: anyone can sign
// keylessly, so such a signature proves nothing about the publisher. A
// signer inside the policy whose certificate, transparency-log inclusion
// proof, or signature does not hold is invalid.
package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/fulcio/certificate"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/verify"
)

// Identity is one signer the operator accepts.
type Identity struct {
	Issuer       string `json:"issuer,omitempty"`
	IssuerRegexp string `json:"issuer_regexp,omitempty"`
	SAN          string `json:"san,omitempty"`
	SANRegexp    string `json:"san_regexp,omitempty"`
}

// Request is what the scanner sends for verification.
type Request struct {
	Action      string     `json:"action,omitempty"`
	Bundle      string     `json:"bundle"`
	TrustedRoot string     `json:"trusted_root"`
	Identities  []Identity `json:"identities"`
	// RequireTlog, when nil or true, requires a verified transparency-log
	// entry with an inclusion proof. Set explicitly to false only for private
	// Sigstore deployments that verify via a Timestamp Authority without Rekor.
	RequireTlog *bool `json:"require_tlog,omitempty"`
}

// Verdict is what the scanner reads back from verification.
type Verdict struct {
	State  string `json:"state"`
	Signer string `json:"signer,omitempty"`
	Detail string `json:"detail,omitempty"`
}

const (
	stateVerified   = "verified"
	stateInvalid    = "invalid"
	stateUnverified = "unverified"
)

// errConfig is a request the helper cannot act on; the scanner reports it as
// a configuration error, not a verdict on the artifact.
var errConfig = errors.New("socair-sigstore: bad request")

// Verify answers one verification request.
func Verify(req Request) (Verdict, error) {
	if req.TrustedRoot == "" || len(req.Identities) == 0 {
		return Verdict{}, fmt.Errorf("%w: a trusted root and at least one identity are required", errConfig)
	}
	tr, err := root.NewTrustedRootFromPath(req.TrustedRoot)
	if err != nil {
		return Verdict{}, fmt.Errorf("%w: trusted root: %v", errConfig, err)
	}
	var ids verify.CertificateIdentities
	for _, id := range req.Identities {
		ci, err := verify.NewShortCertificateIdentity(id.Issuer, id.IssuerRegexp, id.SAN, id.SANRegexp)
		if err != nil {
			return Verdict{}, fmt.Errorf("%w: identity %+v: %v", errConfig, id, err)
		}
		ids = append(ids, ci)
	}

	raw, err := base64.StdEncoding.DecodeString(req.Bundle)
	if err != nil {
		return Verdict{}, fmt.Errorf("%w: bundle is not base64", errConfig)
	}
	var b bundle.Bundle
	if err := b.UnmarshalJSON(raw); err != nil {
		return Verdict{State: stateUnverified, Detail: "not a Sigstore bundle this verifier reads: " + err.Error()}, nil
	}
	vc, err := b.VerificationContent()
	if err != nil {
		return Verdict{State: stateUnverified, Detail: "the bundle has no verification material: " + err.Error()}, nil
	}
	leaf := vc.Certificate()
	if leaf == nil {
		return Verdict{State: stateUnverified, Detail: "the bundle is not keyless (no signing certificate)"}, nil
	}
	sum, err := certificate.SummarizeCertificate(leaf)
	if err != nil {
		return Verdict{State: stateUnverified, Detail: "the signing certificate carries no readable identity: " + err.Error()}, nil
	}
	signer := sum.SubjectAlternativeName + " (" + sum.Extensions.Issuer + ")"

	// Who signed decides whether a failure is evidence. Outside the policy,
	// the signature proves nothing either way.
	if _, err := ids.Verify(sum); err != nil {
		return Verdict{State: stateUnverified, Signer: signer, Detail: "signed by an identity that is not in the policy (SOCAIR_SIGSTORE_IDENTITIES)"}, nil
	}

	requireTlog := req.RequireTlog == nil || *req.RequireTlog
	var vOpts []verify.VerifierOption
	if len(tr.CTLogs()) > 0 {
		vOpts = append(vOpts, verify.WithSignedCertificateTimestamps(1))
	}
	if requireTlog {
		// Enforce a transparency-log inclusion proof explicitly before full
		// cryptographic verification so a bundle carrying only an inclusion
		// promise (SET) or only an RFC 3161 timestamp is always refused when
		// policy requires a tlog inclusion proof.
		entries, err := b.TlogEntries()
		if err != nil {
			return Verdict{State: stateInvalid, Signer: signer, Detail: "failed to read transparency log entries: " + err.Error()}, nil
		}
		hasProof := false
		for _, e := range entries {
			if e.HasInclusionProof() {
				hasProof = true
				break
			}
		}
		if !hasProof {
			return Verdict{State: stateInvalid, Signer: signer, Detail: "bundle has no transparency-log inclusion proof (required by policy)"}, nil
		}
		vOpts = append(vOpts, verify.WithTransparencyLog(1), verify.WithObserverTimestamps(1))
	} else {
		vOpts = append(vOpts, verify.WithObserverTimestamps(1))
	}

	v, err := verify.NewVerifier(tr, vOpts...)
	if err != nil {
		return Verdict{}, fmt.Errorf("%w: verifier: %v", errConfig, err)
	}
	if _, err := v.Verify(&b, verify.NewPolicy(verify.WithoutArtifactUnsafe(), verify.WithCertificateIdentity(mustFirst(req.Identities, sum)))); err != nil {
		return Verdict{State: stateInvalid, Signer: signer, Detail: err.Error()}, nil
	}
	return Verdict{State: stateVerified, Signer: signer}, nil
}

// mustFirst returns the policy identity the signer matched, which the
// full verification is then held to.
func mustFirst(ids []Identity, sum certificate.Summary) verify.CertificateIdentity {
	for _, id := range ids {
		ci, err := verify.NewShortCertificateIdentity(id.Issuer, id.IssuerRegexp, id.SAN, id.SANRegexp)
		if err != nil {
			continue
		}
		if ci.Verify(sum) == nil {
			return ci
		}
	}
	return verify.CertificateIdentity{}
}

// handle decodes a request, routes by action ("verify" or "sign"), and
// encodes the response.
func handle(in []byte) ([]byte, error) {
	var peek struct {
		Action string `json:"action"`
	}
	if err := json.Unmarshal(in, &peek); err != nil {
		return nil, fmt.Errorf("%w: %v", errConfig, err)
	}
	switch peek.Action {
	case "", "verify":
		var req Request
		dec := json.NewDecoder(bytesReader(in))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil {
			return nil, fmt.Errorf("%w: %v", errConfig, err)
		}
		v, err := Verify(req)
		if err != nil {
			return nil, err
		}
		return json.Marshal(v)
	case "sign":
		var req SignRequest
		dec := json.NewDecoder(bytesReader(in))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil {
			return nil, fmt.Errorf("%w: %v", errConfig, err)
		}
		resp, err := Sign(req)
		if err != nil {
			return nil, err
		}
		return json.Marshal(resp)
	default:
		return nil, fmt.Errorf("%w: unknown action %q", errConfig, peek.Action)
	}
}
