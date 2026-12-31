package spdx

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/defilantech/socair/internal/attest"
	"github.com/defilantech/socair/internal/dsse"
)

// PredicateType is the in-toto predicate type for a signed SPDX 3.0.1 document.
// Like cyclonedx.PredicateType, it is distinct from attest.PredicateType so
// attest.Verify (the airlock promotion gate) always refuses a signed BOM.
const PredicateType = "https://spdx.dev/Document/v3.0.1"

// Statement is an in-toto Statement v1 whose predicate is an SPDX 3.0.1 JSON-LD
// document and whose subject is the artifact the BOM describes.
type Statement struct {
	Type          string           `json:"_type"`
	Subject       []attest.Subject `json:"subject"`
	PredicateType string           `json:"predicateType"`
	Predicate     json.RawMessage  `json:"predicate"`
}

// ErrVerify marks a signed SPDX BOM that failed verification.
var ErrVerify = errors.New("signed SPDX BOM does not verify")

func verifyErr(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrVerify, fmt.Sprintf(format, args...))
}

// Sign derives the SPDX 3.0.1 AI-BOM of an attestation and signs it as a DSSE
// envelope over an in-toto statement bound to the attested artifact's SHA-256.
// The signing key must be the key that signed the attestation.
func Sign(attestation []byte, k *attest.PrivateKey) (bom, envelope []byte, err error) {
	v, err := attest.Verify(attestation, attest.Keyring{k.ID: k.Public()})
	if err != nil {
		return nil, nil, fmt.Errorf("a BOM is signed with the key that signed its attestation, so that its author is the attestation's issuer: %w", err)
	}
	var b bytes.Buffer
	if err := Render(&b, &v.Document); err != nil {
		return nil, nil, err
	}
	st := Statement{
		Type:          attest.StatementType,
		Subject:       []attest.Subject{{Name: v.Document.Artifact.FileName, Digest: map[string]string{"sha256": v.SHA256}}},
		PredicateType: PredicateType,
		Predicate:     b.Bytes(),
	}
	payload, err := json.Marshal(st)
	if err != nil {
		return nil, nil, err
	}
	envelope, err = dsse.Sign(payload, k.ID, k.Sign)
	if err != nil {
		return nil, nil, err
	}
	return b.Bytes(), envelope, nil
}

// Verified is a signed SPDX BOM that passed Verify.
type Verified struct {
	BOM    []byte
	SHA256 string
	Name   string
	KeyID  string
	Author string
}

// Verify checks a signed SPDX 3.0.1 BOM against trusted keys: DSSE signature,
// in-toto Statement v1, SPDX predicate type, single subject SHA-256, and an
// SPDX 3.0.1 JSON-LD root ai_AIPackage whose verifiedUsing SHA-256 equals the
// subject digest.
func Verify(envelope []byte, trusted attest.Keyring) (*Verified, error) {
	payload, keyID, err := dsse.Verify(envelope, trusted)
	if err != nil {
		return nil, verifyErr("%v", err)
	}
	var st Statement
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&st); err != nil {
		return nil, verifyErr("payload is not an in-toto statement: %v", err)
	}
	if dec.Decode(&struct{}{}) != io.EOF {
		return nil, verifyErr("trailing data after the statement")
	}
	if st.Type != attest.StatementType {
		return nil, verifyErr("statement type %q, want %q", st.Type, attest.StatementType)
	}
	if st.PredicateType != PredicateType {
		return nil, verifyErr("predicate type %q is not an SPDX 3.0.1 BOM (%s)", st.PredicateType, PredicateType)
	}
	if len(st.Subject) != 1 {
		return nil, verifyErr("statement has %d subjects, want 1", len(st.Subject))
	}
	sha := st.Subject[0].Digest["sha256"]
	if !hex64.MatchString(sha) {
		return nil, verifyErr("subject digest %q is not a SHA-256", sha)
	}
	var doc struct {
		Context string            `json:"@context"`
		Graph   []json.RawMessage `json:"@graph"`
	}
	if err := json.Unmarshal(st.Predicate, &doc); err != nil || doc.Context != ContextURL {
		return nil, verifyErr("predicate is not an SPDX 3.0.1 JSON-LD document")
	}
	var rootID string
	var creatorIDs []string
	agents := map[string]string{}
	pkgHashes := map[string][]hashObj{}
	for _, raw := range doc.Graph {
		var elem struct {
			Type          string    `json:"type"`
			SpdxID        string    `json:"spdxId"`
			Name          string    `json:"name"`
			RootElement   []string  `json:"rootElement"`
			CreatedBy     []string  `json:"createdBy"`
			VerifiedUsing []hashObj `json:"verifiedUsing"`
		}
		if err := json.Unmarshal(raw, &elem); err != nil {
			continue
		}
		switch elem.Type {
		case "SpdxDocument":
			if len(elem.RootElement) > 0 {
				rootID = elem.RootElement[0]
			}
		case "CreationInfo":
			creatorIDs = elem.CreatedBy
		case "Organization", "Person", "Agent":
			if elem.SpdxID != "" {
				agents[elem.SpdxID] = elem.Name
			}
		case "ai_AIPackage":
			if elem.SpdxID != "" {
				pkgHashes[elem.SpdxID] = elem.VerifiedUsing
			}
		}
	}
	if rootID == "" {
		return nil, verifyErr("the SPDX document names no rootElement")
	}
	hashes, ok := pkgHashes[rootID]
	if !ok {
		return nil, verifyErr("the SPDX document rootElement %q is not an ai_AIPackage", rootID)
	}
	found := false
	for _, h := range hashes {
		if h.Algorithm != "sha256" {
			continue
		}
		if h.HashValue != sha {
			return nil, verifyErr("the SPDX ai_AIPackage hash %s is not the subject digest %s", h.HashValue, sha)
		}
		found = true
	}
	if !found {
		return nil, verifyErr("the SPDX ai_AIPackage carries no sha256 verifiedUsing hash to bind the subject %s", sha)
	}

	var out bytes.Buffer
	if err := json.Indent(&out, st.Predicate, "", "  "); err != nil {
		return nil, verifyErr("predicate: %v", err)
	}
	out.WriteByte('\n')
	v := &Verified{BOM: out.Bytes(), SHA256: sha, Name: st.Subject[0].Name, KeyID: keyID}
	if len(creatorIDs) > 0 {
		v.Author = agents[creatorIDs[0]]
	}
	return v, nil
}

// ErrAuthor marks a signed SPDX BOM whose stated author disagrees with the
// trust list entry for its signing key.
var ErrAuthor = errors.New("SPDX BOM author does not match the trusted key")

// Issuer resolves who issued a verified SPDX BOM against the trust list.
func (v *Verified) Issuer(names attest.Names) (name string, confirmed bool, err error) {
	if trusted, ok := names[v.KeyID]; ok && trusted != "" {
		if v.Author != trusted {
			return "", false, fmt.Errorf("%w: it states %q, but key %s is %q in the trust list", ErrAuthor, v.Author, attest.ShortID(v.KeyID), trusted)
		}
		return trusted, true, nil
	}
	if v.Author == "" {
		return attest.IssuerLabel("", v.KeyID), false, nil
	}
	return v.Author, false, nil
}

// IsSignedBOM reports whether an envelope carries an SPDX 3.0.1 BOM statement
// without verifying its signature.
func IsSignedBOM(envelope []byte) bool {
	payload, _, _, err := dsse.Open(envelope)
	if err != nil {
		return false
	}
	var st struct {
		PredicateType string `json:"predicateType"`
	}
	return json.Unmarshal(payload, &st) == nil && st.PredicateType == PredicateType
}
