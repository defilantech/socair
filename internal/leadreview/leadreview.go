// Package leadreview is the signed internal LEAD review record: a named
// reviewer's signature clearing the LEAD rows of one reviewed report, until a
// set time, with a statement and the reviewed file hashes.
//
// The flow mirrors internal/acceptance: review, sign, re-issue. A scan with
// LEAD rows (for example, Remote code on a repository whose config.json names
// auto_map) is signed as withheld. A reviewer with a distinct key (in
// <store>/reviewer-keys/, disjoint from operator and acceptor keys) inspects
// the flagged files and signs a LEAD review bound to that exact artifact hash,
// reviewed document hash, exact LEAD rows, reviewed file hashes, statement,
// and expiry. The operator re-issues the report as authorized_with_conditions
// carrying the review, never as PASS or plain authorized.
//
// A LEAD review never clears a FAIL row.
package leadreview

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/defilantech/socair/internal/dsse"
)

const (
	// PredicateType names a Socair internal LEAD review.
	PredicateType = "https://socair.ai/lead-review/v1"
	statementType = "https://in-toto.io/Statement/v1"
)

// ErrVerify marks a LEAD review that does not verify.
var ErrVerify = errors.New("LEAD review does not verify")

// ReviewedFile names one artifact file and its SHA-256 that the reviewer read.
type ReviewedFile struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

// Predicate is what the reviewer signs.
type Predicate struct {
	// ReviewedDocumentHash is the document hash of the withheld report the
	// reviewer inspected (its verification.document_hash).
	ReviewedDocumentHash string `json:"reviewed_document_hash"`
	ReviewedDocumentID   string `json:"reviewed_document_id"`
	// ReviewedLeads are the report's LEAD rows, all of them.
	ReviewedLeads []string `json:"reviewed_leads"`
	// ReviewedFiles records the specific artifact files and SHA-256 digests
	// the reviewer inspected (for example, each .py file a Remote code LEAD
	// named).
	ReviewedFiles []ReviewedFile `json:"reviewed_files,omitempty"`
	// ReviewedBy names the reviewer; the key is the proof.
	ReviewedBy string `json:"reviewed_by"`
	ReviewedAt string `json:"reviewed_at"`
	Expires    string `json:"expires"`
	// Statement is the reviewer's written justification for clearing the LEADs.
	Statement string `json:"statement"`
}

type subject struct {
	Name   string            `json:"name"`
	Digest map[string]string `json:"digest"`
}

type statement struct {
	Type          string    `json:"_type"`
	Subject       []subject `json:"subject"`
	PredicateType string    `json:"predicateType"`
	Predicate     Predicate `json:"predicate"`
}

// Review is a parsed LEAD review.
type Review struct {
	Predicate
	ArtifactName   string
	ArtifactSHA256 string
	// KeyID is the reviewer's key id: the SHA-256 of its PKIX DER encoding.
	// From Parse it is the claimed id; from Verify, the key that verified.
	KeyID string
}

// KeyID is a public key's id: the hex SHA-256 of its PKIX DER encoding.
func KeyID(pub ed25519.PublicKey) (string, error) { return dsse.KeyID(pub) }

// Sign signs a LEAD review of p for the artifact (name, sha256) with the
// reviewer's key.
func Sign(p Predicate, artifactName, artifactSHA256 string, key ed25519.PrivateKey, keyID string) ([]byte, error) {
	return SignWith(p, artifactName, artifactSHA256, keyID, func(msg []byte) []byte { return ed25519.Sign(key, msg) })
}

// SignWith signs a LEAD review using an arbitrary signing callback (for
// example, attest.PrivateKey.Sign).
func SignWith(p Predicate, artifactName, artifactSHA256, keyID string, sign func([]byte) []byte) ([]byte, error) {
	r := &Review{Predicate: p, ArtifactName: artifactName, ArtifactSHA256: strings.ToLower(artifactSHA256)}
	if err := r.wellFormed(); err != nil {
		return nil, err
	}
	leads := append([]string{}, p.ReviewedLeads...)
	sort.Strings(leads)
	p.ReviewedLeads = leads
	if len(p.ReviewedFiles) > 0 {
		files := append([]ReviewedFile{}, p.ReviewedFiles...)
		for i := range files {
			files[i].SHA256 = strings.ToLower(files[i].SHA256)
		}
		sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
		p.ReviewedFiles = files
	}
	payload, err := json.Marshal(statement{
		Type:          statementType,
		Subject:       []subject{{Name: artifactName, Digest: map[string]string{"sha256": strings.ToLower(artifactSHA256)}}},
		PredicateType: PredicateType,
		Predicate:     p,
	})
	if err != nil {
		return nil, err
	}
	return dsse.Sign(payload, keyID, sign)
}

func verifyErr(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrVerify, fmt.Sprintf(format, args...))
}

func decode(raw []byte) (*Review, []byte, []byte, error) {
	payload, sig, keyID, err := dsse.Open(raw)
	if err != nil {
		return nil, nil, nil, verifyErr("%v", err)
	}
	var st statement
	sdec := json.NewDecoder(bytes.NewReader(payload))
	sdec.DisallowUnknownFields()
	if err := sdec.Decode(&st); err != nil {
		return nil, nil, nil, verifyErr("payload is not a LEAD review statement: %v", err)
	}
	if st.Type != statementType || st.PredicateType != PredicateType {
		return nil, nil, nil, verifyErr("predicate type %q is not %s", st.PredicateType, PredicateType)
	}
	if len(st.Subject) != 1 {
		return nil, nil, nil, verifyErr("want one subject, got %d", len(st.Subject))
	}
	r := &Review{
		Predicate:      st.Predicate,
		ArtifactName:   st.Subject[0].Name,
		ArtifactSHA256: strings.ToLower(st.Subject[0].Digest["sha256"]),
		KeyID:          keyID,
	}
	if err := r.wellFormed(); err != nil {
		return nil, nil, nil, verifyErr("%v", err)
	}
	return r, payload, sig, nil
}

// Parse reads a LEAD review without checking its signature, for report
// consistency checks that hold no keys.
func Parse(raw []byte) (*Review, error) {
	r, _, _, err := decode(raw)
	return r, err
}

// Verify checks a LEAD review's signature against the reviewer keys, by key
// id. It does not check expiry; see Current.
func Verify(raw []byte, reviewers map[string]ed25519.PublicKey) (*Review, error) {
	r, payload, sig, err := decode(raw)
	if err != nil {
		return nil, err
	}
	pub, ok := reviewers[r.KeyID]
	if !ok {
		return nil, verifyErr("signed by key %s, which is not a trusted reviewer key", short(r.KeyID))
	}
	if !ed25519.Verify(pub, dsse.PAE(payload), sig) {
		return nil, verifyErr("the signature does not verify against reviewer key %s", short(r.KeyID))
	}
	return r, nil
}

// Current reports a LEAD review that has expired at now as an error.
func (r *Review) Current(now time.Time) error {
	exp, _ := time.Parse(time.RFC3339, r.Expires)
	if !now.Before(exp) {
		return fmt.Errorf("the LEAD review by %s expired at %s", r.ReviewedBy, exp.UTC().Format(time.RFC3339))
	}
	return nil
}

func (r *Review) wellFormed() error {
	switch {
	case len(r.ArtifactSHA256) != 64 || !isHex(r.ArtifactSHA256):
		return errors.New("the LEAD review names no artifact sha256")
	case len(r.ReviewedDocumentHash) != 64 || !isHex(r.ReviewedDocumentHash):
		return errors.New("the LEAD review names no reviewed document hash")
	case strings.TrimSpace(r.ReviewedBy) == "":
		return errors.New("the LEAD review names no reviewer")
	case strings.TrimSpace(r.Statement) == "":
		return errors.New("the LEAD review carries no review statement")
	case len(r.ReviewedLeads) == 0:
		return errors.New("the LEAD review clears no LEAD rows")
	}
	for _, f := range r.ReviewedFiles {
		if strings.TrimSpace(f.Path) == "" || len(f.SHA256) != 64 || !isHex(f.SHA256) {
			return fmt.Errorf("invalid reviewed file entry %+v", f)
		}
	}
	at, err := time.Parse(time.RFC3339, r.ReviewedAt)
	if err != nil {
		return fmt.Errorf("reviewed_at %q is not RFC 3339", r.ReviewedAt)
	}
	exp, err := time.Parse(time.RFC3339, r.Expires)
	if err != nil {
		return fmt.Errorf("expires %q is not RFC 3339", r.Expires)
	}
	if !exp.After(at) {
		return errors.New("the LEAD review expires before it was made")
	}
	return nil
}

// SameRows reports whether two row name lists hold the exact same names.
func SameRows(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	x, y := append([]string{}, a...), append([]string{}, b...)
	sort.Strings(x)
	sort.Strings(y)
	for i := range x {
		if x[i] != y[i] {
			return false
		}
	}
	return true
}

func isHex(s string) bool {
	_, err := hex.DecodeString(s)
	return err == nil
}

func short(id string) string {
	if len(id) > 16 {
		return id[:16]
	}
	return id
}
