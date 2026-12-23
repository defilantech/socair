package leadreview

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestSignParseAndVerifyLeadReview(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id, err := KeyID(pub)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	pred := Predicate{
		ReviewedDocumentHash: strings.Repeat("a", 64),
		ReviewedDocumentID:   "SOCAIR-20261222-test",
		ReviewedLeads:        []string{"Remote code"},
		ReviewedFiles:        []ReviewedFile{{Path: "modeling_custom.py", SHA256: strings.Repeat("b", 64)}},
		ReviewedBy:           "Alice Security",
		ReviewedAt:           now.Format(time.RFC3339),
		Expires:              now.Add(30 * 24 * time.Hour).Format(time.RFC3339),
		Statement:            "Inspected modeling_custom.py; pure PyTorch attention module with no I/O.",
	}
	raw, err := Sign(pred, "model-dir", strings.Repeat("c", 64), priv, id)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	got, err := Verify(raw, map[string]ed25519.PublicKey{id: pub})
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if got.ReviewedBy != "Alice Security" || !SameRows(got.ReviewedLeads, []string{"Remote code"}) || len(got.ReviewedFiles) != 1 {
		t.Fatalf("unexpected review: %+v", got)
	}
	if err := got.Current(now.Add(time.Hour)); err != nil {
		t.Fatalf("expected current review: %v", err)
	}
	if err := got.Current(now.Add(31 * 24 * time.Hour)); err == nil {
		t.Fatal("expired review must fail Current")
	}

	// Untrusted key must fail Verify.
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	otherID, _ := KeyID(otherPub)
	if _, err := Verify(raw, map[string]ed25519.PublicKey{otherID: otherPub}); !errors.Is(err, ErrVerify) {
		t.Fatalf("untrusted key: err = %v, want ErrVerify", err)
	}
}
