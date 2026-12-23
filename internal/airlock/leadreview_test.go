package airlock

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/defilantech/socair/internal/attest"
	"github.com/defilantech/socair/internal/leadreview"
	"github.com/defilantech/socair/internal/report"
)

func genKeyPair(t *testing.T, dir, name string) (*attest.PrivateKey, string) {
	t.Helper()
	prefix := filepath.Join(dir, name)
	if _, err := attest.GenerateNamedKey(prefix, name); err != nil {
		t.Fatal(err)
	}
	k, err := attest.LoadPrivateKey(prefix + ".key")
	if err != nil {
		t.Fatal(err)
	}
	return k, prefix + ".pub"
}

func withholdForLeads(d *report.Document, leadIndices ...int) {
	var leadNames []string
	for _, i := range leadIndices {
		d.Checks[i].Status = report.StatusLead
		d.Checks[i].Evidence = "auto_map -> modeling_custom.py"
		leadNames = append(leadNames, d.Checks[i].Name)
	}
	d.Findings.Leads = leadNames
	d.BoundedStatement = report.BoundedStatementOf(d)
	d.PromotionAuthorization = report.PromotionAuthorization{
		State:      report.StateWithheld,
		Level:      "Tier 1 only",
		Conditions: "Withheld: " + report.RowsAre(leadNames) + " LEAD.",
	}
}

// TestInternalLeadReviewPromotionAndFalsification covers #158:
//   - A LEAD row cleared by a signed review from a trusted reviewer key promotes
//     as OutcomeConditional ("cleared by internal review", never PASS).
//   - Key separation is enforced across trusted-keys, acceptor-keys, and
//     reviewer-keys.
//   - Falsification: omitting one LEAD row, signing the review with the operator
//     key, or using an untrusted key is refused and logged by the airlock.
func TestInternalLeadReviewPromotionAndFalsification(t *testing.T) {
	artifact, d := authorizedArtifact(t)
	withholdForLeads(d, 0)

	s := trustedStore(t)
	keyDir := t.TempDir()
	_, accPub := genKeyPair(t, keyDir, "acceptor")
	revKey, revPub := genKeyPair(t, keyDir, "reviewer")
	rogueKey, _ := genKeyPair(t, keyDir, "rogue")

	if _, err := s.TrustAcceptor(accPub); err != nil {
		t.Fatal(err)
	}
	if _, err := s.TrustReviewer(revPub); err != nil {
		t.Fatal(err)
	}

	// Disjointness: operator and acceptor keys cannot be added as reviewer keys,
	// and reviewer keys cannot be added as operator or acceptor keys.
	opPubPath := filepath.Join(s.TrustPath(), testKeyID(t)+".pub")
	if _, err := s.TrustReviewer(opPubPath); err == nil {
		t.Fatal("operator key must be refused as reviewer key")
	}
	if _, err := s.TrustReviewer(accPub); err == nil {
		t.Fatal("acceptor key must be refused as reviewer key")
	}
	if _, err := s.Trust(revPub); err == nil {
		t.Fatal("reviewer key must be refused as operator key")
	}
	if _, err := s.TrustAcceptor(revPub); err == nil {
		t.Fatal("reviewer key must be refused as acceptor key")
	}

	opRing := attest.Keyring{testKeyID(t): testKey.Public().(ed25519.PublicKey)}
	revRing, err := s.ReviewerKeys()
	if err != nil {
		t.Fatal(err)
	}

	withheldEnv := envelopeFor(t, d)
	v, err := attest.Verify(withheldEnv, opRing)
	if err != nil {
		t.Fatalf("verify withheld report: %v", err)
	}
	ts := time.Now().UTC()
	exp := ts.Add(24 * time.Hour)

	// 1. Happy path: LEAD cleared by trusted reviewer promotes conditionally.
	rawRev, err := attest.ReviewLeads(v, revKey, "Alice Reviewer", exp, "Reviewed modeling_custom.py: pure PyTorch layer", nil, ts)
	if err != nil {
		t.Fatalf("ReviewLeads: %v", err)
	}
	condDoc, err := attest.ConditionalWith(v, nil, nil, rawRev, revRing, ts)
	if err != nil {
		t.Fatalf("ConditionalWith: %v", err)
	}
	condPath := writeReport(t, &condDoc)
	ev, err := Promote(s, artifact, condPath)
	if err != nil {
		t.Fatalf("Promote: %v", err)
	}
	if ev.Outcome != OutcomeConditional || !strings.Contains(ev.Detail, "cleared by internal review by Alice Reviewer") {
		t.Fatalf("Promote outcome=%q detail=%q, want conditional cleared by internal review", ev.Outcome, ev.Detail)
	}

	// 2. Falsification: self-review signed by the operator key is refused by Promote.
	forgedSelfRev, err := leadreview.SignWith(leadreview.Predicate{
		ReviewedDocumentHash: v.Document.Verification.DocumentHash,
		ReviewedDocumentID:   v.Document.Header.DocumentID,
		ReviewedLeads:        []string{d.Checks[0].Name},
		ReviewedBy:           "Operator Self",
		ReviewedAt:           ts.Format(time.RFC3339),
		Expires:              exp.Format(time.RFC3339),
		Statement:            "forged self-review",
	}, d.Artifact.FileName, d.Artifact.SHA256, testKeyID(t), func(msg []byte) []byte {
		return ed25519.Sign(testKey, msg)
	})
	if err != nil {
		t.Fatal(err)
	}
	forgedDoc := condDoc
	forgedDoc.PromotionAuthorization.ReviewedBy = "Operator Self"
	forgedDoc.PromotionAuthorization.LeadReview = base64.StdEncoding.EncodeToString(forgedSelfRev)
	forgedPath := writeReport(t, &forgedDoc)
	if ev, err := Promote(s, artifact, forgedPath); !errors.Is(err, ErrRefused) || ev.Outcome != OutcomeRefused {
		t.Fatalf("airlock must refuse operator self-review: ev=%+v err=%v", ev, err)
	}

	// 3. Falsification: review omitting one of two LEAD rows is refused.
	_, d2 := authorizedArtifact(t)
	withholdForLeads(d2, 0, 1)
	v2, err := attest.Verify(envelopeFor(t, d2), opRing)
	if err != nil {
		t.Fatal(err)
	}
	partialRev, err := leadreview.SignWith(leadreview.Predicate{
		ReviewedDocumentHash: v2.Document.Verification.DocumentHash,
		ReviewedDocumentID:   v2.Document.Header.DocumentID,
		ReviewedLeads:        []string{d2.Checks[0].Name}, // omits d2.Checks[1]!
		ReviewedBy:           "Alice Reviewer",
		ReviewedAt:           ts.Format(time.RFC3339),
		Expires:              exp.Format(time.RFC3339),
		Statement:            "only checked first LEAD",
	}, d2.Artifact.FileName, d2.Artifact.SHA256, revKey.ID, revKey.Sign)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := attest.ConditionalWith(v2, nil, nil, partialRev, revRing, ts); err == nil {
		t.Fatal("ConditionalWith must refuse a review that omits one LEAD row")
	}
	// Even if hand-forged into an envelope, Promote must refuse it.
	forgedPartial := *d2
	forgedPartial.PromotionAuthorization = report.PromotionAuthorization{
		Authorized:             true,
		State:                  report.StateAuthorizedWithConditions,
		Level:                  "Tier 1 only",
		ReviewedLeads:          []string{d2.Checks[0].Name},
		ReviewedBy:             "Alice Reviewer",
		ReviewedAt:             ts.Format(time.RFC3339),
		ReviewExpires:          exp.Format(time.RFC3339),
		LeadReview:             base64.StdEncoding.EncodeToString(partialRev),
		LeadReviewDocumentHash: v2.Document.Verification.DocumentHash,
	}
	partialEnvPath := filepath.Join(t.TempDir(), "partial.dsse.json")
	if err := os.WriteFile(partialEnvPath, envelopeFor(t, &forgedPartial), 0o644); err != nil {
		t.Fatal(err)
	}
	if ev, err := Promote(s, artifact, partialEnvPath); !errors.Is(err, ErrRefused) || ev.Outcome != OutcomeRefused {
		t.Fatalf("airlock must refuse a review omitting one LEAD row: ev=%+v err=%v", ev, err)
	}

	// 4. Untrusted rogue reviewer key is refused.
	rogueRev, err := attest.ReviewLeads(v, rogueKey, "Rogue", exp, "rogue", nil, ts)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := attest.ConditionalWith(v, nil, nil, rogueRev, revRing, ts); err == nil {
		t.Fatal("ConditionalWith must refuse an untrusted reviewer key")
	}
}
