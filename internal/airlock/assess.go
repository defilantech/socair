package airlock

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/defilantech/socair/internal/acceptance"
	"github.com/defilantech/socair/internal/attest"
	"github.com/defilantech/socair/internal/leadreview"
	"github.com/defilantech/socair/internal/report"
)

// ErrAcceptanceExpired marks a conditional attestation whose acceptance or
// internal LEAD review has lapsed. Assess returns the Assessment with it, so a
// caller can still show what was accepted/reviewed and when it expired.
var ErrAcceptanceExpired = errors.New("acceptance expired")

// Assessment is an attestation that passed the gate's checks: a signature by
// a trusted key, the issuer the store names for it, and for a conditional
// attestation a current acceptance (for NOT_TESTED rows) and/or internal LEAD
// review (for LEAD rows) by trusted keys distinct from the operator's.
type Assessment struct {
	Verified        *attest.Verified
	SHA256          string
	State           string
	Issuer          string
	IssuerConfirmed bool
	// Acceptance, LeadReview, and Expires are set for authorized_with_conditions only.
	Acceptance *acceptance.Acceptance
	LeadReview *leadreview.Review
	Expires    time.Time
}

// Assess runs the promotion gate's checks on an envelope at a moment, without
// placing anything. Promote and the console both use it, so what the console
// shows as approved is exactly what the gate admits. A withheld or escalated
// attestation assesses; Admits says it does not cross.
func (s *Store) Assess(envelope []byte, at time.Time) (*Assessment, error) {
	var v *attest.Verified
	var issuer string
	var confirmed bool
	if attest.IsSigstoreBundle(envelope) {
		opts, ok, err := s.SigstoreTrust()
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, fmt.Errorf("attestation is a Sigstore bundle, but %s trusts no Sigstore identities; add one with `socair airlock trust add --identity --issuer <url> --subject <san> --trusted-root <trusted_root.json>`", s.Root)
		}
		v, err = attest.VerifySigstore(envelope, opts)
		if err != nil {
			return nil, err
		}
		issuer, confirmed, err = v.Issuer(nil)
		if err != nil {
			return nil, err
		}
	} else {
		ring, names, err := s.TrustedIssuers()
		if err != nil {
			return nil, err
		}
		v, err = attest.Verify(envelope, ring)
		if err != nil {
			return nil, err
		}
		issuer, confirmed, err = v.Issuer(names)
		if err != nil {
			return nil, err
		}
	}
	pa := v.Document.PromotionAuthorization
	a := &Assessment{Verified: v, SHA256: normalizeSHA(v.SHA256), State: pa.State, Issuer: issuer, IssuerConfirmed: confirmed}
	if a.State != report.StateAuthorizedWithConditions {
		return a, nil
	}
	hasNotTested := false
	hasLead := false
	for _, c := range v.Document.Checks {
		if c.Status == report.StatusNotTested {
			hasNotTested = true
		}
		if c.Status == report.StatusLead {
			hasLead = true
		}
	}
	if hasNotTested || len(pa.AcceptedSurfaces) > 0 {
		exp, err := time.Parse(time.RFC3339, pa.AcceptanceExpires)
		if err != nil {
			return nil, fmt.Errorf("acceptance expiry %q cannot be enforced", pa.AcceptanceExpires)
		}
		a.Expires = exp
		if !at.Before(exp) {
			return a, fmt.Errorf("%w: the acceptance by %s of %d untested surface(s) expired at %s; re-scan and re-accept",
				ErrAcceptanceExpired, pa.AcceptedBy, len(pa.AcceptedSurfaces), exp.UTC().Format(time.RFC3339))
		}
		// The acceptance must be the acceptor's own signature, from a key in
		// acceptor-keys, never the operator's.
		acceptors, err := s.AcceptorKeys()
		if err != nil {
			return nil, err
		}
		acc, err := attest.VerifyAcceptance(v, acceptors, at)
		if err != nil {
			return nil, fmt.Errorf("the conditional attestation's acceptance does not hold: %w", err)
		}
		a.Acceptance = acc
	}
	if hasLead || pa.HasLeadReview() {
		exp, err := time.Parse(time.RFC3339, pa.ReviewExpires)
		if err != nil {
			return nil, fmt.Errorf("LEAD review expiry %q cannot be enforced", pa.ReviewExpires)
		}
		if a.Expires.IsZero() || exp.Before(a.Expires) {
			a.Expires = exp
		}
		if !at.Before(exp) {
			return a, fmt.Errorf("%w: the internal LEAD review by %s of %d LEAD row(s) expired at %s; re-scan and re-review",
				ErrAcceptanceExpired, pa.ReviewedBy, len(pa.ReviewedLeads), exp.UTC().Format(time.RFC3339))
		}
		reviewers, err := s.ReviewerKeys()
		if err != nil {
			return nil, err
		}
		lr, err := attest.VerifyLeadReview(v, reviewers, at)
		if err != nil {
			return nil, fmt.Errorf("the conditional attestation's LEAD review does not hold: %w", err)
		}
		if a.Acceptance != nil && lr.KeyID == a.Acceptance.KeyID {
			return nil, errors.New("the LEAD review is signed by the same key as the acceptance; reviewer and acceptor keys must be distinct")
		}
		a.LeadReview = lr
	}
	return a, nil
}

// Admits returns why the attestation does not cross into the clean store, or
// nil when it does. The reason follows the rows: a FAIL or LEAD needs a
// person's review outside Socair, since no acceptance clears one; NOT_TESTED
// rows alone need a signed acceptance and a re-issued attestation.
func (a *Assessment) Admits() error {
	switch a.State {
	case report.StateAuthorized, report.StateAuthorizedWithConditions:
		return nil
	}
	var flagged, gaps []string
	for _, c := range a.Verified.Document.Checks {
		switch c.Status {
		case report.StatusFail, report.StatusLead:
			flagged = append(flagged, string(c.Status)+" on "+c.Name)
		case report.StatusNotTested:
			gaps = append(gaps, c.Name)
		}
	}
	switch {
	case len(flagged) > 0:
		return fmt.Errorf("attestation state %q withholds promotion: %s; no acceptance clears a FAIL or LEAD, and it needs a person's review outside Socair",
			a.State, strings.Join(flagged, "; "))
	case len(gaps) > 0:
		return fmt.Errorf("attestation state %q withholds promotion: these rows are NOT_TESTED and have no signed acceptance: %s. "+
			"An acceptor signs one (socair accept), then the operator re-issues the attestation with it (socair sign --acceptance)",
			a.State, report.RowNames(gaps))
	}
	return fmt.Errorf("attestation state %q withholds promotion", a.State)
}
