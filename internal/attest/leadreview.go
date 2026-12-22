package attest

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/defilantech/socair/internal/acceptance"
	"github.com/defilantech/socair/internal/leadreview"
	"github.com/defilantech/socair/internal/report"
)

// leadsAndGaps extracts a report's LEAD and NOT_TESTED rows; ok is false when
// any row FAILs, which neither an acceptance nor an internal review clears.
func leadsAndGaps(d report.Document) (leads, notTested []string, ok bool) {
	for _, c := range d.Checks {
		switch c.Status {
		case report.StatusFail:
			return nil, nil, false
		case report.StatusLead:
			leads = append(leads, c.Name)
		case report.StatusNotTested:
			notTested = append(notTested, c.Name)
		}
	}
	return leads, notTested, true
}

// ReviewLeads signs an internal LEAD review of a withheld report carrying LEAD
// rows (and no FAIL rows). The reviewer's key must not be the key that signed
// the report, so no operator reviews their own scan.
func ReviewLeads(reviewed *Verified, k *PrivateKey, by string, expires time.Time, statement string, files []leadreview.ReviewedFile, now time.Time) ([]byte, error) {
	d := reviewed.Document
	if d.PromotionAuthorization.State != report.StateWithheld {
		return nil, fmt.Errorf("the report is %s; only a withheld report is reviewed", d.PromotionAuthorization.State)
	}
	leads, _, ok := leadsAndGaps(d)
	if !ok {
		return nil, errors.New("the report has a FAIL row, which no internal review clears; fix the artifact or the rule")
	}
	if len(leads) == 0 {
		return nil, errors.New("the report has no LEAD rows to review")
	}
	if k.ID == reviewed.KeyID {
		return nil, errors.New("the reviewer key is the key that signed the report; the operator does not review their own scan")
	}
	if strings.TrimSpace(by) == "" {
		return nil, errors.New("name the reviewer (--by)")
	}
	if strings.TrimSpace(statement) == "" {
		return nil, errors.New("provide a review statement (--statement)")
	}
	if !expires.After(now) {
		return nil, errors.New("the expiry is not in the future")
	}
	if due := d.Header.RescanDue; due != "" {
		if t, err := time.Parse(time.RFC3339, due); err == nil && expires.After(t) {
			return nil, fmt.Errorf("the review would outlast the report's re-scan date %s", due)
		}
	}
	// Verify every named reviewed file matches the report's artifact file list when present.
	if len(files) > 0 && len(d.Artifact.Files) > 0 {
		byPath := make(map[string]string, len(d.Artifact.Files))
		for _, f := range d.Artifact.Files {
			byPath[f.Path] = strings.ToLower(f.SHA256)
		}
		for _, rf := range files {
			want, ok := byPath[rf.Path]
			if !ok {
				return nil, fmt.Errorf("reviewed file %q is not in the attested artifact", rf.Path)
			}
			if !strings.EqualFold(rf.SHA256, want) {
				return nil, fmt.Errorf("reviewed file %q sha256 %s does not match attested %s", rf.Path, rf.SHA256, want)
			}
		}
	}
	return leadreview.Sign(leadreview.Predicate{
		ReviewedDocumentHash: d.Verification.DocumentHash,
		ReviewedDocumentID:   d.Header.DocumentID,
		ReviewedLeads:        leads,
		ReviewedFiles:        files,
		ReviewedBy:           strings.TrimSpace(by),
		ReviewedAt:           now.UTC().Format(time.RFC3339),
		Expires:              expires.UTC().Format(time.RFC3339),
		Statement:            strings.TrimSpace(statement),
	}, d.Artifact.FileName, d.Artifact.SHA256, k.key, k.ID)
}

// ConditionalWith re-issues a reviewed, withheld report as
// authorized_with_conditions carrying a signed acceptance (for NOT_TESTED
// rows), a signed internal LEAD review (for LEAD rows), or both. The result
// is unsigned; Sign it with the operator's key.
func ConditionalWith(reviewed *Verified, rawAcceptance []byte, acceptors Keyring, rawReview []byte, reviewers Keyring, now time.Time) (report.Document, error) {
	d := reviewed.Document
	if d.PromotionAuthorization.State != report.StateWithheld {
		return report.Document{}, fmt.Errorf("the report is %s; only a withheld report is re-issued with conditions", d.PromotionAuthorization.State)
	}
	leads, surfaces, ok := leadsAndGaps(d)
	if !ok {
		return report.Document{}, errors.New("the report has a FAIL row; neither an acceptance nor an internal review clears a FAIL")
	}
	if len(surfaces) == 0 && len(leads) == 0 {
		return report.Document{}, errors.New("the report has no NOT_TESTED or LEAD rows to clear")
	}

	pa := &d.PromotionAuthorization
	var condParts []string
	var accKeyID string

	if len(surfaces) > 0 {
		if len(rawAcceptance) == 0 {
			return report.Document{}, fmt.Errorf("the report has NOT_TESTED rows (%s) and needs a signed acceptance", report.RowNames(surfaces))
		}
		a, err := acceptance.Verify(rawAcceptance, acceptors)
		if err != nil {
			return report.Document{}, err
		}
		if a.KeyID == reviewed.KeyID {
			return report.Document{}, errors.New("the acceptance is signed by the key that signed the report; the operator does not accept their own gaps")
		}
		if err := a.Current(now); err != nil {
			return report.Document{}, err
		}
		switch {
		case a.ArtifactSHA256 != strings.ToLower(d.Artifact.SHA256):
			return report.Document{}, fmt.Errorf("the acceptance is for artifact %s, not %s", a.ArtifactSHA256, d.Artifact.SHA256)
		case a.ReviewedDocumentHash != d.Verification.DocumentHash:
			return report.Document{}, errors.New("the acceptance was signed over another report than this one")
		case !acceptance.SameSurfaces(a.AcceptedSurfaces, surfaces):
			return report.Document{}, fmt.Errorf("the acceptance accepts %v, but the report's NOT_TESTED rows are %v", a.AcceptedSurfaces, surfaces)
		}
		accKeyID = a.KeyID
		pa.AcceptedSurfaces = surfaces
		pa.AcceptedBy = a.AcceptedBy
		pa.AcceptedAt = a.AcceptedAt
		pa.AcceptanceExpires = a.Expires
		pa.Acceptance = base64.StdEncoding.EncodeToString(rawAcceptance)
		pa.ReviewedDocumentHash = a.ReviewedDocumentHash
		condParts = append(condParts, report.RowsAre(surfaces)+
			" NOT_TESTED and were accepted by "+a.AcceptedBy+" (signed acceptance, acceptor key "+ShortID(a.KeyID)+") until "+a.Expires)
	}

	if len(leads) > 0 {
		if len(rawReview) == 0 {
			return report.Document{}, fmt.Errorf("the report has LEAD rows (%s) and needs a signed internal review", report.RowNames(leads))
		}
		lr, err := leadreview.Verify(rawReview, reviewers)
		if err != nil {
			return report.Document{}, err
		}
		if lr.KeyID == reviewed.KeyID {
			return report.Document{}, errors.New("the LEAD review is signed by the key that signed the report; the operator does not review their own scan")
		}
		if accKeyID != "" && lr.KeyID == accKeyID {
			return report.Document{}, errors.New("the LEAD review is signed by the same key as the acceptance; reviewer and acceptor keys must be distinct")
		}
		if err := lr.Current(now); err != nil {
			return report.Document{}, err
		}
		switch {
		case lr.ArtifactSHA256 != strings.ToLower(d.Artifact.SHA256):
			return report.Document{}, fmt.Errorf("the LEAD review is for artifact %s, not %s", lr.ArtifactSHA256, d.Artifact.SHA256)
		case lr.ReviewedDocumentHash != d.Verification.DocumentHash:
			return report.Document{}, errors.New("the LEAD review was signed over another report than this one")
		case !leadreview.SameRows(lr.ReviewedLeads, leads):
			return report.Document{}, fmt.Errorf("the LEAD review clears %v, but the report's LEAD rows are %v", lr.ReviewedLeads, leads)
		}
		pa.ReviewedLeads = leads
		pa.ReviewedBy = lr.ReviewedBy
		pa.ReviewedAt = lr.ReviewedAt
		pa.ReviewExpires = lr.Expires
		pa.LeadReview = base64.StdEncoding.EncodeToString(rawReview)
		pa.LeadReviewDocumentHash = lr.ReviewedDocumentHash
		pa.ReviewedFiles = lr.ReviewedFiles
		condParts = append(condParts, report.RowsAre(leads)+
			" LEAD and were cleared by internal review by "+lr.ReviewedBy+" (reviewer key "+ShortID(lr.KeyID)+") until "+lr.Expires)
	}

	pa.State = report.StateAuthorizedWithConditions
	pa.Authorized = true
	pa.Conditions = "Authorized with conditions: " + strings.Join(condParts, "; ") + "."
	d.Verification.DocumentHash, d.Header.DocumentHash = "", ""
	d.Verification.SignerKeyID, d.Header.SignerKeyID = "", ""
	return d, nil
}

// VerifyLeadReview checks the signed internal LEAD review a verified,
// conditional report carries, against the reviewer keys, at now.
func VerifyLeadReview(v *Verified, reviewers Keyring, now time.Time) (*leadreview.Review, error) {
	pa := v.Document.PromotionAuthorization
	if pa.State != report.StateAuthorizedWithConditions {
		return nil, nil
	}
	var leadRows []string
	for _, c := range v.Document.Checks {
		if c.Status == report.StatusLead {
			leadRows = append(leadRows, c.Name)
		}
	}
	if len(leadRows) == 0 && !pa.HasLeadReview() {
		return nil, nil
	}
	if !pa.HasLeadReview() {
		return nil, errors.New("the report has LEAD rows without a signed internal review")
	}
	raw, err := base64.StdEncoding.DecodeString(pa.LeadReview)
	if err != nil {
		return nil, errors.New("the embedded lead_review is not base64")
	}
	lr, err := leadreview.Verify(raw, reviewers)
	if err != nil {
		return nil, err
	}
	if lr.KeyID == v.KeyID {
		return nil, errors.New("the LEAD review is signed by the key that signed the attestation; the operator does not review their own scan")
	}
	if !leadreview.SameRows(lr.ReviewedLeads, leadRows) {
		return nil, fmt.Errorf("the LEAD review clears %v, but the report's LEAD rows are %v", lr.ReviewedLeads, leadRows)
	}
	if err := lr.Current(now); err != nil {
		return nil, err
	}
	return lr, nil
}
