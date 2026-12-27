package ociattest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/defilantech/socair/internal/acceptance"
	"github.com/defilantech/socair/internal/attest"
	"github.com/defilantech/socair/internal/leadreview"
	"github.com/defilantech/socair/internal/registry"
	"github.com/defilantech/socair/internal/report"
)

// VerifyOptions are the keys verify checks against.
type VerifyOptions struct {
	// Trusted verify Ed25519 bindings and attestations; Names are the
	// issuer names the trust list gives them.
	Trusted attest.Keyring
	Names   attest.Names
	// Sigstore, when set, verifies keyless Sigstore v0.3 bundles for
	// bindings and/or attestations.
	Sigstore *attest.SigstoreVerifyOptions
	// Acceptors, when set, verify a conditional attestation's signed
	// acceptance. Without them it is reported unchecked.
	Acceptors attest.Keyring
	// Reviewers, when set, verify a conditional attestation's signed
	// internal LEAD review. Without them it is reported unchecked.
	Reviewers attest.Keyring
	Now       func() time.Time
	// Map bounds the mapping of an image's tar layers. Its ModelRoot is
	// not used: a model-root binding names the root it covers, and that
	// claim is what is checked.
	Map MapOptions
}

// Found is one Socair referrer of the artifact and what verifying it showed.
// Err is nil only when every check held.
type Found struct {
	Referrer registry.Descriptor
	Err      error

	Binding         *VerifiedBinding
	Attestation     *attest.Verified
	Issuer          string
	IssuerConfirmed bool
	Match           *Match
	// Acceptance is the verified acceptance of a conditional attestation,
	// nil when there is none or no acceptor keys were given.
	Acceptance *acceptance.Acceptance
	// LeadReview is the verified internal LEAD review of a conditional
	// attestation, nil when there is none or no reviewer keys were given.
	LeadReview *leadreview.Review
	// Bundle is the Sigstore bundle referrer that carries this binding's
	// signed statement, the copy cosign-based verifiers read; nil when none
	// was found. It is reported, not required.
	Bundle *registry.Descriptor

	bindingEnv []byte
}

// Result is everything verify found for one artifact.
type Result struct {
	Ref      registry.Reference
	Artifact registry.Descriptor
	// Via is how the referrers were listed.
	Via   string
	Found []Found
	// Unchecked counts Socair referrers past MaxReferrers, listed but not
	// checked.
	Unchecked int
}

// MaxReferrers bounds how many Socair referrers of one artifact verify
// checks: anyone who can push can add referrers, and each costs fetches.
// Past the bound, the rest are counted, not checked, so a flood can make
// verify fail but never pass.
const MaxReferrers = 64

// Verified returns the referrers that verified.
func (r *Result) Verified() []Found {
	var out []Found
	for _, f := range r.Found {
		if f.Err == nil {
			out = append(out, f)
		}
	}
	return out
}

// ErrNoAttestation marks an artifact with no Socair referrer that verifies.
var ErrNoAttestation = errors.New("no Socair attestation on this artifact verifies")

// Verify finds the Socair referrers of the artifact ref names and checks
// each: both envelopes verify against trusted keys; the referrer's subject
// and the binding's subject are this artifact's manifest digest; the binding
// names this attestation's hash and subject; and the manifest's layers,
// matched again here, carry exactly the attested bytes. The error is
// ErrNoAttestation when none verifies; Result says why for each.
func Verify(ctx context.Context, c *registry.Client, ref registry.Reference, o VerifyOptions) (*Result, error) {
	repo := c.Repo(ref)
	f, err := repo.Manifest(ctx, ref.Ref())
	if err != nil {
		return nil, err
	}
	var m registry.Manifest
	if err := json.Unmarshal(f.Bytes, &m); err != nil {
		return nil, fmt.Errorf("manifest %s: %w", f.Descriptor.Digest, err)
	}
	list, via, err := repo.Referrers(ctx, f.Descriptor.Digest, ArtifactType)
	if err != nil {
		return nil, err
	}
	res := &Result{Ref: ref.WithDigest(f.Descriptor.Digest), Artifact: f.Descriptor, Via: via}
	if len(list) > MaxReferrers {
		res.Unchecked = len(list) - MaxReferrers
		list = list[:MaxReferrers]
	}
	// Mapping an image's layers reads every layer, so a result is kept for
	// each attested subject and model root the referrers name.
	type mapped struct {
		m   *Match
		err error
	}
	cache := map[string]mapped{}
	match := func(a report.ArtifactIdentity, sub, root string) (*Match, error) {
		key := sub + "\x00" + root
		if r, ok := cache[key]; ok {
			return r.m, r.err
		}
		mo := o.Map
		mo.ModelRoot = root
		mm, err := matchArtifact(ctx, repo, f.Descriptor.MediaType, m, a, mo)
		cache[key] = mapped{mm, err}
		return mm, err
	}
	for _, d := range list {
		found := Found{Referrer: d}
		found.Err = checkReferrer(ctx, repo, f, &found, o, match)
		if found.Err == nil {
			found.Bundle, _ = findBundle(ctx, repo, f.Descriptor.Digest, found.bindingEnv)
		}
		res.Found = append(res.Found, found)
	}
	if len(res.Verified()) == 0 {
		if len(res.Found) == 0 {
			return res, fmt.Errorf("%w: it has no Socair referrer (listed via %s)", ErrNoAttestation, via)
		}
		return res, ErrNoAttestation
	}
	return res, nil
}

// checkReferrer runs every check on one referrer, filling found as it goes.
func checkReferrer(ctx context.Context, repo *registry.Repo, art *registry.Fetched, found *Found, o VerifyOptions,
	match func(a report.ArtifactIdentity, subject, root string) (*Match, error)) error {
	rf, err := repo.Manifest(ctx, found.Referrer.Digest)
	if err != nil {
		return err
	}
	var rm registry.Manifest
	if err := json.Unmarshal(rf.Bytes, &rm); err != nil {
		return fmt.Errorf("referrer manifest: %w", err)
	}
	if rm.ArtifactType != ArtifactType {
		return fmt.Errorf("referrer artifactType %q, want %q", rm.ArtifactType, ArtifactType)
	}
	// The registry listed it for this artifact; its own subject must say so.
	if rm.Subject == nil || rm.Subject.Digest != art.Descriptor.Digest {
		got := "none"
		if rm.Subject != nil {
			got = rm.Subject.Digest
		}
		return fmt.Errorf("the referrer's subject is %s, not this artifact %s", got, art.Descriptor.Digest)
	}
	var bindingRaw, attRaw []byte
	for _, l := range rm.Layers {
		if l.MediaType != EnvelopeMediaType && l.MediaType != BundleMediaType {
			return fmt.Errorf("referrer layer %s has media type %q, want %q or %q", l.Digest, l.MediaType, EnvelopeMediaType, BundleMediaType)
		}
		raw, err := repo.Blob(ctx, l.Digest, registry.MaxBlob)
		if err != nil {
			return err
		}
		switch PredicateTypeOf(raw) {
		case BindingPredicateType:
			if bindingRaw != nil {
				return errors.New("the referrer holds two bindings")
			}
			bindingRaw = raw
		case attest.PredicateType:
			if attRaw != nil {
				return errors.New("the referrer holds two attestations")
			}
			attRaw = raw
		default:
			return fmt.Errorf("referrer layer %s is not a Socair binding or attestation", l.Digest)
		}
	}
	if bindingRaw == nil || attRaw == nil {
		return errors.New("the referrer lacks its binding or its attestation")
	}

	var b *VerifiedBinding
	if attest.IsSigstoreBundle(bindingRaw) {
		if o.Sigstore == nil {
			return fmt.Errorf("%w: binding is a Sigstore bundle; pass --sigstore-root and trusted Sigstore identities (or --store)", ErrBinding)
		}
		b, err = VerifyBindingSigstore(bindingRaw, *o.Sigstore)
	} else {
		b, err = VerifyBinding(bindingRaw, o.Trusted)
	}
	if err != nil {
		return err
	}
	found.Binding, found.bindingEnv = b, bindingRaw
	// The signed statement is about this manifest digest, not merely
	// listed beside it.
	if b.Subject != art.Descriptor.Digest {
		return fmt.Errorf("the binding is for artifact %s, not this artifact %s", b.Subject, art.Descriptor.Digest)
	}
	var v *attest.Verified
	if attest.IsSigstoreBundle(attRaw) {
		if o.Sigstore == nil {
			return fmt.Errorf("%w: attestation is a Sigstore bundle; pass --sigstore-root and trusted Sigstore identities (or --store)", attest.ErrVerify)
		}
		v, err = attest.VerifySigstore(attRaw, *o.Sigstore)
	} else {
		v, err = attest.Verify(attRaw, o.Trusted)
	}
	if err != nil {
		return err
	}
	found.Attestation = v
	if found.Issuer, found.IssuerConfirmed, err = v.Issuer(o.Names); err != nil {
		return err
	}
	if b.Attestation.SHA256 != sha256Hex(attRaw) {
		return fmt.Errorf("the binding names attestation %s, but the referrer carries %s", b.Attestation.SHA256, sha256Hex(attRaw))
	}
	if err := agrees(b.Attestation, v); err != nil {
		return err
	}
	// The layers are matched again here, never taken from the binding, and
	// what the binding states about them must be what this match found.
	root := ""
	if b.Artifact.Match == MatchModelRoot {
		if root, err = CleanModelRoot(b.Artifact.ModelRoot); err != nil || root != b.Artifact.ModelRoot {
			return fmt.Errorf("the binding names model root %q, which is not a clean directory path", b.Artifact.ModelRoot)
		}
	}
	mm, err := match(v.Document.Artifact, v.SHA256, root)
	if err != nil {
		return err
	}
	if err := sameMatch(b.Artifact, mm); err != nil {
		return err
	}
	found.Match = mm
	pa := v.Document.PromotionAuthorization
	if pa.State == report.StateAuthorizedWithConditions {
		now := time.Now
		if o.Now != nil {
			now = o.Now
		}
		if (len(pa.AcceptedSurfaces) > 0 || pa.Signed()) && len(o.Acceptors) > 0 {
			a, err := attest.VerifyAcceptance(v, o.Acceptors, now())
			if err != nil {
				return fmt.Errorf("%w: acceptance: %v", attest.ErrVerify, err)
			}
			found.Acceptance = a
		}
		if (len(pa.ReviewedLeads) > 0 || pa.HasLeadReview()) && len(o.Reviewers) > 0 {
			lr, err := attest.VerifyLeadReview(v, o.Reviewers, now())
			if err != nil {
				return fmt.Errorf("%w: LEAD review: %v", attest.ErrVerify, err)
			}
			if found.Acceptance != nil && lr.KeyID == found.Acceptance.KeyID {
				return fmt.Errorf("%w: LEAD review is signed by the same key as the acceptance; reviewer and acceptor keys must be distinct", attest.ErrVerify)
			}
			found.LeadReview = lr
		}
	}
	return nil
}

// agrees checks that what the binding states about the attestation is what
// the attestation says. The binding carries these for an admission policy,
// so a binding that misstates them must not verify.
func agrees(b BoundAttestation, v *attest.Verified) error {
	d := v.Document
	pa := d.PromotionAuthorization
	type pair struct {
		field, bound, actual string
	}
	for _, p := range []pair{
		{"predicate_type", b.PredicateType, attest.PredicateType},
		{"subject_sha256", b.SubjectSHA256, v.SHA256},
		{"subject_name", b.SubjectName, d.Artifact.FileName},
		{"document_id", b.DocumentID, d.Header.DocumentID},
		{"document_hash", b.DocumentHash, d.Verification.DocumentHash},
		{"issued_utc", b.IssuedUTC, d.Header.IssuedUTC},
		{"signer_key_id", b.SignerKeyID, v.KeyID},
		{"check_set_version", b.CheckSetVersion, d.Scope.CheckSetVersion},
		{"promotion_state", b.PromotionState, pa.State},
		{"accepted_by", b.AcceptedBy, pa.AcceptedBy},
		{"acceptance_expires", b.AcceptanceExpires, pa.AcceptanceExpires},
		{"reviewed_by", b.ReviewedBy, pa.ReviewedBy},
		{"review_expires", b.ReviewExpires, pa.ReviewExpires},
	} {
		if p.bound != p.actual {
			return fmt.Errorf("the binding states %s %q, but the attestation says %q", p.field, p.bound, p.actual)
		}
	}
	if !slices.Equal(b.AcceptedSurfaces, pa.AcceptedSurfaces) {
		return fmt.Errorf("the binding states accepted_surfaces %v, but the attestation says %v", b.AcceptedSurfaces, pa.AcceptedSurfaces)
	}
	if !slices.Equal(b.ReviewedLeads, pa.ReviewedLeads) {
		return fmt.Errorf("the binding states reviewed_leads %v, but the attestation says %v", b.ReviewedLeads, pa.ReviewedLeads)
	}
	if b.Issuer != v.Document.Issuer.SignedBy && b.Issuer != attest.IssuerLabel("", v.KeyID) && (!v.Sigstore || b.Issuer != v.SignerIdentity) {
		return fmt.Errorf("the binding states issuer %q, but the attestation says %q", b.Issuer, v.Document.Issuer.SignedBy)
	}
	return nil
}
