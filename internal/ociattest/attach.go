package ociattest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/defilantech/socair/internal/acceptance"
	"github.com/defilantech/socair/internal/attest"
	"github.com/defilantech/socair/internal/registry"
	"github.com/defilantech/socair/internal/report"
)

// AttachOptions are the keys and inputs attach needs.
type AttachOptions struct {
	// Key signs the binding offline with Ed25519 (default). Mutually exclusive
	// with Sigstore.
	Key *attest.PrivateKey
	// Sigstore optionally signs the binding keylessly into a Sigstore v0.3
	// bundle via socair-sigstore (for Sigstore policy-controller and keyless
	// Kyverno admission policies). Mutually exclusive with Key.
	Sigstore *attest.SigstoreSignOptions
	// SigstoreVerify verifies a keyless Sigstore-signed input attestation
	// when envelope is a Sigstore v0.3 bundle.
	SigstoreVerify *attest.SigstoreVerifyOptions
	// Trusted are the keys the attestation must verify against, and Names
	// the issuer names the trust list gives them.
	Trusted attest.Keyring
	Names   attest.Names
	// Acceptors verify a conditional attestation's signed acceptance. A
	// conditional attestation with NOT_TESTED rows is attached only when it
	// verifies.
	Acceptors attest.Keyring
	// Reviewers verify a conditional attestation's signed internal LEAD
	// review. A conditional attestation with LEAD rows is attached only when
	// it verifies.
	Reviewers attest.Keyring
	// Map sets the model root an image's tar layers are mapped under
	// (DefaultModelRoot when empty) and the mapping's bounds.
	Map MapOptions
	// ToolVersion is recorded in the binding.
	ToolVersion string
	// Now is the binding time; nil means time.Now.
	Now func() time.Time
}

// Attached is what attach pushed.
type Attached struct {
	// Artifact is the OCI artifact's manifest, as resolved.
	Artifact registry.Descriptor
	Ref      registry.Reference
	// Referrer is the pushed referrer manifest, and Via the path the
	// registry took (the referrers API, or the referrers tag schema).
	Referrer registry.Descriptor
	Via      string
	// Bundle is the Sigstore bundle referrer carrying the binding, for
	// cosign-based verifiers, and BundleVia the path the registry took.
	Bundle    registry.Descriptor
	BundleVia string
	Binding   Binding
	// SignerIdentity is set when the binding was signed keylessly via Sigstore.
	SignerIdentity string
	// Issuer is the attestation's issuer, and IssuerConfirmed whether the
	// trust list names its key.
	Issuer          string
	IssuerConfirmed bool
}

// Attach verifies an attestation, checks that the OCI artifact ref names
// carries exactly its bytes, signs a binding of the two, and pushes both as
// a referrer of the artifact. Nothing is pushed unless every check holds.
func Attach(ctx context.Context, c *registry.Client, ref registry.Reference, envelope []byte, o AttachOptions) (*Attached, error) {
	if o.Key == nil && o.Sigstore == nil {
		return nil, errors.New("attach needs a signing key (--key) or keyless Sigstore options (--sigstore)")
	}
	if o.Key != nil && o.Sigstore != nil {
		return nil, errors.New("pass either a signing key (--key) or keyless Sigstore (--sigstore), not both")
	}
	now := time.Now
	if o.Now != nil {
		now = o.Now
	}
	var v *attest.Verified
	var err error
	if attest.IsSigstoreBundle(envelope) {
		if o.SigstoreVerify == nil {
			return nil, fmt.Errorf("%w: the input attestation is a Sigstore bundle; pass Sigstore trust options (--sigstore-root and --sigstore-identities/--sigstore-issuer+--sigstore-subject, or --store)", attest.ErrVerify)
		}
		v, err = attest.VerifySigstore(envelope, *o.SigstoreVerify)
	} else {
		v, err = attest.Verify(envelope, o.Trusted)
	}
	if err != nil {
		return nil, err
	}
	issuer, confirmed, err := v.Issuer(o.Names)
	if err != nil {
		return nil, err
	}
	pa := v.Document.PromotionAuthorization
	if pa.State == report.StateAuthorizedWithConditions {
		// The binding states the promotion state an admission policy reads.
		// A conditional state is stated only when its acceptance (for
		// NOT_TESTED rows) and/or internal LEAD review (for LEAD rows) are
		// signed, distinct from the operator and each other, and hold now.
		hasNotTested, hasLead := false, false
		for _, c := range v.Document.Checks {
			if c.Status == report.StatusNotTested {
				hasNotTested = true
			}
			if c.Status == report.StatusLead {
				hasLead = true
			}
		}
		var acc *acceptance.Acceptance
		if hasNotTested || len(pa.AcceptedSurfaces) > 0 || pa.Signed() {
			if !pa.Signed() {
				return nil, fmt.Errorf("the attestation is authorized_with_conditions on an unsigned acceptance (named at scan time); re-issue it with a signed acceptance (socair accept, socair sign --acceptance) before attaching")
			}
			if len(o.Acceptors) == 0 {
				return nil, errors.New("the attestation is authorized_with_conditions: pass --acceptors <key.pub|dir> (or --store) so its signed acceptance is verified before it is attached")
			}
			acc, err = attest.VerifyAcceptance(v, o.Acceptors, now())
			if err != nil {
				return nil, fmt.Errorf("%w: acceptance: %v", attest.ErrVerify, err)
			}
		}
		if hasLead || pa.HasLeadReview() || len(pa.ReviewedLeads) > 0 {
			if !pa.HasLeadReview() {
				return nil, fmt.Errorf("the attestation is authorized_with_conditions with LEAD row(s) and no signed LEAD review; re-issue it with a signed review (socair review, socair sign --review) before attaching")
			}
			if len(o.Reviewers) == 0 {
				return nil, errors.New("the attestation is authorized_with_conditions on a LEAD review: pass --reviewers <key.pub|dir> (or --store) so its signed LEAD review is verified before it is attached")
			}
			lr, err := attest.VerifyLeadReview(v, o.Reviewers, now())
			if err != nil {
				return nil, fmt.Errorf("%w: LEAD review: %v", attest.ErrVerify, err)
			}
			if acc != nil && lr.KeyID == acc.KeyID {
				return nil, fmt.Errorf("%w: LEAD review is signed by the same key as the acceptance; reviewer and acceptor keys must be distinct", attest.ErrVerify)
			}
		}
	}

	repo := c.Repo(ref)
	f, err := repo.Manifest(ctx, ref.Ref())
	if err != nil {
		return nil, err
	}
	var m registry.Manifest
	if err := json.Unmarshal(f.Bytes, &m); err != nil {
		return nil, fmt.Errorf("manifest %s: %w", f.Descriptor.Digest, err)
	}
	match, err := matchArtifact(ctx, repo, f.Descriptor.MediaType, m, v.Document.Artifact, o.Map)
	if err != nil {
		return nil, fmt.Errorf("%s@%s: %w", ref.Name(), f.Descriptor.Digest, err)
	}
	if o.Map.ModelRoot != "" && match.Kind != MatchModelRoot {
		return nil, fmt.Errorf("%s@%s: a model root applies to an image's tar layers, and this artifact's layers are raw model layers", ref.Name(), f.Descriptor.Digest)
	}

	d := v.Document
	b := Binding{
		Artifact: BoundArtifact{
			Name: ref.Name(), Digest: f.Descriptor.Digest, MediaType: f.Descriptor.MediaType, ArtifactType: m.ArtifactType,
			ConfigMediaType: m.Config.MediaType, ConfigDigest: m.Config.Digest, Match: match.Kind,
			ModelRoot: match.ModelRoot, LayerRules: match.Rules, Layers: match.Layers,
		},
		Attestation: BoundAttestation{
			SHA256: sha256Hex(envelope), PredicateType: attest.PredicateType,
			SubjectSHA256: v.SHA256, SubjectName: d.Artifact.FileName,
			DocumentID: d.Header.DocumentID, DocumentHash: d.Verification.DocumentHash, IssuedUTC: d.Header.IssuedUTC,
			SignerKeyID: v.KeyID, Issuer: issuer, CheckSetVersion: d.Scope.CheckSetVersion,
			PromotionState: pa.State, AcceptedBy: pa.AcceptedBy, AcceptedSurfaces: pa.AcceptedSurfaces, AcceptanceExpires: pa.AcceptanceExpires,
			ReviewedBy: pa.ReviewedBy, ReviewedLeads: pa.ReviewedLeads, ReviewExpires: pa.ReviewExpires,
		},
		BoundUTC:    now().UTC().Format(time.RFC3339),
		ToolVersion: o.ToolVersion,
	}
	var bindingLayer []byte
	var bindingMediaType string
	var keylessBundle []byte
	var signerIdentity string
	if o.Sigstore != nil {
		st := Statement{
			Type:          statementType,
			Subject:       []Subject{{Name: b.Artifact.Name, Digest: map[string]string{"sha256": hexOf(b.Artifact.Digest)}}},
			PredicateType: BindingPredicateType,
			Predicate:     b,
		}
		payload, err := json.Marshal(st)
		if err != nil {
			return nil, err
		}
		keylessBundle, signerIdentity, err = attest.SignStatementSigstore(payload, *o.Sigstore)
		if err != nil {
			return nil, err
		}
		if _, err := extractBundleDSSE(keylessBundle); err != nil {
			return nil, fmt.Errorf("invalid DSSE envelope in Sigstore bundle: %w", err)
		}
		// Store the complete Sigstore v0.3 bundle (certificate + tlog + DSSE)
		// in the Socair referrer so `socair verify <oci-ref>` can verify it
		// directly without stripping verification material.
		bindingLayer = keylessBundle
		bindingMediaType = BundleMediaType
	} else {
		var err error
		bindingLayer, err = SignBinding(b, o.Key)
		if err != nil {
			return nil, err
		}
		bindingMediaType = EnvelopeMediaType
	}

	attMediaType := EnvelopeMediaType
	if attest.IsSigstoreBundle(envelope) {
		attMediaType = BundleMediaType
	}
	var layers []registry.Descriptor
	for _, part := range []struct {
		raw  []byte
		mt   string
		pred string
	}{{bindingLayer, bindingMediaType, BindingPredicateType}, {envelope, attMediaType, attest.PredicateType}} {
		desc, err := repo.PushBlob(ctx, part.raw)
		if err != nil {
			return nil, err
		}
		desc.MediaType = part.mt
		desc.Annotations = map[string]string{AnnotationPredicateType: part.pred}
		layers = append(layers, desc)
	}
	if _, err := repo.PushBlob(ctx, registry.EmptyJSON); err != nil {
		return nil, err
	}
	subject := registry.Descriptor{MediaType: f.Descriptor.MediaType, Digest: f.Descriptor.Digest, Size: f.Descriptor.Size}
	referrer := registry.Manifest{
		ArtifactType: ArtifactType,
		Config:       registry.EmptyDescriptor(),
		Layers:       layers,
		Subject:      &subject,
		Annotations:  map[string]string{"org.opencontainers.image.created": b.BoundUTC},
	}
	desc, via, err := repo.PushReferrer(ctx, referrer)
	if err != nil {
		return nil, err
	}
	var bundle registry.Descriptor
	var bundleVia string
	if keylessBundle != nil {
		bundle, bundleVia, err = pushRawBundle(ctx, repo, keylessBundle, subject, b.BoundUTC)
	} else {
		bundle, bundleVia, err = pushBundle(ctx, repo, bindingLayer, subject, b.BoundUTC)
	}
	if err != nil {
		return nil, fmt.Errorf("the Socair referrer %s was pushed, but its Sigstore bundle copy was not: %w", desc.Digest, err)
	}
	return &Attached{Artifact: f.Descriptor, Ref: ref.WithDigest(f.Descriptor.Digest), Referrer: desc, Via: via,
		Bundle: bundle, BundleVia: bundleVia, Binding: b, SignerIdentity: signerIdentity, Issuer: issuer, IssuerConfirmed: confirmed}, nil
}
