package airlock

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/defilantech/socair/internal/attest"
	"github.com/defilantech/socair/internal/checks/provenance"
	"github.com/defilantech/socair/internal/report"
)

// now is the clock acceptance expiry is enforced against; tests replace it.
var now = time.Now

// ErrRefused marks a promotion the gate declined. The reason is in the error.
var ErrRefused = errors.New("promotion refused")

// Store metadata names in a clean entry. An artifact may not take one, or the
// metadata would overwrite it.
const (
	attestationDoc      = "attestation.json"
	attestationEnvelope = "attestation.dsse.json"
)

// storeMetadata reports whether name is a file the store writes into an entry
// beside the artifact; an artifact may not take the name.
func storeMetadata(name string) bool {
	switch strings.ToLower(name) {
	case attestationDoc, attestationEnvelope, RecheckFile, ProvenanceFile:
		return true
	}
	return false
}

// PromoteOptions is what PromoteWith carries beyond the ticket.
type PromoteOptions struct {
	// Provenance is a provenance manifest the operator names, the same trust
	// as SOCAIR_PROVENANCE for a scan. Empty copies the staged copy's
	// provenance.json when it is a regular file. An explicit manifest is
	// refused unless it binds this artifact's hash.
	Provenance string
}

// Promote moves an artifact into the clean store, gated on a signed
// attestation.
//
// The ticket is a DSSE envelope: an in-toto statement signed by a key in the
// store's trust policy (<store>/trusted-keys), whose subject digest is the
// artifact's hash and whose document validates. The bytes that cross are
// hashed as they are copied and must equal that digest, so no artifact
// crosses on another artifact's ticket and nothing is trusted because it
// parses. A withheld or escalated attestation never crosses; an authorized or
// authorized_with_conditions one does, and the conditions travel with it. A
// refusal is recorded and returned, never softened to a warning.
func Promote(s *Store, artifactPath, envelopePath string) (Event, error) {
	return PromoteWith(s, artifactPath, envelopePath, PromoteOptions{})
}

// PromoteWith is Promote with options. When a provenance manifest is copied,
// it lands at clean/<id>/provenance.json, store metadata beside the artifact.
func PromoteWith(s *Store, artifactPath, envelopePath string, opts PromoteOptions) (Event, error) {
	envelope, err := os.ReadFile(envelopePath)
	if err != nil {
		return Event{}, fmt.Errorf("read attestation %q: %w", envelopePath, err)
	}

	sha := ""
	refuse := func(reason string) (Event, error) {
		e := Event{Action: ActionRefuse, Outcome: OutcomeRefused, SHA256: sha, Detail: reason}
		if err := s.Record(e); err != nil {
			return e, fmt.Errorf("%w: %s (also failed to log: %v)", ErrRefused, reason, err)
		}
		return e, fmt.Errorf("%w: %s", ErrRefused, reason)
	}

	a, err := s.Assess(envelope, now())
	if a != nil {
		sha = a.SHA256
	}
	if err != nil {
		return refuse(err.Error())
	}
	if err := a.Admits(); err != nil {
		return refuse(err.Error())
	}
	v, d := a.Verified, a.Verified.Document
	issuerNote := "issued by " + a.Issuer
	if !a.IssuerConfirmed {
		issuerNote += " (claimed; the store does not name this key)"
	}

	isDir := false
	if fi, err := os.Stat(artifactPath); err == nil && fi.IsDir() {
		isDir = true
	}
	switch {
	case len(d.Artifact.Files) > 0 && !isDir:
		return refuse("the attestation is for a model directory, but " + artifactPath + " is not a directory")
	case len(d.Artifact.Files) == 0 && isDir:
		return refuse("the attestation is for a single file, but " + artifactPath + " is a directory")
	}

	name := filepath.Base(filepath.Clean(artifactPath))
	if err := validFileName(name); err != nil {
		return refuse(err.Error())
	}
	if storeMetadata(name) {
		return refuse(fmt.Sprintf("artifact name %q collides with a store metadata file; rename it", name))
	}

	// The provenance manifest travels into clean/ so a rescan has it after
	// staging is pruned. An explicit manifest must bind these bytes; the
	// staged copy is carried as written.
	var provBytes []byte
	if opts.Provenance != "" {
		if _, why := provenance.Bind(provenance.Options{ManifestPath: opts.Provenance, ArtifactSHA256: sha}); why != "" {
			return refuse(why)
		}
		b, err := os.ReadFile(opts.Provenance)
		if err != nil {
			return refuse("read provenance manifest " + filepath.Base(opts.Provenance) + ": " + err.Error())
		}
		provBytes = b
	} else if p := filepath.Join(s.StagingPath(sha), ProvenanceFile); fileIsRegular(p) {
		b, err := os.ReadFile(p)
		if err != nil {
			return Event{}, fmt.Errorf("read staged provenance: %w", err)
		}
		provBytes = b
	}

	clean := s.CleanPath(sha)
	pa := d.PromotionAuthorization
	conditional := pa.State == report.StateAuthorizedWithConditions
	outcome := OutcomeOK
	detail := "clean attestation " + issuerNote + ", signed by " + attest.ShortID(v.KeyID)
	if conditional {
		outcome = OutcomeConditional
		var parts []string
		if a.Acceptance != nil {
			parts = append(parts, fmt.Sprintf("accepted by %s (signed acceptance, acceptor key %s) on %d surface(s) until %s",
				a.Acceptance.AcceptedBy, attest.ShortID(a.Acceptance.KeyID), len(pa.AcceptedSurfaces), a.Acceptance.Expires))
		}
		if a.LeadReview != nil {
			parts = append(parts, fmt.Sprintf("LEADs cleared by internal review by %s (reviewer key %s) on %d row(s) until %s",
				a.LeadReview.ReviewedBy, attest.ShortID(a.LeadReview.KeyID), len(pa.ReviewedLeads), a.LeadReview.Expires))
		}
		detail = fmt.Sprintf("authorized with conditions %s, attestation %s, signed by %s",
			strings.Join(parts, "; "), issuerNote, attest.ShortID(v.KeyID))
	}
	if already, _ := sameBytes(filepath.Join(clean, attestationEnvelope), envelope); already {
		detail += "; already promoted"
	}

	// The artifact is always re-placed, even on a repeat promotion: one read
	// hashes the bytes as they are copied and renames the copy into place only
	// on a match, so a clean copy that was deleted or altered is restored, and
	// a file swapped mid-copy never lands.
	if isDir {
		if err := s.placeVerifiedDir(artifactPath, clean, name, sha, d.Artifact.Files); err != nil {
			var mm *dirMismatchError
			if errors.As(err, &mm) {
				return refuse(mm.Error())
			}
			return Event{}, fmt.Errorf("place model directory: %w", err)
		}
	} else if _, err := s.placeVerified(artifactPath, clean, sha); err != nil {
		var mm *hashMismatchError
		if errors.As(err, &mm) {
			return refuse(fmt.Sprintf("artifact on disk hashes to %s but the attestation is for %s", mm.got, sha))
		}
		return Event{}, fmt.Errorf("place artifact: %w", err)
	}
	docJSON, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		return Event{}, err
	}
	if err := s.WriteFile(filepath.Join(clean, attestationDoc), docJSON); err != nil {
		return Event{}, fmt.Errorf("write attestation: %w", err)
	}
	if err := s.WriteFile(filepath.Join(clean, attestationEnvelope), envelope); err != nil {
		return Event{}, fmt.Errorf("write attestation envelope: %w", err)
	}
	if provBytes != nil {
		if err := s.WriteFile(filepath.Join(clean, ProvenanceFile), provBytes); err != nil {
			return Event{}, fmt.Errorf("write provenance manifest: %w", err)
		}
	}

	// A promotion does not clear a recheck's flag: only a recheck that
	// re-examines it does (see Recheck).
	if rc, err := s.readRecheck(sha); err != nil || (rc != nil && rc.Outcome == OutcomeFlagged) {
		detail += "; the clean entry stays flagged by its last recheck until a recheck clears it"
	}
	e := Event{Action: ActionPromote, Outcome: outcome, SHA256: sha, Detail: detail}
	if err := s.Record(e); err != nil {
		return e, err
	}
	return e, nil
}

// fileIsRegular reports whether p is a regular file, not a symlink.
func fileIsRegular(p string) bool {
	fi, err := os.Lstat(p)
	return err == nil && fi.Mode().IsRegular()
}

// hashFile is the SHA-256 of a file's bytes on disk.
func hashFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("open artifact %q: %w", path, err)
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", fmt.Errorf("hash artifact %q: %w", path, err)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// sameBytes reports whether path already holds b.
func sameBytes(path string, b []byte) (bool, error) {
	got, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}
	return bytes.Equal(got, b), nil
}
