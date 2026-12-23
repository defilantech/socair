package airlock

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/defilantech/socair/internal/attest"
)

const (
	sigstoreDir        = "sigstore"
	sigstoreRootFile   = "trusted-root.json"
	sigstoreIDsFile    = "identities.txt"
	sigstorePolicyFile = "policy.json"
)

type sigstorePolicy struct {
	RequireTlog bool `json:"require_tlog"`
}

// SigstorePath is the directory holding the store's optional Sigstore trust
// policy: trusted-root.json, identities.txt, and policy.json.
func (s *Store) SigstorePath() string { return filepath.Join(s.Root, sigstoreDir) }

// TrustIdentity adds a trusted Sigstore OIDC identity (issuer + subject) to
// the store's trust policy, optionally installing or updating the store's
// Sigstore trusted-root.json and require-tlog policy (default true).
func (s *Store) TrustIdentity(issuer, subject, trustedRootPath string, requireTlog *bool) error {
	id, err := attest.NewSigstoreIdentity(issuer, subject)
	if err != nil {
		return err
	}
	dir := s.SigstorePath()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create sigstore trust dir: %w", err)
	}
	rootDst := filepath.Join(dir, sigstoreRootFile)
	if strings.TrimSpace(trustedRootPath) != "" {
		raw, err := os.ReadFile(trustedRootPath)
		if err != nil {
			return fmt.Errorf("read trusted root %q: %w", trustedRootPath, err)
		}
		if !json.Valid(raw) {
			return fmt.Errorf("trusted root %q is not valid JSON", trustedRootPath)
		}
		if err := writeBytes(dir, rootDst, raw); err != nil {
			return err
		}
	} else if _, err := os.Stat(rootDst); err != nil {
		return fmt.Errorf("store %s has no Sigstore trusted root yet; pass --trusted-root <trusted_root.json>", s.Root)
	}

	idsPath := filepath.Join(dir, sigstoreIDsFile)
	line := id.FormatLine()
	var lines []string
	if existing, err := os.ReadFile(idsPath); err == nil {
		for _, l := range strings.Split(strings.TrimRight(string(existing), "\n"), "\n") {
			if strings.TrimSpace(l) != "" {
				lines = append(lines, l)
			}
		}
	}
	found := false
	for _, l := range lines {
		if strings.TrimSpace(l) == line {
			found = true
			break
		}
	}
	if !found {
		lines = append(lines, line)
	}
	if err := writeBytes(dir, idsPath, []byte(strings.Join(lines, "\n")+"\n")); err != nil {
		return err
	}

	polPath := filepath.Join(dir, sigstorePolicyFile)
	pol := sigstorePolicy{RequireTlog: true}
	if raw, err := os.ReadFile(polPath); err == nil {
		_ = json.Unmarshal(raw, &pol)
	}
	if requireTlog != nil {
		pol.RequireTlog = *requireTlog
	}
	polBytes, err := json.MarshalIndent(pol, "", "  ")
	if err != nil {
		return err
	}
	if err := writeBytes(dir, polPath, append(polBytes, '\n')); err != nil {
		return err
	}
	return s.Record(Event{
		Action:  ActionTrust,
		Outcome: OutcomeOK,
		Detail:  fmt.Sprintf("trusted sigstore identity %s (require_tlog=%v)", line, pol.RequireTlog),
	})
}

// SigstoreTrust loads the store's optional Sigstore trust policy. ok is false
// when no Sigstore identities have been configured on this store.
func (s *Store) SigstoreTrust() (attest.SigstoreVerifyOptions, bool, error) {
	dir := s.SigstorePath()
	idsPath := filepath.Join(dir, sigstoreIDsFile)
	if _, err := os.Stat(idsPath); errors.Is(err, os.ErrNotExist) {
		return attest.SigstoreVerifyOptions{}, false, nil
	}
	ids, err := attest.LoadSigstoreIdentities(idsPath)
	if err != nil {
		return attest.SigstoreVerifyOptions{}, true, err
	}
	rootPath := filepath.Join(dir, sigstoreRootFile)
	if _, err := os.Stat(rootPath); err != nil {
		return attest.SigstoreVerifyOptions{}, true, fmt.Errorf("store sigstore policy lacks %s: %w", sigstoreRootFile, err)
	}
	pol := sigstorePolicy{RequireTlog: true}
	if raw, err := os.ReadFile(filepath.Join(dir, sigstorePolicyFile)); err == nil {
		if err := json.Unmarshal(raw, &pol); err != nil {
			return attest.SigstoreVerifyOptions{}, true, fmt.Errorf("read %s: %w", sigstorePolicyFile, err)
		}
	}
	return attest.SigstoreVerifyOptions{
		TrustedRoot: rootPath,
		Identities:  ids,
		AllowNoTlog: !pol.RequireTlog,
	}, true, nil
}

// HasAnyTrust reports whether the store trusts at least one Ed25519 signing
// key or at least one Sigstore identity.
func (s *Store) HasAnyTrust() bool {
	if _, _, err := s.TrustedIssuers(); err == nil {
		return true
	}
	_, ok, err := s.SigstoreTrust()
	return ok && err == nil
}
