package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/defilantech/socair/internal/airlock"
	"github.com/defilantech/socair/internal/attest"
	"github.com/defilantech/socair/internal/modeldir"
	"github.com/defilantech/socair/internal/render/cyclonedx"
	"github.com/defilantech/socair/internal/render/spdx"
	"github.com/defilantech/socair/internal/report"
)

// keyCmd manages operator signing keys.
func keyCmd(args []string) error {
	const usage = "usage: socair key gen --out <prefix> [--issuer <name>]   (writes <prefix>.key and <prefix>.pub)"
	if len(args) == 0 || args[0] != "gen" {
		return errors.New(usage)
	}
	fs := parseFlags(args[1:])
	if err := fs.allow("issuer", "out"); err != nil {
		return err
	}
	prefix := fs.val("out")
	if prefix == "" {
		return errors.New(usage)
	}
	issuer := fs.val("issuer")
	if issuer == "true" {
		return errors.New(usage)
	}
	id, err := attest.GenerateNamedKey(prefix, issuer)
	if err != nil {
		return err
	}
	fmt.Printf("key id %s\n  private: %s.key (keep it secret; mode 0600)\n  public:  %s.pub (share it; a store trusts it with `socair airlock trust add`, or `trust add --acceptor` for an acceptor's key)\n",
		id, prefix, prefix)
	if issuer != "" {
		fmt.Printf("  issuer:  %s (reports signed with this key name it as their issuer)\n", issuer)
	} else {
		fmt.Println("  no issuer name: reports signed with it name the key id; pass --issuer to name who signs")
	}
	return nil
}

// signCmd signs a report document into a DSSE attestation (default: offline
// Ed25519 key via --key; optional: Sigstore keyless via --sigstore <private|public>).
func signCmd(args []string) error {
	fs := parseFlags(args)
	if err := fs.allow("acceptance", "acceptors", "attestation", "bom", "cyclonedx", "fulcio-url", "issuer", "key", "oidc-token", "out", "rekor-url", "report", "review", "reviewers", "sigstore", "sigstore-bin", "skip-tlog", "spdx", "store", "trusted", "trusted-root", "tsa-url"); err != nil {
		return err
	}
	if fs.val("bom") != "" {
		return signBOMCmd(fs)
	}
	if fs.val("sigstore") != "" {
		return signSigstoreCmd(fs)
	}
	if fs.val("acceptance") != "" || fs.val("review") != "" {
		return reissueCmd(fs)
	}
	keyPath, in := fs.val("key"), fs.val("report")
	if keyPath == "" || in == "" {
		return errors.New("usage: socair sign --key <key> --report <report.json> [--out <attestation.dsse.json>]\n" +
			"       socair sign --sigstore <private|public> --report <report.json> [--out <attestation.sigstore.json>]\n" +
			"       socair sign --key <key> --attestation <r.dsse.json> [--acceptance <a.dsse.json> --acceptors <dir>] [--review <lr.dsse.json> --reviewers <dir>] (--trusted <dir> | --store <path>) [--out <path>]")
	}
	k, err := attest.LoadPrivateKey(keyPath)
	if err != nil {
		return err
	}
	b, err := os.ReadFile(in)
	if err != nil {
		return err
	}
	var d report.Document
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&d); err != nil {
		return fmt.Errorf("%s is not a report document: %w", in, err)
	}
	env, err := attest.Sign(d, k)
	if err != nil {
		return err
	}
	out := fs.val("out")
	if out == "" {
		out = strings.TrimSuffix(in, ".json") + ".dsse.json"
	}
	if err := os.WriteFile(out, env, 0o644); err != nil {
		return err
	}
	fmt.Printf("signed %s for artifact %s with key %s\n  %s\n", in, d.Artifact.SHA256, attest.ShortID(k.ID), out)
	return nil
}

// verifyCmd verifies an attestation against trusted keys (or Sigstore
// certificate identities for a Sigstore bundle), and optionally that a file
// on disk is the artifact it attests. With --bom it verifies a signed
// CycloneDX BOM instead (verifyBOMCmd).
func verifyCmd(args []string) error {
	fs := parseFlags(args)
	if err := fs.allow("acceptors", "allow-no-tlog", "artifact", "bom", "cyclonedx", "reviewers", "sigstore-bin", "sigstore-identities", "sigstore-issuer", "sigstore-root", "sigstore-subject", "spdx", "store", "trusted"); err != nil {
		return err
	}
	if fs.val("bom") != "" {
		return verifyBOMCmd(fs)
	}
	if len(fs.pos) == 1 && isOCIRef(fs.pos[0]) {
		return ociVerifyCmd(fs)
	}
	hasSigstoreFlags := fs.val("sigstore-root") != "" || fs.val("sigstore-identities") != "" || fs.val("sigstore-issuer") != "" || fs.val("sigstore-subject") != ""
	if len(fs.pos) != 1 || (fs.val("trusted") == "" && fs.val("store") == "" && !hasSigstoreFlags && strings.TrimSpace(os.Getenv("SOCAIR_SIGSTORE_TRUSTED_ROOT")) == "") {
		return errors.New("usage: socair verify <attestation.dsse.json> (--trusted <key.pub|dir> | --store <path>) [--artifact <path>]\n" +
			"       socair verify <attestation.sigstore.json> (--store <path> | --sigstore-root <trusted_root.json> (--sigstore-identities <file> | --sigstore-issuer <url> --sigstore-subject <san>)) [--artifact <path>]\n" +
			"       " + ociVerifyUsage[len("usage: "):])
	}
	env, err := os.ReadFile(fs.pos[0])
	if err != nil {
		return err
	}
	var v *attest.Verified
	var issuer string
	var confirmed bool
	if attest.IsSigstoreBundle(env) {
		opts, err := sigstoreVerifyOpts(fs)
		if err != nil {
			return err
		}
		v, err = attest.VerifySigstore(env, opts)
		if err != nil {
			return err
		}
		issuer, confirmed, err = v.Issuer(nil)
		if err != nil {
			return err
		}
	} else {
		ring, names, err := issuerKeys(fs)
		if err != nil {
			return err
		}
		v, err = attest.Verify(env, ring)
		if err != nil {
			if cyclonedx.IsSignedBOM(env) {
				return fmt.Errorf("%w (this is a signed CycloneDX BOM, not an attestation; check it with socair verify --bom)", err)
			}
			if spdx.IsSignedBOM(env) {
				return fmt.Errorf("%w (this is a signed SPDX 3.0 BOM, not an attestation; check it with socair verify --bom)", err)
			}
			return err
		}
		issuer, confirmed, err = v.Issuer(names)
		if err != nil {
			return err
		}
	}
	if a := fs.val("artifact"); a != "" {
		if err := bindArtifact(a, v.SHA256, v.Document.Artifact.Files, attest.ErrVerify, "the attestation"); err != nil {
			return err
		}
	}
	d := v.Document
	how := "confirmed: your trust list names this key"
	if v.Sigstore {
		how = "confirmed: Sigstore certificate identity matches your trust policy"
	} else if !confirmed {
		how = "claimed: your trust list does not name this key"
	}
	signerLine := "signed by key " + v.KeyID
	if v.Sigstore {
		signerLine = "signed via Sigstore by " + v.SignerIdentity
	}
	fmt.Printf("verified: issued by %s (%s)\n  %s\n  artifact %s (%s)\n  promotion %s, %d check(s), document %s\n",
		issuer, how, signerLine, v.SHA256, d.Artifact.FileName, d.PromotionAuthorization.State, len(d.Checks), d.Verification.DocumentHash)
	if pa := d.PromotionAuthorization; pa.State == report.StateAuthorizedWithConditions {
		if len(pa.AcceptedSurfaces) > 0 || pa.Signed() {
			switch {
			case !pa.Signed():
				fmt.Printf("  acceptance by %s is UNSIGNED (named at scan time); the airlock will not promote it\n", pa.AcceptedBy)
			case fs.val("acceptors") == "" && fs.val("store") == "":
				fmt.Printf("  acceptance by %s is signed; pass --acceptors <key.pub|dir> to verify it\n", pa.AcceptedBy)
			default:
				acceptors, err := trustedFor(fs, "acceptors", (*airlock.Store).AcceptorKeys)
				if err != nil {
					return err
				}
				a, err := attest.VerifyAcceptance(v, acceptors, time.Now())
				if err != nil {
					return fmt.Errorf("%w: acceptance: %v", attest.ErrVerify, err)
				}
				fmt.Printf("  acceptance verified: %s, acceptor key %s, until %s, of %s\n", a.AcceptedBy, attest.ShortID(a.KeyID), a.Expires, report.RowNames(a.AcceptedSurfaces))
			}
		}
		if len(pa.ReviewedLeads) > 0 || pa.HasLeadReview() {
			if fs.val("reviewers") == "" && fs.val("store") == "" {
				fmt.Printf("  LEAD review by %s is signed; pass --reviewers <key.pub|dir> to verify it\n", pa.ReviewedBy)
			} else {
				reviewers, err := trustedFor(fs, "reviewers", (*airlock.Store).ReviewerKeys)
				if err != nil {
					return err
				}
				lr, err := attest.VerifyLeadReview(v, reviewers, time.Now())
				if err != nil {
					return fmt.Errorf("%w: LEAD review: %v", attest.ErrVerify, err)
				}
				fmt.Printf("  LEAD review verified: cleared by internal review by %s, reviewer key %s, until %s, of %s\n", lr.ReviewedBy, attest.ShortID(lr.KeyID), lr.Expires, report.RowNames(lr.ReviewedLeads))
			}
		}
	}
	if fs.val("artifact") == "" {
		fmt.Println("  the artifact itself was not checked; pass --artifact <path> to bind it")
	}
	return nil
}

// signSigstoreCmd signs a report document into a Sigstore v0.3 bundle in
// optional private or public keyless mode (docs/sigstore-signing.md).
func signSigstoreCmd(fs *flagSet) error {
	if fs.val("key") != "" {
		return errors.New("pass either --key (offline Ed25519) or --sigstore <private|public>, not both")
	}
	mode := fs.val("sigstore")
	in := fs.val("report")
	if (mode != attest.SigstoreModePublic && mode != attest.SigstoreModePrivate) || in == "" {
		return errors.New("usage: socair sign --sigstore <private|public> --report <report.json> [--out <attestation.sigstore.json>] [--fulcio-url <url>] [--rekor-url <url>] [--tsa-url <url>] [--oidc-token <jwt>] [--trusted-root <path>] [--skip-tlog] [--sigstore-bin <path>] [--issuer <name>]")
	}
	b, err := os.ReadFile(in)
	if err != nil {
		return err
	}
	var d report.Document
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&d); err != nil {
		return fmt.Errorf("%s is not a report document: %w", in, err)
	}
	fulcioURL := fs.val("fulcio-url")
	if fulcioURL == "" {
		fulcioURL = strings.TrimSpace(os.Getenv("SOCAIR_SIGSTORE_FULCIO_URL"))
	}
	rekorURL := fs.val("rekor-url")
	if rekorURL == "" {
		rekorURL = strings.TrimSpace(os.Getenv("SOCAIR_SIGSTORE_REKOR_URL"))
	}
	tsaURL := fs.val("tsa-url")
	if tsaURL == "" {
		tsaURL = strings.TrimSpace(os.Getenv("SOCAIR_SIGSTORE_TSA_URL"))
	}
	trustedRoot := fs.val("trusted-root")
	if trustedRoot == "" {
		trustedRoot = strings.TrimSpace(os.Getenv("SOCAIR_SIGSTORE_TRUSTED_ROOT"))
	}
	opts := attest.SigstoreSignOptions{
		Mode:        mode,
		HelperBin:   fs.val("sigstore-bin"),
		OIDCToken:   fs.val("oidc-token"),
		FulcioURL:   fulcioURL,
		RekorURL:    rekorURL,
		TSAURL:      tsaURL,
		TrustedRoot: trustedRoot,
		SkipTlog:    fs.val("skip-tlog") == "true",
		Issuer:      fs.val("issuer"),
	}
	bundle, signer, err := attest.SignSigstore(d, opts)
	if err != nil {
		return err
	}
	out := fs.val("out")
	if out == "" {
		out = strings.TrimSuffix(in, ".json") + ".sigstore.json"
	}
	if err := os.WriteFile(out, bundle, 0o644); err != nil {
		return err
	}
	if signer == "" {
		signer = "sigstore (" + mode + ")"
	}
	fmt.Printf("signed %s for artifact %s via Sigstore (%s) as %s\n  %s\n", in, d.Artifact.SHA256, mode, signer, out)
	return nil
}

// sigstoreVerifyOpts builds SigstoreVerifyOptions from --store, explicit CLI
// flags, or SOCAIR_SIGSTORE_* environment variables.
func sigstoreVerifyOpts(fs *flagSet) (attest.SigstoreVerifyOptions, error) {
	var opts attest.SigstoreVerifyOptions
	if fs.val("store") != "" {
		s, err := airlock.Open(fs.val("store"))
		if err != nil {
			return opts, err
		}
		storeOpts, ok, err := s.SigstoreTrust()
		if err != nil {
			return opts, err
		}
		if !ok {
			return opts, fmt.Errorf("store %s trusts no Sigstore identities; add one with `socair airlock trust add --identity --issuer <url> --subject <san> --trusted-root <trusted_root.json>`", s.Root)
		}
		opts = storeOpts
	}
	if v := fs.val("sigstore-root"); v != "" {
		opts.TrustedRoot = v
	} else if opts.TrustedRoot == "" {
		opts.TrustedRoot = strings.TrimSpace(os.Getenv("SOCAIR_SIGSTORE_TRUSTED_ROOT"))
	}
	if v := fs.val("sigstore-identities"); v != "" {
		ids, err := attest.LoadSigstoreIdentities(v)
		if err != nil {
			return opts, err
		}
		opts.Identities = append(opts.Identities, ids...)
	}
	if iss, sub := fs.val("sigstore-issuer"), fs.val("sigstore-subject"); iss != "" || sub != "" {
		id, err := attest.NewSigstoreIdentity(iss, sub)
		if err != nil {
			return opts, err
		}
		opts.Identities = append(opts.Identities, id)
	}
	if len(opts.Identities) == 0 {
		if envIDs := strings.TrimSpace(os.Getenv("SOCAIR_SIGSTORE_IDENTITIES")); envIDs != "" {
			ids, err := attest.LoadSigstoreIdentities(envIDs)
			if err != nil {
				return opts, err
			}
			opts.Identities = ids
		}
	}
	if v := fs.val("sigstore-bin"); v != "" {
		opts.HelperBin = v
	}
	if fs.val("allow-no-tlog") == "true" {
		opts.AllowNoTlog = true
	}
	return opts, nil
}

func sha256File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// reissueCmd re-issues a reviewed, withheld attestation as
// authorized_with_conditions, carrying the acceptor's signed acceptance, and
// signs it with the operator's key.
func reissueCmd(fs *flagSet) error {
	keyPath, in, accPath, revPath := fs.val("key"), fs.val("attestation"), fs.val("acceptance"), fs.val("review")
	if keyPath == "" || in == "" || (accPath == "" && revPath == "") {
		return errors.New("usage: socair sign --key <key> --attestation <r.dsse.json> [--acceptance <a.dsse.json>] [--review <lr.dsse.json>] (--trusted <dir> [--acceptors <dir>] [--reviewers <dir>] | --store <path>) [--out <path>]")
	}
	signers, err := trustedFor(fs, "trusted", (*airlock.Store).TrustedKeys)
	if err != nil {
		return err
	}
	var acceptors, reviewers attest.Keyring
	var rawAcc, rawRev []byte
	if accPath != "" {
		if acceptors, err = trustedFor(fs, "acceptors", (*airlock.Store).AcceptorKeys); err != nil {
			return err
		}
		if rawAcc, err = os.ReadFile(accPath); err != nil {
			return err
		}
	}
	if revPath != "" {
		if reviewers, err = trustedFor(fs, "reviewers", (*airlock.Store).ReviewerKeys); err != nil {
			return err
		}
		if rawRev, err = os.ReadFile(revPath); err != nil {
			return err
		}
	}
	env, err := os.ReadFile(in)
	if err != nil {
		return err
	}
	v, err := attest.Verify(env, signers)
	if err != nil {
		return err
	}
	d, err := attest.ConditionalWith(v, rawAcc, acceptors, rawRev, reviewers, time.Now())
	if err != nil {
		return err
	}
	k, err := attest.LoadPrivateKey(keyPath)
	if err != nil {
		return err
	}
	out, err := attest.Sign(d, k)
	if err != nil {
		return err
	}
	dst := fs.val("out")
	if dst == "" {
		dst = strings.TrimSuffix(in, ".dsse.json") + ".conditional.dsse.json"
	}
	if err := os.WriteFile(dst, out, 0o644); err != nil {
		return err
	}
	pa := d.PromotionAuthorization
	fmt.Printf("re-issued %s as authorized_with_conditions: %s\n  %s\n",
		v.Document.Header.DocumentID, pa.Conditions, dst)
	return nil
}

// issuerKeys loads the keys that sign reports, and the names the trust list
// gives them: from --trusted, or from a store's trusted-keys.
func issuerKeys(fs *flagSet) (attest.Keyring, attest.Names, error) {
	if t := fs.val("trusted"); t != "" && t != "true" {
		return attest.LoadNamedKeyring(t)
	}
	if fs.val("store") == "" {
		return nil, nil, errors.New("pass --trusted <key.pub|dir> or --store <path>")
	}
	s, err := airlock.Open(fs.val("store"))
	if err != nil {
		return nil, nil, err
	}
	return s.TrustedIssuers()
}

// bindArtifact checks that the file or model directory at path is the
// artifact whose digest is sha. For a directory whose files are listed, a
// mismatch names the files that differ.
func bindArtifact(path, sha string, listed []report.ArtifactFile, errVerify error, what string) error {
	if fi, err := os.Stat(path); err == nil && fi.IsDir() {
		got, files, err := modeldir.Hash(path)
		if err != nil {
			return err
		}
		if got == sha {
			return nil
		}
		diff := ""
		if len(listed) > 0 {
			var attested []modeldir.File
			for _, f := range listed {
				attested = append(attested, modeldir.File{Path: f.Path, SHA256: f.SHA256, Size: f.SizeBytes})
			}
			diff = ": " + strings.Join(modeldir.Diff(attested, files), "; ")
		}
		return fmt.Errorf("%w: directory %s has manifest digest %s, but %s is for %s%s", errVerify, path, got, what, sha, diff)
	}
	got, err := sha256File(path)
	if err != nil {
		return err
	}
	if got != sha {
		return fmt.Errorf("%w: %s hashes to %s, but %s is for %s", errVerify, path, got, what, sha)
	}
	return nil
}

// signBOMCmd signs the CycloneDX or SPDX 3.0 BOM of an attestation, with the
// key that signed the attestation.
//
//	socair sign --key <key> --bom --attestation <r.dsse.json> [--out <bom.dsse.json>] [--cyclonedx <bom.json> | --spdx [<bom.spdx.json>]]
func signBOMCmd(fs *flagSet) error {
	const usage = "usage: socair sign --key <key> --bom --attestation <r.dsse.json> [--out <bom.dsse.json>] [--cyclonedx <bom.json> | --spdx [<bom.spdx.json>]]"
	keyPath, in := fs.val("key"), fs.val("attestation")
	if fs.val("bom") != "true" {
		return errors.New("--bom takes no value; name the attestation with --attestation\n" + usage)
	}
	if keyPath == "" || in == "" || in == "true" || fs.val("acceptance") != "" || fs.val("report") != "" || fs.val("cyclonedx") == "true" {
		return errors.New(usage)
	}
	useSPDX := fs.val("spdx") != ""
	if useSPDX && fs.val("cyclonedx") != "" {
		return errors.New("pass either --cyclonedx or --spdx, not both\n" + usage)
	}
	k, err := attest.LoadPrivateKey(keyPath)
	if err != nil {
		return err
	}
	att, err := os.ReadFile(in)
	if err != nil {
		return err
	}
	var bom, env []byte
	label, suffix := "CycloneDX", ".cdx.dsse.json"
	if useSPDX {
		label, suffix = "SPDX 3.0", ".spdx.dsse.json"
		bom, env, err = spdx.Sign(att, k)
	} else {
		bom, env, err = cyclonedx.Sign(att, k)
	}
	if err != nil {
		return err
	}
	out := fs.val("out")
	if out == "" {
		out = strings.TrimSuffix(strings.TrimSuffix(in, ".json"), ".dsse") + suffix
	}
	if err := os.WriteFile(out, env, 0o644); err != nil {
		return err
	}
	fmt.Printf("signed the %s BOM of %s with key %s\n  %s\n", label, in, attest.ShortID(k.ID), out)
	if !useSPDX {
		if p := fs.val("cyclonedx"); p != "" {
			if err := os.WriteFile(p, bom, 0o644); err != nil {
				return err
			}
			fmt.Printf("  %s (the BOM it signs)\n", p)
		}
	} else if p := fs.val("spdx"); p != "" && p != "true" {
		if err := os.WriteFile(p, bom, 0o644); err != nil {
			return err
		}
		fmt.Printf("  %s (the BOM it signs)\n", p)
	}
	fmt.Println("  a signed BOM is an inventory, not a promotion ticket: the airlock admits only the attestation")
	return nil
}

// verifyBOMCmd verifies a signed CycloneDX or SPDX 3.0 BOM against the keys
// that sign reports, and optionally that a file on disk is the artifact it
// describes.
//
//	socair verify --bom <bom.dsse.json> (--trusted <key.pub|dir> | --store <path>) [--artifact <path>] [--cyclonedx <out.json>] [--spdx <out.spdx.json>]
func verifyBOMCmd(fs *flagSet) error {
	const usage = "usage: socair verify --bom <bom.dsse.json> (--trusted <key.pub|dir> | --store <path>) [--artifact <path>] [--cyclonedx <out.json>] [--spdx <out.spdx.json>]"
	in := fs.val("bom")
	switch {
	case in == "true" && len(fs.pos) == 1:
		in = fs.pos[0]
	case in != "true" && len(fs.pos) == 0:
	default:
		return errors.New(usage)
	}
	if fs.val("cyclonedx") == "true" || fs.val("spdx") == "true" {
		return errors.New(usage)
	}
	env, err := os.ReadFile(in)
	if err != nil {
		return err
	}
	ring, names, err := issuerKeys(fs)
	if err != nil {
		return err
	}
	if spdx.IsSignedBOM(env) {
		v, err := spdx.Verify(env, ring)
		if err != nil {
			return err
		}
		author, confirmed, err := v.Issuer(names)
		if err != nil {
			return err
		}
		if a := fs.val("artifact"); a != "" {
			if err := bindArtifact(a, v.SHA256, nil, spdx.ErrVerify, "the BOM"); err != nil {
				return err
			}
		}
		how := "confirmed: your trust list names this key"
		if !confirmed {
			how = "claimed: your trust list does not name this key"
		}
		fmt.Printf("verified SPDX 3.0 BOM: authored by %s (%s)\n  signed by key %s\n  describes artifact %s (%s)\n",
			author, how, v.KeyID, v.SHA256, v.Name)
		fmt.Println("  a signed BOM is an inventory, not an attestation: it authorizes no promotion")
		if p := fs.val("spdx"); p != "" {
			if err := os.WriteFile(p, v.BOM, 0o644); err != nil {
				return err
			}
			fmt.Printf("  wrote the verified BOM to %s\n", p)
		}
		if fs.val("artifact") == "" {
			fmt.Println("  the artifact itself was not checked; pass --artifact <path> to bind it")
		}
		return nil
	}
	v, err := cyclonedx.Verify(env, ring)
	if err != nil {
		return err
	}
	author, confirmed, err := v.Issuer(names)
	if err != nil {
		return err
	}
	if a := fs.val("artifact"); a != "" {
		if err := bindArtifact(a, v.SHA256, nil, cyclonedx.ErrVerify, "the BOM"); err != nil {
			return err
		}
	}
	how := "confirmed: your trust list names this key"
	if !confirmed {
		how = "claimed: your trust list does not name this key"
	}
	fmt.Printf("verified CycloneDX BOM: authored by %s (%s)\n  signed by key %s\n  describes artifact %s (%s)\n",
		author, how, v.KeyID, v.SHA256, v.Name)
	fmt.Println("  a signed BOM is an inventory, not an attestation: it authorizes no promotion")
	if p := fs.val("cyclonedx"); p != "" {
		if err := os.WriteFile(p, v.BOM, 0o644); err != nil {
			return err
		}
		fmt.Printf("  wrote the verified BOM to %s\n", p)
	}
	if fs.val("artifact") == "" {
		fmt.Println("  the artifact itself was not checked; pass --artifact <path> to bind it")
	}
	return nil
}
