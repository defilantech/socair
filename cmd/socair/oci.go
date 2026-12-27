package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/defilantech/socair/internal/airlock"
	"github.com/defilantech/socair/internal/attest"
	"github.com/defilantech/socair/internal/engine"
	"github.com/defilantech/socair/internal/ociattest"
	"github.com/defilantech/socair/internal/registry"
)

const (
	attachUsage    = "usage: socair attach <registry/repository:tag|@sha256:digest> --attestation <r.dsse.json> (--key <operator.key> | --sigstore <private|public>) (--trusted <key.pub|dir> | --store <path>) [--acceptors <key.pub|dir>] [--reviewers <key.pub|dir>] [--model-root <dir>]"
	ociVerifyUsage = "usage: socair verify <registry/repository:tag|@sha256:digest> (--trusted <key.pub|dir> | --sigstore-root <trusted_root.json> ... | --store <path>) [--acceptors <key.pub|dir>] [--reviewers <key.pub|dir>]"
)

// isOCIRef reports whether verify's argument names an OCI artifact rather
// than an attestation file: it is not a file, and it parses as a reference
// with a registry and a tag or digest.
func isOCIRef(arg string) bool {
	if _, err := os.Stat(arg); err == nil {
		return false
	}
	return registry.LooksLikeReference(arg)
}

func registryClient() (*registry.Client, error) {
	creds, err := registry.LoadDockerConfig(registry.DockerConfigPath())
	if err != nil {
		return nil, err
	}
	return registry.New(registry.Options{Credentials: creds}), nil
}

// signerKeys loads the keys an attestation must verify against, and the
// issuer names the trust list gives them.
func signerKeys(fs *flagSet) (attest.Keyring, attest.Names, error) {
	if t := fs.val("trusted"); t != "" && t != "true" {
		return attest.LoadNamedKeyring(t)
	}
	if fs.val("store") != "" {
		s, err := airlock.Open(fs.val("store"))
		if err != nil {
			return nil, nil, err
		}
		return s.TrustedIssuers()
	}
	return nil, nil, errors.New("pass --trusted <key.pub|dir> or --store <path>")
}

// acceptorKeys loads acceptor keys when they were named, or nil.
func acceptorKeys(fs *flagSet) (attest.Keyring, error) {
	if fs.val("acceptors") == "" && fs.val("store") == "" {
		return nil, nil
	}
	return trustedFor(fs, "acceptors", (*airlock.Store).AcceptorKeys)
}

// reviewerKeys loads reviewer keys when they were named, or nil.
func reviewerKeys(fs *flagSet) (attest.Keyring, error) {
	if fs.val("reviewers") == "" && fs.val("store") == "" {
		return nil, nil
	}
	return trustedFor(fs, "reviewers", (*airlock.Store).ReviewerKeys)
}

// optionalSigstoreVerifyOpts loads Sigstore verification options when any
// --sigstore-* flag is set or the store carries Sigstore identity trust.
func optionalSigstoreVerifyOpts(fs *flagSet) (*attest.SigstoreVerifyOptions, error) {
	hasFlags := fs.val("sigstore-root") != "" || fs.val("sigstore-identities") != "" ||
		fs.val("sigstore-issuer") != "" || fs.val("sigstore-subject") != ""
	if hasFlags {
		opts, err := sigstoreVerifyOpts(fs)
		if err != nil {
			return nil, err
		}
		return &opts, nil
	}
	if fs.val("store") != "" {
		s, err := airlock.Open(fs.val("store"))
		if err != nil {
			return nil, err
		}
		opts, ok, err := s.SigstoreTrust()
		if err != nil {
			return nil, err
		}
		if ok {
			if v := fs.val("sigstore-bin"); v != "" {
				opts.HelperBin = v
			}
			if fs.val("allow-no-tlog") == "true" {
				opts.AllowNoTlog = true
			}
			return &opts, nil
		}
	}
	return nil, nil
}

// attachCmd binds a signed attestation to an OCI artifact and pushes both as
// a referrer.
func attachCmd(args []string) error {
	fs := parseFlags(args)
	if err := fs.allow("acceptors", "allow-no-tlog", "attestation", "fulcio-url", "key", "model-root", "oidc-token", "rekor-url", "reviewers", "sigstore", "sigstore-bin", "sigstore-identities", "sigstore-issuer", "sigstore-root", "sigstore-subject", "skip-tlog", "store", "trusted", "trusted-root", "tsa-url"); err != nil {
		return err
	}
	sigstoreMode := fs.val("sigstore")
	if len(fs.pos) != 1 || fs.val("attestation") == "" || (fs.val("key") == "" && sigstoreMode == "") {
		return errors.New(attachUsage)
	}
	if fs.val("key") != "" && sigstoreMode != "" {
		return errors.New("pass either --key (offline Ed25519) or --sigstore <private|public>, not both")
	}
	ref, err := registry.ParseReference(fs.pos[0])
	if err != nil {
		return err
	}
	env, err := os.ReadFile(fs.val("attestation"))
	if err != nil {
		return err
	}
	var k *attest.PrivateKey
	var sigOpts *attest.SigstoreSignOptions
	if sigstoreMode != "" {
		if sigstoreMode != attest.SigstoreModePublic && sigstoreMode != attest.SigstoreModePrivate {
			return fmt.Errorf("invalid --sigstore mode %q: want %q or %q", sigstoreMode, attest.SigstoreModePrivate, attest.SigstoreModePublic)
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
		sigOpts = &attest.SigstoreSignOptions{
			Mode:        sigstoreMode,
			HelperBin:   fs.val("sigstore-bin"),
			OIDCToken:   fs.val("oidc-token"),
			FulcioURL:   fulcioURL,
			RekorURL:    rekorURL,
			TSAURL:      tsaURL,
			TrustedRoot: trustedRoot,
			SkipTlog:    fs.val("skip-tlog") == "true",
		}
	} else {
		k, err = attest.LoadPrivateKey(fs.val("key"))
		if err != nil {
			return err
		}
	}
	sigVerifyOpts, err := optionalSigstoreVerifyOpts(fs)
	if err != nil {
		return err
	}
	var ring attest.Keyring
	var names attest.Names
	if !attest.IsSigstoreBundle(env) {
		ring, names, err = signerKeys(fs)
		if err != nil {
			return err
		}
	} else if fs.val("trusted") != "" || fs.val("store") != "" {
		ring, names, _ = signerKeys(fs)
	}
	acceptors, err := acceptorKeys(fs)
	if err != nil {
		return err
	}
	reviewers, err := reviewerKeys(fs)
	if err != nil {
		return err
	}
	c, err := registryClient()
	if err != nil {
		return err
	}
	root := fs.val("model-root")
	if root == "true" {
		return errors.New("--model-root needs a directory, such as models (KServe's)")
	}
	a, err := ociattest.Attach(context.Background(), c, ref, env, ociattest.AttachOptions{
		Key: k, Sigstore: sigOpts, SigstoreVerify: sigVerifyOpts, Trusted: ring, Names: names, Acceptors: acceptors, Reviewers: reviewers, ToolVersion: "socair " + engine.Version,
		Map: ociattest.MapOptions{ModelRoot: root},
	})
	if err != nil {
		return err
	}
	keyID := ""
	if k != nil {
		keyID = k.ID
	}
	printAttached(os.Stdout, a, keyID)
	return nil
}

func printAttached(w io.Writer, a *ociattest.Attached, keyID string) {
	b := a.Binding
	fmt.Fprintf(w, "attached to %s\n", a.Ref)
	fmt.Fprintf(w, "  attestation for %s (sha256:%s), issued by %s, promotion %s\n",
		b.Attestation.SubjectName, b.Attestation.SubjectSHA256, b.Attestation.Issuer, b.Attestation.PromotionState)
	fmt.Fprintf(w, "  bound: %s\n", describeMatch(b.Artifact.Match, b.Artifact.ModelRoot, b.Artifact.Layers))
	if a.SignerIdentity != "" {
		fmt.Fprintf(w, "  binding signed via Sigstore keyless as %s (%s)\n", a.SignerIdentity, ociattest.BindingPredicateType)
	} else {
		fmt.Fprintf(w, "  binding signed with key %s (%s)\n", attest.ShortID(keyID), ociattest.BindingPredicateType)
	}
	fmt.Fprintf(w, "  Socair referrer %s, via the %s\n", a.Referrer.Digest, a.Via)
	fmt.Fprintf(w, "  Sigstore bundle referrer %s, via the %s (what cosign verify-attestation, Kyverno, and policy-controller read)\n", a.Bundle.Digest, a.BundleVia)
	fmt.Fprintf(w, "  not covered: the manifest's config blob (%s)\n", b.Artifact.ConfigMediaType)
	if b.Artifact.Match == ociattest.MatchModelRoot {
		fmt.Fprintln(w, "  "+notCoveredModelRoot(b.Artifact.ModelRoot, b.Artifact.Layers))
	}
}

// notCoveredModelRoot says what a model-root binding leaves out: the base
// layers and the image config, which a container that runs the image runs.
func notCoveredModelRoot(root string, layers []ociattest.Layer) string {
	n, entries := 0, 0
	for _, l := range layers {
		if l.Role == ociattest.RoleBase {
			n++
			entries += l.Entries
		}
	}
	if n == 0 {
		return "not covered: nothing outside /" + root + " (the image holds only the model root)"
	}
	return fmt.Sprintf("not covered: %d base layer(s) (%d entries) outside /%s, checked only for not reaching into it; their content and the image config are not examined, and a container that runs this image (KServe ModelCar) runs them", n, entries, root)
}

func describeMatch(kind, root string, layers []ociattest.Layer) string {
	if kind == ociattest.MatchModelRoot {
		files, model := 0, 0
		for _, l := range layers {
			files += len(l.Files)
			if l.Role == ociattest.RoleModel {
				model++
			}
		}
		return fmt.Sprintf("the image's /%s holds exactly the attested file(s), %d, from %d of its %d layers, as containerd, CRI-O, and KServe's oci+fetch unpack them (layer rules %s)", root, files, model, len(layers), ociattest.LayerRules)
	}
	if kind == ociattest.MatchDirectory {
		return fmt.Sprintf("each of the manifest's %d layers is an attested file, at its path, and every attested file is a layer", len(layers))
	}
	return fmt.Sprintf("the manifest's one layer (%s) is the attested file", layers[0].MediaType)
}

// ociVerifyCmd finds and verifies the Socair attestations on an OCI
// artifact.
func ociVerifyCmd(fs *flagSet) error {
	if len(fs.pos) != 1 {
		return errors.New(ociVerifyUsage)
	}
	if fs.val("artifact") != "" {
		return errors.New("--artifact checks a local file; for an OCI artifact the bytes checked are its layers, by digest")
	}
	ref, err := registry.ParseReference(fs.pos[0])
	if err != nil {
		return err
	}
	sigOpts, err := optionalSigstoreVerifyOpts(fs)
	if err != nil {
		return err
	}
	var ring attest.Keyring
	var names attest.Names
	if fs.val("trusted") != "" || fs.val("store") != "" {
		ring, names, err = signerKeys(fs)
		if err != nil {
			return fmt.Errorf("%w\n%s", err, ociVerifyUsage)
		}
	} else if sigOpts == nil {
		return fmt.Errorf("pass --trusted <key.pub|dir>, --sigstore-root <trusted_root.json> with trusted identities, or --store <path>\n%s", ociVerifyUsage)
	}
	acceptors, err := acceptorKeys(fs)
	if err != nil {
		return err
	}
	reviewers, err := reviewerKeys(fs)
	if err != nil {
		return err
	}
	c, err := registryClient()
	if err != nil {
		return err
	}
	res, err := ociattest.Verify(context.Background(), c, ref, ociattest.VerifyOptions{
		Trusted: ring, Names: names, Sigstore: sigOpts, Acceptors: acceptors, Reviewers: reviewers,
	})
	if res != nil {
		printVerified(os.Stdout, res, acceptors != nil, reviewers != nil)
	}
	return err
}

func printVerified(w io.Writer, res *ociattest.Result, acceptorsGiven, reviewersGiven bool) {
	n := len(res.Verified())
	fmt.Fprintf(w, "%s: %d of %d Socair attestation(s) verified (referrers listed via the %s)\n", res.Ref, n, len(res.Found), res.Via)
	for _, f := range res.Found {
		if f.Err != nil {
			fmt.Fprintf(w, "  not verified: referrer %s: %v\n", f.Referrer.Digest, f.Err)
			continue
		}
		b, d := f.Binding, f.Attestation.Document
		how := "confirmed: your trust list names this key"
		if !f.IssuerConfirmed {
			how = "claimed: your trust list does not name this key"
		}
		fmt.Fprintf(w, "  verified: referrer %s\n", f.Referrer.Digest)
		if b.SignerIdentity != "" {
			fmt.Fprintf(w, "    binding signed via Sigstore keyless as %s at %s, for this manifest digest\n", b.SignerIdentity, b.BoundUTC)
		} else {
			fmt.Fprintf(w, "    binding signed by key %s at %s, for this manifest digest\n", attest.ShortID(b.KeyID), b.BoundUTC)
		}
		fmt.Fprintf(w, "    attestation issued by %s (%s), signed by key %s\n", f.Issuer, how, attest.ShortID(f.Attestation.KeyID))
		fmt.Fprintf(w, "    artifact sha256:%s (%s): %s\n", f.Attestation.SHA256, d.Artifact.FileName, describeMatch(f.Match.Kind, f.Match.ModelRoot, f.Match.Layers))
		if f.Match.Kind == ociattest.MatchModelRoot {
			fmt.Fprintln(w, "    "+notCoveredModelRoot(f.Match.ModelRoot, f.Match.Layers))
		}
		fmt.Fprintf(w, "    promotion %s, %d check(s), document %s\n", d.PromotionAuthorization.State, len(d.Checks), d.Verification.DocumentHash)
		if pa := d.PromotionAuthorization; pa.State == "authorized_with_conditions" {
			if len(pa.AcceptedSurfaces) > 0 || pa.Signed() {
				switch {
				case f.Acceptance != nil:
					fmt.Fprintf(w, "    acceptance verified: %s, acceptor key %s, until %s, of %s\n", f.Acceptance.AcceptedBy, attest.ShortID(f.Acceptance.KeyID), f.Acceptance.Expires, strings.Join(f.Acceptance.AcceptedSurfaces, ", "))
				case !pa.Signed():
					fmt.Fprintf(w, "    acceptance by %s is UNSIGNED (named at scan time)\n", pa.AcceptedBy)
				case !acceptorsGiven:
					fmt.Fprintf(w, "    acceptance by %s is signed; pass --acceptors <key.pub|dir> to verify it\n", pa.AcceptedBy)
				}
			}
			if len(pa.ReviewedLeads) > 0 || pa.HasLeadReview() {
				switch {
				case f.LeadReview != nil:
					fmt.Fprintf(w, "    LEAD review verified: %s, reviewer key %s, until %s, of %s\n", f.LeadReview.ReviewedBy, attest.ShortID(f.LeadReview.KeyID), f.LeadReview.Expires, strings.Join(f.LeadReview.ReviewedLeads, ", "))
				case !reviewersGiven:
					fmt.Fprintf(w, "    LEAD review by %s is signed; pass --reviewers <key.pub|dir> to verify it\n", pa.ReviewedBy)
				}
			}
		}
		if f.Bundle != nil {
			fmt.Fprintf(w, "    Sigstore bundle copy for cosign-based verifiers: %s\n", f.Bundle.Digest)
		} else {
			fmt.Fprintln(w, "    no Sigstore bundle copy found: cosign-based verifiers will not find this binding")
		}
	}
	if res.Unchecked > 0 {
		fmt.Fprintf(w, "  %d more Socair referrer(s) listed and not checked (at most %d are)\n", res.Unchecked, ociattest.MaxReferrers)
	}
	if n > 0 {
		fmt.Fprintln(w, "  not covered: the manifest's config blob, and anything a consumer reads from outside the layers")
	}
}
