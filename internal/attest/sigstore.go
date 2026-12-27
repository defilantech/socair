package attest

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/defilantech/socair/internal/hostpath"
	"github.com/defilantech/socair/internal/report"
)

const (
	// SigstoreModePublic signs with public-good Fulcio and Rekor.
	SigstoreModePublic = "public"
	// SigstoreModePrivate signs with a customer-run Fulcio and Rekor/TSA.
	SigstoreModePrivate = "private"

	sigstoreBundlePrefix  = "application/vnd.dev.sigstore.bundle."
	sigstoreBundleV03Type = "application/vnd.dev.sigstore.bundle.v0.3+json"
	sigstoreMaxAnswer     = 16 << 20
	sigstoreTimeout       = 2 * time.Minute
)

// SigstoreIdentity is one OIDC issuer + certificate subject identity accepted
// by a Sigstore trust policy. Either field may be matched literally or via
// regexp.
type SigstoreIdentity struct {
	Issuer       string `json:"issuer,omitempty"`
	IssuerRegexp string `json:"issuer_regexp,omitempty"`
	SAN          string `json:"san,omitempty"`
	SANRegexp    string `json:"san_regexp,omitempty"`
}

// NewSigstoreIdentity parses one issuer and subject pair. Prefixing either
// side with "regexp:" compiles and stores a regular expression match.
func NewSigstoreIdentity(issuer, subject string) (SigstoreIdentity, error) {
	issuer = strings.TrimSpace(issuer)
	subject = strings.TrimSpace(subject)
	if issuer == "" || subject == "" {
		return SigstoreIdentity{}, errors.New("sigstore identity requires both issuer and subject")
	}
	var id SigstoreIdentity
	if re, ok := strings.CutPrefix(issuer, "regexp:"); ok {
		if re == "" {
			return id, errors.New("sigstore identity issuer regexp is empty")
		}
		if _, err := regexp.Compile(re); err != nil {
			return id, fmt.Errorf("invalid issuer regexp %q: %w", re, err)
		}
		id.IssuerRegexp = re
	} else {
		id.Issuer = issuer
	}
	if re, ok := strings.CutPrefix(subject, "regexp:"); ok {
		if re == "" {
			return id, errors.New("sigstore identity subject regexp is empty")
		}
		if _, err := regexp.Compile(re); err != nil {
			return id, fmt.Errorf("invalid subject regexp %q: %w", re, err)
		}
		id.SANRegexp = re
	} else {
		id.SAN = subject
	}
	return id, nil
}

// FormatLine formats an identity as the two-field line used in
// SOCAIR_SIGSTORE_IDENTITIES and <store>/sigstore/identities.txt.
func (id SigstoreIdentity) FormatLine() string {
	iss := id.Issuer
	if id.IssuerRegexp != "" {
		iss = "regexp:" + id.IssuerRegexp
	}
	san := id.SAN
	if id.SANRegexp != "" {
		san = "regexp:" + id.SANRegexp
	}
	return iss + " " + san
}

// ParseSigstoreIdentities parses a newline-delimited identities policy file
// ("<issuer> <subject>", with # comments and optional "regexp:" prefixes).
func ParseSigstoreIdentities(b []byte) ([]SigstoreIdentity, error) {
	var ids []SigstoreIdentity
	for n, line := range strings.Split(string(b), "\n") {
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if len(fields) != 2 {
			return nil, fmt.Errorf("sigstore identities line %d: want \"<issuer> <subject>\"", n+1)
		}
		id, err := NewSigstoreIdentity(fields[0], fields[1])
		if err != nil {
			return nil, fmt.Errorf("sigstore identities line %d: %w", n+1, err)
		}
		ids = append(ids, id)
	}
	if len(ids) == 0 {
		return nil, errors.New("sigstore identities policy names no signer")
	}
	return ids, nil
}

// LoadSigstoreIdentities reads and parses an identities policy file.
func LoadSigstoreIdentities(path string) ([]SigstoreIdentity, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	ids, err := ParseSigstoreIdentities(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return ids, nil
}

// IsSigstoreBundle reports whether raw is a JSON Sigstore bundle carrying a
// DSSE envelope (as produced by SignSigstore).
func IsSigstoreBundle(raw []byte) bool {
	var probe struct {
		MediaType    string          `json:"mediaType"`
		DSSEEnvelope json.RawMessage `json:"dsseEnvelope"`
	}
	if json.Unmarshal(raw, &probe) != nil {
		return false
	}
	return strings.HasPrefix(probe.MediaType, sigstoreBundlePrefix) && len(bytes.TrimSpace(probe.DSSEEnvelope)) > 0 && string(bytes.TrimSpace(probe.DSSEEnvelope)) != "null"
}

// DefaultSigstoreHelper resolves the socair-sigstore helper binary path:
// SOCAIR_SIGSTORE_VERIFIER, SOCAIR_SIGSTORE_BIN, a sibling next to the
// current executable, or PATH lookup.
func DefaultSigstoreHelper() string {
	for _, k := range []string{"SOCAIR_SIGSTORE_VERIFIER", "SOCAIR_SIGSTORE_BIN"} {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return v
		}
	}
	name := "socair-sigstore"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	if exe, err := os.Executable(); err == nil {
		cand := filepath.Join(filepath.Dir(exe), name)
		if fi, err := os.Stat(cand); err == nil && !fi.IsDir() {
			return cand
		}
	}
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	return ""
}

// SigstoreSignOptions configures optional keyless Sigstore signing.
type SigstoreSignOptions struct {
	Mode        string // "public" or "private"
	HelperBin   string // path to socair-sigstore; defaults via DefaultSigstoreHelper
	OIDCToken   string // OIDC JWT; falls back to SOCAIR_SIGSTORE_OIDC_TOKEN or GitHub Actions ambient OIDC
	FulcioURL   string
	RekorURL    string
	TSAURL      string
	TrustedRoot string
	SkipTlog    bool
	// Issuer optionally names the issuer written into the report header.
	// When empty, it is derived from the OIDC token's subject and issuer.
	Issuer string
}

// SignStatementSigstore signs an arbitrary marshalled in-toto Statement v1
// JSON payload via the optional socair-sigstore helper in public or private
// keyless mode, returning a Sigstore v0.3 bundle JSON and the Fulcio signer
// identity. Used by both SignSigstore (attestations) and ociattest.Attach
// (keyless OCI bindings for Sigstore policy-controller).
func SignStatementSigstore(payload []byte, opts SigstoreSignOptions) ([]byte, string, error) {
	if strings.EqualFold(strings.TrimSpace(os.Getenv("SOCAIR_EGRESS")), "deny") {
		return nil, "", errors.New("sigstore signing is blocked by policy (SOCAIR_EGRESS=deny); use offline Ed25519 key signing (--key) instead")
	}
	if opts.Mode != SigstoreModePublic && opts.Mode != SigstoreModePrivate {
		return nil, "", fmt.Errorf("invalid --sigstore mode %q: want %q or %q", opts.Mode, SigstoreModePrivate, SigstoreModePublic)
	}
	helper := strings.TrimSpace(opts.HelperBin)
	if helper == "" {
		helper = DefaultSigstoreHelper()
	}
	if helper == "" {
		return nil, "", errors.New("sigstore signing requires the socair-sigstore helper binary; build tools/socair-sigstore and set SOCAIR_SIGSTORE_VERIFIER (or pass --sigstore-bin)")
	}
	if fi, err := os.Stat(helper); err != nil || fi.IsDir() {
		return nil, "", fmt.Errorf("sigstore helper %q is not a readable file", filepath.Base(helper))
	}

	token := strings.TrimSpace(opts.OIDCToken)
	if token == "" {
		token = strings.TrimSpace(os.Getenv("SOCAIR_SIGSTORE_OIDC_TOKEN"))
	}
	if token == "" {
		var err error
		token, err = fetchAmbientOIDCToken()
		if err != nil {
			return nil, "", err
		}
	}
	if token == "" {
		return nil, "", errors.New("sigstore keyless signing requires an OIDC ID token: pass --oidc-token, set SOCAIR_SIGSTORE_OIDC_TOKEN, or run in a supported OIDC environment (such as GitHub Actions with id-token: write)")
	}

	rootAbs := strings.TrimSpace(opts.TrustedRoot)
	if rootAbs != "" {
		if abs, err := filepath.Abs(rootAbs); err == nil {
			rootAbs = abs
		}
	}

	reqBytes, err := json.Marshal(map[string]any{
		"action":       "sign",
		"mode":         opts.Mode,
		"payload_type": PayloadType,
		"payload":      base64.StdEncoding.EncodeToString(payload),
		"oidc_token":   token,
		"fulcio_url":   strings.TrimSpace(opts.FulcioURL),
		"rekor_url":    strings.TrimSpace(opts.RekorURL),
		"tsa_url":      strings.TrimSpace(opts.TSAURL),
		"trusted_root": rootAbs,
		"skip_tlog":    opts.SkipTlog,
	})
	if err != nil {
		return nil, "", err
	}

	out, err := runSigstoreHelper(helper, rootAbs, reqBytes, true)
	if err != nil {
		return nil, "", fmt.Errorf("sigstore sign: %w", err)
	}
	var resp struct {
		Bundle string `json:"bundle"`
		Signer string `json:"signer"`
	}
	if err := json.Unmarshal(out, &resp); err != nil || resp.Bundle == "" {
		return nil, "", errors.New("sigstore helper returned an unreadable signing response")
	}
	bundleBytes, err := base64.StdEncoding.DecodeString(resp.Bundle)
	if err != nil || !IsSigstoreBundle(bundleBytes) {
		return nil, "", errors.New("sigstore helper did not return a valid Sigstore DSSE bundle")
	}
	var chk struct {
		MediaType    string `json:"mediaType"`
		DSSEEnvelope *struct {
			PayloadType string `json:"payloadType"`
			Payload     string `json:"payload"`
		} `json:"dsseEnvelope"`
	}
	if err := json.Unmarshal(bundleBytes, &chk); err != nil || chk.DSSEEnvelope == nil {
		return nil, "", errors.New("sigstore helper returned a bundle without dsseEnvelope")
	}
	if chk.MediaType != sigstoreBundleV03Type {
		return nil, "", fmt.Errorf("sigstore helper returned bundle mediaType %q, want %q", chk.MediaType, sigstoreBundleV03Type)
	}
	if chk.DSSEEnvelope.PayloadType != PayloadType {
		return nil, "", fmt.Errorf("sigstore helper returned DSSE payloadType %q, want %q", chk.DSSEEnvelope.PayloadType, PayloadType)
	}
	gotPayload, err := base64.StdEncoding.DecodeString(chk.DSSEEnvelope.Payload)
	if err != nil || !bytes.Equal(gotPayload, payload) {
		return nil, "", errors.New("sigstore helper returned a bundle whose DSSE payload does not match the statement handed to it")
	}
	var pretty bytes.Buffer
	if json.Indent(&pretty, bundleBytes, "", "  ") == nil {
		bundleBytes = pretty.Bytes()
	}
	return bundleBytes, resp.Signer, nil
}

// SignSigstore wraps d in the standard Socair in-toto Statement v1 and signs
// it via the optional socair-sigstore helper in public or private keyless
// mode, returning a Sigstore v0.3 bundle JSON and the Fulcio signer identity.
func SignSigstore(d report.Document, opts SigstoreSignOptions) ([]byte, string, error) {
	if strings.EqualFold(strings.TrimSpace(os.Getenv("SOCAIR_EGRESS")), "deny") {
		return nil, "", errors.New("sigstore signing is blocked by policy (SOCAIR_EGRESS=deny); use offline Ed25519 key signing (--key) instead")
	}
	if opts.Mode != SigstoreModePublic && opts.Mode != SigstoreModePrivate {
		return nil, "", fmt.Errorf("invalid --sigstore mode %q: want %q or %q", opts.Mode, SigstoreModePrivate, SigstoreModePublic)
	}
	if problems := report.Validate(&d); len(problems) != 0 {
		return nil, "", fmt.Errorf("refusing to sign an invalid document: %v", problems)
	}
	sha := d.Artifact.SHA256
	if sha == "" {
		return nil, "", errors.New("refusing to sign a document with no artifact hash (a header-only scan is not an attestation)")
	}

	token := strings.TrimSpace(opts.OIDCToken)
	if token == "" {
		token = strings.TrimSpace(os.Getenv("SOCAIR_SIGSTORE_OIDC_TOKEN"))
	}
	if token == "" {
		var err error
		token, err = fetchAmbientOIDCToken()
		if err != nil {
			return nil, "", err
		}
	}

	issuerLabel := strings.TrimSpace(opts.Issuer)
	if issuerLabel == "" {
		issuerLabel = jwtIdentityLabel(token)
	}
	if issuerLabel == "" {
		issuerLabel = "sigstore (" + opts.Mode + ")"
	}

	d.Verification.SigningMethod = "Sigstore keyless DSSE over an in-toto Statement v1 (" + opts.Mode + ")"
	d.Verification.SignerKeyID = "sigstore:" + opts.Mode
	d.Header.SignerKeyID = d.Verification.SignerKeyID
	d.Issuer.SignedBy = issuerLabel
	d.Issuer.Authority = issuerLabel
	h, err := DocumentHash(d)
	if err != nil {
		return nil, "", err
	}
	d.Verification.DocumentHash = h
	d.Header.DocumentHash = h

	st := Statement{
		Type:          StatementType,
		Subject:       []Subject{{Name: d.Artifact.FileName, Digest: map[string]string{"sha256": sha}}},
		PredicateType: PredicateType,
		Predicate:     d,
	}
	payload, err := json.Marshal(st)
	if err != nil {
		return nil, "", err
	}
	opts.OIDCToken = token
	return SignStatementSigstore(payload, opts)
}

// SigstoreVerifyOptions configures verification of a Sigstore-signed
// attestation bundle. By default (zero value of AllowNoTlog), a verified
// transparency-log inclusion proof is required.
type SigstoreVerifyOptions struct {
	HelperBin   string
	TrustedRoot string
	Identities  []SigstoreIdentity
	// AllowNoTlog permits a private Sigstore bundle verified by an RFC 3161
	// timestamp authority without a Rekor transparency-log inclusion proof.
	// False by default: policy requires a transparency-log inclusion proof.
	AllowNoTlog bool
}

// VerifyStatementSigstore verifies a Sigstore DSSE bundle against
// opts.TrustedRoot and opts.Identities via socair-sigstore, and returns the
// verified in-toto Statement payload bytes and Fulcio signer identity.
func VerifyStatementSigstore(raw []byte, opts SigstoreVerifyOptions) ([]byte, string, error) {
	if !IsSigstoreBundle(raw) {
		return nil, "", verifyErr("input is not a Sigstore DSSE bundle")
	}
	helper := strings.TrimSpace(opts.HelperBin)
	if helper == "" {
		helper = DefaultSigstoreHelper()
	}
	if helper == "" {
		return nil, "", verifyErr("verifying a Sigstore bundle requires the socair-sigstore helper binary (set SOCAIR_SIGSTORE_VERIFIER or pass --sigstore-bin)")
	}
	if fi, err := os.Stat(helper); err != nil || fi.IsDir() {
		return nil, "", verifyErr("sigstore verifier %q is not a readable file", filepath.Base(helper))
	}
	if strings.TrimSpace(opts.TrustedRoot) == "" {
		return nil, "", verifyErr("verifying a Sigstore bundle requires a trusted root (--sigstore-root or SOCAIR_SIGSTORE_TRUSTED_ROOT)")
	}
	if len(opts.Identities) == 0 {
		return nil, "", verifyErr("verifying a Sigstore bundle requires at least one trusted identity")
	}
	rootAbs, err := filepath.Abs(opts.TrustedRoot)
	if err != nil {
		return nil, "", verifyErr("trusted root path: %v", hostpath.Reason(err))
	}
	if b, err := os.ReadFile(rootAbs); err != nil || !json.Valid(b) {
		return nil, "", verifyErr("trusted root %q is not readable JSON", filepath.Base(opts.TrustedRoot))
	}

	requireTlog := !opts.AllowNoTlog
	reqBytes, err := json.Marshal(map[string]any{
		"action":       "verify",
		"bundle":       base64.StdEncoding.EncodeToString(raw),
		"trusted_root": rootAbs,
		"identities":   opts.Identities,
		"require_tlog": requireTlog,
	})
	if err != nil {
		return nil, "", verifyErr("encode verify request: %v", err)
	}

	out, err := runSigstoreHelper(helper, rootAbs, reqBytes, false)
	if err != nil {
		return nil, "", verifyErr("sigstore verification failed: %v", err)
	}
	var verdict struct {
		State  string `json:"state"`
		Signer string `json:"signer"`
		Detail string `json:"detail"`
	}
	if err := json.Unmarshal(out, &verdict); err != nil {
		return nil, "", verifyErr("sigstore verifier returned an unreadable verdict")
	}
	if verdict.State != "verified" {
		if verdict.Signer != "" && verdict.Detail != "" {
			return nil, "", verifyErr("sigstore bundle %s for %s: %s", verdict.State, verdict.Signer, verdict.Detail)
		}
		if verdict.Detail != "" {
			return nil, "", verifyErr("sigstore bundle %s: %s", verdict.State, verdict.Detail)
		}
		return nil, "", verifyErr("sigstore bundle %s", verdict.State)
	}

	// Independently decode the signed DSSE payload from the exact same bundle
	// bytes verified above.
	var b struct {
		DSSEEnvelope *struct {
			PayloadType string `json:"payloadType"`
			Payload     string `json:"payload"`
		} `json:"dsseEnvelope"`
	}
	if err := json.Unmarshal(raw, &b); err != nil || b.DSSEEnvelope == nil {
		return nil, "", verifyErr("bundle lacks dsseEnvelope")
	}
	if b.DSSEEnvelope.PayloadType != PayloadType {
		return nil, "", verifyErr("unexpected DSSE payloadType %q, want %q", b.DSSEEnvelope.PayloadType, PayloadType)
	}
	payloadBytes, err := base64.StdEncoding.DecodeString(b.DSSEEnvelope.Payload)
	if err != nil {
		return nil, "", verifyErr("invalid base64 DSSE payload: %v", err)
	}
	return payloadBytes, verdict.Signer, nil
}

// VerifySigstore verifies a Sigstore bundle carrying a Socair attestation
// against opts.TrustedRoot and opts.Identities via socair-sigstore, then
// independently parses and validates the Socair in-toto Statement and
// report.Document from the same bundle bytes.
func VerifySigstore(raw []byte, opts SigstoreVerifyOptions) (*Verified, error) {
	if v := bareReport(raw); v != "" {
		return nil, verifyErr("this is an unsigned report (%s), not a signed attestation", v)
	}
	payloadBytes, signer, err := VerifyStatementSigstore(raw, opts)
	if err != nil {
		return nil, err
	}

	var st struct {
		Type          string          `json:"_type"`
		Subject       []Subject       `json:"subject"`
		PredicateType string          `json:"predicateType"`
		Predicate     json.RawMessage `json:"predicate"`
	}
	dec := json.NewDecoder(bytes.NewReader(payloadBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&st); err != nil {
		return nil, verifyErr("payload is not a valid in-toto statement: %v", err)
	}
	if st.Type != StatementType {
		return nil, verifyErr("statement type %q, want %q", st.Type, StatementType)
	}
	if st.PredicateType != PredicateType {
		return nil, verifyErr("predicate type %q, want %q", st.PredicateType, PredicateType)
	}
	if len(st.Subject) != 1 {
		return nil, verifyErr("want one statement subject, got %d", len(st.Subject))
	}
	sha := strings.ToLower(strings.TrimSpace(st.Subject[0].Digest["sha256"]))
	if len(sha) != 64 {
		return nil, verifyErr("statement subject sha256 %q is not 64 hex chars", sha)
	}
	for _, c := range sha {
		if !('0' <= c && c <= '9' || 'a' <= c && c <= 'f') {
			return nil, verifyErr("statement subject sha256 %q is not lowercase hex", sha)
		}
	}

	var d report.Document
	pdec := json.NewDecoder(bytes.NewReader(st.Predicate))
	pdec.DisallowUnknownFields()
	if err := pdec.Decode(&d); err != nil {
		if strings.Contains(err.Error(), "json: unknown field") {
			return nil, verifyErr("predicate has a field this socair does not know (%v); it was likely signed by a newer socair, so verify it with that version or a newer one", err)
		}
		return nil, verifyErr("predicate is not a Socair report document: %v", err)
	}
	if d.Artifact.SHA256 != sha {
		return nil, verifyErr("statement subject %s and document artifact %s disagree", sha, d.Artifact.SHA256)
	}
	h, err := DocumentHash(d)
	if err != nil {
		return nil, verifyErr("hash document: %v", err)
	}
	if h != d.Verification.DocumentHash {
		return nil, verifyErr("document hash %s does not match the recorded %s", h, d.Verification.DocumentHash)
	}
	if problems := report.Validate(&d); len(problems) != 0 {
		return nil, verifyErr("document does not validate: %v", problems)
	}
	return &Verified{
		Document:       d,
		KeyID:          "sigstore:" + signer,
		SHA256:         sha,
		Sigstore:       true,
		SignerIdentity: signer,
	}, nil
}

func runSigstoreHelper(bin, rootAbs string, req []byte, allowNetworkEnv bool) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), sigstoreTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin)
	env := helperEnv(allowNetworkEnv)
	cmd.Env = env
	cmd.Stdin = bytes.NewReader(req)
	var stdout limitedBuf
	stdout.max = sigstoreMaxAnswer
	var stderr hostpath.Stderr
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	cmd.WaitDelay = 2 * time.Second
	err := cmd.Run()
	if stdout.over {
		return nil, fmt.Errorf("helper output exceeded %d bytes", sigstoreMaxAnswer)
	}
	if err != nil {
		var names hostpath.Names
		names.Base(bin)
		names.Base(filepath.Dir(bin))
		if rootAbs != "" {
			names.Base(rootAbs)
		}
		names.Env(env)
		msg := stderr.Quote(&names, 400)
		if msg != "" {
			return nil, fmt.Errorf("%s: %s", hostpath.Reason(err), msg)
		}
		return nil, errors.New(hostpath.Reason(err))
	}
	return stdout.buf.Bytes(), nil
}

func helperEnv(allowNetworkEnv bool) []string {
	env := []string{}
	allow := map[string]bool{}
	if runtime.GOOS == "windows" {
		allow["SYSTEMROOT"] = true
		allow["WINDIR"] = true
	}
	if allowNetworkEnv {
		for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy", "SSL_CERT_FILE", "SSL_CERT_DIR"} {
			allow[k] = true
		}
	}
	for _, kv := range os.Environ() {
		if k, _, _ := strings.Cut(kv, "="); allow[k] || (runtime.GOOS == "windows" && allow[strings.ToUpper(k)]) {
			env = append(env, kv)
		}
	}
	return env
}

type limitedBuf struct {
	buf  bytes.Buffer
	max  int
	over bool
}

func (b *limitedBuf) Write(p []byte) (int, error) {
	if b.over || b.buf.Len()+len(p) > b.max {
		b.over = true
		return 0, errors.New("output limit exceeded")
	}
	return b.buf.Write(p)
}

func jwtIdentityLabel(tok string) string {
	parts := strings.Split(tok, ".")
	if len(parts) < 2 {
		return ""
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	var claims struct {
		Iss   string `json:"iss"`
		Sub   string `json:"sub"`
		Email string `json:"email"`
	}
	if json.Unmarshal(raw, &claims) != nil {
		return ""
	}
	subj := claims.Email
	if subj == "" {
		subj = claims.Sub
	}
	if subj != "" && claims.Iss != "" {
		return subj + " (" + claims.Iss + ")"
	}
	return subj
}

// fetchAmbientOIDCToken retrieves an OIDC ID token in GitHub Actions when
// ACTIONS_ID_TOKEN_REQUEST_URL and ACTIONS_ID_TOKEN_REQUEST_TOKEN are present.
func fetchAmbientOIDCToken() (string, error) {
	reqURL := strings.TrimSpace(os.Getenv("ACTIONS_ID_TOKEN_REQUEST_URL"))
	bearer := strings.TrimSpace(os.Getenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN"))
	if reqURL == "" || bearer == "" {
		return "", nil
	}
	u, err := url.Parse(reqURL)
	if err != nil {
		return "", fmt.Errorf("invalid ACTIONS_ID_TOKEN_REQUEST_URL: %w", err)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return "", fmt.Errorf("ACTIONS_ID_TOKEN_REQUEST_URL must use https (got %q)", u.Scheme)
	}
	q := u.Query()
	q.Set("audience", "sigstore")
	u.RawQuery = q.Encode()
	req, err := http.NewRequest(http.MethodGet, u.String(), nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	client := &http.Client{
		Timeout: 15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("redirects are not permitted when fetching ambient OIDC token")
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("fetch ambient OIDC token: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("fetch ambient OIDC token: HTTP %d", resp.StatusCode)
	}
	var out struct {
		Value string `json:"value"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil {
		return "", fmt.Errorf("decode ambient OIDC token: %w", err)
	}
	return strings.TrimSpace(out.Value), nil
}
