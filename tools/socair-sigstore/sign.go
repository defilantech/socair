package main

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"net/http"
	"time"

	"github.com/sigstore/sigstore-go/pkg/fulcio/certificate"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/sign"
	"google.golang.org/protobuf/encoding/protojson"
)

const (
	defaultPublicFulcioURL = "https://fulcio.sigstore.dev"
	defaultPublicRekorURL  = "https://rekor.sigstore.dev"
)

// SignRequest is what socair sends to mint a keyless Sigstore v0.3 bundle
// over a DSSE payload (Socair's in-toto Statement v1).
type SignRequest struct {
	Action      string `json:"action"`
	Mode        string `json:"mode"` // "public" or "private"
	PayloadType string `json:"payload_type"`
	Payload     string `json:"payload"` // base64 bytes
	OIDCToken   string `json:"oidc_token"`
	FulcioURL   string `json:"fulcio_url,omitempty"`
	RekorURL    string `json:"rekor_url,omitempty"`
	TSAURL      string `json:"tsa_url,omitempty"`
	TrustedRoot string `json:"trusted_root,omitempty"`
	SkipTlog    bool   `json:"skip_tlog,omitempty"`
}

// SignResponse is the freshly minted Sigstore bundle and the certificate
// identity Fulcio issued for it.
type SignResponse struct {
	Bundle string `json:"bundle"` // base64 Sigstore v0.3 bundle JSON
	Signer string `json:"signer"` // "<san> (<issuer>)"
}

// signHTTPTransport is overridden in tests to inject a custom HTTP transport
// if needed; nil uses http.DefaultTransport.
var signHTTPTransport http.RoundTripper

// Sign mints a Sigstore v0.3 bundle over req.Payload in either "public"
// (public-good Fulcio + Rekor) or "private" (customer-run Fulcio + Rekor/TSA)
// mode.
func Sign(req SignRequest) (SignResponse, error) {
	if req.PayloadType == "" || req.Payload == "" {
		return SignResponse{}, fmt.Errorf("%w: payload_type and payload are required", errConfig)
	}
	payload, err := base64.StdEncoding.DecodeString(req.Payload)
	if err != nil {
		return SignResponse{}, fmt.Errorf("%w: payload is not base64", errConfig)
	}
	if req.OIDCToken == "" {
		return SignResponse{}, fmt.Errorf("%w: oidc_token is required for keyless signing", errConfig)
	}

	fulcioURL := req.FulcioURL
	rekorURL := req.RekorURL
	switch req.Mode {
	case "public":
		if req.SkipTlog {
			return SignResponse{}, fmt.Errorf("%w: skip_tlog is not allowed in public keyless mode", errConfig)
		}
		if fulcioURL == "" {
			fulcioURL = defaultPublicFulcioURL
		}
		if rekorURL == "" {
			rekorURL = defaultPublicRekorURL
		}
	case "private":
		if fulcioURL == "" {
			return SignResponse{}, fmt.Errorf("%w: private Sigstore mode requires fulcio_url", errConfig)
		}
		if rekorURL == "" && req.TSAURL == "" {
			return SignResponse{}, fmt.Errorf("%w: private Sigstore mode requires rekor_url or tsa_url", errConfig)
		}
		if rekorURL == "" && !req.SkipTlog {
			return SignResponse{}, fmt.Errorf("%w: private Sigstore mode without rekor_url requires skip_tlog=true and tsa_url", errConfig)
		}
	default:
		return SignResponse{}, fmt.Errorf("%w: mode must be \"public\" or \"private\", got %q", errConfig, req.Mode)
	}

	keypair, err := sign.NewEphemeralKeypair(nil)
	if err != nil {
		return SignResponse{}, fmt.Errorf("create ephemeral keypair: %w", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	opts := sign.BundleOptions{
		Context: ctx,
		CertificateProvider: sign.NewFulcio(&sign.FulcioOptions{
			BaseURL:   fulcioURL,
			Timeout:   30 * time.Second,
			Retries:   1,
			Transport: signHTTPTransport,
			UserAgent: "socair-sigstore/" + version,
		}),
		CertificateProviderOptions: &sign.CertificateProviderOptions{
			IDToken: req.OIDCToken,
		},
	}

	if rekorURL != "" && !req.SkipTlog {
		opts.TransparencyLogs = append(opts.TransparencyLogs, sign.NewRekor(&sign.RekorOptions{
			BaseURL:   rekorURL,
			Timeout:   30 * time.Second,
			Retries:   1,
			Transport: signHTTPTransport,
			UserAgent: "socair-sigstore/" + version,
		}))
	}
	if req.TSAURL != "" {
		opts.TimestampAuthorities = append(opts.TimestampAuthorities, sign.NewTimestampAuthority(&sign.TimestampAuthorityOptions{
			URL:       req.TSAURL,
			Timeout:   30 * time.Second,
			Retries:   1,
			Transport: signHTTPTransport,
			UserAgent: "socair-sigstore/" + version,
		}))
	}
	if req.TrustedRoot != "" {
		tr, err := root.NewTrustedRootFromPath(req.TrustedRoot)
		if err != nil {
			return SignResponse{}, fmt.Errorf("%w: trusted root: %v", errConfig, err)
		}
		opts.TrustedRoot = tr
	}

	content := &sign.DSSEData{
		Data:        payload,
		PayloadType: req.PayloadType,
	}
	pb, err := sign.Bundle(content, keypair, opts)
	if err != nil {
		return SignResponse{}, fmt.Errorf("sigstore sign: %w", err)
	}

	var signer string
	if cert := pb.GetVerificationMaterial().GetCertificate(); cert != nil {
		if leaf, err := x509.ParseCertificate(cert.GetRawBytes()); err == nil {
			if sum, err := certificate.SummarizeCertificate(leaf); err == nil {
				signer = sum.SubjectAlternativeName + " (" + sum.Extensions.Issuer + ")"
			}
		}
	}

	raw, err := protojson.Marshal(pb)
	if err != nil {
		return SignResponse{}, fmt.Errorf("marshal bundle: %w", err)
	}
	return SignResponse{
		Bundle: base64.StdEncoding.EncodeToString(raw),
		Signer: signer,
	}, nil
}
