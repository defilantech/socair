# Optional Sigstore signing modes

Air-gapped Ed25519 key-based signing (`socair sign --key <op.key> --report <report.json>`)
remains Socair's default and requires no network, no certificate authority, and
no transparency log.

For connected environments, Socair also supports two optional keyless Sigstore
signing modes using the separate `socair-sigstore` helper binary
(`tools/socair-sigstore/`), keeping Sigstore dependencies out of the core
`socair` binary:

- **Private Sigstore** (`--sigstore private`): signs against a customer-run
  Fulcio CA and Rekor transparency log (or an RFC 3161 Timestamp Authority).
- **Public keyless** (`--sigstore public`): signs against Sigstore's public-good
  Fulcio and Rekor instances using an OIDC identity (for example, GitHub Actions
  with `id-token: write`).

Both modes wrap the exact same Socair in-toto Statement v1
(`https://socair.ai/attestation/v1`) in a Sigstore v0.3 bundle
(`application/vnd.dev.sigstore.bundle.v0.3+json`).

## Prerequisites

Build or install the `socair-sigstore` helper binary (shipped alongside `socair`
on releases; see `tools/socair-sigstore/README.md`) and point Socair at it with
`SOCAIR_SIGSTORE_VERIFIER` (or `--sigstore-bin`, or place it next to `socair`
on `PATH`):

```
cd tools/socair-sigstore
go build -mod=vendor -o ../../bin/socair-sigstore .
export SOCAIR_SIGSTORE_VERIFIER=$PWD/../../bin/socair-sigstore
```

`SOCAIR_EGRESS=deny` blocks Sigstore signing and directs you back to offline
`--key` signing.

## Signing

### Public keyless

```
socair sign --sigstore public \
  --report report.json \
  --out report.sigstore.json
```

In GitHub Actions (when `ACTIONS_ID_TOKEN_REQUEST_URL` and
`ACTIONS_ID_TOKEN_REQUEST_TOKEN` are present), Socair requests an ambient OIDC
ID token for audience `sigstore` automatically. Outside GitHub Actions, supply a
token via `--oidc-token <jwt>` or `SOCAIR_SIGSTORE_OIDC_TOKEN`.

### Private Sigstore

```
socair sign --sigstore private \
  --report report.json \
  --fulcio-url https://fulcio.corp.example \
  --rekor-url https://rekor.corp.example \
  --oidc-token "$OIDC_JWT" \
  --trusted-root /etc/socair/trusted-root.json \
  --out report.sigstore.json
```

Environment equivalents: `SOCAIR_SIGSTORE_FULCIO_URL`,
`SOCAIR_SIGSTORE_REKOR_URL`, `SOCAIR_SIGSTORE_TSA_URL`,
`SOCAIR_SIGSTORE_OIDC_TOKEN`, and `SOCAIR_SIGSTORE_TRUSTED_ROOT`.

For a private Sigstore deployment running Fulcio with an RFC 3161 Timestamp
Authority and no Rekor log, pass `--tsa-url <url> --skip-tlog`. Public keyless
mode always logs to Rekor and refuses `--skip-tlog`.

## Verifying

`socair verify` auto-detects Sigstore bundles and verifies them offline against
your trusted root and identity policy:

```
socair verify report.sigstore.json \
  --sigstore-root /etc/socair/trusted-root.json \
  --sigstore-issuer https://token.actions.githubusercontent.com \
  --sigstore-subject "https://github.com/acme/models/.github/workflows/release.yml@refs/heads/main" \
  --artifact model.gguf
```

You can also pass a multi-line identities file (`--sigstore-identities <file>`
or `SOCAIR_SIGSTORE_IDENTITIES`, using `<issuer> <subject>` per line with
optional `regexp:` prefixes), or verify against an airlock store (`--store`).

### Verification rules

- **Identity policy is required.** A bundle whose certificate identity is not
  listed in the trust policy is refused.
- **Transparency-log inclusion proof is required by default.** A bundle that
  verifies cryptographically against a Fulcio certificate and timestamp
  authority, or carries only a Rekor inclusion promise (SET) without a Merkle
  inclusion proof, is refused unless `--allow-no-tlog` (or a store configured
  with `--allow-no-tlog`) explicitly allows TSA-only verification.
- **Independent statement and document validation.** After `socair-sigstore`
  verifies the certificate chain, identity, transparency log, and DSSE
  signature, `socair` independently decodes the in-toto Statement v1 from the
  same bundle bytes, checks `DocumentHash`, and runs `report.Validate`.

## Airlock trust policy

An airlock store can trust Sigstore certificate identities alongside (or instead
of) Ed25519 public keys:

```
socair airlock trust add --identity \
  --issuer https://token.actions.githubusercontent.com \
  --subject "https://github.com/acme/models/.github/workflows/release.yml@refs/heads/main" \
  --trusted-root /etc/socair/trusted-root.json \
  --store /var/lib/socair/store
```

This stores `trusted-root.json`, `identities.txt`, and `policy.json`
(`{"require_tlog": true}` by default) under `<store>/sigstore/` and records a
`trust` entry in `log.jsonl`. `socair airlock promote`, `socair verify --store`,
`serve-hub`, and `serve-oci` then admit models attested by those identities
using the same promotion gate rules as Ed25519-signed attestations.
