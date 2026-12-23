# socair-sigstore

The optional Sigstore keyless signing and verification helper for Socair. It
verifies OpenSSF Model Signing (OMS) publisher signatures and Socair
attestation bundles offline against a trust root and identity policy, and signs
Socair attestations in optional private or public keyless Sigstore modes
(`socair sign --sigstore <private|public>`, `docs/sigstore-signing.md`).

It is a separate Go module, built and shipped apart from `socair`, so the
scanner's default build keeps its four vendored dependencies; this one carries
`sigstore-go` and about 70 modules in its own `vendor/`. Socair runs it only
when it is configured. Without it, a keyless signature is reported "present,
not verified".

## Build

```
cd tools/socair-sigstore
go build -mod=vendor -o ../../bin/socair-sigstore .
```

This writes the binary to `bin/` at the repository root, which git ignores.
The build fetches nothing; it works air-gapped like `socair`. Releases also
carry it prebuilt, as `socair-sigstore_<version>_<os>_<arch>`, checked the
same way as `socair` (see `docs/verify-release.md`).

## Configure the scanner

```
export SOCAIR_SIGSTORE_VERIFIER=/usr/local/bin/socair-sigstore
export SOCAIR_SIGSTORE_TRUSTED_ROOT=/etc/socair/trusted_root.json
export SOCAIR_SIGSTORE_IDENTITIES=/etc/socair/sigstore-identities
```

- `SOCAIR_SIGSTORE_TRUSTED_ROOT` is a Sigstore `trusted_root.json`: the Fulcio
  certificate authorities, Rekor and certificate-transparency log keys, and
  timestamp authorities, with their validity windows. For the public-good
  instance, fetch it on a connected machine (for example `cosign trusted-root
  create` or from the Sigstore TUF repository) and carry it in. Refresh it when
  Sigstore rotates keys.
- `SOCAIR_SIGSTORE_IDENTITIES` names the signers you accept, one per line, as
  the OIDC issuer then the certificate subject; either may be `regexp:<re>`:

  ```
  # issuer                                   subject
  https://token.actions.githubusercontent.com  https://github.com/acme/models/.github/workflows/release.yml@refs/heads/main
  https://accounts.google.com                  regexp:^releases@acme\.com$
  ```

  The policy is required. Anyone can sign keylessly with an account at a
  public OIDC provider, so a keyless signature with no identity policy proves
  nothing about who published the model.

## What it decides

| Bundle | Verdict |
|---|---|
| Signer in the policy; certificate chains to the trust root with its CT proof; signature in the transparency log, made while the certificate was valid | verified |
| Signer in the policy, but any of that does not hold | invalid |
| Signer not in the policy, or not a keyless bundle | unverified |

It verifies the signature over the DSSE envelope only. Socair reads the
signed OMS manifest from the same bytes and checks it against the model's
files itself.

## Protocol

One JSON request on stdin, one JSON response on stdout:

Verify (default when `"action"` is omitted or `"verify"`):

```
{"action": "verify", "bundle": "<base64>", "trusted_root": "<path>", "identities": [{"issuer": "...", "san": "..."}], "require_tlog": true}
{"state": "verified" | "invalid" | "unverified", "signer": "<subject> (<issuer>)", "detail": "..."}
```

`require_tlog` defaults to `true` and requires a verified transparency-log
inclusion proof; set it to `false` only for private Sigstore deployments using
an RFC 3161 Timestamp Authority without Rekor.

Sign (`"action": "sign"`):

```
{"action": "sign", "mode": "public" | "private", "payload_type": "application/vnd.in-toto+json", "payload": "<base64>", "oidc_token": "<jwt>", "fulcio_url": "...", "rekor_url": "...", "tsa_url": "...", "trusted_root": "<optional path>", "skip_tlog": false}
{"bundle": "<base64 Sigstore v0.3 bundle>", "signer": "<subject> (<issuer>)"}
```

A malformed request exits 2 with the reason on stderr.

Socair runs it with no arguments and an empty environment, so nothing of
Socair's, such as `HF_TOKEN`, reaches it; it verifies offline from the
request and needs nothing more. Socair reads at most 64 KiB of its answer
and refuses a longer one. `docs/provenance-bundle.md` lists the variables it
and its libraries read, and why none is passed.

## Tests

`testdata/` holds keyless OMS signatures from the reference implementation's
own test suite (sigstore/model-transparency, `scripts/tests/v1.*-sigstore`,
signed through IBM's Sigstore OIDC issuer) and the public-good trusted root
from sigstore-go v1.3.0. `go test ./...` verifies them, rejects them for other
identities, and rejects tampered copies.
