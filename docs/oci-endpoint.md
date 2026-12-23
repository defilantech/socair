# The OCI distribution endpoint

`socair airlock serve-oci` serves the [airlock](airlock.md)'s clean store to
inference servers and OCI clients over a read-only subset of the OCI
Distribution Specification v1.1 and the Referrers API. A client pulling from it
receives the promoted bytes of models the store admits as CNCF ModelPack raw
artifacts, with each model's signed Socair attestation discoverable via the
Referrers API, and nothing else the store holds.

```
socair airlock serve-oci [--addr 127.0.0.1:8082] [--allow-public] [--authorized-only] [--store <path>]

oras pull --plain-http 127.0.0.1:8082/org/model:latest
oras discover --plain-http 127.0.0.1:8082/org/model:latest
```

Like [`socair airlock serve-hub`](hub-endpoint.md), it is a separate listener
and a separate process from `socair serve`. It never writes to the store or to
`log.jsonl`, and it holds no signing key. On Kubernetes it runs in its own
sidecar container with the store mounted read-only ([Kubernetes](#kubernetes)).

## What it serves

An entry is served only while the store admits it, re-derived on every request
by `Store.AdmittedEntry`:

- its attestation verifies against `trusted-keys/`, names this entry's hash,
  and its promotion state crosses the gate;
- a conditional promotion's signed acceptance verifies against
  `acceptor-keys/` and has not expired (and any internal LEAD review verifies
  against `reviewer-keys/` and has not expired). `--authorized-only` refuses
  conditional promotions;
- no recheck has flagged it, and its `recheck.json` can be read.

A staged artifact in `incoming/`, a withheld attestation, an expired
acceptance, an unverified attestation, and a flagged model are never served.
Each answers as an unknown repository or manifest (404, `NAME_UNKNOWN` or
`MANIFEST_UNKNOWN`); the reason goes to stderr only.

Of a served model, only the files listed in its verified attestation are
reachable as layer blobs. Files are opened beneath `clean/<hash>/` through
Go's `os.Root`, refusing any symlink anywhere on the path and refusing anything
that is not a regular file. `incoming/`, `log.jsonl`, trust keys, and other
clean entries are never reachable.

## Repositories and tags

OCI repository names must be lowercase. Each admitted entry is exposed under:

| Repository | Which models | Example |
|---|---|---|
| `<org>/<name>` (lowercased) | an entry whose attestation records a `repo_url` with a valid two-segment name | `qwen/qwen3-8b` |
| `sha256/<hash>` | every admitted entry, by its attestation subject (file SHA-256 or model directory manifest digest) | `sha256/03639bb7...` |

Tags served for a repository:

| Tag | Resolves to |
|---|---|
| `latest` | the repository's admitted entry when there is exactly one; returns `409 Conflict` if multiple admitted entries share the repository |
| `<40-hex commit>` | the single admitted entry recording that commit (or `409 Conflict` if several share it) |
| `<64-hex hash>` | that exact admitted entry alone |
| `sha256-<64-hex>` | referrers tag schema fallback returning the OCI Image Index of referrers for manifest `sha256:<64-hex>` |

Every manifest served corresponds 1-to-1 with one admitted entry and its
verified attestation, so `ociattest.MatchLayers` always matches the manifest's
layers against the attestation's files.

## Manifests and referrers

Each admitted entry is presented as a deterministic OCI Image Manifest
(`application/vnd.oci.image.manifest.v1+json`) with CNCF ModelPack v1 media
types:

- `artifactType`: `application/vnd.cncf.model.manifest.v1+json`
- `config`: `application/vnd.cncf.model.config.v1+json` (metadata derived
  solely from the verified attestation)
- `layers`: one uncompressed raw layer per attested file (`weight`,
  `weight.config`, `doc`, or `code` under `application/vnd.cncf.model.*.v1.raw`),
  with both `org.cncf.model.filepath` and `org.opencontainers.image.title` set
  to the file's relative path

Beside every model manifest, `GET /v2/<name>/referrers/<manifest-digest>` (and
the `sha256-<hex>` referrers tag) returns an OCI Image Index listing a referrer
manifest (`artifactType: application/vnd.dsse.envelope.v1+json`) whose single
layer is the entry's verified `attestation.dsse.json` envelope, byte for byte.
Querying `?artifactType=...` filters the index and sets
`OCI-Filters-Applied: artifactType`.

Because the OCI endpoint is read-only and holds no private signing key, it
serves the operator's existing signed `attestation.dsse.json` rather than
minting an OCI binding on the fly. A consumer pulls the model layers and the
referrer's DSSE envelope and verifies them offline with `socair verify`.

## Endpoints

| Request | Answer |
|---|---|
| `GET` / `HEAD /v2/` | `200`, `Docker-Distribution-API-Version: registry/2.0`, `{}` |
| `GET` / `HEAD /v2/_catalog` | admitted repositories (`?n=`, `?last=`, `Link` pagination) |
| `GET` / `HEAD /v2/{name}/tags/list` | admitted tags for `{name}` (`?n=`, `?last=`, `Link` pagination) |
| `GET` / `HEAD /v2/{name}/manifests/{ref}` | ModelPack manifest, referrer manifest (by digest), or referrers index (`sha256-<hex>`) |
| `GET` / `HEAD /v2/{name}/blobs/{digest}` | model file, config, empty descriptor, or attestation envelope (`Range` supported) |
| `GET` / `HEAD /v2/{name}/referrers/{digest}` | OCI Image Index of referrers (`?artifactType=...`) |
| `GET` / `HEAD /api/health` | `200` while the clean store and trust keys are readable |

Every method other than `GET` and `HEAD` returns `405 Method Not Allowed` with
`Allow: GET, HEAD`. A blob digest belonging to another repository is not
served under an unrelated repository (`404 BLOB_UNKNOWN`).

## Integrity and access

- Whole file blob downloads are hashed as they stream, and the final byte is
  sent only if the full SHA-256 matches the attested digest; otherwise the
  transfer aborts short of `Content-Length`.
- Range requests are served only after a whole-file hash pass has confirmed
  the file's identity, size, and modification time.
- The endpoint has no authentication: it binds loopback (`127.0.0.1:8082`) by
  default, rejects non-loopback `Host` headers on loopback binds (preventing
  DNS rebinding), and refuses non-loopback addresses without `--allow-public`.

## Kubernetes

`oci.enabled=true` in `charts/socair` runs `socair airlock serve-oci` as a
sidecar container mounting `/store` read-only behind its own ClusterIP Service
(`<release>-socair-oci`, port `8082`). The NetworkPolicy admits only
`oci.ingressFrom` (by default, pods labelled `socair.ai/oci-client=true` in
namespaces labelled the same way). See
[kubernetes.md](kubernetes.md#serving-models-to-inference-servers).
