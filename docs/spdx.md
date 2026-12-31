# SPDX 3.0.1 AI Profile Export

Socair exports an [SPDX 3.0.1](https://spdx.github.io/spdx-spec/v3.0.1/) JSON-LD
Bill of Materials (`Core`, `Software`, and `AI` profiles) derived strictly from
a validated `socair.report/v1` document.

Nothing is invented or guessed: fields the report does not establish (such as
training datasets, license when sources disagree, or unpinned upstream commits)
are omitted, and every check row's exact status (including `NOT_TESTED` gaps
and `out_of_scope.not_run` checks) travels as an `Annotation` on the root
`ai_AIPackage`.

## Commands

Render from a verified attestation:

```bash
socair render --attestation r.dsse.json --trusted op.pub --spdx bom.spdx.json
```

Render unsigned from a saved report or direct scan:

```bash
socair render --report r.json --spdx bom.spdx.json
socair scan <path> --format spdx > bom.spdx.json
```

Sign and verify an SPDX 3.0.1 AI-BOM bound to the attested artifact's SHA-256
(using the same key that signed the attestation):

```bash
socair sign --key op.key --bom --attestation r.dsse.json --spdx bom.spdx.json --out bom.spdx.dsse.json
socair verify --bom bom.spdx.dsse.json --trusted op.pub --artifact <path> --spdx verified.spdx.json
```

HTTP API:

```bash
POST /api/render   {"report": <socair.report/v1>, "format": "spdx"}
```

## Mapping from `socair.report/v1`

| SPDX 3.0.1 element | Source in `socair.report/v1` |
|---|---|
| `CreationInfo` (`specVersion: "3.0.1"`) | `header.issued_utc`, `header.issued_by`, `header.engine_version`, `header.check_set_version` |
| `SpdxDocument` (`profileConformance: ["core", "software", "ai"]`) | Deterministic `urn:spdx:socair:<uuid>` namespace derived from document identity and hash |
| `ai_AIPackage` (root element) | `artifact.name`, `artifact.sha256` (`verifiedUsing`), `artifact.format`, `artifact.architecture`, `artifact.upstream_url`, pinned `artifact.commit_sha` (`pkg:huggingface/...` PURL), `verification.document_hash` (`ExternalRef`), `assessment.bounded_statement`, `out_of_scope.does_not_certify` |
| `software_File` + `contains` relationship | Every entry in `artifact.files` (or the single scanned artifact file) with SHA-256, role, and byte size |
| `simplelicensing_LicenseExpression` + `hasDeclaredLicense` | `artifact.license.id` mapped to SPDX ID only when unambiguous (`!disagreement`) |
| `derivedFrom` relationship | `artifact.base_models` explicitly annotated as unverified metadata claims |
| `Annotation` (`annotationType: "review"` / `"other"`) | Every check row in `checks[]` (exact status and notes) and every entry in `out_of_scope.not_run` |

## Signed BOM vs. Attestation

A signed SPDX 3.0.1 BOM uses the in-toto predicate type
`https://spdx.dev/Document/v3.0.1` and binds the statement subject to the
`ai_AIPackage` `verifiedUsing` SHA-256. Like a signed CycloneDX BOM, it is an
inventory, never a promotion ticket: `socair verify` (without `--bom`) and
`socair airlock promote` refuse it.
