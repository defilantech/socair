# Developing Socair

## Build and test

```
go build ./...
go test ./...
```

CI (`.github/workflows/ci.yml`) runs on pushes to `main` and on pull requests:
gofmt, vet, build, and the tests with the race detector; staticcheck,
govulncheck, and a vendor-drift check; short fuzzing of the parsers; the
chat-template check over llama.cpp's real templates; the same build, test, and
supply-chain checks for `tools/socair-sigstore`; and the wizard's check, tests,
and build.

## Layout

- `cmd/socair`: the CLI. A thin caller of the engine, not the product surface.
- `internal/gguf`: the GGUF artifact reader. Produces a `gguf.Manifest`.
- `internal/airlock`: the controlled junction between egress and the clean store. A pull lands in staging; only a promotion crosses.
- `internal/modeldir`: reads a model directory as one artifact (walk, snapshot, manifest digest, chat templates).
- `internal/report`: the report data model, the cross-stack contract.
- `internal/checks/...`: one package per check. Each returns PASS, FAIL, LEAD, or NOT_TESTED with evidence.
- `docs/`: the product artifacts (attestation template, brand, stack) and design docs.
- `testdata/`: golden files. GGUF fixtures are generated in tests, not committed, so they cannot rot silently.

## Scanning large models

A full scan copies the artifact into a private, read-only snapshot and hashes
it while copying; every check reads the snapshot, so the hash in the
attestation is the hash of the bytes that were checked, even if the original
changes mid-scan. For a single file the snapshot needs free space equal to the
file's size. For a model directory, non-weight files, top-level license files,
and signature files stay in the snapshot while each other streamed weight file
is copied, checked, and released before the next, so it needs room for the
retained files plus the largest streamed weight file; classes that
read the whole directory together keep the full copy (Tier 2, a model-path
tensor reference, feed lineage fingerprints, a verified shards-method OMS
signature, or an ONNX file). Set `SOCAIR_SCAN_TMP` to a volume with room. It is
removed when the scan ends.

## Scanning a model directory

`socair scan <dir>` scans a Hugging Face repo checkout or cache snapshot
(`~/.cache/huggingface/hub/models--org--name/snapshots/<commit>`) as one
artifact:

- Every file is snapshotted and hashed; streamed weight files are copied one
  at a time and released after their checks, while non-weight files, top-level
  license files, and signature files stay, so the scratch peak is the retained
  files plus one streamed weight file. Symlinks to files are followed (a cache snapshot is
  built of them); symlinked directories and tool metadata (`.git`, `.cache`,
  `__pycache__`) are excluded and named in the report.
- The subject is the digest of the canonical manifest:
  `socair.modeldir/v1\n` then `<sha256> <size> <path>\n` per file, sorted by
  path. The report lists every file with its hash and role.
  `socair verify --artifact <dir>` recomputes it and names any file added,
  removed, or changed.
- Each weight file runs the structure, inventory, and pickle checks, merged to
  one row per check: the worst result wins, and every file that did not PASS
  is named. A `*.safetensors.index.json` must agree exactly with its shards.
- The chat template comes from `tokenizer_config.json`, `chat_template.json`,
  any `.jinja` file, and each GGUF file's metadata (#294). GGUF files that
  carry the same templates are graded once. When they differ, each version is
  compared with the others as with a reviewed reference
  (`chattemplate.Options.Siblings`): one that renders like another on every
  standard probe but adds a content-conditional branch is a LEAD
  (`quant-template-mismatch`). Any other difference is listed, not judged.
- **Remote code** is a LEAD for the Python a loader would import: a module an
  `auto_map` (any config, any depth), `custom_pipelines`, a sentence-transformers
  `modules.json` or Router, or a diffusers `model_index.json` names; a file a
  loader imports by its path (`custom_generate/generate.py`, and `handler.py`,
  `pipeline.py`, or `code/inference.py` at the root); and every repository file
  those import, transitively. A reference to another repository or outside the
  directory is a LEAD too. Any other `.py` file is listed in the notes, not
  judged (`internal/checks/remotecode`, #254). Two `config.json` fields run
  code without `trust_remote_code` at all (#291): a Hub kernel outside
  `kernels-community` named as the attention implementation FAILs
  (CVE-2026-4372), and a `kernels-community` kernel there, or a truthy
  `trust_remote_code` (CVE-2026-5241), is a LEAD.
- The tokenizer is inspected from `tokenizer.json`, `tokenizer_config.json`,
  `special_tokens_map.json`, and the special-token ids in `config.json` and
  `generation_config.json`; a directory with no `tokenizer.json` is read from
  its top-level `tekken.json` or `tokenizer.model` instead
  (`tokenizer.InspectDir`): inconsistent tables FAIL,
  injected text LEADs, and a repo with none of those files is NOT_TESTED.
  `artifact.tokenizer_hash` is the SHA-256 of the tokenizer file read.
- An adapter (`adapter_config.json`) names its base model as a separate
  artifact that needs its own attestation.
- `airlock pull --repo` (pinned to a commit or digest) stages a whole repo,
  verified file by file against the hub's hashes, and `airlock promote` carries
  a directory into `clean/<digest>/<name>/` (see `docs/airlock.md`).

## Rules

- Tests are hermetic. No network, no secrets, no model files required. A check is proven with generated fixtures. The airlock tests stand an `httptest` server in for the hub and a temp directory in for the store.
- A test that needs a real model is gated by an environment variable and skipped by default. See `internal/gguf/integration_test.go` and the egress test in `internal/airlock/integration_test.go`.
- The report data model in `internal/report` and `docs/report-schema/v1.json` is the contract. No component may invent a divergent report shape.
- Every check carries a falsification: a test that fails if the detector is neutered. See each package's `_test.go`.
- A change to the rules (the check packages, or the GGUF, safetensors, ONNX, OpenVINO IR, HDF5, and Keras parsers) needs a row in `docs/check-set.md`, and a version bump if it can alter a verdict. `TestCheckSetVersionTracksRules` enforces it.
