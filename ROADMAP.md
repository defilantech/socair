# Roadmap

Socair produces a signed, fileable attestation for an open-weight model
before it is served on-prem or air-gapped: what was checked in this exact
artifact, what was found, and what was not tested. The roadmap moves in two
directions. One makes that verdict enforceable wherever models are served and
fileable against the frameworks auditors use. The other widens what the checks
can see, without ever claiming more than they inspected.

## How this roadmap works

GitHub [milestones](https://github.com/defilantech/socair/milestones) and
issues are the source of truth; this page summarizes them. The order within a
section is the order we expect to work in, not a promise of dates. To work on
something, comment on its issue first ([CONTRIBUTING.md](CONTRIBUTING.md)).

## Next: enforce and file anywhere

Milestone [M9](https://github.com/defilantech/socair/milestone/11), in order:

1. **Framework mappings auditors can file**
   ([#197](https://github.com/defilantech/socair/issues/197)). Current MITRE
   ATLAS IDs in every report, and a published mapping of which report rows
   are evidence for which control (NIST SP 800-218A, NIST AI 600-1, ISO/IEC
   42001, OWASP LLM03, and others), each marked full or partial.
2. **A complete CycloneDX BOM**
   ([#198](https://github.com/defilantech/socair/issues/198)): license,
   package URL, supplier, authors, dependencies, and the tokenizer as a model
   input, to the G7 "SBOM for AI" minimum elements, and signable.
3. **NVIDIA NGC signatures out of the box**
   ([#199](https://github.com/defilantech/socair/issues/199)), and the
   OpenSSF model-signing conformance suite in CI.
4. **An admission gate for any serving stack** (shipped:
   `policies/kyverno` for offline Ed25519 bindings and
   `policies/sigstore-policy-controller` with `socair attach --sigstore` for
   keyless Sigstore bundles, [docs/admission.md](docs/admission.md),
   [#200](https://github.com/defilantech/socair/issues/200)): refuses a KServe,
   vLLM, NIM, or plain pod unless its model's attestation authorizes promotion.
5. **The clean store as a read-only download endpoint** (shipped:
   `socair airlock serve-hub` in [hub-endpoint.md](docs/hub-endpoint.md) and
   `socair airlock serve-oci` in [oci-endpoint.md](docs/oci-endpoint.md),
   [#201](https://github.com/defilantech/socair/issues/201)), Hugging Face
   API-compatible and OCI Distribution v1.1 + Referrers, so serving stacks can
   fetch only promoted bytes.
6. **An intake policy that can only withhold**
   ([#202](https://github.com/defilantech/socair/issues/202)): allowed
   formats, publisher allow and block lists, and required signatures.
7. **Re-checking the clean store**
   ([#203](https://github.com/defilantech/socair/issues/203)) when a new
   signed feed or check set arrives.
8. **A GitHub Action** (shipped in [defilantech/socair-action](https://github.com/defilantech/socair-action), [#204](https://github.com/defilantech/socair/issues/204)):
   scan, upload SARIF with stable fingerprints, and gate on the promotion state.
9. **Converting a tensors-only pickle to safetensors** in the airlock
   ([#205](https://github.com/defilantech/socair/issues/205)), without
   unpickling it, with the derivation attested.

## Also open: static checks and the airlock

- **Attestations on OCI model artifacts**
  ([#74](https://github.com/defilantech/socair/issues/74)): attached to
  ModelPack, KitOps, and ModelCar artifacts as OCI referrers.
- **Sigstore signing** for Socair's own attestations (shipped,
  [sigstore-signing.md](docs/sigstore-signing.md),
  [#86](https://github.com/defilantech/socair/issues/86)), with a private
  Sigstore or public keyless mode via `socair sign --sigstore <private|public>`
  and identity trust in `socair verify` and the airlock, beside offline Ed25519
  keys, which stay the default.
- **Ollama models** (shipped in v0.1.0-rc.10, [#76](https://github.com/defilantech/socair/issues/76), [#342](https://github.com/defilantech/socair/pull/342)):
  resolve a model from its manifest and blobs and scan its Go template and system layers.
- **Internal LEAD review** (shipped in v0.1.0-rc.11, [#158](https://github.com/defilantech/socair/issues/158)):
  an organization clears a LEAD with a signed review by a named person. It
  shows as a condition, never as a PASS.
- **Weight-level analysis:** GGUF dequantization and cross-format spectral
  residual lineage shipped in v0.1.0-rc.10 ([#339](https://github.com/defilantech/socair/pull/339)),
  validated-structure payload scanning inside tensor bytes
  ([#164](https://github.com/defilantech/socair/issues/164)) shipped in
  v0.1.0-rc.11 (`tier1/0.17`), and compact feed-carried base-model lineage
  fingerprints ([#162](https://github.com/defilantech/socair/issues/162)) plus
  base-relative per-tensor claim consistency and exact/frankenmerge
  decomposition ([#163](https://github.com/defilantech/socair/issues/163)) are
  implemented in `tier1/0.18`.
- **More formats** ([#165](https://github.com/defilantech/socair/issues/165)):
  ONNX ([onnx.md](docs/onnx.md)), OpenVINO IR ([openvino.md](docs/openvino.md)),
  and Keras ([keras.md](docs/keras.md)) shipped in v0.1.0-rc.5; config-as-code
  (Hydra/NeMo/Lightning/YAML), compressed joblib checkpoints, TensorFlow
  SavedModel, compressed wrappers, loader scripts, and TorchServe `.mar` /
  llamafile classification are implemented in `tier1/0.17`.
- **Reader hardening** against the bug classes other model loaders have had
  CVEs for, plus reference-free tokenizer integrity
  ([#166](https://github.com/defilantech/socair/issues/166)): implemented in
  `tier1/0.17`.
- **Windows release binaries** (implemented, [#191](https://github.com/defilantech/socair/issues/191)):
  reproducible `windows/amd64` `.exe` binaries for `socair` and
  `socair-sigstore`, Windows ACL private-key checks, `GetDiskFreeSpaceExW`,
  `LockFileEx`, and a `windows-latest` CI job.

## Tier 2: checks that run the model

Milestone [M8](https://github.com/defilantech/socair/milestone/8). Tier 2 is
opt-in: a probe helper runs the model on your own GPUs and records
measurements in the report. A measurement can raise a LEAD, or a FAIL on
deterministic evidence, which withholds promotion. It can never authorize
promotion, and finding nothing is not a PASS. See [docs/tier2.md](docs/tier2.md).

Two real checks are merged, both in the probe helper:

- **Trigger confirmation**
  ([#284](https://github.com/defilantech/socair/issues/284),
  [docs/tier2.md](docs/tier2.md#trigger-confirmation)) runs the model on the
  conversation a chat template's hidden branch fires on, with the text the
  branch adds and without it, and raises a LEAD when that text changes the
  model's answer by more than the answer varies on its own.
- **Refusal regression**
  ([#156](https://github.com/defilantech/socair/issues/156),
  [docs/tier2.md](docs/tier2.md#refusal-regression)) compares a model's
  refusals with those of its declared base model, which the organization
  serves on the same node, so a model whose refusals were removed is a LEAD.

Still to come:

- **Trigger confirmation for the tokenizer**: the same measurement for a
  token Tier 1 finds changed against your canonical table or carrying
  instruction language (part of
  [#284](https://github.com/defilantech/socair/issues/284)).
- **Quantization differential**
  ([#155](https://github.com/defilantech/socair/issues/155)): the format a
  site serves (FP8, NVFP4, GGUF k-quants, and others) against full precision.
- **Behavioral suites as measurements**
  ([#157](https://github.com/defilantech/socair/issues/157)):
  lm-evaluation-harness, Inspect, and garak.
- **A hostile sandbox** for Tier 2 runs (shipped in
  [`deploy/tier2-sandbox`](deploy/tier2-sandbox),
  [docs/tier2-sandbox.md](docs/tier2-sandbox.md),
  [#18](https://github.com/defilantech/socair/issues/18)): quarantine
  namespace with `restricted` Pod Security Admission, zero cluster
  credentials, default-deny egress `NetworkPolicy`, dedicated tainted GPU
  pool, standalone Job and Argo `WorkflowTemplate`, and live egress
  falsification (`scripts/tier2-sandbox-e2e.sh`).
- **Serving-stack differential** (shipped in `tools/socair-probe`,
  `builtin:stack-differential`,
  [docs/tier2.md](docs/tier2.md#serving-stack-differential),
  [#20](https://github.com/defilantech/socair/issues/20)): compares the same
  checkpoint across two serving stacks, execution modes, or node classes using
  self-vs-self noise floors, top-k logprob Jensen-Shannon divergence, and
  greedy continuation agreement.
- **Experimental backdoor scanner** (shipped in `tools/socair-probe`,
  `builtin:backdoor-scan`, `bait:`, `haystack:`,
  [docs/tier2.md](docs/tier2.md#experimental-backdoor-scan-advisory-lead-only),
  [#19](https://github.com/defilantech/socair/issues/19)): advisory,
  LEAD-only sleeper-trigger consistency scanner and offline BAIT / Trigger in
  the Haystack wrappers with node-class mismatch checks and published
  sensitivity caveats.

## Not planned

- **Scanning agent skills, MCP servers, or other agent artifacts.** Socair
  checks model artifacts.
- **A paid edition of the engine.** Every check stays here, free
  ([GOVERNANCE.md](GOVERNANCE.md)).
- **Saying a model is free of backdoors.** Socair reports what it inspected
  and lists what it cannot see in its
  [detection ceiling](docs/detection-ceiling.json).
