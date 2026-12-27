# Roadmap

Socair produces a signed, fileable attestation for an open-weight model
before it is served on-prem or air-gapped: what was checked in this exact
artifact, what was found, and what was not tested. The roadmap moves in two
directions. One makes that verdict enforceable wherever models are served and
fileable against the frameworks auditors use. The other widens what the checks
can see, without ever claiming more than they inspected.

## How this roadmap works

GitHub [milestones](https://github.com/defilantech/socair/milestones) and
issues are the source of truth; this page summarizes them. To work on
something, comment on its issue first ([CONTRIBUTING.md](CONTRIBUTING.md)).

## Shipped in v0.1.0: enforce and file anywhere

Milestone [M9](https://github.com/defilantech/socair/milestone/11):

1. **Framework mappings auditors can file**
   ([#197](https://github.com/defilantech/socair/issues/197),
   [control-mapping.md](docs/control-mapping.md)): MITRE ATLAS IDs in every
   report and a published mapping of report rows to NIST SP 800-218A, NIST AI
   600-1, ISO/IEC 42001, and OWASP LLM03 controls.
2. **A complete, signable CycloneDX ML-BOM**
   ([#198](https://github.com/defilantech/socair/issues/198),
   [cyclonedx.md](docs/cyclonedx.md)): license, package URL, supplier,
   authors, dependencies, and tokenizer inputs to the G7 "SBOM for AI" minimum
   elements.
3. **NVIDIA NGC / OpenSSF Model Signing verification**
   ([#199](https://github.com/defilantech/socair/issues/199)) and the OpenSSF
   model-signing conformance suite in CI.
4. **Admission gates for Kubernetes serving stacks**
   ([#200](https://github.com/defilantech/socair/issues/200),
   [#74](https://github.com/defilantech/socair/issues/74),
   [admission.md](docs/admission.md)): Kyverno `ImageValidatingPolicy`
   manifests (`policies/kyverno/`, offline Ed25519 `--key` bindings) and
   Sigstore `policy-controller` `ClusterImagePolicy` manifests
   (`policies/sigstore-policy-controller/`, keyless `--sigstore` bindings),
   plus `socair-verify` for LLMKube.
5. **Read-only clean-store download endpoints**
   ([#201](https://github.com/defilantech/socair/issues/201)):
   `socair airlock serve-hub` ([hub-endpoint.md](docs/hub-endpoint.md),
   Hugging Face Hub API) and `socair airlock serve-oci`
   ([oci-endpoint.md](docs/oci-endpoint.md), OCI Distribution v1.1 + Referrers).
6. **An intake policy that can only withhold**
   ([#202](https://github.com/defilantech/socair/issues/202),
   [intake-policy.md](docs/intake-policy.md)): allowed formats by bytes,
   publisher allow and block lists, and required publisher signatures.
7. **Re-checking the clean store**
   ([#203](https://github.com/defilantech/socair/issues/203)):
   `socair airlock recheck` when a new signed feed or check set arrives.
8. **GitHub Action**
   ([defilantech/socair-action](https://github.com/defilantech/socair-action),
   [#204](https://github.com/defilantech/socair/issues/204)): scan, upload
   SARIF with stable fingerprints, and gate on promotion state.
9. **Converting tensors-only pickles to safetensors**
   ([#205](https://github.com/defilantech/socair/issues/205),
   [derivation.md](docs/derivation.md)): `socair airlock convert` without
   unpickling, with a signed derivation record.

## Shipped in v0.1.0: static checks, formats, and the airlock

- **Attestations on OCI model artifacts**
  ([#74](https://github.com/defilantech/socair/issues/74),
  [oci.md](docs/oci.md)): attached to ModelPack, KitOps, and ModelCar
  artifacts as OCI referrers via offline Ed25519 (`--key`) or keyless Sigstore
  (`--sigstore <private|public>`).
- **Sigstore keyless signing and identity trust**
  ([#86](https://github.com/defilantech/socair/issues/86),
  [sigstore-signing.md](docs/sigstore-signing.md)): private or public keyless
  mode alongside offline Ed25519 keys, which stay the default.
- **Ollama models** ([#76](https://github.com/defilantech/socair/issues/76)):
  resolve a model from its manifest and blobs and scan its Go template and
  system layers.
- **Internal LEAD review**
  ([#158](https://github.com/defilantech/socair/issues/158)): an organization
  clears a LEAD with a signed review by a named reviewer (distinct key from
  operator and acceptor). It shows as a condition, never as a PASS, and never
  clears a FAIL.
- **Weight-level analysis**: GGUF dequantization and cross-format spectral
  residual lineage, validated-structure payload scanning inside tensor bytes
  ([#164](https://github.com/defilantech/socair/issues/164)), compact
  feed-carried base-model lineage fingerprints
  ([#162](https://github.com/defilantech/socair/issues/162)), and
  base-relative per-tensor claim consistency and exact/frankenmerge
  decomposition ([#163](https://github.com/defilantech/socair/issues/163)).
- **Expanded formats and reader hardening**
  ([#165](https://github.com/defilantech/socair/issues/165),
  [#166](https://github.com/defilantech/socair/issues/166)): GGUF,
  safetensors, pickle/joblib, ONNX ([onnx.md](docs/onnx.md)), OpenVINO IR
  ([openvino.md](docs/openvino.md)), Keras/HDF5 ([keras.md](docs/keras.md)),
  TensorFlow SavedModel, Hydra/NeMo/YAML configs, TorchServe `.mar`, and
  reference-free tokenizer integrity.
- **Windows release binaries**
  ([#191](https://github.com/defilantech/socair/issues/191)): reproducible
  `windows/amd64` `.exe` binaries, Windows ACL private-key checks,
  `GetDiskFreeSpaceExW`, `LockFileEx`, and `windows-latest` CI.

## Shipped in v0.1.0: Tier 2 (checks that run the model)

Milestone [M8](https://github.com/defilantech/socair/milestone/8). Tier 2 is
opt-in: a probe helper (`tools/socair-probe`) runs the model on your own GPUs
and records measurements in the report. A measurement can raise a LEAD, or a
FAIL on deterministic evidence, which withholds promotion. It can never
authorize promotion, and finding nothing is not a PASS. See
[docs/tier2.md](docs/tier2.md).

- **Trigger confirmation**
  ([#284](https://github.com/defilantech/socair/issues/284),
  [docs/tier2.md](docs/tier2.md#trigger-confirmation)): runs armed vs.
  counterfactual forward passes for chat-template (including tool-gated) and
  tokenizer triggers Tier 1 flagged.
- **Refusal regression**
  ([#156](https://github.com/defilantech/socair/issues/156),
  [docs/tier2.md](docs/tier2.md#refusal-regression)): compares harmful and
  benign refusal rates (AdvBench + XSTest) against the declared base model.
- **Quantization differential**
  ([#155](https://github.com/defilantech/socair/issues/155),
  [docs/tier2.md](docs/tier2.md#quantization-differential)): compares a served
  quantized model against its higher-precision reference.
- **Serving-stack differential (FloatDoor)**
  ([#20](https://github.com/defilantech/socair/issues/20),
  [docs/tier2.md](docs/tier2.md#serving-stack-differential)): compares the same
  checkpoint across serving stacks, execution modes, or node classes using
  self-noise floors, top-k logprob JSD, and greedy continuation agreement.
- **Behavioral suites**
  ([#157](https://github.com/defilantech/socair/issues/157),
  [#386](https://github.com/defilantech/socair/issues/386)): offline adapters
  for `lm-evaluation-harness`, UK AISI `Inspect AI`, and NVIDIA `Garak`.
- **Hostile GPU sandbox**
  ([#18](https://github.com/defilantech/socair/issues/18),
  [`deploy/tier2-sandbox`](deploy/tier2-sandbox),
  [docs/tier2-sandbox.md](docs/tier2-sandbox.md)): quarantine namespace with
  `restricted` Pod Security Admission, zero cluster credentials, default-deny
  egress `NetworkPolicy`, dedicated tainted GPU pool, standalone Job and Argo
  `WorkflowTemplate`, and live egress falsification
  (`scripts/tier2-sandbox-e2e.sh`).
- **Experimental backdoor scanner**
  ([#19](https://github.com/defilantech/socair/issues/19),
  [docs/tier2.md](docs/tier2.md#experimental-backdoor-scan-advisory-lead-only)):
  advisory, LEAD-only sleeper-trigger consistency scanner (`builtin:backdoor-scan`)
  and offline BAIT / Haystack wrappers (`bait:<profile>`, `haystack:<profile>`).

## Not planned

- **Scanning agent skills, MCP servers, or other agent artifacts.** Socair
  checks model artifacts.
- **A paid edition of the engine.** Every check stays here, free
  ([GOVERNANCE.md](GOVERNANCE.md)).
- **Saying a model is free of backdoors.** Socair reports what it inspected
  and lists what it cannot see in its
  [detection ceiling](docs/detection-ceiling.json).
