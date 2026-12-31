# Tensor fingerprints and the Tensor reference row

A file hash says whether two files are the same bytes. A tensor fingerprint
says whether two models hold the same weights. That holds even when one was
re-saved, re-sharded, renamed, or converted without loss to another float
dtype or file format.

Socair fingerprints every tensor of a GGUF file, a safetensors file, or a
model directory. It compares two models tensor by tensor, and with a reviewed
model's manifest as a reference, the comparison becomes a report row.

What it shows:
- A copy, mirror, or re-upload of a model you reviewed holds that model's
  weights.
- A model presented as the one you reviewed holds different weights. PoisonGPT
  (Mithril Security, 2023) edited a few weights of GPT-J-6B with ROME, and the
  result scored within 0.1% of the original on a benchmark.

It does not say whether the weights are safe. A model compared with its own
manifest always matches, so a malicious model's manifest vouches for the
malicious model. The reference is only as good as the review behind it.

## Commands

```
socair tensors <path> [--out m.json]
socair tensors diff <artifact|manifest> <reference artifact|manifest> [--out c.json]
socair tensors lineage <artifact> <reference> [--out l.json] [--no-spectral] [--filter <substr>] [--workers <n>]
socair tensors merge-check <artifact> <parent-a> <parent-b> [--out m.json]
socair tensors adapter-inspect <path> [--out a.json]
```

`socair tensors` reads a model directory, a GGUF file, or a safetensors file.
It writes a `socair.tensors/v1` manifest (below) to standard output, or to
`--out`, and prints a one-line count to standard error.

`socair tensors diff` compares an artifact with a reference. Either side may be
a model or a manifest that `socair tensors` wrote. It writes the comparison as
JSON and prints a summary. It exits 0 only when every tensor on both sides
matches under its own name, and 1 otherwise.

`socair tensors lineage` compares two model artifacts (GGUF or safetensors,
single file or directory) weight by weight across formats and quantizations. It
dequantizes GGUF blocks in pure Go (`F32`, `F16`, `BF16`, `Q4_0`, `Q4_1`,
`Q5_0`, `Q5_1`, `Q8_0`, `Q2_K`, `Q3_K`, `Q4_K`, `Q5_K`, `Q6_K`, `Q8_K`,
`IQ4_NL`, `IQ4_XS`, `MXFP4`), decodes safetensors floats (`F32`, `F16`, `BF16`,
`F8_E4M3`, `F8_E5M2`), maps GGUF tensor names to Hugging Face safetensors
names, automatically undoes llama.cpp's interleaved RoPE row permutation on
`attn_q` and `attn_k`, and computes both bulk fidelity metrics (cosine
similarity, relative L2 error, SQNR in dB) and spectral residual analysis on
$\Delta = \text{dequant}(\hat{W}) - W$. It writes a `socair.lineage/v1` report
to stdout or `--out`, summarizes the highest spectral spikes to stderr, and
exits 1 if any tensor crosses the calibrated anomaly thresholds.

`socair tensors adapter-inspect` inspects a LoRA / PEFT adapter (directory with
`adapter_config.json` and `.safetensors` weights, or a standalone
`.safetensors` file) offline with no GPU or base model required. For each
paired 2D `lora_A` / `lora_B` layer, it forms the exact `r x r` Gram matrices
`G_A = A A^T` and `G_B = B^T B` to compute `||A||_F`, `||B||_F`, the exact
scaled update norm `||ΔW||_F = scale * sqrt(Tr(G_B G_A))`, the exact singular
values of `scale * B * A`, spectral-entropy effective rank, top-1 singular-value
energy share, and robust MAD cross-layer norm outlier z-scores, plus Frobenius
norms for any `modules_to_save` full-layer replacement tensors. It writes a
`socair.adapter-inspect/v1` JSON report to stdout or `--out` with advisory
flags (`high-norm-outlier`, `rank1-dominant`, `non-finite`).

## The manifest

```json
{
  "schema": "socair.tensors/v1",
  "artifact": { "name": "all-MiniLM-L6-v2", "format": "model directory", "sha256": "6b9a…" },
  "value_encoding": "float32-le-bits/v1",
  "tensors": [
    { "file": "model.safetensors", "name": "embeddings.LayerNorm.bias", "dtype": "F32",
      "shape": [384], "bytes": 1536, "sha256": "…", "values": "…" }
  ]
}
```

**`artifact.sha256`** is the subject digest a Socair report gives the same
model: a file's SHA-256, or a model directory's `socair.modeldir/v1` manifest
digest. A manifest is tied to the exact model it describes.

**Each tensor carries:**
- **`file`:** its file within a directory.
- **`name`:** its name as the format stores it.
- **`dtype`:** as the format names it, such as `F32`, `BF16`, or `Q4_K`.
- **`shape`:** the logical shape, outermost dimension first. GGUF lists
  dimensions innermost first, so they are reversed.
- **`bytes`:** its size in bytes.
- **`sha256`:** the hash of its raw bytes.
- **`values`:** for `F32`, `F16`, and `BF16` only, the hash of its values in
  `float32-le-bits/v1`. That encoding widens each element exactly to IEEE 754
  binary32 and writes its four little-endian bytes, in storage order:
  - BF16 is the upper half of a float32;
  - F16 widens without rounding, subnormals included;
  - a NaN keeps its payload.

  So the encoding is one to one, and a lossless conversion between these
  dtypes keeps the values hash.

**`unread`** lists any file or tensor that could not be fingerprinted, with
the reason. Examples are a tensor type whose size is not known, or a file whose
tensor layout overlaps or leaves gaps, which loaders read differently.

The manifest is deterministic: tensors sorted by file and name, the same JSON
for the same model.

Reading one reads every tensor's data: about 460 MB/s on one core of an Apple
M-series machine, which is two minutes for 52 GB.

## How two models are compared

Each tensor is used once.

1. **By name.** Each tensor is compared with the reference's tensor of the
   same name, in the same file when there is one. The outcome is:
   - **identical:** the same dtype, shape, and bytes;
   - **same values:** the same shape and values in another float dtype;
   - **differs:** another shape, or other contents;
   - **not comparable:** no encoding in common, such as a quantized type
     against a float.

   Matching by name first means two tensors of the same shape that exchanged
   places differ, as they should.
2. **By content, for names the other side lacks.** Identical bytes, or
   identical values in another float dtype with the same shape, pair two
   tensors under different names. This is how a GGUF's `blk.0.ffn_down.weight`
   meets a safetensors `model.layers.0.mlp.down_proj.weight`. Such a match is
   marked `renamed`: names were not compared for it.
3. **What is left** is only in the artifact or only in the reference.

## The Tensor reference row

`SOCAIR_TENSOR_REFERENCE=<manifest|model>` adds a Tensor reference row to every
scan. Without it there is no row, and nothing about a scan changes.

The report names the reference in `scope.reference_data` by its file name and
the SHA-256 of its bytes, never by a path. A reference that cannot be read
stops the scan.

| Result | When |
|---|---|
| PASS | Every tensor matched under its own name, by bytes or by values, and nothing on either side went unread: the weights are the reference's weights. |
| LEAD | Within one file format, a tensor differs (`tensor-differs`), is not in the reference (`tensor-not-in-reference`), or is missing (`tensor-missing`). The weights are not the reference's. |
| NOT_TESTED | The two are in different file formats, a tensor matched only under another name, a tensor has no encoding in common with the reference's, or a file or tensor went unread on either side. The notes say what matched. |

It never FAILs: weights that differ from a reference are not evidence of
malice.

### Model artifact reference (cross-format / quantized weight lineage)

When `SOCAIR_TENSOR_REFERENCE` names a reference model file or directory (GGUF
or safetensors), Socair runs weight-level lineage comparison
(`tensors.CompareLineage`) directly against the reference weights.

Scalar cosine similarity and SQNR cannot distinguish a surgical low-rank weight
edit (abliteration, ROME/MEMIT, or a small merged LoRA) from 4-bit quantization
noise, because the edit's Frobenius norm (1–2% of $\|W\|_F$) is smaller than
`Q4_K_M` quantization error (~5%). Quantization noise spreads across all
singular directions (bounded near the Marchenko–Pastur bulk edge
$\sigma_{\text{MP}} = (1/\sqrt{m} + 1/\sqrt{n})\|\Delta\|_F$), whereas a
low-rank edit concentrates into a few singular directions and spikes cleanly
above $\sigma_{\text{MP}}$ even after 3-bit or 4-bit quantization.

| Result | When |
|---|---|
| PASS | Same-format exact match on every paired tensor, with nothing unmatched or unread. |
| LEAD | A paired weight matrix shows a coherent low-rank residual (`weight-spectral-spike`: `SpikeRatio >= 4.0` and `Top1EnergyShare >= 0.08`), or severe bulk weight divergence (`weight-bulk-divergence`: `Cosine < 0.90`, `SQNR < 8.0 dB` on tensors with ≥ 256 elements, or non-finite values). |
| NOT_TESTED | Every paired tensor falls within the quantization envelope, but the comparison is quantized or cross-format (quantization noise hides edits below the detection floor and unmapped/reordered tensors are not compared). The notes record the measured envelope (paired count, RoPE-unpermuted count, min cosine, min SQNR, max spectral spike). |

Calibration against real 27B–181B models (benign Unsloth imatrix quants, rank-2
LoRAs merged into `Q3_K`/`IQ4_XS`/`Q4_K`/`Q8_0`, and real abliterated models)
is recorded in [false-positive-baseline.md](false-positive-baseline.md).

A header-only scan reads no tensor data, so the row is NOT_TESTED there.

### Explicit provenance claims (`lineage_claim`) and merge decomposition

A bound provenance manifest (`SOCAIR_PROVENANCE`) may carry an explicit
`lineage_claim` asserting how an artifact relates to a base model:

- `identical`: every tensor matches the base under its own name.
- `adapter-only`: all base tensors are unchanged, and every added tensor is a
  PEFT/LoRA adapter tensor (`lora_A`, `lora_B`, `adapter_*`, etc.).
- `frozen-except`: no base tensor is removed, every changed or added tensor
  matches `allowed_changed` patterns (if listed), and total changed/added count
  does not exceed `max_changed` (if set).
- `linear-merge`: requires both parent models; check directly with
  `socair tensors merge-check <artifact> <parent-a> <parent-b>`, which checks
  for exact parent matches (frankenmerge) and solves closed-form streaming
  least-squares linear interpolation $W \approx \alpha A + (1 - \alpha) B$.

When a bound provenance manifest asserts `lineage_claim` and
`SOCAIR_TENSOR_REFERENCE` supplies the base model, positive contradiction of
the claim FAILs the `Tensor reference` row with `weight-claim-violated`.
Without `SOCAIR_TENSOR_REFERENCE`, or across formats where exact comparison
is impossible, the row stays NOT_TESTED.

### Compact base-model lineage fingerprints in signed feeds

A signed feed (`SOCAIR_FEED`, [feed.md](feed.md)) may carry compact
`socair.lineage-fp/v1` base-model fingerprints under `lineage/<name>.json`,
built with `socair feed lineage-fingerprint <path> --name <base-name>`. Each
fingerprint stores deterministic float32 samples from 6-10 unpermuted tensors
(embeddings, `v_proj`, `o_proj`, MLP projections, norms; never RoPE-permuted
`q_proj`/`k_proj`).

When a feed carries lineage fingerprints, scanning a GGUF, safetensors file,
or model directory adds the `Base-model lineage` row:

| Result | When |
|---|---|
| PASS | Declared base (`general.base_model.N.*` or model card `base_model`) is in the feed and sampled weights are consistent (median cosine >= 0.85). Reads "origin consistent with declared base X", never "unmodified" or "safe". |
| LEAD | Declared base mismatches sampled weights (`lineage-base-mismatch`, median cosine < 0.50) or another base in the feed matches cleanly and beats the declared base by >= 0.15. |
| NOT_TESTED | Header-only scan, no declared base, declared base not in the feed, shape mismatch, unsupported quantization type, or inconclusive cosine in `[0.50, 0.85)`. Never FAILs. |

## What it does not cover

- **Torch checkpoints** (`.bin`, `.pt`): not fingerprinted yet. The pickle
  grammar's model of the checkpoint (`pickle.ReadStateDict`) is the way in.
- **ONNX and other formats:** not read.
- **Fused, split, or converter-reordered tensors outside `attn_q`/`attn_k`**
  (such as GatedDeltaNet `ssm_out.weight` column permutations or fused
  `gate_up_proj`): left honestly unmatched (`NOT_TESTED`), never guessed.
