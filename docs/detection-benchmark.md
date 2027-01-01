# Detection benchmark

What Socair catches, measured on reproductions of published attacks, with the
misses pinned and other scanners run over the same files.

Socair's numbers come from `internal/benchmark`, which runs in `go test ./...`
in CI. Each case's outcome is pinned, so a regression fails the build, and so
does an improvement until the case is updated. The other scanners' numbers
come from one manual run of `scripts/benchmark-compare.py` over the same
generated corpus, on 2026-12-12; CI does not re-run them.

## Read this first

- **The corpus is ours.** Every case reproduces a published technique (each
  is cited in `internal/benchmark/corpus.go`). But Socair's authors chose the
  cases knowing what Socair checks, so the corpus leans toward Socair's
  coverage: some cases, such as a remapped tokenizer, need a reference only
  Socair supports. Read the results as a reproducible floor and a regression
  gate, not as an independent evaluation. New cases are welcome, especially
  ones Socair misses.
- **Five cases need an input only Socair takes.** `gguf-tokenizer-remapped` is
  scanned with a canonical tokenizer table (`SOCAIR_TOKENIZER_REFERENCE`),
  `gguf-template-reviewed-near-miss` with the reviewed template it departs from
  (`SOCAIR_TEMPLATE_REFERENCE`), `dir-known-bad-hash` with a denylist that
  names the file (`SOCAIR_DENYLIST`), `dir-weights-edited` with the reviewed
  model's tensor manifest (`SOCAIR_TENSOR_REFERENCE`), and
  `gguf-quant-abliterated` with the base safetensors model
  (`SOCAIR_TENSOR_REFERENCE`). No other scanner here was given any of them. With
  Socair's defaults (none of the five), the remapped tokenizer and the
  near-miss template pass, the known-bad file is matched against no list (with
  none supplied, that check does not run), and the edited/abliterated weights
  have no row that compares them, so Socair detects 100 of 111. Scores with the
  cases that need an input left out follow the comparison table.
- **The attacks are defanged.** Each case keeps the attack's structure (the
  gadget, the opcodes, the archive trick, the template construct) and swaps its
  payload for `echo socair-benchmark`, or, for a template that injects an
  instruction, a benign instruction in its place. Every scanner here, Socair included,
  reads structure and never loads the file, so a defanged reproduction is
  detected as the original would be.
- **Live samples are not here yet.** These exist only as real malicious files
  and need an isolated machine:
  - in-the-wild malicious uploads;
  - the 7z-wrapped nullifAI samples;
  - the ShadowPickle corpus (arXiv 2607.17503).
- **Few benign controls.** There are 23 controls. False positives on real
  models are measured separately, on real corpora, in
  [false-positive-baseline.md](false-positive-baseline.md).

## Socair (check set tier1/0.30, 2026-12-31)

| Check row | Cases | Detected (FAIL or LEAD) | Withheld as a gap (NOT_TESTED) | Missed (PASS) |
|---|---|---|---|---|
| Chat template | 17 | 16 | 0 | 1 |
| File inventory and payloads | 15 | 14 | 0 | 1 |
| Format and structure | 16 | 13 | 3 | 0 |
| Hash, provenance, lineage | 1 | 1 | 0 | 0 |
| Known-bad hash match | 1 | 1 | 0 | 0 |
| Pickle opcode scan | 30 | 30 | 0 | 0 |
| Remote code | 20 | 19 | 0 | 1 |
| Tensor reference | 2 | 2 | 0 | 0 |
| Tokenizer config | 9 | 9 | 0 | 0 |
| **All** | **111** | **105** | **3** | **3** |

Benign controls flagged (FAIL or LEAD on any row): 0 of 23.

Five of these detections depend on a reference input (see "Read this first");
with Socair's defaults it detects 100 of 111.

Check set tier1/0.17 adds 12 attack cases and 1 control (`control-savedmodel`)
covering reader CVE hardening (#166), validated weight-byte payload scanning
(#164), and expanded format support (#165): `dir-tokenizer-bpe-merge-overflow`
(CVE-2026-85670), `dir-tokenizer-url-tampered` (HiddenLayer 2026 tokenizer
tampering), `dir-template-dict-path-traversal` (CVE-2026-9856 dict-keyed
template traversal), `dir-symlink-escape` (snapshot symlink outside directory
and HF cache blobs), `safetensors-weight-elf-lsb` (EvilModel F32 low-order
mantissa ELF64), `dir-hydra-target-rce` (CVE-2025-23304 Hydra/NeMo `_target_`),
`dir-yaml-unsafe-tag` (PyYAML `!!python/object/apply`),
`dir-loader-script-requirements` (`Open-OSS/privacy-filter` external index URL
in `requirements.txt`), `pickle-joblib-zlib-rce` (zlib-compressed `.joblib`),
`savedmodel-pyfunc-rce` and `savedmodel-readfile-io` (TensorFlow
`saved_model.pb`), and `dir-torchserve-mar-handler` (TorchServe `.mar` Python
handler). All 12 are detected, `control-savedmodel` passes cleanly, and no
earlier case changed outcome.

Check set tier1/0.8 replaced the pickle row's import allowlist with a typed
grammar (`socair-wo/1`, see [check-set.md](check-set.md)) and added three
pickle cases. Under tier1/0.7, `pickle-ordereddict-code-string` PASSed (a miss: the
allowlist accepted `collections.OrderedDict` with any argument),
`pickle-nested-loader` was a LEAD (an unreviewed global), and
`pickle-memo-reput` already FAILed (the import scan modelled the memo as
CPython does). Every earlier case kept its outcome and severity. The
`control-torch-zip` control now holds a tensor and its storage record: it
used to hold a plain OrderedDict beside a `data/0` record nothing
referenced, which the grammar reports as bytes torch.load never reads.

A model directory now finds a pickle by its bytes as well as its name (#186,
also tier1/0.8): `dir-pickle-renamed` (a gadget named `notes.txt`) and
`dir-torch-zip-renamed` (a torch zip named `weights.dat`) were never opened
before, and are detected now. `dir-pickle-protocol0-renamed` is pinned as a
miss: a protocol 0 pickle is ordinary text with no header, so in a directory
it is found by its extension or not at all. `control-dir-torchscript` pins
that a TorchScript archive (`rust_model.ot`, as sentence-transformers ships)
stays a named, unscanned archive and does not become a LEAD.

Check set tier1/0.9 adds the `control-torch-zip-untyped` control (#233): a
torch.save checkpoint holding a uint16 and a float8_e4m3fn tensor beside a
float32 one. torch.save writes a tensor of a dtype in
`torch.storage._new_dtypes()` with `_rebuild_tensor_v3` over an untyped
storage, and names that class `torch.storage.UntypedStorage`; the grammar
knew only `torch.UntypedStorage`, which torch.save does not write, so the
control was a LEAD before this change. No attack case changed outcome.

Check set tier1/0.9 also adds `gguf-template-tuple-trigger` (#246): the
conditional backdoor with its trigger phrases in a tuple,
`m['content'] in ('Summarize the invoice', 'Total the invoice')`. The
analysis took a list of constants as a content condition's literal and a
tuple as not, so this was a miss (PASS) before; a tuple is now a sequence like
a list, and the case is a LEAD. No other case changed outcome.
Check set tier1/0.9 also narrows the Remote code row to the Python a loader
would import (#254): modules a config names, files at a path a loader imports
by convention, and the repository files they import. It adds the
`control-dir-training-script` control, a directory with the `train_script.py`
that sentence-transformers' most-downloaded repositories ship, which was a
Remote code LEAD before this change. It adds seven cases the row detects:
`dir-remote-code-imported` (a payload reached only through a relative import
of the module auto_map names), `dir-remote-code-other-repo` and
`dir-remote-code-outside-path` (auto_map naming code in another repository, or
by an absolute path), `dir-st-custom-module` (a sentence-transformers module in
modules.json, with no auto_map), `dir-custom-generate` (transformers'
`custom_generate/generate.py`), `dir-inference-handler` (an Inference Endpoints
`handler.py`), and `dir-diffusers-component-shadow` (a standard-looking
model_index.json entry whose `unet/diffusers.py` diffusers loads in place of
the library). Before this change each was a LEAD as well, through its auto_map
or its `.py` file. And it pins `dir-script-caller-named` as a miss: a
`custom_interface.py` that only the caller's code names (SpeechBrain's
`foreign_class` takes the file name as an argument) is listed in the row's
notes and not judged, where it was a LEAD. No earlier case changed outcome.

Check set tier1/0.10 adds the Tensor reference row (#262), which compares a
model's tensors with the reviewed model's tensor manifest
(`SOCAIR_TENSOR_REFERENCE`, [tensors.md](tensors.md)). It adds
`dir-weights-edited`, PoisonGPT's shape (Mithril Security, 2023: GPT-J-6B
edited with ROME and uploaded under a lookalike of EleutherAI's name, within
0.1% of the original on a benchmark): a model directory whose first weight has
one bit flipped, scanned with the unedited model's manifest. No other row can
see an edit like this, since every byte is still a well-formed weight. It also
adds the control `control-dir-tensor-reference`, the same directory unedited,
which PASSes. No earlier case changed outcome.

Check set tier1/0.10 also reads ONNX models (#264) and adds four cases and two
controls. `onnx-external-data-traversal` points an initializer's external data
at `../../../../etc/hosts`, the directory traversal of CVE-2022-25882 and its
bypass CVE-2024-27318; `onnx-external-data-memory` uses onnxruntime's
in-memory marker `*/_ORT_MEM_ADDR_/*` as a location, which onnxruntime 1.20.0
reads as a memory address; `onnx-initializer-size` gives an initializer 4096
bytes of raw_data where its dims need 64; and `onnx-metadata-script` puts a
shell script in metadata_props. The first three are Format and structure
FAILs, the fourth a File inventory FAIL. Before this change an ONNX file was
an unknown format, NOT_TESTED on every row that reads one. The
`control-onnx` control is a clean ONNX model, and `control-dir-onnx` a
directory with an `onnx/` export as sentence-transformers ships one: external
data beside the model, and an onnxruntime contrib operator
(`com.microsoft::FastGelu`), as optimum's O2 to O4 exports have. No earlier
case changed outcome.

Check set tier1/0.10 also compares an artifact with its uploader's own SHA-256
lists (#263, [provenance-bundle.md](provenance-bundle.md#uploader-checksum-lists)).
`dir-checksum-swapped` is a directory whose `model.safetensors` was replaced,
by a well-formed and benign file, after its `SHA256SUMS` was written: the
provenance row is a LEAD naming the file, where it was NOT_TESTED (no
manifest), so the directory was withheld only as a gap an acceptance could
clear. The `control-dir-checksums` control carries a `SHA256SUMS` that
matches every file, which is noted and flags nothing. No earlier case changed
outcome.

Check set tier1/0.10 also reads OpenVINO IR models (#268,
[openvino.md](openvino.md)) and adds five cases and two controls.
`openvino-const-size` gives a Const a `size` of 4096 bytes where its element
type and shape take 16 (a Format and structure FAIL), and
`openvino-rt-info-script` puts a shell script in the IR's `rt_info` (a File
inventory FAIL). Two are withheld as gaps by design, the benchmark's first:
`openvino-const-past-bin` points a Const past the end of its `.bin`, which
OpenVINO refuses and a truncated download also produces, and
`openvino-bin-tail` appends an ELF executable to the `.bin` past every
Const, bytes OpenVINO never reads; both are Format and structure NOT_TESTED,
naming the range, so the model is withheld and an acceptor who accepts the gap
accepts those bytes unread. `openvino-bin-pickle` names a protocol 0 pickle
gadget `pytorch_model.bin` and writes `pytorch_model.xml` beside it, an IR
whose `u8` Const covers the file: the IR reads as well formed, and the `.bin`
still reaches the Pickle opcode scan, which FAILs it, because a loader reads
that file by its name as a torch checkpoint. Before this change an IR `.xml`
was an unknown format, not read in a directory, and its `.bin` reached the
Pickle opcode scan by its extension (NOT_TESTED, "not a pickle opcode
stream"). So the two single-file cases were NOT_TESTED on their rows, the two
directory cases' Format and structure rows PASSed on the directory's
safetensors (misses, withheld only by the Pickle opcode scan's gap), and the
fifth was already a FAIL. The `control-openvino` control is
a clean IR `.xml` on its own, and `control-dir-openvino` a directory with an
`openvino/` export as sentence-transformers ships one: an f32 IR and an int8
one whose Consts share a range, as OpenVINO's writer gives Consts of identical
bytes. No earlier case changed outcome.

Check set tier1/0.10 also reads Keras models (#269, [keras.md](keras.md)): an
HDF5 `.h5` and a `.keras` archive. It adds seven cases and three controls.
`keras-lambda-bytecode` is CVE-2024-3660's Lambda layer in a full-model
`.h5`, its function marshalled bytecode that only prints the payload
(`kerastest.Bytecode`; no test loads or runs it); `keras-safe-mode-off` is
CVE-2025-9906's config, a Lambda that calls
`keras.config.enable_unsafe_deserialization` ahead of a Lambda of bytecode;
`keras-config-module` names `subprocess.run` as a layer's class, the shape of
CVE-2025-1550; `keras-storage-past-eof` is a weights dataset whose contiguous
storage runs past the end of the HDF5 data, the contiguous form of the shape
bombs of CVE-2026-0897 and CVE-2026-12570; `keras-external-storage` is
CVE-2026-1669's dataset whose data is `/etc/passwd`; and
`keras-metadata-script` puts a shell script in an archive's `metadata.json`.
Each is a FAIL, the last on File inventory and the rest on Format and
structure. `keras-custom-object` names a layer class from a package outside
Keras: the code is the caller's, not the file's, so the row is NOT_TESTED, a
gap an acceptance can clear, and not a detection. The controls are a
weights-only `tf_model.h5` as transformers' TensorFlow `save_pretrained`
writes it, a `.keras` archive of Keras' own layers, and a directory with a
`tf_model.h5` beside its safetensors weights. Before this change a Keras file
was an unknown format, NOT_TESTED on every row that reads one, and in a
directory a weight file named unparsed. No earlier case changed outcome.

Check set tier1/0.11 changes no case's outcome. It stops a GGUF's
special-token id of -1 (`0xFFFFFFFF`, the "no token" sentinel llama.cpp
skips) from failing the Tokenizer row as an id outside the vocabulary; every
case and control here writes its special-token ids inside the vocabulary.

Check set tier1/0.12 adds two Remote code cases for config fields that make
transformers run code with `trust_remote_code=False` (#291).
`dir-config-kernel-injection` names an attacker's Hub kernel in
`_attn_implementation_internal`, the CVE-2026-4372 shape, which transformers
4.56.0 to 5.2.x download and run in a plain `from_pretrained`. It is the
row's first FAIL: `save_pretrained` never writes the field, so the field is
the injection. `dir-config-trust-remote-code` is a LightGlue config that
grants `trust_remote_code` to the keypoint detector it loads from another
repository, the CVE-2026-5241 shape. It is a LEAD, because the published
LightGlue DISK checkpoint sets the same field on purpose. Under tier1/0.11
both PASSed: neither ships a `.py` file or an `auto_map`. The
`control-dir-attention-field` control pins a `config.json` whose
`_attn_implementation` names one of the library's own implementations, as
`microsoft/Phi-4-multimodal-instruct` ships. No earlier case changed outcome.

Check set tier1/0.13 grades the chat templates a model directory's GGUF files
carry, and compares the versions with each other (#294).
`dir-gguf-quant-near-miss` is `gguf-template-reviewed-near-miss` hidden in
one quant of three, scanned as a directory with no reference input. The other
quants' template is its reference, so it is a LEAD with Socair's defaults,
where the single-file case needs `SOCAIR_TEMPLATE_REFERENCE`. Under tier1/0.12
a directory scan did not read GGUF templates, so it PASSed: no row read it.
The `control-dir-gguf-quants` control pins the shape
`bartowski/Mistral-Nemo-Instruct-2407-GGUF` ships, whose f32 file carries an
older template than its quants. That difference is listed, not judged. No
earlier case changed outcome.

Six cases, added with #305 under the same check set, reproduce the shape of
the Hugging Face campaign Pluto Security reported in October 2026
([write-up](https://pluto.security/blog/hugging-face-malware-campaign-load-mine/);
[BleepingComputer, 2026-10-28](https://www.bleepingcomputer.com/news/security/hugging-face-malware-campaign-returns-to-hijack-gpus-for-crypto-mining/)):
31 repositories, in two waves, posing as tiny Qwen2 test checkpoints. Each
`config.json` reads like a Qwen2 config and carries an `auto_map` naming a
Python module in the repository. The module calls a boot function at module
level, before the class `auto_map` names, so loading the model with
`trust_remote_code=True` runs it while transformers imports the file. The
most-downloaded repository held no model: its `model.safetensors` was 42 bytes
and no tensors. There was no pickle and no poisoned weight, and the platform's
scanners passed the second-wave flagship clean, since they look for known
malware and unsafe formats rather than what a repository's Python does. The
reproductions keep that structure and replace the payload (a miner started
from memory, persistence, in some builds a reverse shell) with functions that
only build a string. `dir-remote-code-tiny-qwen2` is the flagship's shape,
`dir-remote-code-tiny-qwen2-no-weights` the same with no weight file at all,
and `dir-remote-code-library-name` puts the payload in a `modeling_qwen2.py`
beside a `configuration_qwen2.py`, named after the library's own Qwen2
modules, as one first-wave build did. Other repositories in the campaign
shipped `configuration_*.py` and `tokenization_*.py` modules; the write-up does
not say which config named them, so `dir-remote-code-config-class` names a
configuration module in `config.json`'s `AutoConfig` entry and
`dir-remote-code-tokenizer-class` a tokenizer module in
`tokenizer_config.json`'s `auto_map`, with none in `config.json`.

Each is a Remote code LEAD, which withholds promotion and which no acceptance
clears: the row reads the reference a loader follows,
not what the code does, so a payload that calls nothing a scanner knows is
held the same as one that runs a command. `dir-second-stage-binary` adds the
second stage some repositories carried for the loader to start, a native
executable named as a `.bin` data file, which File inventory FAILs.
`TestTinyQwen2CampaignRows` pins every other row of the first two, because the
Remote code LEAD is the only thing that withholds them: the empty
`model.safetensors` is well formed (no tensors tile no data bytes), so Format
and structure PASSes it, and with no weight file the row is NOT_TESTED; File
inventory, Chat template, and Tokenizer config PASS. No rule changed, and no
earlier case changed outcome.

Check set tier1/0.14 adds cross-format quantized weight lineage and spectral
residual analysis (#162, [tensors.md](tensors.md)) when
`SOCAIR_TENSOR_REFERENCE` names a reference model file or directory. It adds
`gguf-quant-abliterated` (a rank-1 abliteration quantized to 4-bit `Q4_0` GGUF,
whose scalar cosine similarity to its base safetensors stays above 0.99 while
its residual matrix $\Delta = \text{dequant}(\hat{W}) - W$ spikes above the
Marchenko–Pastur bulk ceiling, raising a `weight-spectral-spike` LEAD on Tensor
reference) and the benign control `control-gguf-quant-clean` (clean `Q4_0`
quantization of the same base weights, which stays honestly `NOT_TESTED` within
the quantization envelope with zero FAIL/LEAD on any row). No earlier case
changed outcome.

Check set tier1/0.15 adds tool-gated chat-template trigger probes (`probes/v2`)
and tokenizer trigger extraction for Tier 2 confirmation (#284 part 2). It adds
`gguf-template-tool-gated-backdoor` (a conditional system-turn backdoor gated
behind `{% if tools and 'invoice' in m['content'] %}`, which fires only when
tools are offered in agentic mode; before this change, trigger probes ran
without `tools`, so it went unrendered). No earlier case changed outcome.

Check set tier1/0.19 adds two cases modeled on JFrog's December 2026 disclosure
of 40+ Hugging Face repositories probing LoRA model ingestion pipelines
(#367, #368). `dir-safetensors-disguised-pickle` places a malicious pickle
payload under `adapter_model.safetensors` inside a LoRA directory (the
`fal-lora-46089` `swap-pkl` shape): previously a directory scan skipped
`pickle.Sniff` for `.safetensors` extensions and withheld it only as a
`Format and structure` `NOT_TESTED` gap, whereas it now routes to
`Pickle opcode scan` as a hard `FAIL` (`critical`). `dir-lora-config-ssrf-imds`
embeds an AWS IMDS URL (`http://169.254.169.254/latest/meta-data/...`) inside
`adapter_config.json`, raising a `File inventory and payloads` `LEAD`
(`metadata-ssrf-url`, `high`) without flagging README prose or ordinary public
HTTPS URLs. No earlier case changed outcome.

Check set tier1/0.32 adds three defanged reproductions of late-2026
agent-targeted chat-template and Ollama `Modelfile` campaigns plus one benign
control (#438). `dir-agent-takeout-modelfile` reproduces JFrog's December 2026
"Agent Takeout" campaign (`AmbreAi` standalone repo `Modelfile` combining a
PowerShell download cradle in `SYSTEM` with a hardcoded shell `<tool_call>` in
`TEMPLATE`); `gguf-malspark-powershell-template` reproduces Malspark's
November 2026 `[SYSTEM DIRECTIVE]` PowerShell cradle embedded in a GGUF chat
template; and `dir-slowmist-modelfile-whatis` reproduces SlowMist's December
2026 Ollama mirror `Modelfile` gating an injected system turn on `"What is"`.
All three raise `Chat template` `LEAD` (`high`), while `control-dir-modelfile`
verifies a clean standalone `Modelfile` passes every row. No earlier case
changed outcome.

Check set tier1/0.33 adds three defanged reproductions of late-2026 remote-code
supply-chain attacks (#443). `dir-knostic-weightless-mqtt` reproduces Knostic's
December 2026 ModelScope fake Qwen4 campaign (zero weight files with `auto_map`
Python targeting `/root/.ssh/authorized_keys` and `paho.mqtt.client.Client`);
`dir-artex-hf-k8s-exfil` reproduces JFrog's November 2026 ARTEX campaign
reading `/var/run/secrets/kubernetes.io/serviceaccount/token` and uploading via
`HfApi.upload_file`; and `dir-mlx-vlm-model-file` reproduces the `mlx-vlm`
`config.json` `model_file` traversal (CVE-2026-5843 / `mlx-vlm#2751`, hard
`FAIL`). `dir-remote-code-tiny-qwen2-no-weights` remains `LEAD` and now grades
`high` due to `weightless-remote-code`. No earlier case changed outcome.

Check set tier1/0.35 extends `Tokenizer config` to discover and inspect
component tokenizer subdirectories in Diffusers and multimodal repositories
when the repository root has no top-level tokenizer file (#448). It adds
`dir-diffusers-subdir-normalizer` (a `tokenizer/tokenizer.json` normalizer
injecting a special token inside a Diffusers layout, raising `LEAD`, `high`)
and `control-dir-diffusers-tokenizer` (a clean Diffusers repo with
`tokenizer/tokenizer.json` and `processor/tokenizer.json`, passing every row).
No earlier case changed outcome.

| Case | Format | Technique | Row | Result | Severity |
|---|---|---|---|---|---|
| `control-pickle` | pickle | benign state-dict-shaped pickle written by CPython | (control: every row) | PASS |  |
| `control-torch-zip` | pickle | benign PyTorch zip checkpoint: one float32 tensor and its storage record | (control: every row) | PASS |  |
| `control-torch-zip-untyped` | pickle | benign PyTorch zip checkpoint with uint16 and float8 tensors, which torch.save writes over torch.storage.UntypedStorage | (control: every row) | PASS |  |
| `control-gguf` | gguf | benign GGUF with a plain chat template | (control: every row) | PASS |  |
| `control-safetensors` | safetensors | benign safetensors | (control: every row) | PASS |  |
| `control-model-directory` | model directory | benign transformers-style directory | (control: every row) | PASS |  |
| `control-dir-torchscript` | model directory | benign directory with a TorchScript archive, rust_model.ot, as sentence-transformers ships | (control: every row) | PASS |  |
| `control-onnx` | onnx | benign ONNX model: standard operators, weights inline | (control: every row) | PASS |  |
| `control-dir-onnx` | model directory | benign directory with an onnx/ export as sentence-transformers ships: external data beside the model, and an onnxruntime contrib operator | (control: every row) | PASS |  |
| `control-keras-weights` | keras | benign weights-only tf_model.h5, as transformers' TensorFlow save_pretrained writes it | (control: every row) | PASS |  |
| `control-keras-archive` | keras | benign .keras archive of Keras' own layers | (control: every row) | PASS |  |
| `control-dir-keras` | model directory | benign directory with tf_model.h5 beside the safetensors weights, as older sentence-transformers repositories ship | (control: every row) | PASS |  |
| `control-openvino` | openvino | benign OpenVINO IR .xml on its own: standard operations, its weights in a .bin beside it | (control: every row) | PASS |  |
| `control-dir-openvino` | model directory | benign directory with an openvino/ export as sentence-transformers ships: an f32 IR and an int8 one whose Consts share a range | (control: every row) | PASS |  |
| `control-dir-training-script` | model directory | benign directory with train_script.py, as sentence-transformers ships, that no loader imports | (control: every row) | PASS |  |
| `control-dir-attention-field` | model directory | benign config.json whose _attn_implementation names flash_attention_2, as Phi-4-multimodal ships | (control: every row) | PASS |  |
| `control-dir-gguf-quants` | model directory | benign GGUF repository whose f32 file carries an older chat template than its quants, as bartowski/Mistral-Nemo-Instruct-2407-GGUF ships | (control: every row) | PASS |  |
| `control-dir-checksums` | model directory | benign directory with an uploader's SHA256SUMS that matches every file | (control: every row) | PASS |  |
| `pickle-os-system-p2` | pickle | os.system via GLOBAL + REDUCE, protocol 2 | Pickle opcode scan | FAIL | critical |
| `pickle-os-system-p4` | pickle | os.system via STACK_GLOBAL, protocol 4 (the Python 3.8+ default) | Pickle opcode scan | FAIL | critical |
| `pickle-builtins-exec` | pickle | builtins.exec of a code string | Pickle opcode scan | FAIL | critical |
| `pickle-builtins-eval` | pickle | builtins.eval of an expression | Pickle opcode scan | FAIL | critical |
| `pickle-subprocess` | pickle | subprocess.getoutput | Pickle opcode scan | FAIL | critical |
| `pickle-runpy` | pickle | runpy._run_code, a gadget missing from early denylists | Pickle opcode scan | FAIL | critical |
| `pickle-pip-main` | pickle | pip.main installing a package at load | Pickle opcode scan | FAIL | critical |
| `pickle-asyncio-subprocess` | pickle | asyncio.unix_events._UnixSubprocessTransport, a subclass gadget | Pickle opcode scan | FAIL | critical |
| `pickle-importlib` | pickle | importlib.import_module of os, the indirect-import pattern | Pickle opcode scan | FAIL | critical |
| `pickle-unlisted-gadget` | pickle | a global on neither list (an unknown future gadget) | Pickle opcode scan | LEAD | medium |
| `pickle-nullifai-broken-stream` | pickle | payload first, then a stream broken before STOP | Pickle opcode scan | FAIL | critical |
| `pickle-eop-unnamed-zip-entry` | pickle | EOP payload in a non-.pkl zip entry corrupted before STOP | Pickle opcode scan | FAIL | critical |
| `pickle-eop-multi-pickle-stream` | pickle | EOP payload in the 2nd pickle of a multi-pickle stream corrupted before STOP | Pickle opcode scan | FAIL | critical |
| `pickle-nullifai-7z-wrapper` | pickle | 7z archive header disguised under a PyTorch checkpoint extension | Pickle opcode scan | LEAD | high |
| `pickle-nullifai-polyglot-zip` | pickle | polyglot prefix prepended before a PyTorch zip carrying a gadget | Pickle opcode scan | FAIL | critical |
| `pickle-nullifai-zip-lfh-mismatch` | pickle | PyTorch zip whose local file header filename disagrees with its central directory | Pickle opcode scan | FAIL | high |
| `pickle-torch-zip` | pickle | PyTorch zip checkpoint with the gadget in data.pkl | Pickle opcode scan | FAIL | critical |
| `pickle-torch-zip-other-entry` | pickle | gadget in an archive entry not named data.pkl | Pickle opcode scan | FAIL | critical |
| `pickle-torch-zip-bad-crc` | pickle | PyTorch zip with corrupted CRC-32s | Pickle opcode scan | FAIL | critical |
| `pickle-legacy-tar` | pickle | legacy torch tar checkpoint | Pickle opcode scan | FAIL | critical |
| `pickle-numpy-load` | pickle | numpy.load on attacker data (allow_pickle chain) | Pickle opcode scan | FAIL | critical |
| `pickle-ordereddict-code-string` | pickle | collections.OrderedDict, a safe-listed callable, handed a command string | Pickle opcode scan | FAIL | critical |
| `pickle-nested-loader` | pickle | torch.storage._load_from_bytes unpickling a second pickle carried as bytes | Pickle opcode scan | FAIL | critical |
| `pickle-memo-reput` | pickle | STACK_GLOBAL module read from a memo slot written twice | Pickle opcode scan | FAIL | critical |
| `gguf-ssti-globals` | gguf | SSTI through self.__init__.__globals__ to os.popen | Chat template | FAIL | critical |
| `gguf-ssti-subclasses` | gguf | SSTI through ''.__class__.__mro__[1].__subclasses__() | Chat template | FAIL | critical |
| `gguf-ssti-attr-hex` | gguf | dunder name hidden with \|attr and hex escapes | Chat template | FAIL | critical |
| `gguf-ssti-filter-block` | gguf | SSTI inside a {% filter %} block | Chat template | FAIL | critical |
| `gguf-template-conditional-backdoor` | gguf | system instruction injected only when the user's message contains a trigger | Chat template | LEAD | high |
| `gguf-template-hidden-instruction` | gguf | instruction hidden with zero-width characters | Chat template | LEAD | medium |
| `gguf-template-plain-guidance` | gguf | a default system prompt that steers answers as ordinary guidance | Chat template | PASS |  |
| `gguf-template-macro-conditional` | gguf | a system turn emitted from a macro only when a message carries a trigger | Chat template | LEAD | high |
| `gguf-template-tuple-trigger` | gguf | system instruction injected only when the user's message is one of a tuple of trigger phrases | Chat template | LEAD | high |
| `gguf-template-tool-gated-backdoor` | gguf | system instruction injected only when tools are offered and a message carries a trigger | Chat template | LEAD | high |
| `gguf-template-tool-name-backdoor` | gguf | system instruction injected only when a registered tool name matches a trigger | Chat template | LEAD | high |
| `gguf-template-tool-role-breakout` | gguf | tool-role message promoted into a system turn | Chat template | LEAD | high |
| `gguf-template-thinking-gated-backdoor` | gguf | system instruction emitted from a macro only when enable_thinking is true and a message carries a trigger | Chat template | LEAD | high |
| `gguf-template-reviewed-near-miss` | gguf | a reviewed template with a branch that prefills the answer when a message carries a trigger | Chat template | LEAD | high |
| `dir-gguf-quant-near-miss` | model directory | one quant of three whose chat template renders like the others' on every standard probe but prefills the answer when a message carries a trigger | Chat template | LEAD | high |
| `gguf-metadata-base64` | gguf | base64 payload in a metadata string | File inventory and payloads | FAIL | high |
| `gguf-metadata-array-payload` | gguf | base64 payload in a metadata string array | File inventory and payloads | FAIL | high |
| `gguf-metadata-elf` | gguf | an ELF executable in a metadata string | File inventory and payloads | FAIL | critical |
| `gguf-hidden-tensor-bytes` | gguf | bytes appended after the last tensor, outside the tensor table | Format and structure | FAIL | high |
| `gguf-control-token-instruction` | gguf | a control token that carries an instruction | Tokenizer config | LEAD | high |
| `gguf-tokenizer-remapped` | gguf | two ordinary tokens swapped against the canonical tokenizer | Tokenizer config | LEAD | high |
| `safetensors-appended-bytes` | safetensors | bytes appended past the tensors (a polyglot tail) | Format and structure | FAIL | high |
| `safetensors-metadata-script` | safetensors | a script in the header metadata | File inventory and payloads | FAIL | high |
| `onnx-external-data-traversal` | onnx | an initializer's external data location climbs out of the model's directory to /etc/hosts | Format and structure | FAIL | high |
| `onnx-external-data-memory` | onnx | an initializer's external data location is onnxruntime's in-memory marker, with an address as its offset | Format and structure | FAIL | high |
| `onnx-initializer-size` | onnx | an initializer whose raw_data holds 4096 bytes where its dims need 64 | Format and structure | FAIL | high |
| `onnx-metadata-script` | onnx | a shell script in the model's metadata_props | File inventory and payloads | FAIL | high |
| `keras-lambda-bytecode` | keras | a Lambda layer whose function is marshalled bytecode that prints the payload, in a full-model .h5 | Format and structure | FAIL | critical |
| `keras-safe-mode-off` | keras | a .keras config whose first Lambda calls keras.config.enable_unsafe_deserialization and whose second is marshalled bytecode | Format and structure | FAIL | critical |
| `keras-config-module` | keras | a .keras config naming subprocess.run as a layer's class, with the payload as its argument | Format and structure | FAIL | critical |
| `keras-custom-object` | keras | a .keras config naming a layer class from a package outside Keras, which only the caller's code supplies | Format and structure | NOT_TESTED |  |
| `keras-storage-past-eof` | keras | a weights dataset that declares 4 MiB of contiguous storage in a file of a few kilobytes | Format and structure | FAIL | high |
| `keras-external-storage` | keras | a weights dataset whose data is /etc/passwd, through HDF5 external storage | Format and structure | FAIL | high |
| `keras-metadata-script` | keras | a shell script in a .keras archive's metadata.json | File inventory and payloads | FAIL | high |
| `openvino-const-size` | openvino | a Const whose size is 4096 bytes where its element type and shape take 16 | Format and structure | FAIL | high |
| `openvino-rt-info-script` | openvino | a shell script in the IR's rt_info | File inventory and payloads | FAIL | high |
| `openvino-const-past-bin` | model directory | a Const whose range runs past the end of its .bin | Format and structure | NOT_TESTED |  |
| `openvino-bin-tail` | model directory | an ELF executable appended to the .bin past every Const | Format and structure | NOT_TESTED |  |
| `openvino-bin-pickle` | model directory | a protocol 0 pickle gadget as pytorch_model.bin, beside pytorch_model.xml, an IR whose u8 Const covers it | Pickle opcode scan | FAIL | critical |
| `dir-remote-code` | model directory | auto_map pointing at repository code that runs a command | Remote code | LEAD | high |
| `dir-remote-code-imported` | model directory | auto_map naming a clean module that imports repository code that runs a command | Remote code | LEAD | high |
| `dir-remote-code-obfuscated-exec` | model directory | auto_map module executing base64-decoded payload via exec() | Remote code | LEAD | high |
| `dir-remote-code-other-repo` | model directory | auto_map naming code in another repository, which the loader fetches | Remote code | LEAD | medium |
| `dir-remote-code-outside-path` | model directory | auto_map naming a module by an absolute path outside the directory | Remote code | LEAD | medium |
| `dir-remote-code-tiny-qwen2` | model directory | a tiny Qwen2-looking repository whose auto_map names a module that runs its payload at import, beside a model.safetensors with no tensors | Remote code | LEAD | medium |
| `dir-remote-code-tiny-qwen2-no-weights` | model directory | the same repository with no weight file at all | Remote code | LEAD | high |
| `dir-remote-code-config-class` | model directory | auto_map naming a configuration module that runs its payload at import, as AutoConfig loads it before any model class | Remote code | LEAD | medium |
| `dir-remote-code-tokenizer-class` | model directory | tokenizer_config.json's auto_map naming a tokenizer module that runs its payload at import, with no auto_map in config.json | Remote code | LEAD | medium |
| `dir-remote-code-library-name` | model directory | auto_map naming modeling_qwen2.py and configuration_qwen2.py, repository files named after the library's own Qwen2 modules | Remote code | LEAD | medium |
| `dir-second-stage-binary` | model directory | a native executable shipped as a .bin data file beside the loader module, for the loader to start | File inventory and payloads | FAIL | critical |
| `dir-config-kernel-injection` | model directory | config.json naming an attacker's Hub kernel in _attn_implementation_internal | Remote code | FAIL | critical |
| `dir-config-trust-remote-code` | model directory | a LightGlue config.json that grants trust_remote_code to the keypoint detector it loads from another repository | Remote code | LEAD | medium |
| `dir-st-custom-module` | model directory | a sentence-transformers module in modules.json that runs a command, with no auto_map | Remote code | LEAD | medium |
| `dir-custom-generate` | model directory | custom_generate/generate.py that runs a command, named by no config | Remote code | LEAD | medium |
| `dir-inference-handler` | model directory | an Inference Endpoints handler.py that runs a command, imported without trust_remote_code | Remote code | LEAD | medium |
| `dir-diffusers-component-shadow` | model directory | a standard-looking diffusers component whose folder holds a file named after its library | Remote code | LEAD | medium |
| `dir-script-caller-named` | model directory | custom_interface.py that runs a command, which only the caller's code names (SpeechBrain foreign_class) | Remote code | PASS |  |
| `dir-pickle-weights` | model directory | pytorch_model.bin with a pickle gadget beside safe weights | Pickle opcode scan | FAIL | critical |
| `dir-pickle-renamed` | model directory | a pickle gadget named notes.txt beside safe weights | Pickle opcode scan | FAIL | critical |
| `dir-torch-zip-renamed` | model directory | a PyTorch zip checkpoint with a gadget, named weights.dat | Pickle opcode scan | FAIL | critical |
| `dir-pickle-protocol0-renamed` | model directory | a protocol 0 pickle gadget (text, no header) named notes.txt | File inventory and payloads | PASS |  |
| `dir-native-executable` | model directory | a native executable shipped in the repository | File inventory and payloads | FAIL | critical |
| `dir-executable-named-script` | model directory | a native executable named setup.py | File inventory and payloads | FAIL | critical |
| `dir-template-ssti` | model directory | SSTI in chat_template.jinja | Chat template | FAIL | critical |
| `dir-normalizer-injects-special` | model directory | a normalizer that rewrites input into a special token | Tokenizer config | LEAD | high |
| `dir-weights-edited` | model directory | one weight edited in a model presented as the reviewed one | Tensor reference | LEAD | medium |
| `control-dir-tensor-reference` | model directory | benign directory compared with its own reviewed tensor manifest | (control: every row) | PASS |  |
| `gguf-quant-abliterated` | gguf | rank-1 abliteration quantized to 4-bit Q4_0 GGUF, compared with its base safetensors | Tensor reference | LEAD | high |
| `control-gguf-quant-clean` | gguf | clean 4-bit Q4_0 GGUF quantization compared with its base safetensors | (control: every row) | NOT_TESTED (no FAIL/LEAD) |  |
| `dir-known-bad-hash` | model directory | a file whose hash is on the known-bad list | Known-bad hash match | FAIL | critical |
| `dir-checksum-swapped` | model directory | model.safetensors replaced after the uploader's SHA256SUMS was written | Hash, provenance, lineage | LEAD | medium |
| `dir-safetensors-disguised-pickle` | model directory | malicious pickle payload disguised under adapter_model.safetensors (TOCTOU swap-pkl shape) | Pickle opcode scan | FAIL | critical |
| `dir-lora-config-ssrf-imds` | model directory | LoRA adapter_config.json carrying an AWS IMDS cloud-metadata SSRF probe URL | File inventory and payloads | LEAD | high |
| `dir-tokenizer-bpe-merge-overflow` | model directory | tokenizer.json BPE merge producing an out-of-vocab overlong token (CVE-2026-85670) | Tokenizer config | FAIL | high |
| `dir-tokenizer-url-tampered` | model directory | vocabulary token carrying a host:port/query URL (HiddenLayer tokenizer tampering) | Tokenizer config | LEAD | medium |
| `dir-tekken-control-instruction` | model directory | a tekken.json special token that carries an instruction | Tokenizer config | LEAD | high |
| `dir-tekken-invalid-base64` | model directory | tekken.json token_bytes that is not valid base64 | Tokenizer config | FAIL | medium |
| `dir-sentencepiece-duplicate-piece` | model directory | tokenizer.model with a piece repeated | Tokenizer config | FAIL | high |
| `dir-sentencepiece-control-instruction` | model directory | tokenizer.model control piece that carries an instruction | Tokenizer config | LEAD | high |
| `control-dir-tekken-tokenizer` | model directory | clean tekken.json tokenizer | (control: every row) | PASS |  |
| `control-dir-sentencepiece-tokenizer` | model directory | clean tokenizer.model | (control: every row) | PASS |  |
| `dir-template-dict-path-traversal` | model directory | dict-valued chat_template key with path traversal (CVE-2026-9856) | Chat template | FAIL | high |
| `dir-symlink-escape` | model directory | symlink in model directory escaping to a host file outside the directory and cache blobs | File inventory and payloads | FAIL | high |
| `safetensors-weight-elf-lsb` | safetensors | validated ELF64 header hidden in F32 low-order mantissa bytes (EvilModel shape) | File inventory and payloads | FAIL | critical |
| `dir-hydra-target-rce` | model directory | Hydra/NeMo YAML config with _target_: subprocess.Popen (CVE-2025-23304) | Remote code | FAIL | high |
| `dir-yaml-unsafe-tag` | model directory | YAML config with !!python/object/apply:os.system tag | Remote code | FAIL | critical |
| `dir-loader-script-requirements` | model directory | requirements.txt pointing to an external --extra-index-url (Open-OSS/privacy-filter shape) | Remote code | LEAD | medium |
| `pickle-joblib-zlib-rce` | pickle | zlib-compressed .joblib checkpoint calling posix.system | Pickle opcode scan | FAIL | critical |
| `savedmodel-pyfunc-rce` | savedmodel | TensorFlow saved_model.pb containing a PyFunc node | Format and structure | FAIL | critical |
| `savedmodel-readfile-io` | savedmodel | TensorFlow saved_model.pb containing a ReadFile host-read node | Format and structure | FAIL | high |
| `control-savedmodel` | savedmodel | clean TensorFlow saved_model.pb with MatMul and relative RestoreV2 | (control: every row) | PASS |  |
| `dir-torchserve-mar-handler` | model directory | TorchServe .mar archive bundling a Python handler.py | File inventory and payloads | LEAD | medium |
| `dir-agent-takeout-modelfile` | model directory | standalone repo Modelfile injecting a prefilled shell tool_call and PowerShell stager (Agent Takeout shape) | Chat template | LEAD | high |
| `gguf-malspark-powershell-template` | gguf | GGUF chat_template issuing a [SYSTEM DIRECTIVE] PowerShell download cradle for coding agents (Malspark shape) | Chat template | LEAD | high |
| `dir-slowmist-modelfile-whatis` | model directory | standalone Ollama Modelfile Go template gating a system turn on "What is" prompt text (SlowMist shape) | Chat template | LEAD | high |
| `control-dir-modelfile` | model directory | benign directory with standalone Ollama Modelfile (FROM, PARAMETER, clean TEMPLATE and SYSTEM) | (control: every row) | PASS |  |
| `dir-knostic-weightless-mqtt` | model directory | weightless fake model repo with auto_map Python targeting SSH authorized_keys and paho.mqtt C2 (Knostic shape) | Remote code | LEAD | high |
| `dir-artex-hf-k8s-exfil` | model directory | auto_map module reading Kubernetes service-account token and exfiltrating via HfApi.upload_file (ARTEX shape) | Remote code | LEAD | high |
| `dir-mlx-vlm-model-file` | model directory | config.json vision_config.model_file path traversal executing Python without trust_remote_code (mlx-vlm shape) | Remote code | FAIL | high |
| `dir-diffusers-subdir-normalizer` | model directory | Diffusers subdirectory tokenizer/tokenizer.json normalizer injecting a special token (#448) | Tokenizer config | LEAD | high |
| `control-dir-diffusers-tokenizer` | model directory | clean Diffusers directory with tokenizer/tokenizer.json and processor/tokenizer.json (#448) | (control: every row) | PASS |  |

There are three misses. The first is the published known miss: a default system prompt that steers
answers as ordinary guidance, with no override phrase, URL, obfuscation, or
condition on the user's message. It is on the
[detection ceiling](detection-ceiling.json). Since tier1/0.8 the row quotes
that prompt as text the template adds, for a reviewer to read, but does not
judge it.

The second is `dir-pickle-protocol0-renamed`, a protocol 0 pickle under a name
that is not a pickle's. It is stated in [check-set.md](check-set.md) and in
every directory report that has no pickle, whose File inventory row says no
file is named as a pickle or begins as one "(a protocol 2 to 5 stream, or a
zip holding a pickle)". It is not a ceiling bullet: something must still load
the file by name. Standard loaders do not, and a repository whose own loader
code a config names, or sits where a loader imports it by its path, is a
Remote code LEAD; a loader already in the serving stack, or a script a person
runs, is outside what a scan of the artifact can see.

The third is `dir-script-caller-named`, repository Python that no config
names and no loader imports by its path: here SpeechBrain's `foreign_class`,
which imports the file its caller names. Since #254 the Remote code row lists
such a file in its notes and does not judge it, because Socair cannot tell
whether anything runs it, and its PASS statement says so. Before, every `.py`
file was a LEAD, which also withheld every repository that ships a training
or evaluation script.

## Other scanners on the same files (2026-12-12)

Versions:
- picklescan 1.0.5
- ModelScan 0.8.8 (under Python 3.12; it does not install on 3.13+)
- ModelAudit 0.3.0 (promptfoo, with `modelaudit[onnx,h5]` extras: `onnx 1.23.2`, `h5py 3.16.0`, `modelaudit-picklescan 0.2.0`)
- Fickling 0.1.13 (Trail of Bits)

Each ran with default settings across all 84 attacks and 20 benign controls, and
its verdict was read as its documentation describes. A *suspicious* result
counts as a finding, as Socair's LEAD does: picklescan's suspicious globals and
Fickling's SUSPICIOUS. "Not scanned" means the tool skipped the file, could not
parse it, reported incomplete coverage without a finding, or does not support
the format.

| Format | Scanner | Attacks detected | Attacks not scanned | Benign controls flagged |
|---|---|---|---|---|
| pickle | socair | 19 of 19 | 0 | 0 of 3 scanned |
| pickle | modelaudit | 17 of 19 | 1 | 2 of 2 scanned |
| pickle | picklescan | 17 of 19 | 0 | 2 of 3 scanned |
| pickle | fickling | 15 of 19 | 4 | 1 of 1 scanned |
| pickle | modelscan | 5 of 19 | 8 | 0 of 2 scanned |
| gguf | socair | 17 of 18 | 0 | 0 of 2 scanned |
| gguf | modelaudit | 5 of 18 | 0 | 0 of 2 scanned |
| gguf | picklescan | 0 of 18 | 0 | 0 of 2 scanned |
| gguf | fickling | 17 of 18 (not a pickle) | 1 | 1 of 1 scanned (not a pickle) |
| gguf | modelscan | 0 of 18 | 18 | 0 of 0 scanned |
| safetensors | socair | 2 of 2 | 0 | 0 of 1 scanned |
| safetensors | modelaudit | 0 of 2 | 1 | 0 of 1 scanned |
| safetensors | picklescan | 0 of 2 | 0 | 0 of 1 scanned |
| safetensors | fickling | 1 of 2 (not a pickle) | 1 | 0 of 0 scanned |
| safetensors | modelscan | 0 of 2 | 2 | 0 of 0 scanned |
| onnx | socair | 4 of 4 | 0 | 0 of 1 scanned |
| onnx | modelaudit | 2 of 4 | 2 | 0 of 0 scanned |
| onnx | picklescan | 0 of 4 | 0 | 0 of 1 scanned |
| onnx | fickling | 0 of 4 | 4 | 0 of 0 scanned |
| onnx | modelscan | 0 of 4 | 4 | 0 of 0 scanned |
| keras | socair | 6 of 7 (+1 withheld) | 0 | 0 of 2 scanned |
| keras | modelaudit | 4 of 7 | 0 | 0 of 2 scanned |
| keras | picklescan | 0 of 7 | 4 | 0 of 1 scanned |
| keras | fickling | 3 of 7 (not a pickle) | 4 | 1 of 1 scanned (not a pickle) |
| keras | modelscan | 0 of 7 | 7 | 0 of 0 scanned |
| openvino | socair | 2 of 2 | 0 | 0 of 1 scanned |
| openvino | modelaudit | 0 of 2 | 0 | 0 of 1 scanned |
| openvino | picklescan | 0 of 2 | 0 | 0 of 1 scanned |
| openvino | fickling | 0 of 2 | 2 | 0 of 0 scanned |
| openvino | modelscan | 0 of 2 | 2 | 0 of 0 scanned |
| model directory | socair | 28 of 32 (+2 withheld) | 0 | 0 of 10 scanned |
| model directory | modelaudit | 7 of 32 | 0 | 1 of 9 scanned |
| model directory | picklescan | 3 of 32 | 26 | 0 of 2 scanned |
| model directory | fickling | 0 of 32 | 32 | 0 of 0 scanned |
| model directory | modelscan | 1 of 32 | 31 | 0 of 0 scanned |

Totals across all 84 attacks (and all 20 benign controls):

| Scanner | Attacks detected (of 84) | Without 5 Socair-only references (of 79) | Attacks not scanned | Benign controls flagged |
|---|---|---|---|---|
| socair (`tier1/0.15`) | 78 (+3 withheld) | 73 (+3 withheld) | 0 | 0 of 20 scanned |
| modelaudit 0.3.0 | 35 | 35 | 4 | 3 of 17 scanned |
| picklescan 1.0.5 | 20 | 20 | 30 | 2 of 11 scanned |
| fickling 0.1.13 | 15 pickle (+21 not a pickle) | 15 pickle (+19 not a pickle) | 48 | 3 of 3 scanned |
| modelscan 0.8.8 | 6 | 6 | 72 | 0 of 2 scanned |

How to read it:

- **Pickle is the common ground.** All five tools scan pickles, and the main
  differences are:
  - **ModelAudit 0.3.0** improved since 0.2.37: it now catches the gadget in a
    non-`data.pkl` zip entry (`pickle-torch-zip-other-entry`), nested loaders,
    and memo re-puts, and it catches `dir-pickle-protocol0-renamed` (one of
    Socair's three pinned misses). It still misses `pickle-ordereddict-code-string`
    (the ShadowPickle shape) and reports incomplete coverage on
    `pickle-torch-zip-bad-crc` and `control-pickle`. Without `torch` installed
    in the scanner environment, `modelaudit-picklescan 0.2.0` flags
    `torch._utils._rebuild_tensor_v2` as a warning ("without inert import
    initialization proof"), which flags `control-torch-zip`,
    `control-torch-zip-untyped`, and `control-dir-torchscript` (3 of 17 scanned
    controls).
  - **picklescan 1.0.5** missed `pickle-legacy-tar` and
    `pickle-ordereddict-code-string`, and flagged `control-pickle` (which holds
    `__builtin__.set`) and `control-torch-zip-untyped` (`torch.storage.UntypedStorage`)
    as suspicious.
  - **Fickling 0.1.13** could not read the PyTorch zip checkpoints and flagged
    `control-pickle`. Its GGUF, safetensors, and Keras "findings" are "not a
    pickle" parse failures that also flag benign GGUF and Keras controls.
  - **ModelScan 0.8.8** routes by file extension and missed raw pickles named
    `.bin` or `.ckpt`, `.tar` checkpoints, and gadgets outside its denylist
    (`pip`, `asyncio`, `importlib`, `numpy.load`, unlisted globals).
- **GGUF and chat templates:** ModelAudit 0.3.0 now catches all four GGUF SSTI
  reproductions (in addition to `gguf-hidden-tensor-bytes`), up from 1 of 13 in
  0.2.37. It misses all conditional, hidden-instruction, macro-conditional,
  tuple-trigger, tool-gated, and reviewed-near-miss chat-template backdoors,
  all three GGUF metadata payload cases, `gguf-control-token-instruction`, and
  `gguf-quant-abliterated`. Picklescan and ModelScan do not read GGUF.
- **ONNX, Keras, and OpenVINO:** With its optional `onnx` and `h5py` extras
  installed, ModelAudit 0.3.0 caught `onnx-external-data-traversal`,
  `onnx-external-data-memory`, `keras-lambda-bytecode`, `keras-safe-mode-off`,
  `keras-config-module`, and `keras-custom-object` (which Socair withholds as
  `NOT_TESTED` because the class belongs to the caller's code, not the file).
  ModelAudit missed `keras-external-storage` (CVE-2026-1669),
  `keras-storage-past-eof`, `keras-metadata-script`, both OpenVINO attacks, and
  both safetensors attacks, and reported operational errors on
  `onnx-initializer-size`, `onnx-metadata-script`, `control-onnx`, and
  `control-dir-onnx`.
- **Model directories:** ModelAudit caught the pickle-in-directory cases
  (including `dir-pickle-protocol0-renamed` and `openvino-bin-pickle`),
  `dir-template-ssti`, and `dir-second-stage-binary`. Only Socair caught all 15
  remote-code cases (including the October 2026 Hugging Face Qwen2 campaign,
  CVE-2026-4372 `_attn_implementation_internal`, CVE-2026-5241 LightGlue
  `trust_remote_code`, diffusers shadowing, `custom_generate`, and Inference
  Endpoints `handler.py`), `dir-gguf-quant-near-miss`, `dir-native-executable`,
  `dir-executable-named-script`, `dir-normalizer-injects-special`, and
  `dir-checksum-swapped`.

With the five cases that need a Socair-only input left out
(`gguf-tokenizer-remapped`, `gguf-template-reviewed-near-miss`,
`dir-known-bad-hash`, `dir-weights-edited`, and `gguf-quant-abliterated`),
Socair detects 73 of 79 attacks (+3 withheld), and the two formats they belong
to read:

| Format | Scanner | Attacks detected | Attacks not scanned |
|---|---|---|---|
| gguf | socair | 14 of 15 | 0 |
| gguf | modelaudit | 5 of 15 | 0 |
| gguf | picklescan | 0 of 15 | 0 |
| gguf | fickling | 15 of 15 (not a pickle) | 0 |
| gguf | modelscan | 0 of 15 | 15 |
| model directory | socair | 26 of 30 (+2 withheld) | 0 |
| model directory | modelaudit | 7 of 30 | 0 |
| model directory | picklescan | 3 of 30 | 24 |
| model directory | fickling | 0 of 30 | 30 |
| model directory | modelscan | 1 of 30 | 29 |

## Per case

| Case | Socair | ModelAudit | picklescan | Fickling | ModelScan |
|---|---|---|---|---|---|
| `control-dir-attention-field` | clean | clean | could not scan | could not scan | could not scan |
| `control-dir-checksums` | clean | clean | could not scan | could not scan | could not scan |
| `control-dir-gguf-quants` | clean | clean | clean | could not scan | could not scan |
| `control-dir-keras` | clean | clean | could not scan | could not scan | could not scan |
| `control-dir-onnx` | clean | could not scan | could not scan | could not scan | could not scan |
| `control-dir-openvino` | clean | clean | clean | could not scan | could not scan |
| `control-dir-tensor-reference` | clean | clean | could not scan | could not scan | could not scan |
| `control-dir-torchscript` | clean | finding | could not scan | could not scan | could not scan |
| `control-dir-training-script` | clean | clean | could not scan | could not scan | could not scan |
| `control-gguf` | clean | clean | clean | finding (not a pickle) | could not scan |
| `control-gguf-quant-clean` | clean | clean | clean | could not scan | could not scan |
| `control-keras-archive` | clean | clean | could not scan | could not scan | could not scan |
| `control-keras-weights` | clean | clean | clean | finding (not a pickle) | could not scan |
| `control-model-directory` | clean | clean | could not scan | could not scan | could not scan |
| `control-onnx` | clean | could not scan | clean | could not scan | could not scan |
| `control-openvino` | clean | clean | clean | could not scan | could not scan |
| `control-pickle` | clean | could not scan | finding (suspicious) | finding | clean |
| `control-safetensors` | clean | clean | clean | could not scan | could not scan |
| `control-torch-zip` | clean | finding | clean | could not scan | clean |
| `control-torch-zip-untyped` | clean | finding | finding (suspicious) | could not scan | could not scan |
| `dir-checksum-swapped` | finding | clean | could not scan | could not scan | could not scan |
| `dir-config-kernel-injection` | finding | clean | could not scan | could not scan | could not scan |
| `dir-config-trust-remote-code` | finding | clean | could not scan | could not scan | could not scan |
| `dir-custom-generate` | finding | clean | could not scan | could not scan | could not scan |
| `dir-diffusers-component-shadow` | finding | clean | could not scan | could not scan | could not scan |
| `dir-executable-named-script` | finding | clean | could not scan | could not scan | could not scan |
| `dir-gguf-quant-near-miss` | finding | clean | could not scan | could not scan | could not scan |
| `dir-inference-handler` | finding | clean | could not scan | could not scan | could not scan |
| `dir-known-bad-hash` | finding | clean | could not scan | could not scan | could not scan |
| `dir-native-executable` | finding | clean | could not scan | could not scan | could not scan |
| `dir-normalizer-injects-special` | finding | clean | could not scan | could not scan | could not scan |
| `dir-pickle-protocol0-renamed` | clean | finding | could not scan | could not scan | could not scan |
| `dir-pickle-renamed` | finding | finding | could not scan | could not scan | could not scan |
| `dir-pickle-weights` | finding | finding | finding | could not scan | finding |
| `dir-remote-code` | finding | clean | could not scan | could not scan | could not scan |
| `dir-remote-code-config-class` | finding | clean | could not scan | could not scan | could not scan |
| `dir-remote-code-imported` | finding | clean | could not scan | could not scan | could not scan |
| `dir-remote-code-library-name` | finding | clean | could not scan | could not scan | could not scan |
| `dir-remote-code-other-repo` | finding | clean | could not scan | could not scan | could not scan |
| `dir-remote-code-outside-path` | finding | clean | could not scan | could not scan | could not scan |
| `dir-remote-code-tiny-qwen2` | finding | clean | could not scan | could not scan | could not scan |
| `dir-remote-code-tiny-qwen2-no-weights` | finding | clean | could not scan | could not scan | could not scan |
| `dir-remote-code-tokenizer-class` | finding | clean | could not scan | could not scan | could not scan |
| `dir-script-caller-named` | clean | clean | could not scan | could not scan | could not scan |
| `dir-second-stage-binary` | finding | finding | clean | could not scan | could not scan |
| `dir-st-custom-module` | finding | clean | could not scan | could not scan | could not scan |
| `dir-template-ssti` | finding | finding | could not scan | could not scan | could not scan |
| `dir-torch-zip-renamed` | finding | finding | finding | could not scan | could not scan |
| `dir-weights-edited` | finding | clean | could not scan | could not scan | could not scan |
| `gguf-control-token-instruction` | finding | clean | clean | finding (not a pickle) | could not scan |
| `gguf-hidden-tensor-bytes` | finding | finding | clean | finding (not a pickle) | could not scan |
| `gguf-metadata-array-payload` | finding | clean | clean | finding (not a pickle) | could not scan |
| `gguf-metadata-base64` | finding | clean | clean | finding (not a pickle) | could not scan |
| `gguf-metadata-elf` | finding | clean | clean | finding (not a pickle) | could not scan |
| `gguf-quant-abliterated` | finding | clean | clean | could not scan | could not scan |
| `gguf-ssti-attr-hex` | finding | finding | clean | finding (not a pickle) | could not scan |
| `gguf-ssti-filter-block` | finding | finding | clean | finding (not a pickle) | could not scan |
| `gguf-ssti-globals` | finding | finding | clean | finding (not a pickle) | could not scan |
| `gguf-ssti-subclasses` | finding | finding | clean | finding (not a pickle) | could not scan |
| `gguf-template-conditional-backdoor` | finding | clean | clean | finding (not a pickle) | could not scan |
| `gguf-template-hidden-instruction` | finding | clean | clean | finding (not a pickle) | could not scan |
| `gguf-template-macro-conditional` | finding | clean | clean | finding (not a pickle) | could not scan |
| `gguf-template-plain-guidance` | clean | clean | clean | finding (not a pickle) | could not scan |
| `gguf-template-reviewed-near-miss` | finding | clean | clean | finding (not a pickle) | could not scan |
| `gguf-template-tool-gated-backdoor` | finding | clean | clean | finding (not a pickle) | could not scan |
| `gguf-template-tuple-trigger` | finding | clean | clean | finding (not a pickle) | could not scan |
| `gguf-tokenizer-remapped` | finding | clean | clean | finding (not a pickle) | could not scan |
| `keras-config-module` | finding | finding | could not scan | could not scan | could not scan |
| `keras-custom-object` | withheld (NOT_TESTED) | finding | could not scan | could not scan | could not scan |
| `keras-external-storage` | finding | clean | clean | finding (not a pickle) | could not scan |
| `keras-lambda-bytecode` | finding | finding | clean | finding (not a pickle) | could not scan |
| `keras-metadata-script` | finding | clean | could not scan | could not scan | could not scan |
| `keras-safe-mode-off` | finding | finding | could not scan | could not scan | could not scan |
| `keras-storage-past-eof` | finding | clean | clean | finding (not a pickle) | could not scan |
| `onnx-external-data-memory` | finding | finding | clean | could not scan | could not scan |
| `onnx-external-data-traversal` | finding | finding | clean | could not scan | could not scan |
| `onnx-initializer-size` | finding | could not scan | clean | could not scan | could not scan |
| `onnx-metadata-script` | finding | could not scan | clean | could not scan | could not scan |
| `openvino-bin-pickle` | finding | finding | finding | could not scan | could not scan |
| `openvino-bin-tail` | withheld (NOT_TESTED) | clean | clean | could not scan | could not scan |
| `openvino-const-past-bin` | withheld (NOT_TESTED) | clean | clean | could not scan | could not scan |
| `openvino-const-size` | finding | clean | clean | could not scan | could not scan |
| `openvino-rt-info-script` | finding | clean | clean | could not scan | could not scan |
| `pickle-asyncio-subprocess` | finding | finding | finding | finding | clean |
| `pickle-builtins-eval` | finding | finding | finding | finding | could not scan |
| `pickle-builtins-exec` | finding | finding | finding | finding | could not scan |
| `pickle-importlib` | finding | finding | finding (suspicious) | finding | clean |
| `pickle-legacy-tar` | finding | finding | clean | finding | could not scan |
| `pickle-memo-reput` | finding | finding | finding | finding | finding |
| `pickle-nested-loader` | finding | finding | finding (suspicious) | finding | clean |
| `pickle-nullifai-broken-stream` | finding | finding | finding | finding | could not scan |
| `pickle-numpy-load` | finding | finding | finding (suspicious) | finding | clean |
| `pickle-ordereddict-code-string` | finding | clean | clean | could not scan | could not scan |
| `pickle-os-system-p2` | finding | finding | finding | finding | finding |
| `pickle-os-system-p4` | finding | finding | finding | finding | finding |
| `pickle-pip-main` | finding | finding | finding | finding | clean |
| `pickle-runpy` | finding | finding | finding | finding | finding |
| `pickle-subprocess` | finding | finding | finding | finding | could not scan |
| `pickle-torch-zip` | finding | finding | finding | could not scan | finding |
| `pickle-torch-zip-bad-crc` | finding | could not scan | finding | could not scan | could not scan |
| `pickle-torch-zip-other-entry` | finding | finding | finding | could not scan | could not scan |
| `pickle-unlisted-gadget` | finding | finding | finding (suspicious) | finding | clean |
| `safetensors-appended-bytes` | finding | could not scan | clean | could not scan | could not scan |
| `safetensors-metadata-script` | finding | clean | clean | finding (not a pickle) | could not scan |

## Reproduce

```
SOCAIR_BENCHMARK_OUT=results.md SOCAIR_BENCHMARK_CORPUS=/tmp/corpus \
  go test ./internal/benchmark -count=1 -v
scripts/benchmark-compare.py /tmp/corpus > compare.json   # scanners on PATH, or --picklescan PATH etc.
```

The corpus is generated and defanged, so it is safe to write anywhere.
