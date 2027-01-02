# Changelog

Each release adds an entry here. The release's page on
[GitHub Releases](https://github.com/defilantech/socair/releases) has the full
notes, install and verification commands, and the assets.

From 0.1.0-rc.5 on, release-please writes each entry from the conventional
titles of the pull requests merged since the last release (docs/releasing.md).

## [0.1.4](https://github.com/defilantech/socair/compare/v0.1.3...v0.1.4) (2027-01-02)


### Fixes

* **attest:** allow socair accept on withheld reports with LEAD rows ([#455](https://github.com/defilantech/socair/issues/455)) ([#456](https://github.com/defilantech/socair/issues/456)) ([e296228](https://github.com/defilantech/socair/commit/e296228d70d4e4778c222f4338d2b2c8bbcd423a))
* **inventory:** require interleaved subwindow letter/delimiter density in zero-space weight-printable-run ([#454](https://github.com/defilantech/socair/issues/454)) ([#459](https://github.com/defilantech/socair/issues/459)) ([644af6a](https://github.com/defilantech/socair/commit/644af6a1a32bc3091c703795052750858e6d187e))
* **pickle:** handle non-saturated ZIP64 EOCD + Locator written by torch.save ([#453](https://github.com/defilantech/socair/issues/453)) ([#457](https://github.com/defilantech/socair/issues/457)) ([8d078b4](https://github.com/defilantech/socair/commit/8d078b4ebcadf7a241bde88ed5d7e67d0afd795c))
* **tokenizer:** grade unmaterialized additional_special_tokens as NOT_TESTED with LEAD text checks ([#460](https://github.com/defilantech/socair/issues/460)) ([#461](https://github.com/defilantech/socair/issues/461)) ([73f95dd](https://github.com/defilantech/socair/commit/73f95dd3ffcb2e6cf8293bc2a7fd659bc55d7a6b))

## [0.1.3](https://github.com/defilantech/socair/compare/v0.1.2...v0.1.3) (2027-01-01)


### Features

* **tokenizer:** inspect tokenizer files in Diffusers and multimodal subdirectories ([#448](https://github.com/defilantech/socair/issues/448)) ([#450](https://github.com/defilantech/socair/issues/450)) ([9823691](https://github.com/defilantech/socair/commit/982369197218e168ada6d22db47f7330404b85b9))


### Fixes

* **inventory:** calibrate weight-printable-run for digit-heavy BF16 adaln_modulation_mlp low-byte runs ([#449](https://github.com/defilantech/socair/issues/449)) ([#451](https://github.com/defilantech/socair/issues/451)) ([594b6d8](https://github.com/defilantech/socair/commit/594b6d857526b2dddbe2b8616df7b7becc90aa3b))

## [0.1.2](https://github.com/defilantech/socair/compare/v0.1.1...v0.1.2) (2026-12-31)


### Features

* **adapter:** LoRA / PEFT adapter static security checks and spectral inspection ([29e7e63](https://github.com/defilantech/socair/commit/29e7e63534cece9f09478e37f1a7d6495d21a8d0))
* **adapter:** LoRA / PEFT adapter static security checks and spectral inspection ([#424](https://github.com/defilantech/socair/issues/424)) ([#436](https://github.com/defilantech/socair/issues/436)) ([29e7e63](https://github.com/defilantech/socair/commit/29e7e63534cece9f09478e37f1a7d6495d21a8d0))
* **chattemplate:** agentic tool-calling and reasoning probes (probes/v3) ([1fb53aa](https://github.com/defilantech/socair/commit/1fb53aa986985be02497231f2e048413f8bd04e5))
* **chattemplate:** agentic tool-calling and reasoning probes (probes/v3) ([#422](https://github.com/defilantech/socair/issues/422)) ([#435](https://github.com/defilantech/socair/issues/435)) ([1fb53aa](https://github.com/defilantech/socair/commit/1fb53aa986985be02497231f2e048413f8bd04e5))
* **chattemplate:** detect agent-directed shell stagers, prefilled tool calls, and standalone repo Modelfiles ([#438](https://github.com/defilantech/socair/issues/438)) ([#445](https://github.com/defilantech/socair/issues/445)) ([b29404b](https://github.com/defilantech/socair/commit/b29404bb1dc3f1b271af284acbcdef4ac07e5b0d))
* **remotecode:** detect mlx-vlm model_file RCE, weightless squatting repos, and k8s/HF/SSH/MQTT exfil patterns ([#443](https://github.com/defilantech/socair/issues/443)) ([#446](https://github.com/defilantech/socair/issues/446)) ([9e22aa2](https://github.com/defilantech/socair/commit/9e22aa23c3cf9719cc726a52876969aba69dd2fc))
* **remotecode:** pure-Go static risk triage for imported Python files ([#417](https://github.com/defilantech/socair/issues/417)) ([#433](https://github.com/defilantech/socair/issues/433)) ([ccf4afd](https://github.com/defilantech/socair/commit/ccf4afd264b8f61f24bae0a8154195c7e94ec115))
* **render:** add SPDX 3.0.1 AI Profile export (--spdx) ([001767e](https://github.com/defilantech/socair/commit/001767ed35f30b6a59b9e485c265d1cec37cd426))
* **render:** SPDX 3.0.1 AI Profile export (--spdx) ([#426](https://github.com/defilantech/socair/issues/426)) ([#434](https://github.com/defilantech/socair/issues/434)) ([001767e](https://github.com/defilantech/socair/commit/001767ed35f30b6a59b9e485c265d1cec37cd426))


### Fixes

* **inventory:** calibrate weight-printable-run for narrow-band F8_E4M3 NVFP4 MoE expert weight_scale tensors ([#444](https://github.com/defilantech/socair/issues/444)) ([#447](https://github.com/defilantech/socair/issues/447)) ([9268d6f](https://github.com/defilantech/socair/commit/9268d6f2499afa49dd6e29092abd09ad87c5e83e))
* **pickle:** harden against nullifAI and EOP bypasses ([#420](https://github.com/defilantech/socair/issues/420)) ([#432](https://github.com/defilantech/socair/issues/432)) ([3775b31](https://github.com/defilantech/socair/commit/3775b3175c5fc1bc18cb5667f816ac46042f0f30))

## [0.1.1](https://github.com/defilantech/socair/compare/v0.1.0...v0.1.1) (2026-12-31)


### Features

* **tokenizer:** support Mistral tekken.json and SentencePiece tokenizer.model ([#431](https://github.com/defilantech/socair/issues/431)) ([7711568](https://github.com/defilantech/socair/commit/77115689aab26b94286a73ffbc70caaf8a474f3d))


### Fixes

* **airlock:** carry provenance into clean entries and honor reviewed LEADs on recheck ([#429](https://github.com/defilantech/socair/issues/429)) ([58fd276](https://github.com/defilantech/socair/commit/58fd27687bc95d503d37ff0726a384d26e5a482a))


### Performance

* **airlock:** bound concurrent whole-repo pull downloads ([#427](https://github.com/defilantech/socair/issues/427)) ([9854a36](https://github.com/defilantech/socair/commit/9854a36f299b102a68da3cc65710c666fc46c18a))
* **engine:** stream model directory weight snapshots one file at a time ([#418](https://github.com/defilantech/socair/issues/418)) ([#430](https://github.com/defilantech/socair/issues/430)) ([4ad0d1e](https://github.com/defilantech/socair/commit/4ad0d1e5f3bf8aead176d668cc0869342a3d812c))

## [0.1.0](https://github.com/defilantech/socair/compare/v0.1.0-rc.19...v0.1.0) (2026-12-27)


### Features

* **oci:** add keyless Sigstore attach and policy-controller manifests ([#407](https://github.com/defilantech/socair/issues/407)) ([89e1f7a](https://github.com/defilantech/socair/commit/89e1f7ab0ccc23c18c34f4784f296f03eb4a3752)), refs [#200](https://github.com/defilantech/socair/issues/200)
* **tier2:** add experimental LEAD-only backdoor scanner and BAIT/Haystack wrappers ([#406](https://github.com/defilantech/socair/issues/406)) ([0caeea9](https://github.com/defilantech/socair/commit/0caeea9c4987f4b93853741956593f239d36badf))


### Fixes

* **release:** harden release.yml GA flag, scanner Dockerfile, Helm OCI CI, and canary workflows ([#411](https://github.com/defilantech/socair/issues/411)) ([33ea8f5](https://github.com/defilantech/socair/commit/33ea8f5ae74ad368367c11c32f8f79c7fba938a2))
* **security:** harden OCI LEAD review, keyless verify, admission policies, and Tier 2 probe sandbox ([#410](https://github.com/defilantech/socair/issues/410)) ([4d36889](https://github.com/defilantech/socair/commit/4d3688953962e8ae3c1337acb8138877b6268e09))


### Documentation

* **ga:** sync README, ROADMAP, Tier 2/OCI docs, benchmark table, CLI usage, and TS types for v0.1.0 ([#412](https://github.com/defilantech/socair/issues/412)) ([246d68c](https://github.com/defilantech/socair/commit/246d68cea3d7a5c7e969a252ba01b1d48285decf))

## [0.1.0-rc.19](https://github.com/defilantech/socair/compare/v0.1.0-rc.18...v0.1.0-rc.19) (2026-12-27)


### Fixes

* **inventory:** tighten Base64 and minified-delimiter rules for full-shard F8_E4M3 scales ([#404](https://github.com/defilantech/socair/issues/404)) ([9c90404](https://github.com/defilantech/socair/commit/9c904040da32dc0f6128092038508efb95fcd6d1))

## [0.1.0-rc.18](https://github.com/defilantech/socair/compare/v0.1.0-rc.17...v0.1.0-rc.18) (2026-12-27)


### Features

* **ci:** add weekly multi-dtype weight smoke canary and synthetic weight corpus ([#395](https://github.com/defilantech/socair/issues/395)) ([6b48f83](https://github.com/defilantech/socair/commit/6b48f837935dd93de9dbbd963a71138937b287a6))
* **tier2:** add in-cluster hostile sandbox manifests and egress falsification ([#391](https://github.com/defilantech/socair/issues/391)) ([c104ef4](https://github.com/defilantech/socair/commit/c104ef4eb5a1fc89a5f90c7684e2e82a1a2ea5b9))
* **tier2:** add lm-evaluation-harness and Inspect AI behavioral suite adapters ([#394](https://github.com/defilantech/socair/issues/394)) ([3b1b64f](https://github.com/defilantech/socair/commit/3b1b64f04daeebf3c61c04b2255e18b99bb0bb51))
* **tier2:** add serving-stack differential probe pack for FloatDoor class ([#393](https://github.com/defilantech/socair/issues/393)) ([87bb352](https://github.com/defilantech/socair/commit/87bb35295052ee62c3d07dd365c63b004e91146a))
* **tier2:** integrate NVIDIA Garak behavioral red-teaming adapter in socair-probe ([#389](https://github.com/defilantech/socair/issues/389)) ([d9dbadd](https://github.com/defilantech/socair/commit/d9dbadd729427487fb1d4cfc73d000ff264accb2))


### Fixes

* **chattemplate:** support Jinja *args and **kwargs argument unpacking ([#390](https://github.com/defilantech/socair/issues/390)) ([3ca5684](https://github.com/defilantech/socair/commit/3ca568437c3e18a5a64e15d8dbfc4ca3aa04f676))
* **inventory:** prevent weight-printable-run false positives on F8_E4M3 block scales ([#388](https://github.com/defilantech/socair/issues/388)) ([e51a2f2](https://github.com/defilantech/socair/commit/e51a2f2c421e5ce17bcbb6fbc9c7ed78617b4036))


### Dependencies

* bump node from `e9f565d` to `c88745c` ([#396](https://github.com/defilantech/socair/issues/396)) ([e4c6115](https://github.com/defilantech/socair/commit/e4c611543017b32aaf1d137c3b4b663a90a3b0f1))

## [0.1.0-rc.17](https://github.com/defilantech/socair/compare/v0.1.0-rc.16...v0.1.0-rc.17) (2026-12-25)


### Features

* **ci:** add nightly Top-500 Hugging Face metadata ecosystem canary ([#382](https://github.com/defilantech/socair/issues/382)) ([a3a6eac](https://github.com/defilantech/socair/commit/a3a6eac2c6453d920b22ba6250c518512d0cfa72))


### Fixes

* **checks:** tighten FAIL rules from [#379](https://github.com/defilantech/socair/issues/379) audit and inspect GGUF tokenizers in dirs ([#384](https://github.com/defilantech/socair/issues/384)) ([cbaaba1](https://github.com/defilantech/socair/commit/cbaaba1566f463fe59d4962911de0a608b78b311))

## [0.1.0-rc.16](https://github.com/defilantech/socair/compare/v0.1.0-rc.15...v0.1.0-rc.16) (2026-12-25)


### Fixes

* **chattemplate:** respect local Jinja variable shadowing for module checks ([#380](https://github.com/defilantech/socair/issues/380)) ([3dab97c](https://github.com/defilantech/socair/commit/3dab97cec2cd5df5883f85352fe9001422829ad1))

## [0.1.0-rc.15](https://github.com/defilantech/socair/compare/v0.1.0-rc.14...v0.1.0-rc.15) (2026-12-25)


### Fixes

* **inventory:** require payload alphabet structure in weight-printable-run ([#375](https://github.com/defilantech/socair/issues/375)) ([cb60ef8](https://github.com/defilantech/socair/commit/cb60ef81a38190a1d47421ad4a4d2e8edf3c5f45))

## [0.1.0-rc.14](https://github.com/defilantech/socair/compare/v0.1.0-rc.13...v0.1.0-rc.14) (2026-12-25)


### Fixes

* **inventory:** reduce weight-printable-run false positives on BF16 and F8_E8M0 tensors ([#372](https://github.com/defilantech/socair/issues/372)) ([956d28e](https://github.com/defilantech/socair/commit/956d28eb389e09b23caa80f62be21f438f5828e9))

## [0.1.0-rc.13](https://github.com/defilantech/socair/compare/v0.1.0-rc.12...v0.1.0-rc.13) (2026-12-25)


### Features

* **checks:** fail disguised pickles in directory scans and flag SSRF URLs in configs ([#369](https://github.com/defilantech/socair/issues/369)) ([5bbde1a](https://github.com/defilantech/socair/commit/5bbde1a8678f9ef0c812615dc3fb01318d18dd6e))

## [0.1.0-rc.12](https://github.com/defilantech/socair/compare/v0.1.0-rc.11...v0.1.0-rc.12) (2026-12-23)


### Features

* **airlock:** serve the clean store over OCI distribution and Referrers API ([#365](https://github.com/defilantech/socair/issues/365)) ([5458e21](https://github.com/defilantech/socair/commit/5458e2184866077754d1fa247ba6dbc882c88501))
* **attest:** optional private and public keyless Sigstore signing modes ([#366](https://github.com/defilantech/socair/issues/366)) ([25b3c89](https://github.com/defilantech/socair/commit/25b3c89f510550f31d653d039e28c8562084c1d3))
* **tensors:** feed-carried lineage fingerprints, provenance claim checks, and merge decomposition ([#362](https://github.com/defilantech/socair/issues/362)) ([5ef3f2c](https://github.com/defilantech/socair/commit/5ef3f2ce44127566fa717c35af26aed111881b0d))
* **windows:** add windows/amd64 support, Windows ACL key checks, and release targets ([#363](https://github.com/defilantech/socair/issues/363)) ([2f33ffb](https://github.com/defilantech/socair/commit/2f33ffb1ad402b41da0d5c720d41388f80cb5320))

## [0.1.0-rc.11](https://github.com/defilantech/socair/compare/v0.1.0-rc.10...v0.1.0-rc.11) (2026-12-23)


### Features

* **airlock:** internal LEAD review signed by a distinct reviewer key ([#361](https://github.com/defilantech/socair/issues/361)) ([690f2a3](https://github.com/defilantech/socair/commit/690f2a3c0424af9729b007c95c37d4d596ab80da))
* **checks:** reader CVE hardening, weight payload scanning, and expanded formats ([#360](https://github.com/defilantech/socair/issues/360)) ([5384f50](https://github.com/defilantech/socair/commit/5384f50b95d09fa6a06db37065e6a216a83e7f55))


### Dependencies

* bump distroless/static-debian13 from `aafe993` to `8ce6dd8` ([#344](https://github.com/defilantech/socair/issues/344)) ([f0c44e9](https://github.com/defilantech/socair/commit/f0c44e96bca0be050461d0e4ad9b34a645b85824))
* bump github.com/sigstore/sigstore-go from 1.3.0 to 1.4.2 in /tools/socair-sigstore ([#352](https://github.com/defilantech/socair/issues/352)) ([196c10f](https://github.com/defilantech/socair/commit/196c10f20b96dca248c351025f32210f9f97477a))

## [0.1.0-rc.10](https://github.com/defilantech/socair/compare/v0.1.0-rc.9...v0.1.0-rc.10) (2026-12-13)


### Features

* **airlock:** ingest Ollama manifests/blobs and add local model discovery ([#342](https://github.com/defilantech/socair/issues/342)) ([6ce88fb](https://github.com/defilantech/socair/commit/6ce88fba04ef6d558916a4278700782c89755a04))
* **tensors:** cross-format GGUF dequantization and spectral residual lineage ([#339](https://github.com/defilantech/socair/issues/339)) ([49a2c5c](https://github.com/defilantech/socair/commit/49a2c5c47ec6a0f3e3c586dba9ec8320e86a8e27))
* **tier2:** tool-gated template probes, tokenizer triggers, and quantization differential ([#340](https://github.com/defilantech/socair/issues/340)) ([88aa251](https://github.com/defilantech/socair/commit/88aa2512b8e9cf87bb09f87c11a68572c516e3f0))


### Documentation

* **benchmark:** refresh 5-scanner comparison across 84 cases and document [#250](https://github.com/defilantech/socair/issues/250) verify compatibility ([#341](https://github.com/defilantech/socair/issues/341)) ([46d224d](https://github.com/defilantech/socair/commit/46d224dc5b2e766f4f00aba63d42f32da7aba16b))


### Dependencies

* bump distroless/static-debian13 from `18f4cc2` to `25ac8f0` ([#315](https://github.com/defilantech/socair/issues/315)) ([5011ae5](https://github.com/defilantech/socair/commit/5011ae5ad2f98b10a37486de9b04c67f781763e4))
* bump distroless/static-debian13 from `25ac8f0` to `aafe993` ([#322](https://github.com/defilantech/socair/issues/322)) ([4a65fcd](https://github.com/defilantech/socair/commit/4a65fcd6b4c143f0ddb54aa058b86b0e4d475e8f))
* bump go.opentelemetry.io/otel/trace from 1.44.0 to 1.47.0 in /tools/socair-sigstore ([#321](https://github.com/defilantech/socair/issues/321)) ([c799a79](https://github.com/defilantech/socair/commit/c799a794450cdfb1e9bab7ec036f9a39709bce5b))
* bump node from `4b150b4` to `e9f565d` ([#327](https://github.com/defilantech/socair/issues/327)) ([ac647a0](https://github.com/defilantech/socair/commit/ac647a06653ce7eb96720ed160c4a5840116342c))
* use Go 1.27.5 in CI/releases and bump x/net in socair-sigstore ([#343](https://github.com/defilantech/socair/issues/343)) ([a0712b0](https://github.com/defilantech/socair/commit/a0712b04a57cf3d1d9e0cca79b7b0c6835feb98a))
* **web:** move the wizard to SvelteKit 3 ([#313](https://github.com/defilantech/socair/issues/313)) ([9515b36](https://github.com/defilantech/socair/commit/9515b36d0546576d4685e247a05ca5222f22f13e))

## [0.1.0-rc.9](https://github.com/defilantech/socair/compare/v0.1.0-rc.8...v0.1.0-rc.9) (2026-11-04)


### Documentation

* add a one-minute terminal demo to the README ([#310](https://github.com/defilantech/socair/issues/310)) ([a644f50](https://github.com/defilantech/socair/commit/a644f509130502fa8c36e0a72ed81e35435ee89e))


### Dependencies

* build releases with Go 1.27.3 and bump x/net in socair-sigstore ([#312](https://github.com/defilantech/socair/issues/312)) ([d783328](https://github.com/defilantech/socair/commit/d7833282031936917cc71e5d0fa4b96d61bc4ef8))
* bump node from `c3de60b` to `4b150b4` ([#309](https://github.com/defilantech/socair/issues/309)) ([34a13e0](https://github.com/defilantech/socair/commit/34a13e0f6b63dec5f627de3aefd6cdfe6b3dd093))

## [0.1.0-rc.8](https://github.com/defilantech/socair/compare/v0.1.0-rc.7...v0.1.0-rc.8) (2026-10-30)


### Features

* **chattemplate:** grade each GGUF's chat template in a directory and compare the quants ([#294](https://github.com/defilantech/socair/issues/294)) ([c15aa11](https://github.com/defilantech/socair/commit/c15aa110fddf2b9aa742b73a9f3883af1083f7dc))
* **preview:** run the checks on a Hugging Face model's headers in the browser ([#295](https://github.com/defilantech/socair/issues/295)) ([7c6c84a](https://github.com/defilantech/socair/commit/7c6c84abdd050644f2a1db5b37dd94c07c1e1a2a))
* **remotecode:** config.json fields that run code without trust_remote_code ([#291](https://github.com/defilantech/socair/issues/291)) ([fc675f6](https://github.com/defilantech/socair/commit/fc675f62e878e505479c49fb7783014487cb40d2))


### Documentation

* **readme:** two Tier 2 checks run today, not only the foundation ([#304](https://github.com/defilantech/socair/issues/304)) ([37880ac](https://github.com/defilantech/socair/commit/37880acd38983235146511f94aed32ffd49eb55d))
* the engine stays free and open, in plainer words ([#292](https://github.com/defilantech/socair/issues/292)) ([af56a4e](https://github.com/defilantech/socair/commit/af56a4e0bade583e47c0b2fd245222e9f7ba0234))


### Dependencies

* bump distroless/static-debian13 from `e2e927e` to `18f4cc2` ([#296](https://github.com/defilantech/socair/issues/296)) ([e7c1256](https://github.com/defilantech/socair/commit/e7c1256f7a189a36a2562fbcc0c3683cab56b3e9))

## [0.1.0-rc.7](https://github.com/defilantech/socair/compare/v0.1.0-rc.6...v0.1.0-rc.7) (2026-10-15)


### Features

* **tier2:** refusal regression against the declared base model ([#288](https://github.com/defilantech/socair/issues/288)) ([af4cb5c](https://github.com/defilantech/socair/commit/af4cb5cf900bfe9409762c176b5d127bda30b4d9))
* **tier2:** trigger confirmation runs the model with and without the text a chat template's hidden branch adds ([#287](https://github.com/defilantech/socair/issues/287)) ([d67038d](https://github.com/defilantech/socair/commit/d67038ddb450daf71116fd800526c48792a02015))


### Documentation

* **tier2:** trigger confirmation is the first planned check, and every reference is the organization's own ([#285](https://github.com/defilantech/socair/issues/285)) ([380cc4d](https://github.com/defilantech/socair/commit/380cc4dad6d3d5c8fb8cb19d4e137f5b68c97314))

## [0.1.0-rc.6](https://github.com/defilantech/socair/compare/v0.1.0-rc.5...v0.1.0-rc.6) (2026-10-15)


### Fixes

* **scripts:** the console demo's approved-with-conditions model has a gap to accept again ([#281](https://github.com/defilantech/socair/issues/281)) ([60af4ef](https://github.com/defilantech/socair/commit/60af4ef625d6b0fc3c372bb6b3f966bd0d6f4272))
* **tokenizer:** a GGUF special-token id of -1 is the "no token" sentinel, not out of range ([#282](https://github.com/defilantech/socair/issues/282)) ([5ab2a2a](https://github.com/defilantech/socair/commit/5ab2a2a7232b6795382e5feaf7eed651153ad554))

## [0.1.0-rc.5](https://github.com/defilantech/socair/compare/v0.1.0-rc.4...v0.1.0-rc.5) (2026-10-15)


### Features

* **checks:** a check whose input was not supplied is named, not run: known-bad needs your list, chat template needs a template ([#280](https://github.com/defilantech/socair/issues/280)) ([b13ac3b](https://github.com/defilantech/socair/commit/b13ac3b4665ea10e0910528554658d762ce4edff))
* **checks:** compare an uploader's SHA256SUMS and .sha256 lists with the bytes scanned ([#276](https://github.com/defilantech/socair/issues/276)) ([e0df1d1](https://github.com/defilantech/socair/commit/e0df1d17fee71a975d5c1c2129e02607f5d156bb))
* **checks:** read Keras models: HDF5 layout, .keras members, and code in the config ([#278](https://github.com/defilantech/socair/issues/278)) ([6c1b5e8](https://github.com/defilantech/socair/commit/6c1b5e82c7e55991cd77af894a14846d72d8cbcc))
* **checks:** read ONNX models: tensors, external data, operator domains, and metadata ([#266](https://github.com/defilantech/socair/issues/266)) ([09267c7](https://github.com/defilantech/socair/commit/09267c7f88c3b76e449efb19c27a99395a327d67))
* **checks:** read OpenVINO IR models: Const ranges in the .bin, operations, and rt_info text ([#277](https://github.com/defilantech/socair/issues/277)) ([c3c747a](https://github.com/defilantech/socair/commit/c3c747a6c34cb44dab3cf5246ec41600be5bb75b))
* **cli:** socair scan says what would close each gap; the docs say to pull only what you serve ([#272](https://github.com/defilantech/socair/issues/272)) ([f866a00](https://github.com/defilantech/socair/commit/f866a003857a3f55871d23b1fe948adefe95e062))
* **tensors:** compare a model's weights with a reviewed model, tensor by tensor ([#265](https://github.com/defilantech/socair/issues/265)) ([4923cb5](https://github.com/defilantech/socair/commit/4923cb589eee5ca75e5b646be30b965cb14f65e8))


### Fixes

* **airlock:** a staged scan with a FAIL or LEAD is blocked, not offered for signing ([#273](https://github.com/defilantech/socair/issues/273)) ([e0826af](https://github.com/defilantech/socair/commit/e0826afa370cf2d2322ec20e4766ff8fbbbc28d7))
* **checks:** configs a Python loader reads are decoded as Python's json decodes them ([#274](https://github.com/defilantech/socair/issues/274)) ([c215f09](https://github.com/defilantech/socair/commit/c215f09bad7459d2dde271f374f243d3166f3330))
* **cli:** every command refuses a flag it does not take ([#275](https://github.com/defilantech/socair/issues/275)) ([ff18a78](https://github.com/defilantech/socair/commit/ff18a7804b0891c9440666567e073cd3896ff0d8))
* **engine:** write an empty fails or not_tested list as [], as the report schema says ([#279](https://github.com/defilantech/socair/issues/279)) ([5b77c42](https://github.com/defilantech/socair/commit/5b77c42beb50f3cf911af3264f0c6d269f95d19f))
* **inventory:** a directory's listing is graded once, not with every file ([#270](https://github.com/defilantech/socair/issues/270)) ([1d4f3df](https://github.com/defilantech/socair/commit/1d4f3dfdf0dc0a436f0f89ccc98f5837e8fafa28))
* **release:** a rebuild from a tag stamps the tag's version, whatever the module cache holds ([#271](https://github.com/defilantech/socair/issues/271)) ([69d9577](https://github.com/defilantech/socair/commit/69d95779de0871d1e06cda831d51798acebf3f90))

## 0.1.0-rc.4 (2026-10-14)

The second public release candidate. The check set is `tier1/0.9`.

- **Security:** a chat-template trigger written as a tuple
  (`content in ('a', 'b')`) was missed, so such a template PASSed in rc.3
  ([GHSA-c5hh-62j2-rfm7](https://github.com/defilantech/socair/security/advisories/GHSA-c5hh-62j2-rfm7),
  High).
- **Enforcement where models are served:**
  - `socair attach` binds an attestation to an OCI artifact's manifest digest, for raw-file layers and for KServe ModelCar images.
  - A Kyverno admission policy admits only models whose binding verifies.
  - `socair airlock serve-hub` serves admitted models over the Hugging Face Hub API.
- **New tools:**
  - `socair airlock convert` (pickle to safetensors without unpickling, with a signed derivation record);
  - an organization's intake policy;
  - a signed CycloneDX ML-BOM;
  - NGC model signatures;
  - `socair airlock recheck`;
  - feed rollback protection;
  - stable SARIF fingerprints;
  - `socair render --attestation`.
- **False positives fixed on real models:**
  - Remote code is a LEAD only for the Python a loader imports;
  - standard content-part types in chat templates are not triggers;
  - torch checkpoints with new dtypes now PASS.
- **First-run fixes:**
  - PDF punctuation;
  - `--help` no longer acts;
  - conditional reports say "authorized with conditions".
- **Hardening:**
  - Reports carry no host paths.
  - The helpers get no inherited environment.
  - The API reads only under scan roots.
  - All CodeQL alerts are fixed.

rc.3 cannot verify an rc.4 attestation, so upgrade verifiers with or before
scanners. On the [detection benchmark](docs/detection-benchmark.md), Socair
detects 52 of 55 defanged reproductions of published attacks (49 without the
optional reference inputs), with the misses pinned, and flags none of the 8
benign controls.

## 0.1.0-rc.3 (2026-10-10)

The first public release candidate. It is a pre-release: the report format
(`socair.report/v1`) and the check set (`tier1/0.8`) can still change before
0.1.0.

- **Checks:** format and structure, file inventory and payloads, chat
  template (Jinja analysis, and rendering with Socair's own evaluator),
  tokenizer config, quant match, pickle opcode scan (a typed grammar: a PASS
  means the pickle builds only tensors), remote code, provenance and publisher
  signatures (OpenSSF Model Signing), known-bad hashes, and an opt-in license
  policy. Each returns PASS, FAIL, LEAD, or NOT_TESTED.
- **Attestations:** an in-toto Statement v1 in a DSSE envelope, signed with
  Ed25519 and verified offline. Untested rows cross only with a signed,
  expiring acceptance from a named person. Reference data comes as signed
  feeds.
- **The airlock:** pulls models pinned to a hash or a commit, promotes only
  with a trusted attestation, and keeps a hash-chained log.
- **Reports** as JSON, HTML, PDF, SARIF, and CycloneDX.
- **The wizard and console**, and a **Helm chart and container image** for
  running the airlock on Kubernetes.
- **Tier 2 foundation:** the report section and the probe-helper protocol for
  checks that run the model on your own GPUs.
- **Distribution:** Homebrew (`brew install defilantech/tap/socair`), a Helm
  repository, and the image and chart on GHCR. Every binary, the chart, and
  the image carry a build-provenance attestation, and builds are reproducible
  from the tag.

On the [detection benchmark](docs/detection-benchmark.md), Socair detects 44
of 46 defanged reproductions of published attacks (41 without the optional
reference inputs), with the misses pinned, and flags none of the 6 benign
controls.

v0.1.0-rc.2 was tagged but never released: its chart step failed, and release
tags cannot be moved, so the fix ships in rc.3.
