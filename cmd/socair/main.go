// Command socair is the engine and CLI for Socair model assurance.
//
// The CLI is a thin caller of the same engine the click-ops wizard uses. It is
// not the product surface; it is the harness.
package main

import (
	"fmt"
	"github.com/defilantech/socair/internal/engine"
	"os"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	if asksForHelp(os.Args[2:]) {
		usage()
		return
	}
	switch os.Args[1] {
	case "version":
		fmt.Printf("socair %s\n", engine.Version)
	case "inspect":
		if len(os.Args) < 3 {
			fmt.Fprintln(os.Stderr, "usage: socair inspect <path>")
			os.Exit(2)
		}
		if err := inspect(os.Args[2]); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
	case "scan":
		if len(os.Args) < 3 {
			fmt.Fprintln(os.Stderr, "usage: socair scan <path> [--format report|cyclonedx|spdx] [--store <path>]")
			os.Exit(2)
		}
		if err := scan(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
	case "corpus":
		if len(os.Args) < 3 {
			fmt.Fprintln(os.Stderr, "usage: socair corpus <dir>")
			os.Exit(2)
		}
		if err := corpus(os.Args[2]); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
	case "discover":
		if err := discoverCmd(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
	case "template":
		if len(os.Args) < 3 {
			fmt.Fprintln(os.Stderr, "usage: socair template <path>")
			os.Exit(2)
		}
		if err := templateDump(os.Args[2]); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
	case "tensors":
		if err := tensorsCmd(os.Args[2:]); err != nil {
			if err != errNotIdentical {
				fmt.Fprintln(os.Stderr, "error:", err)
			}
			os.Exit(1)
		}
	case "render":
		if err := renderCmd(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
	case "airlock":
		if err := airlockCmd(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
	case "inventory":
		if err := inventoryCmd(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
	case "serve":
		if err := serveCmd(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
	case "health":
		if err := healthCmd(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
	case "key":
		if err := keyCmd(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
	case "sign":
		if err := signCmd(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
	case "feed":
		if err := feedCmd(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
	case "accept":
		if err := acceptCmd(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
	case "review":
		if err := reviewCmd(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
	case "verify":
		if err := verifyCmd(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
	case "attach":
		if err := attachCmd(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
	case "demo":
		if err := demoCmd(); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
	case "-h", "--help", "help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n", os.Args[1])
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `socair, model assurance engine

Usage:
  socair version
  socair inspect <path>    read an artifact and print its manifest as JSON
  socair scan <path>       run the Tier 1 checks and print the report as JSON
                           (and the opt-in Tier 2 helper, with SOCAIR_TIER2_HELPER set; docs/tier2.md)
  socair corpus <dir>      sweep every GGUF under a directory, headers only
  socair discover [--root <dir>]... [--no-defaults] [--json] [--scan] [--full]
                           discover local models across Ollama, HF cache, LM Studio, and local roots
  socair template <path>   print the chat template and its check findings
  socair tensors <path> [--out <file>]
                           fingerprint every tensor: a socair.tensors/v1 manifest (docs/tensors.md)
  socair tensors diff <artifact|manifest> <reference artifact|manifest>
                           compare two models tensor by tensor; exit 1 unless every tensor matches by name
  socair tensors lineage <artifact> <base> [--out <file>]
                           compute cross-format spectral residual lineage against a base model
  socair tensors merge-check <artifact> <parent-a> <parent-b> [--out <file>]
                           decompose an artifact against two parents (linear interpolation or frankenmerge)
  socair tensors adapter-inspect <path> [--out <file>]
                           compute LoRA A/B norms, exact ΔW singular values, effective rank, and outlier scores
  socair render <path>     scan and write the HTML report to stdout (unsigned; --pdf, --sarif, --cyclonedx, --spdx <out>)
  socair render --attestation <r.dsse.json> (--trusted <key.pub|dir> | --store <path>) [--artifact <path>]
                           verify a signed attestation and render it as signed
  socair render --report <report.json>
                           render a saved report without scanning again (unsigned)
  socair key gen --out <prefix> [--issuer <name>]   create an Ed25519 signing key pair
  socair sign --key <key> --report <report.json>   sign a report as a DSSE attestation (default, offline)
  socair sign --sigstore <private|public> --report <report.json>   sign a report as a keyless Sigstore bundle (docs/sigstore-signing.md)
  socair feed sign <dir> --key <key> --issuer <name> --version <v> --expires <time>
                           sign a reference-data feed (denylist, templates, tokenizers)
  socair feed verify <dir> --keys <key.pub|dir> [--store <path>]   check a feed before importing it
  socair feed tokenizer-table <tokenizer.json|model.gguf> --name <name>
                           write a canonical tokenizer table for a feed or SOCAIR_TOKENIZER_REFERENCE
  socair feed lineage-fingerprint <path> --name <name> [--alias <a1,a2>] [--samples <n>]
                           write a compact base-model lineage fingerprint for a feed's lineage/ directory
  socair accept --attestation <r.dsse.json> --key <acceptor.key> (--trusted <key.pub|dir> | --store <path>) --by <name> --expires <time>
                           sign an acceptance of a withheld report's untested surfaces
  socair review --attestation <r.dsse.json> --key <reviewer.key> (--trusted <key.pub|dir> | --store <path>) --by <name> --expires <time> --statement <text>
                           sign an internal review clearing a withheld report's LEAD rows
  socair sign --key <key> --attestation <r.dsse.json> (--trusted <key.pub|dir> | --store <path>) [--acceptance <a.dsse.json> --acceptors <dir>] [--review <lr.dsse.json> --reviewers <dir>]
                           re-issue it as authorized with conditions
  socair verify <attestation> --trusted <key.pub|dir> [--artifact <path>]
                           verify an attestation, and that a file is its artifact
  socair sign --key <key> --bom --attestation <r.dsse.json> [--cyclonedx <bom.json> | --spdx [<bom.spdx.json>]]
                           sign the attestation's CycloneDX or SPDX 3.0 BOM (an inventory, not a promotion ticket)
  socair verify --bom <bom.dsse.json> --trusted <key.pub|dir> [--artifact <path>] [--cyclonedx <out.json>] [--spdx <out.spdx.json>]
                           verify a signed BOM, and write the BOM it carries
  socair attach <registry/repo:tag> --attestation <r.dsse.json> (--key <key> | --sigstore <private|public>) (--trusted <key.pub|dir> | --store <path>)
                           bind an attestation to an OCI model artifact and push it as a referrer (docs/oci.md)
  socair verify <registry/repo:tag> (--trusted <key.pub|dir> | --sigstore-root <root.json> ... | --store <path>)
                           find and verify the attestations on an OCI model artifact
  socair airlock init <store>   create the store, staging, and activity log
  socair airlock pull      pull a file, or a whole repo at a pinned commit, into staging
  socair airlock ingest    resolve a local file or directory, an offline HF cache entry, or an Ollama model (--ollama <name:tag>)
  socair airlock trust add <key.pub>   trust a signing key for promotion (--identity --issuer <url> --subject <san> for Sigstore)
  socair airlock promote   promote a file or model directory with a signed attestation
  socair airlock convert <checkpoint> --attestation <a.dsse.json> --key <key>
                           rebuild a pickle checkpoint as safetensors in staging, with a signed derivation record
  socair airlock recheck [--rescan]   re-check the clean store against the current feed and check set
  socair airlock feed accept <feed dir> --keys <key.pub|dir> --reason <why>
                           make a feed the store's newest on purpose, even an older one (logged)
  socair airlock log       print the airlock activity log (--verify checks its hash chain)
  socair airlock export --out <dir> [--key <k>]   write a shareable, signed snapshot of the store
  socair airlock serve-hub [--addr <host:port>]   serve admitted models read-only over the Hugging Face Hub API
  socair airlock serve-oci [--addr <host:port>]   serve admitted models read-only over OCI distribution (v1.1 + Referrers)
  socair inventory verify <dir> --trusted <key.pub|dir>   verify an exported inventory snapshot
  socair serve [--scan-root <dir>]...   run the engine HTTP/JSON API for the click-ops wizard;
                           it reads a path a request names only under a scan root
  socair health [--addr <host:port>]   exit 0 only if a running API reports healthy (a container probe)
  socair demo              write a SAMPLE attestation that shows what a report looks like
`)
}
