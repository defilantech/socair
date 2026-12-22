package main

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/defilantech/socair/internal/airlock"
	"github.com/defilantech/socair/internal/attest"
	"github.com/defilantech/socair/internal/leadreview"
	"github.com/defilantech/socair/internal/report"
)

// reviewCmd signs an internal LEAD review of a withheld report carrying LEAD
// rows (and no FAIL rows).
//
//	socair review --attestation <r.dsse.json> --key <reviewer.key> --by <name>
//	              --expires <RFC 3339> --statement <text>
//	              [--file <path:sha256> ...]
//	              (--trusted <key.pub|dir> | --store <path>) [--out <review.dsse.json>]
func reviewCmd(args []string) error {
	fs := parseFlags(args)
	if err := fs.allow("attestation", "by", "expires", "file", "key", "out", "statement", "store", "trusted"); err != nil {
		return err
	}
	in, keyPath, by, exp, stmt := fs.val("attestation"), fs.val("key"), fs.val("by"), fs.val("expires"), fs.val("statement")
	if in == "" || keyPath == "" || by == "" || exp == "" || stmt == "" {
		return errors.New("usage: socair review --attestation <r.dsse.json> --key <reviewer.key> --by <name> --expires <RFC 3339> --statement <text> (--trusted <key.pub|dir> | --store <path>) [--file <path:sha256>] [--out <path>]")
	}
	expires, err := time.Parse(time.RFC3339, exp)
	if err != nil {
		return fmt.Errorf("--expires %q is not RFC 3339, e.g. 2027-01-31T00:00:00Z", exp)
	}
	ring, err := trustedFor(fs, "trusted", (*airlock.Store).TrustedKeys)
	if err != nil {
		return err
	}
	env, err := os.ReadFile(in)
	if err != nil {
		return err
	}
	v, err := attest.Verify(env, ring)
	if err != nil {
		return err
	}
	k, err := attest.LoadPrivateKey(keyPath)
	if err != nil {
		return err
	}
	var reviewedFiles []leadreview.ReviewedFile
	if spec := fs.val("file"); spec != "" {
		for _, item := range strings.Split(spec, ",") {
			item = strings.TrimSpace(item)
			if item == "" {
				continue
			}
			p, h, ok := strings.Cut(item, ":")
			if !ok {
				return fmt.Errorf("--file %q must be <path>:<sha256>", item)
			}
			reviewedFiles = append(reviewedFiles, leadreview.ReviewedFile{Path: p, SHA256: h})
		}
	}
	raw, err := attest.ReviewLeads(v, k, by, expires, stmt, reviewedFiles, time.Now())
	if err != nil {
		return err
	}
	out := fs.val("out")
	if out == "" {
		out = strings.TrimSuffix(in, ".dsse.json") + ".review.dsse.json"
	}
	if err := os.WriteFile(out, raw, 0o644); err != nil {
		return err
	}
	lr, err := leadreview.Parse(raw)
	if err != nil {
		return err
	}
	fmt.Printf("%s cleared %d LEAD row(s) of %s by internal review until %s, with key %s\n  %s\n  %s\n",
		by, len(lr.ReviewedLeads), v.Document.Header.DocumentID, expires.UTC().Format(time.RFC3339), attest.ShortID(k.ID),
		report.RowNames(lr.ReviewedLeads), out)
	return nil
}
