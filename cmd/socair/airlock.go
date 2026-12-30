package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/defilantech/socair/internal/airlock"
	"github.com/defilantech/socair/internal/attest"
	"github.com/defilantech/socair/internal/engine"
	"github.com/defilantech/socair/internal/inventory"
	"github.com/defilantech/socair/internal/report"
)

// airlockCmd is the controlled junction between untrusted egress and the clean
// store. A pull lands in staging; only a promotion moves bytes across.
func airlockCmd(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: socair airlock <init|pull|ingest|trust|promote|convert|recheck|feed|log|export|serve-hub|serve-oci>")
	}
	switch args[0] {
	case "init":
		return airlockInit(args[1:])
	case "pull":
		return airlockPull(args[1:])
	case "ingest":
		return airlockIngest(args[1:])
	case "trust":
		return airlockTrust(args[1:])
	case "promote":
		return airlockPromote(args[1:])
	case "convert":
		return airlockConvert(args[1:])
	case "recheck":
		return airlockRecheck(args[1:])
	case "feed":
		return airlockFeed(args[1:])
	case "log":
		return airlockLog(args[1:])
	case "export":
		return airlockExport(args[1:])
	case "serve-hub":
		return airlockServeHub(args[1:])
	case "serve-oci":
		return airlockServeOCI(args[1:])
	default:
		return fmt.Errorf("unknown airlock command %q", args[0])
	}
}

func airlockInit(args []string) error {
	fs := parseFlags(args)
	if err := fs.allow("store"); err != nil {
		return err
	}
	root := storeRoot(fs)
	if len(fs.pos) > 0 {
		root = fs.pos[0]
	}
	s, err := airlock.Init(root)
	if err != nil {
		return err
	}
	fmt.Printf("airlock store ready at %s\n  incoming/  pulls and ingests that have not crossed\n  clean/     promoted artifacts, keyed by hash\n  log.jsonl  append-only activity log\n", s.Root)
	return nil
}

func airlockPull(args []string) error {
	fs := parseFlags(args)
	if err := fs.allow("concurrency", "exclude", "file", "include", "repo", "revision", "sha256", "store"); err != nil {
		return err
	}
	repo, sha, file := fs.val("repo"), fs.val("sha256"), fs.val("file")
	include, err := fs.patterns("include")
	if err != nil {
		return err
	}
	exclude, err := fs.patterns("exclude")
	if err != nil {
		return err
	}
	sel := airlock.Selection{Include: include, Exclude: exclude}
	if repo == "" || (file != "" && sha == "") {
		return errors.New("usage: socair airlock pull --repo <org/name> --file <name> --sha256 <hash> [--revision main] [--store <path>]\n" +
			"       socair airlock pull --repo <org/name> (--revision <commit> | --sha256 <manifest digest>) [--include <glob>]... [--exclude <glob>]... [--concurrency <n>] [--store <path>]   whole repo, as a model directory")
	}
	if file != "" && (len(sel.Include) > 0 || len(sel.Exclude) > 0) {
		return errors.New("--include and --exclude select files from a whole-repo pull; a single-file pull names its file with --file")
	}
	opts, err := pullOptions(fs, file)
	if err != nil {
		return err
	}
	s, err := airlock.Open(storeRoot(fs))
	if err != nil {
		return err
	}
	if file == "" {
		opts.Progress = func(p airlock.PullProgress) {
			fmt.Fprintln(os.Stderr, pullProgressLine(p))
		}
		ev, staged, err := airlock.PullRepoSelectedWith(context.Background(), s, repo, fs.val("revision"), sha, sel, airlock.DefaultEgressPolicy(), opts)
		if err != nil {
			return err
		}
		fmt.Printf("pulled %s as a model directory\n  manifest digest %s\n  %s\nstaged at %s\n%s",
			repo, ev.SHA256, ev.Detail, staged, scanHint(staged))
		return nil
	}
	dst, err := s.StagingFile(sha, file)
	if err != nil {
		return err
	}
	ev, err := airlock.Pull(context.Background(), s, dst, repo, fs.val("revision"), sha, airlock.DefaultEgressPolicy())
	if err != nil {
		return err
	}
	fmt.Printf("pulled %s from %s at %s\nstaged at %s\n%s", ev.SHA256, repo, revOrMain(fs), dst, scanHint(dst))
	return nil
}

// pullProgressLine is one stderr progress line for a whole-repo pull:
// counts only, never paths or values from the artifact.
func pullProgressLine(p airlock.PullProgress) string {
	return fmt.Sprintf("airlock pull: %d/%d files, %d/%d bytes", p.FilesDone, p.FilesTotal, p.BytesDone, p.BytesTotal)
}

// pullOptions parses the whole-repo pull's execution options. The flag wins
// over SOCAIR_PULL_CONCURRENCY, which internal/airlock reads when no flag is
// given. --concurrency is refused on a single-file pull rather than ignored.
func pullOptions(fs *flagSet, file string) (airlock.PullOptions, error) {
	var opts airlock.PullOptions
	v, given := fs.vals["concurrency"]
	if !given {
		return opts, nil
	}
	if file != "" {
		return opts, errors.New("--concurrency applies to a whole-repo pull; a single-file pull fetches one file")
	}
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 {
		return opts, fmt.Errorf("invalid --concurrency %q: must be a positive integer", v)
	}
	opts.Concurrency = n
	return opts, nil
}

// scanHint is the scan invocation a pull prints for what it staged: the
// provenance manifest the pull wrote beside it is read only when a scan is
// pointed at it, for a single file as for a directory.
func scanHint(staged string) string {
	return fmt.Sprintf("scan it with its provenance:\n  SOCAIR_PROVENANCE=%s socair scan %s\n",
		filepath.Join(filepath.Dir(staged), airlock.ProvenanceFile), staged)
}

func airlockIngest(args []string) error {
	fs := parseFlags(args)
	if err := fs.allow("cache", "file", "local", "ollama", "ollama-dir", "repo", "revision", "scan", "store"); err != nil {
		return err
	}
	s, err := airlock.Open(storeRoot(fs))
	if err != nil {
		return err
	}

	var resolved, source, provPath string
	recorded := false
	switch {
	case fs.has("local"):
		source = "local"
		resolved, err = airlock.IngestLocal(fs.val("local"))
	case fs.has("cache"):
		source = "cache"
		resolved, err = airlock.ResolveCache(airlock.DefaultCacheDir(), fs.val("repo"), fs.val("revision"), fs.val("file"))
	case fs.has("ollama"):
		source = "ollama"
		_, resolved, err = airlock.IngestOllama(s, fs.val("ollama-dir"), fs.val("ollama"))
		recorded = true
		if err == nil {
			provPath = filepath.Join(filepath.Dir(resolved), airlock.ProvenanceFile)
		}
	default:
		return errors.New("usage: socair airlock ingest --local <file or directory> | --cache --repo <org/name> [--file <name>] [--revision main] | --ollama <name:tag> [--ollama-dir <path>] [--scan]")
	}
	if err != nil {
		return err
	}

	ev := airlock.Event{Action: airlock.ActionIngest, Outcome: airlock.OutcomeOK, Source: source, Detail: resolved}

	// --scan proves the ingest fills Sections 2 and 3 of the report.
	if fs.has("scan") {
		d, err := engine.ScanWith(resolved, engine.ModeFull, engine.Inputs{Provenance: provPath, Feed: feedHook(s.Root)})
		if err != nil {
			return err
		}
		if problems := report.Validate(d); len(problems) != 0 {
			return fmt.Errorf("report did not validate: %v", problems)
		}
		ev.SHA256 = d.Artifact.SHA256
		b, err := json.MarshalIndent(d, "", "  ")
		if err != nil {
			return err
		}
		fmt.Println(string(b))
	} else {
		fmt.Println(resolved)
	}
	if recorded {
		return nil
	}
	return s.Record(ev)
}

func airlockPromote(args []string) error {
	fs := parseFlags(args)
	if err := fs.allow("attestation", "provenance", "report", "store"); err != nil {
		return err
	}
	if fs.val("report") != "" {
		return errors.New("promote takes a signed attestation, not a bare report: sign it with `socair sign`, then pass --attestation")
	}
	if len(fs.pos) != 1 || fs.val("attestation") == "" {
		return errors.New("usage: socair airlock promote <artifact> --attestation <attestation.dsse.json> [--provenance <provenance.json>] [--store <path>]")
	}
	s, err := airlock.Open(storeRoot(fs))
	if err != nil {
		return err
	}
	artifact := fs.pos[0]
	opts := airlock.PromoteOptions{Provenance: fs.val("provenance")}
	ev, err := airlock.PromoteWith(s, artifact, fs.val("attestation"), opts)
	if err != nil {
		return err
	}
	fmt.Printf("promoted %s into the clean store\n  %s\n  outcome: %s (%s)\n",
		ev.SHA256, s.CleanPath(ev.SHA256), ev.Outcome, ev.Detail)
	return nil
}

// airlockRecheck re-checks the clean store: socair airlock recheck [--rescan] [--store <p>].
func airlockRecheck(args []string) error {
	fs := parseFlags(args)
	if err := fs.allow("rescan", "store"); err != nil {
		return err
	}
	if len(fs.pos) > 0 || (fs.has("rescan") && !fs.bare["rescan"]) {
		return errors.New("usage: socair airlock recheck [--rescan] [--store <path>]")
	}
	s, err := airlock.Open(storeRoot(fs))
	if err != nil {
		return err
	}
	results, err := s.Recheck(airlock.RecheckOptions{Rescan: fs.has("rescan")})
	counts := map[string]int{}
	for _, r := range results {
		counts[r.Outcome]++
		fmt.Printf("%s  %-10s %s\n    %s\n", shortHash(r.ID), r.Outcome, r.Name, r.Reason)
	}
	if err != nil {
		return err
	}
	if len(results) == 0 {
		fmt.Println("no models in the clean store")
		return nil
	}
	feed := "no feed"
	if f := results[0].Feed; f != nil {
		feed = fmt.Sprintf("feed %s %s (key %s)", f.Issuer, f.Version, attest.ShortID(f.KeyID))
	}
	fmt.Printf("rechecked %d clean model(s) against %s, check set %s: %d flagged, %d incomplete, %d unchanged\n"+
		"Each result is in clean/<id>/%s and the activity log. Nothing was moved, deleted, or re-signed.\n",
		len(results), feed, engine.CheckSetVersion, counts[airlock.OutcomeFlagged], counts[airlock.OutcomeIncomplete],
		counts[airlock.OutcomeUnchanged], airlock.RecheckFile)
	warnRecheckFeed(results[0].Feed)
	switch {
	case counts[airlock.OutcomeFlagged] > 0:
		return fmt.Errorf("%d model(s) in the clean store are flagged: they would now be withheld, and they stay in clean/ until a person acts", counts[airlock.OutcomeFlagged])
	case counts[airlock.OutcomeIncomplete] > 0:
		return fmt.Errorf("%d model(s) could not be fully re-checked; the reasons are above", counts[airlock.OutcomeIncomplete])
	}
	return nil
}

func airlockTrust(args []string) error {
	const usage = "usage: socair airlock trust add [--acceptor | --reviewer] <key.pub> [--name <issuer>] [--store <path>]\n" +
		"       socair airlock trust add --identity --issuer <url> --subject <san> [--trusted-root <trusted_root.json>] [--allow-no-tlog] [--store <path>]"
	if len(args) == 0 || args[0] != "add" {
		return errors.New(usage)
	}
	fs := parseFlags(args[1:])
	if err := fs.allow("acceptor", "allow-no-tlog", "identity", "issuer", "name", "reviewer", "store", "subject", "trusted-root"); err != nil {
		return err
	}
	if fs.has("identity") {
		if fs.has("acceptor") || fs.has("reviewer") || len(fs.pos) > 0 {
			return errors.New(usage)
		}
		issuer, subject := fs.val("issuer"), fs.val("subject")
		if issuer == "" || subject == "" || issuer == "true" || subject == "true" {
			return errors.New(usage)
		}
		s, err := airlock.Open(storeRoot(fs))
		if err != nil {
			return err
		}
		var reqTlog *bool
		if fs.has("allow-no-tlog") {
			v := false
			reqTlog = &v
		}
		if err := s.TrustIdentity(issuer, subject, fs.val("trusted-root"), reqTlog); err != nil {
			return err
		}
		fmt.Printf("store %s now trusts Sigstore identity %s (%s)\n", s.Root, subject, issuer)
		return nil
	}
	// "--acceptor key.pub" parses as a flag with a value, "key.pub
	// --acceptor" as a bare flag; both mean the same.
	acceptor := fs.has("acceptor")
	if v := fs.val("acceptor"); v != "" && v != "true" {
		fs.pos = append(fs.pos, v)
	}
	reviewer := fs.has("reviewer")
	if v := fs.val("reviewer"); v != "" && v != "true" {
		fs.pos = append(fs.pos, v)
	}
	if acceptor && reviewer {
		return errors.New("pass at most one of --acceptor or --reviewer")
	}
	if len(fs.pos) != 1 {
		return errors.New(usage)
	}
	s, err := airlock.Open(storeRoot(fs))
	if err != nil {
		return err
	}
	if acceptor {
		id, err := s.TrustAcceptor(fs.pos[0])
		if err != nil {
			return err
		}
		fmt.Printf("store %s now honours acceptances signed by key %s\n", s.Root, id)
		return nil
	}
	if reviewer {
		id, err := s.TrustReviewer(fs.pos[0])
		if err != nil {
			return err
		}
		fmt.Printf("store %s now honours internal LEAD reviews signed by key %s\n", s.Root, id)
		return nil
	}
	name := fs.val("name")
	if name == "true" {
		return errors.New(usage)
	}
	id, err := s.TrustAs(fs.pos[0], name)
	if err != nil {
		return err
	}
	if _, names, err := s.TrustedIssuers(); err == nil && names[id] != "" {
		fmt.Printf("store %s now trusts signing key %s as issuer %q\n", s.Root, id, names[id])
	} else {
		fmt.Printf("store %s now trusts signing key %s (unnamed: attestations it signs show their issuer as claimed; pass --name to name it)\n", s.Root, id)
	}
	return nil
}

func airlockLog(args []string) error {
	fs := parseFlags(args)
	if err := fs.allow("expect-head", "store", "verify"); err != nil {
		return err
	}
	s, err := airlock.Open(storeRoot(fs))
	if err != nil {
		return err
	}
	if fs.has("verify") || fs.val("expect-head") != "" {
		r, err := s.Verify(airlock.VerifyOptions{ExpectHead: fs.val("expect-head")})
		if err != nil {
			return err
		}
		if r.Broken != 0 {
			return fmt.Errorf("activity log chain broken at line %d: %s", r.Broken, r.Reason)
		}
		fmt.Printf("activity log chain intact: %d entries", r.Entries)
		if r.Legacy > 0 {
			fmt.Printf(" (the first %d predate chaining and are not covered)", r.Legacy)
		}
		fmt.Printf("\nhead %s\nRecord the head; `socair airlock log --verify --expect-head <head>` later also detects entries cut off the end.\n", r.Head)
		return nil
	}
	ev, err := s.Events()
	if err != nil {
		return err
	}
	if len(ev) == 0 {
		fmt.Println("no airlock activity")
		return nil
	}
	for _, e := range ev {
		fmt.Printf("%s  %-8s %-11s %s  %s  %s\n",
			e.TS, e.Action, e.Outcome, shortHash(e.SHA256), e.Repo, e.Detail)
	}
	return nil
}

// storeRoot resolves the store: --store, then SOCAIR_STORE, then ~/.socair/store.
func storeRoot(fs *flagSet) string {
	if v := fs.val("store"); v != "" {
		return v
	}
	if v := strings.TrimSpace(os.Getenv("SOCAIR_STORE")); v != "" {
		return v
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return filepath.Join(".socair", "store")
	}
	return filepath.Join(home, ".socair", "store")
}

func revOrMain(fs *flagSet) string {
	if v := fs.val("revision"); v != "" {
		return v
	}
	return "main"
}

func shortHash(sha string) string {
	if len(sha) >= 12 {
		return sha[:12]
	}
	if sha == "" {
		return "-"
	}
	return sha
}

// flagSet is the CLI's hand-rolled flag parser, matching the render command's
// convention of flags before or after positionals.
type flagSet struct {
	vals map[string]string
	// all keeps every value a repeated flag was given, in order.
	all map[string][]string
	// bare marks flags given with no value.
	bare map[string]bool
	pos  []string
}

func parseFlags(args []string) *flagSet {
	fs := &flagSet{vals: map[string]string{}, all: map[string][]string{}, bare: map[string]bool{}}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !strings.HasPrefix(a, "--") {
			fs.pos = append(fs.pos, a)
			continue
		}
		key := strings.TrimPrefix(a, "--")
		if eq := strings.IndexByte(key, '='); eq >= 0 {
			fs.set(key[:eq], key[eq+1:])
			continue
		}
		if i+1 >= len(args) || strings.HasPrefix(args[i+1], "--") {
			fs.vals[key] = "true"
			fs.bare[key] = true
			continue
		}
		i++
		fs.set(key, args[i])
	}
	return fs
}

func (f *flagSet) set(key, v string) {
	f.vals[key] = v
	f.all[key] = append(f.all[key], v)
}

// patterns returns every value of a repeatable pattern flag, each split on
// the commas outside [...]. A pattern narrows what a command does, so a bare
// flag or an empty pattern is refused rather than dropped, which would widen
// it.
func (f *flagSet) patterns(key string) ([]string, error) {
	if f.bare[key] {
		return nil, fmt.Errorf("--%s needs a pattern", key)
	}
	var out []string
	for _, v := range f.all[key] {
		for _, part := range splitOutsideBrackets(v) {
			if part = strings.TrimSpace(part); part == "" {
				return nil, fmt.Errorf("--%s has an empty pattern in %q", key, v)
			}
			out = append(out, part)
		}
	}
	return out, nil
}

func splitOutsideBrackets(s string) []string {
	var parts []string
	depth, start := 0, 0
	for i, r := range s {
		switch {
		case r == '[':
			depth++
		case r == ']' && depth > 0:
			depth--
		case r == ',' && depth == 0:
			parts = append(parts, s[start:i])
			start = i + 1
		}
	}
	return append(parts, s[start:])
}

// allow refuses a flag the command does not take, so a mistyped flag
// (--stroe for --store) is an error rather than quietly ignored and replaced
// by its default. TestEveryCommandAllowsWhatItReads holds each command's
// list to the flags it reads.
func (f *flagSet) allow(keys ...string) error {
	ok := map[string]bool{}
	for _, k := range keys {
		ok[k] = true
	}
	var bad []string
	for k := range f.vals {
		if !ok[k] {
			bad = append(bad, "--"+k)
		}
	}
	if len(bad) == 0 {
		return nil
	}
	sort.Strings(bad)
	takes := make([]string, len(keys))
	for i, k := range keys {
		takes[i] = "--" + k
	}
	sort.Strings(takes)
	if len(takes) == 0 {
		return fmt.Errorf("unknown flag %s: this command takes no flags", strings.Join(bad, ", "))
	}
	return fmt.Errorf("unknown flag %s: this command takes %s", strings.Join(bad, ", "), strings.Join(takes, ", "))
}

func (f *flagSet) val(key string) string { return f.vals[key] }
func (f *flagSet) has(key string) bool   { return f.vals[key] != "" }

// airlockExport writes a snapshot of the store: socair airlock export --out <dir> [--key <k>] [--store <p>].
func airlockExport(args []string) error {
	fs := parseFlags(args)
	if err := fs.allow("key", "out", "store"); err != nil {
		return err
	}
	if fs.val("out") == "" {
		return errors.New("usage: socair airlock export --out <dir> [--key <operator.key>] [--store <path>]")
	}
	s, err := airlock.Open(storeRoot(fs))
	if err != nil {
		return err
	}
	var k *attest.PrivateKey
	if fs.val("key") != "" {
		if k, err = attest.LoadPrivateKey(fs.val("key")); err != nil {
			return err
		}
	}
	st, err := inventory.Export(s, fs.val("out"), k, time.Now(), "socair "+engine.Version)
	if err != nil {
		return err
	}
	signed := "UNSIGNED (pass --key to sign)"
	if k != nil {
		signed = "signed by key " + attest.ShortID(k.ID)
	}
	fmt.Printf("exported %d approved model(s), %d other, %s, to %s\n", len(st.Predicate.Models), len(st.Predicate.Other), signed, fs.val("out"))
	return nil
}
