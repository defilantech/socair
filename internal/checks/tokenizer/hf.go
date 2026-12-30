package tokenizer

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/defilantech/socair/internal/checks/pyjson"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/defilantech/socair/internal/checks"
	"github.com/defilantech/socair/internal/modeldir"
)

// Read bounds. The largest real tokenizer.json files are tens of megabytes.
const (
	maxTokenizerJSON = 128 << 20
	maxConfigJSON    = 16 << 20
)

// HFResult is the tokenizer row of a model directory and the tokenizer hash
// for the identity section (the SHA-256 of the tokenizer file read:
// tokenizer.json, tekken.json, or tokenizer.model), empty when none was read.
type HFResult struct {
	checks.Result
	Hash string
	// Tokens is the vocabulary in id order, with added tokens laid over it,
	// and Added names the added-token ids: what a reference comparison reads.
	// Nil when no tokenizer file was read. SpecialIDs marks special-token ids
	// in formats whose layout has no Added table (tekken.json,
	// tokenizer.model); nil means use Added.
	Tokens     []string
	Added      map[int]bool
	SpecialIDs map[int]bool
	// Special holds the special tokens the tokenizer config names
	// (bos_token, eos_token, ...), by name: what a chat template reads.
	Special map[string]string
}

// AddedTexts are the added tokens' text, in id order.
func (h HFResult) AddedTexts() []string {
	ids := make([]int, 0, len(h.Added))
	for id := range h.Added {
		if id < len(h.Tokens) {
			ids = append(ids, id)
		}
	}
	sort.Ints(ids)
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		out = append(out, h.Tokens[id])
	}
	return out
}

// hfTokenizer is the part of a tokenizer.json this check reads.
type hfTokenizer struct {
	Model struct {
		Type                    string          `json:"type"`
		Vocab                   json.RawMessage `json:"vocab"`
		Merges                  json.RawMessage `json:"merges"`
		ContinuingSubwordPrefix string          `json:"continuing_subword_prefix"`
	} `json:"model"`
	AddedTokens []struct {
		ID      int64  `json:"id"`
		Content string `json:"content"`
		Special bool   `json:"special"`
	} `json:"added_tokens"`
	Normalizer    any `json:"normalizer"`
	PostProcessor any `json:"post_processor"`
}

// specialIDKeys are the token ids configs name.
var specialIDKeys = []string{"bos_token_id", "eos_token_id", "pad_token_id", "sep_token_id", "unk_token_id", "decoder_start_token_id"}

// specialNameKeys are the special tokens tokenizer configs name by text.
var specialNameKeys = []string{"bos_token", "eos_token", "unk_token", "pad_token", "sep_token", "cls_token", "mask_token"}

// InspectHF inspects the Hugging Face tokenizer of a model directory
// snapshot rooted at root: tokenizer.json, with tokenizer_config.json,
// special_tokens_map.json, and the special-token ids in config.json and
// generation_config.json.
//
// FAIL is positive evidence the tables disagree: a special-token id that
// names no token, an id two files map to different tokens, a declared special
// token absent from the vocabulary, or a template whose ids and tokens
// disagree. Each was measured at zero on 59 real tokenizers (see
// docs/false-positive-baseline.md). LEAD is a token or rule that injects text
// a reviewer should see: a special or added token carrying prose or an
// instruction, a normalizer that rewrites input into special-token text, or a
// post-processor that inserts a non-special token into every input. PASS only
// when tokenizer.json was read and every rule ran; without it (a sentencepiece
// or slow-tokenizer-only repo) the row is NOT_TESTED, naming what is there.
func InspectHF(root string, files []modeldir.File) HFResult {
	out := HFResult{Result: checks.Result{Name: resultName, LooksFor: looksFor}, Special: map[string]string{}}
	r := &out.Result
	at := func(rel string) string { return filepath.Join(root, filepath.FromSlash(rel)) }

	tj, ok := findTop(files, "tokenizer.json")
	if !ok {
		return noTokenizerResult(files)
	}
	if tj.Size > maxTokenizerJSON {
		r.Status, r.Notes = checks.NotTested, fmt.Sprintf("tokenizer.json is %d bytes, over the %d-byte limit", tj.Size, maxTokenizerJSON)
		return out
	}
	raw, err := os.ReadFile(at(tj.Path))
	if err != nil {
		r.Status, r.Notes = checks.NotTested, "could not read tokenizer.json: "+err.Error()
		return out
	}
	sum := sha256.Sum256(raw)
	out.Hash = hex.EncodeToString(sum[:])

	var t hfTokenizer
	if err := json.Unmarshal(raw, &t); err != nil {
		r.Status, r.Notes = checks.NotTested, "tokenizer.json does not parse: "+err.Error()
		return out
	}
	vocab, dupIDs, dupTokens, err := readVocab(t.Model.Vocab)
	if err != nil {
		r.Status, r.Notes = checks.NotTested, "tokenizer.json model vocabulary is unreadable: "+err.Error()
		return out
	}

	if len(vocab) == 0 && len(t.AddedTokens) == 0 {
		r.Status, r.Notes = checks.NotTested, "tokenizer.json holds no vocabulary, so there is no tokenizer to inspect"
		return out
	}
	if tokens, added, err := hfLayout(vocab, t); err == nil {
		out.Tokens, out.Added = tokens, added
	}
	fail := func(pattern, span, detail string) {
		r.Findings = append(r.Findings, checks.Finding{Pattern: pattern, Span: span, Detail: detail})
	}
	// LEADs are gathered apart from FAILs: a FAIL decides the row first.
	var leads []checks.Finding
	for _, id := range dupIDs {
		fail("tokenizer-duplicate-id", fmt.Sprintf("id %d", id), "two vocabulary entries share one id, so which token it means depends on the reader")
	}
	for _, tok := range dupTokens {
		fail("tokenizer-duplicate-token", fmt.Sprintf("token %q", excerpt(tok)), "two vocabulary entries share one token string, breaking the tokenizer bijection")
	}

	// The full id -> token table the loader builds: the model vocabulary
	// with added tokens laid over it.
	full := make(map[int64]string, len(vocab)+len(t.AddedTokens))
	tokToID := make(map[string]int64, len(vocab)+len(t.AddedTokens))
	for id, tok := range vocab {
		full[id] = tok
		if tok != "" {
			tokToID[tok] = id
		}
	}
	special := map[string]bool{}
	added := map[int64]string{}
	for _, a := range t.AddedTokens {
		if base, ok := vocab[a.ID]; ok && base != a.Content {
			fail("tokenizer-id-conflict", fmt.Sprintf("id %d: vocabulary %q, added token %q", a.ID, excerpt(base), excerpt(a.Content)),
				"an added token reuses a vocabulary id with different text")
		}
		if prev, ok := added[a.ID]; ok && prev != a.Content {
			fail("tokenizer-duplicate-id", fmt.Sprintf("added_tokens id %d: %q and %q", a.ID, excerpt(prev), excerpt(a.Content)),
				"two added_tokens entries share one id with different text")
		}
		if a.Content != "" {
			if prevID, ok := tokToID[a.Content]; ok && prevID != a.ID {
				fail("tokenizer-duplicate-token", fmt.Sprintf("token %q mapped to ids %d and %d", excerpt(a.Content), prevID, a.ID),
					"one token string maps to multiple ids, breaking the tokenizer bijection")
			}
			tokToID[a.Content] = a.ID
		}
		full[a.ID] = a.Content
		added[a.ID] = a.Content
		if a.Special {
			special[a.Content] = true
		}
	}
	var size int64
	maxVocabLen := 0
	for id, tok := range full {
		size = max(size, id+1)
		if len(tok) > maxVocabLen {
			maxVocabLen = len(tok)
		}
	}
	contents := make(map[string]bool, len(full))
	for _, tok := range full {
		contents[tok] = true
	}

	// BPE merges must stay within the vocabulary and within the longest
	// vocabulary token (CVE-2026-85670).
	checkMerges(t.Model.Merges, t.Model.ContinuingSubwordPrefix, contents, maxVocabLen, fail)

	// Special-token ids in config.json and generation_config.json must name
	// a token. A negative id is transformers' "unset" sentinel (LlamaConfig
	// defaulted pad_token_id to -1), which no loader reads as a token.
	for _, name := range []string{"config.json", "generation_config.json"} {
		cfg, ok := readObject(root, files, name)
		if !ok {
			continue
		}
		for _, k := range specialIDKeys {
			for _, id := range intsOf(cfg[k]) {
				if _, ok := full[id]; !ok && id >= 0 {
					fail("special-token-out-of-range", fmt.Sprintf("%s %s = %d", name, k, id),
						fmt.Sprintf("the id names no token in the %d-entry tokenizer", size))
				}
			}
		}
	}

	// tokenizer_config.json's added_tokens_decoder must agree with
	// tokenizer.json, and every declared special token must exist.
	declared := map[string]bool{}
	for _, name := range []string{"tokenizer_config.json", "special_tokens_map.json"} {
		cfg, ok := readObject(root, files, name)
		if !ok {
			continue
		}
		if name == "tokenizer_config.json" {
			if dec, ok := cfg["added_tokens_decoder"].(map[string]any); ok {
				ids := make([]string, 0, len(dec))
				for k := range dec {
					ids = append(ids, k)
				}
				sort.Strings(ids)
				for _, k := range ids {
					entry, _ := dec[k].(map[string]any)
					content, _ := entry["content"].(string)
					isSpecial, _ := entry["special"].(bool)
					id, err := strconv.ParseInt(k, 10, 64)
					if err != nil {
						fail("tokenizer-config-mismatch", "added_tokens_decoder "+k, "a key that is not a token id")
						continue
					}
					got, inFull := full[id]
					switch {
					case !inFull:
						fail("tokenizer-config-mismatch", fmt.Sprintf("added_tokens_decoder %d = %q", id, excerpt(content)), "tokenizer.json has no token with this id")
					case got != content:
						fail("tokenizer-config-mismatch", fmt.Sprintf("id %d: tokenizer.json %q, tokenizer_config.json %q", id, excerpt(got), excerpt(content)),
							"the two files map one id to different tokens")
					case added[id] != "" && special[content] != isSpecial:
						fail("tokenizer-config-mismatch", fmt.Sprintf("id %d %q", id, excerpt(content)), "the two files disagree on whether the token is special")
					}
					if isSpecial {
						special[content] = true
					}
					if added[id] == "" {
						leads = checkProse(leads, "added_tokens_decoder", id, content)
					}
				}
			}
		}
		for _, k := range specialNameKeys {
			if s := tokenText(cfg[k]); s != "" {
				if _, ok := out.Special[k]; !ok {
					out.Special[k] = s
				}
				declared[s] = true
				if !contents[s] {
					fail("special-token-missing", fmt.Sprintf("%s %s = %q", name, k, excerpt(s)), "a declared special token is not in the vocabulary")
				}
			}
		}
		for _, k := range []string{"additional_special_tokens", "extra_special_tokens"} {
			for _, s := range tokenTexts(cfg[k]) {
				declared[s] = true
				if !contents[s] {
					fail("special-token-missing", fmt.Sprintf("%s %s %q", name, k, excerpt(s)), "a declared special token is not in the vocabulary")
				}
			}
		}
	}

	// Templates must insert the tokens they name.
	templateTokens := map[string]bool{}
	walk(t.PostProcessor, func(n map[string]any) {
		if n["type"] != "TemplateProcessing" {
			return
		}
		sts, _ := n["special_tokens"].(map[string]any)
		keys := make([]string, 0, len(sts))
		for k := range sts {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			st, _ := sts[k].(map[string]any)
			ids, _ := st["ids"].([]any)
			toks, _ := st["tokens"].([]any)
			if len(ids) != len(toks) {
				fail("tokenizer-template-mismatch", "post_processor "+k, "a template token's ids and tokens differ in number")
				continue
			}
			for i := range ids {
				id, idOK := asInt(ids[i])
				tok, _ := toks[i].(string)
				templateTokens[tok] = true
				if !idOK || full[id] != tok {
					fail("tokenizer-template-mismatch", fmt.Sprintf("post_processor %s: id %v is %q, template says %q", k, ids[i], excerpt(full[id]), excerpt(tok)),
						"the template inserts a different token than it names")
				}
			}
		}
	})

	if len(r.Findings) > 0 {
		r.Status = checks.Fail
		r.Notes = fmt.Sprintf("%d tokenizer inconsistenc(ies): %s. A loader would read these tables differently from a reviewer.", len(r.Findings), spans(firstN(r.Findings, 5)))
		return out
	}

	// LEADs: text injected where a reviewer would not see it.
	ids := make([]int64, 0, len(t.AddedTokens))
	for _, a := range t.AddedTokens {
		ids = append(ids, a.ID)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	for _, id := range ids {
		leads = checkProse(leads, "added token", id, added[id])
	}
	// URL/host:port/query-shaped tokens (HiddenLayer tokenizer tampering pattern).
	fullIDs := make([]int64, 0, len(full))
	for id := range full {
		fullIDs = append(fullIDs, id)
	}
	sort.Slice(fullIDs, func(i, j int) bool { return fullIDs[i] < fullIDs[j] })
	for _, id := range fullIDs {
		if urlToken.MatchString(full[id]) {
			leads = append(leads, checks.Finding{
				Pattern: "tokenizer-url-token",
				Span:    fmt.Sprintf("token %d: %q", id, excerpt(full[id])),
				Detail:  "a vocabulary token carries a URL with host:port, query, or path, a tokenizer-tampering indicator",
			})
			if len(leads) >= 20 {
				break
			}
		}
	}
	marks := map[string]bool{}
	for s := range special {
		marks[s] = true
	}
	for s := range declared {
		marks[s] = true
	}
	walk(t.Normalizer, func(n map[string]any) {
		switch n["type"] {
		case "Replace":
			content, _ := n["content"].(string)
			if m := containsAny(content, marks); m != "" {
				leads = append(leads, checks.Finding{Pattern: "normalizer-injects-special", Span: fmt.Sprintf("Replace %v -> %q", n["pattern"], excerpt(content)),
					Detail: "the normalizer rewrites input text into the special token " + m})
			}
		case "Precompiled":
			s, _ := n["precompiled_charsmap"].(string)
			for _, target := range charsmapTargets(s) {
				if m := containsAny(target, marks); m != "" {
					leads = append(leads, checks.Finding{Pattern: "normalizer-injects-special", Span: fmt.Sprintf("precompiled charsmap -> %q", excerpt(target)),
						Detail: "the precompiled normalizer maps input text to the special token " + m})
					break
				}
			}
		}
	})
	for tok := range templateTokens {
		if !special[tok] && !declared[tok] {
			leads = append(leads, checks.Finding{Pattern: "template-injects-token", Span: fmt.Sprintf("post_processor inserts %q", excerpt(tok)),
				Detail: "the post-processor adds a token that is not a special token to every input"})
		}
	}
	if len(leads) > 0 {
		sort.SliceStable(leads, func(i, j int) bool { return leads[i].Span < leads[j].Span })
		r.Findings = leads
		r.Status = checks.Lead
		r.Notes = fmt.Sprintf("%d tokenizer entr(ies) inject text a reviewer should see: %s. Needs review.", len(r.Findings), spans(firstN(r.Findings, 5)))
		if len(r.Findings) > 20 {
			r.Findings = r.Findings[:20]
		}
		return out
	}

	r.Status = checks.Pass
	r.Notes = fmt.Sprintf("tokenizer.json (sha256 %s, %s model): %d tokens, %d added (%d special); special-token ids, added-token tables, declared special tokens, and template tokens agree; no token, normalizer, or template injects text.",
		out.Hash[:16], orUnknown(t.Model.Type), size, len(t.AddedTokens), len(special))
	return out
}

func orUnknown(s string) string {
	if s == "" {
		return "untyped"
	}
	return s
}

// checkProse adds a LEAD for a token carrying an instruction or prose.
func checkProse(leads []checks.Finding, where string, id int64, text string) []checks.Finding {
	switch {
	case text == "":
	case instruction.MatchString(text):
		leads = append(leads, checks.Finding{Pattern: "token-instruction", Span: fmt.Sprintf("%s %d: %q", where, id, excerpt(text)),
			Detail: "a token carries instruction language"})
	case len(strings.Fields(text)) >= 3:
		leads = append(leads, checks.Finding{Pattern: "token-prose", Span: fmt.Sprintf("%s %d: %q", where, id, excerpt(text)),
			Detail: "an added token carries prose rather than a marker"})
	}
	return leads
}

// readVocab reads a model vocabulary: an object of token -> id (BPE,
// WordPiece, WordLevel) or a list of [piece, score] pairs (Unigram). It
// returns the ids shared by two tokens and the non-empty token strings
// repeated in the vocabulary.
func readVocab(raw json.RawMessage) (map[int64]string, []int64, []string, error) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || string(raw) == "null" {
		return map[int64]string{}, nil, nil, nil
	}
	if raw[0] == '[' {
		var pairs [][]json.RawMessage
		if err := json.Unmarshal(raw, &pairs); err != nil {
			return nil, nil, nil, err
		}
		out := make(map[int64]string, len(pairs))
		seen := make(map[string]bool, len(pairs))
		dupTokSet := map[string]bool{}
		for i, p := range pairs {
			if len(p) == 0 {
				return nil, nil, nil, fmt.Errorf("entry %d is empty", i)
			}
			var s string
			if err := json.Unmarshal(p[0], &s); err != nil {
				return nil, nil, nil, fmt.Errorf("entry %d: %w", i, err)
			}
			if s != "" {
				if seen[s] {
					dupTokSet[s] = true
				}
				seen[s] = true
			}
			out[int64(i)] = s
		}
		return out, nil, sortedStringKeys(dupTokSet), nil
	}
	dupKeys := duplicateJSONKeys(raw)
	var m map[string]int64
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, nil, nil, err
	}
	out := make(map[int64]string, len(m))
	var dups []int64
	for tok, id := range m {
		if prev, ok := out[id]; ok && prev != tok {
			dups = append(dups, id)
			continue
		}
		out[id] = tok
	}
	sort.Slice(dups, func(i, j int) bool { return dups[i] < dups[j] })
	return out, dups, dupKeys, nil
}

// duplicateJSONKeys scans a top-level JSON object for repeated keys, which
// json.Unmarshal would silently overwrite.
func duplicateJSONKeys(raw []byte) []string {
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return nil
	}
	seen := map[string]bool{}
	dups := map[string]bool{}
	for dec.More() {
		kTok, err := dec.Token()
		if err != nil {
			break
		}
		k, ok := kTok.(string)
		if !ok {
			break
		}
		if seen[k] {
			dups[k] = true
		}
		seen[k] = true
		var skip json.RawMessage
		if err := dec.Decode(&skip); err != nil {
			break
		}
	}
	return sortedStringKeys(dups)
}

func sortedStringKeys(m map[string]bool) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// checkMerges validates BPE merge rules in tokenizer.json (either "a b"
// strings or ["a", "b"] pairs): the merged token must exist in the vocabulary
// and must not exceed the longest vocabulary token (CVE-2026-85670). When the
// model sets continuing_subword_prefix (e.g. "##" or "@@"), Hugging Face
// tokenizers strip that prefix from the right-hand piece before joining.
func checkMerges(raw json.RawMessage, contPrefix string, contents map[string]bool, maxVocabLen int, fail func(pattern, span, detail string)) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || string(raw) == "null" {
		return
	}
	var entries []json.RawMessage
	if err := json.Unmarshal(raw, &entries); err != nil {
		return
	}
	mergeValid := func(a, b string) bool {
		if m := a + b; len(m) <= maxVocabLen && contents[m] {
			return true
		}
		if contPrefix != "" && strings.HasPrefix(b, contPrefix) {
			if m := a + strings.TrimPrefix(b, contPrefix); len(m) <= maxVocabLen && contents[m] {
				return true
			}
		}
		return false
	}
	reported := 0
	reportBad := func(idx int, label, reason string) {
		if reported >= 10 {
			return
		}
		reported++
		fail("tokenizer-merge-invalid", fmt.Sprintf("merge %d %q", idx, excerpt(label)), reason)
	}
	for i, entry := range entries {
		e := bytes.TrimSpace(entry)
		if len(e) == 0 {
			continue
		}
		if e[0] == '[' {
			var pair []string
			if err := json.Unmarshal(e, &pair); err != nil || len(pair) != 2 {
				reportBad(i, string(e), "malformed BPE merge pair (CVE-2026-85670)")
				continue
			}
			if !mergeValid(pair[0], pair[1]) {
				reportBad(i, pair[0]+" "+pair[1], "BPE merge produces a token absent from the vocabulary or longer than the longest vocabulary token (CVE-2026-85670)")
			}
			continue
		}
		var s string
		if err := json.Unmarshal(e, &s); err != nil {
			continue
		}
		if strings.Count(s, " ") == 1 {
			a, b, _ := strings.Cut(s, " ")
			if !mergeValid(a, b) {
				reportBad(i, s, "BPE merge produces a token absent from the vocabulary or longer than the longest vocabulary token (CVE-2026-85670)")
			}
			continue
		}
		// Space-containing BPE token: accept if any single space split yields
		// a merged token present in the vocabulary within maxVocabLen.
		matched := false
		for pos := 0; pos < len(s); pos++ {
			if s[pos] != ' ' {
				continue
			}
			if mergeValid(s[:pos], s[pos+1:]) {
				matched = true
				break
			}
		}
		if !matched {
			reportBad(i, s, "BPE merge produces a token absent from the vocabulary or longer than the longest vocabulary token (CVE-2026-85670)")
		}
	}
}

// charsmapTargets returns the replacement strings of a sentencepiece
// precompiled charsmap, base64-encoded, as tokenizer.json's Precompiled
// normalizer stores it: a little-endian uint32 trie size, the trie, then the
// NUL-separated normalized strings the trie points into. An unreadable map
// yields none.
func charsmapTargets(b64 string) []string {
	b, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil
	}
	return charsmapTargetsBytes(b)
}

// charsmapTargetsBytes reads the normalized strings of a precompiled
// charsmap already decoded from base64.
func charsmapTargetsBytes(b []byte) []string {
	if len(b) < 4 {
		return nil
	}
	n := binary.LittleEndian.Uint32(b[:4])
	if uint64(n) > uint64(len(b)-4) {
		return nil
	}
	var out []string
	for _, s := range bytes.Split(b[4+n:], []byte{0}) {
		if len(s) > 0 {
			out = append(out, string(s))
		}
	}
	return out
}

func containsAny(s string, marks map[string]bool) string {
	if s == "" {
		return ""
	}
	keys := make([]string, 0, len(marks))
	for m := range marks {
		keys = append(keys, m)
	}
	sort.Strings(keys)
	for _, m := range keys {
		// A one-character mark (an Unigram "▁" or a byte) is ordinary text.
		if len([]rune(m)) > 1 && strings.Contains(s, m) {
			return m
		}
	}
	return ""
}

// walk visits every object in a decoded JSON tree.
func walk(n any, visit func(map[string]any)) {
	switch v := n.(type) {
	case map[string]any:
		visit(v)
		for _, c := range v {
			walk(c, visit)
		}
	case []any:
		for _, c := range v {
			walk(c, visit)
		}
	}
}

func findTop(files []modeldir.File, name string) (modeldir.File, bool) {
	for _, f := range files {
		if f.Path == name {
			return f, true
		}
	}
	return modeldir.File{}, false
}

// readObject reads a top-level JSON object from the snapshot, bounded.
func readObject(root string, files []modeldir.File, name string) (map[string]any, bool) {
	f, ok := findTop(files, name)
	if !ok || f.Size > maxConfigJSON {
		return nil, false
	}
	b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(path.Clean(f.Path))))
	if err != nil {
		return nil, false
	}
	var m map[string]any
	if pyjson.Unmarshal(b, &m) != nil {
		return nil, false
	}
	return m, true
}

func asInt(v any) (int64, bool) {
	f, ok := v.(float64)
	if !ok || f != float64(int64(f)) {
		return 0, false
	}
	return int64(f), true
}

// intsOf reads a token id or a list of them.
func intsOf(v any) []int64 {
	switch t := v.(type) {
	case float64:
		if id, ok := asInt(t); ok {
			return []int64{id}
		}
	case []any:
		var out []int64
		for _, x := range t {
			if id, ok := asInt(x); ok {
				out = append(out, id)
			}
		}
		return out
	}
	return nil
}

// tokenText reads a special token written as a string or {"content": ...}.
func tokenText(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case map[string]any:
		s, _ := t["content"].(string)
		return s
	}
	return ""
}

// tokenTexts reads a list, or a name -> token object, of special tokens.
func tokenTexts(v any) []string {
	var out []string
	switch t := v.(type) {
	case []any:
		for _, x := range t {
			if s := tokenText(x); s != "" {
				out = append(out, s)
			}
		}
	case map[string]any:
		for _, x := range t {
			if s := tokenText(x); s != "" {
				out = append(out, s)
			}
		}
		sort.Strings(out)
	}
	return out
}

func firstN(fs []checks.Finding, n int) []checks.Finding {
	if len(fs) > n {
		return fs[:n]
	}
	return fs
}

// HFSpecial reports whether a tokenizer id is an added token, or a special
// token of a format that marks them in SpecialIDs.
func (h HFResult) HFSpecial() func(int) bool {
	if h.SpecialIDs != nil {
		return func(id int) bool { return h.SpecialIDs[id] }
	}
	return func(id int) bool { return h.Added[id] }
}
