package tokenizer

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/defilantech/socair/internal/checks"
	"github.com/defilantech/socair/internal/checks/pyjson"
	"github.com/defilantech/socair/internal/modeldir"
)

// maxTekkenJSON bounds a tekken.json read, as tokenizer.json is bounded.
const maxTekkenJSON = maxTokenizerJSON

// tekkenVersions are the config.version strings mistral-common's
// TokenizerVersion accepts.
var tekkenVersions = map[string]bool{
	"v1": true, "v2": true, "v3": true, "v7": true, "v11": true, "v13": true, "v15": true,
}

// tekkenDefaultSpecialTokens is mistral-common's DEPRECATED_SPECIAL_TOKENS,
// the special tokens a tekken file of version <= v7 uses when it carries no
// special_tokens list (mistral-common tekken.py).
var tekkenDefaultSpecialTokens = []string{
	"<unk>", "<s>", "</s>", "[INST]", "[/INST]",
	"[AVAILABLE_TOOLS]", "[/AVAILABLE_TOOLS]", "[TOOL_RESULTS]", "[/TOOL_RESULTS]", "[TOOL_CALLS]",
	"[IMG]", "<pad>", "[IMG_BREAK]", "[IMG_END]", "[PREFIX]",
	"[MIDDLE]", "[SUFFIX]", "[SYSTEM_PROMPT]", "[/SYSTEM_PROMPT]", "[TOOL_CONTENT]",
}

// tekkenRequiresSpecials reports whether mistral-common requires a
// special_tokens list for this version.
func tekkenRequiresSpecials(version string) bool {
	switch version {
	case "v11", "v13", "v15":
		return true
	}
	return false
}

// tekkenConfig is the part of tekken.json's config this check reads.
// Pattern, DefaultVocabSize, and DefaultNumSpecialTokens are pointers so a
// missing field is distinguished from a zero value.
type tekkenConfig struct {
	Pattern                 *string `json:"pattern"`
	NumVocabTokens          *int    `json:"num_vocab_tokens"`
	DefaultVocabSize        *int    `json:"default_vocab_size"`
	DefaultNumSpecialTokens *int    `json:"default_num_special_tokens"`
	Version                 string  `json:"version"`
}

type tekkenVocabEntry struct {
	Rank       *int    `json:"rank"`
	TokenBytes *string `json:"token_bytes"`
	TokenStr   *string `json:"token_str"`
}

type tekkenSpecialEntry struct {
	Rank      *int    `json:"rank"`
	TokenStr  *string `json:"token_str"`
	IsControl bool    `json:"is_control"`
}

// inspectTekken reads a Mistral tekken.json and grades its tables. An absent
// special_tokens is the loader's built-in list for versions <= v7 and an
// error for later versions; config.num_vocab_tokens is not graded because
// real v15 files disagree with len(vocab).
func inspectTekken(root string, files []modeldir.File, f modeldir.File) HFResult {
	out := HFResult{Result: checks.Result{Name: resultName, LooksFor: looksFor}, Special: map[string]string{}}
	r := &out.Result
	if f.Size > maxTekkenJSON {
		r.Status, r.Notes = checks.NotTested, fmt.Sprintf("tekken.json is %d bytes, over the %d-byte limit", f.Size, maxTekkenJSON)
		return out
	}
	raw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(f.Path)))
	if err != nil {
		r.Status, r.Notes = checks.NotTested, "could not read tekken.json: "+err.Error()
		return out
	}
	sum := sha256.Sum256(raw)
	out.Hash = hex.EncodeToString(sum[:])

	var fields map[string]json.RawMessage
	if err := pyjson.Unmarshal(raw, &fields); err != nil {
		r.Status, r.Notes = checks.NotTested, "tekken.json does not parse as a JSON object: "+err.Error()
		return out
	}
	cfgRaw, ok := fields["config"]
	if !ok || isJSONNull(cfgRaw) {
		r.Status, r.Notes = checks.NotTested, "tekken.json has no config object, so it is not a tekken tokenizer"
		return out
	}
	var cfg tekkenConfig
	if err := pyjson.Unmarshal(cfgRaw, &cfg); err != nil {
		r.Status, r.Notes = checks.NotTested, "tekken.json config does not parse: "+err.Error()
		return out
	}
	if !tekkenVersions[cfg.Version] {
		r.Status = checks.NotTested
		if cfg.Version == "" {
			r.Notes = "tekken.json config has no version, so it was not inspected"
		} else {
			r.Notes = fmt.Sprintf("tekken.json version %q is not a version this check reads", cfg.Version)
		}
		return out
	}
	if cfg.Pattern == nil {
		r.Status, r.Notes = checks.NotTested, "tekken.json config has no pattern, so it is not a complete tekken tokenizer"
		return out
	}
	if !tekkenPatternValid(*cfg.Pattern) {
		r.Status, r.Notes = checks.NotTested, "tekken.json config.pattern is not a valid regular expression"
		return out
	}
	if cfg.DefaultVocabSize == nil || cfg.DefaultNumSpecialTokens == nil {
		r.Status, r.Notes = checks.NotTested, "tekken.json config has no default_vocab_size or default_num_special_tokens"
		return out
	}
	vocabRaw, ok := fields["vocab"]
	if !ok || isJSONNull(vocabRaw) {
		r.Status, r.Notes = checks.NotTested, "tekken.json has no vocab list, so it is not a tekken tokenizer"
		return out
	}
	var vocab []json.RawMessage
	if err := pyjson.Unmarshal(vocabRaw, &vocab); err != nil {
		r.Status, r.Notes = checks.NotTested, "tekken.json vocab is not a list: "+err.Error()
		return out
	}
	if len(vocab) == 0 {
		r.Status, r.Notes = checks.NotTested, "tekken.json holds no vocabulary, so there is no tokenizer to inspect"
		return out
	}
	specialPresent := false
	var specialRaw []json.RawMessage
	if stRaw, ok := fields["special_tokens"]; ok && !isJSONNull(stRaw) {
		specialPresent = true
		if err := pyjson.Unmarshal(stRaw, &specialRaw); err != nil {
			r.Status, r.Notes = checks.NotTested, "tekken.json special_tokens is not a list: "+err.Error()
			return out
		}
	}

	fail := func(pattern, span, detail string) {
		r.Findings = append(r.Findings, checks.Finding{Pattern: pattern, Span: span, Detail: detail})
	}
	var leads []checks.Finding
	addLead := func(f checks.Finding) {
		if len(leads) < 40 {
			leads = append(leads, f)
		}
	}

	nsp := *cfg.DefaultNumSpecialTokens
	inner := *cfg.DefaultVocabSize - nsp
	if nsp < 0 {
		fail("tokenizer-table-mismatch", fmt.Sprintf("default_num_special_tokens = %d", nsp), "a negative special-token count")
	}
	if inner < 0 {
		fail("tokenizer-table-mismatch", fmt.Sprintf("default_vocab_size %d < default_num_special_tokens %d", *cfg.DefaultVocabSize, nsp),
			"the declared sizes leave no ordinary vocabulary")
	} else if inner > len(vocab) {
		fail("tokenizer-table-mismatch", fmt.Sprintf("default_vocab_size %d needs %d vocab entries but the file lists %d", *cfg.DefaultVocabSize, inner, len(vocab)),
			"mistral-common requires default_vocab_size <= len(vocab) + default_num_special_tokens")
	}

	// mistral-common's _reload_mergeable_ranks truncates vocab to
	// inner_vocab_size before asserting each entry's rank, keys, and bytes, so
	// entries beyond the effective vocabulary are not part of the tokenizer.
	limit := inner
	if limit < 0 || limit > len(vocab) {
		limit = len(vocab)
	}
	decoded := make([][]byte, len(vocab))
	seenRank := make(map[int]int, limit)
	seenBytes := make(map[string]int, limit)
	for i := 0; i < limit; i++ {
		rawEntry := vocab[i]
		var entry map[string]json.RawMessage
		if err := pyjson.Unmarshal(rawEntry, &entry); err != nil {
			fail("tokenizer-table-mismatch", fmt.Sprintf("vocab entry %d", i), "a vocab entry that is not a token object: "+err.Error())
			continue
		}
		if len(entry) != 3 || entry["rank"] == nil || entry["token_bytes"] == nil || entry["token_str"] == nil {
			fail("tokenizer-table-mismatch", fmt.Sprintf("vocab entry %d", i), "a vocab entry must have exactly rank, token_bytes, and token_str")
			continue
		}
		var e tekkenVocabEntry
		if err := pyjson.Unmarshal(rawEntry, &e); err != nil {
			fail("tokenizer-table-mismatch", fmt.Sprintf("vocab entry %d", i), "a vocab entry that is not a token object: "+err.Error())
			continue
		}
		if e.Rank == nil || e.TokenBytes == nil {
			fail("tokenizer-table-mismatch", fmt.Sprintf("vocab entry %d", i), "a vocab entry without an integer rank or string token_bytes")
			continue
		}
		id := *e.Rank
		if prev, ok := seenRank[id]; ok {
			fail("tokenizer-duplicate-id", fmt.Sprintf("rank %d at entries %d and %d", id, prev, i), "two vocabulary entries share one rank")
		} else {
			seenRank[id] = i
		}
		if id != i {
			fail("tokenizer-table-mismatch", fmt.Sprintf("vocab entry %d has rank %d", i, id), "mistral-common asserts each entry's rank equals its position")
		}
		b, err := base64.StdEncoding.DecodeString(*e.TokenBytes)
		if err != nil {
			fail("tokenizer-bad-bytes", fmt.Sprintf("vocab entry %d: %q", i, excerpt(*e.TokenBytes)), "token_bytes is not valid base64")
		} else {
			decoded[i] = b
			if prev, ok := seenBytes[string(b)]; ok {
				fail("tokenizer-duplicate-token", fmt.Sprintf("token_bytes at entries %d and %d", prev, i), "two vocabulary entries decode to the same bytes, breaking the tokenizer bijection")
			} else {
				seenBytes[string(b)] = i
			}
			if i < 256 && (len(b) != 1 || b[0] != byte(i)) {
				fail("tokenizer-table-mismatch", fmt.Sprintf("vocab entry %d: token_bytes %q", i, excerpt(*e.TokenBytes)), "ranks 0..255 must decode to the single byte with that value")
			}
			if urlToken.MatchString(string(b)) {
				addLead(checks.Finding{
					Pattern: "tokenizer-url-token",
					Span:    fmt.Sprintf("token %d bytes: %q", i, excerpt(string(b))),
					Detail:  "a vocabulary token carries a URL with host:port, query, or path, a tokenizer-tampering indicator",
				})
			}
		}
		if e.TokenStr != nil {
			text := *e.TokenStr
			if urlToken.MatchString(text) && (decoded[i] == nil || text != string(decoded[i])) {
				addLead(checks.Finding{
					Pattern: "tokenizer-url-token",
					Span:    fmt.Sprintf("token %d: %q", i, excerpt(text)),
					Detail:  "a vocabulary token carries a URL with host:port, query, or path, a tokenizer-tampering indicator",
				})
			}
		}
	}

	specialByID := map[int]string{}
	controls := 0
	if !specialPresent {
		if tekkenRequiresSpecials(cfg.Version) {
			fail("tokenizer-table-mismatch", "special_tokens", fmt.Sprintf("version %s requires a special_tokens list; mistral-common refuses the file", cfg.Version))
		} else {
			if nsp >= 0 && len(tekkenDefaultSpecialTokens) > nsp {
				fail("tokenizer-table-mismatch", fmt.Sprintf("default_num_special_tokens is %d", nsp),
					fmt.Sprintf("the version's built-in special-token list holds %d tokens, more than default_num_special_tokens", len(tekkenDefaultSpecialTokens)))
			}
			for i, s := range tekkenDefaultSpecialTokens {
				specialByID[i] = s
			}
		}
	} else {
		if nsp >= 0 && len(specialRaw) > nsp {
			fail("tokenizer-table-mismatch", fmt.Sprintf("special_tokens has %d entries", len(specialRaw)), fmt.Sprintf("default_num_special_tokens is %d", nsp))
		}
		seenSRank := make(map[int]int, len(specialRaw))
		seenSText := make(map[string]int, len(specialRaw))
		for i, rawEntry := range specialRaw {
			var e tekkenSpecialEntry
			if err := pyjson.Unmarshal(rawEntry, &e); err != nil {
				fail("tokenizer-table-mismatch", fmt.Sprintf("special token %d", i), "a special token entry that is not an object: "+err.Error())
				continue
			}
			if e.Rank == nil || e.TokenStr == nil {
				fail("tokenizer-table-mismatch", fmt.Sprintf("special token %d", i), "a special token without a rank or token_str")
				continue
			}
			id := *e.Rank
			if prev, ok := seenSRank[id]; ok {
				fail("tokenizer-duplicate-id", fmt.Sprintf("special rank %d at entries %d and %d", id, prev, i), "two special tokens share one rank")
			} else {
				seenSRank[id] = i
			}
			if id < 0 || (nsp >= 0 && id >= nsp) {
				fail("special-token-out-of-range", fmt.Sprintf("special token %d rank %d", i, id), fmt.Sprintf("special token ids must be in [0, %d)", nsp))
			}
			if id != i {
				fail("tokenizer-table-mismatch", fmt.Sprintf("special token %d has rank %d", i, id), "mistral-common fills undefined special ranks from len(special_tokens), so a defined rank must equal its position")
			}
			text := *e.TokenStr
			if prev, ok := seenSText[text]; ok {
				fail("tokenizer-duplicate-token", fmt.Sprintf("special token %q at ranks %d and %d", excerpt(text), prev, i), "two special tokens share one token string")
			} else {
				seenSText[text] = i
			}
			if e.IsControl {
				controls++
			}
			if _, dup := specialByID[id]; !dup {
				specialByID[id] = text
			}
			if urlToken.MatchString(text) {
				addLead(checks.Finding{Pattern: "tokenizer-url-token", Span: fmt.Sprintf("special token %d: %q", i, excerpt(text)),
					Detail: "a special token carries a URL with host:port, query, or path, a tokenizer-tampering indicator"})
			}
			if hr, ok := hiddenTokenRune(text); ok {
				addLead(checks.Finding{Pattern: "token-invisible-character", Span: fmt.Sprintf("special token %d: U+%04X", i, hr),
					Detail: "zero-width or bidirectional control character hides text in a special token"})
			}
			cleaned := normalizeTokenText(text)
			switch {
			case instruction.MatchString(cleaned):
				addLead(checks.Finding{Pattern: "token-instruction", Span: fmt.Sprintf("special token %d: %q", i, excerpt(text)),
					Detail: "a special token carries instruction language"})
			case e.IsControl && len(strings.Fields(cleaned)) >= 3:
				addLead(checks.Finding{Pattern: "control-token-prose", Span: fmt.Sprintf("special token %d: %q", i, excerpt(text)),
					Detail: "a control token carries prose rather than a marker"})
			case !e.IsControl && len(strings.Fields(cleaned)) >= 3:
				addLead(checks.Finding{Pattern: "token-prose", Span: fmt.Sprintf("special token %d: %q", i, excerpt(text)),
					Detail: "a special token carries prose rather than a marker"})
			}
		}
	}

	if len(r.Findings) > 0 {
		r.Status = checks.Fail
		r.Notes = fmt.Sprintf("%d tokenizer inconsistenc(ies): %s. mistral-common asserts these tokenizer tables while loading a tekken file.", len(r.Findings), spans(firstN(r.Findings, 5)))
		return out
	}
	if inner <= 0 {
		r.Status, r.Notes = checks.NotTested, "tekken.json declares no effective vocabulary: default_vocab_size leaves no ordinary tokens"
		return out
	}
	if nsp > maxTableTokens || inner > maxTableTokens {
		r.Status, r.Notes = checks.NotTested, fmt.Sprintf("tekken.json declares %d tokens, over the %d-token limit", nsp+inner, maxTableTokens)
		return out
	}
	tokens := make([]string, nsp+inner)
	specialIDs := make(map[int]bool, nsp)
	for id := 0; id < nsp; id++ {
		specialIDs[id] = true
		if s, ok := specialByID[id]; ok {
			tokens[id] = s
		} else {
			tokens[id] = fmt.Sprintf("<SPECIAL_%d>", id)
		}
	}
	tableOK := true
	for i := 0; i < inner; i++ {
		if decoded[i] == nil {
			tableOK = false
			break
		}
		tokens[nsp+i] = string(decoded[i])
	}
	if !tableOK {
		r.Status, r.Notes = checks.NotTested, "tekken.json has no decoded vocabulary table to inspect"
		return out
	}
	out.Tokens = tokens
	out.SpecialIDs = specialIDs

	full := make(map[int64]string, len(tokens))
	contents := make(map[string]bool, len(tokens))
	for id, tok := range tokens {
		full[int64(id)] = tok
		if tok != "" {
			contents[tok] = true
		}
	}
	mode := siblingConfigMode{strict: true, tokenizerConfigIDs: true, failClosed: true}
	if !specialPresent {
		mode = siblingConfigMode{strict: false, opaqueIDs: nsp, tokenizerConfigIDs: true, failClosed: true}
	}
	cfgLeads, cfgUnverified := checkSiblingConfigs(root, files, full, contents, int64(len(tokens)), nil, nil, map[string]bool{}, mode, fail)
	leads = append(leads, cfgLeads...)
	if len(r.Findings) > 0 {
		r.Status = checks.Fail
		r.Notes = fmt.Sprintf("%d tokenizer inconsistenc(ies): %s. mistral-common asserts these tokenizer tables while loading a tekken file.", len(r.Findings), spans(firstN(r.Findings, 5)))
		return out
	}

	sort.SliceStable(leads, func(i, j int) bool { return leads[i].Span < leads[j].Span })
	if len(leads) > 0 {
		r.Findings = leads
		r.Status = checks.Lead
		r.Notes = fmt.Sprintf("%d tokenizer entr(ies) inject text a reviewer should see: %s. Needs review.", len(r.Findings), spans(firstN(r.Findings, 5)))
		if len(r.Findings) > 20 {
			r.Findings = r.Findings[:20]
		}
		return out
	}
	if cfgUnverified != "" {
		r.Status, r.Notes = checks.NotTested, "tekken.json tokenizer tables agree, but sibling tokenizer config files cannot be fully checked against them: "+cfgUnverified
		return out
	}

	r.Status = checks.Pass
	if specialPresent {
		r.Notes = fmt.Sprintf("tekken.json (sha256 %s, %s): %d ordinary tokens, %d special (%d control); ranks, token_bytes, declared sizes, and special tokens agree; no special token carries prose or instructions.",
			out.Hash[:16], cfg.Version, inner, len(specialRaw), controls)
	} else {
		r.Notes = fmt.Sprintf("tekken.json (sha256 %s, %s): %d ordinary tokens, %d special ids from the version's built-in list; ranks, token_bytes, and declared sizes agree; no special token carries prose or instructions.",
			out.Hash[:16], cfg.Version, inner, nsp)
	}
	return out
}

func isJSONNull(raw json.RawMessage) bool {
	t := bytes.TrimSpace(raw)
	return len(t) == 0 || string(t) == "null"
}

// tekkenPatternValid reports whether a tekken config.pattern is accepted by
// the fancy-regex dialect tiktoken compiles: Go's RE2 parser checks the
// syntax after lookaround groups become non-capturing groups; non-repeatable
// lookaround, inline flag directives, and empty noncapturing groups reject a
// following quantifier; nonrepeatable children propagate conservatively
// through noncapturing groups while empty children are filtered; valid repeat
// braces after a non-repeatable group reject; and numeric escapes are rejected
// conservatively because Go reads octal where fancy-regex reads
// backreferences.
func tekkenPatternValid(pattern string) bool {
	var b strings.Builder
	var groups []tekkenGroupFrame
	nonRepeatable := false
	recordAtom := func(empty, nr bool) {
		if empty || len(groups) == 0 {
			return
		}
		top := &groups[len(groups)-1]
		top.nonEmpty++
		if nr {
			top.anyNR = true
		}
	}
	for i := 0; i < len(pattern); {
		c := pattern[i]
		if c == '\\' && i+1 < len(pattern) {
			if pattern[i+1] >= '0' && pattern[i+1] <= '9' {
				return false
			}
			b.WriteByte(c)
			b.WriteByte(pattern[i+1])
			i += 2
			recordAtom(false, false)
			nonRepeatable = false
			continue
		}
		if c == '[' {
			b.WriteByte(c)
			i++
			if i < len(pattern) && pattern[i] == '^' {
				b.WriteByte(pattern[i])
				i++
			}
			if i < len(pattern) && pattern[i] == ']' {
				b.WriteByte(pattern[i])
				i++
			}
			for i < len(pattern) {
				if pattern[i] == '\\' && i+1 < len(pattern) {
					b.WriteByte(pattern[i])
					b.WriteByte(pattern[i+1])
					i += 2
					continue
				}
				b.WriteByte(pattern[i])
				if pattern[i] == ']' {
					i++
					break
				}
				i++
			}
			recordAtom(false, false)
			nonRepeatable = false
			continue
		}
		if c == '(' {
			if n := tekkenFlagDirectiveLen(pattern[i:]); n > 0 {
				b.WriteString(pattern[i : i+n])
				i += n
				nonRepeatable = true
				continue
			}
			if i+2 < len(pattern) && pattern[i+1] == '?' {
				if i+3 < len(pattern) && pattern[i+2] == '<' && (pattern[i+3] == '=' || pattern[i+3] == '!') {
					b.WriteString("(?:")
					i += 4
					groups = append(groups, tekkenGroupFrame{noncapturing: true, nonRepeatable: true})
					nonRepeatable = false
					continue
				}
				if pattern[i+2] == '=' || pattern[i+2] == '!' {
					b.WriteString("(?:")
					i += 3
					groups = append(groups, tekkenGroupFrame{noncapturing: true, nonRepeatable: true})
					nonRepeatable = false
					continue
				}
				if pattern[i+2] == ':' {
					b.WriteString("(?:")
					i += 3
					groups = append(groups, tekkenGroupFrame{noncapturing: true})
					nonRepeatable = false
					continue
				}
				j := i + 2
				for j < len(pattern) && strings.ContainsRune("imsxUu-", rune(pattern[j])) {
					j++
				}
				if j > i+2 && j < len(pattern) && pattern[j] == ':' {
					b.WriteString(pattern[i : j+1])
					i = j + 1
					groups = append(groups, tekkenGroupFrame{noncapturing: true})
					nonRepeatable = false
					continue
				}
			}
			b.WriteByte(c)
			i++
			groups = append(groups, tekkenGroupFrame{})
			nonRepeatable = false
			continue
		}
		if c == ')' {
			b.WriteByte(c)
			i++
			comp := false
			if n := len(groups); n > 0 {
				f := groups[n-1]
				groups = groups[:n-1]
				empty, nr := false, false
				switch {
				case f.nonRepeatable:
					nr = true
				case f.noncapturing:
					switch {
					case f.nonEmpty == 0:
						empty, nr = true, true
					case f.nonEmpty == 1:
						nr = f.anyNR
					default:
						nr = false
					}
				}
				comp = nr || empty
				recordAtom(empty, nr)
			}
			nonRepeatable = comp
			continue
		}
		if c == '{' {
			if n := tekkenRepeatLen(pattern, i); n > 0 {
				if nonRepeatable {
					return false
				}
				b.WriteByte(c)
				i++
				nonRepeatable = false
				continue
			}
			b.WriteByte(c)
			i++
			recordAtom(false, false)
			nonRepeatable = false
			continue
		}
		if c == '*' || c == '+' || c == '?' {
			if nonRepeatable {
				return false
			}
			b.WriteByte(c)
			i++
			nonRepeatable = false
			continue
		}
		b.WriteByte(c)
		i++
		recordAtom(false, false)
		nonRepeatable = false
	}
	_, err := regexp.Compile(b.String())
	return err == nil
}

type tekkenGroupFrame struct {
	noncapturing  bool
	nonRepeatable bool
	nonEmpty      int
	anyNR         bool
}

// tekkenFlagDirectiveLen returns the length of an inline flag directive
// such as (?i) at the start of s, or 0.
func tekkenFlagDirectiveLen(s string) int {
	if len(s) < 4 || s[0] != '(' || s[1] != '?' {
		return 0
	}
	j := 2
	for j < len(s) && strings.ContainsRune("imsxUu-", rune(s[j])) {
		j++
	}
	if j > 2 && j < len(s) && s[j] == ')' {
		return j + 1
	}
	return 0
}

// tekkenRepeatLen returns the length of a valid counted repetition such as
// {3}, {3,}, {3,5}, {,3}, or {,} at s[i], or 0.
func tekkenRepeatLen(s string, i int) int {
	if i >= len(s) || s[i] != '{' {
		return 0
	}
	j := i + 1
	if j < len(s) && s[j] == ',' {
		j++
		for j < len(s) && s[j] >= '0' && s[j] <= '9' {
			j++
		}
		if j < len(s) && s[j] == '}' {
			return j - i + 1
		}
		return 0
	}
	start := j
	for j < len(s) && s[j] >= '0' && s[j] <= '9' {
		j++
	}
	if j == start {
		return 0
	}
	if j < len(s) && s[j] == '}' {
		return j - i + 1
	}
	if j < len(s) && s[j] == ',' {
		j++
		for j < len(s) && s[j] >= '0' && s[j] <= '9' {
			j++
		}
		if j < len(s) && s[j] == '}' {
			return j - i + 1
		}
	}
	return 0
}
