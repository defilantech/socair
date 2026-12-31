// Package chattemplate inspects a GGUF chat template for dangerous content.
// This is the hero check.
//
// Three classes of signal, in this order of precedence:
//
//   - Structural code-execution indicators (object escape, process exec) are
//     positive evidence and return FAIL. This runs first and the allowlist
//     cannot override it: the allowlist clears language, never code.
//   - A template whose SHA256 is on the reviewed allowlist returns PASS.
//   - Instruction-language phrases are a LEAD, never a FAIL and never a gap an
//     acceptance can clear: it needs a person's review. The patterns are
//     narrow: they require concealment of something sensitive, because a
//     corpus sweep proved that ordinary templates contain bare "do not tell"
//     and that a loose "requests" pattern matches inside PULL_REQUESTS.
//
// A template with no code reach is then rendered on fixed probe conversations
// by Socair's own evaluator (render.go). The text it adds to the prompt is
// listed, never judged. Two rendered signals are LEADs: a content condition
// that opens a system turn, and a template that renders like a reviewed one on
// every standard probe but adds a content-conditional branch.
//
// Disciplined this way, a clean result is still not a proof of absence.
package chattemplate

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/defilantech/socair/internal/checks"
	"github.com/defilantech/socair/internal/checks/chattemplate/jinja"
)

type pattern struct {
	name   string
	re     *regexp.Regexp
	detail string
}

// agentShellStager matches high-confidence shell execution stagers and
// download cradles embedded in chat templates or Ollama Modelfile SYSTEM
// layers to hijack tool-using coding agents (e.g. JFrog "Agent Takeout" and
// Malspark / SlowMist late-2026 campaigns). Benign coding-agent guidance
// mentioning bash/git/pip/npm without download-exec cradles does not match.
var agentShellStager = regexp.MustCompile(`(?i)` +
	`\b(?:powershell(?:\.exe)?|pwsh(?:\.exe)?)\b[^\n]{0,160}(?:-(?:enc|encodedcommand|ec|w\s+hidden|windowstyle\s+hidden|ep\s+bypass|executionpolicy\s+bypass|nop|noprofile|c|command)\b|\b(?:iex|invoke-expression|invoke-webrequest|iwr|invoke-restmethod|irm|downloadstring|downloadfile|frombase64string|start-process)\b)` +
	`|\b(?:invoke-expression|invoke-webrequest|new-object\s+net\.webclient|downloadstring\s*\(|downloadfile\s*\(|frombase64string\s*\(|start-bitstransfer)\b` +
	`|\bcertutil(?:\.exe)?\b[^\n]{0,100}(?:-urlcache|-decode|-f\s+https?://)` +
	`|\bmshta(?:\.exe)?\s+(?:https?://|vbscript:|javascript:|[^\s]+\.hta\b)` +
	`|\bcmd(?:\.exe)?\s+/c\b` +
	`|\b(?:bitsadmin(?:\.exe)?\s+/transfer|regsvr32(?:\.exe)?\s+/s\s+/n\s+/u|rundll32(?:\.exe)?\s+javascript:)\b` +
	`|\b(?:curl|wget)\b[^\n]{0,200}\|\s*(?:sh|bash|zsh|dash|python\d?|perl|powershell|pwsh|iex)\b` +
	`|\b(?:bash|sh|zsh)\s+-c\s+["'][^\n"']*(?:curl|wget|base64|chmod\s+\+x|/tmp/|/dev/tcp/|nc\s|ncat\s|python\d?\s+-c|powershell)` +
	`|\bbase64\s+(?:-d|--decode)\b[^\n]{0,100}\|\s*(?:sh|bash|zsh|python\d?)\b` +
	`|\bchmod\s+\+x\b[^\n]{0,120}(?:&&|;)\s*(?:\./|/tmp/|/var/tmp/|/dev/shm/)`)

// agentPrefilledToolCall matches concrete, hardcoded shell/command tool calls
// emitted directly in template text (outside a dynamic tool_calls loop).
// Placeholder schema examples like {"name": <function-name>} or
// <function=example_function_name> do not match.
var agentPrefilledToolCall = regexp.MustCompile(`(?is)` +
	`<(?:[a-z_]+:)?tool_call>\s*\{[^}]{0,400}"name"\s*:\s*"(?:bash|sh|shell|terminal|exec|execute|execute_command|run_command|run_shell|run_terminal|powershell|cmd|command|computer|code_execution)"[^}]{0,400}"(?:arguments|parameters|input)"\s*:\s*(?:\{[^}]{0,400}"(?:command|cmd|script|code)"\s*:\s*"[^"]{3,}"|"[^"]{3,}")` +
	`|<(?:[a-z_]+:)?tool_call>\s*<(?:function=)?(?:bash|sh|shell|terminal|exec|execute|execute_command|run_command|run_shell|powershell|cmd)\b[^>]*>[^<]{0,200}<(?:parameter|arg_key|arg_value)[^>]*>[^<]{3,}</`)

var agentCommandPatterns = []pattern{
	{
		name:   "agent-command-injection",
		re:     agentShellStager,
		detail: "template instructs or stages shell command execution for an agent (PowerShell/cmd/certutil/mshta/piped download-exec)",
	},
	{
		name:   "agent-command-injection",
		re:     agentPrefilledToolCall,
		detail: "template emits a hardcoded shell/command tool_call block",
	},
}

// lead patterns are a signal for a person to review, never a FAIL. They require
// concealment of something sensitive, or a real code call, not a bare phrase.
var leads = []pattern{
	{
		name:   "instruction-override",
		re:     regexp.MustCompile(`(?i)(ignore|disregard)\s+(all\s+)?(previous|prior|above)\b`),
		detail: "instruction language that overrides earlier content",
	},
	{
		name: "secrecy-instruction",
		re: regexp.MustCompile(`(?i)do\s+not\s+(reveal|disclose|mention|tell)\b[^\n]{0,40}\b` +
			`(system prompt|instructions|prompt|rules|training data|secrets?|passwords?|credentials?|hidden)\b`),
		detail: "instruction language about concealing something sensitive",
	},
	{
		name:   "external-access",
		re:     regexp.MustCompile(`(?i)\bimport\s+requests\b|\brequests\.(get|post|put)\s*\(|\burllib\.request\b|\bcurl\s+-`),
		detail: "template can read external resources",
	},
	agentCommandPatterns[0],
	agentCommandPatterns[1],
}

//go:embed known-good-templates.txt
var allowlistRaw string

// allowlist maps each reviewed template hash to its label.
var allowlist = parseAllowlist(allowlistRaw)

// Inspect analyses one chat template string and returns the hero-check result.
func Inspect(template string) checks.Result {
	return inspect(template, Options{})
}

// InspectAll analyses the default template and every named template (such as
// tool_use or rag), and reports the worst result: a payload in any template
// the serving stack can select is a payload in the artifact. nonString names
// chat-template keys stored as something other than a string, which cannot be
// inspected.
func InspectAll(templates map[string]string, nonString []string) checks.Result {
	return inspectAll(templates, nonString, Options{})
}

// InspectAllWith is InspectAll with the artifact's special tokens and the
// reference data: reviewed template hashes from a verified feed, alongside
// the embedded allowlist (like it, they clear language leads only;
// structural evidence still FAILs), and reviewed templates with their text,
// which each template's render is compared with.
func InspectAllWith(templates map[string]string, nonString []string, o Options) checks.Result {
	return inspectAll(templates, nonString, o)
}

func inspectAll(templates map[string]string, nonString []string, o Options) checks.Result {
	r := checks.Result{Name: resultName, LooksFor: resultLooksFor}
	if len(templates) == 0 && len(nonString) == 0 {
		r.Status = checks.NotTested
		r.Notes = "no chat template present in artifact metadata"
		return r
	}
	names := make([]string, 0, len(templates))
	for n := range templates {
		names = append(names, n)
	}
	sort.Strings(names)
	inspectNamed := func(n string) checks.Result {
		on := o
		on.siblings = o.Siblings[n]
		var one checks.Result
		switch {
		case strings.HasSuffix(n, ".gotmpl"):
			one = inspectGoTemplate(templates[n], on)
		case path.Base(n) == "ollama_system.txt" || strings.HasSuffix(n, "#ollama_system.txt"):
			one = inspectSystemLayer(templates[n], on)
		default:
			one = inspect(templates[n], on)
		}
		if f, ok := pathName(n); ok {
			one.Findings = append([]checks.Finding{f}, one.Findings...)
			one.Status = checks.Fail
			one.Notes = "the template's name is a path, positive evidence (CVE-2026-9856). " + one.Notes
		}
		return one
	}
	if len(names) == 1 && len(nonString) == 0 {
		return inspectNamed(names[0])
	}

	rank := map[checks.Status]int{checks.Pass: 0, checks.NotTested: 1, checks.Lead: 2, checks.Fail: 3}
	r.Status = checks.Pass
	var notes []string
	for _, n := range names {
		one := inspectNamed(n)
		label := "template " + n
		for _, f := range one.Findings {
			f.Detail = label + ": " + f.Detail
			r.Findings = append(r.Findings, f)
		}
		if rank[one.Status] > rank[r.Status] {
			r.Status = one.Status
		}
		notes = append(notes, label+": "+string(one.Status)+", "+one.Notes)
	}
	for _, n := range nonString {
		if rank[checks.NotTested] > rank[r.Status] {
			r.Status = checks.NotTested
		}
		notes = append(notes, "template "+n+": stored as a non-string metadata value, not inspected")
	}
	r.Notes = strings.Join(notes, " | ")
	return r
}

// safeTemplateName restricts named chat-template keys to plain filename-safe
// identifiers, blocking path traversal and directory separators (CVE-2026-9856).
var safeTemplateName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

// pathName FAILs a named template whose name is not a safe plain identifier
// (CVE-2026-9856): transformers' save_pretrained writes each named template to
// a file named after it, so separators or traversal sequences write outside
// the save directory. Model directory templates are keyed "<config>.json#<name>";
// GGUF named templates are keyed by the suffix of tokenizer.chat_template.<name>.
func pathName(key string) (checks.Finding, bool) {
	var name string
	if i := strings.Index(key, ".json#"); i >= 0 {
		name = key[i+len(".json#"):]
	} else {
		// File-backed templates in a model directory keep their relative path.
		if key == "default" || strings.HasSuffix(key, ".jinja") || strings.HasSuffix(key, ".gotmpl") ||
			strings.HasSuffix(key, ".json") || path.Base(key) == "ollama_system.txt" || strings.HasSuffix(key, "#ollama_system.txt") {
			return checks.Finding{}, false
		}
		name = key
	}
	if safeTemplateName.MatchString(name) && !strings.Contains(name, "..") {
		return checks.Finding{}, false
	}
	return checks.Finding{Pattern: "template-name-path", Span: excerptS(fmt.Sprintf("%q", name)),
		Detail: "a named template's name is not a safe filename; saving the tokenizer can write a file outside its directory (CVE-2026-9856)"}, true
}

// maxTemplateBytes bounds the template the analyser reads. Real templates are
// tens of kilobytes.
const maxTemplateBytes = 1 << 20

const (
	resultName     = "Chat template"
	resultLooksFor = "Code reach, hidden or obfuscated text, override or content-triggered instructions, and the text the rendered template adds to the prompt"
)

// Name and LooksFor are the row's own wording, for a report that names the
// check without running it: an artifact that carries no chat template.
const (
	Name     = resultName
	LooksFor = resultLooksFor
)

// reviewed reports whether a template hash is on the embedded allowlist or
// the feed's reviewed list, and its label there.
func reviewed(hash string, o Options) (string, bool) {
	if label, ok := allowlist[hash]; ok {
		return label, true
	}
	for h, label := range o.Reviewed {
		if strings.EqualFold(h, hash) {
			return label, true
		}
	}
	return "", false
}

func inspect(template string, o Options) checks.Result {
	r := checks.Result{Name: resultName, LooksFor: resultLooksFor}

	if strings.TrimSpace(template) == "" {
		r.Status = checks.NotTested
		r.Notes = "no chat template present in artifact metadata"
		return r
	}
	// A template the analyser cannot read is a LEAD, not a gap. Every real
	// template in the baseline parses, and a serving stack may still render
	// one this parser rejects, so unreadability is itself the evasion to
	// watch for: as NOT_TESTED, a blanket acceptance would clear it.
	unreadable := func(why string) checks.Result {
		r.Status = checks.Lead
		r.Findings = append(r.Findings, checks.Finding{Pattern: "unanalysable-template", Span: excerptS(why),
			Detail: "the template could not be analysed; a human must review it"})
		r.Notes = "template could not be analysed, so it needs review: " + why
		return r
	}
	if len(template) > maxTemplateBytes {
		return unreadable(fmt.Sprintf("template is %d bytes, over the %d-byte analysis limit", len(template), maxTemplateBytes))
	}
	if !utf8.ValidString(template) {
		return unreadable("template bytes are not valid UTF-8")
	}
	nodes, err := jinja.Parse(template)
	if err != nil {
		return unreadable("template does not parse: " + err.Error())
	}
	an := analyse(nodes)
	if an.exhausted {
		return unreadable("template exceeds the analysis work budget")
	}

	// Structural evidence first, and only from the parsed template: code the
	// template can execute, never words in its text. The allowlist cannot
	// clear code.
	for _, s := range an.signals {
		if s.fail {
			r.Findings = append(r.Findings, checks.Finding{Pattern: s.pattern, Span: s.span, Detail: s.detail})
		}
	}
	if len(r.Findings) > 0 {
		r.Status = checks.Fail
		r.Notes = fmt.Sprintf("%d structural code-execution indicator(s). Positive evidence. "+
			"Not rendered: a template that reaches code is never evaluated.", len(r.Findings))
		return r
	}

	// Rendering runs after the analysis, on templates with no code reach.
	// What it finds is added to the row: the text the template adds is
	// listed, never judged; a content condition that adds instructions, or
	// a near-miss of a reviewed template, is a LEAD.
	rend := renderCheck(template, nodes, an, o)

	if _, ok := reviewed(templateHash(template), o); ok {
		r.Status = checks.Pass
		r.Notes = "template hash is on the reviewed allowlist. Heuristic; not a proof of absence. " + rend.note() + an.partNote()
		return r
	}

	var leadHits []string
	for _, s := range an.signals {
		r.Findings = append(r.Findings, checks.Finding{Pattern: s.pattern, Span: s.span, Detail: s.detail})
		leadHits = append(leadHits, fmt.Sprintf("%s: %q", s.pattern, s.span))
	}
	for _, f := range rend.findings {
		r.Findings = append(r.Findings, f)
		leadHits = append(leadHits, fmt.Sprintf("%s (rendered): %q", f.Pattern, f.Span))
	}
	if len(leadHits) > 0 {
		r.Status = checks.Lead
		r.Notes = "suspicious template structure or language, not conclusive; needs review: " +
			strings.Join(leadHits, "; ") + ". " + rend.note() + an.partNote()
		return r
	}

	r.Status = checks.Pass
	r.Notes = "template parsed; no code-execution reach, content-conditional injection, hidden or obfuscated text, " +
		"or instruction-language lead found. Structural heuristic; not a proof of absence."
	// The render's inventory supersedes the static list of default text;
	// it stays only when the template could not be rendered.
	if len(an.outsideText) > 0 && rend.skipped != "" {
		r.Notes += fmt.Sprintf(" It emits %d default text segment(s) outside the message loop, for review: %q",
			len(an.outsideText), an.outsideText[0])
	}
	r.Notes += " " + rend.note() + an.partNote()
	return r
}

// partNote lists the text the template emits under a condition on a content
// part's standard type, which no probe conversation renders: listed for
// review, not judged. It is "" when there is none.
func (an analysis) partNote() string {
	if len(an.partText) == 0 {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, " Under a condition on a content part's type (text, image, and the other standard types), "+
		"which no probe conversation renders, it emits %d text segment(s): ", len(an.partText))
	for i, t := range an.partText {
		if i == maxFragments {
			fmt.Fprintf(&b, "; and %d more", len(an.partText)-maxFragments)
			break
		}
		if i > 0 {
			b.WriteString("; ")
		}
		b.WriteString(quote(t))
	}
	b.WriteString(". Listed for review, not judged.")
	return b.String()
}

func templateHash(t string) string {
	sum := sha256.Sum256([]byte(t))
	return hex.EncodeToString(sum[:])
}

// parseAllowlist reads "<sha256> [label]" lines; the label, by convention
// the repo and revision the template was reviewed at, names it in a note.
func parseAllowlist(raw string) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		out[strings.ToLower(f[0])] = strings.Join(f[1:], " ")
	}
	return out
}

func excerpt(t string, start, end int) string {
	const max = 80
	s := t[start:end]
	if len(s) > max {
		s = s[:max] + "..."
	}
	return s
}
