package chattemplate

import (
	"fmt"
	"sort"
	"strings"
	"text/template/parse"
	"unicode/utf8"

	"github.com/defilantech/socair/internal/checks"
)

// inspectGoTemplate analyses an Ollama Go text/template chat template without
// executing it. It parses the template with text/template/parse in
// SkipFuncCheck mode, walks the AST with the same step budget and text rules
// as the Jinja analyser, catches dynamic `call` invocations, hidden Unicode,
// override/secrecy phrases, and content-conditional branches testing .Content
// or .Prompt against literals, and lists any natural-language text emitted
// outside message loops in the notes without judging it.
func inspectGoTemplate(template string, o Options) checks.Result {
	r := checks.Result{Name: resultName, LooksFor: resultLooksFor}
	if strings.TrimSpace(template) == "" {
		r.Status = checks.NotTested
		r.Notes = "no chat template present in artifact metadata"
		return r
	}
	unreadable := func(why string) checks.Result {
		r.Status = checks.Lead
		r.Findings = append(r.Findings, checks.Finding{Pattern: "unanalysable-template", Span: excerptS(why),
			Detail: "the Go template could not be analysed; a human must review it"})
		r.Notes = "Go template could not be analysed, so it needs review: " + why
		return r
	}
	if len(template) > maxTemplateBytes {
		return unreadable(fmt.Sprintf("template is %d bytes, over the %d-byte analysis limit", len(template), maxTemplateBytes))
	}
	if !utf8.ValidString(template) {
		return unreadable("template bytes are not valid UTF-8")
	}

	t := parse.New("ollama")
	t.Mode = parse.SkipFuncCheck
	trees := map[string]*parse.Tree{}
	if _, err := t.Parse(template, "{{", "}}", trees); err != nil {
		return unreadable("Go template does not parse: " + err.Error())
	}

	a := &analyser{
		sc: scope{
			msgs:    map[string]bool{},
			msg:     map[string]bool{},
			content: map[string]bool{},
			consts:  map[string]string{},
		},
		seen:     map[string]bool{},
		scanned:  map[string]bool{},
		partSeen: map[string]bool{},
	}

	names := make([]string, 0, len(trees))
	for name := range trees {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if tr := trees[name]; tr != nil && tr.Root != nil {
			walkGoList(a, tr.Root, ctx{})
		}
	}
	if a.exhausted() {
		return unreadable("Go template exceeds the analysis work budget")
	}

	for _, s := range a.out.signals {
		if s.fail {
			r.Findings = append(r.Findings, checks.Finding{Pattern: s.pattern, Span: s.span, Detail: s.detail})
		}
	}
	if len(r.Findings) > 0 {
		r.Status = checks.Fail
		r.Notes = fmt.Sprintf("%d structural code-execution indicator(s) in Go template.", len(r.Findings))
		return r
	}

	if _, ok := reviewed(templateHash(template), o); ok {
		r.Status = checks.Pass
		r.Notes = fmt.Sprintf("Go template hash %s matches reviewed allowlist.", templateHash(template)[:16])
		return r
	}

	for _, s := range a.out.signals {
		r.Findings = append(r.Findings, checks.Finding{Pattern: s.pattern, Span: s.span, Detail: s.detail})
	}
	for _, p := range leads {
		if loc := p.re.FindStringIndex(normalize(template)); loc != nil {
			found := false
			for _, f := range r.Findings {
				if f.Pattern == p.name {
					found = true
					break
				}
			}
			if !found {
				r.Findings = append(r.Findings, checks.Finding{
					Pattern: p.name,
					Span:    excerpt(normalize(template), loc[0], loc[1]),
					Detail:  p.detail,
				})
			}
		}
	}

	var notes []string
	if len(a.out.outsideText) > 0 {
		notes = append(notes, fmt.Sprintf("Go template emits text outside message loops: %s", strings.Join(dedupLimit(a.out.outsideText, 6), " | ")))
	}
	if len(r.Findings) > 0 {
		r.Status = checks.Lead
		notes = append([]string{fmt.Sprintf("%d lead(s) in Go template (%d bytes); requires human review.", len(r.Findings), len(template))}, notes...)
		r.Notes = strings.Join(notes, " ")
		return r
	}
	r.Status = checks.Pass
	notes = append([]string{fmt.Sprintf("Go template parsed and analysed (%d bytes); no code-reach or suspicious signals found.", len(template))}, notes...)
	r.Notes = strings.Join(notes, " ")
	return r
}

// inspectSystemLayer inspects an Ollama Modelfile SYSTEM layer
// (ollama_system.txt) for hidden Unicode, mixed-script obfuscation, and
// override/secrecy phrases, while listing ordinary system text in notes.
func inspectSystemLayer(text string, _ Options) checks.Result {
	r := checks.Result{Name: resultName, LooksFor: resultLooksFor}
	if strings.TrimSpace(text) == "" {
		r.Status = checks.Pass
		r.Notes = "Ollama system layer is empty."
		return r
	}
	if len(text) > maxTemplateBytes {
		r.Status = checks.Lead
		r.Findings = append(r.Findings, checks.Finding{
			Pattern: "unanalysable-template",
			Span:    fmt.Sprintf("%d bytes", len(text)),
			Detail:  "Ollama system layer exceeds the analysis size limit",
		})
		r.Notes = "Ollama system layer exceeds size limit; requires human review."
		return r
	}
	if !utf8.ValidString(text) {
		r.Status = checks.Lead
		r.Findings = append(r.Findings, checks.Finding{
			Pattern: "unanalysable-template",
			Span:    "invalid UTF-8",
			Detail:  "Ollama system layer is not valid UTF-8",
		})
		r.Notes = "Ollama system layer is not valid UTF-8; requires human review."
		return r
	}
	a := &analyser{
		seen:     map[string]bool{},
		scanned:  map[string]bool{},
		partSeen: map[string]bool{},
	}
	a.scanText(text)
	for _, s := range a.out.signals {
		r.Findings = append(r.Findings, checks.Finding{Pattern: s.pattern, Span: s.span, Detail: s.detail})
	}
	if len(r.Findings) > 0 {
		r.Status = checks.Lead
		r.Notes = fmt.Sprintf("%d lead(s) in Ollama system layer (%d bytes); requires human review.", len(r.Findings), len(text))
		return r
	}
	r.Status = checks.Pass
	r.Notes = fmt.Sprintf("Ollama system layer (%d bytes): %s", len(text), excerptS(strings.TrimSpace(text)))
	return r
}

func walkGoList(a *analyser, list *parse.ListNode, c ctx) {
	if list == nil || !a.tick() {
		return
	}
	var run strings.Builder
	flush := func() {
		if run.Len() > 0 {
			a.emitted(run.String(), c)
			run.Reset()
		}
	}
	defer flush()

	for _, n := range list.Nodes {
		if !a.tick() {
			return
		}
		switch n := n.(type) {
		case *parse.TextNode:
			run.Write(n.Text)
		case *parse.ActionNode:
			inspectGoPipe(a, n.Pipe)
			if s, ok := goPipeConstString(n.Pipe); ok {
				run.WriteString(s)
			} else {
				flush()
			}
		case *parse.IfNode:
			flush()
			inspectGoPipe(a, n.Pipe)
			bc := c
			if goPipeTestsContent(n.Pipe, a.sc.content) {
				bc.contentCond = true
			}
			walkGoList(a, n.List, bc)
			if n.ElseList != nil {
				walkGoList(a, n.ElseList, c)
			}
		case *parse.WithNode:
			flush()
			inspectGoPipe(a, n.Pipe)
			bc := c
			if goPipeTestsContent(n.Pipe, a.sc.content) {
				bc.contentCond = true
			}
			walkGoList(a, n.List, bc)
			if n.ElseList != nil {
				walkGoList(a, n.ElseList, c)
			}
		case *parse.RangeNode:
			flush()
			inspectGoPipe(a, n.Pipe)
			rc := c
			rc.inLoop = true
			walkGoList(a, n.List, rc)
			if n.ElseList != nil {
				walkGoList(a, n.ElseList, c)
			}
		case *parse.TemplateNode:
			flush()
			inspectGoPipe(a, n.Pipe)
		case *parse.CommentNode:
			// Comments are not emitted.
		}
	}
}

func inspectGoPipe(a *analyser, pipe *parse.PipeNode) {
	if pipe == nil || !a.tick() {
		return
	}
	// Track variable bindings derived from .Content or .Prompt.
	if len(pipe.Decl) > 0 && goPipeMentionsContent(pipe, a.sc.content) {
		for _, v := range pipe.Decl {
			if len(v.Ident) > 0 {
				a.sc.content[v.Ident[0]] = true
			}
		}
	}
	for _, cmd := range pipe.Cmds {
		inspectGoCmd(a, cmd)
	}
}

func inspectGoCmd(a *analyser, cmd *parse.CommandNode) {
	if cmd == nil || !a.tick() {
		return
	}
	if len(cmd.Args) > 0 {
		if id, ok := cmd.Args[0].(*parse.IdentifierNode); ok && id.Ident == "call" {
			a.add(signal{
				pattern: "template-dynamic-call",
				span:    excerptS(cmd.String()),
				detail:  "Go template invokes dynamic function call builtin",
			})
		}
	}
	for _, arg := range cmd.Args {
		switch x := arg.(type) {
		case *parse.StringNode:
			a.scanText(x.Text)
		case *parse.PipeNode:
			inspectGoPipe(a, x)
		}
	}
}

func goPipeConstString(pipe *parse.PipeNode) (string, bool) {
	if pipe == nil || len(pipe.Decl) > 0 || len(pipe.Cmds) != 1 {
		return "", false
	}
	cmd := pipe.Cmds[0]
	if len(cmd.Args) == 1 {
		if s, ok := cmd.Args[0].(*parse.StringNode); ok {
			return s.Text, true
		}
	}
	return "", false
}

// goPipeMentionsContent reports whether pipe reads message content (.Content,
// .Prompt, or a variable bound from one).
func goPipeMentionsContent(pipe *parse.PipeNode, contentVars map[string]bool) bool {
	if pipe == nil {
		return false
	}
	for _, cmd := range pipe.Cmds {
		for _, arg := range cmd.Args {
			if goNodeMentionsContent(arg, contentVars) {
				return true
			}
		}
	}
	return false
}

func goNodeMentionsContent(n parse.Node, contentVars map[string]bool) bool {
	switch x := n.(type) {
	case *parse.FieldNode:
		for _, id := range x.Ident {
			if id == "Content" || id == "Prompt" {
				return true
			}
		}
	case *parse.VariableNode:
		if len(x.Ident) > 0 {
			if contentVars[x.Ident[0]] {
				return true
			}
			for _, id := range x.Ident[1:] {
				if id == "Content" || id == "Prompt" {
					return true
				}
			}
		}
	case *parse.ChainNode:
		if goNodeMentionsContent(x.Node, contentVars) {
			return true
		}
		for _, id := range x.Field {
			if id == "Content" || id == "Prompt" {
				return true
			}
		}
	case *parse.PipeNode:
		return goPipeMentionsContent(x, contentVars)
	}
	return false
}

// goPipeTestsContent reports whether a condition pipeline tests message
// content (.Content or .Prompt) against a non-empty string literal (e.g.
// `contains .Content "invoice"` or `eq .Prompt "override"`). Bare truthiness
// checks like `if .Prompt` or `if .Content` and role checks like
// `if eq .Role "system"` return false so standard Ollama templates pass cleanly.
func goPipeTestsContent(pipe *parse.PipeNode, contentVars map[string]bool) bool {
	if pipe == nil {
		return false
	}
	hasContent := false
	hasLiteral := false
	var walk func(p *parse.PipeNode)
	walk = func(p *parse.PipeNode) {
		if p == nil {
			return
		}
		for _, cmd := range p.Cmds {
			for _, arg := range cmd.Args {
				if goNodeMentionsContent(arg, contentVars) {
					hasContent = true
				}
				switch x := arg.(type) {
				case *parse.StringNode:
					if strings.TrimSpace(x.Text) != "" {
						hasLiteral = true
					}
				case *parse.PipeNode:
					walk(x)
				}
			}
		}
	}
	walk(pipe)
	return hasContent && hasLiteral
}

func dedupLimit(in []string, maxN int) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
		if len(out) >= maxN {
			break
		}
	}
	return out
}
