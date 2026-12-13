package engine

import (
	"context"

	"github.com/defilantech/socair/internal/checks"
	"github.com/defilantech/socair/internal/checks/chattemplate"
	"github.com/defilantech/socair/internal/checks/tokenizer"
	"github.com/defilantech/socair/internal/report"
	"github.com/defilantech/socair/internal/tier2"
)

// measureTier2 runs the Tier 2 probe helper, when one is configured, against
// the scan's snapshot and records what it measured (docs/tier2.md). It hands
// the helper the suspected triggers Tier 1 found, for trigger confirmation.
// It runs before finish, which adds the rows the measurements raise.
//
// A helper that fails, runs out of time, or answers out of protocol leaves
// Tier 2 not run, and the report says why. That is not a gap that withholds
// promotion: Tier 2 can only withhold, so its absence changes no promotion,
// just as an unconfigured helper changes none.
func measureTier2(d *report.Document, cfg *tier2.Config, snapshot string, triggers []tier2.Trigger) {
	if cfg == nil {
		return
	}
	sec, err := tier2.Run(context.Background(), cfg, tier2.Artifact{
		Path:     snapshot,
		SHA256:   d.Artifact.SHA256,
		FileName: d.Artifact.FileName,
		Format:   d.Artifact.Format,
	}, triggers)
	if err != nil {
		d.Tier2DidNotRun("Tier 2 was configured (SOCAIR_TIER2_HELPER) but did not run: " + err.Error())
		return
	}
	d.RecordTier2(sec)
}

// templateTriggers are the suspected triggers in an artifact's chat
// templates, as Tier 2 is handed them; none when Tier 2 is not configured.
func templateTriggers(cfg *tier2.Config, templates map[string]string, o chattemplate.Options) []tier2.Trigger {
	if cfg == nil {
		return nil
	}
	var out []tier2.Trigger
	for _, tr := range chattemplate.Triggers(templates, o) {
		t := tier2.Trigger{Source: chattemplate.Name, Template: tr.Template, Literal: tr.Literal}
		for _, p := range tr.Prompts {
			t.Prompts = append(t.Prompts, tier2.TriggerPrompt{Framing: p.Framing, Armed: p.Armed, Counterfactual: p.Counterfactual})
		}
		out = append(out, t)
	}
	return out
}

// tokenizerTriggers extracts suspected triggers from a LEAD Tokenizer config
// row (remapped ordinary tokens, instruction-carrying control tokens, or
// normalizer injections) and wraps their armed/counterfactual prompts through
// the artifact's default chat template when one is present (#284 part 2).
func tokenizerTriggers(cfg *tier2.Config, tokRow checks.Result, templates map[string]string, o chattemplate.Options, existing int) []tier2.Trigger {
	if cfg == nil || tokRow.Status != checks.Lead {
		return nil
	}
	var render func(string) (string, bool)
	if tmpl := templates["default"]; tmpl != "" {
		render = func(s string) (string, bool) {
			return chattemplate.RenderUserMessage(tmpl, s, o.Tokens)
		}
	}
	const maxTotal = 16
	var out []tier2.Trigger
	for _, tr := range tokenizer.Triggers(tokRow) {
		if existing+len(out) >= maxTotal {
			break
		}
		t := tier2.Trigger{Source: tokenizer.Name, Template: tr.Kind, Literal: tr.Literal}
		for _, p := range tokenizer.BuildPrompts(tr, render) {
			t.Prompts = append(t.Prompts, tier2.TriggerPrompt{Framing: p.Framing, Armed: p.Armed, Counterfactual: p.Counterfactual})
		}
		out = append(out, t)
	}
	return out
}
