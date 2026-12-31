package structure

import (
	"fmt"
	"math"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/defilantech/socair/internal/checks"
	"github.com/defilantech/socair/internal/checks/pyjson"
	"github.com/defilantech/socair/internal/hostpath"
	"github.com/defilantech/socair/internal/safetensors"
)

// maxAdapterConfig bounds adapter_config.json read into memory.
const maxAdapterConfig = 4 << 20

// knownPEFTTypes are the PEFT adapter methods recognized by Hugging Face peft.
var knownPEFTTypes = map[string]bool{
	"LORA":                    true,
	"ADALORA":                 true,
	"IA3":                     true,
	"PREFIX_TUNING":           true,
	"PROMPT_TUNING":           true,
	"P_TUNING":                true,
	"OFT":                     true,
	"BOFT":                    true,
	"LOHA":                    true,
	"LOKR":                    true,
	"VERA":                    true,
	"XLORA":                   true,
	"LN_TUNING":               true,
	"CPT":                     true,
	"POLY":                    true,
	"BONE":                    true,
	"FOURIERFT":               true,
	"HRA":                     true,
	"VBLORA":                  true,
	"RANDLORA":                true,
	"SHIRA":                   true,
	"MISS":                    true,
	"C3A":                     true,
	"TRAINABLE_TOKENS":        true,
	"DORA":                    true,
	"MULTITASK_PROMPT_TUNING": true,
	"ADAPTION_PROMPT":         true,
}

// loraRankedTypes are PEFT methods where integer rank r governs 2D lora_A / lora_B shapes.
var loraRankedTypes = map[string]bool{
	"LORA":  true,
	"XLORA": true,
	"DORA":  true,
}

type adapterConfig struct {
	PEFTType      string         `json:"peft_type"`
	BaseModel     string         `json:"base_model_name_or_path"`
	R             *float64       `json:"r"`
	LoRAAlpha     *float64       `json:"lora_alpha"`
	TargetModules any            `json:"target_modules"`
	ModulesToSave any            `json:"modules_to_save"`
	RankPattern   map[string]int `json:"rank_pattern"`
	AlphaPattern  map[string]any `json:"alpha_pattern"`
	UseDoRA       bool           `json:"use_dora"`
	UseRSLoRA     bool           `json:"use_rslora"`
}

// ValidateAdapter checks a PEFT / LoRA adapter's adapter_config.json and
// cross-validates declared rank r and modules_to_save against its safetensors
// weight headers.
func ValidateAdapter(root, cfgRel string, weightFiles []string) checks.Result {
	return ValidateAdapterWith(root, cfgRel, weightFiles, func(rel string) (*safetensors.Manifest, error) {
		return safetensors.ReadHeader(filepath.Join(root, filepath.FromSlash(rel)))
	})
}

// ValidateAdapterWith is ValidateAdapter with readHeader called for each
// safetensors weight file, allowing streaming directory scans to supply
// captured headers after streamed shards are released.
func ValidateAdapterWith(root, cfgRel string, weightFiles []string, readHeader func(rel string) (*safetensors.Manifest, error)) checks.Result {
	r := checks.Result{Name: "Format and structure", LooksFor: "Malformed container structure, unexpected tensors"}
	p := filepath.Join(root, filepath.FromSlash(cfgRel))
	fi, err := os.Stat(p)
	if err != nil {
		r.Status, r.Notes = checks.NotTested, "could not read adapter_config.json: "+hostpath.Reason(err)
		return r
	}
	if fi.Size() > maxAdapterConfig {
		r.Status, r.Notes = checks.NotTested, fmt.Sprintf("adapter_config.json is %d bytes, over the %d-byte limit", fi.Size(), maxAdapterConfig)
		return r
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		r.Status, r.Notes = checks.NotTested, "could not read adapter_config.json: "+hostpath.Reason(err)
		return r
	}

	var cfg adapterConfig
	if err := pyjson.Unmarshal(raw, &cfg); err != nil {
		r.Status, r.Notes = checks.NotTested, "adapter_config.json does not parse as JSON: "+err.Error()
		return r
	}
	peftType := strings.ToUpper(strings.TrimSpace(cfg.PEFTType))
	if peftType == "" {
		r.Status, r.Notes = checks.NotTested, "adapter_config.json does not declare peft_type"
		return r
	}
	if !knownPEFTTypes[peftType] {
		r.Status, r.Notes = checks.NotTested, fmt.Sprintf("adapter_config.json declares unrecognized peft_type %q", cfg.PEFTType)
		return r
	}

	var failFindings, leadFindings []checks.Finding
	var declaredR int
	hasDeclaredR := false

	if cfg.R != nil {
		rv := *cfg.R
		if math.IsNaN(rv) || math.IsInf(rv, 0) || rv <= 0 || rv != math.Trunc(rv) {
			failFindings = append(failFindings, checks.Finding{
				Pattern: "adapter-config-invalid",
				Span:    fmt.Sprintf("%s: r=%v", cfgRel, rv),
				Detail:  "adapter_config.json declares an invalid LoRA rank r (must be a positive integer)",
			})
		} else {
			declaredR = int(rv)
			hasDeclaredR = true
		}
	}
	if cfg.LoRAAlpha != nil {
		av := *cfg.LoRAAlpha
		if math.IsNaN(av) || math.IsInf(av, 0) || av < 0 {
			failFindings = append(failFindings, checks.Finding{
				Pattern: "adapter-config-invalid",
				Span:    fmt.Sprintf("%s: lora_alpha=%v", cfgRel, av),
				Detail:  "adapter_config.json declares an invalid lora_alpha (must be finite and non-negative)",
			})
		}
	}
	for mod, rp := range cfg.RankPattern {
		if rp <= 0 {
			failFindings = append(failFindings, checks.Finding{
				Pattern: "adapter-config-invalid",
				Span:    fmt.Sprintf("%s: rank_pattern[%q]=%d", cfgRel, mod, rp),
				Detail:  "adapter_config.json declares a non-positive rank_pattern override",
			})
		}
	}

	// Surface modules_to_save full-layer overrides as LEADs.
	mtsConfig := stringSliceField(cfg.ModulesToSave)
	if len(mtsConfig) > 0 {
		leadFindings = append(leadFindings, checks.Finding{
			Pattern: "adapter-modules-to-save",
			Span:    fmt.Sprintf("%s: modules_to_save=[%s]", cfgRel, strings.Join(mtsConfig, ", ")),
			Detail:  "adapter declares full-layer replacements via modules_to_save (replaces entire base-model layers rather than low-rank deltas); needs review",
		})
	}

	// Cross-validate LoRA tensor shapes and detect modules_to_save weights in safetensors files.
	type loraEnd struct {
		file  string
		name  string
		rank  int64
		shape []int64
	}
	type loraPair struct {
		a *loraEnd
		b *loraEnd
	}
	pairs := map[string]*loraPair{}
	var mtsTensors []string
	var unreadableWeights []string

	sortedWeights := append([]string(nil), weightFiles...)
	sort.Strings(sortedWeights)
	for _, rel := range sortedWeights {
		if strings.ToLower(path.Ext(rel)) != ".safetensors" {
			continue
		}
		m, err := readHeader(rel)
		if err != nil {
			unreadableWeights = append(unreadableWeights, rel)
			continue
		}
		for _, ti := range m.Entries {
			if isModulesToSaveTensor(ti.Name) {
				mtsTensors = append(mtsTensors, fmt.Sprintf("%s:%s (%v)", rel, ti.Name, ti.Shape))
			}
			// Only validate 2D LoRA projection/embedding matrices.
			if len(ti.Shape) != 2 {
				continue
			}
			prefix, side, ok := splitLoRATensorName(ti.Name)
			if !ok {
				continue
			}
			rankDim := ti.Shape[0]
			if side == "B" {
				rankDim = ti.Shape[1]
			}
			p := pairs[prefix]
			if p == nil {
				p = &loraPair{}
				pairs[prefix] = p
			}
			end := &loraEnd{file: rel, name: ti.Name, rank: rankDim, shape: ti.Shape}
			if side == "A" {
				p.a = end
			} else {
				p.b = end
			}
		}
	}

	if len(mtsTensors) > 0 {
		sort.Strings(mtsTensors)
		shown := mtsTensors
		extra := ""
		if len(shown) > 6 {
			extra = fmt.Sprintf(" and %d more", len(shown)-6)
			shown = shown[:6]
		}
		leadFindings = append(leadFindings, checks.Finding{
			Pattern: "adapter-modules-to-save",
			Span:    strings.Join(shown, ", ") + extra,
			Detail:  "adapter weights contain full-layer modules_to_save tensors (replacing entire base-model layers rather than low-rank deltas); needs review",
		})
	}

	// Validate every paired LoRA layer against declared rank r (or rank_pattern).
	prefixes := make([]string, 0, len(pairs))
	for k := range pairs {
		prefixes = append(prefixes, k)
	}
	sort.Strings(prefixes)
	validatedPairs := 0
	for _, prefix := range prefixes {
		pair := pairs[prefix]
		if pair.a == nil || pair.b == nil {
			present := pair.a
			missing := "lora_B"
			if present == nil {
				present = pair.b
				missing = "lora_A"
			}
			failFindings = append(failFindings, checks.Finding{
				Pattern: "adapter-rank-mismatch",
				Span:    present.file + ": " + present.name,
				Detail:  fmt.Sprintf("LoRA tensor %s has no matching %s partner", present.name, missing),
			})
			continue
		}
		if pair.a.rank != pair.b.rank {
			failFindings = append(failFindings, checks.Finding{
				Pattern: "adapter-rank-mismatch",
				Span:    fmt.Sprintf("%s vs %s", pair.a.name, pair.b.name),
				Detail:  fmt.Sprintf("LoRA A rank %d (%v) does not match LoRA B rank %d (%v)", pair.a.rank, pair.a.shape, pair.b.rank, pair.b.shape),
			})
			continue
		}
		if loraRankedTypes[peftType] && hasDeclaredR {
			wantR := expectedLoRARank(prefix, declaredR, cfg.RankPattern)
			if int(pair.a.rank) != wantR {
				failFindings = append(failFindings, checks.Finding{
					Pattern: "adapter-rank-mismatch",
					Span:    fmt.Sprintf("%s (%v)", pair.a.name, pair.a.shape),
					Detail:  fmt.Sprintf("LoRA tensor rank %d does not match declared r=%d in %s", pair.a.rank, wantR, cfgRel),
				})
				continue
			}
		}
		validatedPairs++
	}

	// Build concise summary note.
	var summary []string
	summary = append(summary, "peft_type="+peftType)
	if hasDeclaredR {
		summary = append(summary, fmt.Sprintf("r=%d", declaredR))
	}
	if cfg.LoRAAlpha != nil {
		summary = append(summary, fmt.Sprintf("lora_alpha=%g", *cfg.LoRAAlpha))
	}
	if tms := stringSliceField(cfg.TargetModules); len(tms) > 0 {
		if len(tms) > 6 {
			summary = append(summary, fmt.Sprintf("target_modules=%s (+%d more)", strings.Join(tms[:6], ","), len(tms)-6))
		} else {
			summary = append(summary, "target_modules="+strings.Join(tms, ","))
		}
	}
	if validatedPairs > 0 {
		summary = append(summary, fmt.Sprintf("%d LoRA A/B pair(s) match declared rank", validatedPairs))
	}

	switch {
	case len(failFindings) > 0:
		r.Status = checks.Fail
		if len(failFindings) > 25 {
			failFindings = failFindings[:25]
		}
		r.Findings = append(failFindings, leadFindings...)
		r.Notes = fmt.Sprintf("adapter %s (%s): %d structural inconsistency(ies), e.g. %s",
			cfgRel, strings.Join(summary, ", "), len(failFindings), failFindings[0].Detail)
	case len(leadFindings) > 0:
		r.Status = checks.Lead
		r.Findings = leadFindings
		r.Notes = fmt.Sprintf("adapter %s (%s): full-layer modules_to_save overrides present; needs review",
			cfgRel, strings.Join(summary, ", "))
	case len(unreadableWeights) > 0 && validatedPairs == 0:
		r.Status = checks.NotTested
		r.Notes = fmt.Sprintf("adapter %s (%s): could not read safetensors headers for %s",
			cfgRel, strings.Join(summary, ", "), strings.Join(unreadableWeights, ", "))
	default:
		r.Status = checks.Pass
		r.Notes = fmt.Sprintf("adapter %s valid (%s)", cfgRel, strings.Join(summary, ", "))
	}
	return r
}

func stringSliceField(v any) []string {
	switch x := v.(type) {
	case string:
		s := strings.TrimSpace(x)
		if s == "" {
			return nil
		}
		return []string{s}
	case []any:
		var out []string
		for _, item := range x {
			if s, ok := item.(string); ok {
				s = strings.TrimSpace(s)
				if s != "" {
					out = append(out, s)
				}
			}
		}
		return out
	}
	return nil
}

func isModulesToSaveTensor(name string) bool {
	return strings.Contains(name, ".modules_to_save.") || strings.HasPrefix(name, "modules_to_save.")
}

// splitLoRATensorName recognizes standard PEFT LoRA 2D tensor names such as:
//   - base_model.model.layers.0.self_attn.q_proj.lora_A.weight
//   - base_model.model.layers.0.self_attn.q_proj.lora_A.default.weight
//   - base_model.model.embed_tokens.lora_embedding_A.default
//
// Returns (layerPrefix, "A"|"B", true) when matched.
func splitLoRATensorName(name string) (prefix, side string, ok bool) {
	for _, m := range []struct {
		marker string
		side   string
	}{
		{".lora_A.", "A"},
		{".lora_B.", "B"},
		{".lora_embedding_A.", "A"},
		{".lora_embedding_B.", "B"},
	} {
		if idx := strings.LastIndex(name, m.marker); idx >= 0 {
			adapterSuffix := name[idx+len(m.marker):]
			// Preserve adapter name (e.g. "default.weight" -> "default") in prefix so
			// multi-adapter files pair each adapter's A and B separately.
			adapterSuffix = strings.TrimSuffix(adapterSuffix, ".weight")
			if adapterSuffix != "" && adapterSuffix != "weight" {
				return name[:idx] + "#" + adapterSuffix, m.side, true
			}
			return name[:idx], m.side, true
		}
	}
	if strings.HasSuffix(name, ".lora_A") {
		return strings.TrimSuffix(name, ".lora_A"), "A", true
	}
	if strings.HasSuffix(name, ".lora_B") {
		return strings.TrimSuffix(name, ".lora_B"), "B", true
	}
	if strings.HasSuffix(name, ".lora_embedding_A") {
		return strings.TrimSuffix(name, ".lora_embedding_A"), "A", true
	}
	if strings.HasSuffix(name, ".lora_embedding_B") {
		return strings.TrimSuffix(name, ".lora_embedding_B"), "B", true
	}
	return "", "", false
}

// expectedLoRARank returns the rank expected for layerPrefix, honoring PEFT's
// rank_pattern key suffix/substring override when present.
func expectedLoRARank(layerPrefix string, defaultR int, pattern map[string]int) int {
	if len(pattern) == 0 {
		return defaultR
	}
	base, _, _ := strings.Cut(layerPrefix, "#")
	// Prefer exact match, then longest suffix/substring match (deterministic).
	if r, ok := pattern[base]; ok && r > 0 {
		return r
	}
	bestLen := -1
	bestR := defaultR
	keys := make([]string, 0, len(pattern))
	for k := range pattern {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		r := pattern[k]
		if r <= 0 || k == "" {
			continue
		}
		if strings.HasSuffix(base, "."+k) || base == k || strings.Contains(base, k) {
			if len(k) > bestLen {
				bestLen = len(k)
				bestR = r
			}
		}
	}
	return bestR
}
