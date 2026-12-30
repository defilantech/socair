package tokenizer

import (
	"strings"

	"github.com/defilantech/socair/internal/checks"
	"github.com/defilantech/socair/internal/modeldir"
)

// InspectDir inspects the tokenizer a model directory ships: tokenizer.json
// (InspectHF), else tekken.json (inspectTekken), else tokenizer.model
// (inspectSentencePiece). tokenizer.json takes precedence, then tekken.json,
// then tokenizer.model; a directory with tokenizer.json is graded exactly as
// before.
func InspectDir(root string, files []modeldir.File) HFResult {
	if _, ok := findTop(files, "tokenizer.json"); ok {
		return InspectHF(root, files)
	}
	if f, ok := findTop(files, "tekken.json"); ok {
		return inspectTekken(root, files, f)
	}
	if f, ok := findTop(files, "tokenizer.model"); ok {
		return inspectSentencePiece(root, files, f)
	}
	return noTokenizerResult(files)
}

// noTokenizerResult is the NOT_TESTED row for a directory with no tokenizer
// file this check reads, naming the tokenizer-role files that are present.
func noTokenizerResult(files []modeldir.File) HFResult {
	out := HFResult{Result: checks.Result{Name: resultName, LooksFor: looksFor}, Special: map[string]string{}}
	var present []string
	for _, f := range files {
		if f.Role == modeldir.RoleTokenizer {
			present = append(present, f.Path)
		}
	}
	out.Status = checks.NotTested
	if len(present) == 0 {
		out.Notes = "no tokenizer file in the directory"
	} else {
		out.Notes = "no tokenizer.json, so the tokenizer the loader builds was not inspected; present: " + strings.Join(present, ", ")
	}
	return out
}
