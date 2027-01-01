package tokenizer

import (
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/defilantech/socair/internal/checks"
	"github.com/defilantech/socair/internal/modeldir"
)

// InspectDir inspects the tokenizer a model directory ships: tokenizer.json
// (InspectHF), else tekken.json (inspectTekken), else tokenizer.model
// (inspectSentencePiece). tokenizer.json takes precedence, then tekken.json,
// then tokenizer.model; a directory with a root tokenizer is graded exactly as
// before.
//
// When the repository root holds no supported tokenizer file (as in Diffusers
// and multimodal layouts such as tokenizer/tokenizer.json,
// processor/tokenizer.json, or dit/tokenizer/tokenizer.json), InspectDir
// discovers and inspects every subdirectory holding a supported tokenizer file
// alongside that subdirectory's own sibling configs, merging multiple
// subdirectories with checks.Merge (worst status wins).
func InspectDir(root string, files []modeldir.File) HFResult {
	if r, _, ok := inspectOneDir(root, files); ok {
		return r
	}
	dirs := tokenizerSubdirs(files)
	if len(dirs) == 0 {
		return noTokenizerResult(files)
	}
	if len(dirs) == 1 {
		dir := dirs[0]
		r, _, _ := inspectOneDir(filepath.Join(root, filepath.FromSlash(dir)), subdirFiles(files, dir))
		r.Notes = dir + ": " + r.Notes
		for i := range r.Findings {
			if r.Findings[i].Span != "" {
				r.Findings[i].Span = dir + ": " + r.Findings[i].Span
			} else {
				r.Findings[i].Span = dir
			}
		}
		return r
	}

	parts := make([]checks.Part, 0, len(dirs))
	out := HFResult{Special: map[string]string{}}
	sameHash := true
	var first HFResult
	for i, dir := range dirs {
		sub, tokFile, _ := inspectOneDir(filepath.Join(root, filepath.FromSlash(dir)), subdirFiles(files, dir))
		parts = append(parts, checks.Part{File: dir + "/" + tokFile, Result: sub.Result})
		for k, v := range sub.Special {
			if _, exists := out.Special[k]; !exists {
				out.Special[k] = v
			}
		}
		if i == 0 {
			first = sub
			if first.Hash == "" {
				sameHash = false
			}
		} else if sub.Hash == "" || sub.Hash != first.Hash {
			sameHash = false
		}
	}
	out.Result = checks.Merge(resultName, looksFor, parts)
	if sameHash {
		out.Hash = first.Hash
		out.Tokens = first.Tokens
		out.Added = first.Added
		out.SpecialIDs = first.SpecialIDs
	}
	return out
}

func inspectOneDir(root string, files []modeldir.File) (HFResult, string, bool) {
	if _, ok := findTop(files, "tokenizer.json"); ok {
		return InspectHF(root, files), "tokenizer.json", true
	}
	if f, ok := findTop(files, "tekken.json"); ok {
		return inspectTekken(root, files, f), "tekken.json", true
	}
	if f, ok := findTop(files, "tokenizer.model"); ok {
		return inspectSentencePiece(root, files, f), "tokenizer.model", true
	}
	return HFResult{}, "", false
}

func isSupportedTokenizerName(base string) bool {
	return base == "tokenizer.json" || base == "tekken.json" || base == "tokenizer.model"
}

func tokenizerSubdirs(files []modeldir.File) []string {
	seen := map[string]bool{}
	var dirs []string
	for _, f := range files {
		dir := path.Dir(f.Path)
		if dir == "." || dir == "" {
			continue
		}
		if isSupportedTokenizerName(path.Base(f.Path)) && !seen[dir] {
			seen[dir] = true
			dirs = append(dirs, dir)
		}
	}
	sort.Strings(dirs)
	return dirs
}

func subdirFiles(files []modeldir.File, dir string) []modeldir.File {
	prefix := dir + "/"
	var out []modeldir.File
	for _, f := range files {
		if path.Dir(f.Path) == dir {
			cp := f
			cp.Path = strings.TrimPrefix(f.Path, prefix)
			out = append(out, cp)
		}
	}
	return out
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
