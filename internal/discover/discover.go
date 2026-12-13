// Package discover locates local AI model artifacts across workstation and
// server model stores: Ollama manifests/blobs, Hugging Face Hub caches,
// LM Studio model folders, and operator-specified directories.
//
// Discovery is read-only and offline. It reports where artifacts live, their
// format, size, and quick structural risk hints (such as pickle checkpoints,
// Python files, auto_map configs, or missing Ollama blobs) so an operator can
// inventory shadow AI models and feed them into socair scan or socair airlock.
package discover

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/defilantech/socair/internal/airlock"
	"github.com/defilantech/socair/internal/ollama"
)

// Options controls which model stores Discover inspects.
type Options struct {
	// IncludeDefaults scans the standard Ollama, Hugging Face cache, and
	// LM Studio locations when their directories exist.
	IncludeDefaults bool
	// OllamaDir overrides the default Ollama models directory when non-empty.
	OllamaDir string
	// HFCacheDir overrides the default Hugging Face hub cache when non-empty.
	HFCacheDir string
	// LMStudioDirs overrides the default LM Studio directories when non-nil.
	LMStudioDirs []string
	// Roots are additional local directories to walk for model directories and
	// standalone weight files.
	Roots []string
}

// Entry describes one discovered local model artifact.
type Entry struct {
	Source    string   `json:"source"`
	Name      string   `json:"name"`
	Format    string   `json:"format"`
	Path      string   `json:"path"`
	OllamaRef string   `json:"ollama_ref,omitempty"`
	OllamaDir string   `json:"ollama_dir,omitempty"`
	SizeBytes int64    `json:"size_bytes"`
	Hints     []string `json:"hints,omitempty"`
}

const maxWalkDepth = 8

// Discover enumerates local model artifacts across the configured stores.
func Discover(opts Options) ([]Entry, error) {
	var out []Entry
	seen := map[string]bool{}
	add := func(e Entry) {
		key := e.Source + "\x00" + e.Path
		if e.Source != "ollama" {
			if abs, err := filepath.Abs(e.Path); err == nil {
				e.Path = abs
				key = abs
			}
			if real, err := filepath.EvalSymlinks(e.Path); err == nil {
				key = real
			}
		}
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, e)
	}

	// 1. Ollama store.
	ollamaDir := opts.OllamaDir
	if ollamaDir == "" && opts.IncludeDefaults {
		ollamaDir = ollama.DefaultDir()
	}
	if ollamaDir != "" {
		entries, err := ollama.List(ollamaDir)
		if err == nil {
			for _, m := range entries {
				var hints []string
				if m.HasTemplate {
					hints = append(hints, "template layer")
				}
				if m.HasSystem {
					hints = append(hints, "system layer")
				}
				if m.MissingBlobs > 0 {
					hints = append(hints, "missing blobs")
				}
				add(Entry{
					Source:    "ollama",
					Name:      m.Ref.String(),
					Format:    "ollama",
					Path:      m.ManifestPath,
					OllamaRef: m.Ref.FullString(),
					OllamaDir: ollamaDir,
					SizeBytes: m.TotalBytes,
					Hints:     hints,
				})
			}
		}
	}

	// 2. Hugging Face Hub cache.
	hfDir := opts.HFCacheDir
	if hfDir == "" && opts.IncludeDefaults {
		hfDir = airlock.DefaultCacheDir()
	}
	if hfDir != "" {
		for _, e := range discoverHFCache(hfDir) {
			add(e)
		}
	}

	// 3. LM Studio directories.
	lmDirs := opts.LMStudioDirs
	if lmDirs == nil && opts.IncludeDefaults {
		lmDirs = defaultLMStudioDirs()
	}
	for _, d := range lmDirs {
		for _, e := range discoverTree("lmstudio", d) {
			add(e)
		}
	}

	// 4. Explicit local roots.
	for _, r := range opts.Roots {
		if strings.TrimSpace(r) == "" {
			continue
		}
		for _, e := range discoverTree("local", r) {
			add(e)
		}
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].Source != out[j].Source {
			return out[i].Source < out[j].Source
		}
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Path < out[j].Path
	})
	return out, nil
}

func defaultLMStudioDirs() []string {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil
	}
	return []string{
		filepath.Join(home, ".lmstudio", "models"),
		filepath.Join(home, ".cache", "lm-studio", "models"),
	}
}

func discoverHFCache(hubDir string) []Entry {
	des, err := os.ReadDir(hubDir)
	if err != nil {
		return nil
	}
	var out []Entry
	for _, d := range des {
		if !d.IsDir() || !strings.HasPrefix(d.Name(), "models--") {
			continue
		}
		repoDir := filepath.Join(hubDir, d.Name())
		repoID := strings.ReplaceAll(strings.TrimPrefix(d.Name(), "models--"), "--", "/")
		snapDir := resolveHFSnapshot(repoDir)
		if snapDir == "" {
			continue
		}
		size, hints := inspectModelDir(snapDir)
		out = append(out, Entry{
			Source:    "hf-cache",
			Name:      repoID,
			Format:    "model directory",
			Path:      snapDir,
			SizeBytes: size,
			Hints:     hints,
		})
	}
	return out
}

func resolveHFSnapshot(repoDir string) string {
	snaps := filepath.Join(repoDir, "snapshots")
	if b, err := os.ReadFile(filepath.Join(repoDir, "refs", "main")); err == nil {
		commit := strings.TrimSpace(string(b))
		if commit != "" && !strings.ContainsAny(commit, `/\`) {
			cand := filepath.Join(snaps, commit)
			if fi, err := os.Stat(cand); err == nil && fi.IsDir() {
				return cand
			}
		}
	}
	des, err := os.ReadDir(snaps)
	if err != nil {
		return ""
	}
	var best string
	var bestMod int64
	for _, d := range des {
		if !d.IsDir() {
			continue
		}
		p := filepath.Join(snaps, d.Name())
		if fi, err := d.Info(); err == nil {
			if best == "" || fi.ModTime().UnixNano() > bestMod {
				best = p
				bestMod = fi.ModTime().UnixNano()
			}
		}
	}
	return best
}

var skipWalkDirs = map[string]bool{
	".git": true, ".cache": true, ".huggingface": true, "__pycache__": true,
	"node_modules": true, ".venv": true, "venv": true,
}

func discoverTree(source, root string) []Entry {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return nil
	}
	fi, err := os.Stat(absRoot)
	if err != nil {
		return nil
	}
	if !fi.IsDir() {
		if fmtName, ok := standaloneFormat(absRoot); ok {
			return []Entry{{
				Source:    source,
				Name:      filepath.Base(absRoot),
				Format:    fmtName,
				Path:      absRoot,
				SizeBytes: fi.Size(),
				Hints:     standaloneHints(fmtName),
			}}
		}
		return nil
	}

	var out []Entry
	rootDepth := strings.Count(filepath.Clean(absRoot), string(os.PathSeparator))

	_ = filepath.WalkDir(absRoot, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return nil
		}
		if d.IsDir() {
			name := d.Name()
			if p != absRoot && skipWalkDirs[name] {
				return filepath.SkipDir
			}
			depth := strings.Count(filepath.Clean(p), string(os.PathSeparator)) - rootDepth
			if depth > maxWalkDepth {
				return filepath.SkipDir
			}
			if isModelDirectory(p) {
				size, hints := inspectModelDir(p)
				rel, err := filepath.Rel(absRoot, p)
				label := filepath.Base(p)
				if err == nil && rel != "." && rel != "" {
					label = filepath.ToSlash(rel)
				}
				out = append(out, Entry{
					Source:    source,
					Name:      label,
					Format:    "model directory",
					Path:      p,
					SizeBytes: size,
					Hints:     hints,
				})
				return filepath.SkipDir
			}
			return nil
		}
		if fmtName, ok := standaloneFormat(p); ok {
			info, err := d.Info()
			var sz int64
			if err == nil {
				sz = info.Size()
			}
			rel, err := filepath.Rel(absRoot, p)
			label := filepath.Base(p)
			if err == nil && rel != "" {
				label = filepath.ToSlash(rel)
			}
			out = append(out, Entry{
				Source:    source,
				Name:      label,
				Format:    fmtName,
				Path:      p,
				SizeBytes: sz,
				Hints:     standaloneHints(fmtName),
			})
		}
		return nil
	})
	return out
}

// isModelDirectory reports whether dir looks like a transformers/diffusers
// model directory (e.g., carries config.json or model_index.json or
// adapter_config.json alongside weight/tokenizer files).
func isModelDirectory(dir string) bool {
	des, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	hasConfig := false
	hasWeightsOrTok := false
	for _, d := range des {
		if d.IsDir() {
			continue
		}
		name := strings.ToLower(d.Name())
		switch name {
		case "config.json", "model_index.json", "adapter_config.json":
			hasConfig = true
		case "tokenizer.json", "tokenizer_config.json":
			hasWeightsOrTok = true
		}
		if strings.HasSuffix(name, ".safetensors") || strings.HasSuffix(name, ".safetensors.index.json") ||
			strings.HasSuffix(name, ".bin") || strings.HasSuffix(name, ".pt") ||
			strings.HasSuffix(name, ".pth") || strings.HasSuffix(name, ".onnx") {
			hasWeightsOrTok = true
		}
	}
	return hasConfig && hasWeightsOrTok
}

func inspectModelDir(dir string) (int64, []string) {
	var total int64
	hasPickle := false
	hasPy := false
	hasAutoMap := false
	hasGGUF := false
	hasSafetensors := false

	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return nil
		}
		if d.IsDir() {
			if p != dir && skipWalkDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() {
			total += fi.Size()
		}
		ext := strings.ToLower(filepath.Ext(d.Name()))
		switch ext {
		case ".safetensors":
			hasSafetensors = true
		case ".gguf":
			hasGGUF = true
		case ".bin", ".pt", ".pth", ".ckpt", ".pkl", ".pickle", ".joblib":
			hasPickle = true
		case ".py":
			hasPy = true
		}
		if strings.EqualFold(d.Name(), "config.json") {
			if b, err := os.ReadFile(p); err == nil && len(b) < 2<<20 {
				var cfg map[string]any
				if json.Unmarshal(b, &cfg) == nil {
					if _, ok := cfg["auto_map"]; ok {
						hasAutoMap = true
					}
				}
			}
		}
		return nil
	})

	var hints []string
	if hasSafetensors {
		hints = append(hints, "safetensors")
	}
	if hasGGUF {
		hints = append(hints, "gguf")
	}
	if hasPickle {
		hints = append(hints, "pickle weights")
	}
	if hasAutoMap {
		hints = append(hints, "auto_map remote code")
	} else if hasPy {
		hints = append(hints, "python files")
	}
	return total, hints
}

func standaloneFormat(path string) (string, bool) {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".gguf":
		return "gguf", true
	case ".safetensors":
		return "safetensors", true
	case ".onnx":
		return "onnx", true
	case ".keras", ".h5", ".hdf5":
		return "keras", true
	case ".pt", ".pth", ".ckpt", ".pkl", ".pickle", ".joblib":
		return "pickle", true
	default:
		return "", false
	}
}

func standaloneHints(fmtName string) []string {
	if fmtName == "pickle" {
		return []string{"pickle checkpoint"}
	}
	return nil
}
