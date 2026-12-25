package remotecode

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/defilantech/socair/internal/modeldir"
)

const (
	maxYAMLBytes     = 4 << 20
	maxNemoYAMLBytes = 4 << 20
	maxNemoEntries   = 4096
	maxScriptInspect = 1 << 20
)

var (
	// unsafeYAMLTag matches PyYAML/ruamel tags that instantiate arbitrary
	// Python objects or execute callables on yaml.load.
	unsafeYAMLTag = regexp.MustCompile(`(?i)(?:!!python/(?:object|name|module|apply|new)|tag:yaml\.org,2002:python/)`)
	// yamlTargetLine matches Hydra/NeMo/Lightning config-as-code keys in YAML:
	// _target_, _instantiator, class_path.
	yamlTargetLine = regexp.MustCompile(`^\s*(?:-\s*)?["']?(_target_|_instantiator|class_path)["']?\s*:\s*(.+?)\s*$`)
	// shellRemoteExec matches shell scripts that download or execute remote
	// code (infostealer / loader-script campaigns). Benign scripts like
	// "#!/bin/sh\n" are not matched.
	shellRemoteExec = regexp.MustCompile(`(?i)(?:curl|wget)\s+[^\n]*\|\s*(?:sh|bash|zsh|python\d?)|(?:bash|sh)\s+-c\s+["']|python\d?\s+-c\s+["']|Invoke-Expression|\bIEX\s*\(|eval\s+\$\(`)
	// riskyReqLine matches requirements.txt directives that pull packages from
	// untrusted URLs, git repos, or custom package indexes (the 2026
	// Open-OSS/privacy-filter campaign pattern).
	riskyReqLine = regexp.MustCompile(`(?i)^\s*(?:--(?:extra-)?index-url\b|--find-links\b|-f\s+https?://|-e\s+(?:git\+|https?://)|git\+|https?://|\S+\s*@\s*(?:git\+|https?://))`)
)

// codeTargetKeys are keys in Hydra, NeMo, and PyTorch Lightning configs that
// tell the loader to import and instantiate a Python callable by dotted path.
var codeTargetKeys = map[string]bool{
	"_target_":      true,
	"_instantiator": true,
	"class_path":    true,
}

// windowsLoaderExt are Windows/shell loader script extensions that have no
// legitimate role in an inference model directory.
var windowsLoaderExt = map[string]bool{
	".bat": true,
	".cmd": true,
	".ps1": true,
	".vbs": true,
}

// jsonCodeTargets walks a decoded JSON config (excluding tokenizer/vocab files)
// for Hydra/NeMo/Lightning _target_, _instantiator, and class_path fields.
func jsonCodeTargets(rel string, obj map[string]any) []override {
	base := strings.ToLower(path.Base(rel))
	if base == "tokenizer.json" || base == "vocab.json" {
		return nil
	}
	var out []override
	var walk func(prefix string, v any, depth int)
	walk = func(prefix string, v any, depth int) {
		if depth > maxDepth || len(out) >= maxRefsPerFile {
			return
		}
		switch x := v.(type) {
		case map[string]any:
			for _, k := range sortedKeys(x) {
				if codeTargetKeys[k] {
					if s, ok := x[k].(string); ok {
						if o, ok := classifyCodeTarget(rel+": "+prefix+k, s); ok {
							out = append(out, o)
						}
					}
				}
				walk(prefix+k+".", x[k], depth+1)
			}
		case []any:
			for _, e := range x {
				walk(prefix, e, depth+1)
			}
		}
	}
	walk("", obj, 0)
	return out
}

// scanConfigCodeAndScripts inspects YAML configs, NeMo .nemo archives,
// loader scripts (.bat/.cmd/.ps1/.vbs and remote-exec .sh), and
// requirements.txt files in the model directory.
func scanConfigCodeAndScripts(root string, files []modeldir.File) []override {
	var out []override
	for _, f := range files {
		if len(out) >= maxFindings {
			break
		}
		ext := strings.ToLower(path.Ext(f.Path))
		base := strings.ToLower(path.Base(f.Path))
		fullPath := filepath.Join(root, filepath.FromSlash(f.Path))

		switch {
		case ext == ".yaml" || ext == ".yml":
			if f.Size <= maxYAMLBytes {
				if b, err := os.ReadFile(fullPath); err == nil {
					out = append(out, scanYAMLConfig(f.Path, b)...)
				}
			}
		case ext == ".nemo":
			out = append(out, scanNemoArchive(f.Path, fullPath)...)
		case windowsLoaderExt[ext]:
			out = append(out, override{
				pattern: "repo-loader-script",
				where:   f.Path,
				what:    ext + " script",
				detail:  "model directory ships a Windows/shell loader script (" + ext + "); review before downloading or running anything in this directory",
			})
		case ext == ".sh":
			if f.Size <= maxScriptInspect {
				if b, err := os.ReadFile(fullPath); err == nil {
					if m := shellRemoteExec.FindString(string(b)); m != "" {
						out = append(out, override{
							pattern: "repo-loader-script",
							where:   f.Path,
							what:    clip(strings.TrimSpace(m)),
							detail:  "shell script in the model directory downloads or executes inline code",
						})
					}
				}
			}
		case base == "requirements.txt" || (strings.HasPrefix(base, "requirements") && ext == ".txt"):
			if f.Size <= maxScriptInspect {
				if b, err := os.ReadFile(fullPath); err == nil {
					out = append(out, scanRequirements(f.Path, b)...)
				}
			}
		}
	}
	return out
}

func scanYAMLConfig(rel string, b []byte) []override {
	var out []override
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	lineNo := 0
	inBlockScalar := false
	blockIndent := 0
	for sc.Scan() && len(out) < maxRefsPerFile {
		lineNo++
		line := sc.Text()
		trimmed := strings.TrimSpace(line)
		indent := len(line) - len(strings.TrimLeft(line, " \t"))
		if inBlockScalar {
			if trimmed == "" || indent > blockIndent {
				continue
			}
			inBlockScalar = false
		}
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		// Strip inline YAML comments outside quotes before checking tags.
		code := stripYAMLComment(line)
		if m := unsafeYAMLTag.FindString(code); m != "" {
			out = append(out, override{
				pattern: "config-unsafe-yaml-tag",
				where:   fmt.Sprintf("%s:%d", rel, lineNo),
				what:    m,
				fail:    true,
				detail:  "YAML config carries a Python object instantiation tag (" + m + "), which executes arbitrary code under yaml.load",
			})
			continue
		}
		if m := yamlTargetLine.FindStringSubmatch(code); len(m) == 3 {
			key := m[1]
			val := cleanYAMLValue(m[2])
			if o, ok := classifyCodeTarget(fmt.Sprintf("%s:%d: %s", rel, lineNo, key), val); ok {
				out = append(out, o)
			}
		}
		if opensYAMLBlockScalar(code) {
			inBlockScalar = true
			blockIndent = indent
		}
	}
	return out
}

func stripYAMLComment(line string) string {
	inSQ, inDQ := false, false
	for i := 0; i < len(line); i++ {
		switch line[i] {
		case '\'':
			if !inDQ {
				inSQ = !inSQ
			}
		case '"':
			if !inSQ {
				inDQ = !inDQ
			}
		case '#':
			if !inSQ && !inDQ && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t') {
				return line[:i]
			}
		}
	}
	return line
}

func opensYAMLBlockScalar(code string) bool {
	t := strings.TrimSpace(code)
	i := strings.IndexByte(t, ':')
	if i < 0 {
		return false
	}
	rest := strings.TrimSpace(t[i+1:])
	if rest == "" {
		return false
	}
	if rest[0] != '|' && rest[0] != '>' {
		return false
	}
	// Valid block scalar indicator: | or > optionally followed by chomping (+/-) and indent digit.
	for _, r := range rest[1:] {
		if r != '+' && r != '-' && (r < '1' || r > '9') {
			return false
		}
	}
	return true
}

// cleanYAMLValue strips inline comments and surrounding quotes from a scalar
// YAML value.
func cleanYAMLValue(v string) string {
	v = strings.TrimSpace(v)
	if len(v) >= 2 && ((v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'')) {
		return strings.TrimSpace(v[1 : len(v)-1])
	}
	if i := strings.Index(v, " #"); i >= 0 {
		v = strings.TrimSpace(v[:i])
	}
	v = strings.Trim(v, `"'`)
	return strings.TrimSpace(v)
}

// classifyCodeTarget grades a Hydra/NeMo/Lightning _target_, _instantiator, or
// class_path callable. Exec/OS/subprocess/pickle targets FAIL (CVE-2025-23304,
// Hydra GHSA-rqx7-p7vv-w7hr, Lightning CVE-2026-58659); other targets LEAD.
func classifyCodeTarget(where, target string) (override, bool) {
	target = strings.TrimSpace(target)
	if target == "" || target == "null" || target == "~" || target == "None" {
		return override{}, false
	}
	mod, name := splitDottedTarget(target)
	if isDangerousTarget(mod, name, target) {
		return override{
			pattern: "config-code-target",
			where:   where,
			what:    target,
			fail:    true,
			detail:  "config-as-code target invokes an execution, OS, or deserialization callable (Hydra/NeMo/Lightning config RCE: CVE-2025-23304, CVE-2026-58659)",
		}, true
	}
	return override{
		pattern: "config-code-target",
		where:   where,
		what:    target,
		detail:  "config-as-code field instantiates a Python class or callable (" + target + ") when loaded by Hydra, NeMo, or Lightning; needs review",
	}, true
}

func splitDottedTarget(target string) (mod, name string) {
	if i := strings.LastIndexByte(target, '.'); i >= 0 {
		return target[:i], target[i+1:]
	}
	return "builtins", target
}

// dangerousConfigModules are Python modules whose callables execute OS
// commands, arbitrary code, or unsafe deserialization when instantiated from a
// Hydra/NeMo/Lightning config. Benign config helpers such as functools.partial,
// pathlib.Path, and os.path.join remain LEAD (for review) rather than FAIL.
var dangerousConfigModules = map[string]bool{
	"subprocess":  true,
	"posix":       true,
	"nt":          true,
	"pty":         true,
	"commands":    true,
	"popen2":      true,
	"importlib":   true,
	"runpy":       true,
	"pickle":      true,
	"_pickle":     true,
	"cPickle":     true,
	"marshal":     true,
	"dill":        true,
	"cloudpickle": true,
	"ctypes":      true,
	"webbrowser":  true,
	"socket":      true,
	"http":        true,
	"urllib":      true,
	"ftplib":      true,
	"smtplib":     true,
	"telnetlib":   true,
	"code":        true,
}

var dangerousConfigPairs = map[string]bool{
	"os.system":              true,
	"os.popen":               true,
	"os.popen2":              true,
	"os.popen3":              true,
	"os.popen4":              true,
	"os.execl":               true,
	"os.execle":              true,
	"os.execlp":              true,
	"os.execlpe":             true,
	"os.execv":               true,
	"os.execve":              true,
	"os.execvp":              true,
	"os.execvpe":             true,
	"os.spawnl":              true,
	"os.spawnle":             true,
	"os.spawnlp":             true,
	"os.spawnlpe":            true,
	"os.spawnv":              true,
	"os.spawnve":             true,
	"os.spawnvp":             true,
	"os.spawnvpe":            true,
	"os.startfile":           true,
	"os.remove":              true,
	"os.unlink":              true,
	"shutil.rmtree":          true,
	"builtins.eval":          true,
	"builtins.exec":          true,
	"builtins.compile":       true,
	"builtins.__import__":    true,
	"builtins.open":          true,
	"__builtin__.eval":       true,
	"__builtin__.exec":       true,
	"__builtin__.compile":    true,
	"__builtin__.__import__": true,
	"__builtin__.open":       true,
	"yaml.load":              true,
	"yaml.unsafe_load":       true,
	"torch.load":             true,
	"torch.jit.load":         true,
	"numpy.load":             true,
	"joblib.load":            true,
	"operator.attrgetter":    false, // explicitly not FAIL
	"functools.partial":      false, // common Hydra pattern -> LEAD
	"pathlib.Path":           false, // common Hydra pattern -> LEAD
	"os.path.join":           false, // common Hydra pattern -> LEAD
}

func isDangerousTarget(mod, name, full string) bool {
	if v, ok := dangerousConfigPairs[full]; ok {
		return v
	}
	if v, ok := dangerousConfigPairs[mod+"."+name]; ok {
		return v
	}
	top := mod
	if i := strings.IndexByte(top, '.'); i >= 0 {
		top = top[:i]
	}
	if dangerousConfigModules[top] {
		return true
	}
	switch full {
	case "exec", "eval", "__import__", "compile", "open", "system", "popen":
		return true
	}
	return false
}

// scanNemoArchive streams YAML configs inside a .nemo archive (tar or tar.gz)
// without extracting to disk (CVE-2025-23304).
func scanNemoArchive(rel, fullPath string) []override {
	f, err := os.Open(fullPath)
	if err != nil {
		return nil
	}
	defer f.Close()
	var head [3]byte
	n, _ := io.ReadFull(f, head[:])
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil
	}
	var rd io.Reader = f
	if n >= 3 && head[0] == 0x1f && head[1] == 0x8b && head[2] == 0x08 {
		gz, err := gzip.NewReader(f)
		if err != nil {
			return nil
		}
		defer gz.Close()
		rd = gz
	}
	tr := tar.NewReader(rd)
	var out []override
	for count := 0; count < maxNemoEntries && len(out) < maxRefsPerFile; count++ {
		hdr, err := tr.Next()
		if err != nil {
			break
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		ext := strings.ToLower(path.Ext(hdr.Name))
		if ext != ".yaml" && ext != ".yml" {
			continue
		}
		if hdr.Size > maxNemoYAMLBytes {
			continue
		}
		b, err := io.ReadAll(io.LimitReader(tr, maxNemoYAMLBytes))
		if err != nil {
			continue
		}
		out = append(out, scanYAMLConfig(rel+"!"+hdr.Name, b)...)
	}
	return out
}

func scanRequirements(rel string, b []byte) []override {
	var out []override
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() && len(out) < 10 {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if riskyReqLine.MatchString(line) {
			out = append(out, override{
				pattern: "repo-requirements-url",
				where:   rel,
				what:    clip(line),
				detail:  "requirements file pulls packages from an external URL, git repo, or custom index (supply-chain loader-script pattern)",
			})
		}
	}
	return out
}
