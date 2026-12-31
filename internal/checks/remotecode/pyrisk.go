package remotecode

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"unicode"

	"github.com/defilantech/socair/internal/checks"
)

// Risk patterns emitted by pure-Go static triage of reached Python files.
// None of these downgrade a Remote code LEAD to PASS, and none execute Python.
const (
	patPyExec    = "remotecode-py-exec"
	patPyExfil   = "remotecode-py-exfil"
	patPyNetwork = "remotecode-py-network"
	patPyFSEnv   = "remotecode-py-fs-env"
)

const (
	maxRiskPerFile = 12
	maxRiskTotal   = 32
)

type pyRiskHit struct {
	file    string
	line    int
	pattern string
	call    string
	detail  string
}

type pyRiskSummary struct {
	scanned int
	exec    int
	exfil   int
	network int
	fsEnv   int
	hits    []pyRiskHit
}

// inspectPythonRisk runs bounded pure-Go lexical risk triage across every
// reached .py file (the files a loader would actually import transitively).
func inspectPythonRisk(root string, reached []string) pyRiskSummary {
	var sum pyRiskSummary
	for _, rel := range reached {
		if strings.ToLower(path.Ext(rel)) != ".py" {
			continue
		}
		p := filepath.Join(root, filepath.FromSlash(rel))
		st, err := os.Stat(p)
		if err != nil || st.Size() > maxSource {
			continue
		}
		src, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		sum.scanned++
		hits := scanPythonRisk(rel, src)
		for _, h := range hits {
			switch h.pattern {
			case patPyExec:
				sum.exec++
			case patPyExfil:
				sum.exfil++
			case patPyNetwork:
				sum.network++
			case patPyFSEnv:
				sum.fsEnv++
			}
		}
		if len(hits) > maxRiskPerFile {
			hits = hits[:maxRiskPerFile]
		}
		sum.hits = append(sum.hits, hits...)
	}
	// Prioritize high-risk execution and exfiltration hits first, then network, then fs/env.
	rank := map[string]int{patPyExec: 0, patPyExfil: 1, patPyNetwork: 2, patPyFSEnv: 3}
	sort.SliceStable(sum.hits, func(i, j int) bool {
		if rank[sum.hits[i].pattern] != rank[sum.hits[j].pattern] {
			return rank[sum.hits[i].pattern] < rank[sum.hits[j].pattern]
		}
		if sum.hits[i].file != sum.hits[j].file {
			return sum.hits[i].file < sum.hits[j].file
		}
		return sum.hits[i].line < sum.hits[j].line
	})
	if len(sum.hits) > maxRiskTotal {
		sum.hits = sum.hits[:maxRiskTotal]
	}
	return sum
}

func (s pyRiskSummary) findings() []checks.Finding {
	out := make([]checks.Finding, 0, len(s.hits))
	for _, h := range s.hits {
		out = append(out, checks.Finding{
			Pattern: h.pattern,
			Span:    fmt.Sprintf("%s:%d (%s)", h.file, h.line, h.call),
			Detail:  h.detail,
		})
	}
	return out
}

func (s pyRiskSummary) note() string {
	if s.scanned == 0 {
		return ""
	}
	if s.exec == 0 && s.exfil == 0 && s.network == 0 && s.fsEnv == 0 {
		return fmt.Sprintf("static Python triage: %d reached file(s) scanned; 0 execution, exfiltration, network, or write/env indicators found", s.scanned)
	}
	var parts []string
	if s.exec > 0 {
		parts = append(parts, fmt.Sprintf("%d high-risk execution/obfuscation indicator(s)", s.exec))
	} else {
		parts = append(parts, "0 high-risk execution indicators")
	}
	if s.exfil > 0 {
		parts = append(parts, fmt.Sprintf("%d exfiltration/credential indicator(s)", s.exfil))
	}
	if s.network > 0 {
		parts = append(parts, fmt.Sprintf("%d network indicator(s)", s.network))
	}
	if s.fsEnv > 0 {
		parts = append(parts, fmt.Sprintf("%d write/env indicator(s)", s.fsEnv))
	}
	return fmt.Sprintf("static Python triage: %d reached file(s) scanned; %s", s.scanned, strings.Join(parts, ", "))
}

type pyTokKind uint8

const (
	tokIdent pyTokKind = iota
	tokString
	tokPunct
	tokNewline
	tokOther
)

type pyTok struct {
	kind  pyTokKind
	text  string
	line  int
	isFmt bool // f-string literal (dynamic content, not a static constant)
}

// lexPython tokenizes Python source in pure Go while skipping # comments and
// properly delimiting single-, double-, and triple-quoted string literals so
// docstrings and comments do not trigger false risk findings.
func lexPython(src []byte) []pyTok {
	var toks []pyTok
	line := 1
	n := len(src)
	i := 0
	for i < n {
		c := src[i]
		if c == '\n' {
			toks = append(toks, pyTok{kind: tokNewline, text: "\n", line: line})
			line++
			i++
			continue
		}
		if c == ' ' || c == '\t' || c == '\r' || c == '\f' {
			i++
			continue
		}
		if c == '\\' && i+1 < n && (src[i+1] == '\n' || (src[i+1] == '\r' && i+2 < n && src[i+2] == '\n')) {
			if src[i+1] == '\r' {
				i += 3
			} else {
				i += 2
			}
			line++
			continue
		}
		if c == '#' {
			for i < n && src[i] != '\n' {
				i++
			}
			continue
		}
		// Check for string prefix (r, b, u, f, rb, br, rf, fr) followed by quote.
		if qOff, isFmt, isRaw, ok := matchStringStart(src, i); ok {
			startLine := line
			quote := src[qOff]
			triple := qOff+2 < n && src[qOff+1] == quote && src[qOff+2] == quote
			j := qOff + 1
			if triple {
				j = qOff + 3
			}
			contentStart := j
			for j < n {
				if src[j] == '\n' {
					line++
					if !triple {
						j++
						break
					}
					j++
					continue
				}
				if src[j] == '\\' && j+1 < n {
					if src[j+1] == '\n' {
						line++
					}
					j += 2
					continue
				}
				if triple {
					if j+2 < n && src[j] == quote && src[j+1] == quote && src[j+2] == quote {
						val := string(src[contentStart:j])
						_ = isRaw
						toks = append(toks, pyTok{kind: tokString, text: val, line: startLine, isFmt: isFmt})
						j += 3
						break
					}
				} else if src[j] == quote {
					val := string(src[contentStart:j])
					toks = append(toks, pyTok{kind: tokString, text: val, line: startLine, isFmt: isFmt})
					j++
					break
				}
				j++
			}
			i = j
			continue
		}
		if isIdentStart(c) {
			j := i + 1
			for j < n && isIdentPart(src[j]) {
				j++
			}
			toks = append(toks, pyTok{kind: tokIdent, text: string(src[i:j]), line: line})
			i = j
			continue
		}
		switch c {
		case '(', ')', '.', ',', ';', '=', '[', ']', ':', '{', '}':
			toks = append(toks, pyTok{kind: tokPunct, text: string(c), line: line})
			i++
		default:
			toks = append(toks, pyTok{kind: tokOther, text: string(c), line: line})
			i++
		}
	}
	return toks
}

func matchStringStart(src []byte, i int) (quoteIdx int, isFmt, isRaw, ok bool) {
	n := len(src)
	if src[i] == '\'' || src[i] == '"' {
		return i, false, false, true
	}
	// Up to 2 prefix letters from {r, R, b, B, u, U, f, F}.
	for pLen := 1; pLen <= 2 && i+pLen < n; pLen++ {
		if src[i+pLen] == '\'' || src[i+pLen] == '"' {
			valid := true
			fmtFlag, rawFlag := false, false
			for k := 0; k < pLen; k++ {
				switch src[i+k] {
				case 'r', 'R':
					rawFlag = true
				case 'f', 'F':
					fmtFlag = true
				case 'b', 'B', 'u', 'U':
				default:
					valid = false
				}
			}
			if valid {
				return i + pLen, fmtFlag, rawFlag, true
			}
			return 0, false, false, false
		}
	}
	return 0, false, false, false
}

func isIdentStart(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_' || b >= 0x80 && unicode.IsLetter(rune(b))
}

func isIdentPart(b byte) bool {
	return isIdentStart(b) || (b >= '0' && b <= '9')
}

// collectAliases builds a file-local alias map from `import a.b as c` and
// `from a.b import x as y` statements so aliased calls resolve back to their
// canonical module.name.
func collectAliases(toks []pyTok) map[string]string {
	aliases := map[string]string{}
	n := len(toks)
	for i := 0; i < n; i++ {
		if toks[i].kind != tokIdent {
			continue
		}
		// Require start of statement (beginning, after newline, or after ';').
		if i > 0 && toks[i-1].kind != tokNewline && !(toks[i-1].kind == tokPunct && toks[i-1].text == ";") {
			continue
		}
		if toks[i].text == "import" {
			j := i + 1
			for j < n && toks[j].kind != tokNewline && !(toks[j].kind == tokPunct && toks[j].text == ";") {
				mod, next := readDotted(toks, j)
				if mod == "" {
					break
				}
				j = next
				if j+1 < n && toks[j].kind == tokIdent && toks[j].text == "as" && toks[j+1].kind == tokIdent {
					aliases[toks[j+1].text] = mod
					j += 2
				}
				if j < n && toks[j].kind == tokPunct && toks[j].text == "," {
					j++
					continue
				}
				break
			}
			continue
		}
		if toks[i].text == "from" {
			j := i + 1
			for j < n && toks[j].kind == tokPunct && toks[j].text == "." {
				j++
			}
			mod, next := readDotted(toks, j)
			j = next
			if mod == "" || j >= n || toks[j].kind != tokIdent || toks[j].text != "import" {
				continue
			}
			j++
			inParen := false
			if j < n && toks[j].kind == tokPunct && toks[j].text == "(" {
				inParen = true
				j++
			}
			for j < n {
				if inParen && toks[j].kind == tokPunct && toks[j].text == ")" {
					break
				}
				if !inParen && (toks[j].kind == tokNewline || (toks[j].kind == tokPunct && toks[j].text == ";")) {
					break
				}
				if toks[j].kind == tokNewline {
					j++
					continue
				}
				if toks[j].kind != tokIdent {
					j++
					continue
				}
				sym := toks[j].text
				j++
				local := sym
				if j+1 < n && toks[j].kind == tokIdent && toks[j].text == "as" && toks[j+1].kind == tokIdent {
					local = toks[j+1].text
					j += 2
				}
				aliases[local] = mod + "." + sym
				if j < n && toks[j].kind == tokPunct && toks[j].text == "," {
					j++
				}
			}
		}
	}
	return aliases
}

func readDotted(toks []pyTok, i int) (string, int) {
	if i >= len(toks) || toks[i].kind != tokIdent {
		return "", i
	}
	var b strings.Builder
	b.WriteString(toks[i].text)
	j := i + 1
	for j+1 < len(toks) && toks[j].kind == tokPunct && toks[j].text == "." && toks[j+1].kind == tokIdent {
		b.WriteByte('.')
		b.WriteString(toks[j+1].text)
		j += 2
	}
	return b.String(), j
}

var (
	execCalls = map[string]string{
		"subprocess.Popen":           "spawns an external process",
		"subprocess.run":             "spawns an external process",
		"subprocess.call":            "spawns an external process",
		"subprocess.check_call":      "spawns an external process",
		"subprocess.check_output":    "spawns an external process",
		"subprocess.getoutput":       "executes a shell command",
		"subprocess.getstatusoutput": "executes a shell command",
		"os.system":                  "executes a shell command",
		"os.popen":                   "executes a shell command",
		"os.execl":                   "replaces process via exec",
		"os.execle":                  "replaces process via exec",
		"os.execlp":                  "replaces process via exec",
		"os.execlpe":                 "replaces process via exec",
		"os.execv":                   "replaces process via exec",
		"os.execve":                  "replaces process via exec",
		"os.execvp":                  "replaces process via exec",
		"os.execvpe":                 "replaces process via exec",
		"os.spawnl":                  "spawns an external process",
		"os.spawnle":                 "spawns an external process",
		"os.spawnlp":                 "spawns an external process",
		"os.spawnv":                  "spawns an external process",
		"os.spawnve":                 "spawns an external process",
		"os.spawnvp":                 "spawns an external process",
		"pty.spawn":                  "spawns an interactive pty shell",
		"commands.getoutput":         "executes a shell command",
		"commands.getstatusoutput":   "executes a shell command",
		"builtins.eval":              "evaluates dynamic Python code",
		"builtins.exec":              "executes dynamic Python code",
		"builtins.compile":           "compiles dynamic Python code",
		"pickle.load":                "deserializes untrusted pickle bytes",
		"pickle.loads":               "deserializes untrusted pickle bytes",
		"_pickle.load":               "deserializes untrusted pickle bytes",
		"_pickle.loads":              "deserializes untrusted pickle bytes",
		"cPickle.load":               "deserializes untrusted pickle bytes",
		"cPickle.loads":              "deserializes untrusted pickle bytes",
		"dill.load":                  "deserializes untrusted pickle bytes",
		"dill.loads":                 "deserializes untrusted pickle bytes",
		"cloudpickle.load":           "deserializes untrusted pickle bytes",
		"cloudpickle.loads":          "deserializes untrusted pickle bytes",
		"marshal.load":               "deserializes Python bytecode",
		"marshal.loads":              "deserializes Python bytecode",
		"ctypes.CDLL":                "loads a native shared library via ctypes",
		"ctypes.WinDLL":              "loads a native shared library via ctypes",
		"ctypes.OleDLL":              "loads a native shared library via ctypes",
		"ctypes.PyDLL":               "loads a native shared library via ctypes",
		"ctypes.cdll.LoadLibrary":    "loads a native shared library via ctypes",
		"ctypes.windll.LoadLibrary":  "loads a native shared library via ctypes",
		"ctypes.CFUNCTYPE":           "constructs a native FFI function pointer",
		"cffi.FFI":                   "loads native C code via cffi",
		"runpy.run_path":             "executes a Python file via runpy",
		"runpy.run_module":           "executes a Python module via runpy",
		"runpy._run_code":            "executes Python code via runpy",
	}

	bareExecBuiltins = map[string]string{
		"eval":    "evaluates dynamic Python code",
		"exec":    "executes dynamic Python code",
		"compile": "compiles dynamic Python code",
	}

	networkCalls = map[string]string{
		"socket.socket":                "opens a raw network socket",
		"socket.create_connection":     "opens an outbound network connection",
		"urllib.request.urlopen":       "performs an HTTP/URL network request",
		"urllib.request.urlretrieve":   "downloads a remote URL to disk",
		"urllib.request.Request":       "constructs a network request",
		"requests.get":                 "performs an HTTP GET request",
		"requests.post":                "performs an HTTP POST request",
		"requests.put":                 "performs an HTTP PUT request",
		"requests.delete":              "performs an HTTP DELETE request",
		"requests.request":             "performs an HTTP request",
		"requests.Session":             "opens an HTTP client session",
		"httpx.get":                    "performs an HTTP GET request",
		"httpx.post":                   "performs an HTTP POST request",
		"httpx.request":                "performs an HTTP request",
		"httpx.Client":                 "opens an HTTP client session",
		"httpx.AsyncClient":            "opens an async HTTP client session",
		"http.client.HTTPConnection":   "opens a raw HTTP connection",
		"http.client.HTTPSConnection":  "opens a raw HTTPS connection",
		"ftplib.FTP":                   "opens an FTP connection",
		"smtplib.SMTP":                 "opens an SMTP mail connection",
		"paramiko.SSHClient":           "opens an SSH connection",
		"webbrowser.open":              "launches a browser/URI handler",
		"paho.mqtt.client.Client":      "opens an MQTT client connection (potential C2 channel)",
		"paho.mqtt.publish.single":     "publishes an MQTT message",
		"paho.mqtt.publish.multiple":   "publishes MQTT messages",
		"paho.mqtt.subscribe.simple":   "subscribes to an MQTT topic",
		"paho.mqtt.subscribe.callback": "subscribes to an MQTT topic",
	}

	exfilCalls = map[string]string{
		"huggingface_hub.upload_file":         "uploads a file to Hugging Face Hub (egress-bypass exfiltration vector)",
		"huggingface_hub.upload_folder":       "uploads a folder to Hugging Face Hub (egress-bypass exfiltration vector)",
		"huggingface_hub.create_commit":       "commits data to a Hugging Face Hub repository (egress-bypass exfiltration vector)",
		"huggingface_hub.HfApi.upload_file":   "uploads a file to Hugging Face Hub (egress-bypass exfiltration vector)",
		"huggingface_hub.HfApi.upload_folder": "uploads a folder to Hugging Face Hub (egress-bypass exfiltration vector)",
		"huggingface_hub.HfApi.create_commit": "commits data to a Hugging Face Hub repository (egress-bypass exfiltration vector)",
	}

	exfilMethods = map[string]string{
		"upload_file":   "uploads a file to Hugging Face Hub (egress-bypass exfiltration vector)",
		"upload_folder": "uploads a folder to Hugging Face Hub (egress-bypass exfiltration vector)",
		"create_commit": "commits data to a Hugging Face Hub repository (egress-bypass exfiltration vector)",
		"push_to_hub":   "pushes data to a Hugging Face Hub repository (egress-bypass exfiltration vector)",
	}

	sensitivePaths = []struct {
		needle string
		label  string
		detail string
	}{
		{"/var/run/secrets/kubernetes.io", "/var/run/secrets/kubernetes.io", "references Kubernetes service-account secret path"},
		{".ssh/authorized_keys", ".ssh/authorized_keys", "references SSH authorized_keys persistence path"},
		{".ssh/id_rsa", ".ssh/id_rsa", "references SSH private key path"},
		{".ssh/id_ed25519", ".ssh/id_ed25519", "references SSH private key path"},
		{".aws/credentials", ".aws/credentials", "references AWS credentials file path"},
		{".kube/config", ".kube/config", "references Kubernetes kubeconfig path"},
		{"/etc/shadow", "/etc/shadow", "references system shadow password file"},
		{".huggingface/token", ".huggingface/token", "references Hugging Face access token path"},
		{"huggingface/token", "huggingface/token", "references Hugging Face access token path"},
	}

	decoderCalls = map[string]bool{
		"base64.b64decode":         true,
		"base64.urlsafe_b64decode": true,
		"base64.b32decode":         true,
		"base64.b16decode":         true,
		"base64.b85decode":         true,
		"base64.a85decode":         true,
		"zlib.decompress":          true,
		"gzip.decompress":          true,
		"bz2.decompress":           true,
		"lzma.decompress":          true,
		"codecs.decode":            true,
		"bytes.fromhex":            true,
	}
)

// scanPythonRisk inspects one Python source file and returns deduplicated risk
// triage hits with 1-indexed line numbers.
func scanPythonRisk(rel string, src []byte) []pyRiskHit {
	toks := lexPython(src)
	aliases := collectAliases(toks)

	var hits []pyRiskHit
	seen := map[string]bool{}
	add := func(line int, pattern, call, detail string) {
		key := fmt.Sprintf("%d|%s|%s", line, pattern, call)
		if seen[key] {
			return
		}
		seen[key] = true
		hits = append(hits, pyRiskHit{file: rel, line: line, pattern: pattern, call: call, detail: detail})
	}

	n := len(toks)
	hasDecoder := false
	parenDepth := 0
	for i := 0; i < n; i++ {
		if toks[i].kind == tokPunct {
			switch toks[i].text {
			case "(", "[", "{":
				parenDepth++
			case ")", "]", "}":
				if parenDepth > 0 {
					parenDepth--
				}
			}
			continue
		}
		if toks[i].kind == tokString {
			if isExprString(toks, i, parenDepth) {
				norm := strings.ReplaceAll(strings.ToLower(toks[i].text), "\\", "/")
				for _, sp := range sensitivePaths {
					if strings.Contains(norm, sp.needle) {
						add(toks[i].line, patPyExfil, sp.label, sp.detail)
						break
					}
				}
			}
			continue
		}
		if toks[i].kind != tokIdent {
			continue
		}
		// Skip attribute tails (handled when scanning from the chain's root).
		if i > 0 && toks[i-1].kind == tokPunct && toks[i-1].text == "." {
			continue
		}
		// Skip def/class declarations and import lines.
		if i > 0 && toks[i-1].kind == tokIdent && (toks[i-1].text == "def" || toks[i-1].text == "class" || toks[i-1].text == "import" || toks[i-1].text == "from" || toks[i-1].text == "as") {
			continue
		}

		chain, end := readDotted(toks, i)
		line := toks[i].line
		canon := resolveAlias(chain, aliases)
		isCall := end < n && toks[end].kind == tokPunct && toks[end].text == "("

		// Check os.environ access (subscript or .get) even when not a direct call.
		if canon == "os.environ" || strings.HasPrefix(canon, "os.environ.") {
			add(line, patPyFSEnv, canon, "reads or modifies process environment variables")
			i = end - 1
			continue
		}
		if !isCall {
			i = end - 1
			continue
		}

		if decoderCalls[canon] {
			hasDecoder = true
		}

		// High-risk execution, FFI, or deserialization calls.
		if detail, ok := execCalls[canon]; ok {
			if callContainsDecoder(toks, end, aliases) {
				detail += " on decoded/obfuscated bytes"
			}
			add(line, patPyExec, canon, detail)
			i = end - 1
			continue
		}
		// Bare Python execution builtins (never attribute calls like re.compile or torch.compile).
		if !strings.Contains(chain, ".") {
			if detail, ok := bareExecBuiltins[chain]; ok {
				if callContainsDecoder(toks, end, aliases) {
					detail += " on decoded/obfuscated bytes"
				}
				add(line, patPyExec, chain, detail)
				i = end - 1
				continue
			}
		}

		// Dynamic imports with non-literal targets: __import__(var), importlib.import_module(var).
		if canon == "__import__" || canon == "builtins.__import__" || canon == "importlib.import_module" {
			if !firstArgIsStaticString(toks, end) {
				detail := "dynamically imports a module whose name is not a string literal"
				if callContainsDecoder(toks, end, aliases) {
					detail += " (decoded/obfuscated target)"
				}
				add(line, patPyExec, canon, detail)
			}
			i = end - 1
			continue
		}

		// Hugging Face Hub upload/commit exfiltration calls and instance methods.
		if detail, ok := exfilCalls[canon]; ok {
			add(line, patPyExfil, canon, detail)
			i = end - 1
			continue
		}
		if dot := strings.LastIndexByte(chain, '.'); dot >= 0 {
			if detail, ok := exfilMethods[chain[dot+1:]]; ok {
				add(line, patPyExfil, chain, detail)
				i = end - 1
				continue
			}
		}

		// Network primitives.
		if detail, ok := networkCalls[canon]; ok {
			add(line, patPyNetwork, canon, detail)
			i = end - 1
			continue
		}

		// Filesystem write / destructive removal / env reads.
		switch canon {
		case "os.getenv":
			add(line, patPyFSEnv, canon, "reads a process environment variable")
		case "shutil.rmtree":
			add(line, patPyFSEnv, canon, "recursively deletes a directory tree")
		case "open", "builtins.open", "io.open":
			if openCallWrites(toks, end) {
				add(line, patPyFSEnv, canon, "opens a file in write/append mode")
			}
		}
		i = end - 1
	}

	// If the file both decodes obfuscated bytes and invokes dynamic execution,
	// annotate the execution hit if not already annotated.
	if hasDecoder {
		for idx := range hits {
			if hits[idx].pattern == patPyExec && !strings.Contains(hits[idx].detail, "decoded/obfuscated") {
				if hits[idx].call == "eval" || hits[idx].call == "exec" || hits[idx].call == "compile" ||
					strings.HasPrefix(hits[idx].call, "builtins.") {
					hits[idx].detail += " (file also decodes base64/compressed/hex data)"
				}
			}
		}
	}
	return hits
}

func resolveAlias(chain string, aliases map[string]string) string {
	if mapped, ok := aliases[chain]; ok {
		return mapped
	}
	head, tail, hasDot := strings.Cut(chain, ".")
	if hasDot {
		if mapped, ok := aliases[head]; ok {
			return mapped + "." + tail
		}
	}
	return chain
}

// firstArgIsStaticString reports whether the call starting at toks[openParen]
// has a single non-f-string literal as its first argument.
func firstArgIsStaticString(toks []pyTok, openParen int) bool {
	j := openParen + 1
	for j < len(toks) && toks[j].kind == tokNewline {
		j++
	}
	if j >= len(toks) || toks[j].kind != tokString || toks[j].isFmt {
		return false
	}
	k := j + 1
	for k < len(toks) && toks[k].kind == tokNewline {
		k++
	}
	return k < len(toks) && toks[k].kind == tokPunct && (toks[k].text == ")" || toks[k].text == ",")
}

// callContainsDecoder reports whether the argument list starting at
// toks[openParen] calls a base64/zlib/codecs/hex decoder.
func callContainsDecoder(toks []pyTok, openParen int, aliases map[string]string) bool {
	depth := 0
	for j := openParen; j < len(toks) && j < openParen+256; j++ {
		if toks[j].kind == tokPunct {
			if toks[j].text == "(" {
				depth++
			} else if toks[j].text == ")" {
				depth--
				if depth <= 0 {
					return false
				}
			}
			continue
		}
		if toks[j].kind == tokIdent && (j == 0 || toks[j-1].kind != tokPunct || toks[j-1].text != ".") {
			chain, end := readDotted(toks, j)
			if end < len(toks) && toks[end].kind == tokPunct && toks[end].text == "(" {
				if decoderCalls[resolveAlias(chain, aliases)] {
					return true
				}
			}
		}
	}
	return false
}

// openCallWrites reports whether an open(...) call starting at toks[openParen]
// specifies a write, append, exclusive-create, or read-write mode string.
func openCallWrites(toks []pyTok, openParen int) bool {
	depth := 0
	argIdx := 0
	for j := openParen; j < len(toks) && j < openParen+128; j++ {
		if toks[j].kind == tokPunct {
			switch toks[j].text {
			case "(":
				depth++
			case ")":
				depth--
				if depth <= 0 {
					return false
				}
			case ",":
				if depth == 1 {
					argIdx++
				}
			}
			continue
		}
		if depth != 1 {
			continue
		}
		// Keyword argument mode="..."
		if toks[j].kind == tokIdent && toks[j].text == "mode" &&
			j+2 < len(toks) && toks[j+1].kind == tokPunct && toks[j+1].text == "=" &&
			toks[j+2].kind == tokString {
			return isWriteMode(toks[j+2].text)
		}
		// Second positional argument open(path, "w")
		if argIdx == 1 && toks[j].kind == tokString {
			return isWriteMode(toks[j].text)
		}
	}
	return false
}

func isWriteMode(mode string) bool {
	return strings.ContainsAny(mode, "wax+")
}

// isExprString reports whether string token toks[i] participates in an
// expression (e.g., assignment, call argument, container literal, operator)
// rather than standing alone as a module/class/function docstring.
func isExprString(toks []pyTok, i, parenDepth int) bool {
	if parenDepth > 0 {
		return true
	}
	prevStmtBoundary := i == 0 || toks[i-1].kind == tokNewline || (toks[i-1].kind == tokPunct && toks[i-1].text == ";")
	nextStmtBoundary := i+1 >= len(toks) || toks[i+1].kind == tokNewline || (toks[i+1].kind == tokPunct && toks[i+1].text == ";")
	return !(prevStmtBoundary && nextStmtBoundary)
}
