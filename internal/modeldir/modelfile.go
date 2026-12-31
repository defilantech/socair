package modeldir

import (
	"fmt"
	"strings"
)

type modelfileSection struct {
	kind string // "template" or "system"
	text string
}

// isModelfile reports whether a file basename is a standalone Ollama Modelfile
// (Modelfile or *.Modelfile, case-insensitive).
func isModelfile(base string) bool {
	lb := strings.ToLower(base)
	return lb == "modelfile" || strings.HasSuffix(lb, ".modelfile")
}

// parseModelfile extracts TEMPLATE, SYSTEM, and MESSAGE prompt sections from a
// standalone Ollama Modelfile without executing anything. Comments (# ...) and
// triple-quoted ("""...""") or double-quoted ("...") arguments are handled
// according to Ollama's Modelfile syntax so directives appearing inside quoted
// LICENSE or SYSTEM blocks are not misparsed.
func parseModelfile(src string) ([]modelfileSection, error) {
	var out []modelfileSection
	i := 0
	n := len(src)

	skipHSpace := func() {
		for i < n && (src[i] == ' ' || src[i] == '\t') {
			i++
		}
	}
	skipLine := func() {
		for i < n && src[i] != '\n' {
			i++
		}
		if i < n && src[i] == '\n' {
			i++
		}
	}
	readWord := func() string {
		start := i
		for i < n && src[i] != ' ' && src[i] != '\t' && src[i] != '\r' && src[i] != '\n' {
			i++
		}
		return src[start:i]
	}
	readArg := func() (string, error) {
		skipHSpace()
		if i >= n || src[i] == '\n' || src[i] == '\r' {
			skipLine()
			return "", nil
		}
		// Triple-quoted multiline raw string """..."""
		if i+2 < n && src[i] == '"' && src[i+1] == '"' && src[i+2] == '"' {
			i += 3
			end := strings.Index(src[i:], `"""`)
			if end < 0 {
				return "", fmt.Errorf("unterminated triple-quoted string in Modelfile")
			}
			val := src[i : i+end]
			i += end + 3
			skipLine()
			return val, nil
		}
		// Double-quoted string "..."
		if src[i] == '"' {
			i++
			var b strings.Builder
			for i < n {
				c := src[i]
				if c == '\\' && i+1 < n {
					i++
					switch src[i] {
					case 'n':
						b.WriteByte('\n')
					case 'r':
						b.WriteByte('\r')
					case 't':
						b.WriteByte('\t')
					case '"':
						b.WriteByte('"')
					case '\\':
						b.WriteByte('\\')
					default:
						b.WriteByte('\\')
						b.WriteByte(src[i])
					}
					i++
					continue
				}
				if c == '"' {
					i++
					skipLine()
					return b.String(), nil
				}
				b.WriteByte(c)
				i++
			}
			return "", fmt.Errorf("unterminated quoted string in Modelfile")
		}
		// Unquoted rest of line.
		start := i
		for i < n && src[i] != '\n' && src[i] != '\r' {
			i++
		}
		val := strings.TrimSpace(src[start:i])
		skipLine()
		return val, nil
	}

	for i < n {
		skipHSpace()
		if i >= n {
			break
		}
		if src[i] == '\r' || src[i] == '\n' {
			skipLine()
			continue
		}
		if src[i] == '#' {
			skipLine()
			continue
		}
		cmd := strings.ToUpper(readWord())
		switch cmd {
		case "TEMPLATE":
			val, err := readArg()
			if err != nil {
				return nil, err
			}
			if strings.TrimSpace(val) != "" {
				out = append(out, modelfileSection{kind: "template", text: val})
			}
		case "SYSTEM":
			val, err := readArg()
			if err != nil {
				return nil, err
			}
			if strings.TrimSpace(val) != "" {
				out = append(out, modelfileSection{kind: "system", text: val})
			}
		case "MESSAGE":
			skipHSpace()
			_ = readWord() // role (system, user, assistant)
			val, err := readArg()
			if err != nil {
				return nil, err
			}
			if strings.TrimSpace(val) != "" {
				out = append(out, modelfileSection{kind: "system", text: val})
			}
		default:
			// Still parse quoted arguments for LICENSE / FROM / PARAMETER so a
			// multiline triple-quoted LICENSE block cannot fool directive parsing.
			if _, err := readArg(); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}
