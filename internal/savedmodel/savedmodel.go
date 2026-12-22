// Package savedmodel reads TensorFlow SavedModel protobuf files
// (saved_model.pb) using the Go standard library only.
//
// It never executes graph operations. It walks the protobuf wire format with
// strict size, node, and depth bounds, extracting MetaGraphDefs, NodeDefs
// (op names, inputs, and string/tensor attributes), and FunctionDefLibrary
// nodes so the structure check can flag arbitrary code execution (PyFunc) and
// filesystem/network I/O operations.
package savedmodel

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// Parse bounds so a hostile protobuf cannot exhaust memory or CPU.
const (
	MaxFileBytes = 128 << 20 // 128 MiB
	maxNodes     = 200_000
	maxDepth     = 32
	maxStringLen = 1 << 20 // 1 MiB
)

// ErrNotSavedModel is returned when the bytes are not a TensorFlow SavedModel.
var ErrNotSavedModel = errors.New("savedmodel: not a TensorFlow SavedModel protobuf")

// Node is one tensorflow.NodeDef from a GraphDef or FunctionDef.
type Node struct {
	Name        string
	Op          string
	Inputs      []string
	Where       string // "meta_graph[0]" or "meta_graph[0]/func:<name>"
	StringAttrs map[string]string
	TensorStrs  []string // string_val entries from Const/Attr tensor values
}

// Model is the parsed summary of a TensorFlow SavedModel protobuf.
type Model struct {
	SchemaVersion int64
	MetaGraphs    int
	Functions     int
	Nodes         []Node
	Truncated     bool
}

// Sniff reports whether path looks like a TensorFlow SavedModel protobuf.
// It reads up to 64 KiB and verifies a valid top-level SavedModel wire shape
// (saved_model_schema_version == 1 and/or a valid MetaGraphDef field 2).
func Sniff(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Size() < 4 || fi.Size() > MaxFileBytes {
		return false
	}
	base := strings.ToLower(filepath.Base(path))
	if base != "saved_model.pb" && !strings.HasSuffix(base, ".pb") {
		return false
	}
	// Read enough to verify top-level SavedModel fields.
	buf := make([]byte, min(fi.Size(), 64<<10))
	n, err := io.ReadFull(f, buf)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return false
	}
	buf = buf[:n]
	return looksLikeSavedModel(buf, fi.Size())
}

// looksLikeSavedModel inspects the top-level protobuf tags of buf. A real
// SavedModel has only field 1 (varint saved_model_schema_version, typically 1)
// and field 2 (length-delimited MetaGraphDef).
func looksLikeSavedModel(buf []byte, totalSize int64) bool {
	if len(buf) < 4 {
		return false
	}
	pos := 0
	sawSchema := false
	sawMetaGraph := false
	for pos < len(buf) {
		tag, n := consumeVarint(buf[pos:])
		if n <= 0 {
			return false
		}
		pos += n
		field := tag >> 3
		wire := tag & 7
		switch {
		case field == 1 && wire == 0:
			v, m := consumeVarint(buf[pos:])
			if m <= 0 || v == 0 || v > 10 {
				return false
			}
			pos += m
			sawSchema = true
		case field == 2 && wire == 2:
			ln, m := consumeVarint(buf[pos:])
			if m <= 0 || ln == 0 || int64(pos+m)+int64(ln) > totalSize {
				return false
			}
			sawMetaGraph = true
			if pos+m+int(ln) > len(buf) {
				// Valid length-delimited MetaGraphDef extends past our 64 KiB sniff window.
				return sawSchema || ln >= 4
			}
			pos += m + int(ln)
		default:
			return false
		}
	}
	return sawMetaGraph && (sawSchema || len(buf) > 0)
}

// Read parses a TensorFlow SavedModel protobuf at path.
func Read(path string) (*Model, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, errors.New("savedmodel: not a regular file")
	}
	if fi.Size() > MaxFileBytes {
		return nil, fmt.Errorf("savedmodel: file is %d bytes, over the %d-byte limit", fi.Size(), MaxFileBytes)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(raw)
}

// Parse decodes raw SavedModel protobuf bytes.
func Parse(raw []byte) (*Model, error) {
	if len(raw) == 0 {
		return nil, ErrNotSavedModel
	}
	m := &Model{}
	pos := 0
	for pos < len(raw) {
		tag, n := consumeVarint(raw[pos:])
		if n <= 0 {
			return nil, fmt.Errorf("savedmodel: invalid protobuf tag at offset %d", pos)
		}
		pos += n
		field := tag >> 3
		wire := tag & 7
		switch {
		case field == 1 && wire == 0:
			v, k := consumeVarint(raw[pos:])
			if k <= 0 {
				return nil, fmt.Errorf("savedmodel: invalid schema_version at offset %d", pos)
			}
			m.SchemaVersion = int64(v)
			pos += k
		case field == 2 && wire == 2:
			body, next, err := consumeBytes(raw, pos)
			if err != nil {
				return nil, fmt.Errorf("savedmodel: meta_graph[%d]: %w", m.MetaGraphs, err)
			}
			pos = next
			where := fmt.Sprintf("meta_graph[%d]", m.MetaGraphs)
			m.MetaGraphs++
			if err := m.parseMetaGraph(body, where, 1); err != nil {
				return nil, err
			}
		default:
			next, err := skipField(raw, pos, wire)
			if err != nil {
				return nil, fmt.Errorf("savedmodel: field %d at offset %d: %w", field, pos, err)
			}
			pos = next
		}
	}
	if m.MetaGraphs == 0 {
		return nil, ErrNotSavedModel
	}
	return m, nil
}

func (m *Model) parseMetaGraph(b []byte, where string, depth int) error {
	if depth > maxDepth {
		return errors.New("savedmodel: protobuf nesting depth exceeds limit")
	}
	pos := 0
	for pos < len(b) {
		tag, n := consumeVarint(b[pos:])
		if n <= 0 {
			return fmt.Errorf("savedmodel: %s: invalid tag", where)
		}
		pos += n
		field := tag >> 3
		wire := tag & 7
		if field == 2 && wire == 2 { // graph_def
			body, next, err := consumeBytes(b, pos)
			if err != nil {
				return fmt.Errorf("savedmodel: %s graph_def: %w", where, err)
			}
			pos = next
			if err := m.parseGraphDef(body, where, depth+1); err != nil {
				return err
			}
			continue
		}
		next, err := skipField(b, pos, wire)
		if err != nil {
			return fmt.Errorf("savedmodel: %s field %d: %w", where, field, err)
		}
		pos = next
	}
	return nil
}

func (m *Model) parseGraphDef(b []byte, where string, depth int) error {
	if depth > maxDepth {
		return errors.New("savedmodel: protobuf nesting depth exceeds limit")
	}
	pos := 0
	for pos < len(b) {
		tag, n := consumeVarint(b[pos:])
		if n <= 0 {
			return fmt.Errorf("savedmodel: %s graph_def: invalid tag", where)
		}
		pos += n
		field := tag >> 3
		wire := tag & 7
		switch {
		case field == 1 && wire == 2: // repeated NodeDef node
			body, next, err := consumeBytes(b, pos)
			if err != nil {
				return fmt.Errorf("savedmodel: %s node: %w", where, err)
			}
			pos = next
			if len(m.Nodes) >= maxNodes {
				m.Truncated = true
				continue
			}
			nd, err := parseNodeDef(body, where)
			if err != nil {
				return err
			}
			m.Nodes = append(m.Nodes, nd)
		case field == 2 && wire == 2: // FunctionDefLibrary library
			body, next, err := consumeBytes(b, pos)
			if err != nil {
				return fmt.Errorf("savedmodel: %s library: %w", where, err)
			}
			pos = next
			if err := m.parseFuncLibrary(body, where, depth+1); err != nil {
				return err
			}
		default:
			next, err := skipField(b, pos, wire)
			if err != nil {
				return fmt.Errorf("savedmodel: %s graph_def field %d: %w", where, field, err)
			}
			pos = next
		}
	}
	return nil
}

func (m *Model) parseFuncLibrary(b []byte, where string, depth int) error {
	if depth > maxDepth {
		return errors.New("savedmodel: protobuf nesting depth exceeds limit")
	}
	pos := 0
	for pos < len(b) {
		tag, n := consumeVarint(b[pos:])
		if n <= 0 {
			return fmt.Errorf("savedmodel: %s library: invalid tag", where)
		}
		pos += n
		field := tag >> 3
		wire := tag & 7
		if field == 1 && wire == 2 { // repeated FunctionDef function
			body, next, err := consumeBytes(b, pos)
			if err != nil {
				return fmt.Errorf("savedmodel: %s function: %w", where, err)
			}
			pos = next
			m.Functions++
			if err := m.parseFuncDef(body, where, depth+1); err != nil {
				return err
			}
			continue
		}
		next, err := skipField(b, pos, wire)
		if err != nil {
			return fmt.Errorf("savedmodel: %s library field %d: %w", where, field, err)
		}
		pos = next
	}
	return nil
}

func (m *Model) parseFuncDef(b []byte, where string, depth int) error {
	if depth > maxDepth {
		return errors.New("savedmodel: protobuf nesting depth exceeds limit")
	}
	funcName := fmt.Sprintf("func#%d", m.Functions)
	// First pass: capture OpDef signature.name (field 1 -> field 1) if present.
	var nodeBodies [][]byte
	pos := 0
	for pos < len(b) {
		tag, n := consumeVarint(b[pos:])
		if n <= 0 {
			return fmt.Errorf("savedmodel: %s function: invalid tag", where)
		}
		pos += n
		field := tag >> 3
		wire := tag & 7
		switch {
		case field == 1 && wire == 2: // OpDef signature
			body, next, err := consumeBytes(b, pos)
			if err != nil {
				return err
			}
			pos = next
			if name := parseFirstStringField(body, 1); name != "" {
				funcName = name
			}
		case field == 3 && wire == 2: // repeated NodeDef node_def
			body, next, err := consumeBytes(b, pos)
			if err != nil {
				return err
			}
			pos = next
			nodeBodies = append(nodeBodies, body)
		default:
			next, err := skipField(b, pos, wire)
			if err != nil {
				return err
			}
			pos = next
		}
	}
	fwhere := where + "/func:" + funcName
	for _, nb := range nodeBodies {
		if len(m.Nodes) >= maxNodes {
			m.Truncated = true
			break
		}
		nd, err := parseNodeDef(nb, fwhere)
		if err != nil {
			return err
		}
		m.Nodes = append(m.Nodes, nd)
	}
	return nil
}

func parseNodeDef(b []byte, where string) (Node, error) {
	nd := Node{Where: where}
	pos := 0
	for pos < len(b) {
		tag, n := consumeVarint(b[pos:])
		if n <= 0 {
			return nd, fmt.Errorf("savedmodel: %s node: invalid tag", where)
		}
		pos += n
		field := tag >> 3
		wire := tag & 7
		switch {
		case field == 1 && wire == 2: // name
			body, next, err := consumeBytes(b, pos)
			if err != nil {
				return nd, err
			}
			pos = next
			if len(body) <= maxStringLen {
				nd.Name = string(body)
			}
		case field == 2 && wire == 2: // op
			body, next, err := consumeBytes(b, pos)
			if err != nil {
				return nd, err
			}
			pos = next
			if len(body) <= maxStringLen {
				nd.Op = string(body)
			}
		case field == 3 && wire == 2: // repeated string input
			body, next, err := consumeBytes(b, pos)
			if err != nil {
				return nd, err
			}
			pos = next
			if len(body) <= maxStringLen {
				nd.Inputs = append(nd.Inputs, string(body))
			}
		case field == 5 && wire == 2: // map<string, AttrValue> attr
			body, next, err := consumeBytes(b, pos)
			if err != nil {
				return nd, err
			}
			pos = next
			k, sval, tstrs := parseAttrEntry(body)
			if k != "" && sval != "" {
				if nd.StringAttrs == nil {
					nd.StringAttrs = map[string]string{}
				}
				nd.StringAttrs[k] = sval
			}
			if len(tstrs) > 0 {
				nd.TensorStrs = append(nd.TensorStrs, tstrs...)
			}
		default:
			next, err := skipField(b, pos, wire)
			if err != nil {
				return nd, err
			}
			pos = next
		}
	}
	return nd, nil
}

// parseAttrEntry decodes a map<string, AttrValue> entry (field 1: key,
// field 2: AttrValue). Inside AttrValue, field 2 is bytes s and field 8 is
// TensorProto tensor (whose field 8 is repeated bytes string_val).
func parseAttrEntry(b []byte) (key, sval string, tensorStrs []string) {
	pos := 0
	var valBody []byte
	for pos < len(b) {
		tag, n := consumeVarint(b[pos:])
		if n <= 0 {
			return "", "", nil
		}
		pos += n
		field := tag >> 3
		wire := tag & 7
		switch {
		case field == 1 && wire == 2:
			body, next, err := consumeBytes(b, pos)
			if err != nil {
				return "", "", nil
			}
			pos = next
			if len(body) <= 256 {
				key = string(body)
			}
		case field == 2 && wire == 2:
			body, next, err := consumeBytes(b, pos)
			if err != nil {
				return "", "", nil
			}
			pos = next
			valBody = body
		default:
			next, err := skipField(b, pos, wire)
			if err != nil {
				return "", "", nil
			}
			pos = next
		}
	}
	if len(valBody) == 0 {
		return key, "", nil
	}
	// Walk AttrValue.
	pos = 0
	for pos < len(valBody) {
		tag, n := consumeVarint(valBody[pos:])
		if n <= 0 {
			break
		}
		pos += n
		field := tag >> 3
		wire := tag & 7
		switch {
		case field == 2 && wire == 2: // bytes s
			body, next, err := consumeBytes(valBody, pos)
			if err != nil {
				return key, sval, tensorStrs
			}
			pos = next
			if len(body) <= maxStringLen {
				sval = string(body)
			}
		case field == 8 && wire == 2: // TensorProto tensor
			body, next, err := consumeBytes(valBody, pos)
			if err != nil {
				return key, sval, tensorStrs
			}
			pos = next
			tensorStrs = append(tensorStrs, parseTensorStringVals(body)...)
		default:
			next, err := skipField(valBody, pos, wire)
			if err != nil {
				return key, sval, tensorStrs
			}
			pos = next
		}
	}
	return key, sval, tensorStrs
}

// parseTensorStringVals extracts TensorProto.string_val (field 8, repeated bytes).
func parseTensorStringVals(b []byte) []string {
	var out []string
	pos := 0
	for pos < len(b) && len(out) < 32 {
		tag, n := consumeVarint(b[pos:])
		if n <= 0 {
			break
		}
		pos += n
		field := tag >> 3
		wire := tag & 7
		if field == 8 && wire == 2 {
			body, next, err := consumeBytes(b, pos)
			if err != nil {
				break
			}
			pos = next
			if len(body) <= 4096 {
				out = append(out, string(body))
			}
			continue
		}
		next, err := skipField(b, pos, wire)
		if err != nil {
			break
		}
		pos = next
	}
	return out
}

func parseFirstStringField(b []byte, wantField uint64) string {
	pos := 0
	for pos < len(b) {
		tag, n := consumeVarint(b[pos:])
		if n <= 0 {
			return ""
		}
		pos += n
		field := tag >> 3
		wire := tag & 7
		if field == wantField && wire == 2 {
			body, _, err := consumeBytes(b, pos)
			if err != nil || len(body) > 1024 {
				return ""
			}
			return string(body)
		}
		next, err := skipField(b, pos, wire)
		if err != nil {
			return ""
		}
		pos = next
	}
	return ""
}

func consumeVarint(b []byte) (uint64, int) {
	var x uint64
	for i := 0; i < len(b) && i < 10; i++ {
		c := b[i]
		x |= uint64(c&0x7f) << (7 * i)
		if c < 0x80 {
			return x, i + 1
		}
	}
	return 0, 0
}

func consumeBytes(b []byte, pos int) ([]byte, int, error) {
	ln, n := consumeVarint(b[pos:])
	if n <= 0 {
		return nil, 0, errors.New("truncated length varint")
	}
	pos += n
	if ln > uint64(len(b)-pos) {
		return nil, 0, fmt.Errorf("length %d exceeds remaining %d bytes", ln, len(b)-pos)
	}
	end := pos + int(ln)
	return b[pos:end], end, nil
}

func skipField(b []byte, pos int, wire uint64) (int, error) {
	switch wire {
	case 0: // varint
		_, n := consumeVarint(b[pos:])
		if n <= 0 {
			return 0, errors.New("truncated varint")
		}
		return pos + n, nil
	case 1: // 64-bit
		if pos+8 > len(b) {
			return 0, errors.New("truncated fixed64")
		}
		return pos + 8, nil
	case 2: // length-delimited
		_, next, err := consumeBytes(b, pos)
		return next, err
	case 5: // 32-bit
		if pos+4 > len(b) {
			return 0, errors.New("truncated fixed32")
		}
		return pos + 4, nil
	default:
		return 0, fmt.Errorf("unsupported wire type %d", wire)
	}
}
