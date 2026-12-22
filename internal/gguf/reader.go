// Package gguf reads GGUF artifacts into an ArtifactManifest.
//
// The reader never executes artifact bytes. It parses the container header and
// metadata only, and streams the file once to hash it. Malformed input yields a
// typed error, never a panic.
package gguf

import (
	"bufio"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

const magic = "GGUF"

// maxStringBytes caps a single metadata string so a malformed length cannot
// drive an unbounded allocation. maxKVs caps metadata key-value entries.
// minKVEntryBytes and minTensorEntryBytes are the smallest valid on-disk sizes
// of a KV pair (8-byte key length + 4-byte value type) and a tensor info
// (8-byte name length + 4-byte ndims + 4-byte type + 8-byte offset).
const (
	maxStringBytes      = 64 << 20
	maxKVs              = 1 << 20
	minKVEntryBytes     = 12
	minTensorEntryBytes = 24
)

// GGUF metadata value types.
const (
	typeUint8   = 0
	typeInt8    = 1
	typeUint16  = 2
	typeInt16   = 3
	typeUint32  = 4
	typeInt32   = 5
	typeFloat32 = 6
	typeBool    = 7
	typeString  = 8
	typeArray   = 9
	typeUint64  = 10
	typeInt64   = 11
	typeFloat64 = 12
)

// Quant records the declared and observed quantization of the artifact.
type Quant struct {
	Declared     string  `json:"declared,omitempty"`
	FileType     *uint32 `json:"file_type,omitempty"`
	QuantVersion *uint32 `json:"quantization_version,omitempty"`
}

// Manifest is the identity and metadata of one GGUF artifact.
type Manifest struct {
	Path                string `json:"path"`
	FileName            string `json:"file_name"`
	SizeBytes           int64  `json:"size_bytes"`
	SHA256              string `json:"sha256"`
	Format              string `json:"format"`
	Version             uint32 `json:"gguf_version"`
	TensorCount         uint64 `json:"tensor_count"`
	KVCount             uint64 `json:"kv_count"`
	Name                string `json:"name,omitempty"`
	Architecture        string `json:"architecture,omitempty"`
	SizeLabel           string `json:"size_label,omitempty"`
	HeadCount           uint32 `json:"head_count,omitempty"`
	HeadCountKV         uint32 `json:"head_count_kv,omitempty"`
	TokenizerModel      string `json:"tokenizer_model,omitempty"`
	ChatTemplatePresent bool   `json:"chat_template_present"`
	ChatTemplateBytes   int    `json:"chat_template_bytes"`
	ChatTemplateSHA256  string `json:"chat_template_sha256,omitempty"`

	// ChatTemplate is the raw template bytes, for the hero check. Not serialized
	// directly; the report carries only its hash.
	ChatTemplate string `json:"-"`

	// ChatTemplates holds every chat template by name: "default" for
	// tokenizer.chat_template and the suffix for a named template such as
	// tokenizer.chat_template.tool_use. A serving stack can select any of
	// them, so the hero check reads them all.
	ChatTemplates map[string]string `json:"-"`
	// ChatTemplateNonString names chat-template keys stored as something other
	// than a string, which cannot be inspected.
	ChatTemplateNonString []string `json:"chat_template_non_string,omitempty"`

	// DuplicateKeys lists metadata keys that appear more than once. llama.cpp
	// rejects such a file and readers disagree on which value wins, so the
	// first occurrence is kept and the repeat is evidence for the structure
	// check.
	DuplicateKeys []string `json:"duplicate_keys,omitempty"`

	// License is general.license, LicenseName general.license.name, and
	// LicenseLink general.license.link: what the file says its license is.
	License     string `json:"license,omitempty"`
	LicenseName string `json:"license_name,omitempty"`
	LicenseLink string `json:"license_link,omitempty"`
	// BaseModels are the general.base_model.N declarations, by N.
	BaseModels []BaseModel `json:"base_models,omitempty"`

	Quant Quant  `json:"quant"`
	Split *Split `json:"split,omitempty"`

	// Alignment is general.alignment, 32 when absent.
	Alignment uint64 `json:"alignment"`
	// DataOffset is where the tensor data section starts in the file.
	DataOffset int64 `json:"data_offset"`
	// Tensors is the tensor table. Not serialized: it can hold thousands.
	Tensors []TensorInfo `json:"-"`

	// Tokenizer is the vocabulary and special tokens.
	Tokenizer Tokenizer `json:"tokenizer"`
}

// defaultAlignment is GGUF's alignment when general.alignment is absent.
const defaultAlignment = 32

// BaseModel is one general.base_model.N declaration: the model this one was
// derived from, as the file states it.
type BaseModel struct {
	Name         string `json:"name,omitempty"`
	Organization string `json:"organization,omitempty"`
	RepoURL      string `json:"repo_url,omitempty"`
}

// maxBaseModels bounds the general.base_model.N declarations kept.
const maxBaseModels = 16

// baseModelKey maps general.base_model.<n>.<field> to n and the field, for
// the fields the report shows.
func baseModelKey(key string) (int, string, bool) {
	rest, ok := strings.CutPrefix(key, "general.base_model.")
	if !ok {
		return 0, "", false
	}
	num, field, ok := strings.Cut(rest, ".")
	if !ok || (field != "name" && field != "organization" && field != "repo_url") {
		return 0, "", false
	}
	n := 0
	for _, c := range num {
		if c < '0' || c > '9' || n >= maxBaseModels {
			return 0, "", false
		}
		n = n*10 + int(c-'0')
	}
	if num == "" || n >= maxBaseModels {
		return 0, "", false
	}
	return n, field, true
}

func (m *Manifest) setBaseModel(n int, field, v string) {
	for len(m.BaseModels) <= n {
		m.BaseModels = append(m.BaseModels, BaseModel{})
	}
	switch field {
	case "name":
		m.BaseModels[n].Name = v
	case "organization":
		m.BaseModels[n].Organization = v
	case "repo_url":
		m.BaseModels[n].RepoURL = v
	}
}

// countingReader counts the bytes read through it, to locate the data section.
type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	k, err := c.r.Read(p)
	c.n += int64(k)
	return k, err
}

// Split records that an artifact is one shard of a multi-part model. A shard
// read as if it were a whole model is a real hazard, so this is surfaced, not
// inferred.
type Split struct {
	No          uint32 `json:"no"`
	Count       uint32 `json:"count"`
	TensorCount uint32 `json:"tensors"`
}

// MultiPart reports whether this artifact is one shard of a split model.
func (m *Manifest) MultiPart() bool {
	return m.Split != nil && m.Split.Count > 1
}

// UnsupportedVersionError is a GGUF whose version this reader cannot parse.
type UnsupportedVersionError struct{ Version uint32 }

func (e *UnsupportedVersionError) Error() string {
	return fmt.Sprintf("gguf: version %d is not supported (llama.cpp reads versions 2 and 3)", e.Version)
}

// ErrNotGGUF is returned when the file does not start with the GGUF magic.
var ErrNotGGUF = errors.New("gguf: not a GGUF file")

// IsGGUF reports whether the file starts with the GGUF magic. It reads four
// bytes and parses nothing, so a malformed GGUF is still GGUF here and its
// parse error surfaces from the reader.
func IsGGUF(path string) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	var b [4]byte
	if _, err := io.ReadFull(f, b[:]); err != nil {
		return false, nil
	}
	return string(b[:]) == magic, nil
}

// wanted is the set of metadata keys we capture. The value type determines how
// each is decoded.
var wanted = map[string]struct{}{
	"general.name":                 {},
	"general.architecture":         {},
	"general.size_label":           {},
	"tokenizer.ggml.model":         {},
	"tokenizer.chat_template":      {},
	"general.file_type":            {},
	"general.quantization_version": {},
	"general.alignment":            {},
	"general.license":              {},
	"general.license.name":         {},
	"general.license.link":         {},
	"split.no":                     {},
	"split.count":                  {},
	"split.tensors.count":          {},
}

// ReadHeader parses the GGUF header and metadata at path without hashing the
// file. Use it when only structure and metadata matter.
func ReadHeader(path string) (*Manifest, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, err
	}

	m := &Manifest{
		Path:      path,
		FileName:  filepath.Base(path),
		SizeBytes: info.Size(),
		Format:    "GGUF",
		Quant:     Quant{Declared: QuantFromFileName(filepath.Base(path))},
	}

	cr := &countingReader{r: bufio.NewReaderSize(f, readBufSize)}
	if err := readHeader(cr, m); err != nil {
		return nil, err
	}
	if m.Alignment > 0 && m.Alignment&(m.Alignment-1) == 0 && m.Alignment <= maxAlignment {
		if aligned, ok := alignUpChecked(uint64(cr.n), m.Alignment); ok && aligned <= math.MaxInt64 {
			m.DataOffset = int64(aligned)
			return m, nil
		}
	}
	m.DataOffset = cr.n
	return m, nil
}

// ReadArtifact parses the GGUF header and metadata at path and returns its
// manifest, including a SHA256 of the exact file bytes.
func ReadArtifact(path string) (*Manifest, error) {
	m, err := ReadHeader(path)
	if err != nil {
		return nil, err
	}

	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return nil, err
	}
	m.SHA256 = hex.EncodeToString(h.Sum(nil))

	return m, nil
}

func readHeader(f io.Reader, m *Manifest) error {
	m.Alignment = defaultAlignment
	m.Tokenizer.Scores, m.Tokenizer.Merges = -1, -1
	var magicBuf [4]byte
	if _, err := io.ReadFull(f, magicBuf[:]); err != nil {
		return fmt.Errorf("gguf: reading magic: %w", err)
	}
	if string(magicBuf[:]) != magic {
		return ErrNotGGUF
	}

	version, err := readU32(f)
	if err != nil {
		return fmt.Errorf("gguf: reading version: %w", err)
	}
	m.Version = version
	// Version 1 stores 32-bit lengths, so reading it as version 3 misreads
	// every field after the header; an unknown version has no layout at all.
	// llama.cpp reads versions 2 and 3, and so does this reader.
	if version != 2 && version != 3 {
		return &UnsupportedVersionError{Version: version}
	}

	if m.TensorCount, err = readU64(f); err != nil {
		return fmt.Errorf("gguf: reading tensor count: %w", err)
	}
	if m.TensorCount > maxTensors {
		return fmt.Errorf("gguf: tensor count %d is over the %d limit", m.TensorCount, maxTensors)
	}
	if rem := remainingBytes(f, m.SizeBytes); rem >= 0 && m.TensorCount > uint64(rem)/minTensorEntryBytes {
		return fmt.Errorf("gguf: tensor count %d exceeds remaining %d bytes", m.TensorCount, rem)
	}
	if m.KVCount, err = readU64(f); err != nil {
		return fmt.Errorf("gguf: reading kv count: %w", err)
	}
	if m.KVCount > maxKVs {
		return fmt.Errorf("gguf: kv count %d is over the %d limit", m.KVCount, maxKVs)
	}
	if rem := remainingBytes(f, m.SizeBytes); rem >= 0 && m.KVCount > uint64(rem)/minKVEntryBytes {
		return fmt.Errorf("gguf: kv count %d exceeds remaining %d bytes", m.KVCount, rem)
	}

	seen := make(map[string]bool)
	for i := uint64(0); i < m.KVCount; i++ {
		key, err := readStringBounded(f, m.SizeBytes)
		if err != nil {
			return fmt.Errorf("gguf: reading key %d: %w", i, err)
		}
		vtype, err := readU32(f)
		if err != nil {
			return fmt.Errorf("gguf: reading type for %q: %w", key, err)
		}

		if vtype == typeArray && tokenizerArray(key) && !seen[key] {
			seen[key] = true
			if err := readTokenizerArray(f, key, m); err != nil {
				return fmt.Errorf("gguf: reading %q: %w", key, err)
			}
			continue
		}
		if name, ok := specialIDKey(key); ok && !seen[key] {
			v, err := scanValueBounded(f, vtype, true, m.SizeBytes)
			if err != nil {
				return fmt.Errorf("gguf: reading value for %q: %w", key, err)
			}
			seen[key] = true
			if id, ok := v.(uint64); ok {
				if m.Tokenizer.SpecialIDs == nil {
					m.Tokenizer.SpecialIDs = map[string]uint64{}
				}
				m.Tokenizer.SpecialIDs[name] = id
			}
			continue
		}
		_, isWanted := wanted[key]
		tmplName, isTmpl := templateName(key)
		if isTmpl {
			isWanted = vtype == typeString
		}
		baseN, baseField, isBase := baseModelKey(key)
		if isBase {
			isWanted = vtype == typeString
		}
		isHeadCount := strings.HasSuffix(key, ".attention.head_count")
		isHeadCountKV := strings.HasSuffix(key, ".attention.head_count_kv")
		if isHeadCount || isHeadCountKV {
			isWanted = true
		}
		val, err := scanValueBounded(f, vtype, isWanted, m.SizeBytes)
		if err != nil {
			return fmt.Errorf("gguf: reading value for %q: %w", key, err)
		}
		if seen[key] {
			m.DuplicateKeys = append(m.DuplicateKeys, key)
			continue
		}
		seen[key] = true
		if isTmpl {
			if vtype != typeString {
				m.ChatTemplateNonString = append(m.ChatTemplateNonString, tmplName)
				continue
			}
			if m.ChatTemplates == nil {
				m.ChatTemplates = map[string]string{}
			}
			m.ChatTemplates[tmplName] = asString(val)
		}
		if !isWanted {
			continue
		}
		if isBase {
			m.setBaseModel(baseN, baseField, asString(val))
			continue
		}
		if isHeadCount {
			if v, ok := asUint(val); ok && m.HeadCount == 0 {
				m.HeadCount = v
			}
			continue
		}
		if isHeadCountKV {
			if v, ok := asUint(val); ok && m.HeadCountKV == 0 {
				m.HeadCountKV = v
			}
			continue
		}
		applyWanted(m, key, val)
	}
	return readTensorInfos(f, m)
}

func applyWanted(m *Manifest, key string, val any) {
	switch key {
	case "general.name":
		m.Name = asString(val)
	case "general.architecture":
		m.Architecture = asString(val)
	case "general.size_label":
		m.SizeLabel = asString(val)
	case "general.license":
		m.License = asString(val)
	case "general.license.name":
		m.LicenseName = asString(val)
	case "general.license.link":
		m.LicenseLink = asString(val)
	case "tokenizer.ggml.model":
		m.TokenizerModel = asString(val)
	case "tokenizer.chat_template":
		s := asString(val)
		m.ChatTemplate = s
		m.ChatTemplatePresent = s != ""
		m.ChatTemplateBytes = len(s)
		sum := sha256.Sum256([]byte(s))
		m.ChatTemplateSHA256 = hex.EncodeToString(sum[:])
	case "general.file_type":
		if v, ok := asUint(val); ok {
			m.Quant.FileType = &v
		}
	case "general.alignment":
		if v, ok := val.(uint64); ok {
			m.Alignment = v
		}
	case "general.quantization_version":
		if v, ok := asUint(val); ok {
			m.Quant.QuantVersion = &v
		}
	case "split.no":
		if v, ok := asUint(val); ok {
			m.ensureSplit().No = v
		}
	case "split.count":
		if v, ok := asUint(val); ok {
			m.ensureSplit().Count = v
		}
	case "split.tensors.count":
		if v, ok := asUint(val); ok {
			m.ensureSplit().TensorCount = v
		}
	}
}

// templateName maps a chat-template metadata key to its template name.
func templateName(key string) (string, bool) {
	const base = "tokenizer.chat_template"
	if key == base {
		return "default", true
	}
	if n, ok := strings.CutPrefix(key, base+"."); ok && n != "" {
		return n, true
	}
	return "", false
}

func (m *Manifest) ensureSplit() *Split {
	if m.Split == nil {
		m.Split = &Split{}
	}
	return m.Split
}

func asString(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

// remainingBytes returns how many bytes remain in the file when reading
// through a countingReader with a known file size, or -1 when unbounded.
func remainingBytes(f io.Reader, sizeBytes int64) int64 {
	if sizeBytes <= 0 {
		return -1
	}
	cr, ok := f.(*countingReader)
	if !ok {
		return -1
	}
	if cr.n >= sizeBytes {
		return 0
	}
	return sizeBytes - cr.n
}

// scanValue reads a metadata value of type t. When capture is true it returns
// the decoded string or uint32 value; otherwise it returns nil after skipping.
func scanValue(f io.Reader, t uint32, capture bool) (any, error) {
	return scanValueBounded(f, t, capture, 0)
}

func scanValueBounded(f io.Reader, t uint32, capture bool, sizeBytes int64) (any, error) {
	switch t {
	case typeString:
		s, err := readStringBounded(f, sizeBytes)
		if err != nil {
			return nil, err
		}
		if capture {
			return s, nil
		}
		return nil, nil
	case typeUint8, typeInt8, typeBool:
		return readInt(f, 1, capture)
	case typeUint16, typeInt16:
		return readInt(f, 2, capture)
	case typeUint32, typeInt32, typeFloat32:
		return readInt(f, 4, capture)
	case typeUint64, typeInt64, typeFloat64:
		return readInt(f, 8, capture)
	case typeArray:
		return nil, skipArrayBounded(f, sizeBytes)
	default:
		return nil, fmt.Errorf("unknown metadata value type %d", t)
	}
}

// readInt reads an n-byte little-endian integer. Real GGUF metadata stores the
// same field as different widths across writers (split.count is uint16 in
// some files), so all integer widths are decoded, not just uint32.
func readInt(f io.Reader, n int, capture bool) (any, error) {
	buf := make([]byte, n)
	if _, err := io.ReadFull(f, buf); err != nil {
		return nil, err
	}
	if !capture {
		return nil, nil
	}
	var v uint64
	for i := n - 1; i >= 0; i-- {
		v = v<<8 | uint64(buf[i])
	}
	return v, nil
}

// asUint converts a decoded integer to uint32, rejecting values that would
// truncate.
func asUint(v any) (uint32, bool) {
	u, ok := v.(uint64)
	if !ok {
		return 0, false
	}
	if u > math.MaxUint32 {
		return 0, false
	}
	return uint32(u), true
}

func skipArray(f io.Reader) error {
	return skipArrayBounded(f, 0)
}

func skipArrayBounded(f io.Reader, sizeBytes int64) error {
	elemType, err := readU32(f)
	if err != nil {
		return err
	}
	// llama.cpp forbids nested arrays. Rejecting them here also bounds the
	// recursion: without this, nested headers recurse once per level and a
	// hostile file overflows the stack, a fatal error recover cannot catch.
	if elemType == typeArray {
		return errors.New("gguf: nested array in metadata is not valid GGUF")
	}
	count, err := readU64(f)
	if err != nil {
		return err
	}
	rem := remainingBytes(f, sizeBytes)
	// Fixed-width elements are skipped in one bounded copy, not one read per
	// element: a hostile header can declare billions of them. A count past the
	// end of the file runs out of bytes and errors.
	if w := fixedWidth(elemType); w > 0 {
		if count > uint64(math.MaxInt64)/uint64(w) {
			return fmt.Errorf("array of %d elements of width %d overflows", count, w)
		}
		if rem >= 0 && count > uint64(rem)/uint64(w) {
			return fmt.Errorf("array of %d elements of width %d exceeds remaining %d bytes", count, w, rem)
		}
		return skipN(f, int64(count)*int64(w))
	}
	if elemType == typeString && rem >= 0 && count > uint64(rem)/8 {
		return fmt.Errorf("string array of %d elements exceeds remaining %d bytes", count, rem)
	}
	for i := uint64(0); i < count; i++ {
		if _, err := scanValueBounded(f, elemType, false, sizeBytes); err != nil {
			return err
		}
	}
	return nil
}

// readBufSize is the read buffer for header parsing. Metadata is many small
// fields, so unbuffered reads cost a syscall each.
const readBufSize = 1 << 20

// fixedWidth is the byte width of a fixed-size metadata type, or 0 for strings,
// arrays, and unknown types.
func fixedWidth(t uint32) int {
	switch t {
	case typeUint8, typeInt8, typeBool:
		return 1
	case typeUint16, typeInt16:
		return 2
	case typeUint32, typeInt32, typeFloat32:
		return 4
	case typeUint64, typeInt64, typeFloat64:
		return 8
	}
	return 0
}

func skipN(f io.Reader, n int64) error {
	_, err := io.CopyN(io.Discard, f, n)
	return err
}

func readU32(f io.Reader) (uint32, error) {
	var b [4]byte
	if _, err := io.ReadFull(f, b[:]); err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint32(b[:]), nil
}

func readU64(f io.Reader) (uint64, error) {
	var b [8]byte
	if _, err := io.ReadFull(f, b[:]); err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint64(b[:]), nil
}

func readString(f io.Reader) (string, error) {
	return readStringBounded(f, 0)
}

func readStringBounded(f io.Reader, sizeBytes int64) (string, error) {
	n, err := readU64(f)
	if err != nil {
		return "", err
	}
	if n > maxStringBytes {
		return "", fmt.Errorf("string length %d exceeds cap %d", n, maxStringBytes)
	}
	if rem := remainingBytes(f, sizeBytes); rem >= 0 && n > uint64(rem) {
		return "", fmt.Errorf("string length %d exceeds remaining %d bytes", n, rem)
	}
	// Read what is actually there rather than allocating the declared length
	// up front: a truncated header declaring a 64 MiB string must not cost
	// 64 MiB.
	var b strings.Builder
	if _, err := io.CopyN(&b, f, int64(n)); err != nil {
		if errors.Is(err, io.EOF) {
			return "", io.ErrUnexpectedEOF
		}
		return "", err
	}
	return b.String(), nil
}

// quantField matches a GGML quantization tag: a plain type (Q4_0, Q5_K_M), an
// IQ type (IQ3_S, IQ4_XS), or a float type. Deliberately strict, so a model
// name that merely starts with Q (for example a "qwen2" vocab file) is not
// mistaken for a quantization.
var quantField = regexp.MustCompile(`^(IQ[0-9][A-Z0-9_]*|Q[0-9][A-Z0-9_]*|TQ[12]_0|MXFP4(_MOE)?|BF16|F16|F32)$`)

// QuantFromFileName extracts a quantization label such as Q5_K_M or IQ3_S from
// an artifact file name, for the declared-vs-observed comparison. Prefix tags
// like UD- and shard parts are ignored because the label is a standalone field.
func QuantFromFileName(name string) string {
	base := strings.TrimSuffix(name, filepath.Ext(name))
	fields := strings.FieldsFunc(base, func(r rune) bool {
		return r == '-' || r == '.'
	})
	for _, f := range fields {
		up := strings.ToUpper(f)
		if quantField.MatchString(up) {
			return up
		}
	}
	return ""
}

// SHA256Hex is the hex SHA-256 of b.
func SHA256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
