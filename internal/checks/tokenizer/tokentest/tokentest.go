// Package tokentest writes tekken.json and SentencePiece ModelProto bytes
// for tests and the detection benchmark.
package tokentest

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"math"
)

// TekkenToken is one entry of tekken.json's vocab. TokenBytes is written
// base64-encoded; RawTokenBytes, when non-empty, is written as-is (for a
// malformed base64 fixture). TokenStr nil writes null.
type TekkenToken struct {
	Rank          int
	TokenBytes    []byte
	RawTokenBytes string
	TokenStr      *string
}

// TekkenSpecial is one entry of tekken.json's special_tokens.
type TekkenSpecial struct {
	Rank      int
	TokenStr  string
	IsControl bool
}

// TekkenConfig is tekken.json's config object. OmitPattern drops the
// required pattern key for a malformed-config fixture.
type TekkenConfig struct {
	Version                 string
	Pattern                 string
	OmitPattern             bool
	NumVocabTokens          int
	DefaultVocabSize        int
	DefaultNumSpecialTokens int
}

type tekkenTokenJSON struct {
	Rank       int     `json:"rank"`
	TokenBytes string  `json:"token_bytes"`
	TokenStr   *string `json:"token_str"`
}

type tekkenSpecialJSON struct {
	Rank      int    `json:"rank"`
	TokenStr  string `json:"token_str"`
	IsControl bool   `json:"is_control"`
}

// Tekken writes tekken.json bytes. A nil special omits the special_tokens
// key; a non-nil empty slice writes an empty list.
func Tekken(cfg TekkenConfig, vocab []TekkenToken, special []TekkenSpecial) []byte {
	vj := make([]tekkenTokenJSON, 0, len(vocab))
	for _, t := range vocab {
		raw := t.RawTokenBytes
		if raw == "" {
			raw = base64.StdEncoding.EncodeToString(t.TokenBytes)
		}
		vj = append(vj, tekkenTokenJSON{Rank: t.Rank, TokenBytes: raw, TokenStr: t.TokenStr})
	}
	cfgMap := map[string]any{
		"num_vocab_tokens":           cfg.NumVocabTokens,
		"default_vocab_size":         cfg.DefaultVocabSize,
		"default_num_special_tokens": cfg.DefaultNumSpecialTokens,
		"version":                    cfg.Version,
	}
	if !cfg.OmitPattern {
		p := cfg.Pattern
		if p == "" {
			p = "(?s).+"
		}
		cfgMap["pattern"] = p
	}
	doc := map[string]any{
		"config": cfgMap,
		"vocab":  vj,
	}
	if special != nil {
		sj := make([]tekkenSpecialJSON, 0, len(special))
		for _, s := range special {
			sj = append(sj, tekkenSpecialJSON{Rank: s.Rank, TokenStr: s.TokenStr, IsControl: s.IsControl})
		}
		doc["special_tokens"] = sj
	}
	b, err := json.Marshal(doc)
	if err != nil {
		panic(err)
	}
	return b
}

// SPPiece is one SentencePiece of a ModelProto. Type 0 omits the type field
// (proto2 default NORMAL).
type SPPiece struct {
	Piece string
	Score float32
	Type  int
}

// SPModel is the part of a sentencepiece ModelProto the tests write.
type SPModel struct {
	Pieces               []SPPiece
	ModelType            int // 0 omits model_type (default UNIGRAM); 1 UNIGRAM, 2 BPE, 3 WORD, 4 CHAR
	VocabSize            int
	ByteFallback         bool
	ControlSymbols       []string
	UserDefinedSymbols   []string
	UnkPiece             string
	BosPiece             string
	EosPiece             string
	PadPiece             string
	NormalizerName       string
	Charsmap             []byte
	NormalizationRuleTSV string
	DenormalizerCharsmap []byte
	HasNormalizer        bool
}

func spTag(field, wire int) []byte {
	return spVarint(uint64(field)<<3 | uint64(wire))
}

func spVarint(v uint64) []byte {
	var b []byte
	for v >= 0x80 {
		b = append(b, byte(v)|0x80)
		v >>= 7
	}
	return append(b, byte(v))
}

func spBytes(field int, data []byte) []byte {
	out := spTag(field, 2)
	out = append(out, spVarint(uint64(len(data)))...)
	return append(out, data...)
}

func spString(field int, s string) []byte { return spBytes(field, []byte(s)) }

func spBool(field int) []byte { return append(spTag(field, 0), 1) }

func spUint(field int, v uint64) []byte {
	return append(spTag(field, 0), spVarint(v)...)
}

func spFloat(field int, f float32) []byte {
	out := spTag(field, 5)
	var buf [4]byte
	binary.LittleEndian.PutUint32(buf[:], math.Float32bits(f))
	return append(out, buf[:]...)
}

// SentencePiece writes a sentencepiece ModelProto in the protobuf wire
// format.
func SentencePiece(m SPModel) []byte {
	var out []byte
	for _, p := range m.Pieces {
		var pb []byte
		if p.Piece != "" {
			pb = append(pb, spString(1, p.Piece)...)
		}
		pb = append(pb, spFloat(2, p.Score)...)
		if p.Type != 0 {
			pb = append(pb, spUint(3, uint64(p.Type))...)
		}
		out = append(out, spBytes(1, pb)...)
	}
	var ts []byte
	if m.ModelType != 0 {
		ts = append(ts, spUint(3, uint64(m.ModelType))...)
	}
	if m.VocabSize != 0 {
		ts = append(ts, spUint(4, uint64(m.VocabSize))...)
	}
	for _, s := range m.ControlSymbols {
		ts = append(ts, spString(30, s)...)
	}
	for _, s := range m.UserDefinedSymbols {
		ts = append(ts, spString(31, s)...)
	}
	if m.ByteFallback {
		ts = append(ts, spBool(35)...)
	}
	if m.UnkPiece != "" {
		ts = append(ts, spString(45, m.UnkPiece)...)
	}
	if m.BosPiece != "" {
		ts = append(ts, spString(46, m.BosPiece)...)
	}
	if m.EosPiece != "" {
		ts = append(ts, spString(47, m.EosPiece)...)
	}
	if m.PadPiece != "" {
		ts = append(ts, spString(48, m.PadPiece)...)
	}
	if len(ts) > 0 {
		out = append(out, spBytes(2, ts)...)
	}
	if m.HasNormalizer || m.NormalizerName != "" || m.Charsmap != nil || m.NormalizationRuleTSV != "" {
		var ns []byte
		if m.NormalizerName != "" {
			ns = append(ns, spString(1, m.NormalizerName)...)
		}
		if m.Charsmap != nil {
			ns = append(ns, spBytes(2, m.Charsmap)...)
		}
		if m.NormalizationRuleTSV != "" {
			ns = append(ns, spString(6, m.NormalizationRuleTSV)...)
		}
		out = append(out, spBytes(3, ns)...)
	}
	if m.DenormalizerCharsmap != nil {
		ds := spBytes(2, m.DenormalizerCharsmap)
		out = append(out, spBytes(5, ds)...)
	}
	return out
}
