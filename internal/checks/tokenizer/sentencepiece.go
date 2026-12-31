package tokenizer

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/defilantech/socair/internal/checks"
	"github.com/defilantech/socair/internal/modeldir"
)

// maxSentencePieceModel bounds a tokenizer.model read, as tokenizer.json is
// bounded.
const maxSentencePieceModel = maxTokenizerJSON

const maxSPPieces = 1 << 22

// Piece types from sentencepiece_model.proto.
const (
	spTypeNormal      = 1
	spTypeUnknown     = 2
	spTypeControl     = 3
	spTypeUserDefined = 4
	spTypeUnused      = 5
	spTypeByte        = 6
)

// TrainerSpec model types from sentencepiece_model.proto.
const (
	spModelTypeUnigram = 1
	spModelTypeBPE     = 2
	spModelTypeWord    = 3
	spModelTypeChar    = 4
)

type spPiece struct {
	Piece   string
	Score   float32
	Type    int
	HasType bool
}

type spTrainerSpec struct {
	ModelType          int
	HasModelType       bool
	VocabSize          int64
	ByteFallback       bool
	ControlSymbols     []string
	UserDefinedSymbols []string
	UnkPiece           string
	BosPiece           string
	EosPiece           string
	PadPiece           string
}

type spNormalizerSpec struct {
	Name                 string
	PrecompiledCharsmap  []byte
	NormalizationRuleTSV string
}

type spModel struct {
	Pieces       []spPiece
	Trainer      *spTrainerSpec
	Normalizer   *spNormalizerSpec
	Denormalizer *spNormalizerSpec
	Unread       []string
}

type spFieldSpec struct {
	wire     int
	repeated bool
}

var spModelSpecs = map[int]spFieldSpec{
	1: {wire: 2, repeated: true}, // pieces
	2: {wire: 2},                 // trainer_spec
	3: {wire: 2},                 // normalizer_spec
	5: {wire: 2},                 // denormalizer_spec
}

var spPieceSpecs = map[int]spFieldSpec{
	1: {wire: 2}, // piece
	2: {wire: 5}, // score
	3: {wire: 0}, // type
}

var spTrainerSpecs = map[int]spFieldSpec{
	1:  {wire: 2, repeated: true}, // input
	2:  {wire: 2},                 // model_prefix
	3:  {wire: 0},                 // model_type
	4:  {wire: 0},                 // vocab_size
	5:  {wire: 2, repeated: true}, // accept_language
	6:  {wire: 0},                 // self_test_sample_size
	7:  {wire: 2},                 // input_format
	10: {wire: 5},                 // character_coverage
	11: {wire: 0},                 // input_sentence_size
	12: {wire: 0},                 // mining_sentence_size
	13: {wire: 0},                 // training_sentence_size
	14: {wire: 0},                 // seed_sentencepiece_size
	15: {wire: 5},                 // shrinking_factor
	16: {wire: 0},                 // num_threads
	17: {wire: 0},                 // num_sub_iterations
	18: {wire: 0},                 // max_sentence_length
	19: {wire: 0},                 // shuffle_input_sentence
	20: {wire: 0},                 // max_sentencepiece_length
	21: {wire: 0},                 // split_by_unicode_script
	22: {wire: 0},                 // split_by_whitespace
	23: {wire: 0},                 // split_by_number
	24: {wire: 0},                 // treat_whitespace_as_suffix
	25: {wire: 0},                 // split_digits
	26: {wire: 0},                 // allow_whitespace_only_pieces
	30: {wire: 2, repeated: true}, // control_symbols
	31: {wire: 2, repeated: true}, // user_defined_symbols
	32: {wire: 0},                 // vocabulary_output_piece_score
	33: {wire: 0},                 // hard_vocab_limit
	34: {wire: 0},                 // use_all_vocab
	35: {wire: 0},                 // byte_fallback
	36: {wire: 2},                 // required_chars
	40: {wire: 0},                 // unk_id
	41: {wire: 0},                 // bos_id
	42: {wire: 0},                 // eos_id
	43: {wire: 0},                 // pad_id
	44: {wire: 2},                 // unk_surface
	45: {wire: 2},                 // unk_piece
	46: {wire: 2},                 // bos_piece
	47: {wire: 2},                 // eos_piece
	48: {wire: 2},                 // pad_piece
	49: {wire: 0},                 // train_extremely_large_corpus
	50: {wire: 0},                 // enable_differential_privacy
	51: {wire: 5},                 // differential_privacy_noise_level
	52: {wire: 0},                 // differential_privacy_clipping_threshold
	53: {wire: 2},                 // pretokenization_delimiter
	54: {wire: 2},                 // seed_sentencepieces_file
	55: {wire: 0},                 // auto_character_coverage
}

var spNormalizerSpecs = map[int]spFieldSpec{
	1: {wire: 2}, // name
	2: {wire: 2}, // precompiled_charsmap
	3: {wire: 0}, // add_dummy_prefix
	4: {wire: 0}, // remove_extra_whitespaces
	5: {wire: 0}, // escape_whitespaces
	6: {wire: 2}, // normalization_rule_tsv
}

type spReader struct {
	b   []byte
	pos int
}

func (r *spReader) varint() (uint64, error) {
	var v uint64
	for i := 0; i < 10; i++ {
		if r.pos >= len(r.b) {
			return 0, errors.New("truncated varint")
		}
		c := r.b[r.pos]
		r.pos++
		if i == 9 && c > 1 {
			return 0, errors.New("overlong varint")
		}
		v |= uint64(c&0x7f) << (7 * uint(i))
		if c < 0x80 {
			return v, nil
		}
	}
	return 0, errors.New("overlong varint")
}

func (r *spReader) tag() (int, int, error) {
	t, err := r.varint()
	if err != nil {
		return 0, 0, err
	}
	field := int(t >> 3)
	wire := int(t & 7)
	if field <= 0 {
		return 0, 0, errors.New("invalid field number 0")
	}
	switch wire {
	case 0, 1, 2, 5:
	case 3, 4:
		return 0, 0, fmt.Errorf("group wire type %d", wire)
	default:
		return 0, 0, fmt.Errorf("invalid wire type %d", wire)
	}
	return field, wire, nil
}

func (r *spReader) bytes() ([]byte, error) {
	n, err := r.varint()
	if err != nil {
		return nil, err
	}
	if n > uint64(len(r.b)-r.pos) {
		return nil, errors.New("length past message")
	}
	b := r.b[r.pos : r.pos+int(n)]
	r.pos += int(n)
	return b, nil
}

func (r *spReader) skipValue(wire int) error {
	switch wire {
	case 0:
		_, err := r.varint()
		return err
	case 1:
		if len(r.b)-r.pos < 8 {
			return errors.New("truncated fixed64")
		}
		r.pos += 8
		return nil
	case 2:
		_, err := r.bytes()
		return err
	case 5:
		if len(r.b)-r.pos < 4 {
			return errors.New("truncated fixed32")
		}
		r.pos += 4
		return nil
	}
	return fmt.Errorf("invalid wire type %d", wire)
}

func addSPUnread(unread *[]string, msg string) {
	if len(*unread) < 16 {
		*unread = append(*unread, msg)
	}
}

func scanSPMessage(b []byte, msg string, specs map[int]spFieldSpec, unread *[]string, fn func(field, wire int, r *spReader) error) error {
	r := &spReader{b: b}
	seen := map[int]bool{}
	for r.pos < len(r.b) {
		field, wire, err := r.tag()
		if err != nil {
			return fmt.Errorf("%s: %w", msg, err)
		}
		spec, known := specs[field]
		if !known {
			addSPUnread(unread, fmt.Sprintf("%s field %d", msg, field))
			if err := r.skipValue(wire); err != nil {
				return fmt.Errorf("%s: %w", msg, err)
			}
			continue
		}
		if spec.wire != wire {
			addSPUnread(unread, fmt.Sprintf("%s field %d wire type %d", msg, field, wire))
			if err := r.skipValue(wire); err != nil {
				return fmt.Errorf("%s: %w", msg, err)
			}
			continue
		}
		if !spec.repeated {
			if seen[field] {
				addSPUnread(unread, fmt.Sprintf("%s field %d repeated", msg, field))
			}
			seen[field] = true
		}
		if err := fn(field, wire, r); err != nil {
			return fmt.Errorf("%s: %w", msg, err)
		}
	}
	return nil
}

func readSPPiece(b []byte, unread *[]string) (spPiece, error) {
	var p spPiece
	err := scanSPMessage(b, "SentencePiece", spPieceSpecs, unread, func(field, wire int, r *spReader) error {
		switch field {
		case 1:
			v, err := r.bytes()
			if err != nil {
				return err
			}
			p.Piece = string(v)
		case 2:
			if len(r.b)-r.pos < 4 {
				return errors.New("truncated fixed32")
			}
			p.Score = math.Float32frombits(binary.LittleEndian.Uint32(r.b[r.pos : r.pos+4]))
			r.pos += 4
		case 3:
			v, err := r.varint()
			if err != nil {
				return err
			}
			ty := int(v)
			if ty < spTypeNormal || ty > spTypeByte {
				addSPUnread(unread, fmt.Sprintf("SentencePiece.type = %d", ty))
			} else {
				p.Type = ty
				p.HasType = true
			}
		}
		return nil
	})
	return p, err
}

func readSPNormalizer(b []byte, unread *[]string) (*spNormalizerSpec, error) {
	spec := &spNormalizerSpec{}
	err := scanSPMessage(b, "NormalizerSpec", spNormalizerSpecs, unread, func(field, wire int, r *spReader) error {
		switch field {
		case 1:
			v, err := r.bytes()
			if err != nil {
				return err
			}
			spec.Name = string(v)
		case 2:
			v, err := r.bytes()
			if err != nil {
				return err
			}
			spec.PrecompiledCharsmap = append([]byte(nil), v...)
		case 6:
			v, err := r.bytes()
			if err != nil {
				return err
			}
			spec.NormalizationRuleTSV = string(v)
		default:
			return r.skipValue(wire)
		}
		return nil
	})
	return spec, err
}

func readSPTrainer(b []byte, unread *[]string) (*spTrainerSpec, error) {
	spec := &spTrainerSpec{}
	err := scanSPMessage(b, "TrainerSpec", spTrainerSpecs, unread, func(field, wire int, r *spReader) error {
		switch field {
		case 3:
			v, err := r.varint()
			if err != nil {
				return err
			}
			mt := int(v)
			if mt < spModelTypeUnigram || mt > spModelTypeChar {
				addSPUnread(unread, fmt.Sprintf("TrainerSpec.model_type = %d", mt))
			} else {
				spec.ModelType = mt
				spec.HasModelType = true
			}
		case 4:
			v, err := r.varint()
			if err != nil {
				return err
			}
			spec.VocabSize = int64(v)
		case 30:
			v, err := r.bytes()
			if err != nil {
				return err
			}
			spec.ControlSymbols = append(spec.ControlSymbols, string(v))
		case 31:
			v, err := r.bytes()
			if err != nil {
				return err
			}
			spec.UserDefinedSymbols = append(spec.UserDefinedSymbols, string(v))
		case 35:
			v, err := r.varint()
			if err != nil {
				return err
			}
			spec.ByteFallback = v != 0
		case 45:
			v, err := r.bytes()
			if err != nil {
				return err
			}
			spec.UnkPiece = string(v)
		case 46:
			v, err := r.bytes()
			if err != nil {
				return err
			}
			spec.BosPiece = string(v)
		case 47:
			v, err := r.bytes()
			if err != nil {
				return err
			}
			spec.EosPiece = string(v)
		case 48:
			v, err := r.bytes()
			if err != nil {
				return err
			}
			spec.PadPiece = string(v)
		default:
			return r.skipValue(wire)
		}
		return nil
	})
	return spec, err
}

// readSentencePieceModel parses a sentencepiece ModelProto from the protobuf
// wire format. Malformed bytes are an error. A field it does not model, in
// another wire type than its own, an enum value outside its enum, or a
// singular field repeated is recorded in Unread.
func readSentencePieceModel(raw []byte) (spModel, error) {
	var m spModel
	err := scanSPMessage(raw, "ModelProto", spModelSpecs, &m.Unread, func(field, wire int, r *spReader) error {
		switch field {
		case 1:
			v, err := r.bytes()
			if err != nil {
				return err
			}
			if len(m.Pieces) >= maxSPPieces {
				return fmt.Errorf("over %d pieces", maxSPPieces)
			}
			p, err := readSPPiece(v, &m.Unread)
			if err != nil {
				return err
			}
			m.Pieces = append(m.Pieces, p)
		case 2:
			v, err := r.bytes()
			if err != nil {
				return err
			}
			ts, err := readSPTrainer(v, &m.Unread)
			if err != nil {
				return err
			}
			m.Trainer = ts
		case 3:
			v, err := r.bytes()
			if err != nil {
				return err
			}
			ns, err := readSPNormalizer(v, &m.Unread)
			if err != nil {
				return err
			}
			m.Normalizer = ns
		case 5:
			v, err := r.bytes()
			if err != nil {
				return err
			}
			ds, err := readSPNormalizer(v, &m.Unread)
			if err != nil {
				return err
			}
			m.Denormalizer = ds
		}
		return nil
	})
	if err != nil {
		return spModel{}, err
	}
	return m, nil
}

// spBytePiece reads a sentencepiece BYTE piece name (<0x00>..<0xFF>, as
// PieceToByte parses it).
func spBytePiece(s string) (byte, bool) {
	if len(s) != 6 || s[0] != '<' || s[1] != '0' || s[2] != 'x' || s[5] != '>' {
		return 0, false
	}
	hi, ok1 := spHexVal(s[3])
	lo, ok2 := spHexVal(s[4])
	if !ok1 || !ok2 {
		return 0, false
	}
	return hi<<4 | lo, true
}

func spHexVal(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

func spModelTypeName(mt int) string {
	switch mt {
	case spModelTypeUnigram:
		return "UNIGRAM"
	case spModelTypeBPE:
		return "BPE"
	case spModelTypeWord:
		return "WORD"
	case spModelTypeChar:
		return "CHAR"
	}
	return "unknown"
}

// inspectSentencePiece reads a SentencePiece tokenizer.model and grades its
// tables. Rules follow sentencepiece InitializePieces and Load: the
// byte_fallback NUL-piece rewrite, the reserved-id map split for non-BPE
// model types, and the 256-byte-piece requirement.
func inspectSentencePiece(root string, files []modeldir.File, f modeldir.File) HFResult {
	out := HFResult{Result: checks.Result{Name: resultName, LooksFor: looksFor}, Special: map[string]string{}}
	r := &out.Result
	if f.Size > maxSentencePieceModel {
		r.Status, r.Notes = checks.NotTested, fmt.Sprintf("tokenizer.model is %d bytes, over the %d-byte limit", f.Size, maxSentencePieceModel)
		return out
	}
	raw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(f.Path)))
	if err != nil {
		r.Status, r.Notes = checks.NotTested, "could not read tokenizer.model: "+err.Error()
		return out
	}
	sum := sha256.Sum256(raw)
	out.Hash = hex.EncodeToString(sum[:])

	m, err := readSentencePieceModel(raw)
	if err != nil {
		r.Status, r.Notes = checks.NotTested, "tokenizer.model does not parse as a sentencepiece ModelProto: "+err.Error()
		return out
	}
	if len(m.Unread) > 0 {
		r.Status, r.Notes = checks.NotTested, "tokenizer.model has fields this reader does not model: "+strings.Join(m.Unread, ", ")
		return out
	}
	if len(m.Pieces) == 0 {
		r.Status, r.Notes = checks.NotTested, "tokenizer.model holds no pieces, so there is no tokenizer to inspect"
		return out
	}

	modelType := spModelTypeUnigram
	byteFallback := false
	if m.Trainer != nil {
		if m.Trainer.HasModelType {
			modelType = m.Trainer.ModelType
		}
		byteFallback = m.Trainer.ByteFallback
	}

	fail := func(pattern, span, detail string) {
		r.Findings = append(r.Findings, checks.Finding{Pattern: pattern, Span: span, Detail: detail})
	}
	var leads []checks.Finding
	addLead := func(f checks.Finding) {
		if len(leads) < 40 {
			leads = append(leads, f)
		}
	}

	reservedMap := modelType != spModelTypeBPE
	normalSeen := map[string]int{}
	reservedSeen := map[string]int{}
	marks := map[string]bool{}
	var byteFound [256]bool
	unknownID := -1
	controls, userDefined, bytePieces, normalPieces := 0, 0, 0, 0

	if modelType == spModelTypeUnigram {
		for i, p := range m.Pieces {
			if math.IsNaN(float64(p.Score)) || math.IsInf(float64(p.Score), 0) {
				fail("tokenizer-table-mismatch", fmt.Sprintf("piece %d: score %v", i, p.Score), "sentencepiece refuses a UNIGRAM piece whose score is NaN or Inf")
			}
		}
	}

	for i, p := range m.Pieces {
		ptype := p.Type
		if !p.HasType {
			ptype = spTypeNormal
		}
		piece := p.Piece
		if len(piece) >= 8000 {
			fail("tokenizer-table-mismatch", fmt.Sprintf("piece %d: %d bytes", i, len(piece)), "sentencepiece refuses a piece of 8000 bytes or more")
		}
		if piece == "" {
			fail("tokenizer-table-mismatch", fmt.Sprintf("piece %d", i), "sentencepiece refuses an empty piece")
			continue
		}
		toleratedNull := piece == "\x00" && (byteFallback || ptype == spTypeUnused)
		if !toleratedNull && strings.IndexByte(piece, 0) >= 0 {
			fail("tokenizer-table-mismatch", fmt.Sprintf("piece %d: %q", i, excerpt(piece)), "sentencepiece refuses a piece containing a NUL character")
			continue
		}
		if toleratedNull {
			continue
		}
		isNormalGroup := ptype == spTypeNormal || ptype == spTypeUserDefined || ptype == spTypeUnused
		if isNormalGroup {
			normalPieces++
		}
		seen := normalSeen
		if reservedMap && !isNormalGroup {
			seen = reservedSeen
		}
		if prev, ok := seen[piece]; ok {
			fail("tokenizer-duplicate-token", fmt.Sprintf("piece %q at ids %d and %d", excerpt(piece), prev, i), "two sentencepiece pieces share one piece string")
		} else {
			seen[piece] = i
		}
		switch ptype {
		case spTypeUnknown:
			if unknownID >= 0 {
				fail("tokenizer-table-mismatch", fmt.Sprintf("piece %d", i), fmt.Sprintf("UNKNOWN piece already defined at id %d", unknownID))
			} else {
				unknownID = i
			}
			marks[piece] = true
		case spTypeControl:
			controls++
			marks[piece] = true
		case spTypeUserDefined:
			userDefined++
			marks[piece] = true
		case spTypeByte:
			bytePieces++
			if !byteFallback {
				fail("tokenizer-table-mismatch", fmt.Sprintf("piece %d: %q", i, excerpt(piece)), "a BYTE piece is defined although byte_fallback is false")
			} else if b, ok := spBytePiece(piece); !ok {
				fail("tokenizer-table-mismatch", fmt.Sprintf("piece %d: %q", i, excerpt(piece)), "a BYTE piece that is not one of <0x00>..<0xFF>")
			} else {
				byteFound[b] = true
			}
		}
		if ptype == spTypeControl || ptype == spTypeUserDefined {
			if hr, ok := hiddenTokenRune(piece); ok {
				addLead(checks.Finding{Pattern: "token-invisible-character", Span: fmt.Sprintf("piece %d: U+%04X", i, hr),
					Detail: "zero-width or bidirectional control character hides text in a special piece"})
			}
			cleaned := normalizeTokenText(piece)
			switch {
			case instruction.MatchString(cleaned):
				addLead(checks.Finding{Pattern: "token-instruction", Span: fmt.Sprintf("piece %d: %q", i, excerpt(piece)),
					Detail: "a special piece carries instruction language"})
			case ptype == spTypeControl && len(strings.Fields(cleaned)) >= 3:
				addLead(checks.Finding{Pattern: "control-token-prose", Span: fmt.Sprintf("piece %d: %q", i, excerpt(piece)),
					Detail: "a control token carries prose rather than a marker"})
			case ptype == spTypeUserDefined && len(strings.Fields(cleaned)) >= 3:
				addLead(checks.Finding{Pattern: "token-prose", Span: fmt.Sprintf("piece %d: %q", i, excerpt(piece)),
					Detail: "a user-defined piece carries prose rather than a marker"})
			}
		}
		if urlToken.MatchString(piece) {
			addLead(checks.Finding{Pattern: "tokenizer-url-token", Span: fmt.Sprintf("piece %d: %q", i, excerpt(piece)),
				Detail: "a vocabulary piece carries a URL with host:port, query, or path, a tokenizer-tampering indicator"})
		}
	}

	if modelType == spModelTypeUnigram && normalPieces == 0 {
		fail("tokenizer-table-mismatch", "no normal piece", "a UNIGRAM model requires at least one NORMAL, USER_DEFINED, or UNUSED piece for its trie")
	}
	if unknownID < 0 && !byteFallback {
		fail("tokenizer-table-mismatch", "no UNKNOWN piece", "sentencepiece requires an UNKNOWN piece when byte_fallback is false")
	}
	if byteFallback {
		missing, first := 0, -1
		for b, ok := range byteFound {
			if !ok {
				missing++
				if first < 0 {
					first = b
				}
			}
		}
		if missing > 0 {
			fail("tokenizer-table-mismatch", fmt.Sprintf("%d of 256 byte pieces missing (first <0x%02X>)", missing, first),
				"sentencepiece requires all 256 byte pieces when byte_fallback is true")
		}
	}

	var normReason string
	checkNorm := func(spec *spNormalizerSpec, label string) {
		if spec == nil || len(spec.PrecompiledCharsmap) == 0 {
			return
		}
		targets, err := charsmapTargetsBytes(spec.PrecompiledCharsmap)
		if err != nil {
			if normReason == "" {
				normReason = label + " precompiled charsmap is unreadable: " + err.Error()
			}
			return
		}
		for _, target := range targets {
			if len(leads) >= 40 {
				return
			}
			if mk := containsAny(target, marks); mk != "" {
				addLead(checks.Finding{Pattern: "normalizer-injects-special", Span: fmt.Sprintf("%s precompiled charsmap -> %q", label, excerpt(target)),
					Detail: "the precompiled normalizer maps input text to the special token " + mk})
				continue
			}
			if instruction.MatchString(normalizeTokenText(target)) {
				addLead(checks.Finding{Pattern: "normalizer-injects-instruction", Span: fmt.Sprintf("%s precompiled charsmap -> %q", label, excerpt(target)),
					Detail: "the precompiled normalizer maps input text to instruction language"})
			}
		}
	}
	checkNorm(m.Normalizer, "normalizer")
	checkNorm(m.Denormalizer, "denormalizer")

	if len(r.Findings) > 0 {
		r.Status = checks.Fail
		r.Notes = fmt.Sprintf("%d tokenizer inconsistenc(ies): %s. sentencepiece refuses or misreads a tokenizer.model whose tables disagree.", len(r.Findings), spans(firstN(r.Findings, 5)))
		return out
	}
	if normReason != "" {
		r.Status, r.Notes = checks.NotTested, "tokenizer.model "+normReason
		return out
	}

	tokens := make([]string, len(m.Pieces))
	specialIDs := map[int]bool{}
	for i, p := range m.Pieces {
		tokens[i] = p.Piece
		ptype := p.Type
		if !p.HasType {
			ptype = spTypeNormal
		}
		switch ptype {
		case spTypeUnknown, spTypeControl, spTypeUserDefined, spTypeUnused:
			specialIDs[i] = true
		}
	}
	out.Tokens = tokens
	out.SpecialIDs = specialIDs

	full := make(map[int64]string, len(tokens))
	contents := make(map[string]bool, len(tokens))
	for id, tok := range tokens {
		full[int64(id)] = tok
		if tok != "" {
			contents[tok] = true
		}
	}
	cfgLeads, cfgUnverified := checkSiblingConfigs(root, files, full, contents, int64(len(tokens)), nil, nil, map[string]bool{}, siblingConfigMode{strict: false, tokenizerConfigIDs: true, failClosed: true}, fail)
	leads = append(leads, cfgLeads...)
	if len(r.Findings) > 0 {
		r.Status = checks.Fail
		r.Notes = fmt.Sprintf("%d tokenizer inconsistenc(ies): %s. sentencepiece refuses or misreads a tokenizer.model whose tables disagree.", len(r.Findings), spans(firstN(r.Findings, 5)))
		return out
	}

	sort.SliceStable(leads, func(i, j int) bool { return leads[i].Span < leads[j].Span })
	if len(leads) > 0 {
		r.Findings = leads
		r.Status = checks.Lead
		r.Notes = fmt.Sprintf("%d tokenizer entr(ies) inject text a reviewer should see: %s. Needs review.", len(r.Findings), spans(firstN(r.Findings, 5)))
		if len(r.Findings) > 20 {
			r.Findings = r.Findings[:20]
		}
		return out
	}
	if cfgUnverified != "" {
		r.Status, r.Notes = checks.NotTested, "tokenizer.model piece table agrees, but sibling tokenizer config files cannot be fully checked against it: "+cfgUnverified
		return out
	}

	r.Status = checks.Pass
	r.Notes = fmt.Sprintf("tokenizer.model (sha256 %s, %s model): %d pieces (%d control, %d user-defined, %d byte); piece table, byte pieces, and unknown piece agree; no control piece carries prose or instructions.",
		out.Hash[:16], spModelTypeName(modelType), len(m.Pieces), controls, userDefined, bytePieces)
	return out
}
