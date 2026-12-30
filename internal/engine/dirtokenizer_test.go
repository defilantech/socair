package engine

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/defilantech/socair/internal/report"
)

const tekkenCleanJSON = `{"config":{"pattern":"","num_vocab_tokens":2,"default_vocab_size":4,"default_num_special_tokens":2,"version":"v11"},"vocab":[{"rank":0,"token_bytes":"AA==","token_str":"\u0000"},{"rank":1,"token_bytes":"AQ==","token_str":"\u0001"}],"special_tokens":[{"rank":0,"token_str":"<unk>","is_control":true},{"rank":1,"token_str":"</s>","is_control":true}]}`

const tekkenDuplicateRankJSON = `{"config":{"pattern":"(?s).+","num_vocab_tokens":2,"default_vocab_size":4,"default_num_special_tokens":2,"version":"v11"},"vocab":[{"rank":0,"token_bytes":"AA==","token_str":null},{"rank":0,"token_bytes":"AQ==","token_str":null}],"special_tokens":[{"rank":0,"token_str":"<unk>","is_control":true},{"rank":1,"token_str":"</s>","is_control":true}]}`

// dirWithTokenizer writes a model directory with no tokenizer.json and the
// named tokenizer file, built inline with stdlib helpers so the reproduction
// compiles on base.
func dirWithTokenizer(t *testing.T, name string, content []byte) string {
	t.Helper()
	dir := modelRepo(t, nil)
	if err := os.Remove(filepath.Join(dir, "tokenizer.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), content, 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func spTestVarint(v uint64) []byte {
	var b []byte
	for v >= 0x80 {
		b = append(b, byte(v)|0x80)
		v >>= 7
	}
	return append(b, byte(v))
}

func spTestTag(field, wire int) []byte {
	return spTestVarint(uint64(field)<<3 | uint64(wire))
}

func spTestBytes(field int, data []byte) []byte {
	out := spTestTag(field, 2)
	out = append(out, spTestVarint(uint64(len(data)))...)
	return append(out, data...)
}

func spTestVarintField(field int, v uint64) []byte {
	out := spTestTag(field, 0)
	return append(out, spTestVarint(v)...)
}

func spTestPiece(piece string, typ int) []byte {
	var pb []byte
	if piece != "" {
		pb = append(pb, spTestBytes(1, []byte(piece))...)
	}
	if typ != 0 {
		pb = append(pb, spTestVarintField(3, uint64(typ))...)
	}
	return spTestBytes(1, pb)
}

func spTestUnigram() []byte {
	out := spTestPiece("<unk>", 2)
	out = append(out, spTestPiece("<s>", 3)...)
	out = append(out, spTestPiece("</s>", 3)...)
	out = append(out, spTestPiece("▁hi", 0)...)
	return append(out, spTestBytes(2, spTestVarintField(3, 1))...)
}

func TestDirectoryTokenizerReadsTekken(t *testing.T) {
	raw := []byte(tekkenCleanJSON)
	dir := dirWithTokenizer(t, "tekken.json", raw)
	d, err := Scan(dir)
	if err != nil {
		t.Fatal(err)
	}
	r := row(d, "Tokenizer config")
	if r.Status != report.StatusPass {
		t.Fatalf("Tokenizer config = %s (%s), want PASS", r.Status, r.Notes)
	}
	sum := sha256.Sum256(raw)
	if d.Artifact.TokenizerHash != hex.EncodeToString(sum[:]) {
		t.Errorf("tokenizer_hash %q, want the SHA-256 of tekken.json", d.Artifact.TokenizerHash)
	}
}

func TestDirectoryTokenizerReadsSentencePiece(t *testing.T) {
	raw := spTestUnigram()
	dir := dirWithTokenizer(t, "tokenizer.model", raw)
	d, err := Scan(dir)
	if err != nil {
		t.Fatal(err)
	}
	r := row(d, "Tokenizer config")
	if r.Status != report.StatusPass {
		t.Fatalf("Tokenizer config = %s (%s), want PASS", r.Status, r.Notes)
	}
	sum := sha256.Sum256(raw)
	if d.Artifact.TokenizerHash != hex.EncodeToString(sum[:]) {
		t.Errorf("tokenizer_hash %q, want the SHA-256 of tokenizer.model", d.Artifact.TokenizerHash)
	}
}

func TestDirectoryTokenizerTekkenDuplicateRankFails(t *testing.T) {
	dir := dirWithTokenizer(t, "tekken.json", []byte(tekkenDuplicateRankJSON))
	d, err := Scan(dir)
	if err != nil {
		t.Fatal(err)
	}
	r := row(d, "Tokenizer config")
	if r.Status != report.StatusFail {
		t.Fatalf("Tokenizer config = %s (%s), want FAIL", r.Status, r.Notes)
	}
	if d.PromotionAuthorization.Authorized {
		t.Fatal("a tokenizer FAIL must withhold the directory")
	}
}

func TestDirectoryTokenizerFallbackChecksSiblingConfigs(t *testing.T) {
	t.Run("tekken with out-of-range bos_token_id fails", func(t *testing.T) {
		dir := dirWithTokenizer(t, "tekken.json", []byte(tekkenCleanJSON))
		if err := os.WriteFile(filepath.Join(dir, "tokenizer_config.json"), []byte(`{"bos_token_id":999}`), 0o644); err != nil {
			t.Fatal(err)
		}
		d, err := Scan(dir)
		if err != nil {
			t.Fatal(err)
		}
		r := row(d, "Tokenizer config")
		if r.Status != report.StatusFail || !strings.Contains(r.Evidence, "special-token-out-of-range") {
			t.Fatalf("Tokenizer config = %s evidence %q (%s), want FAIL special-token-out-of-range", r.Status, r.Evidence, r.Notes)
		}
	})
	t.Run("sentencepiece with missing declared token is not tested", func(t *testing.T) {
		dir := dirWithTokenizer(t, "tokenizer.model", spTestUnigram())
		if err := os.WriteFile(filepath.Join(dir, "special_tokens_map.json"), []byte(`{"additional_special_tokens":["<|ghost|>"]}`), 0o644); err != nil {
			t.Fatal(err)
		}
		d, err := Scan(dir)
		if err != nil {
			t.Fatal(err)
		}
		r := row(d, "Tokenizer config")
		if r.Status != report.StatusNotTested || !strings.Contains(r.Notes, "cannot be fully checked") {
			t.Fatalf("Tokenizer config = %s (%s), want NOT_TESTED naming the unverified config", r.Status, r.Notes)
		}
	})
	t.Run("sentencepiece with conflicting added token fails", func(t *testing.T) {
		dir := dirWithTokenizer(t, "tokenizer.model", spTestUnigram())
		if err := os.WriteFile(filepath.Join(dir, "tokenizer_config.json"), []byte(`{"added_tokens_decoder":{"3":{"content":"<|evil|>","special":true}}}`), 0o644); err != nil {
			t.Fatal(err)
		}
		d, err := Scan(dir)
		if err != nil {
			t.Fatal(err)
		}
		r := row(d, "Tokenizer config")
		if r.Status != report.StatusFail || !strings.Contains(r.Evidence, "tokenizer-config-mismatch") {
			t.Fatalf("Tokenizer config = %s evidence %q (%s), want FAIL tokenizer-config-mismatch", r.Status, r.Evidence, r.Notes)
		}
	})
}

func TestDirectoryTokenizerTekkenFileRole(t *testing.T) {
	dir := dirWithTokenizer(t, "tekken.json", []byte(tekkenCleanJSON))
	d, err := Scan(dir)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range d.Artifact.Files {
		if f.Path == "tekken.json" {
			found = true
			if f.Role != "tokenizer" {
				t.Errorf("tekken.json role %q, want tokenizer", f.Role)
			}
		}
	}
	if !found {
		t.Fatal("tekken.json missing from artifact.files")
	}
}

func TestDirectoryTokenizerParityTokenizerJSON(t *testing.T) {
	dir := modelRepo(t, nil)
	d, err := Scan(dir)
	if err != nil {
		t.Fatal(err)
	}
	r := row(d, "Tokenizer config")
	if r.Status != report.StatusPass {
		t.Fatalf("Tokenizer config = %s (%s), want PASS", r.Status, r.Notes)
	}
	tj := []byte(`{"model":{"type":"BPE","vocab":{"<s>":0,"</s>":1,"a":2}},"added_tokens":[{"id":0,"content":"<s>","special":true},{"id":1,"content":"</s>","special":true}]}`)
	sum := sha256.Sum256(tj)
	want := fmt.Sprintf("tokenizer.json (sha256 %s, BPE model): 3 tokens, 2 added (2 special); special-token ids, added-token tables, declared special tokens, and template tokens agree; no token, normalizer, or template injects text. No canonical tokenizer reference was configured, so its tokens were not compared.", hex.EncodeToString(sum[:])[:16])
	if r.Notes != want {
		t.Errorf("notes = %q\nwant    %q", r.Notes, want)
	}
	if d.Artifact.TokenizerHash != hex.EncodeToString(sum[:]) {
		t.Errorf("tokenizer_hash %q, want the SHA-256 of tokenizer.json", d.Artifact.TokenizerHash)
	}
}

func TestDirectoryTokenizerParityNoTokenizer(t *testing.T) {
	dir := modelRepo(t, nil)
	if err := os.Remove(filepath.Join(dir, "tokenizer.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "tokenizer_config.json")); err != nil {
		t.Fatal(err)
	}
	d, err := Scan(dir)
	if err != nil {
		t.Fatal(err)
	}
	r := row(d, "Tokenizer config")
	if r.Status != report.StatusNotTested || r.Notes != "no tokenizer file in the directory" {
		t.Errorf("Tokenizer config = %s (%s), want NOT_TESTED no tokenizer file", r.Status, r.Notes)
	}
}

func TestDirectoryTokenizerParityConfigOnly(t *testing.T) {
	dir := modelRepo(t, map[string]string{"special_tokens_map.json": `{}`})
	if err := os.Remove(filepath.Join(dir, "tokenizer.json")); err != nil {
		t.Fatal(err)
	}
	d, err := Scan(dir)
	if err != nil {
		t.Fatal(err)
	}
	r := row(d, "Tokenizer config")
	want := "no tokenizer.json, so the tokenizer the loader builds was not inspected; present: special_tokens_map.json, tokenizer_config.json"
	if r.Status != report.StatusNotTested || r.Notes != want {
		t.Errorf("Tokenizer config = %s (%s)\nwant NOT_TESTED %q", r.Status, r.Notes, want)
	}
}

// A tekken.json or tokenizer.model directory's Chat template row is graded
// exactly as a directory with neither file: neither format fills Tokens for
// chat-template markers.
func TestDirectoryTokenizerParityChatTemplate(t *testing.T) {
	baseDir := modelRepo(t, nil)
	if err := os.Remove(filepath.Join(baseDir, "tokenizer.json")); err != nil {
		t.Fatal(err)
	}
	rows := map[string]report.CheckResult{}
	for name, dir := range map[string]string{
		"none":          baseDir,
		"tekken":        dirWithTokenizer(t, "tekken.json", []byte(tekkenCleanJSON)),
		"sentencepiece": dirWithTokenizer(t, "tokenizer.model", spTestUnigram()),
	} {
		d, err := Scan(dir)
		if err != nil {
			t.Fatal(err)
		}
		rows[name] = row(d, "Chat template")
	}
	for _, name := range []string{"tekken", "sentencepiece"} {
		if rows[name].Status != rows["none"].Status || rows[name].Notes != rows["none"].Notes {
			t.Errorf("%s Chat template = %s (%s), want unchanged %s (%s)",
				name, rows[name].Status, rows[name].Notes, rows["none"].Status, rows["none"].Notes)
		}
	}
}
