package gguf

import (
	"encoding/binary"
	"math"
	"strings"
	"testing"

	"github.com/defilantech/socair/internal/gguf/gguftest"
)

// TestHardeningM1CountAndLengthLies covers CVE-2024-25664..25668: headers that
// declare n_kv, n_tensors, string lengths, or array lengths larger than the
// remaining file bytes must fail cleanly without panicking or over-allocating.
func TestHardeningM1CountAndLengthLies(t *testing.T) {
	t.Run("kv count exceeds remaining bytes", func(t *testing.T) {
		b := gguftest.BuildGGUF(nil)
		binary.LittleEndian.PutUint64(b[16:24], 1000) // KVCount = 1000 in 24-byte file
		p := writeFixture(t, "kv-lie.gguf", b)
		if _, err := ReadHeader(p); err == nil || !strings.Contains(err.Error(), "exceeds remaining") {
			t.Fatalf("err = %v, want remaining-bytes error", err)
		}
	})

	t.Run("tensor count exceeds remaining bytes", func(t *testing.T) {
		b := gguftest.BuildGGUF(nil)
		binary.LittleEndian.PutUint64(b[8:16], 500) // TensorCount = 500 in 24-byte file
		p := writeFixture(t, "tensor-lie.gguf", b)
		if _, err := ReadHeader(p); err == nil || !strings.Contains(err.Error(), "exceeds remaining") {
			t.Fatalf("err = %v, want remaining-bytes error", err)
		}
	})

	t.Run("string length exceeds remaining bytes", func(t *testing.T) {
		b := gguftest.BuildGGUF([]gguftest.KV{gguftest.Str("general.name", "hi")})
		// Overwrite key string length (at offset 24) to 10 MiB.
		binary.LittleEndian.PutUint64(b[24:32], 10<<20)
		p := writeFixture(t, "str-lie.gguf", b)
		if _, err := ReadHeader(p); err == nil || !strings.Contains(err.Error(), "exceeds remaining") {
			t.Fatalf("err = %v, want remaining-bytes error", err)
		}
	})

	t.Run("array length exceeds remaining bytes", func(t *testing.T) {
		b := gguftest.BuildGGUF([]gguftest.KV{gguftest.I32Array("custom.arr", 1, 2)})
		// Find the array count (uint64(2)) near the end and inflate it.
		b[len(b)-16] = 0x00
		b[len(b)-15] = 0x10 // count = 4096 * 4 bytes > file size
		p := writeFixture(t, "arr-lie.gguf", b)
		if _, err := ReadHeader(p); err == nil || !strings.Contains(err.Error(), "exceeds remaining") {
			t.Fatalf("err = %v, want remaining-bytes error", err)
		}
	})
}

// TestHardeningM2TensorSizeSumWrap covers CVE-2025-53630 and its bypass
// CVE-2026-27940: two tensors whose individual sizes are valid uint64 values
// but whose padded sum wraps uint64, or whose offset + size wraps uint64,
// must be reported as layout violations.
func TestHardeningM2TensorSizeSumWrap(t *testing.T) {
	t.Run("two tensors whose sum wraps uint64", func(t *testing.T) {
		// Each F32 tensor has 1<<60 elements -> 4 * (1<<60) = 1<<62 bytes each.
		// Three of them sum to 3*(1<<62) (fits); five sum to 5*(1<<62) -> wraps uint64!
		// Or two F32 tensors with 1<<61 elements each -> 2 * (1<<63) = 1<<64 wraps uint64!
		m := &Manifest{
			Alignment:  32,
			DataOffset: 64,
			SizeBytes:  1024,
			Tensors: []TensorInfo{
				{Name: "a", Dims: []uint64{1 << 61}, Type: 0, Offset: 0},
				{Name: "b", Dims: []uint64{1 << 61}, Type: 0, Offset: 0},
			},
		}
		l := m.ValidateLayout()
		if !strings.Contains(strings.Join(l.Violations, "|"), "sum of padded tensor sizes overflows") {
			t.Fatalf("violations = %v, want sum-of-padded-sizes overflow", l.Violations)
		}
	})

	t.Run("offset plus size wraps uint64", func(t *testing.T) {
		m := &Manifest{
			Alignment:  32,
			DataOffset: 64,
			SizeBytes:  1024,
			Tensors: []TensorInfo{
				{Name: "wrap", Dims: []uint64{16}, Type: 0, Offset: math.MaxUint64 - 31},
			},
		}
		l := m.ValidateLayout()
		if !strings.Contains(strings.Join(l.Violations, "|"), "overflows uint64") {
			t.Fatalf("violations = %v, want offset+size overflow", l.Violations)
		}
	})

	t.Run("huge power-of-two alignment cannot wrap alignUp", func(t *testing.T) {
		m := &Manifest{
			Alignment:  1 << 63,
			DataOffset: 64,
			SizeBytes:  1024,
			Tensors: []TensorInfo{
				{Name: "a", Dims: []uint64{8}, Type: 0, Offset: 0},
			},
		}
		l := m.ValidateLayout()
		if !strings.Contains(strings.Join(l.Violations, "|"), "general.alignment") {
			t.Fatalf("violations = %v, want invalid alignment violation", l.Violations)
		}
	})
}

// TestHardeningM3ShapeLargerThanData covers Ollama CVE-2026-7482: a tensor
// whose declared shape x dtype exceeds the file's data region must not pass
// layout validation.
func TestHardeningM3ShapeLargerThanData(t *testing.T) {
	l := layoutOf(t, []gguftest.Tensor{
		{Name: "big", Dims: []uint64{1024, 1024}, Type: 0, Offset: 0},
	}, 64)
	if l.Truncated == "" && len(l.Violations) == 0 {
		t.Fatalf("declared 4 MiB tensor in 64-byte data section must not pass: %+v", l)
	}
}
