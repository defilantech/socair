package safetensors

import (
	"encoding/binary"
	"strings"
	"testing"
)

func buildRawSafetensors(header string, dataLen int) []byte {
	buf := make([]byte, 8+len(header)+dataLen)
	binary.LittleEndian.PutUint64(buf[:8], uint64(len(header)))
	copy(buf[8:], header)
	return buf
}

// TestHardeningM11SafetensorsStrictness verifies strict token-level JSON
// validation, duplicate keys in nested objects, trailing garbage rejection,
// non-string (including null) __metadata__ values, unknown tensor fields,
// and shape-product overflow.
func TestHardeningM11SafetensorsStrictness(t *testing.T) {
	t.Run("trailing JSON data rejected", func(t *testing.T) {
		raw := buildRawSafetensors(`{"w":{"dtype":"F32","shape":[1],"data_offsets":[0,4]}} {"extra":1}`, 4)
		p := writeFixture(t, "trailing.safetensors", raw)
		if _, err := ReadHeader(p); err == nil || !strings.Contains(err.Error(), "trailing") {
			t.Fatalf("err = %v, want trailing data error", err)
		}
	})

	t.Run("duplicate key inside __metadata__ detected", func(t *testing.T) {
		raw := buildRawSafetensors(`{"__metadata__":{"format":"pt","format":"evil"},"w":{"dtype":"F32","shape":[1],"data_offsets":[0,4]}}`, 4)
		p := writeFixture(t, "dup-meta.safetensors", raw)
		m, err := ReadHeader(p)
		if err != nil {
			t.Fatalf("ReadHeader: %v", err)
		}
		if len(m.Duplicates) == 0 || m.Duplicates[0] != "__metadata__.format" {
			t.Fatalf("duplicates = %v, want [__metadata__.format]", m.Duplicates)
		}
	})

	t.Run("duplicate key inside tensor entry detected", func(t *testing.T) {
		raw := buildRawSafetensors(`{"w":{"dtype":"F32","dtype":"I8","shape":[1],"data_offsets":[0,4]}}`, 4)
		p := writeFixture(t, "dup-tensor.safetensors", raw)
		m, err := ReadHeader(p)
		if err != nil {
			t.Fatalf("ReadHeader: %v", err)
		}
		if len(m.Duplicates) == 0 || m.Duplicates[0] != "w.dtype" {
			t.Fatalf("duplicates = %v, want [w.dtype]", m.Duplicates)
		}
	})

	t.Run("null value in __metadata__ rejected as non-string", func(t *testing.T) {
		raw := buildRawSafetensors(`{"__metadata__":{"k":null},"w":{"dtype":"F32","shape":[1],"data_offsets":[0,4]}}`, 4)
		p := writeFixture(t, "null-meta.safetensors", raw)
		m, err := ReadHeader(p)
		if err != nil {
			t.Fatalf("ReadHeader: %v", err)
		}
		if !strings.Contains(strings.Join(m.Malformed, "|"), "__metadata__ is not a string map") {
			t.Fatalf("malformed = %v, want __metadata__ non-string rejection", m.Malformed)
		}
	})

	t.Run("unknown field in tensor entry rejected", func(t *testing.T) {
		raw := buildRawSafetensors(`{"w":{"dtype":"F32","shape":[1],"data_offsets":[0,4],"evil":"payload"}}`, 4)
		p := writeFixture(t, "unknown-field.safetensors", raw)
		m, err := ReadHeader(p)
		if err != nil {
			t.Fatalf("ReadHeader: %v", err)
		}
		if len(m.Malformed) == 0 {
			t.Fatalf("malformed = %v, want rejection of unknown tensor field", m.Malformed)
		}
	})

	t.Run("shape product overflow caught", func(t *testing.T) {
		raw := buildRawSafetensors(`{"w":{"dtype":"F32","shape":[4294967296,4294967296],"data_offsets":[0,4]}}`, 4)
		p := writeFixture(t, "overflow.safetensors", raw)
		m, err := ReadHeader(p)
		if err != nil {
			t.Fatalf("ReadHeader: %v", err)
		}
		if !strings.Contains(strings.Join(m.Layout, "|"), "overflow") {
			t.Fatalf("layout = %v, want shape overflow", m.Layout)
		}
	})
}
