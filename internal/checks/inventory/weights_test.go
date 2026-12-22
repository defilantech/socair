package inventory

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/defilantech/socair/internal/checks"
	"github.com/defilantech/socair/internal/safetensors/safetensorstest"
)

func buildValidELF64() []byte {
	b := make([]byte, 64)
	copy(b[:4], []byte{0x7f, 'E', 'L', 'F'})
	b[4] = 2                                    // ELF64
	b[5] = 1                                    // LSB
	b[6] = 1                                    // EV_CURRENT
	binary.LittleEndian.PutUint16(b[16:18], 2)  // ET_EXEC
	binary.LittleEndian.PutUint32(b[20:24], 1)  // EV_CURRENT
	binary.LittleEndian.PutUint16(b[52:54], 64) // e_ehsize
	binary.LittleEndian.PutUint16(b[54:56], 56) // e_phentsize
	return b
}

func buildValidPE() []byte {
	b := make([]byte, 0x80+26)
	b[0], b[1] = 'M', 'Z'
	binary.LittleEndian.PutUint32(b[0x3c:0x40], 0x80)
	copy(b[0x80:0x84], []byte{'P', 'E', 0, 0})
	binary.LittleEndian.PutUint16(b[0x84:0x86], 0x8664) // AMD64
	binary.LittleEndian.PutUint16(b[0x86:0x88], 4)      // 4 sections
	binary.LittleEndian.PutUint16(b[0x94:0x96], 0xf0)   // opt hdr size
	binary.LittleEndian.PutUint16(b[0x98:0x9a], 0x020b) // PE32+
	return b
}

func buildValidMachO64() []byte {
	b := make([]byte, 48)
	copy(b[:4], []byte{0xcf, 0xfa, 0xed, 0xfe})
	binary.LittleEndian.PutUint32(b[4:8], 0x0100000c) // ARM64
	binary.LittleEndian.PutUint32(b[12:16], 2)        // MH_EXECUTE
	binary.LittleEndian.PutUint32(b[16:20], 1)        // ncmds
	binary.LittleEndian.PutUint32(b[20:24], 16)       // sizeofcmds
	binary.LittleEndian.PutUint32(b[32:36], 0x19)     // LC_SEGMENT_64
	binary.LittleEndian.PutUint32(b[36:40], 16)       // cmdsize
	return b
}

func buildValidZIP() []byte {
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	f, _ := w.Create("payload.sh")
	_, _ = f.Write([]byte("echo socair-benchmark\n"))
	_ = w.Close()
	return buf.Bytes()
}

func buildValidGzip() []byte {
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	_, _ = w.Write(bytes.Repeat([]byte("socair-weight-payload-test-data-"), 40)) // 1280 bytes
	_ = w.Close()
	return buf.Bytes()
}

// embedLSB1U16 packs payload bits into bit 0 of every 2-byte element (LSB-first).
func embedLSB1U16(carrier, payload []byte) {
	bitIdx := 0
	for _, b := range payload {
		for k := 0; k < 8; k++ {
			pos := bitIdx * 2
			carrier[pos] = (carrier[pos] &^ 1) | ((b >> k) & 1)
			bitIdx++
		}
	}
}

// embedLow2Of4 packs payload into bytes 0..1 of every 4-byte F32 weight (EvilModel shape).
func embedLow2Of4(carrier, payload []byte) {
	for i := 0; i < len(payload); i += 2 {
		pos := (i / 2) * 4
		carrier[pos] = payload[i]
		if i+1 < len(payload) {
			carrier[pos+1] = payload[i+1]
		}
	}
}

func writeSafetensorsWithData(t *testing.T, rawData []byte) string {
	t.Helper()
	// Ensure length is a multiple of 4 for F32 shape.
	for len(rawData)%4 != 0 {
		rawData = append(rawData, 0)
	}
	specs := []safetensorstest.TensorSpec{{
		Name:  "w",
		Dtype: "F32",
		Shape: []int64{int64(len(rawData) / 4)},
		Start: 0,
		End:   int64(len(rawData)),
	}}
	b := safetensorstest.BuildWithDataLen(nil, specs, int64(len(rawData)))
	copy(b[len(b)-len(rawData):], rawData)
	p := filepath.Join(t.TempDir(), "model.safetensors")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// TestWeightPayloadsCaughtInRawLanesAndBitPlanes verifies #164: validated ELF,
// PE, Mach-O, ZIP, gzip, and shebang structures are caught as FAIL in raw
// bytes, EvilModel F32 low-order mantissa bytes, and 1-bit LSB planes.
func TestWeightPayloadsCaughtInRawLanesAndBitPlanes(t *testing.T) {
	t.Run("raw validated structures FAIL", func(t *testing.T) {
		for name, payload := range map[string][]byte{
			"ELF":     buildValidELF64(),
			"PE":      buildValidPE(),
			"Mach-O":  buildValidMachO64(),
			"ZIP":     buildValidZIP(),
			"gzip":    buildValidGzip(),
			"shebang": []byte("#!/bin/sh\necho socair-benchmark-payload\n"),
		} {
			carrier := make([]byte, 4096)
			copy(carrier[128:], payload)
			p := writeSafetensorsWithData(t, carrier)
			r := Inspect(p, Options{ArtifactOnly: true, ScanWeights: true})
			if r.Status != checks.Fail || len(r.Findings) == 0 || r.Findings[0].Pattern != "weight-embedded-payload" {
				t.Errorf("%s: status %s findings %+v, want FAIL weight-embedded-payload", name, r.Status, r.Findings)
			}
		}
	})

	t.Run("EvilModel F32 low-2-byte mantissa ELF FAILs", func(t *testing.T) {
		elf := buildValidELF64()
		carrier := make([]byte, 4096)
		embedLow2Of4(carrier[64:], elf)
		p := writeSafetensorsWithData(t, carrier)
		r := Inspect(p, Options{ArtifactOnly: true, ScanWeights: true})
		if r.Status != checks.Fail || len(r.Findings) == 0 || !strings.Contains(r.Findings[0].Span, "u32-low-2bytes") {
			t.Fatalf("status %s findings %+v, want FAIL in u32-low-2bytes", r.Status, r.Findings)
		}
	})

	t.Run("StegoNet 1-bit LSB u16 ELF FAILs", func(t *testing.T) {
		elf := buildValidELF64()
		carrier := make([]byte, 4096)
		embedLSB1U16(carrier, elf)
		p := writeSafetensorsWithData(t, carrier)
		r := Inspect(p, Options{ArtifactOnly: true, ScanWeights: true})
		if r.Status != checks.Fail || len(r.Findings) == 0 || !strings.Contains(r.Findings[0].Span, "lsb1-u16") {
			t.Fatalf("status %s findings %+v, want FAIL in lsb1-u16", r.Status, r.Findings)
		}
	})

	t.Run("long printable ASCII run is LEAD", func(t *testing.T) {
		carrier := make([]byte, 4096)
		run := bytes.Repeat([]byte("This is an embedded cleartext script or base64 payload block 0123456789 "), 10)
		copy(carrier[100:], run)
		p := writeSafetensorsWithData(t, carrier)
		r := Inspect(p, Options{ArtifactOnly: true, ScanWeights: true})
		if r.Status != checks.Lead || len(r.Findings) == 0 || r.Findings[0].Pattern != "weight-printable-run" {
			t.Fatalf("status %s findings %+v, want LEAD weight-printable-run", r.Status, r.Findings)
		}
	})
}

// TestCleanRandomWeightsHaveZeroFalsePositives verifies zero false positives
// on 2 MiB of pseudorandom weight bytes (and bare magic bytes without valid
// structure).
func TestCleanRandomWeightsHaveZeroFalsePositives(t *testing.T) {
	rng := rand.New(rand.NewSource(42))
	data := make([]byte, 2<<20)
	_, _ = rng.Read(data)
	// Plant bare magics without valid headers: must NOT false-positive.
	copy(data[100:], []byte{0x7f, 'E', 'L', 'F', 9, 9, 9, 9})
	copy(data[200:], []byte{'M', 'Z', 0xff, 0xff})
	copy(data[300:], []byte{0x50, 0x4b, 0x03, 0x04, 0xff, 0xff})
	copy(data[400:], []byte{0x1f, 0x8b, 0x08, 0x00, 0xde, 0xad, 0xbe, 0xef})

	p := writeSafetensorsWithData(t, data)
	r := Inspect(p, Options{ArtifactOnly: true, ScanWeights: true})
	if r.Status != checks.Pass {
		t.Fatalf("clean random weights flagged: status %s findings %+v (%s)", r.Status, r.Findings, r.Notes)
	}
	if !strings.Contains(r.Notes, "tensor bytes scanned") {
		t.Fatalf("notes %q lack bounded weight-scan statement", r.Notes)
	}
}
