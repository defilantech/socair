package inventory

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"os"

	"github.com/defilantech/socair/internal/checks"
)

// Weight-payload scanning bounds. overlap is a multiple of 48 (lcm of 2, 4,
// 8, 16, and 24) so chunk boundaries stay aligned across every byte-lane and
// bit-plane extraction.
const (
	weightChunkSize     = 1 << 20 // 1 MiB per read
	weightChunkOverlap  = 4080    // 85 * 48 bytes
	weightMinASCIIRun   = 512
	weightMinASCIIChars = 12
	weightMinASCIIEnt   = 3.0 // bits/byte: hex ~3.9, code/prose ~4.2-5.2, base64 ~5.8-6.0; F8_E8M0 scales <= 2.0
	weightMinGzipOut    = 1024
	weightMaxFindings   = 5
)

// weightScanResult holds what scanWeightBytes found across the tensor data
// region [offset, end).
type weightScanResult struct {
	BytesScanned int64
	Fails        []checks.Finding
	Leads        []checks.Finding
}

// scanWeightBytes streams [offset, end) of the file at path and inspects raw
// tensor bytes, low-order byte lanes (stride 2 and 4), and bit-planes 0-2 for
// fully validated executable/archive/script structures (FAIL) and long
// printable ASCII runs (LEAD).
func scanWeightBytes(path string, offset, end int64) (weightScanResult, error) {
	var res weightScanResult
	if offset < 0 || end <= offset {
		return res, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return res, err
	}
	defer f.Close()
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return res, err
	}

	remaining := end - offset
	res.BytesScanned = remaining

	buf := make([]byte, weightChunkOverlap+weightChunkSize)
	carry := 0
	chunkBase := offset

	// Reusable scratch buffers for extracted lanes.
	laneBuf := make([]byte, 0, weightChunkSize/2+weightChunkOverlap)

	seenFail := map[string]bool{}
	seenLead := map[string]bool{}
	addFail := func(kind, lane string, streamOff int64, detail string) {
		key := kind + "@" + lane
		if seenFail[key] || len(res.Fails) >= weightMaxFindings {
			return
		}
		seenFail[key] = true
		res.Fails = append(res.Fails, checks.Finding{
			Pattern: "weight-embedded-payload",
			Span:    fmt.Sprintf("%s in %s at data+%d", kind, lane, streamOff),
			Detail:  detail,
		})
	}
	addLead := func(lane string, streamOff int64, length int) {
		key := "ascii@" + lane
		if seenLead[key] || len(res.Leads) >= weightMaxFindings {
			return
		}
		seenLead[key] = true
		res.Leads = append(res.Leads, checks.Finding{
			Pattern: "weight-printable-run",
			Span:    fmt.Sprintf("%d-byte printable ASCII run in %s at data+%d", length, lane, streamOff),
			Detail:  "tensor bytes carry a long printable ASCII run (possible encoded or cleartext payload)",
		})
	}

	for remaining > 0 {
		toRead := int64(weightChunkSize)
		if toRead > remaining {
			toRead = remaining
		}
		n, rerr := io.ReadFull(f, buf[carry:carry+int(toRead)])
		if rerr != nil && rerr != io.EOF && rerr != io.ErrUnexpectedEOF {
			return res, rerr
		}
		if n == 0 {
			break
		}
		window := buf[:carry+n]
		windowFileOff := chunkBase - int64(carry)
		dataRelOff := windowFileOff - offset

		// 1. Raw tensor bytes.
		scanStream(window, "raw", dataRelOff, 1, addFail, addLead)

		// 2. Low-order byte lanes (BF16/F16 and F32 mantissa lanes).
		laneBuf = extractStride1(window, 2, laneBuf[:0])
		scanStream(laneBuf, "u16-low-byte", dataRelOff, 2, addFail, addLead)

		laneBuf = extractStride1(window, 4, laneBuf[:0])
		scanStream(laneBuf, "u32-low-byte", dataRelOff, 4, addFail, addLead)

		laneBuf = extractLow2Of4(window, laneBuf[:0])
		scanStream(laneBuf, "u32-low-2bytes", dataRelOff, 2, addFail, addLead)

		// 3. Bit-planes 0-2 (1-bit LSB per byte/u16, 2-bit LSB per u16, 3-bit LSB per u16).
		laneBuf = extractLSB1(window, 1, false, laneBuf[:0])
		scanStream(laneBuf, "lsb1-byte", dataRelOff, 8, addFail, addLead)
		laneBuf = extractLSB1(window, 1, true, laneBuf[:0])
		scanStream(laneBuf, "lsb1-byte-msb", dataRelOff, 8, addFail, addLead)

		laneBuf = extractLSB1(window, 2, false, laneBuf[:0])
		scanStream(laneBuf, "lsb1-u16", dataRelOff, 16, addFail, addLead)
		laneBuf = extractLSB1(window, 2, true, laneBuf[:0])
		scanStream(laneBuf, "lsb1-u16-msb", dataRelOff, 16, addFail, addLead)

		laneBuf = extractLSB2(window, 2, false, laneBuf[:0])
		scanStream(laneBuf, "lsb2-u16", dataRelOff, 8, addFail, addLead)
		laneBuf = extractLSB2(window, 2, true, laneBuf[:0])
		scanStream(laneBuf, "lsb2-u16-msb", dataRelOff, 8, addFail, addLead)

		laneBuf = extractLSB3(window, 2, laneBuf[:0])
		scanStream(laneBuf, "lsb3-u16", dataRelOff, 5, addFail, addLead)

		if len(res.Fails) >= weightMaxFindings {
			break
		}

		remaining -= int64(n)
		chunkBase += int64(n)
		if len(window) >= weightChunkOverlap {
			copy(buf[:weightChunkOverlap], window[len(window)-weightChunkOverlap:])
			carry = weightChunkOverlap
		} else {
			carry = len(window)
		}
		if rerr == io.EOF || rerr == io.ErrUnexpectedEOF {
			break
		}
	}
	return res, nil
}

// extractStride1 collects byte 0 of every stride-byte element.
func extractStride1(src []byte, stride int, dst []byte) []byte {
	for i := 0; i < len(src); i += stride {
		dst = append(dst, src[i])
	}
	return dst
}

// extractLow2Of4 collects bytes 0 and 1 of every 4-byte element (F32 low mantissa).
func extractLow2Of4(src []byte, dst []byte) []byte {
	for i := 0; i+1 < len(src); i += 4 {
		dst = append(dst, src[i], src[i+1])
	}
	return dst
}

// extractLSB1 packs bit 0 of every stride-byte element into bytes (8 elements -> 1 byte).
func extractLSB1(src []byte, stride int, msbFirst bool, dst []byte) []byte {
	step := 8 * stride
	for i := 0; i+step <= len(src); i += step {
		var b byte
		if msbFirst {
			for k := 0; k < 8; k++ {
				b = (b << 1) | (src[i+k*stride] & 1)
			}
		} else {
			for k := 0; k < 8; k++ {
				b |= (src[i+k*stride] & 1) << k
			}
		}
		dst = append(dst, b)
	}
	return dst
}

// extractLSB2 packs bits 0-1 of every stride-byte element into bytes (4 elements -> 1 byte).
func extractLSB2(src []byte, stride int, msbFirst bool, dst []byte) []byte {
	step := 4 * stride
	for i := 0; i+step <= len(src); i += step {
		var b byte
		if msbFirst {
			for k := 0; k < 4; k++ {
				b = (b << 2) | (src[i+k*stride] & 3)
			}
		} else {
			for k := 0; k < 4; k++ {
				b |= (src[i+k*stride] & 3) << (2 * k)
			}
		}
		dst = append(dst, b)
	}
	return dst
}

// extractLSB3 packs bits 0-2 of every stride-byte element into bytes (8 elements -> 3 bytes).
func extractLSB3(src []byte, stride int, dst []byte) []byte {
	step := 8 * stride
	for i := 0; i+step <= len(src); i += step {
		var bits24 uint32
		for k := 0; k < 8; k++ {
			bits24 |= uint32(src[i+k*stride]&7) << (3 * k)
		}
		dst = append(dst, byte(bits24), byte(bits24>>8), byte(bits24>>16))
	}
	return dst
}

var (
	magicELF    = []byte{0x7f, 'E', 'L', 'F'}
	magicMZ     = []byte{'M', 'Z'}
	magicZIP    = []byte{0x50, 0x4b, 0x03, 0x04}
	magicGzip   = []byte{0x1f, 0x8b, 0x08}
	magicSheb   = []byte{'#', '!', '/'}
	magicMachOs = [][]byte{
		{0xfe, 0xed, 0xfa, 0xce},
		{0xce, 0xfa, 0xed, 0xfe},
		{0xfe, 0xed, 0xfa, 0xcf},
		{0xcf, 0xfa, 0xed, 0xfe},
	}
)

// scanStream searches data for validated executable/archive/script structures
// and long printable ASCII runs.
func scanStream(data []byte, lane string, baseDataOff, scale int64, addFail func(kind, lane string, off int64, detail string), addLead func(lane string, off int64, length int)) {
	if len(data) < 16 {
		return
	}
	// ELF
	for pos := 0; pos < len(data); {
		idx := bytes.Index(data[pos:], magicELF)
		if idx < 0 {
			break
		}
		at := pos + idx
		if validateELF(data[at:]) {
			addFail("ELF executable", lane, baseDataOff+int64(at)*scale,
				"tensor bytes contain a structurally validated ELF executable header in the "+lane+" stream")
			break
		}
		pos = at + 4
	}
	// Mach-O
	for _, mm := range magicMachOs {
		for pos := 0; pos < len(data); {
			idx := bytes.Index(data[pos:], mm)
			if idx < 0 {
				break
			}
			at := pos + idx
			if validateMachO(data[at:]) {
				addFail("Mach-O executable", lane, baseDataOff+int64(at)*scale,
					"tensor bytes contain a structurally validated Mach-O executable header in the "+lane+" stream")
				break
			}
			pos = at + 4
		}
	}
	// PE
	for pos := 0; pos < len(data); {
		idx := bytes.Index(data[pos:], magicMZ)
		if idx < 0 {
			break
		}
		at := pos + idx
		if validatePE(data[at:]) {
			addFail("PE executable", lane, baseDataOff+int64(at)*scale,
				"tensor bytes contain a structurally validated PE executable header in the "+lane+" stream")
			break
		}
		pos = at + 2
	}
	// ZIP
	for pos := 0; pos < len(data); {
		idx := bytes.Index(data[pos:], magicZIP)
		if idx < 0 {
			break
		}
		at := pos + idx
		if name, ok := validateZIP(data[at:]); ok {
			addFail("ZIP archive ("+name+")", lane, baseDataOff+int64(at)*scale,
				"tensor bytes contain a structurally validated ZIP local file header in the "+lane+" stream")
			break
		}
		pos = at + 4
	}
	// Gzip (>= 1 KiB valid deflate)
	for pos := 0; pos < len(data); {
		idx := bytes.Index(data[pos:], magicGzip)
		if idx < 0 {
			break
		}
		at := pos + idx
		if validateGzip(data[at:]) {
			addFail("gzip stream", lane, baseDataOff+int64(at)*scale,
				"tensor bytes contain a valid gzip stream decompressing to at least 1 KiB in the "+lane+" stream")
			break
		}
		pos = at + 3
	}
	// Shebang script
	for pos := 0; pos < len(data); {
		idx := bytes.Index(data[pos:], magicSheb)
		if idx < 0 {
			break
		}
		at := pos + idx
		if validateShebang(data[at:]) {
			addFail("script shebang", lane, baseDataOff+int64(at)*scale,
				"tensor bytes contain a validated script shebang and body in the "+lane+" stream")
			break
		}
		pos = at + 3
	}
	// Long printable ASCII run (LEAD only).
	if runStart, runLen := findPrintableRun(data, weightMinASCIIRun, weightMinASCIIChars); runLen >= weightMinASCIIRun {
		addLead(lane, baseDataOff+int64(runStart)*scale, runLen)
	}
}

// validateELF checks an ELF32 or ELF64 header strictly: magic, class, endian,
// version, 7-byte zero EI_PAD, e_type, e_version, e_ehsize, and e_phentsize.
func validateELF(b []byte) bool {
	if len(b) < 52 || !bytes.Equal(b[:4], magicELF) {
		return false
	}
	class := b[4]
	data := b[5]
	if (class != 1 && class != 2) || (data != 1 && data != 2) || b[6] != 1 {
		return false
	}
	// EI_PAD bytes 9..15 must all be zero in every standard ELF.
	for i := 9; i < 16; i++ {
		if b[i] != 0 {
			return false
		}
	}
	var bo binary.ByteOrder = binary.LittleEndian
	if data == 2 {
		bo = binary.BigEndian
	}
	eType := bo.Uint16(b[16:18])
	if eType < 1 || eType > 4 {
		return false
	}
	if bo.Uint32(b[20:24]) != 1 {
		return false
	}
	if class == 1 {
		ehsize := bo.Uint16(b[40:42])
		phentsize := bo.Uint16(b[42:44])
		return ehsize == 52 && (phentsize == 0 || phentsize == 32)
	}
	if len(b) < 64 {
		return false
	}
	ehsize := bo.Uint16(b[52:54])
	phentsize := bo.Uint16(b[54:56])
	return ehsize == 64 && (phentsize == 0 || phentsize == 56)
}

// validateMachO checks a 32-bit or 64-bit Mach-O header and its first load
// command header.
func validateMachO(b []byte) bool {
	if len(b) < 36 {
		return false
	}
	var bo binary.ByteOrder
	var is64 bool
	switch {
	case bytes.Equal(b[:4], []byte{0xfe, 0xed, 0xfa, 0xce}):
		bo, is64 = binary.BigEndian, false
	case bytes.Equal(b[:4], []byte{0xce, 0xfa, 0xed, 0xfe}):
		bo, is64 = binary.LittleEndian, false
	case bytes.Equal(b[:4], []byte{0xfe, 0xed, 0xfa, 0xcf}):
		bo, is64 = binary.BigEndian, true
	case bytes.Equal(b[:4], []byte{0xcf, 0xfa, 0xed, 0xfe}):
		bo, is64 = binary.LittleEndian, true
	default:
		return false
	}
	cputype := bo.Uint32(b[4:8])
	switch cputype {
	case 7, 0x01000007, 12, 0x0100000c, 0x0200000c, 18, 0x01000012:
	default:
		return false
	}
	filetype := bo.Uint32(b[12:16])
	if filetype < 1 || filetype > 12 {
		return false
	}
	ncmds := bo.Uint32(b[16:20])
	sizeofcmds := bo.Uint32(b[20:24])
	if ncmds == 0 || ncmds > 1024 || sizeofcmds < 8 || sizeofcmds > 64<<20 {
		return false
	}
	hdrSize := 28
	if is64 {
		if len(b) < 40 || bo.Uint32(b[28:32]) != 0 {
			return false
		}
		hdrSize = 32
	}
	cmd := bo.Uint32(b[hdrSize:hdrSize+4]) &^ 0x80000000
	cmdsize := bo.Uint32(b[hdrSize+4 : hdrSize+8])
	return cmd >= 1 && cmd <= 0x38 && cmdsize >= 8 && cmdsize%4 == 0 && cmdsize <= sizeofcmds
}

// validatePE checks a DOS MZ header pointing via e_lfanew to a valid PE\0\0
// COFF and optional header.
func validatePE(b []byte) bool {
	if len(b) < 0x60 || b[0] != 'M' || b[1] != 'Z' {
		return false
	}
	off := int(binary.LittleEndian.Uint32(b[0x3c:0x40]))
	if off < 0x40 || off > 0x1000 || off+26 > len(b) {
		return false
	}
	if !bytes.Equal(b[off:off+4], []byte{'P', 'E', 0, 0}) {
		return false
	}
	machine := binary.LittleEndian.Uint16(b[off+4 : off+6])
	switch machine {
	case 0x014c, 0x8664, 0xaa64, 0x01c0, 0x01c4:
	default:
		return false
	}
	numSec := binary.LittleEndian.Uint16(b[off+6 : off+8])
	optSize := binary.LittleEndian.Uint16(b[off+20 : off+22])
	optMagic := binary.LittleEndian.Uint16(b[off+24 : off+26])
	return numSec >= 1 && numSec <= 96 && optSize >= 96 && optSize <= 1024 && (optMagic == 0x010b || optMagic == 0x020b)
}

// validateZIP checks a ZIP local file header strictly: known version, valid
// method, valid DOS time/date, bounded extra length, and a printable ASCII
// filename.
func validateZIP(b []byte) (string, bool) {
	if len(b) < 31 || !bytes.Equal(b[:4], magicZIP) {
		return "", false
	}
	ver := binary.LittleEndian.Uint16(b[4:6])
	switch ver {
	case 10, 11, 20, 21, 45, 46, 50, 51, 52, 61, 62, 63:
	default:
		return "", false
	}
	method := binary.LittleEndian.Uint16(b[8:10])
	if method != 0 && method != 8 {
		return "", false
	}
	dosTime := binary.LittleEndian.Uint16(b[10:12])
	dosDate := binary.LittleEndian.Uint16(b[12:14])
	sec := dosTime & 0x1f
	min := (dosTime >> 5) & 0x3f
	hour := (dosTime >> 11) & 0x1f
	day := dosDate & 0x1f
	month := (dosDate >> 5) & 0x0f
	if dosDate != 0 && (month < 1 || month > 12 || day < 1 || day > 31) {
		return "", false
	}
	if hour > 23 || min > 59 || sec > 29 {
		return "", false
	}
	nameLen := int(binary.LittleEndian.Uint16(b[26:28]))
	extraLen := int(binary.LittleEndian.Uint16(b[28:30]))
	if nameLen < 2 || nameLen > 256 || extraLen > 4096 || 30+nameLen > len(b) {
		return "", false
	}
	name := b[30 : 30+nameLen]
	hasAlpha := false
	for _, c := range name {
		if c < 0x20 || c > 0x7e {
			return "", false
		}
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			hasAlpha = true
		}
	}
	if !hasAlpha {
		return "", false
	}
	return string(name), true
}

// validateGzip verifies a gzip header with deflate and no reserved flags that
// decompresses cleanly to at least weightMinGzipOut bytes.
func validateGzip(b []byte) bool {
	if len(b) < 20 || b[0] != 0x1f || b[1] != 0x8b || b[2] != 0x08 || b[3]&0xe0 != 0 {
		return false
	}
	gz, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return false
	}
	defer gz.Close()
	var out [weightMinGzipOut]byte
	n, err := io.ReadFull(gz, out[:])
	return n >= weightMinGzipOut && err == nil
}

var shebangPrefixes = [][]byte{
	[]byte("#!/bin/sh"),
	[]byte("#!/bin/bash"),
	[]byte("#!/bin/zsh"),
	[]byte("#!/bin/dash"),
	[]byte("#!/bin/ash"),
	[]byte("#!/usr/bin/env "),
	[]byte("#!/usr/bin/python"),
	[]byte("#!/usr/bin/perl"),
	[]byte("#!/usr/bin/sh"),
}

// validateShebang verifies a real interpreter shebang line terminated by LF
// followed by at least 16 bytes of printable ASCII script content.
func validateShebang(b []byte) bool {
	matched := false
	for _, p := range shebangPrefixes {
		if bytes.HasPrefix(b, p) {
			matched = true
			break
		}
	}
	if !matched {
		return false
	}
	nl := bytes.IndexByte(b[:min(len(b), 128)], '\n')
	if nl < 0 || nl+17 > len(b) {
		return false
	}
	for _, c := range b[:nl] {
		if c != '\r' && (c < 0x20 || c > 0x7e) {
			return false
		}
	}
	for _, c := range b[nl+1 : nl+17] {
		if !isPrintableASCII(c) {
			return false
		}
	}
	return true
}

func isPrintableASCII(c byte) bool {
	return (c >= 0x20 && c <= 0x7e) || c == '\t' || c == '\n' || c == '\r'
}

// findPrintableRun finds the first contiguous run of at least minLen printable
// ASCII bytes that contains at least one minLen-byte window resembling
// cleartext or encoded payload data (high local diversity and Shannon entropy,
// without stride-2 or stride-4 float exponent-lane dominance).
func findPrintableRun(data []byte, minLen, minDistinct int) (start, length int) {
	runStart := -1
	for i := 0; i <= len(data); i++ {
		if i < len(data) && isPrintableASCII(data[i]) {
			if runStart < 0 {
				runStart = i
			}
			continue
		}
		if runStart >= 0 {
			n := i - runStart
			if n >= minLen {
				if off, ok := findPayloadWindow(data[runStart:i], minLen, minDistinct); ok {
					if off == 0 {
						return runStart, n
					}
					return runStart + off, minLen
				}
			}
			runStart = -1
		}
	}
	return -1, 0
}

// findPayloadWindow slides a winLen window across a printable ASCII run in
// half-window steps (plus the trailing window) so a real payload embedded
// inside a long benign scale run cannot hide behind low-entropy neighbors.
func findPayloadWindow(run []byte, winLen, minDistinct int) (int, bool) {
	if len(run) < winLen {
		return -1, false
	}
	step := winLen / 2
	if step < 1 {
		step = 1
	}
	for off := 0; off+winLen <= len(run); off += step {
		if isPayloadLikeASCII(run[off:off+winLen], minDistinct) {
			return off, true
		}
	}
	tail := len(run) - winLen
	if tail%step != 0 && isPayloadLikeASCII(run[tail:tail+winLen], minDistinct) {
		return tail, true
	}
	return -1, false
}

// isPayloadLikeASCII distinguishes cleartext/code/base64/hex payloads from
// structured numeric tensors that happen to map into printable ASCII bytes
// (such as F8_E8M0 MXFP8 block exponent scales or clustered BF16/F16/F32
// normalization weights).
func isPayloadLikeASCII(w []byte, minDistinct int) bool {
	var freq [128]int
	distinct := 0
	for _, c := range w {
		if c >= 128 {
			return false
		}
		if freq[c] == 0 {
			distinct++
		}
		freq[c]++
	}
	if distinct < minDistinct {
		return false
	}
	var ent float64
	invN := 1.0 / float64(len(w))
	for _, c := range freq {
		if c > 0 {
			p := float64(c) * invN
			ent -= p * math.Log2(p)
		}
	}
	if ent < weightMinASCIIEnt {
		return false
	}
	// Reject periodic float exponent lanes: clustered BF16/F16 weights put
	// nearly every even or odd byte into 1-2 exponent values (e.g. 0x3d '='),
	// and clustered F32 weights do the same on one mod-4 lane (e.g. 0x38..0x3f).
	if hasDominantLane(w, 2, 0.85) || hasDominantLane(w, 4, 0.90) {
		return false
	}
	return matchesPayloadAlphabet(w, ent)
}

// matchesPayloadAlphabet requires a printable ASCII window to resemble an
// actual payload encoding (hex, base64/base64url, or cleartext prose/code)
// rather than raw Gaussian BF16 mantissa bytes extracted into u16-low-byte
// (e.g. 570 consecutive LayerNorm weights around ~10.0 whose low bytes fall
// mostly in 'G'..'Z' and '[\]^_`' with zero whitespace and zero digits) or
// positive F8_E4M3 block weight_scale tensors in ModelOpt NVFP4 checkpoints
// (whose scales cluster across 0x44..0x7e, hitting 'A'..'Z', '[\]^_`', and
// 'a'..'z' with heavy '\', '^', '`' density and zero low-ASCII delimiters).
func matchesPayloadAlphabet(w []byte, ent float64) bool {
	n := len(w)
	var ws, lower, upper, digit, hexOK, b64OK, coreSyntax, lowSyntax, lowNoise, rareNoise int
	for _, c := range w {
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			ws++
			hexOK++
			b64OK++
		case c >= 'a' && c <= 'z':
			lower++
			b64OK++
			if c <= 'f' {
				hexOK++
			}
		case c >= 'A' && c <= 'Z':
			upper++
			b64OK++
			if c <= 'F' {
				hexOK++
			}
		case c >= '0' && c <= '9':
			digit++
			hexOK++
			b64OK++
		case c == '+' || c == '/' || c == '=' || c == '_' || c == '-':
			b64OK++
			if c == '/' {
				coreSyntax++
				lowSyntax++
			} else if c == '=' {
				lowSyntax++
			}
		case c == '(' || c == ')' || c == '.' || c == ',' || c == '"' || c == '\'':
			coreSyntax++
			lowSyntax++
		case c == ':' || c == ';' || c == '<' || c == '>':
			lowSyntax++
		case c == '!' || c == '#' || c == '$' || c == '%' || c == '&' || c == '*':
			lowNoise++
		case c == '\\' || c == '^' || c == '`' || c == '~':
			rareNoise++
		}
	}
	// 1. Pure hex payload (e.g. hex-encoded shellcode or binary).
	if hexOK == n && ent >= 3.2 {
		return true
	}
	// 2. Pure Base64 / Base64url payload with all three alphanumeric classes
	// (uppercase, lowercase, and >= 2% digits). Real Base64 of binary,
	// compressed, or text data contains ~9-16% digits, whereas F8_E4M3
	// attention weight_scale tensors spanning 0x47..0x73 ('G'..'Z', '_',
	// 'a'..'s') have 0 digits.
	if b64OK == n && ent >= 4.0 && upper > 0 && lower > 0 && digit*50 >= n {
		maxClass := max(upper, max(lower, digit))
		if maxClass*100 <= n*85 {
			return true
		}
	}
	// 3. Cleartext prose, shell/Python/JS script, JSON, or URL list:
	// reject numeric F8_E4M3 scale bands heavy in ASCII-bridge characters
	// ('\', '^', '`', '~') or lacking letters/low-ASCII delimiters.
	if rareNoise*10 > n {
		return false
	}
	// Spaced prose/code/data: >= 2% whitespace plus real letter density
	// (>= 20% lowercase, or >= 50% uppercase with >= 4% whitespace).
	if ws*50 >= n && (lower*5 >= n || (upper*2 >= n && ws*25 >= n)) {
		return true
	}
	// Minified zero-space code, JSON, or URL list: >= 20% lowercase,
	// lowercase letters outnumbering digits (rejecting digit-dominated BF16
	// AdaLN modulation mantissa soups in u32-low-byte where 50%+ of bytes
	// fall in '0'..'9'; pure hex and Base64 are already handled by rules 1
	// and 2), >= 10% low-ASCII code/data delimiters (0x22..0x3e), >= 6% core
	// code punctuation in 0x22..0x2f ('(', ')', '.', ',', '"', '\'', '/'),
	// core punctuation at least 3x non-delimiter low-ASCII symbols
	// ('!', '#', '$', '%', '&', '*'), and interleaved lowercase/delimiter
	// density across at least 3 of 4 128-byte quarters (rejecting
	// row-clustered BF16 AdaLN cross-attention weights where adjacent rows
	// occupy distinct ASCII bands such as '--0', 'P..V', and 'a..g', #454).
	if lower*5 >= n && lower > digit && lowSyntax*10 >= n && coreSyntax*100 >= n*6 && coreSyntax >= lowNoise*3 && hasInterleavedCodeQuarters(w) {
		return true
	}
	return false
}

// hasInterleavedCodeQuarters reports whether at least 3 of the 4 equal
// quarters of w each contain both lowercase letters (>= 12.5%) and low-ASCII
// code/data delimiters (>= 3.125%). Real minified JS, Python, JSON, URLs, and
// shell payloads interleave identifiers and delimiters throughout the window
// (typically 4/4 quarters), whereas row-clustered BF16 projection weights
// separate punctuation-band rows from letter-band rows across 128-element
// blocks (#454).
func hasInterleavedCodeQuarters(w []byte) bool {
	qLen := len(w) / 4
	if qLen == 0 {
		return false
	}
	interleaved := 0
	for q := 0; q < 4; q++ {
		seg := w[q*qLen : (q+1)*qLen]
		var qLower, qLowSyntax int
		for _, c := range seg {
			switch {
			case c >= 'a' && c <= 'z':
				qLower++
			case c == '(' || c == ')' || c == '.' || c == ',' || c == '"' || c == '\'' ||
				c == '/' || c == '=' || c == ':' || c == ';' || c == '<' || c == '>':
				qLowSyntax++
			}
		}
		if qLower*8 >= qLen && qLowSyntax*32 >= qLen {
			interleaved++
		}
	}
	return interleaved >= 3
}

// hasDominantLane reports whether any phase k in [0, stride) has its top-2
// most frequent byte values covering at least threshold of that lane.
func hasDominantLane(w []byte, stride int, threshold float64) bool {
	for k := 0; k < stride; k++ {
		var freq [128]int
		laneLen := 0
		for i := k; i < len(w); i += stride {
			freq[w[i]]++
			laneLen++
		}
		if laneLen == 0 {
			continue
		}
		top1, top2 := 0, 0
		for _, c := range freq {
			if c >= top1 {
				top2 = top1
				top1 = c
			} else if c > top2 {
				top2 = c
			}
		}
		if float64(top1+top2) >= threshold*float64(laneLen) {
			return true
		}
	}
	return false
}
