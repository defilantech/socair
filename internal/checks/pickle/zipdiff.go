package pickle

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"fmt"
	"io"

	"github.com/defilantech/socair/internal/checks"
)

// unsupportedArchiveKind names an archive or compression wrapper that is not a
// PyTorch checkpoint format and is not unpacked here (ReversingLabs nullifAI
// used 7z-wrapped pickle payloads under checkpoint extensions to evade static
// scanners).
func unsupportedArchiveKind(head []byte) string {
	switch {
	case bytes.HasPrefix(head, []byte{0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c}):
		return "7z"
	case bytes.HasPrefix(head, []byte{'R', 'a', 'r', '!', 0x1a, 0x07}):
		return "rar"
	case bytes.HasPrefix(head, []byte{0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00}):
		return "xz"
	case bytes.HasPrefix(head, []byte{0x28, 0xb5, 0x2f, 0xfd}):
		return "zstd"
	}
	return ""
}

const (
	zipEOCDSig      = 0x06054b50
	zip64LocSig     = 0x07064b50
	zip64EOCDSig    = 0x06064b50
	zipCDSig        = 0x02014b50
	zipLFHSig       = 0x04034b50
	zipMaxEOCDProbe = 65535 + 22
	zipMaxNameLen   = 65535
)

// findZipEOCD locates the End of Central Directory record near the end of f,
// returning its file offset and raw 22-byte header, or ok=false if none fits.
func findZipEOCD(f io.ReaderAt, size int64) (int64, [22]byte, bool) {
	var zero [22]byte
	if size < 22 {
		return 0, zero, false
	}
	win := size
	if win > zipMaxEOCDProbe {
		win = zipMaxEOCDProbe
	}
	start := size - win
	buf := make([]byte, win)
	n, err := f.ReadAt(buf, start)
	if err != nil && err != io.EOF {
		return 0, zero, false
	}
	buf = buf[:n]
	// Scan backward from the end so a comment containing PK\x05\x06 does not
	// shadow the real EOCD, requiring the declared comment length to land at
	// EOF.
	for i := len(buf) - 22; i >= 0; i-- {
		if binary.LittleEndian.Uint32(buf[i:i+4]) != zipEOCDSig {
			continue
		}
		commentLen := int(binary.LittleEndian.Uint16(buf[i+20 : i+22]))
		if i+22+commentLen == len(buf) {
			var hdr [22]byte
			copy(hdr[:], buf[i:i+22])
			return start + int64(i), hdr, true
		}
	}
	return 0, zero, false
}

// hasZipEOCD reports whether f ends with a valid ZIP End of Central Directory
// record and opens with archive/zip. This catches polyglot ZIP archives with
// prepended bytes before PK\x03\x04, which Python's zipfile and torch.load
// accept while magic-byte-only scanners skip.
func hasZipEOCD(f io.ReaderAt, size int64) bool {
	if _, _, ok := findZipEOCD(f, size); !ok {
		return false
	}
	zr, err := zip.NewReader(f, size)
	return err == nil && len(zr.File) > 0
}

// checkZipDifferentials verifies raw ZIP structure invariants that archive/zip
// normalizes away:
//   - prepended bytes before the archive (polyglot prefix) -> LEAD
//   - Local File Header vs. Central Directory filename or offset mismatch -> FAIL
//   - duplicate Central Directory member names with differing content/offsets -> FAIL
func checkZipDifferentials(f io.ReaderAt, size int64, s *scan) {
	eocdOff, eocd, ok := findZipEOCD(f, size)
	if !ok {
		return
	}
	cdEntries := uint64(binary.LittleEndian.Uint16(eocd[10:12]))
	cdSize := uint64(binary.LittleEndian.Uint32(eocd[12:16]))
	cdDeclaredOff := uint64(binary.LittleEndian.Uint32(eocd[16:20]))
	dirEnd := eocdOff

	// Resolve ZIP64 EOCD when any standard field is saturated.
	if cdEntries == 0xffff || cdSize == 0xffffffff || cdDeclaredOff == 0xffffffff {
		if eocdOff >= 20 {
			var loc [20]byte
			if _, err := f.ReadAt(loc[:], eocdOff-20); err == nil &&
				binary.LittleEndian.Uint32(loc[0:4]) == zip64LocSig {
				z64Off := binary.LittleEndian.Uint64(loc[8:16])
				if z64Off+56 <= uint64(eocdOff) {
					var z64 [56]byte
					if _, err := f.ReadAt(z64[:], int64(z64Off)); err == nil &&
						binary.LittleEndian.Uint32(z64[0:4]) == zip64EOCDSig {
						cdEntries = binary.LittleEndian.Uint64(z64[32:40])
						cdSize = binary.LittleEndian.Uint64(z64[40:48])
						cdDeclaredOff = binary.LittleEndian.Uint64(z64[48:56])
						dirEnd = int64(z64Off)
					}
				}
			}
		}
	}

	if cdEntries > maxEntries || cdSize > uint64(dirEnd) {
		return
	}
	actualCDStart := dirEnd - int64(cdSize)
	if actualCDStart < 0 || uint64(actualCDStart) < cdDeclaredOff {
		s.finding(checks.Fail, "pickle-zip-differential", "central directory",
			"ZIP central directory offset exceeds archive bounds (nullifAI differential)")
		return
	}
	baseOffset := actualCDStart - int64(cdDeclaredOff)
	if baseOffset > 0 {
		s.finding(checks.Lead, "pickle-archive-differential",
			fmt.Sprintf("zip prefix (%d bytes)", baseOffset),
			"prepended bytes before the ZIP archive; polyglot framing can hide a checkpoint from magic-byte scanners")
	}

	type cdSeen struct {
		crc  uint32
		size uint64
		off  int64
	}
	seen := map[string]cdSeen{}
	pos := actualCDStart
	end := actualCDStart + int64(cdSize)
	for count := uint64(0); pos+46 <= end && count < maxEntries; count++ {
		var hdr [46]byte
		if _, err := f.ReadAt(hdr[:], pos); err != nil {
			break
		}
		if binary.LittleEndian.Uint32(hdr[0:4]) != zipCDSig {
			s.finding(checks.Fail, "pickle-zip-differential", fmt.Sprintf("central directory offset %d", pos),
				"corrupt ZIP central directory header signature")
			return
		}
		crc := binary.LittleEndian.Uint32(hdr[16:20])
		comp32 := binary.LittleEndian.Uint32(hdr[20:24])
		uncomp32 := binary.LittleEndian.Uint32(hdr[24:28])
		nameLen := int64(binary.LittleEndian.Uint16(hdr[28:30]))
		extraLen := int64(binary.LittleEndian.Uint16(hdr[30:32]))
		commentLen := int64(binary.LittleEndian.Uint16(hdr[32:34]))
		relOff32 := binary.LittleEndian.Uint32(hdr[42:46])

		entryEnd := pos + 46 + nameLen + extraLen + commentLen
		if entryEnd > end {
			break
		}
		nameBuf := make([]byte, nameLen)
		if _, err := f.ReadAt(nameBuf, pos+46); err != nil {
			break
		}
		cdName := string(nameBuf)

		uncomp64 := uint64(uncomp32)
		relOff := uint64(relOff32)
		if uncomp32 == 0xffffffff || comp32 == 0xffffffff || relOff32 == 0xffffffff {
			extraBuf := make([]byte, extraLen)
			if _, err := f.ReadAt(extraBuf, pos+46+nameLen); err == nil {
				u64, _, r64 := parseZip64Extra(extraBuf, uncomp32 == 0xffffffff, comp32 == 0xffffffff, relOff32 == 0xffffffff)
				if uncomp32 == 0xffffffff {
					uncomp64 = u64
				}
				if relOff32 == 0xffffffff {
					relOff = r64
				}
			}
		}

		if relOff > uint64(size) || baseOffset+int64(relOff)+30 > size {
			s.finding(checks.Fail, "pickle-zip-differential", cdName,
				"ZIP central directory entry points outside the archive")
			pos = entryEnd
			continue
		}
		lfhOff := baseOffset + int64(relOff)
		var lfh [30]byte
		if _, err := f.ReadAt(lfh[:], lfhOff); err != nil ||
			binary.LittleEndian.Uint32(lfh[0:4]) != zipLFHSig {
			s.finding(checks.Fail, "pickle-zip-differential", cdName,
				"ZIP central directory entry does not point to a valid local file header")
			pos = entryEnd
			continue
		}
		lfhNameLen := int64(binary.LittleEndian.Uint16(lfh[26:28]))
		if lfhNameLen > zipMaxNameLen || lfhOff+30+lfhNameLen > size {
			s.finding(checks.Fail, "pickle-zip-differential", cdName,
				"ZIP local file header name runs past archive bounds")
			pos = entryEnd
			continue
		}
		lfhNameBuf := make([]byte, lfhNameLen)
		if _, err := f.ReadAt(lfhNameBuf, lfhOff+30); err != nil {
			pos = entryEnd
			continue
		}
		lfhName := string(lfhNameBuf)
		if lfhName != cdName {
			s.finding(checks.Fail, "pickle-zip-differential",
				fmt.Sprintf("local %q vs central %q", lfhName, cdName),
				"ZIP local file header and central directory disagree on the entry name; scanners and loaders can read different members (nullifAI)")
		}

		if prev, dup := seen[cdName]; dup {
			if prev.crc != crc || prev.size != uncomp64 || prev.off != lfhOff {
				s.finding(checks.Fail, "pickle-zip-differential", cdName,
					"ZIP archive contains duplicate entries with the same name at different locations or contents; readers disagree on which copy executes (nullifAI)")
			}
		} else {
			seen[cdName] = cdSeen{crc: crc, size: uncomp64, off: lfhOff}
		}

		pos = entryEnd
	}
}

func parseZip64Extra(extra []byte, needUncomp, needComp, needRelOff bool) (uncomp, comp, relOff uint64) {
	for len(extra) >= 4 {
		tag := binary.LittleEndian.Uint16(extra[0:2])
		sz := int(binary.LittleEndian.Uint16(extra[2:4]))
		extra = extra[4:]
		if sz > len(extra) {
			return
		}
		if tag == 0x0001 {
			data := extra[:sz]
			if needUncomp && len(data) >= 8 {
				uncomp = binary.LittleEndian.Uint64(data[:8])
				data = data[8:]
			}
			if needComp && len(data) >= 8 {
				comp = binary.LittleEndian.Uint64(data[:8])
				data = data[8:]
			}
			if needRelOff && len(data) >= 8 {
				relOff = binary.LittleEndian.Uint64(data[:8])
			}
			return
		}
		extra = extra[sz:]
	}
	return
}

// hasDangerous reports whether any global in gs is a dangerous or nested loader
// import under verdict.
func hasDangerous(gs []Global) bool {
	for _, g := range gs {
		if Dangerous(g.Module, g.Name) {
			return true
		}
	}
	return false
}
