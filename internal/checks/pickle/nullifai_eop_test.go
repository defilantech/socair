package pickle

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"encoding/binary"
	"strings"
	"testing"

	"github.com/defilantech/socair/internal/checks"
)

// TestEOPPostPayloadCorruptionStaysFail covers Exception-Oriented Programming
// (EOP/EDP) bypasses where an attacker runs a dangerous import/REDUCE early in
// a pickle stream and follows it with malformed opcodes or truncation before
// STOP. CPython executes the payload before raising; Socair must stay FAIL and
// never downgrade to NOT_TESTED or drop the import.
func TestEOPPostPayloadCorruptionStaysFail(t *testing.T) {
	// Protocol 4 payload: posix.system("echo socair") followed by invalid
	// opcode 0xFF and no STOP.
	eopPayload := []byte("\x80\x04\x8c\x05posix\x8c\x06system\x93\x8c\x0becho socair\x85R\xff\xff\xff")

	// 1. Raw pickle stream with post-payload corruption.
	t.Run("raw stream", func(t *testing.T) {
		r := Inspect(writeFixture(t, "eop.pkl", eopPayload))
		if r.Status != checks.Fail {
			t.Fatalf("status = %s (%s), want FAIL", r.Status, r.Notes)
		}
		if !hasPattern(r, "pickle-dangerous-global") {
			t.Fatalf("findings = %+v, want pickle-dangerous-global", r.Findings)
		}
	})

	// 2. Non-.pkl zip member starting with PROTO + EOP corruption before STOP.
	// Falsification: without scanZip's hasDangerous branch, w.pickles == 0 and
	// named == false silently drop all globals from this member.
	t.Run("unnamed zip entry EOP", func(t *testing.T) {
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		w, err := zw.CreateHeader(&zip.FileHeader{Name: "archive/payload.bin", Method: zip.Store})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(eopPayload); err != nil {
			t.Fatal(err)
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		r := Inspect(writeFixture(t, "model.pt", buf.Bytes()))
		if r.Status != checks.Fail {
			t.Fatalf("status = %s (%s), want FAIL", r.Status, r.Notes)
		}
		if !hasPattern(r, "pickle-dangerous-global") {
			t.Fatalf("findings = %+v, want pickle-dangerous-global", r.Findings)
		}
	})

	// 3. Multi-pickle stream (legacy torch.save layout): first 3 pickles are
	// clean (magic, protocol 1001, sys_info), 4th pickle runs posix.system and
	// crashes before STOP.
	// Falsification: without walk.go preserving plausible dangerous globals on
	// pickle 2+, res.pickles > 0 drops one.globals entirely.
	t.Run("multi-pickle 2nd+ stream EOP", func(t *testing.T) {
		var stream bytes.Buffer
		// Clean 1st pickle (empty dict)
		stream.WriteString("\x80\x02}.")
		// 2nd pickle with EOP payload + truncated/invalid tail
		stream.Write(eopPayload)
		r := Inspect(writeFixture(t, "legacy_eop.pt", stream.Bytes()))
		if r.Status != checks.Fail {
			t.Fatalf("status = %s (%s), want FAIL", r.Status, r.Notes)
		}
		if !hasPattern(r, "pickle-dangerous-global") {
			t.Fatalf("findings = %+v, want pickle-dangerous-global", r.Findings)
		}
	})

	// 4. Tar checkpoint entry with EOP corruption before STOP.
	// Falsification: without scanTar preserving EOP entries, w.pickles == 0
	// silently skips the tar member.
	t.Run("tar entry EOP", func(t *testing.T) {
		var buf bytes.Buffer
		tw := tar.NewWriter(&buf)
		if err := tw.WriteHeader(&tar.Header{
			Name:     "pickle",
			Mode:     0o600,
			Size:     int64(len(eopPayload)),
			Typeflag: tar.TypeReg,
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(eopPayload); err != nil {
			t.Fatal(err)
		}
		if err := tw.Close(); err != nil {
			t.Fatal(err)
		}
		r := Inspect(writeFixture(t, "legacy_tar_eop.pt", buf.Bytes()))
		if r.Status != checks.Fail {
			t.Fatalf("status = %s (%s), want FAIL", r.Status, r.Notes)
		}
		if !hasPattern(r, "pickle-dangerous-global") {
			t.Fatalf("findings = %+v, want pickle-dangerous-global", r.Findings)
		}
	})
}

// TestNullifAIArchiveDifferentials covers ReversingLabs nullifAI and ZIP
// parser-differential bypasses: 7z/RAR/XZ/Zstd archive headers under checkpoint
// extensions, prepended polyglot ZIPs, LFH vs. CD filename mismatches, and
// divergent duplicate ZIP entries.
func TestNullifAIArchiveDifferentials(t *testing.T) {
	// 1. 7z / RAR / XZ / Zstd archive wrappers on checkpoint files must raise
	// a LEAD (pickle-archive-differential), never silent NOT_TESTED.
	for name, magic := range map[string][]byte{
		"7z":   append([]byte{0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c, 0x00, 0x04}, make([]byte, 32)...),
		"rar":  append([]byte{'R', 'a', 'r', '!', 0x1a, 0x07, 0x01, 0x00}, make([]byte, 32)...),
		"xz":   append([]byte{0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00}, make([]byte, 32)...),
		"zstd": append([]byte{0x28, 0xb5, 0x2f, 0xfd, 0x24, 0x00}, make([]byte, 32)...),
	} {
		t.Run("wrapper_"+name, func(t *testing.T) {
			p := writeFixture(t, "model.bin", magic)
			r := Inspect(p)
			if r.Status != checks.Lead {
				t.Fatalf("%s: status = %s (%s), want LEAD", name, r.Status, r.Notes)
			}
			if !hasPattern(r, "pickle-archive-differential") {
				t.Fatalf("%s: findings = %+v, want pickle-archive-differential", name, r.Findings)
			}
			if !Holds(p) {
				t.Fatalf("%s: Holds() = false, want true", name)
			}
		})
	}

	// 2. Prepended polyglot ZIP (data before PK\x03\x04): clean payload yields
	// LEAD (pickle-archive-differential); malicious payload inside yields FAIL
	// (pickle-dangerous-global) and Sniff detects it under non-pickle extensions.
	t.Run("polyglot zip with malicious payload", func(t *testing.T) {
		gadget := newPK().global("posix", "system").str("echo socair").raw("\x85").put().raw("R").stop()
		z := torchZip(t, gadget, nil)
		polyglot := append([]byte("POLYGLOT-PREFIX-NOT-ZIP\n"), z...)
		p := writeFixture(t, "disguised.dat", polyglot)
		if got := Sniff(p); !strings.Contains(got, "polyglot zip") {
			t.Fatalf("Sniff = %q, want polyglot zip recognition", got)
		}
		r := Inspect(p)
		if r.Status != checks.Fail {
			t.Fatalf("status = %s (%s), want FAIL", r.Status, r.Notes)
		}
		if !hasPattern(r, "pickle-dangerous-global") {
			t.Fatalf("findings = %+v, want pickle-dangerous-global", r.Findings)
		}
		if !hasPattern(r, "pickle-archive-differential") {
			t.Fatalf("findings = %+v, want pickle-archive-differential for prefix", r.Findings)
		}
	})

	t.Run("polyglot zip with benign torch payload still flags LEAD", func(t *testing.T) {
		z := torchZip(t, stateDict(), map[string][]byte{"0": floats(4)})
		polyglot := append([]byte("PREFIX\x00\x01"), z...)
		r := Inspect(writeFixture(t, "polyglot.pt", polyglot))
		if r.Status != checks.Lead {
			t.Fatalf("status = %s (%s), want LEAD", r.Status, r.Notes)
		}
		if !hasPattern(r, "pickle-archive-differential") {
			t.Fatalf("findings = %+v, want pickle-archive-differential", r.Findings)
		}
	})

	// 3. ZIP Local File Header (LFH) vs Central Directory (CD) filename mismatch.
	// Mutates only the LFH filename in place (same byte length so offsets stay
	// valid for archive/zip, which reads names from CD).
	t.Run("LFH vs CD filename mismatch", func(t *testing.T) {
		z := torchZip(t, stateDict(), map[string][]byte{"0": floats(4)})
		mut := append([]byte(nil), z...)
		needle := []byte("archive/data.pkl")
		idx := bytes.Index(mut, needle)
		if idx < 0 {
			t.Fatalf("could not locate %q in LFH", needle)
		}
		// Change LFH name from "archive/data.pkl" -> "archive/evil.bin" (same length).
		copy(mut[idx:idx+len(needle)], []byte("archive/evil.bin"))
		r := Inspect(writeFixture(t, "lfh_mismatch.pt", mut))
		if r.Status != checks.Fail {
			t.Fatalf("status = %s (%s), want FAIL", r.Status, r.Notes)
		}
		if !hasPattern(r, "pickle-zip-differential") {
			t.Fatalf("findings = %+v, want pickle-zip-differential", r.Findings)
		}
	})

	// 4. Duplicate ZIP entries with the same name and different contents/offsets.
	t.Run("duplicate divergent zip entry", func(t *testing.T) {
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		for _, body := range [][]byte{stateDict(), []byte("\x80\x02).")} {
			w, err := zw.CreateHeader(&zip.FileHeader{Name: "archive/data.pkl", Method: zip.Store})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := w.Write(body); err != nil {
				t.Fatal(err)
			}
		}
		w, _ := zw.CreateHeader(&zip.FileHeader{Name: "archive/data/0", Method: zip.Store})
		_, _ = w.Write(floats(4))
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		r := Inspect(writeFixture(t, "dup_entry.pt", buf.Bytes()))
		if r.Status != checks.Fail {
			t.Fatalf("status = %s (%s), want FAIL", r.Status, r.Notes)
		}
		if !hasPattern(r, "pickle-zip-differential") {
			t.Fatalf("findings = %+v, want pickle-zip-differential", r.Findings)
		}
	})

	// 5. Control: canonical torch.save zip still PASSes with zero differentials.
	t.Run("canonical torch zip control passes", func(t *testing.T) {
		z := torchZip(t, stateDict(), map[string][]byte{"0": floats(4)})
		r := Inspect(writeFixture(t, "clean.pt", z))
		if r.Status != checks.Pass {
			t.Fatalf("canonical torch zip status = %s (%s), want PASS", r.Status, r.Notes)
		}
	})
}

// Sanity test for parseZip64Extra helper.
func TestParseZip64Extra(t *testing.T) {
	var extra bytes.Buffer
	_ = binary.Write(&extra, binary.LittleEndian, uint16(0x0001))
	_ = binary.Write(&extra, binary.LittleEndian, uint16(24))
	_ = binary.Write(&extra, binary.LittleEndian, uint64(111))
	_ = binary.Write(&extra, binary.LittleEndian, uint64(222))
	_ = binary.Write(&extra, binary.LittleEndian, uint64(333))
	u, c, r := parseZip64Extra(extra.Bytes(), true, true, true)
	if u != 111 || c != 222 || r != 333 {
		t.Fatalf("got (%d,%d,%d), want (111,222,333)", u, c, r)
	}
}
