package engine

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/defilantech/socair/internal/checks/inventory"
	"github.com/defilantech/socair/internal/diskfree"
	"github.com/defilantech/socair/internal/gguf/gguftest"
	"github.com/defilantech/socair/internal/modeldir"
	"github.com/defilantech/socair/internal/onnx/onnxtest"
	"github.com/defilantech/socair/internal/openvino/openvinotest"
	"github.com/defilantech/socair/internal/report"
	"github.com/defilantech/socair/internal/safetensors/safetensorstest"
	"github.com/defilantech/socair/internal/tensors"
	"github.com/defilantech/socair/internal/tier2"
)

func parityStart() time.Time { return time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC) }

func reportParityJSON(t *testing.T, d *report.Document) []byte {
	t.Helper()
	x := *d
	x.Scope.ScanEndUTC = ""
	b, err := json.Marshal(&x)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func scanParity(t *testing.T, dir string, refs *references) {
	t.Helper()
	if refs == nil {
		refs = &references{}
	}
	start := parityStart()
	got, err := scanDir(dir, start, refs, Inputs{noEnv: true}, nil, nil)
	if err != nil {
		t.Fatalf("streaming scan: %v", err)
	}
	want, err := scanDirFull(dir, start, refs, Inputs{noEnv: true}, nil, nil)
	if err != nil {
		t.Fatalf("full scan: %v", err)
	}
	g := reportParityJSON(t, got)
	w := reportParityJSON(t, want)
	if !bytes.Equal(g, w) {
		t.Fatalf("streaming report differs from full-snapshot report:\nstream: %s\nfull:   %s", g, w)
	}
}

func TestDirectoryScanStreamingMatchesFullSnapshot(t *testing.T) {
	gap := safetensorstest.BuildWithDataLen(nil, []safetensorstest.TensorSpec{
		{Name: "w", Start: 0, End: 64, Dtype: "F32", Shape: []int64{16}}}, 4096)
	cases := map[string]func(t *testing.T) string{
		"clean repo": func(t *testing.T) string { return modelRepo(t, nil) },
		"malformed shard": func(t *testing.T) string {
			return modelRepo(t, map[string]string{"model-2.safetensors": string(gap)})
		},
		"index agrees": func(t *testing.T) string {
			return modelRepo(t, map[string]string{
				"model.safetensors.index.json": `{"weight_map":{"model.embed_tokens.weight":"model.safetensors","model.norm.weight":"model.safetensors"}}`,
			})
		},
		"index disagrees": func(t *testing.T) string {
			return modelRepo(t, map[string]string{
				"model.safetensors.index.json": `{"weight_map":{"model.embed_tokens.weight":"model.safetensors","lm_head.weight":"model.safetensors"}}`,
			})
		},
		"gguf clean": func(t *testing.T) string {
			d := modelRepo(t, nil)
			if err := os.WriteFile(filepath.Join(d, "model-Q5_K_M.gguf"), gguftest.BuildGGUF(gguftest.Clean()), 0o644); err != nil {
				t.Fatal(err)
			}
			return d
		},
		"gguf templates and license": func(t *testing.T) string {
			kvs := gguftest.WithMeta("tokenizer.chat_template", gguftest.Str("tokenizer.chat_template", "{% for m in messages %}{{ m['content'] }}{% endfor %}"))
			kvs = append(kvs, gguftest.WithMeta("general.license", gguftest.Str("general.license", "apache-2.0"))...)
			d := modelRepo(t, nil)
			if err := os.WriteFile(filepath.Join(d, "model-Q5_K_M.gguf"), gguftest.BuildGGUF(kvs), 0o644); err != nil {
				t.Fatal(err)
			}
			return d
		},
		"pickle disguised as text": func(t *testing.T) string {
			return modelRepo(t, map[string]string{"notes.txt": string(posixSystemPickle)})
		},
		"torch zip": func(t *testing.T) string {
			return modelRepo(t, map[string]string{"pytorch_model.bin": torchSave(t, cpythonStateDict, "little")})
		},
		"numpy array": func(t *testing.T) string {
			return modelRepo(t, map[string]string{"embeddings.npy": npyBytes(4, "")})
		},
		"openvino pair": func(t *testing.T) string { return irRepo(t, openvinotest.Clean(), nil) },
		"openvino pickle bin": func(t *testing.T) string {
			m := openvinotest.Clean()
			gadget := "\x80\x02cposix\nsystem\nX\x15\x00\x00\x00echo socair-benchmark\x85R."
			m.Bin = []byte(gadget)
			return irRepo(t, m, nil)
		},
		"onnx external": func(t *testing.T) string {
			return onnxRepo(t, withExternal("onnx_data"), map[string]string{"onnx/onnx_data": string(make([]byte, 16))})
		},
		"onnx clean": func(t *testing.T) string { return onnxRepo(t, onnxtest.Clean(), nil) },
		"nested files": func(t *testing.T) string {
			return modelRepo(t, map[string]string{
				"sub/extra.bin":     string(posixSystemPickle),
				"configs/ssrf.json": `{"url":"http://169.254.169.254/latest/meta-data"}`,
				"SHA256SUMS":        strings.Repeat("0", 64) + "  ./model.safetensors\n",
				"unrelated.zip":     "PK\x03\x04not zip",
			})
		},
		"tekken tokenizer": func(t *testing.T) string {
			return dirWithTokenizer(t, "tekken.json", []byte(tekkenCleanJSON))
		},
		"sentencepiece tokenizer": func(t *testing.T) string {
			return dirWithTokenizer(t, "tokenizer.model", spTestUnigram())
		},
		"tekken tampered": func(t *testing.T) string {
			return dirWithTokenizer(t, "tekken.json", []byte(tekkenDuplicateRankJSON))
		},
	}
	for name, mk := range cases {
		t.Run(name, func(t *testing.T) {
			scanParity(t, mk(t), nil)
		})
	}
}

func TestDirectoryScanStreamingMatchesFullWithOMSSignature(t *testing.T) {
	for _, c := range []struct{ dir, keys string }{{"key256", "p256.pub"}, {"shards", "p256.pub"}} {
		t.Run(c.dir, func(t *testing.T) {
			publisherEnv(t, c.keys, "")
			dir := vectorCopy(t, c.dir)
			start := parityStart()
			refs := &references{}
			got, err := scanDir(dir, start, refs, Inputs{noEnv: true}, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			want, err := scanDirFull(dir, start, refs, Inputs{noEnv: true}, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			g := reportParityJSON(t, got)
			w := reportParityJSON(t, want)
			if !bytes.Equal(g, w) {
				t.Fatalf("OMS %s: streaming report differs from full", c.dir)
			}
		})
	}
}

func TestDirectoryStreamFallbackStrategies(t *testing.T) {
	plan := func(paths ...string) *modeldir.Plan {
		var p modeldir.Plan
		for _, rel := range paths {
			p.Files = append(p.Files, modeldir.File{Path: rel, Role: modeldir.Classify(rel, false), Size: 1})
		}
		return &p
	}
	if got := dirNeedsFullSnapshot(plan("model.safetensors"), &references{}, nil); got != "" {
		t.Fatalf("plain safetensors should stream, got fallback %q", got)
	}
	if got := dirNeedsFullSnapshot(plan("model.safetensors"), &references{}, &tier2.Config{}); got == "" {
		t.Fatal("Tier 2 must fall back to the full snapshot")
	}
	if got := dirNeedsFullSnapshot(plan("model.onnx"), &references{}, nil); got == "" {
		t.Fatal("ONNX must fall back to the full snapshot")
	}
	ref := &references{tensorRef: &tensorReference{modelPath: "/tmp/ref.safetensors"}}
	if got := dirNeedsFullSnapshot(plan("model.safetensors"), ref, nil); got == "" {
		t.Fatal("a tensor reference model path must fall back")
	}
	ref = &references{tensorRef: &tensorReference{manifest: &tensors.Manifest{}}}
	if got := dirNeedsFullSnapshot(plan("model.safetensors"), ref, nil); got != "" {
		t.Fatal("a tensor reference manifest should stream")
	}
	ref = &references{lineageFPs: []*tensors.LineageFingerprint{{}}}
	if got := dirNeedsFullSnapshot(plan("model.safetensors"), ref, nil); got == "" {
		t.Fatal("feed lineage fingerprints must fall back")
	}
}

func scratchPeak(t *testing.T, root string) int64 {
	t.Helper()
	var total int64
	err := filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if !info.IsDir() {
			total += info.Size()
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return total
}

func TestDirectoryStreamPeakScratch(t *testing.T) {
	dir := t.TempDir()
	shards := []string{"model-00001.safetensors", "model-00002.safetensors", "model-00003.safetensors"}
	var shardTotal, maxShard int64
	for _, name := range shards {
		body := safetensorstest.BuildWithDataLen(nil, []safetensorstest.TensorSpec{
			{Name: "w", Start: 0, End: 64, Dtype: "F32", Shape: []int64{16}}}, 4096)
		if err := os.WriteFile(filepath.Join(dir, name), body, 0o644); err != nil {
			t.Fatal(err)
		}
		shardTotal += int64(len(body))
		if int64(len(body)) > maxShard {
			maxShard = int64(len(body))
		}
	}
	cfg := []byte(`{"model_type":"llama"}`)
	if err := os.WriteFile(filepath.Join(dir, "config.json"), cfg, 0o644); err != nil {
		t.Fatal(err)
	}
	scratch := t.TempDir()
	t.Setenv("SOCAIR_SCAN_TMP", scratch)
	retained := int64(len(cfg))
	var peak int64
	calls := 0
	afterShardCopy = func(string) {
		calls++
		if got := scratchPeak(t, scratch); got > peak {
			peak = got
		}
	}
	t.Cleanup(func() { afterShardCopy = nil })
	d, err := scanDir(dir, parityStart(), &references{}, Inputs{noEnv: true}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if d.Artifact.SHA256 == "" || calls != len(shards) {
		t.Fatalf("subject %q, shard copies %d, want %d", d.Artifact.SHA256, calls, len(shards))
	}
	if peak > retained+maxShard {
		t.Fatalf("peak scratch %d bytes, want at most retained+max shard %d (whole directory %d)", peak, retained+maxShard, retained+shardTotal)
	}
	if left, _ := os.ReadDir(scratch); len(left) != 0 {
		t.Fatalf("scratch left behind: %v", left)
	}
}

func TestDirectoryStreamRefusesShortVolumeAtPeak(t *testing.T) {
	dir := t.TempDir()
	body := safetensorstest.BuildWithDataLen(nil, []safetensorstest.TensorSpec{
		{Name: "w", Start: 0, End: 64, Dtype: "F32", Shape: []int64{16}}}, 4096)
	for _, name := range []string{"model.safetensors", "model-2.safetensors"} {
		if err := os.WriteFile(filepath.Join(dir, name), body, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	cfg := []byte(`{"model_type":"llama"}`)
	if err := os.WriteFile(filepath.Join(dir, "config.json"), cfg, 0o644); err != nil {
		t.Fatal(err)
	}
	peak := int64(len(body) + len(cfg))
	total := int64(len(body)*2 + len(cfg))
	if peak >= total {
		t.Fatalf("test fixture peak %d must be less than total %d", peak, total)
	}
	scratch := t.TempDir()
	t.Setenv("SOCAIR_SCAN_TMP", scratch)
	prev := diskfree.Available
	t.Cleanup(func() { diskfree.Available = prev })

	// Refused when the volume cannot hold retained + largest shard.
	diskfree.Available = func(string) (uint64, bool) { return uint64(peak - 1), true }
	_, err := scanDir(dir, parityStart(), &references{}, Inputs{noEnv: true}, nil, nil)
	var short *diskfree.ShortError
	if !errors.As(err, &short) || !strings.Contains(err.Error(), "SOCAIR_SCAN_TMP") {
		t.Fatalf("err = %v, want a refusal naming SOCAIR_SCAN_TMP", err)
	}
	if left, _ := os.ReadDir(scratch); len(left) != 0 {
		t.Fatalf("a refused scan left scratch: %v", left)
	}

	// Accepted when the volume holds the peak but not the whole directory.
	diskfree.Available = func(string) (uint64, bool) { return uint64(peak), true }
	if _, err := scanDir(dir, parityStart(), &references{}, Inputs{noEnv: true}, nil, nil); err != nil {
		t.Fatalf("a volume that holds the peak must scan: %v", err)
	}
	if left, _ := os.ReadDir(scratch); len(left) != 0 {
		t.Fatalf("scratch left behind: %v", left)
	}
}

func TestDirectoryShardMutationAfterSnapshot(t *testing.T) {
	dir := modelRepo(t, nil)
	before, _, err := modeldir.Hash(dir)
	if err != nil {
		t.Fatal(err)
	}
	afterShardCopy = func(rel string) {
		if rel == "model.safetensors" {
			_ = os.WriteFile(filepath.Join(dir, rel), safetensorstest.OutOfRangeOffsets(), 0o644)
		}
	}
	t.Cleanup(func() { afterShardCopy = nil })
	d, err := Scan(dir)
	if err != nil {
		t.Fatal(err)
	}
	if d.Artifact.SHA256 != before {
		t.Fatalf("subject %s, want pre-mutation digest %s", d.Artifact.SHA256, before)
	}
	if r := row(d, "Format and structure"); r.Status != report.StatusPass {
		t.Fatalf("structure %s (%s), want PASS from the private copy", r.Status, r.Notes)
	}
}

func TestDirectoryStreamTensorReferenceManifest(t *testing.T) {
	for _, k := range []string{"SOCAIR_FEED", "SOCAIR_DENYLIST", "SOCAIR_TEMPLATE_REFERENCE", "SOCAIR_TOKENIZER_REFERENCE",
		"SOCAIR_LICENSE_POLICY", "SOCAIR_INTAKE_POLICY", "SOCAIR_PROVENANCE", "SOCAIR_TENSOR_REFERENCE"} {
		t.Setenv(k, "")
	}
	dir := modelRepo(t, nil)
	ref := filepath.Join(t.TempDir(), "ref.safetensors")
	body := safetensorstest.Clean()
	if err := os.WriteFile(ref, body, 0o644); err != nil {
		t.Fatal(err)
	}
	m, err := tensors.File(ref, "")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(m)
	manifest := filepath.Join(t.TempDir(), "reviewed.tensors.json")
	if err := os.WriteFile(manifest, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SOCAIR_TENSOR_REFERENCE", manifest)
	start := parityStart()
	refs, err := loadReferences(start)
	if err != nil {
		t.Fatal(err)
	}
	got, err := scanDir(dir, start, refs, Inputs{noEnv: true}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if r := row(got, report.TensorReferenceCheck); r.Status != report.StatusPass {
		t.Fatalf("tensor reference %s: %s", r.Status, r.Notes)
	}
	want, err := scanDirFull(dir, start, refs, Inputs{noEnv: true}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	g := reportParityJSON(t, got)
	w := reportParityJSON(t, want)
	if !bytes.Equal(g, w) {
		t.Fatalf("tensor reference manifest: streaming report differs from full")
	}
}

func TestDirectoryStreamCopyErrorCleansScratch(t *testing.T) {
	dir := t.TempDir()
	body := safetensorstest.BuildWithDataLen(nil, []safetensorstest.TensorSpec{
		{Name: "w", Start: 0, End: 64, Dtype: "F32", Shape: []int64{16}}}, 4096)
	if err := os.WriteFile(filepath.Join(dir, "model.safetensors"), body, 0o644); err != nil {
		t.Fatal(err)
	}
	bad := filepath.Join(dir, "bad.safetensors")
	if err := os.WriteFile(bad, body, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(bad, 0o644) })
	scratch := t.TempDir()
	t.Setenv("SOCAIR_SCAN_TMP", scratch)
	_, err := scanDir(dir, parityStart(), &references{}, Inputs{noEnv: true}, nil, nil)
	if err == nil {
		t.Skip("running as a user that can read a 000 file")
	}
	if !strings.Contains(err.Error(), "bad.safetensors") {
		t.Fatalf("err = %v, want it naming bad.safetensors", err)
	}
	if left, _ := os.ReadDir(scratch); len(left) != 0 {
		t.Fatalf("scratch left behind after error: %v", left)
	}
}

func TestDirectoryStreamOpenVINOPairAndOpenVINOKey(t *testing.T) {
	m := openvinotest.Clean()
	dir := irRepo(t, m, nil)
	scanParity(t, dir, nil)
	// Removing the .bin pairing must not stream validation wrongly: a .bin
	// with no .xml sibling is a normal weight file.
	dir2 := modelRepo(t, map[string]string{"openvino/model.bin": string(openvinotest.Floats(4))})
	scanParity(t, dir2, nil)
}

func TestDirectoryStreamOMSSignatureDecisions(t *testing.T) {
	// Covered end to end by TestOMSSignedDirectoryVerifies; this test pins
	// that both methods produce the same report as the full-snapshot oracle.
	for _, c := range []struct{ dir, keys string }{{"key256", "p256.pub"}, {"shards", "p256.pub"}} {
		t.Run(c.dir, func(t *testing.T) {
			publisherEnv(t, c.keys, "")
			scanParity(t, vectorCopy(t, c.dir), nil)
		})
	}
}

func TestDirectoryScanStreamingMatchesFullWithPolicies(t *testing.T) {
	for _, k := range []string{"SOCAIR_FEED", "SOCAIR_DENYLIST", "SOCAIR_TEMPLATE_REFERENCE", "SOCAIR_TOKENIZER_REFERENCE",
		"SOCAIR_LICENSE_POLICY", "SOCAIR_INTAKE_POLICY", "SOCAIR_PROVENANCE", "SOCAIR_TENSOR_REFERENCE"} {
		t.Setenv(k, "")
	}
	intakePolicy(t, `"allowed_formats": ["safetensors"]`)
	dir := modelRepo(t, map[string]string{"training_args.bin": string(cleanPickle)})
	refs, err := loadReferences(parityStart())
	if err != nil {
		t.Fatal(err)
	}
	scanParity(t, dir, refs)
}

func TestDirectoryStreamRetainsLicenseWeightFile(t *testing.T) {
	dir := modelRepo(t, map[string]string{
		"LICENSE.bin": "Creative Commons Attribution 4.0 International Public License\n",
	})
	scanParity(t, dir, nil)
}

func TestDirectoryStreamRevalidatesSourceAtCopy(t *testing.T) {
	for _, rel := range []string{"config.json", "model.safetensors"} {
		t.Run(rel, func(t *testing.T) {
			dir := modelRepo(t, nil)
			outside := filepath.Join(t.TempDir(), "outside.txt")
			if err := os.WriteFile(outside, []byte("outside the model directory"), 0o644); err != nil {
				t.Fatal(err)
			}
			fired := false
			beforeFileCopy = func(r string) {
				if r != rel || fired {
					return
				}
				fired = true
				src := filepath.Join(dir, filepath.FromSlash(r))
				if err := os.Remove(src); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(outside, src); err != nil {
					t.Fatal(err)
				}
			}
			t.Cleanup(func() { beforeFileCopy = nil })
			_, err := scanDir(dir, parityStart(), &references{}, Inputs{noEnv: true}, nil, nil)
			if err == nil {
				t.Fatal("scan accepted a source replaced by an outside symlink after planning")
			}
			if !strings.Contains(err.Error(), "symlink") && !strings.Contains(err.Error(), "escapes") {
				t.Fatalf("err = %v, want a symlink escape refusal", err)
			}
		})
	}
}

func TestDirectoryStreamCopyErrorOrderMatchesFull(t *testing.T) {
	body := safetensorstest.BuildWithDataLen(nil, []safetensorstest.TensorSpec{
		{Name: "w", Start: 0, End: 64, Dtype: "F32", Shape: []int64{16}}}, 4096)
	dir := modelRepo(t, map[string]string{
		"a.safetensors": string(body),
		"z.txt":         "unreadable",
	})
	for _, n := range []string{"a.safetensors", "z.txt"} {
		p := filepath.Join(dir, n)
		if err := os.Chmod(p, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(p, 0o644) })
	}
	_, streamErr := scanDir(dir, parityStart(), &references{}, Inputs{noEnv: true}, nil, nil)
	_, fullErr := scanDirFull(dir, parityStart(), &references{}, Inputs{noEnv: true}, nil, nil)
	if streamErr == nil || fullErr == nil {
		t.Skip("running as a user that can read a 000 file")
	}
	if streamErr.Error() != fullErr.Error() {
		t.Fatalf("streaming copy error %q differs from full %q", streamErr, fullErr)
	}
	if !strings.Contains(streamErr.Error(), "a.safetensors") {
		t.Fatalf("err = %v, want it naming a.safetensors", streamErr)
	}
}

func TestDirectoryStreamOpenVINOCaseVariantsShareBin(t *testing.T) {
	m := openvinotest.Clean()
	dir := modelRepo(t, map[string]string{
		"openvino/model.xml": string(m.XML()),
		"openvino/model.XML": string(m.XML()),
		"openvino/model.bin": string(m.Bin),
	})
	entries, err := os.ReadDir(filepath.Join(dir, "openvino"))
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, e := range entries {
		if strings.EqualFold(filepath.Ext(e.Name()), ".xml") {
			n++
		}
	}
	if n != 2 {
		t.Skip("filesystem is case-insensitive")
	}
	scanParity(t, dir, nil)
}

func TestDirectoryStreamRetainedOpenVINOBin(t *testing.T) {
	publisherEnv(t, "", "")
	dir := irRepo(t, openvinotest.Clean(), nil)
	t.Setenv("SOCAIR_OMS_SIGNATURE", filepath.Join(dir, "openvino", "openvino_model.bin"))
	scanParity(t, dir, nil)
}

func TestDirectoryStreamShardsSignatureVerifiesOnce(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell counter helper")
	}
	keylessEnv(t, "verified")
	script, count := countingVerifier(t)
	t.Setenv("SOCAIR_SIGSTORE_VERIFIER", script)
	dir := vectorCopy(t, "keyless")
	writeKeylessShardsBundle(t, dir)
	if _, err := scanDir(dir, parityStart(), &references{}, Inputs{noEnv: true}, nil, nil); err != nil {
		t.Fatal(err)
	}
	calls, err := os.ReadFile(count)
	if err != nil {
		t.Fatalf("keyless verifier did not run: %v", err)
	}
	if got := strings.Count(string(calls), "x"); got != 1 {
		t.Fatalf("keyless verifier ran %d times for a shards-signature fallback, want 1", got)
	}
}

func writeKeylessShardsBundle(t *testing.T, dir string) {
	t.Helper()
	sig := filepath.Join(dir, "model.sig")
	raw, err := os.ReadFile(sig)
	if err != nil {
		t.Fatal(err)
	}
	var bundle map[string]any
	if err := json.Unmarshal(raw, &bundle); err != nil {
		t.Fatal(err)
	}
	env, _ := bundle["dsseEnvelope"].(map[string]any)
	payload, err := base64.StdEncoding.DecodeString(env["payload"].(string))
	if err != nil {
		t.Fatal(err)
	}
	var st map[string]any
	if err := json.Unmarshal(payload, &st); err != nil {
		t.Fatal(err)
	}
	pred, _ := st["predicate"].(map[string]any)
	ser, _ := pred["serialization"].(map[string]any)
	ser["method"] = "shards"
	st["predicate"] = pred
	payload, err = json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	env["payload"] = base64.StdEncoding.EncodeToString(payload)
	bundle["dsseEnvelope"] = env
	raw, err = json.Marshal(bundle)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sig, raw, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestDirectoryStreamRefusesOversizedReplacement(t *testing.T) {
	dir := modelRepo(t, nil)
	scratch := t.TempDir()
	t.Setenv("SOCAIR_SCAN_TMP", scratch)
	beforeFileCopy = func(rel string) {
		if rel != "model.safetensors" {
			return
		}
		p := filepath.Join(dir, rel)
		if err := os.WriteFile(p, []byte(strings.Repeat("x", 1<<20)), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { beforeFileCopy = nil })
	_, err := scanDir(dir, parityStart(), &references{}, Inputs{noEnv: true}, nil, nil)
	if err == nil || !strings.Contains(err.Error(), "changed since planning") {
		t.Fatalf("err = %v, want a refusal naming the changed file", err)
	}
	if left, _ := os.ReadDir(scratch); len(left) != 0 {
		t.Fatalf("scratch left behind: %v", left)
	}
}

func countingVerifier(t *testing.T) (script, count string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("shell counter helper")
	}
	count = filepath.Join(t.TempDir(), "calls")
	script = filepath.Join(t.TempDir(), "verifier.sh")
	body := "#!/bin/sh\n/bin/cat >/dev/null\nprintf 'x\\n' >> '" + count + "'\n" +
		"printf '%s\\n' '{\"state\":\"verified\",\"signer\":\"releases@example.com (https://issuer.example)\",\"detail\":\"fake verified\"}'\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(count, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	return script, count
}

func verifierCalls(t *testing.T, count string) int {
	t.Helper()
	b, err := os.ReadFile(count)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Count(string(b), "x")
}

func TestDirectoryStreamOMSShardsRefusesShortVolumeLikeFull(t *testing.T) {
	for _, tc := range []struct {
		name  string
		below uint64
	}{
		{"free at peak", 0},
		{"free below peak", 1},
		{"free well below peak", 64},
	} {
		t.Run(tc.name, func(t *testing.T) {
			publisherEnv(t, "p256.pub", "")
			scratch := t.TempDir()
			t.Setenv("SOCAIR_SCAN_TMP", scratch)
			dir := vectorCopy(t, "shards")
			body := safetensorstest.BuildWithDataLen(nil, []safetensorstest.TensorSpec{
				{Name: "w", Start: 0, End: 64, Dtype: "F32", Shape: []int64{16}}}, 4096)
			if err := os.WriteFile(filepath.Join(dir, "extra.safetensors"), body, 0o644); err != nil {
				t.Fatal(err)
			}
			plan, err := modeldir.PlanDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			var total, retained, maxShard int64
			for _, f := range plan.Files {
				total += f.Size
				if streamRetains(dir, f) {
					retained += f.Size
				} else if f.Size > maxShard {
					maxShard = f.Size
				}
			}
			peak := retained + maxShard
			if peak >= total || uint64(peak) <= tc.below {
				t.Fatalf("fixture peak %d total %d cannot test below %d", peak, total, tc.below)
			}
			prev := diskfree.Available
			t.Cleanup(func() { diskfree.Available = prev })
			diskfree.Available = func(string) (uint64, bool) { return uint64(peak) - tc.below, true }
			copies := 0
			beforeFileCopy = func(string) { copies++ }
			t.Cleanup(func() { beforeFileCopy = nil })

			d, streamErr := scanDir(dir, parityStart(), &references{}, Inputs{noEnv: true}, nil, nil)
			if copies != 0 {
				t.Fatalf("stream refusal copied %d file(s), want 0", copies)
			}
			if left, _ := os.ReadDir(scratch); len(left) != 0 {
				t.Fatalf("scratch left behind after refusal: %v", left)
			}
			_, fullErr := scanDirFull(dir, parityStart(), &references{}, Inputs{noEnv: true}, nil, nil)
			if streamErr == nil || fullErr == nil {
				t.Fatalf("stream err=%v full err=%v (doc %v), want both refused", streamErr, fullErr, d)
			}
			if streamErr.Error() != fullErr.Error() {
				t.Fatalf("stream refusal %q differs from full %q", streamErr, fullErr)
			}
			var short *diskfree.ShortError
			if !errors.As(streamErr, &short) || !strings.Contains(streamErr.Error(), "SOCAIR_SCAN_TMP") {
				t.Fatalf("err = %v, want a refusal naming SOCAIR_SCAN_TMP", streamErr)
			}
		})
	}
}

func TestDirectoryStreamKeylessShardsRefusalCallsVerifierOnce(t *testing.T) {
	keylessEnv(t, "verified")
	script, count := countingVerifier(t)
	t.Setenv("SOCAIR_SIGSTORE_VERIFIER", script)
	scratch := t.TempDir()
	t.Setenv("SOCAIR_SCAN_TMP", scratch)
	dir := vectorCopy(t, "keyless")
	writeKeylessShardsBundle(t, dir)
	body := safetensorstest.BuildWithDataLen(nil, []safetensorstest.TensorSpec{
		{Name: "w", Start: 0, End: 64, Dtype: "F32", Shape: []int64{16}}}, 4096)
	for _, name := range []string{"model-a.safetensors", "model-b.safetensors"} {
		if err := os.WriteFile(filepath.Join(dir, name), body, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	plan, err := modeldir.PlanDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var total, retained, maxShard int64
	for _, f := range plan.Files {
		total += f.Size
		if streamRetains(dir, f) {
			retained += f.Size
		} else if f.Size > maxShard {
			maxShard = f.Size
		}
	}
	peak := retained + maxShard
	if peak >= total {
		t.Fatalf("fixture peak %d must be less than total %d", peak, total)
	}
	prev := diskfree.Available
	t.Cleanup(func() { diskfree.Available = prev })
	diskfree.Available = func(string) (uint64, bool) { return uint64(peak), true }
	copies := 0
	beforeFileCopy = func(string) { copies++ }
	t.Cleanup(func() { beforeFileCopy = nil })

	_, streamErr := scanDir(dir, parityStart(), &references{}, Inputs{noEnv: true}, nil, nil)
	var short *diskfree.ShortError
	if !errors.As(streamErr, &short) {
		t.Fatalf("err = %v, want a refusal", streamErr)
	}
	if copies != 0 {
		t.Fatalf("keyless shards refusal copied %d file(s), want 0", copies)
	}
	if got := verifierCalls(t, count); got != 1 {
		t.Fatalf("keyless verifier ran %d time(s), want 1", got)
	}
	if left, _ := os.ReadDir(scratch); len(left) != 0 {
		t.Fatalf("scratch left behind after refusal: %v", left)
	}
}

func TestDirectoryStreamSignatureErrorRefusesShortVolumeLikeFull(t *testing.T) {
	for _, tc := range []struct {
		name  string
		below uint64
	}{
		{"free at peak", 0},
		{"free below peak", 1},
		{"free well below peak", 64},
	} {
		t.Run(tc.name, func(t *testing.T) {
			publisherEnv(t, "", "")
			badKeys := filepath.Join(t.TempDir(), "missing.pub")
			t.Setenv("SOCAIR_PUBLISHER_KEYS", badKeys)
			scratch := t.TempDir()
			t.Setenv("SOCAIR_SCAN_TMP", scratch)
			dir := modelRepo(t, nil)
			sig, err := os.ReadFile(filepath.Join(omsVectors, "key256", "model.sig"))
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "model.sig"), sig, 0o644); err != nil {
				t.Fatal(err)
			}
			body := safetensorstest.BuildWithDataLen(nil, []safetensorstest.TensorSpec{
				{Name: "w", Start: 0, End: 64, Dtype: "F32", Shape: []int64{16}}}, 4096)
			if err := os.WriteFile(filepath.Join(dir, "model-b.safetensors"), body, 0o644); err != nil {
				t.Fatal(err)
			}
			plan, err := modeldir.PlanDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			var total, retained, maxShard int64
			for _, f := range plan.Files {
				total += f.Size
				if streamRetains(dir, f) {
					retained += f.Size
				} else if f.Size > maxShard {
					maxShard = f.Size
				}
			}
			peak := retained + maxShard
			if peak >= total || uint64(peak) <= tc.below {
				t.Fatalf("fixture peak %d total %d cannot test below %d", peak, total, tc.below)
			}
			prev := diskfree.Available
			t.Cleanup(func() { diskfree.Available = prev })
			diskfree.Available = func(string) (uint64, bool) { return uint64(peak) - tc.below, true }
			copies := 0
			beforeFileCopy = func(string) { copies++ }
			t.Cleanup(func() { beforeFileCopy = nil })

			_, streamErr := scanDir(dir, parityStart(), &references{}, Inputs{noEnv: true}, nil, nil)
			if copies != 0 {
				t.Fatalf("stream refusal copied %d file(s), want 0", copies)
			}
			if left, _ := os.ReadDir(scratch); len(left) != 0 {
				t.Fatalf("scratch left behind after refusal: %v", left)
			}
			_, fullErr := scanDirFull(dir, parityStart(), &references{}, Inputs{noEnv: true}, nil, nil)
			if streamErr == nil || fullErr == nil {
				t.Fatalf("stream err=%v full err=%v, want both refused", streamErr, fullErr)
			}
			if streamErr.Error() != fullErr.Error() {
				t.Fatalf("stream refusal %q differs from full %q", streamErr, fullErr)
			}
		})
	}
}

func TestIndexShardRefsRestrictsHeaderCapture(t *testing.T) {
	dir := t.TempDir()
	index := filepath.Join(dir, "model.safetensors.index.json")
	raw := `{"weight_map":{"a":"model.safetensors","b":"../escape.safetensors","c":"sub/other.safetensors","d":"bad\\name.safetensors","e":"model.safetensors"}}`
	if err := os.WriteFile(index, []byte(raw), 0o644); err != nil {
		t.Fatal(err)
	}
	got := indexShardRefs(index, "model.safetensors.index.json")
	want := map[string]bool{"model.safetensors": true, "sub/other.safetensors": true}
	if len(got) != len(want) {
		t.Fatalf("indexShardRefs = %v, want %v", got, want)
	}
	for _, rel := range got {
		if !want[rel] {
			t.Fatalf("indexShardRefs included %q, want only %v", rel, want)
		}
	}
}

func TestCaptureBeforeOnlyReadsIndexedShards(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "model.safetensors"), safetensorstest.Clean(), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "unrelated.safetensors"), []byte("not safetensors"), 0o644); err != nil {
		t.Fatal(err)
	}
	c := &dirCap{
		streaming:   true,
		wantIndex:   true,
		indexNeeded: map[string]bool{"model.safetensors": true},
		indexHeads:  map[string]indexShardCapture{},
		listing:     map[string]inventory.RepoEntry{},
	}
	at := func(f modeldir.File) string { return filepath.Join(dir, filepath.FromSlash(f.Path)) }
	for _, f := range []modeldir.File{
		{Path: "model.safetensors", Role: modeldir.RoleWeights},
		{Path: "unrelated.safetensors", Role: modeldir.RoleWeights},
	} {
		c.captureBefore(f, at, &fileOutcome{})
	}
	if _, ok := c.indexHeads["unrelated.safetensors"]; ok {
		t.Fatal("captureBefore read the header of an unrelated file")
	}
	cap, ok := c.indexHeads["model.safetensors"]
	if !ok || cap.err != nil || len(cap.tensors) == 0 {
		t.Fatalf("captureBefore indexed shard = %+v, ok=%v; want its tensor names", cap, ok)
	}
}

func tamperShardsSignature(t *testing.T, dir string) {
	t.Helper()
	p := filepath.Join(dir, "model.sig")
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var bundle map[string]any
	if err := json.Unmarshal(raw, &bundle); err != nil {
		t.Fatal(err)
	}
	env, _ := bundle["dsseEnvelope"].(map[string]any)
	sigs, _ := env["signatures"].([]any)
	if len(sigs) == 0 {
		t.Fatal("bundle has no signatures")
	}
	first, _ := sigs[0].(map[string]any)
	if first == nil {
		t.Fatal("bundle signature is not an object")
	}
	first["sig"] = base64.StdEncoding.EncodeToString([]byte("not the signature"))
	sigs[0] = first
	env["signatures"] = sigs
	bundle["dsseEnvelope"] = env
	raw, err = json.Marshal(bundle)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, raw, 0o644); err != nil {
		t.Fatal(err)
	}
}

func shortPeak(t *testing.T, dir string, plan *modeldir.Plan) int64 {
	t.Helper()
	var total, retained, maxShard int64
	for _, f := range plan.Files {
		total += f.Size
		if streamRetains(dir, f) {
			retained += f.Size
		} else if f.Size > maxShard {
			maxShard = f.Size
		}
	}
	peak := retained + maxShard
	if peak >= total {
		t.Fatalf("fixture peak %d must be less than total %d", peak, total)
	}
	return peak
}

func TestDirectoryStreamInvalidOrUntrustedShardsKeepsPeakThreshold(t *testing.T) {
	body := safetensorstest.BuildWithDataLen(nil, []safetensorstest.TensorSpec{
		{Name: "w", Start: 0, End: 64, Dtype: "F32", Shape: []int64{16}}}, 4096)
	for _, tc := range []struct {
		name string
		make func(t *testing.T) string
	}{
		{"untrusted shards", func(t *testing.T) string {
			publisherEnv(t, "", "")
			dir := vectorCopy(t, "shards")
			if err := os.WriteFile(filepath.Join(dir, "extra.safetensors"), body, 0o644); err != nil {
				t.Fatal(err)
			}
			return dir
		}},
		{"invalid shards", func(t *testing.T) string {
			publisherEnv(t, "p256.pub", "")
			dir := vectorCopy(t, "shards")
			tamperShardsSignature(t, dir)
			if err := os.WriteFile(filepath.Join(dir, "extra.safetensors"), body, 0o644); err != nil {
				t.Fatal(err)
			}
			return dir
		}},
		{"invalid keyless shards", func(t *testing.T) string {
			keylessEnv(t, "invalid")
			dir := vectorCopy(t, "keyless")
			writeKeylessShardsBundle(t, dir)
			for _, name := range []string{"model-a.safetensors", "model-b.safetensors"} {
				if err := os.WriteFile(filepath.Join(dir, name), body, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			return dir
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := tc.make(t)
			plan, err := modeldir.PlanDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			peak := shortPeak(t, dir, plan)
			prev := diskfree.Available
			t.Cleanup(func() { diskfree.Available = prev })
			diskfree.Available = func(string) (uint64, bool) { return uint64(peak), true }
			d, err := scanDir(dir, parityStart(), &references{}, Inputs{noEnv: true}, nil, nil)
			if err != nil {
				t.Fatalf("invalid or untrusted shards should keep peak behavior, got %v", err)
			}
			if d == nil {
				t.Fatal("scan returned no report")
			}
		})
	}
}

func TestDirectoryStreamSignatureMutationRefusesShortVolume(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(t *testing.T, dir, path string)
	}{
		{"outside symlink", func(t *testing.T, dir, path string) {
			outside := filepath.Join(t.TempDir(), "outside.sig")
			if err := os.WriteFile(outside, []byte("not a bundle"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(outside, path); err != nil {
				t.Fatal(err)
			}
		}},
		{"fifo", func(t *testing.T, dir, path string) {
			if runtime.GOOS == "windows" {
				t.Skip("mkfifo")
			}
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if err := exec.Command("mkfifo", path).Run(); err != nil {
				t.Skipf("mkfifo unavailable: %v", err)
			}
		}},
		{"replaced file", func(t *testing.T, dir, path string) {
			old := path + ".old"
			if err := os.Rename(path, old); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte("not a bundle"), 0o644); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			publisherEnv(t, "", "")
			scratch := t.TempDir()
			t.Setenv("SOCAIR_SCAN_TMP", scratch)
			dir := modelRepo(t, map[string]string{"model.sig": "not a bundle", "extra.safetensors": string(safetensorstest.Clean())})
			plan, err := modeldir.PlanDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			peak := shortPeak(t, dir, plan)
			if peak <= 64 {
				t.Fatalf("fixture peak %d too small", peak)
			}
			prev := diskfree.Available
			t.Cleanup(func() { diskfree.Available = prev })
			diskfree.Available = func(string) (uint64, bool) { return uint64(peak) - 64, true }
			copies := 0
			beforeFileCopy = func(string) { copies++ }
			t.Cleanup(func() { beforeFileCopy = nil })
			beforeSignaturePreflight = func(string) {
				tc.mutate(t, dir, filepath.Join(dir, "model.sig"))
			}
			t.Cleanup(func() { beforeSignaturePreflight = nil })

			_, err = scanDir(dir, parityStart(), &references{}, Inputs{noEnv: true}, nil, nil)
			var short *diskfree.ShortError
			if !errors.As(err, &short) || !strings.Contains(err.Error(), "SOCAIR_SCAN_TMP") {
				t.Fatalf("err = %v, want a total refusal", err)
			}
			if copies != 0 {
				t.Fatalf("refusal copied %d file(s), want 0", copies)
			}
			if left, _ := os.ReadDir(scratch); len(left) != 0 {
				t.Fatalf("scratch left behind: %v", left)
			}
		})
	}
}

func TestDirectoryStreamExternalKeylessSignatureCountsOnce(t *testing.T) {
	for _, mode := range []string{"verified", "invalid"} {
		t.Run(mode, func(t *testing.T) {
			keylessEnv(t, mode)
			script, count := countingVerifier(t)
			if mode == "invalid" {
				body := "#!/bin/sh\n/bin/cat >/dev/null\nprintf 'x\\n' >> '" + count + "'\n" +
					"printf '%s\\n' '{\"state\":\"invalid\",\"detail\":\"fake invalid\"}'\n"
				if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			t.Setenv("SOCAIR_SIGSTORE_VERIFIER", script)
			scratch := t.TempDir()
			t.Setenv("SOCAIR_SCAN_TMP", scratch)
			dir := vectorCopy(t, "keyless")
			if err := os.Remove(filepath.Join(dir, "model.sig")); err != nil {
				t.Fatal(err)
			}
			bundle := filepath.Join(t.TempDir(), "external.sig")
			raw, err := os.ReadFile(filepath.Join(omsVectors, "keyless", "model.sig"))
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(bundle, raw, 0o644); err != nil {
				t.Fatal(err)
			}
			t.Setenv("SOCAIR_OMS_SIGNATURE", bundle)
			body := safetensorstest.BuildWithDataLen(nil, []safetensorstest.TensorSpec{
				{Name: "w", Start: 0, End: 64, Dtype: "F32", Shape: []int64{16}}}, 4096)
			for _, name := range []string{"model-a.safetensors", "model-b.safetensors"} {
				if err := os.WriteFile(filepath.Join(dir, name), body, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			plan, err := modeldir.PlanDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			peak := shortPeak(t, dir, plan)
			prev := diskfree.Available
			t.Cleanup(func() { diskfree.Available = prev })
			diskfree.Available = func(string) (uint64, bool) { return uint64(peak), true }
			d, err := scanDir(dir, parityStart(), &references{}, Inputs{noEnv: true}, nil, nil)
			if err != nil {
				t.Fatalf("external %s signature scan: %v", mode, err)
			}
			if d == nil {
				t.Fatal("scan returned no report")
			}
			if got := verifierCalls(t, count); got != 1 {
				t.Fatalf("external %s keyless verifier ran %d time(s), want 1", mode, got)
			}
		})
	}
}

func TestDirectoryStreamExternalSignatureMutationIsNotIgnored(t *testing.T) {
	keylessEnv(t, "verified")
	script, count := countingVerifier(t)
	t.Setenv("SOCAIR_SIGSTORE_VERIFIER", script)
	scratch := t.TempDir()
	t.Setenv("SOCAIR_SCAN_TMP", scratch)
	dir := vectorCopy(t, "keyless")
	if err := os.Remove(filepath.Join(dir, "model.sig")); err != nil {
		t.Fatal(err)
	}
	bundle := filepath.Join(t.TempDir(), "external.sig")
	if err := os.WriteFile(bundle, []byte("not a bundle"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SOCAIR_OMS_SIGNATURE", bundle)
	body := safetensorstest.BuildWithDataLen(nil, []safetensorstest.TensorSpec{
		{Name: "w", Start: 0, End: 64, Dtype: "F32", Shape: []int64{16}}}, 4096)
	for _, name := range []string{"model-a.safetensors", "model-b.safetensors"} {
		if err := os.WriteFile(filepath.Join(dir, name), body, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	valid, err := os.ReadFile(filepath.Join(omsVectors, "keyless", "model.sig"))
	if err != nil {
		t.Fatal(err)
	}
	plan, err := modeldir.PlanDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	peak := shortPeak(t, dir, plan)
	prev := diskfree.Available
	t.Cleanup(func() { diskfree.Available = prev })
	diskfree.Available = func(string) (uint64, bool) { return uint64(peak), true }
	mutated := false
	beforeFileCopy = func(string) {
		if mutated {
			return
		}
		mutated = true
		if err := os.WriteFile(bundle, valid, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { beforeFileCopy = nil })

	d, err := scanDir(dir, parityStart(), &references{}, Inputs{noEnv: true}, nil, nil)
	if err != nil {
		t.Fatalf("external signature mutation scan: %v", err)
	}
	if d == nil {
		t.Fatal("scan returned no report")
	}
	if got := verifierCalls(t, count); got != 1 {
		t.Fatalf("keyless verifier ran %d time(s), want 1", got)
	}
	if !strings.Contains(d.Artifact.PublisherSigningState, "OMS") {
		t.Fatalf("publisher signing state %q, want the mutated bundle verified", d.Artifact.PublisherSigningState)
	}
}

func TestDirectoryStreamRootUnrecognizedSignatureChangeIsNotIgnored(t *testing.T) {
	keylessEnv(t, "verified")
	script, count := countingVerifier(t)
	t.Setenv("SOCAIR_SIGSTORE_VERIFIER", script)
	scratch := t.TempDir()
	t.Setenv("SOCAIR_SCAN_TMP", scratch)
	valid, err := os.ReadFile(filepath.Join(omsVectors, "keyless", "model.sig"))
	if err != nil {
		t.Fatal(err)
	}
	initial := bytes.Repeat([]byte(" "), len(valid))
	dir := modelRepo(t, map[string]string{
		"model.sig":         string(initial),
		"extra.safetensors": string(safetensorstest.Clean()),
	})
	plan, err := modeldir.PlanDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	peak := shortPeak(t, dir, plan)
	prev := diskfree.Available
	t.Cleanup(func() { diskfree.Available = prev })
	diskfree.Available = func(string) (uint64, bool) { return uint64(peak), true }
	beforeFileCopy = func(rel string) {
		if rel != "model.sig" {
			return
		}
		if err := os.WriteFile(filepath.Join(dir, rel), valid, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { beforeFileCopy = nil })

	if _, err := scanDir(dir, parityStart(), &references{}, Inputs{noEnv: true}, nil, nil); err != nil {
		t.Fatalf("root signature mutation scan: %v", err)
	}
	if got := verifierCalls(t, count); got != 1 {
		t.Fatalf("keyless verifier ran %d time(s), want 1 after signature content changed", got)
	}
}

func TestDirectoryStreamBlockingVerifierMutationDoesNotRefuseStaleDecision(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell blocking helper")
	}
	if _, err := os.Stat("/bin/sleep"); err != nil {
		t.Skip("/bin/sleep unavailable")
	}
	keylessEnv(t, "verified")
	started := filepath.Join(t.TempDir(), "started")
	count := filepath.Join(t.TempDir(), "calls")
	script := filepath.Join(t.TempDir(), "verifier.sh")
	body := "#!/bin/sh\n/bin/cat >/dev/null\nprintf 'started' > '" + started + "'\n/bin/sleep 0.2\n" +
		"printf 'x\\n' >> '" + count + "'\n" +
		"printf '%s\\n' '{\"state\":\"verified\",\"signer\":\"releases@example.com (https://issuer.example)\",\"detail\":\"fake verified\"}'\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(count, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SOCAIR_SIGSTORE_VERIFIER", script)
	scratch := t.TempDir()
	t.Setenv("SOCAIR_SCAN_TMP", scratch)
	dir := vectorCopy(t, "keyless")
	writeKeylessShardsBundle(t, dir)
	bodySafetensors := safetensorstest.BuildWithDataLen(nil, []safetensorstest.TensorSpec{
		{Name: "w", Start: 0, End: 64, Dtype: "F32", Shape: []int64{16}}}, 4096)
	for _, name := range []string{"model-a.safetensors", "model-b.safetensors"} {
		if err := os.WriteFile(filepath.Join(dir, name), bodySafetensors, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	plan, err := modeldir.PlanDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	peak := shortPeak(t, dir, plan)
	prev := diskfree.Available
	t.Cleanup(func() { diskfree.Available = prev })
	diskfree.Available = func(string) (uint64, bool) { return uint64(peak), true }
	sigPath := filepath.Join(dir, "model.sig")
	info, err := os.Stat(sigPath)
	if err != nil {
		t.Fatal(err)
	}
	type result struct {
		d   *report.Document
		err error
	}
	done := make(chan result, 1)
	go func() {
		d, err := scanDir(dir, parityStart(), &references{}, Inputs{noEnv: true}, nil, nil)
		done <- result{d, err}
	}()
	deadline := time.Now().Add(3 * time.Second)
	for {
		if _, err := os.Stat(started); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("keyless verifier did not start")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if err := os.WriteFile(sigPath, bytes.Repeat([]byte(" "), int(info.Size())), 0o644); err != nil {
		t.Fatal(err)
	}
	select {
	case r := <-done:
		if r.err != nil {
			var short *diskfree.ShortError
			if errors.As(r.err, &short) {
				t.Fatalf("stale preflight decision refused total after signature changed: %v", r.err)
			}
			t.Fatalf("scan err = %v, want report after changed signature", r.err)
		}
		if r.d == nil {
			t.Fatal("scan returned no report")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("scan did not finish")
	}
	if got := verifierCalls(t, count); got != 1 {
		t.Fatalf("keyless verifier ran %d time(s), want 1", got)
	}
}

func TestDirectoryStreamEnvSignatureMutationRefusesShortVolume(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(t *testing.T, path string)
	}{
		{"outside symlink", func(t *testing.T, path string) {
			outside := filepath.Join(t.TempDir(), "outside.sig")
			if err := os.WriteFile(outside, []byte("not a bundle"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(outside, path); err != nil {
				t.Fatal(err)
			}
		}},
		{"fifo", func(t *testing.T, path string) {
			if runtime.GOOS == "windows" {
				t.Skip("mkfifo")
			}
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if err := exec.Command("mkfifo", path).Run(); err != nil {
				t.Skipf("mkfifo unavailable: %v", err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			publisherEnv(t, "", "")
			scratch := t.TempDir()
			t.Setenv("SOCAIR_SCAN_TMP", scratch)
			dir := modelRepo(t, map[string]string{"model.sig": "not a bundle", "extra.safetensors": string(safetensorstest.Clean())})
			sigPath := filepath.Join(dir, "model.sig")
			t.Setenv("SOCAIR_OMS_SIGNATURE", sigPath)
			plan, err := modeldir.PlanDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			peak := shortPeak(t, dir, plan)
			prev := diskfree.Available
			t.Cleanup(func() { diskfree.Available = prev })
			diskfree.Available = func(string) (uint64, bool) { return uint64(peak) - 64, true }
			copies := 0
			beforeFileCopy = func(string) { copies++ }
			t.Cleanup(func() { beforeFileCopy = nil })
			beforeSignaturePreflight = func(string) { tc.mutate(t, sigPath) }
			t.Cleanup(func() { beforeSignaturePreflight = nil })

			_, err = scanDir(dir, parityStart(), &references{}, Inputs{noEnv: true}, nil, nil)
			var short *diskfree.ShortError
			if !errors.As(err, &short) || !strings.Contains(err.Error(), "SOCAIR_SCAN_TMP") {
				t.Fatalf("err = %v, want a total refusal", err)
			}
			if copies != 0 {
				t.Fatalf("refusal copied %d file(s), want 0", copies)
			}
			if left, _ := os.ReadDir(scratch); len(left) != 0 {
				t.Fatalf("scratch left behind: %v", left)
			}
		})
	}
}

func blockingCountingVerifier(t *testing.T) (script, count, started string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("shell blocking helper")
	}
	if _, err := os.Stat("/bin/sleep"); err != nil {
		t.Skip("/bin/sleep unavailable")
	}
	started = filepath.Join(t.TempDir(), "started")
	count = filepath.Join(t.TempDir(), "calls")
	script = filepath.Join(t.TempDir(), "verifier.sh")
	body := "#!/bin/sh\n/bin/cat >/dev/null\nprintf 'started' > '" + started + "'\n/bin/sleep 0.2\n" +
		"printf 'x\\n' >> '" + count + "'\n" +
		"printf '%s\\n' '{\"state\":\"verified\",\"signer\":\"releases@example.com (https://issuer.example)\",\"detail\":\"fake verified\"}'\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(count, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	return script, count, started
}

func waitForFile(t *testing.T, path string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		if _, err := os.Stat(path); err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("file %s did not appear", path)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestDirectoryStreamBlockingVerifierDeletionOrUnreadableRefuses(t *testing.T) {
	for _, target := range []string{"root", "external"} {
		for _, mutate := range []string{"delete", "unreadable"} {
			t.Run(target+"/"+mutate, func(t *testing.T) {
				if mutate == "unreadable" {
					probe := filepath.Join(t.TempDir(), "probe")
					if err := os.WriteFile(probe, []byte("x"), 0o600); err != nil {
						t.Fatal(err)
					}
					if err := os.Chmod(probe, 0o000); err != nil {
						t.Fatal(err)
					}
					_, err := os.ReadFile(probe)
					_ = os.Chmod(probe, 0o600)
					if err == nil {
						t.Skip("user can read a 000 file")
					}
				}
				keylessEnv(t, "verified")
				script, count, started := blockingCountingVerifier(t)
				t.Setenv("SOCAIR_SIGSTORE_VERIFIER", script)
				scratch := t.TempDir()
				t.Setenv("SOCAIR_SCAN_TMP", scratch)
				dir := vectorCopy(t, "keyless")
				sigPath := filepath.Join(dir, "model.sig")
				if target == "external" {
					ext := filepath.Join(t.TempDir(), "external.sig")
					raw, err := os.ReadFile(sigPath)
					if err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(ext, raw, 0o644); err != nil {
						t.Fatal(err)
					}
					if err := os.Remove(sigPath); err != nil {
						t.Fatal(err)
					}
					sigPath = ext
					t.Setenv("SOCAIR_OMS_SIGNATURE", ext)
				}
				body := safetensorstest.BuildWithDataLen(nil, []safetensorstest.TensorSpec{
					{Name: "w", Start: 0, End: 64, Dtype: "F32", Shape: []int64{16}}}, 4096)
				for _, name := range []string{"model-a.safetensors", "model-b.safetensors"} {
					if err := os.WriteFile(filepath.Join(dir, name), body, 0o644); err != nil {
						t.Fatal(err)
					}
				}
				plan, err := modeldir.PlanDir(dir)
				if err != nil {
					t.Fatal(err)
				}
				peak := shortPeak(t, dir, plan)
				prev := diskfree.Available
				t.Cleanup(func() { diskfree.Available = prev })
				diskfree.Available = func(string) (uint64, bool) { return uint64(peak), true }
				type result struct {
					d   *report.Document
					err error
				}
				done := make(chan result, 1)
				go func() {
					d, err := scanDir(dir, parityStart(), &references{}, Inputs{noEnv: true}, nil, nil)
					done <- result{d, err}
				}()
				waitForFile(t, started)
				if mutate == "delete" {
					if err := os.Remove(sigPath); err != nil {
						t.Fatal(err)
					}
				} else {
					if err := os.Chmod(sigPath, 0o000); err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { _ = os.Chmod(sigPath, 0o644) })
				}
				select {
				case r := <-done:
					var short *diskfree.ShortError
					if !errors.As(r.err, &short) {
						t.Fatalf("err = %v, want total refusal for deleted/unreadable signature", r.err)
					}
					if r.err == nil || !strings.Contains(r.err.Error(), "SOCAIR_SCAN_TMP") {
						t.Fatalf("err = %v, want refusal naming SOCAIR_SCAN_TMP", r.err)
					}
				case <-time.After(5 * time.Second):
					t.Fatal("scan did not finish")
				}
				if got := verifierCalls(t, count); got != 1 {
					t.Fatalf("keyless verifier ran %d time(s), want 1", got)
				}
				if left, _ := os.ReadDir(scratch); len(left) != 0 {
					t.Fatalf("scratch left behind: %v", left)
				}
			})
		}
	}
}

func TestDirectoryStreamAliasTargetMutationDuringCopy(t *testing.T) {
	keylessEnv(t, "verified")
	script, count := countingVerifier(t)
	t.Setenv("SOCAIR_SIGSTORE_VERIFIER", script)
	scratch := t.TempDir()
	t.Setenv("SOCAIR_SCAN_TMP", scratch)
	dir := vectorCopy(t, "keyless")
	alias := filepath.Join(dir, "alias.sig")
	if err := os.Symlink("model.sig", alias); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SOCAIR_OMS_SIGNATURE", alias)
	body := safetensorstest.BuildWithDataLen(nil, []safetensorstest.TensorSpec{
		{Name: "w", Start: 0, End: 64, Dtype: "F32", Shape: []int64{16}}}, 4096)
	for _, name := range []string{"model-a.safetensors", "model-b.safetensors"} {
		if err := os.WriteFile(filepath.Join(dir, name), body, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	plan, err := modeldir.PlanDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	peak := shortPeak(t, dir, plan)
	prev := diskfree.Available
	t.Cleanup(func() { diskfree.Available = prev })
	diskfree.Available = func(string) (uint64, bool) { return uint64(peak), true }
	info, err := os.Stat(filepath.Join(dir, "model.sig"))
	if err != nil {
		t.Fatal(err)
	}
	beforeFileCopy = func(rel string) {
		if rel != "model.sig" {
			return
		}
		if err := os.WriteFile(filepath.Join(dir, "model.sig"), bytes.Repeat([]byte(" "), int(info.Size())), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { beforeFileCopy = nil })

	d, err := scanDir(dir, parityStart(), &references{}, Inputs{noEnv: true}, nil, nil)
	if err != nil {
		t.Fatalf("alias target mutation scan: %v", err)
	}
	if d == nil {
		t.Fatal("scan returned no report")
	}
	if strings.Contains(d.Artifact.PublisherSigningState, "OMS") {
		t.Fatalf("publisher signing state %q, want no stale OMS decision after target changed", d.Artifact.PublisherSigningState)
	}
	if got := verifierCalls(t, count); got != 1 {
		t.Fatalf("keyless verifier ran %d time(s), want 1", got)
	}
}

func TestDirectoryUnplannedInsideSignaturePathRefused(t *testing.T) {
	publisherEnv(t, "", "")
	for _, k := range []string{"SOCAIR_SCAN_TMP", "SOCAIR_SIGSTORE_VERIFIER"} {
		t.Setenv(k, "")
	}
	dir := modelRepo(t, map[string]string{".cache/model.sig": "not a bundle"})
	t.Setenv("SOCAIR_OMS_SIGNATURE", filepath.Join(dir, ".cache", "model.sig"))
	if _, err := scanDir(dir, parityStart(), &references{}, Inputs{noEnv: true}, nil, nil); err == nil || !strings.Contains(err.Error(), "not a planned file") {
		t.Fatalf("err = %v, want refusal of unplanned inside signature path", err)
	}
}

func TestDirectoryOutsideSymlinkSignaturePathRefused(t *testing.T) {
	publisherEnv(t, "", "")
	dir := t.TempDir()
	outside := filepath.Join(t.TempDir(), "outside.sig")
	if err := os.WriteFile(outside, []byte("not a bundle"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "model.sig")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SOCAIR_OMS_SIGNATURE", filepath.Join(dir, "model.sig"))
	files := []modeldir.File{{Path: "model.sig", Role: modeldir.RoleOther}}
	if _, err := dirSignatureDecisionAt(dir, t.TempDir(), files, parityStart()); err == nil || !strings.Contains(err.Error(), "does not resolve inside") {
		t.Fatalf("err = %v, want refusal of outside symlink signature path", err)
	}
}

func TestDirectoryStreamBlockingVerifierChangedAndDeletedSignaturesRefuses(t *testing.T) {
	keylessEnv(t, "verified")
	script, count, started := blockingCountingVerifier(t)
	t.Setenv("SOCAIR_SIGSTORE_VERIFIER", script)
	scratch := t.TempDir()
	t.Setenv("SOCAIR_SCAN_TMP", scratch)
	dir := vectorCopy(t, "keyless")
	if err := os.WriteFile(filepath.Join(dir, "result.sigstore"), []byte("not a bundle"), 0o644); err != nil {
		t.Fatal(err)
	}
	body := safetensorstest.BuildWithDataLen(nil, []safetensorstest.TensorSpec{
		{Name: "w", Start: 0, End: 64, Dtype: "F32", Shape: []int64{16}}}, 4096)
	for _, name := range []string{"model-a.safetensors", "model-b.safetensors"} {
		if err := os.WriteFile(filepath.Join(dir, name), body, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	plan, err := modeldir.PlanDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	peak := shortPeak(t, dir, plan)
	prev := diskfree.Available
	t.Cleanup(func() { diskfree.Available = prev })
	diskfree.Available = func(string) (uint64, bool) { return uint64(peak), true }
	sigPath := filepath.Join(dir, "model.sig")
	info, err := os.Stat(sigPath)
	if err != nil {
		t.Fatal(err)
	}
	type result struct {
		d   *report.Document
		err error
	}
	done := make(chan result, 1)
	go func() {
		d, err := scanDir(dir, parityStart(), &references{}, Inputs{noEnv: true}, nil, nil)
		done <- result{d, err}
	}()
	waitForFile(t, started)
	if err := os.WriteFile(sigPath, bytes.Repeat([]byte(" "), int(info.Size())), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "result.sigstore")); err != nil {
		t.Fatal(err)
	}
	select {
	case r := <-done:
		var short *diskfree.ShortError
		if !errors.As(r.err, &short) || !strings.Contains(r.err.Error(), "SOCAIR_SCAN_TMP") {
			t.Fatalf("err = %v, want total refusal", r.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("scan did not finish")
	}
	if got := verifierCalls(t, count); got != 1 {
		t.Fatalf("keyless verifier ran %d time(s), want 1", got)
	}
	if left, _ := os.ReadDir(scratch); len(left) != 0 {
		t.Fatalf("scratch left behind: %v", left)
	}
}
