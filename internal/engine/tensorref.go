package engine

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/defilantech/socair/internal/checks"
	"github.com/defilantech/socair/internal/checks/license"
	"github.com/defilantech/socair/internal/checks/lineage"
	"github.com/defilantech/socair/internal/checks/provenance"
	"github.com/defilantech/socair/internal/checks/tensorref"
	"github.com/defilantech/socair/internal/gguf"
	"github.com/defilantech/socair/internal/hostpath"
	"github.com/defilantech/socair/internal/modeldir"
	"github.com/defilantech/socair/internal/safetensors"
	"github.com/defilantech/socair/internal/tensors"
)

// tensorReference is the model the operator says this artifact should be
// (SOCAIR_TENSOR_REFERENCE): either a socair.tensors/v1 manifest (exact tensor
// fingerprints) or a reference model file/directory (GGUF or safetensors, for
// cross-format / quantized weight-lineage comparison). name is always file name
// and SHA-256, never a host path.
type tensorReference struct {
	manifest  *tensors.Manifest
	modelPath string
	name      string
}

// loadTensorReference reads one manifest file or validates a reference model
// file/directory. A reference that cannot be read stops the scan: the row must
// not quietly lose what it compares with.
func loadTensorReference(p string) (*tensorReference, error) {
	info, err := os.Stat(p)
	if err != nil {
		return nil, fmt.Errorf("%s: %s", filepath.Base(p), hostpath.Reason(err))
	}
	if info.IsDir() {
		digest, files, err := modeldir.Hash(p)
		if err != nil {
			return nil, fmt.Errorf("%s: %s", filepath.Base(p), hostpath.Reason(err))
		}
		hasTensors := false
		for _, f := range files {
			abs := filepath.Join(p, filepath.FromSlash(f.Path))
			if ok, gerr := gguf.IsGGUF(abs); (gerr == nil && ok) || safetensors.IsSafetensors(abs) {
				hasTensors = true
				break
			}
		}
		if !hasTensors {
			return nil, fmt.Errorf("%s: directory holds no GGUF or safetensors files", filepath.Base(p))
		}
		return &tensorReference{
			modelPath: p,
			name:      fmt.Sprintf("%s (sha256 %s)", filepath.Base(p), digest),
		}, nil
	}

	// Peek first byte: JSON object -> socair.tensors/v1 manifest; GGUF or
	// safetensors -> reference model for weight-lineage comparison.
	isModel := false
	if f, oerr := os.Open(p); oerr == nil {
		b, perr := bufio.NewReader(f).Peek(1)
		_ = f.Close()
		if perr == nil && b[0] != '{' {
			if ok, gerr := gguf.IsGGUF(p); (gerr == nil && ok) || safetensors.IsSafetensors(p) {
				isModel = true
			}
		}
	}
	if isModel {
		sha, err := hashFileSHA256(p)
		if err != nil {
			return nil, fmt.Errorf("%s: %s", filepath.Base(p), hostpath.Reason(err))
		}
		return &tensorReference{
			modelPath: p,
			name:      fmt.Sprintf("%s (sha256 %s)", filepath.Base(p), sha),
		}, nil
	}

	files, _, err := readLocal(p, "", tensors.MaxManifestBytes)
	if err != nil {
		return nil, err
	}
	if len(files) != 1 {
		return nil, fmt.Errorf("want one manifest file, found %d", len(files))
	}
	m, err := tensors.Load(files[0].data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", files[0].name, err)
	}
	return &tensorReference{manifest: m, name: files[0].String()}, nil
}

func hashFileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// boundClaim extracts an explicit lineage_claim from a bound provenance
// manifest, or returns nil when no manifest binds or no claim is asserted.
func boundClaim(provOpts provenance.Options) *tensors.ClaimSpec {
	m, unbound := provenance.Bind(provOpts)
	if m == nil || unbound != "" || m.LineageClaim == nil {
		return nil
	}
	return &tensors.ClaimSpec{
		Kind:           m.LineageClaim.Kind,
		Base:           m.LineageClaim.Base,
		AllowedChanged: m.LineageClaim.AllowedChanged,
		MaxChanged:     m.LineageClaim.MaxChanged,
		Parents:        m.LineageClaim.Parents,
	}
}

// tensorRow compares the artifact's tensors with the reference, when one is
// configured (or when a bound provenance manifest asserts an explicit
// lineage_claim). read fingerprints the scanned bytes and is called only then:
// it reads every tensor's data, which no other row does.
func (r *references) tensorRow(artifactPath string, full bool, claim *tensors.ClaimSpec, read func() (*tensors.Manifest, error)) (checks.Result, bool) {
	if r.tensorRef == nil {
		if claim != nil {
			return tensorref.InspectClaimWithoutBase(*claim), true
		}
		return checks.Result{}, false
	}
	if r.tensorRef.modelPath != "" {
		if !full {
			return tensorref.InspectLineageWithClaim(nil, errors.New("a header-only scan reads no tensor data"), "tensor reference "+r.tensorRef.name, claim), true
		}
		rep, err := tensors.CompareLineage(artifactPath, r.tensorRef.modelPath, tensors.LineageOptions{})
		if err != nil {
			err = errors.New(hostpath.Reason(err))
		}
		return tensorref.InspectLineageWithClaim(rep, err, "tensor reference "+r.tensorRef.name, claim), true
	}
	m, err := read()
	return tensorref.InspectWithClaim(m, err, r.tensorRef.manifest, "tensor reference "+r.tensorRef.name, claim), true
}

// lineageRow matches the artifact's weights against compact base-model
// fingerprints carried in a verified feed, when the feed supplies any.
func (r *references) lineageRow(artifactPath string, full bool, bases []license.BaseModel) (checks.Result, bool) {
	if len(r.lineageFPs) == 0 {
		return checks.Result{}, false
	}
	declared := make([]lineage.DeclaredBase, 0, len(bases))
	for _, b := range bases {
		declared = append(declared, lineage.DeclaredBase{
			Name:         b.Name,
			Organization: b.Organization,
			Repo:         b.Repo,
		})
	}
	return lineage.Inspect(artifactPath, full, declared, r.lineageFPs, r.lineageLabel), true
}
