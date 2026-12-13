package airlock

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"

	"github.com/defilantech/socair/internal/checks/provenance"
	"github.com/defilantech/socair/internal/diskfree"
	"github.com/defilantech/socair/internal/modeldir"
	"github.com/defilantech/socair/internal/ollama"
)

// IngestOllama resolves an Ollama model reference (such as "llama3.2:latest")
// from ollamaDir (defaulting to ollama.DefaultDir()), verifies every blob's
// size and SHA-256 digest against the Ollama manifest, and stages the model
// as a model directory under <store>/incoming/<manifest digest>/<name>/
// beside a provenance.json recording the manifest digest.
//
// Any blob whose content does not match its manifest digest is refused and
// logged before anything reaches incoming/.
func IngestOllama(s *Store, ollamaDir, rawRef string) (Event, string, error) {
	fail := func(msg string) (Event, string, error) {
		e := Event{Action: ActionIngest, Outcome: OutcomeRefused, Source: "ollama", Repo: rawRef, Detail: msg}
		if s != nil {
			_ = s.Record(e)
		}
		return e, "", fmt.Errorf("%s", msg)
	}

	if s == nil {
		return fail("airlock store is required to stage an Ollama model")
	}
	if ollamaDir == "" {
		ollamaDir = ollama.DefaultDir()
	}
	ref, err := ollama.ParseRef(rawRef)
	if err != nil {
		return fail(err.Error())
	}
	m, _, _, err := ollama.ReadManifest(ollamaDir, ref)
	if err != nil {
		return fail(err.Error())
	}

	tmp, err := s.tmpRoot()
	if err != nil {
		return fail(err.Error())
	}
	var need int64
	if m.Config != nil && m.Config.Size > 0 {
		need = m.Config.Size
	}
	for _, l := range m.Layers {
		if l.Size <= 0 {
			continue
		}
		if l.Size > math.MaxInt64-need {
			need = math.MaxInt64
			break
		}
		need += l.Size
	}
	if err := diskfree.Need(tmp, need); err != nil {
		return fail(err.Error())
	}

	work, err := os.MkdirTemp(tmp, "ollama-")
	if err != nil {
		return fail(err.Error())
	}
	defer removeTree(work)

	name := ref.SafeDirName()
	if err := validFileName(name); err != nil {
		return fail(err.Error())
	}
	if err := notEvidenceName(name); err != nil {
		return fail(err.Error())
	}
	tree := filepath.Join(work, name)

	mat, err := ollama.Materialize(ollamaDir, ref, tree)
	if err != nil {
		return fail(err.Error())
	}

	var files []modeldir.File
	for _, f := range mat.Files {
		files = append(files, modeldir.File{
			Path:   f.Name,
			SHA256: f.SHA256,
			Size:   f.Size,
		})
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	if err := sameTree(tree, files); err != nil {
		return fail(err.Error())
	}
	digest := modeldir.Digest(files)

	stage := s.StagingPath(digest)
	if err := os.MkdirAll(stage, 0o755); err != nil {
		return fail(err.Error())
	}
	stagedDir := filepath.Join(stage, name)
	if err := replaceDir(tree, stagedDir, tmp); err != nil {
		return fail("stage: " + err.Error())
	}

	prov := provenance.Manifest{
		ArtifactSHA256: digest,
		RepoURL:        "ollama://" + ref.FullString(),
		CommitOrTag:    ref.Tag,
		CommitSHA:      mat.ManifestSHA256,
		Source:         "airlock ingest --ollama",
	}
	b, err := json.MarshalIndent(prov, "", "  ")
	if err != nil {
		return fail(err.Error())
	}
	if err := writeBytes(stage, filepath.Join(stage, ProvenanceFile), b); err != nil {
		return fail("write provenance manifest: " + err.Error())
	}

	detail := fmt.Sprintf("ollama model %s (manifest sha256:%s), %d verified files, %d bytes, staged at %s",
		ref.String(), mat.ManifestSHA256[:12], len(files), mat.TotalBytes, stagedDir)
	e := Event{
		Action:  ActionIngest,
		Outcome: OutcomeOK,
		Source:  "ollama",
		Repo:    ref.FullString(),
		SHA256:  digest,
		Detail:  detail,
	}
	if err := s.Record(e); err != nil {
		return e, stagedDir, err
	}
	return e, stagedDir, nil
}
