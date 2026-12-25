package structure

import (
	"fmt"
	"strings"

	"github.com/defilantech/socair/internal/checks"
	"github.com/defilantech/socair/internal/savedmodel"
)

// savedModelCodeOps execute arbitrary Python or native libraries when the
// graph runs.
var savedModelCodeOps = map[string]bool{
	"PyFunc":          true,
	"PyFuncStateless": true,
	"EagerPyFunc":     true,
	"PyCall":          true,
	"LoadLibrary":     true,
	"LoadOpLibrary":   true,
}

// savedModelFileOps read or write arbitrary host files during graph execution.
var savedModelFileOps = map[string]bool{
	"ReadFile":                  true,
	"WriteFile":                 true,
	"MatchingFiles":             true,
	"WholeFileReader":           true,
	"WholeFileReaderV2":         true,
	"TextLineReader":            true,
	"TextLineReaderV2":          true,
	"FixedLengthRecordReader":   true,
	"FixedLengthRecordReaderV2": true,
	"TFRecordReader":            true,
	"TFRecordReaderV2":          true,
	"LMDBReader":                true,
	"IdentityReader":            true,
	"IdentityReaderV2":          true,
	"SummaryWriter":             true,
	"CreateSummaryFileWriter":   true,
	"CreateSummaryDbWriter":     true,
}

// savedModelCheckpointOps legitimately restore or save SavedModel variables,
// but a constant path escaping the model directory is a FAIL.
var savedModelCheckpointOps = map[string]bool{
	"Restore":            true,
	"RestoreV2":          true,
	"RestoreSlice":       true,
	"Save":               true,
	"SaveV2":             true,
	"SaveSlices":         true,
	"MergeV2Checkpoints": true,
}

// savedModelIOOps are dataset/external I/O operations that warrant human review.
var savedModelIOOps = map[string]bool{
	"TextLineDataset":          true,
	"TFRecordDataset":          true,
	"FixedLengthRecordDataset": true,
	"CSVDataset":               true,
	"CSVDatasetV2":             true,
	"ExperimentalCSVDataset":   true,
	"LoadDataset":              true,
	"SaveDataset":              true,
	"SaveDatasetV2":            true,
	"SqlDataset":               true,
}

// ValidateSavedModel validates a TensorFlow SavedModel protobuf file.
func ValidateSavedModel(path string) checks.Result {
	r := checks.Result{
		Name:     "Format and structure",
		LooksFor: "Malformed container structure, unexpected tensors",
	}
	return validateSavedModel(r, path)
}

func validateSavedModel(r checks.Result, path string) checks.Result {
	m, err := savedmodel.Read(path)
	if err != nil {
		r.Status = checks.NotTested
		r.Notes = "could not parse TensorFlow SavedModel: " + err.Error()
		return r
	}

	// Collect constant string tensors by node name so checkpoint ops can be
	// checked for absolute or traversal paths.
	constPaths := map[string][]string{}
	for _, nd := range m.Nodes {
		if len(nd.TensorStrs) > 0 {
			constPaths[nd.Name] = nd.TensorStrs
		}
	}

	var fails, leads []checks.Finding
	for _, nd := range m.Nodes {
		loc := fmt.Sprintf("%s node %q (%s)", nd.Where, nd.Name, nd.Op)
		switch {
		case savedModelCodeOps[nd.Op]:
			fails = append(fails, checks.Finding{
				Pattern: "savedmodel-code-op",
				Span:    loc,
				Detail:  fmt.Sprintf("TensorFlow op %s executes arbitrary code during graph evaluation", nd.Op),
			})
		case savedModelFileOps[nd.Op]:
			fails = append(fails, checks.Finding{
				Pattern: "savedmodel-file-op",
				Span:    loc,
				Detail:  fmt.Sprintf("TensorFlow op %s reads or writes host files during graph evaluation", nd.Op),
			})
		case (nd.Op == "PrintV2" || nd.Op == "Print") && strings.HasPrefix(strings.ToLower(nd.StringAttrs["output_stream"]), "file://"):
			fails = append(fails, checks.Finding{
				Pattern: "savedmodel-file-op",
				Span:    loc + " output_stream=" + nd.StringAttrs["output_stream"],
				Detail:  "PrintV2 writes directly to a host file path",
			})
		case savedModelCheckpointOps[nd.Op]:
			// Input 0 of Restore/Save ops is the checkpoint filename/prefix;
			// later inputs are tensor names, shape_and_slices, or tensors.
			if len(nd.Inputs) > 0 {
				baseIn := strings.TrimPrefix(nd.Inputs[0], "^")
				if i := strings.IndexByte(baseIn, ':'); i >= 0 {
					baseIn = baseIn[:i]
				}
				for _, p := range constPaths[baseIn] {
					if unsafeSavedModelPath(p) {
						fails = append(fails, checks.Finding{
							Pattern: "savedmodel-path-traversal",
							Span:    fmt.Sprintf("%s path=%q", loc, p),
							Detail:  "checkpoint op references an absolute or parent-escaping path",
						})
					}
				}
			}
		case savedModelIOOps[nd.Op]:
			leads = append(leads, checks.Finding{
				Pattern: "savedmodel-io-op",
				Span:    loc,
				Detail:  fmt.Sprintf("TensorFlow dataset I/O op %s reads or writes external files", nd.Op),
			})
		}
	}

	if len(fails) > 0 {
		if len(fails) > 20 {
			fails = fails[:20]
		}
		r.Status = checks.Fail
		r.Findings = fails
		r.Notes = fmt.Sprintf("TensorFlow SavedModel carries %d dangerous graph op(s): %s", len(fails), formatSpans(fails))
		return r
	}
	if len(leads) > 0 {
		if len(leads) > 20 {
			leads = leads[:20]
		}
		r.Status = checks.Lead
		r.Findings = leads
		r.Notes = fmt.Sprintf("TensorFlow SavedModel carries %d external I/O op(s) needing review: %s", len(leads), formatSpans(leads))
		return r
	}
	if m.Truncated {
		r.Status = checks.NotTested
		r.Notes = fmt.Sprintf("TensorFlow SavedModel exceeded the node cap (%d nodes read across %d MetaGraphDef(s)); remaining nodes were not inspected", len(m.Nodes), m.MetaGraphs)
		return r
	}
	r.Status = checks.Pass
	r.Notes = fmt.Sprintf("TensorFlow SavedModel v%d: %d MetaGraphDef(s), %d FunctionDef(s), %d nodes walked; no code-execution, arbitrary file I/O, or path-escaping checkpoint op",
		m.SchemaVersion, m.MetaGraphs, m.Functions, len(m.Nodes))
	return r
}

func unsafeSavedModelPath(p string) bool {
	if p == "" {
		return false
	}
	if strings.HasPrefix(p, "/") || strings.HasPrefix(p, `\`) || hasParentSegment(p) {
		return true
	}
	if len(p) >= 2 && p[1] == ':' && ((p[0] >= 'a' && p[0] <= 'z') || (p[0] >= 'A' && p[0] <= 'Z')) {
		return true
	}
	return false
}

func hasParentSegment(p string) bool {
	for _, seg := range strings.FieldsFunc(p, func(r rune) bool { return r == '/' || r == '\\' }) {
		if seg == ".." {
			return true
		}
	}
	return false
}

func formatSpans(fs []checks.Finding) string {
	n := min(len(fs), 5)
	parts := make([]string, 0, n)
	for i := 0; i < n; i++ {
		parts = append(parts, fs[i].Span)
	}
	return strings.Join(parts, "; ")
}
