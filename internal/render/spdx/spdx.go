// Package spdx emits an SPDX 3.0.1 AI Profile JSON-LD Bill of Materials from a
// report document, and signs it.
//
// Like the CycloneDX renderer, the SPDX document is derived strictly from
// socair.report/v1 and adds nothing the report does not establish: fields the
// report does not know are omitted rather than guessed. The root element is an
// ai_AIPackage describing the model artifact (bound to its SHA-256 or manifest
// digest), containing software_File elements for every attested file, declared
// license expressions where identified unambiguously, claimed base-model
// ancestry marked as unverified claims, and Annotation elements carrying every
// check row's exact status (including NOT_TESTED) and out-of-scope notes.
//
// Output is deterministic for a fixed document: timestamps come from the
// report's issue time and SPDX identifiers are derived from the document rather
// than the clock or randomness.
package spdx

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"path"
	"regexp"
	"strings"

	"github.com/defilantech/socair/internal/checks/license"
	"github.com/defilantech/socair/internal/modeldir"
	"github.com/defilantech/socair/internal/report"
)

// SpecVersion is the SPDX specification version emitted.
const SpecVersion = "3.0.1"

// ContextURL is the SPDX 3.0.1 JSON-LD context IRI.
const ContextURL = "https://spdx.org/rdf/3.0.1/spdx-context.jsonld"

// MediaType is the JSON-LD media type for SPDX 3.0.1 documents.
const MediaType = `application/ld+json; profile="https://spdx.org/rdf/3.0.1/spdx-context.jsonld"`

var (
	hex64      = regexp.MustCompile(`^[0-9a-f]{64}$`)
	pinned     = regexp.MustCompile(`^([0-9a-f]{40}|[0-9a-f]{64})$`)
	hubSegment = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
	slugRe     = regexp.MustCompile(`[^a-z0-9]+`)
)

type jsonLD struct {
	Context string `json:"@context"`
	Graph   []any  `json:"@graph"`
}

type creationInfo struct {
	ID           string   `json:"@id"`
	Type         string   `json:"type"`
	SpecVersion  string   `json:"specVersion"`
	CreatedBy    []string `json:"createdBy"`
	CreatedUsing []string `json:"createdUsing,omitempty"`
	Created      string   `json:"created"`
	Comment      string   `json:"comment,omitempty"`
}

type agent struct {
	Type         string `json:"type"`
	SpdxID       string `json:"spdxId"`
	CreationInfo string `json:"creationInfo"`
	Name         string `json:"name"`
	Comment      string `json:"comment,omitempty"`
}

type tool struct {
	Type         string `json:"type"`
	SpdxID       string `json:"spdxId"`
	CreationInfo string `json:"creationInfo"`
	Name         string `json:"name"`
	Comment      string `json:"comment,omitempty"`
}

type hashObj struct {
	Type      string `json:"type"`
	Algorithm string `json:"algorithm"`
	HashValue string `json:"hashValue"`
}

type externalRef struct {
	Type            string   `json:"type"`
	ExternalRefType string   `json:"externalRefType"`
	Locator         []string `json:"locator"`
	Comment         string   `json:"comment,omitempty"`
}

type spdxDocument struct {
	Type               string   `json:"type"`
	SpdxID             string   `json:"spdxId"`
	CreationInfo       string   `json:"creationInfo"`
	Name               string   `json:"name"`
	ProfileConformance []string `json:"profileConformance"`
	RootElement        []string `json:"rootElement"`
	Element            []string `json:"element"`
	Comment            string   `json:"comment,omitempty"`
}

type aiPackage struct {
	Type                    string        `json:"type"`
	SpdxID                  string        `json:"spdxId"`
	CreationInfo            string        `json:"creationInfo"`
	Name                    string        `json:"name"`
	PackageVersion          string        `json:"packageVersion,omitempty"`
	DownloadLocation        string        `json:"downloadLocation,omitempty"`
	PackageURL              string        `json:"packageUrl,omitempty"`
	SuppliedBy              string        `json:"suppliedBy,omitempty"`
	Summary                 string        `json:"summary,omitempty"`
	Description             string        `json:"description,omitempty"`
	Comment                 string        `json:"comment,omitempty"`
	VerifiedUsing           []hashObj     `json:"verifiedUsing,omitempty"`
	ExternalRef             []externalRef `json:"externalRef,omitempty"`
	SoftwarePrimaryPurpose  string        `json:"software_primaryPurpose,omitempty"`
	AITypeOfModel           []string      `json:"ai_typeOfModel,omitempty"`
	AIDomain                []string      `json:"ai_domain,omitempty"`
	AIInformationAboutTrain string        `json:"ai_informationAboutTraining,omitempty"`
}

type softwareFile struct {
	Type                   string    `json:"type"`
	SpdxID                 string    `json:"spdxId"`
	CreationInfo           string    `json:"creationInfo"`
	Name                   string    `json:"name"`
	SoftwarePrimaryPurpose string    `json:"software_primaryPurpose,omitempty"`
	VerifiedUsing          []hashObj `json:"verifiedUsing,omitempty"`
	Comment                string    `json:"comment,omitempty"`
}

type licenseExpression struct {
	Type              string `json:"type"`
	SpdxID            string `json:"spdxId"`
	CreationInfo      string `json:"creationInfo"`
	LicenseExpression string `json:"simplelicensing_licenseExpression"`
	Comment           string `json:"comment,omitempty"`
}

type relationship struct {
	Type             string   `json:"type"`
	SpdxID           string   `json:"spdxId"`
	CreationInfo     string   `json:"creationInfo"`
	RelationshipType string   `json:"relationshipType"`
	From             string   `json:"from"`
	To               []string `json:"to"`
	Completeness     string   `json:"completeness,omitempty"`
	Comment          string   `json:"comment,omitempty"`
}

type annotation struct {
	Type           string `json:"type"`
	SpdxID         string `json:"spdxId"`
	CreationInfo   string `json:"creationInfo"`
	Subject        string `json:"subject"`
	AnnotationType string `json:"annotationType"`
	Statement      string `json:"statement"`
}

func docNamespace(d *report.Document) string {
	sum := sha256.Sum256([]byte("socair.spdx/3.0.1\x00" + d.Header.DocumentID + "\x00" + d.Artifact.SHA256 + "\x00" + d.Header.IssuedUTC + "\x00" + d.Verification.DocumentHash))
	b := sum[:16]
	b[6] = (b[6] & 0x0f) | 0x50
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("urn:spdx:socair:%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func idSlug(s string) string {
	out := strings.Trim(slugRe.ReplaceAllString(strings.ToLower(s), "-"), "-")
	if out == "" {
		return "item"
	}
	return out
}

// Render writes the SPDX 3.0.1 AI Profile JSON-LD document for d.
func Render(w io.Writer, d *report.Document) error {
	doc, err := Build(d)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}

// Build constructs the SPDX 3.0.1 JSON-LD structure for d. A header-only
// report has no artifact SHA-256 and therefore cannot produce a BOM.
func Build(d *report.Document) (any, error) {
	a := d.Artifact
	sha := strings.ToLower(strings.TrimSpace(a.SHA256))
	if !hex64.MatchString(sha) {
		return nil, fmt.Errorf("spdx: the report has no artifact SHA-256 (a header-only scan), so there are no exact bytes to describe")
	}

	ns := docNamespace(d)
	ciRef := "_:creationInfo_0"
	creatorID := ns + "#creator"
	toolID := ns + "#tool-socair"
	docID := ns + "#document"
	pkgID := ns + "#ai-package"

	creatorName := strings.TrimSpace(d.Issuer.SignedBy)
	if creatorName == "" {
		creatorName = report.Unissued
	}
	created := strings.TrimSpace(d.Header.IssuedUTC)
	if created == "" {
		created = "1970-01-01T00:00:00Z"
	}

	ci := creationInfo{
		ID:           ciRef,
		Type:         "CreationInfo",
		SpecVersion:  SpecVersion,
		CreatedBy:    []string{creatorID},
		CreatedUsing: []string{toolID},
		Created:      created,
		Comment:      fmt.Sprintf("Derived from socair.report/v1 document %s (check set %s)", d.Header.DocumentID, d.Scope.CheckSetVersion),
	}

	var graph []any
	var elementIDs []string
	addElem := func(id string, el any) {
		graph = append(graph, el)
		elementIDs = append(elementIDs, id)
	}

	graph = append(graph, ci)
	addElem(creatorID, agent{
		Type:         "Organization",
		SpdxID:       creatorID,
		CreationInfo: ciRef,
		Name:         creatorName,
	})
	toolName := "socair"
	if v := strings.TrimSpace(d.Scope.ToolVersions); v != "" {
		toolName += " (" + v + ")"
	}
	addElem(toolID, tool{
		Type:         "Tool",
		SpdxID:       toolID,
		CreationInfo: ciRef,
		Name:         toolName,
		Comment:      "Socair Tier 1/Tier 2 model assurance scanner; check set " + d.Scope.CheckSetVersion,
	})

	// Build the root ai_AIPackage element.
	commit := strings.ToLower(strings.TrimSpace(a.CommitSHA))
	if !pinned.MatchString(commit) {
		commit = ""
	}
	modelName := strings.TrimSpace(a.Name)
	if modelName == "" {
		modelName = a.FileName
	}

	var supplierID string
	var purl string
	if owner, repo, ok := huggingFaceRepo(a.RepoURL); ok {
		supplierID = ns + "#supplier"
		addElem(supplierID, agent{
			Type:         "Organization",
			SpdxID:       supplierID,
			CreationInfo: ciRef,
			Name:         owner,
			Comment:      "Upstream Hugging Face account bound in report provenance",
		})
		if commit != "" {
			purl = fmt.Sprintf("pkg:huggingface/%s/%s@%s", owner, repo, commit)
		}
	}

	var extRefs []externalRef
	if dh := strings.ToLower(strings.TrimSpace(d.Verification.DocumentHash)); hex64.MatchString(dh) {
		extRefs = append(extRefs, externalRef{
			Type:            "ExternalRef",
			ExternalRefType: "securityOther",
			Locator:         []string{"urn:socair:report:sha256:" + dh},
			Comment:         fmt.Sprintf("Socair report %s (document SHA-256 %s, promotion state: %s)", d.Header.DocumentID, dh, d.PromotionAuthorization.State),
		})
	}

	summaryParts := []string{
		"format=" + a.Format,
		"promotion=" + d.PromotionAuthorization.State,
		"check_set=" + d.Scope.CheckSetVersion,
	}
	if a.Architecture != "" {
		summaryParts = append(summaryParts, "architecture="+a.Architecture)
	}
	if a.QuantObserved != "" {
		summaryParts = append(summaryParts, "quant_observed="+a.QuantObserved)
	} else if a.QuantDeclared != "" {
		summaryParts = append(summaryParts, "quant_declared="+a.QuantDeclared)
	}
	if a.TokenizerHash != "" {
		summaryParts = append(summaryParts, "tokenizer_sha256="+a.TokenizerHash)
	}
	if a.ChatTemplateHash != "" {
		summaryParts = append(summaryParts, "chat_template_sha256="+a.ChatTemplateHash)
	}

	var commentParts []string
	if d.BoundedStatement != "" {
		commentParts = append(commentParts, d.BoundedStatement)
	}
	if d.OutOfScope.DoesNotCertify != "" {
		commentParts = append(commentParts, d.OutOfScope.DoesNotCertify)
	}
	if len(d.OutOfScope.NotRun) > 0 {
		names := make([]string, 0, len(d.OutOfScope.NotRun))
		for _, nr := range d.OutOfScope.NotRun {
			names = append(names, nr.Name+" ("+nr.Reason+")")
		}
		commentParts = append(commentParts, "Checks not run: "+strings.Join(names, "; "))
	}

	pkg := aiPackage{
		Type:                   "ai_AIPackage",
		SpdxID:                 pkgID,
		CreationInfo:           ciRef,
		Name:                   modelName,
		PackageVersion:         commit,
		DownloadLocation:       strings.TrimSpace(a.RepoURL),
		PackageURL:             purl,
		SuppliedBy:             supplierID,
		Summary:                strings.Join(summaryParts, "; "),
		Description:            fmt.Sprintf("Open-weight AI model artifact (%s, %d bytes)", a.FileName, a.SizeBytes),
		Comment:                strings.Join(commentParts, " "),
		VerifiedUsing:          []hashObj{{Type: "Hash", Algorithm: "sha256", HashValue: sha}},
		ExternalRef:            extRefs,
		SoftwarePrimaryPurpose: "model",
	}
	if a.Architecture != "" {
		pkg.AITypeOfModel = []string{a.Architecture}
	}
	addElem(pkgID, pkg)

	// Attested files as software_File elements linked via "contains".
	var fileIDs []string
	if len(a.Files) > 0 {
		for idx, f := range a.Files {
			fid := fmt.Sprintf("%s#file-%04d-%s", ns, idx, idSlug(path.Base(f.Path)))
			sf := softwareFile{
				Type:                   "software_File",
				SpdxID:                 fid,
				CreationInfo:           ciRef,
				Name:                   f.Path,
				SoftwarePrimaryPurpose: spdxFilePurpose(f.Role),
				VerifiedUsing:          []hashObj{{Type: "Hash", Algorithm: "sha256", HashValue: strings.ToLower(f.SHA256)}},
				Comment:                fmt.Sprintf("role=%s; size_bytes=%d", f.Role, f.SizeBytes),
			}
			addElem(fid, sf)
			fileIDs = append(fileIDs, fid)
		}
	} else {
		fid := ns + "#file-0000-" + idSlug(a.FileName)
		sf := softwareFile{
			Type:                   "software_File",
			SpdxID:                 fid,
			CreationInfo:           ciRef,
			Name:                   a.FileName,
			SoftwarePrimaryPurpose: "model",
			VerifiedUsing:          []hashObj{{Type: "Hash", Algorithm: "sha256", HashValue: sha}},
			Comment:                fmt.Sprintf("format=%s; size_bytes=%d", a.Format, a.SizeBytes),
		}
		addElem(fid, sf)
		fileIDs = append(fileIDs, fid)
	}
	if len(fileIDs) > 0 {
		relID := ns + "#rel-contains"
		addElem(relID, relationship{
			Type:             "Relationship",
			SpdxID:           relID,
			CreationInfo:     ciRef,
			RelationshipType: "contains",
			From:             pkgID,
			To:               fileIDs,
			Completeness:     "complete",
			Comment:          "Files attested under the artifact digest",
		})
	}

	// Declared license (only when unambiguously identified and valid SPDX id).
	if lic := a.License; lic != nil && lic.ID != "" && lic.Disagreement == "" {
		if entry, ok := license.Lookup(lic.ID); ok && entry.SPDX != "" {
			licElemID := ns + "#license"
			addElem(licElemID, licenseExpression{
				Type:              "simplelicensing_LicenseExpression",
				SpdxID:            licElemID,
				CreationInfo:      ciRef,
				LicenseExpression: entry.SPDX,
				Comment:           "Declared by artifact metadata/LICENSE file; not legal advice",
			})
			relID := ns + "#rel-declared-license"
			addElem(relID, relationship{
				Type:             "Relationship",
				SpdxID:           relID,
				CreationInfo:     ciRef,
				RelationshipType: "hasDeclaredLicense",
				From:             pkgID,
				To:               []string{licElemID},
			})
		}
	}

	// Claimed base models (pedigree), clearly marked as artifact claims.
	if len(a.BaseModels) > 0 {
		var baseIDs []string
		for idx, bm := range a.BaseModels {
			bid := fmt.Sprintf("%s#base-model-%d-%s", ns, idx, idSlug(bm.Name))
			addElem(bid, aiPackage{
				Type:                   "ai_AIPackage",
				SpdxID:                 bid,
				CreationInfo:           ciRef,
				Name:                   bm.Name,
				SoftwarePrimaryPurpose: "model",
				Comment:                fmt.Sprintf("Claimed base model from %s; claimed by artifact metadata, not verified by Socair", bm.Source),
			})
			baseIDs = append(baseIDs, bid)
		}
		relID := ns + "#rel-derived-from"
		addElem(relID, relationship{
			Type:             "Relationship",
			SpdxID:           relID,
			CreationInfo:     ciRef,
			RelationshipType: "derivedFrom",
			From:             pkgID,
			To:               baseIDs,
			Comment:          "Base models claimed by the artifact's metadata; Socair does not verify training lineage unless a lineage check ran",
		})
	}

	// Annotations: one per check row carrying exact status (including NOT_TESTED)
	// so gaps are never misrepresented as clean passes.
	for idx, row := range d.Checks {
		aid := fmt.Sprintf("%s#annotation-check-%02d-%s", ns, idx, idSlug(row.Name))
		parts := []string{
			"check=" + row.Name,
			"status=" + string(row.Status),
		}
		if row.Severity != "" {
			parts = append(parts, "severity="+row.Severity)
		}
		if row.Evidence != "" {
			parts = append(parts, "evidence="+row.Evidence)
		}
		if row.Notes != "" {
			parts = append(parts, "notes="+row.Notes)
		}
		addElem(aid, annotation{
			Type:           "Annotation",
			SpdxID:         aid,
			CreationInfo:   ciRef,
			Subject:        pkgID,
			AnnotationType: "review",
			Statement:      strings.Join(parts, " | "),
		})
	}
	for idx, nr := range d.OutOfScope.NotRun {
		aid := fmt.Sprintf("%s#annotation-notrun-%02d-%s", ns, idx, idSlug(nr.Name))
		addElem(aid, annotation{
			Type:           "Annotation",
			SpdxID:         aid,
			CreationInfo:   ciRef,
			Subject:        pkgID,
			AnnotationType: "other",
			Statement:      fmt.Sprintf("not_run=%s | reason=%s", nr.Name, nr.Reason),
		})
	}

	// Emit the SpdxDocument envelope referencing all elements.
	docElem := spdxDocument{
		Type:               "SpdxDocument",
		SpdxID:             docID,
		CreationInfo:       ciRef,
		Name:               fmt.Sprintf("Socair SPDX 3.0.1 AI-BOM for %s", modelName),
		ProfileConformance: []string{"core", "software", "ai"},
		RootElement:        []string{pkgID},
		Element:            append([]string(nil), elementIDs...),
		Comment:            fmt.Sprintf("Promotion state: %s. Report document: %s.", d.PromotionAuthorization.State, d.Header.DocumentID),
	}
	graph = append(graph, docElem)

	return jsonLD{
		Context: ContextURL,
		Graph:   graph,
	}, nil
}

func spdxFilePurpose(role string) string {
	switch role {
	case modeldir.RoleWeights, modeldir.RoleAdapter:
		return "model"
	case modeldir.RoleConfig, modeldir.RoleTokenizer, modeldir.RoleTemplate:
		return "configuration"
	case modeldir.RoleCode:
		return "source"
	default:
		return "other"
	}
}

func huggingFaceRepo(raw string) (owner, repo string, ok bool) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || !strings.EqualFold(u.Host, "huggingface.co") {
		return "", "", false
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(parts) < 2 {
		return "", "", false
	}
	if !hubSegment.MatchString(parts[0]) || !hubSegment.MatchString(parts[1]) {
		return "", "", false
	}
	return parts[0], parts[1], true
}
