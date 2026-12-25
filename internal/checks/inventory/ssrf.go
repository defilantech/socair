package inventory

import (
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/defilantech/socair/internal/checks"
	"github.com/defilantech/socair/internal/checks/pyjson"
)

// maxConfigScanBytes caps the size of a single JSON/YAML config file inspected
// for SSRF/metadata URLs during a repo listing scan.
const maxConfigScanBytes = 2 << 20

// maxSSRFLeadsPerSource bounds findings emitted from one metadata block or
// config file so a noisy probe fixture does not bloat the report.
const maxSSRFLeadsPerSource = 10

var urlCandidate = regexp.MustCompile(`(?i)\b(?:https?|file|gopher|dict|ftp|redis)://(?:\[[0-9a-fA-F:.]+\]|[^\s"'<>` + "`" + `\\\)\]\},;]+)[^\s"'<>` + "`" + `\\\)\]\},;]*`)

// cloudMetadataHosts are well-known cloud instance metadata hostnames and IPs
// (AWS, GCP, Azure, DigitalOcean, Oracle, Alibaba) that have no legitimate
// place in model weights metadata or machine-read model configs.
var cloudMetadataHosts = map[string]string{
	"169.254.169.254":            "cloud instance metadata endpoint (IMDS)",
	"169.254.170.2":              "AWS ECS task metadata endpoint",
	"169.254.169.253":            "AWS EC2 internal DNS/metadata endpoint",
	"169.254.169.123":            "AWS EC2 internal time-sync endpoint",
	"100.100.100.200":            "Alibaba Cloud instance metadata endpoint",
	"192.0.0.192":                "Oracle Cloud legacy metadata endpoint",
	"fd00:ec2::254":              "AWS IPv6 instance metadata endpoint",
	"metadata.google.internal":   "Google Cloud metadata endpoint",
	"metadata.goog":              "Google Cloud metadata endpoint",
	"metadata.azure.internal":    "Azure instance metadata endpoint",
	"instance-data":              "AWS EC2 instance metadata hostname",
	"instance-data.ec2.internal": "AWS EC2 instance metadata hostname",
}

// internalClusterHosts are internal container/orchestrator hostnames targeted
// by SSRF probes in model ingestion pipelines.
var internalClusterHosts = map[string]string{
	"host.docker.internal":                 "Docker host internal address",
	"gateway.docker.internal":              "Docker host gateway address",
	"kubernetes.default":                   "Kubernetes API server internal hostname",
	"kubernetes.default.svc":               "Kubernetes API server internal hostname",
	"kubernetes.default.svc.cluster.local": "Kubernetes API server internal hostname",
}

var sensitiveFilePrefixes = []string{
	"/etc/", "/proc/", "/root/", "/home/", "/var/", "/sys/", "/.aws/", "/.ssh/", "/.kube/",
	"c:/windows/", "c:/users/",
}

type ssrfMatch struct {
	raw    string
	reason string
}

// findSSRFURLs scans a string value (from container metadata or a machine-read
// model config) for cloud metadata endpoints, loopback/internal service URLs,
// and dangerous SSRF schemes. Public HTTPS URLs and bare localhost strings
// without a port or path are ignored.
func findSSRFURLs(s string) []ssrfMatch {
	raws := urlCandidate.FindAllString(s, -1)
	if len(raws) == 0 {
		return nil
	}
	seen := map[string]bool{}
	var out []ssrfMatch
	for _, raw := range raws {
		raw = strings.TrimRight(raw, ".:!?")
		if seen[raw] {
			continue
		}
		if reason := classifySSRFURL(raw); reason != "" {
			seen[raw] = true
			out = append(out, ssrfMatch{raw: raw, reason: reason})
			if len(out) >= maxSSRFLeadsPerSource {
				break
			}
		}
	}
	return out
}

func classifySSRFURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "gopher", "dict", "redis":
		return fmt.Sprintf("dangerous SSRF URL scheme %s://", scheme)
	case "file":
		p := strings.ToLower(u.Path)
		for _, pref := range sensitiveFilePrefixes {
			if strings.HasPrefix(p, pref) || strings.HasPrefix(strings.TrimPrefix(p, "/"), pref) {
				return "local filesystem file:// URL targeting sensitive host path"
			}
		}
		return ""
	case "http", "https", "ftp":
	default:
		return ""
	}

	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host == "" {
		return ""
	}
	if why, ok := cloudMetadataHosts[host]; ok {
		return why
	}
	if ip, ok := parseObfuscatedIP(host); ok {
		ipStr := ip.Unmap().String()
		if why, ok := cloudMetadataHosts[ipStr]; ok {
			return why + " (obfuscated IP " + host + ")"
		}
		if ip.Unmap().IsLinkLocalUnicast() {
			return "link-local address (" + ipStr + ") targeted by SSRF"
		}
		if ip.Unmap().IsLoopback() || ip.Unmap().IsUnspecified() {
			if u.Port() != "" || (u.Path != "" && u.Path != "/") {
				return "loopback/local service URL (" + ipStr + ")"
			}
		}
	}
	if why, ok := internalClusterHosts[host]; ok {
		return why
	}
	if host == "localhost" && (u.Port() != "" || (u.Path != "" && u.Path != "/")) {
		return "localhost internal service URL"
	}
	return ""
}

// parseObfuscatedIP parses standard IPv4/IPv6 addresses as well as common
// SSRF obfuscations: single decimal uint32 (e.g. 2852039166 for
// 169.254.169.254), single hex uint32 (0xa9fea9fe), and hex/octal dotted quads.
func parseObfuscatedIP(host string) (netip.Addr, bool) {
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr, true
	}
	// Single integer IPv4 (decimal or 0x hex).
	if v, err := strconv.ParseUint(host, 0, 32); err == nil {
		return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}), true
	}
	// Dotted quad with hex (0x) or octal (leading 0) octets.
	parts := strings.Split(host, ".")
	if len(parts) == 4 {
		var b [4]byte
		ok := true
		for i, p := range parts {
			v, err := strconv.ParseUint(p, 0, 8)
			if err != nil {
				ok = false
				break
			}
			b[i] = byte(v)
		}
		if ok {
			return netip.AddrFrom4(b), true
		}
	}
	return netip.Addr{}, false
}

// ssrfFindingsInValues inspects container metadata strings and returns
// metadata-ssrf-url LEAD findings.
func ssrfFindingsInValues(values []string) []checks.Finding {
	seen := map[string]bool{}
	var leads []checks.Finding
	for _, v := range values {
		for _, m := range findSSRFURLs(v) {
			if seen[m.raw] {
				continue
			}
			seen[m.raw] = true
			leads = append(leads, checks.Finding{
				Pattern: "metadata-ssrf-url",
				Span:    excerpt(m.raw),
				Detail:  "artifact metadata carries a suspicious SSRF target URL (" + m.reason + ")",
			})
			if len(leads) >= maxSSRFLeadsPerSource {
				return leads
			}
		}
	}
	return leads
}

// isConfigForSSRF reports whether rel is a machine-read model or adapter config
// file (JSON or YAML) that should be inspected for embedded SSRF probe URLs.
// Documentation files (README.md, *.txt) and token vocabularies (tokenizer.json,
// vocab.json) are intentionally excluded to avoid false positives.
func isConfigForSSRF(rel string) bool {
	base := strings.ToLower(filepath.Base(rel))
	if base == "tokenizer.json" || base == "vocab.json" {
		return false
	}
	ext := strings.ToLower(filepath.Ext(base))
	return ext == ".json" || ext == ".yaml" || ext == ".yml"
}

// scanConfigForSSRF inspects one JSON or YAML config file inside a model
// directory for cloud-metadata or loopback/internal-service SSRF probe URLs.
func scanConfigForSSRF(fullPath, rel string) []checks.Finding {
	fi, err := os.Stat(fullPath)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() == 0 || fi.Size() > maxConfigScanBytes {
		return nil
	}
	raw, err := os.ReadFile(fullPath)
	if err != nil {
		return nil
	}
	var texts []string
	if strings.EqualFold(filepath.Ext(rel), ".json") {
		var v any
		if err := pyjson.Unmarshal(raw, &v); err == nil {
			collectJSONStrings(v, &texts, 0)
		} else {
			texts = []string{string(raw)}
		}
	} else {
		texts = []string{string(raw)}
	}
	seen := map[string]bool{}
	var leads []checks.Finding
	for _, t := range texts {
		for _, m := range findSSRFURLs(t) {
			if seen[m.raw] {
				continue
			}
			seen[m.raw] = true
			leads = append(leads, checks.Finding{
				Pattern: "metadata-ssrf-url",
				Span:    rel + ": " + excerpt(m.raw),
				Detail:  fmt.Sprintf("model config %q carries a suspicious SSRF target URL (%s)", rel, m.reason),
			})
			if len(leads) >= maxSSRFLeadsPerSource {
				return leads
			}
		}
	}
	return leads
}

func collectJSONStrings(v any, out *[]string, depth int) {
	if depth > 64 || len(*out) >= 50000 {
		return
	}
	switch x := v.(type) {
	case string:
		*out = append(*out, x)
	case []any:
		for _, item := range x {
			collectJSONStrings(item, out, depth+1)
		}
	case map[string]any:
		for k, val := range x {
			*out = append(*out, k)
			collectJSONStrings(val, out, depth+1)
		}
	}
}
