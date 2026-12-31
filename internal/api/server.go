// Package api serves the Socair engine over HTTP/JSON for the click-ops
// wizard. It is a thin client of internal/engine: it invents no report shape
// and holds no session.
//
// The API is stateless. A scan returns the report document; a render takes that
// document back and returns bytes. Nothing is stored server-side, so the wizard
// can hold a document and hand it back without the engine keeping state.
package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"net"
	"net/http"
	"os"
	"path"
	"strings"
	"time"

	"github.com/defilantech/socair/internal/airlock"
	"github.com/defilantech/socair/internal/engine"
	"github.com/defilantech/socair/internal/feed"
	"github.com/defilantech/socair/internal/render"
	"github.com/defilantech/socair/internal/render/cyclonedx"
	"github.com/defilantech/socair/internal/render/pdf"
	"github.com/defilantech/socair/internal/render/sarif"
	"github.com/defilantech/socair/internal/render/spdx"
	"github.com/defilantech/socair/internal/report"
)

// DefaultAddr binds loopback only. The API has no authentication, so the
// default must not be reachable from another host.
const DefaultAddr = "127.0.0.1:8080"

// Options configures the API.
type Options struct {
	// WebDir is a SvelteKit static build to serve at /. Empty serves the API
	// alone.
	WebDir string
	// Version is what /api/version reports.
	Version string
	// StoreRoot is the airlock store. Empty means the airlock endpoints and the
	// store half of the health check are absent, not failed.
	StoreRoot string
	// AllowAnyHost turns off the loopback Host check, for an operator who
	// binds a public address on purpose (SOCAIR_API_ALLOW_PUBLIC=1) and reaches
	// the API by a real host name. The origin and content-type rules still
	// apply.
	AllowAnyHost bool
	// ScanRoots are the directories the scan, ingest, and promote routes may
	// read a caller-named path under (socair serve --scan-root). With a
	// store, its staging area is one too. With neither, those routes refuse
	// every path (roots.go).
	ScanRoots []string

	// readers is what the path-taking routes call; nil means the engine and
	// the airlock. A test sets a spy to see which paths reach them.
	readers *pathReaders
}

// pathReaders are the calls that read a path a caller named. Each route
// passes them only a path contain returned.
type pathReaders struct {
	scan    func(path string, in engine.Inputs) (*report.Document, error)
	ingest  func(path string) (string, error)
	promote func(s *airlock.Store, artifact, envelope string) (airlock.Event, error)
}

func (o Options) read() pathReaders {
	if o.readers != nil {
		return *o.readers
	}
	return pathReaders{scan: scanFull, ingest: airlock.IngestLocal, promote: airlock.Promote}
}

func scanFull(path string, in engine.Inputs) (*report.Document, error) {
	return engine.ScanWith(path, engine.ModeFull, in)
}

// feedCheck is the store's rollback check for a scan this request runs, or
// nil without a store: with one, a scan refuses a feed older than the newest
// the store has used (airlock.Store.CheckFeed). The store is opened only when
// a feed is configured, so a scan without one never needs it.
func (o Options) feedCheck(r *http.Request) func(*feed.Feed) error {
	if strings.TrimSpace(o.StoreRoot) == "" {
		return nil
	}
	return func(f *feed.Feed) error {
		s, err := o.storeFor(r)
		if err != nil {
			return fmt.Errorf("the feed cannot be checked against the store's record: %w", err)
		}
		return s.CheckFeed(f)
	}
}

// maxHeavy bounds concurrent scans, pulls, and promotions: each reads or
// writes whole artifacts.
const maxHeavy = 2

// Handler returns the HTTP handler for the API. A static web directory, when
// set, is served at / with the SPA fallback, and never shadows /api.
func (o Options) Handler() http.Handler { return o.handler(make(chan struct{}, maxHeavy)) }

func (o Options) handler(heavy chan struct{}) http.Handler {
	limit := func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			select {
			case heavy <- struct{}{}:
				defer func() { <-heavy }()
				h(w, r)
			default:
				writeError(w, http.StatusServiceUnavailable, "the engine is busy with other scans; retry shortly")
			}
		}
	}

	mux := http.NewServeMux()
	routes := o.routes(limit)
	for _, rt := range routes {
		mux.HandleFunc(rt.pattern, authorize(rt.access, rt.handler))
	}
	// Anything under /api/ that no route takes is answered here, so the SPA
	// fallback at / never answers for the API.
	mux.Handle("/api/", apiFallback(routes))

	if strings.TrimSpace(o.WebDir) != "" {
		mux.Handle("/", spaHandler(o.WebDir))
	}
	guarded := o.guard(mux)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { guarded.ServeHTTP(w, identify(r)) })
}

// apiFallback answers an /api request no route handles with the API's JSON
// error: 405 with Allow when a route has the path but not the method, 404
// otherwise.
func apiFallback(routes []route) http.Handler {
	allow := map[string][]string{}
	var paths []string
	for _, rt := range routes {
		method, path, _ := strings.Cut(rt.pattern, " ")
		if _, ok := allow[path]; !ok {
			paths = append(paths, path)
		}
		allow[path] = append(allow[path], method)
		if method == http.MethodGet {
			allow[path] = append(allow[path], http.MethodHead)
		}
	}
	mux := http.NewServeMux()
	for _, p := range paths {
		methods := strings.Join(allow[p], ", ")
		mux.HandleFunc(p, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Allow", methods)
			writeError(w, http.StatusMethodNotAllowed, r.Method+" is not allowed on "+r.URL.Path+"; it takes "+methods)
		})
	}
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		writeError(w, http.StatusNotFound, "no API route "+r.URL.Path)
	})
	return mux
}

// guard refuses requests a browser could send on another site's behalf. The
// API has no authentication and binds loopback, so the threats are a page the
// operator visits:
//
//   - DNS rebinding: an attacker's name resolves to 127.0.0.1 and their page
//     reads responses. The Host header then carries the attacker's name, so
//     only loopback hosts are served.
//   - Cross-site requests: a page can POST text/plain to 127.0.0.1 with no
//     preflight. A POST must be application/json, which a cross-origin page
//     cannot send without a preflight this API never answers, and a request
//     whose Origin or Sec-Fetch-Site says another site sent it is refused.
func (o Options) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !o.AllowAnyHost && !isLoopbackHost(r.Host) {
			writeError(w, http.StatusForbidden, "host "+r.Host+" is not a loopback address")
			return
		}
		if origin := r.Header.Get("Origin"); origin != "" && origin != "http://"+r.Host && origin != "https://"+r.Host {
			writeError(w, http.StatusForbidden, "cross-origin request refused")
			return
		}
		if r.Header.Get("Sec-Fetch-Site") == "cross-site" {
			writeError(w, http.StatusForbidden, "cross-site request refused")
			return
		}
		if r.Method == http.MethodPost {
			mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
			if err != nil || mt != "application/json" {
				writeError(w, http.StatusUnsupportedMediaType, "POST bodies must be application/json")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// isLoopbackHost reports whether a Host header names the loopback interface.
func isLoopbackHost(hostport string) bool {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// CheckAddr reports whether the API may bind addr. The API has no
// authentication, so a non-loopback address needs SOCAIR_API_ALLOW_PUBLIC=1.
func CheckAddr(addr string) error {
	if strings.TrimSpace(addr) == "" {
		return nil
	}
	if !isLoopback(addr) && os.Getenv("SOCAIR_API_ALLOW_PUBLIC") != "1" {
		return fmt.Errorf("refusing to bind %s: the API has no authentication. Bind loopback, or set SOCAIR_API_ALLOW_PUBLIC=1 to override", addr)
	}
	return nil
}

// Serve runs the API. It refuses a non-loopback address unless
// SOCAIR_API_ALLOW_PUBLIC=1 is set, so the engine is not exposed by accident.
func Serve(addr string, opts Options) error {
	if strings.TrimSpace(addr) == "" {
		addr = DefaultAddr
	}
	if err := CheckAddr(addr); err != nil {
		return err
	}
	if !isLoopback(addr) {
		opts.AllowAnyHost = true
	}
	// No WriteTimeout: a full scan hashes a multi-GB artifact before it
	// answers. Reads and idle connections are bounded, and heavy work is
	// capped by maxHeavy.
	srv := &http.Server{
		Addr:              addr,
		Handler:           opts.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	return srv.ListenAndServe()
}

func (o Options) version(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"version": o.Version})
}

// health reports whether the engine and a configured store are usable. It is
// not a constant: a configured store that cannot open is a degraded engine, and
// the wizard must be able to see that.
func (o Options) health(w http.ResponseWriter, _ *http.Request) {
	resp := map[string]any{"ok": true, "version": o.Version, "store": "absent"}
	if strings.TrimSpace(o.StoreRoot) != "" {
		if _, err := airlock.Open(o.StoreRoot); err != nil {
			resp["ok"] = false
			resp["store"] = "unopenable"
			resp["error"] = err.Error()
			writeJSON(w, http.StatusServiceUnavailable, resp)
			return
		}
		resp["store"] = "ready"
	}
	writeJSON(w, http.StatusOK, resp)
}

func (o Options) scan(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path  string `json:"path"`
		Local string `json:"local"`
	}
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	path := strings.TrimSpace(req.Path)
	if path == "" {
		path = strings.TrimSpace(req.Local)
	}
	if path == "" {
		writeError(w, http.StatusBadRequest, "path is required")
		return
	}
	path, err := o.contain(path)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}

	d, err := o.read().scan(path, engine.Inputs{Feed: o.feedCheck(r)})
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	if problems := report.Validate(d); len(problems) != 0 {
		writeError(w, http.StatusInternalServerError, "report did not validate: "+strings.Join(problems, "; "))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"report": d})
}

func (o Options) render(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Report *report.Document `json:"report"`
		Format string           `json:"format"`
	}
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Report == nil {
		writeError(w, http.StatusBadRequest, "report is required")
		return
	}
	if problems := report.Validate(req.Report); len(problems) != 0 {
		writeError(w, http.StatusUnprocessableEntity, "report did not validate: "+strings.Join(problems, "; "))
		return
	}

	switch req.Format {
	case "", "html":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if err := render.Render(w, req.Report); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
		}
	case "pdf":
		w.Header().Set("Content-Type", "application/pdf")
		if err := pdf.RenderPDF(w, req.Report); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
		}
	case "sarif":
		w.Header().Set("Content-Type", "application/sarif+json")
		if err := sarif.Render(w, req.Report); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
		}
	case "cyclonedx":
		// Build first: a header-only report has no BOM, and that is the
		// caller's input, not a server fault.
		if _, err := cyclonedx.Build(req.Report); err != nil {
			writeError(w, http.StatusUnprocessableEntity, err.Error())
			return
		}
		w.Header().Set("Content-Type", cyclonedx.MediaType)
		if err := cyclonedx.Render(w, req.Report); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
		}
	case "spdx":
		if _, err := spdx.Build(req.Report); err != nil {
			writeError(w, http.StatusUnprocessableEntity, err.Error())
			return
		}
		w.Header().Set("Content-Type", spdx.MediaType)
		if err := spdx.Render(w, req.Report); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
		}
	default:
		writeError(w, http.StatusBadRequest, "unknown format "+req.Format)
	}
}

func (o Options) airlockLog(w http.ResponseWriter, _ *http.Request) {
	s, err := o.store()
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	ev, err := s.Events()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if ev == nil {
		ev = []airlock.Event{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": ev})
}

func (o Options) airlockIngest(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Local    string `json:"local"`
		Repo     string `json:"repo"`
		File     string `json:"file"`
		Revision string `json:"revision"`
	}
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s, err := o.storeFor(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	var resolved, source string
	switch {
	case strings.TrimSpace(req.Local) != "":
		source = "local"
		var local string
		if local, err = o.contain(strings.TrimSpace(req.Local)); err == nil {
			resolved, err = o.read().ingest(local)
		}
	case strings.TrimSpace(req.Repo) != "":
		source = "cache"
		resolved, err = airlock.ResolveCache(airlock.DefaultCacheDir(), req.Repo, req.Revision, req.File)
	default:
		writeError(w, http.StatusBadRequest, "local or repo is required")
		return
	}
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	e := airlock.Event{Action: airlock.ActionIngest, Outcome: airlock.OutcomeOK, Source: source, Detail: resolved}
	if err := s.Record(e); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"path": resolved, "event": e})
}

func (o Options) airlockPull(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Repo     string `json:"repo"`
		File     string `json:"file"`
		SHA256   string `json:"sha256"`
		Revision string `json:"revision"`
	}
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Repo == "" || req.File == "" || req.SHA256 == "" {
		writeError(w, http.StatusBadRequest, "repo, file, and sha256 are required")
		return
	}
	s, err := o.storeFor(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	dst, err := s.StagingFile(req.SHA256, req.File)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	// The API has no auth, so its pulls never carry the operator's HF_TOKEN:
	// anyone who reaches it could otherwise probe private repos with it.
	pol := airlock.DefaultEgressPolicy()
	pol.Token = ""
	e, err := airlock.Pull(r.Context(), s, dst, req.Repo, req.Revision, req.SHA256, pol)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"path": dst, "event": e})
}

func (o Options) airlockPromote(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Artifact    string          `json:"artifact"`
		Attestation json.RawMessage `json:"attestation"`
		Report      json.RawMessage `json:"report"`
	}
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if len(req.Report) > 0 && len(req.Attestation) == 0 {
		writeError(w, http.StatusBadRequest, "promote takes a signed attestation (a DSSE envelope), not a bare report; sign it with `socair sign`")
		return
	}
	if strings.TrimSpace(req.Artifact) == "" || len(req.Attestation) == 0 {
		writeError(w, http.StatusBadRequest, "artifact and attestation are required")
		return
	}
	s, err := o.storeFor(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	artifact, err := o.contain(strings.TrimSpace(req.Artifact))
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}

	// The gate reads the envelope from disk, so stage it to a temp file and
	// hand the path to the one gate implementation. The bytes are passed
	// through untouched: the signature covers them.
	tmp, err := os.CreateTemp("", "socair-attest-*.dsse.json")
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(req.Attestation); err != nil {
		tmp.Close()
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	tmp.Close()

	e, err := o.read().promote(s, artifact, tmpName)
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, airlock.ErrRefused) {
			status = http.StatusUnprocessableEntity
		}
		writeError(w, status, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"event": e})
}

func (o Options) store() (*airlock.Store, error) {
	if strings.TrimSpace(o.StoreRoot) == "" {
		return nil, errors.New("no airlock store configured; run socair serve with --store")
	}
	return airlock.Open(o.StoreRoot)
}

// spaHandler serves a SvelteKit static build with the SPA fallback. It reads
// through an os.Root on the build directory, so neither a ".." in the request
// nor a symlink in the build reaches a file outside it.
func spaHandler(dir string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Opened per request, so a rebuilt directory is picked up.
		root, err := os.OpenRoot(dir)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		defer root.Close()
		fsys := root.FS()
		name := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
		if name == "" {
			name = "."
		}
		if fi, err := fs.Stat(fsys, name); err == nil && !fi.IsDir() {
			http.ServeFileFS(w, r, fsys, name)
			return
		}
		if _, err := fs.Stat(fsys, "200.html"); err != nil {
			http.NotFound(w, r)
			return
		}
		http.ServeFileFS(w, r, fsys, "200.html")
	})
}

func isLoopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	switch host {
	case "127.0.0.1", "localhost", "::1":
		return true
	}
	return false
}

func readJSON(r *http.Request, v any) error {
	defer r.Body.Close()
	dec := json.NewDecoder(io.LimitReader(r.Body, 32<<20))
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("invalid JSON body: %w", err)
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
