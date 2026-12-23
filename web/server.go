// Package web serves the page and its data.
package web

import (
	"context"
	"embed"
	"encoding/json"
	"io/fs"
	"mime"
	"net/http"
	"strings"
	"sync"
	"time"

	"hullcheck/model"
	"hullcheck/scan"
	"hullcheck/store"
)

//go:embed static
var static embed.FS

// Scanner is what the page can ask of the scanner.
type Scanner interface {
	State() scan.Live
	ScanAll() error
	ScanContainer(name string) error
	SetFolder(ctx context.Context, folder string) error
}

// Deps is what the page needs from the rest of the program.
type Deps struct {
	Store        *store.Store
	Scanner      Scanner
	Now          func() time.Time
	Disks        func(ctx context.Context) ([]model.Disk, error)
	DataSource   string           // the disk appdata is on
	FreeData     func() [2]uint64 // free and total
	FreeDocker   func() [2]uint64
	CheckWebhook func(url string) error
	TestAlert    func(ctx context.Context, url string) error
	Version      string
	Hosts        string // extra host names the page may be opened by
	Demo         bool
}

type server struct {
	Deps
	mu      sync.Mutex
	rows    []scan.Row
	rowsRev int64
	rowsAt  time.Time

	listing sync.Mutex // one disk list at a time
	listed  []model.Disk
	listAt  time.Time

	tries []time.Time // wrong passwords in the last minute
}

// New builds the handler, guarded.
func New(d Deps) http.Handler {
	mime.AddExtensionType(".webmanifest", "application/manifest+json")
	if d.Now == nil {
		d.Now = time.Now
	}
	s := &server{Deps: d}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })

	api := http.NewServeMux()
	api.HandleFunc("GET /api/overview", s.overview)
	api.HandleFunc("GET /api/containers/{name}", s.container)
	api.HandleFunc("POST /api/scan", s.scanAll)
	api.HandleFunc("POST /api/containers/{name}/scan", s.scanOne)
	api.HandleFunc("POST /api/containers/{name}/accept/{id}", s.accept)
	api.HandleFunc("DELETE /api/containers/{name}/accept/{id}", s.unaccept)
	api.HandleFunc("GET /api/queue", s.queue)
	api.HandleFunc("GET /api/history", s.history)
	api.HandleFunc("GET /api/settings", s.settings)
	api.HandleFunc("PUT /api/settings", s.saveSettings)
	api.HandleFunc("GET /api/disks", s.disks)
	api.HandleFunc("PUT /api/workfolder", s.workFolder)
	api.HandleFunc("PUT /api/webhook", s.saveWebhook)
	api.HandleFunc("DELETE /api/webhook", s.removeWebhook)
	api.HandleFunc("POST /api/webhook/test", s.testWebhook)
	api.HandleFunc("PUT /api/password", s.savePassword)
	api.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) { writeErr(w, http.StatusNotFound, "Not found.") })
	mux.Handle("/api/", s.members(api))
	mux.HandleFunc("POST /api/login", s.login)

	files, _ := fs.Sub(static, "static")
	page := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-cache")
		http.ServeFileFS(w, r, files, "index.html")
	}
	for _, p := range []string{"GET /{$}", "GET /container/{name}", "GET /queue", "GET /history", "GET /settings"} {
		mux.HandleFunc(p, page)
	}
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-cache")
		http.FileServerFS(files).ServeHTTP(w, r)
	})
	return Guard(mux, d.Hosts)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

// oops reports a failure of the program itself.
func oops(w http.ResponseWriter, err error) {
	writeErr(w, http.StatusInternalServerError, "hullcheck: "+err.Error())
}

func read(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(v); err != nil {
		writeErr(w, http.StatusBadRequest, "The page sent something hullcheck does not understand.")
		return false
	}
	return true
}

func done(w http.ResponseWriter) { writeJSON(w, http.StatusOK, map[string]bool{"ok": true}) }

func contains(s, q string) bool { return strings.Contains(strings.ToLower(s), q) }
