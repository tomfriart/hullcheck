package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"hullcheck/model"
	"hullcheck/scan"
	"hullcheck/store"
)

type engine struct {
	now    time.Time
	listed atomic.Int32
	asked  []string
	folder string
	disks  []model.Disk
}

func (e *engine) State() scan.Live {
	return scan.Live{Running: []scan.Job{{Kind: "scan", ImageID: "img1", Names: []string{"web"}, Step: "testing"}}, Waiting: []scan.Job{}}
}
func (e *engine) ScanAll() error { e.asked = append(e.asked, "all"); return nil }
func (e *engine) ScanContainer(n string) error {
	if n == "gone" {
		return scan.ErrUnknown
	}
	e.asked = append(e.asked, n)
	return nil
}
func (e *engine) SetFolder(_ context.Context, p string) error { e.folder = p; return nil }

func finding(id, sev, pkg string) model.Finding {
	return model.Finding{ID: id, Severity: sev, Package: pkg, Version: "1", FixState: "fixed", FixVersion: "2"}
}

type rig struct {
	t *testing.T
	h http.Handler
	s *store.Store
	e *engine
	c []*http.Cookie
}

func build(t *testing.T) *rig {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "h.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	now := time.Now()
	st.SaveContainers([]model.Container{{Name: "web", ImageID: "old", Ref: "web:latest", State: "running"}}, now.Add(-time.Hour))
	st.SaveContainers([]model.Container{{Name: "web", ImageID: "img1", Ref: "web:latest", State: "running"}, {Name: "my 100% db", ImageID: "img2", Ref: "db:1", State: "exited"},
		{Name: "clean", ImageID: "img3", Ref: "clean:1", State: "running"}, {Name: "fresh", ImageID: "img4", Ref: "fresh:1", State: "running"}}, now)
	for _, id := range []string{"img1", "img2", "img3"} {
		st.SaveImage(model.Image{ID: id, Created: now, RepoDigests: []string{"x@sha256:1"}})
	}
	var before, after []model.Finding // 16 before, 13 now: 5 fixed, 2 new
	for i := range 16 {
		before = append(before, finding(fmt.Sprintf("CVE-1-%d", i), "high", "nginx"))
	}
	after = append(after, before[5:]...)
	after = append(after, finding("CVE-2-0", "critical", "openssl"), finding("ELSA-9", "medium", "curl"))
	after[12].Aliases = []string{"CVE-7-7001", "CVE-7-7002"}
	st.SaveScan(model.Scan{ImageID: "old", State: "done", At: now}, before)
	st.SaveScan(model.Scan{ImageID: "img1", State: "done", At: now, Packages: 40}, after)
	st.SaveScan(model.Scan{ImageID: "img2", State: "done", At: now}, []model.Finding{finding("CVE-3-0", "high", "a"), finding("CVE-3-0", "high", "b"), finding("CVE-3-1", "low", "a")})
	st.SaveScan(model.Scan{ImageID: "img3", State: "done", At: now}, nil)
	st.SaveTestRun(model.TestRun{ImageID: "img1", Outcome: "ran", User: "0", Ports: []int{80}, Loaded: []string{"/secret/path"}})
	st.Set("webhook", "https://discord.com/api/webhooks/1/SECRETTOKEN")
	e := &engine{now: time.Now(), disks: []model.Disk{{Path: "/mnt/cache", Source: "/dev/a", Free: 40e9, Docker: true}, {Path: "/mnt/disk1", Source: "/dev/md1", Free: 900e9, Array: true}, {Path: "/mnt/fast", Source: "/dev/n", Free: 700e9}}}
	h := New(Deps{Store: st, Scanner: e, Now: func() time.Time { return e.now }, DataSource: "/dev/a", Version: "1",
		Disks: func(context.Context) ([]model.Disk, error) {
			e.listed.Add(1)
			time.Sleep(5 * time.Millisecond)
			return e.disks, nil
		},
		CheckWebhook: func(u string) error {
			if !strings.HasPrefix(u, "https://discord.com/") {
				return errors.New("not Discord")
			}
			return nil
		},
		TestAlert: func(context.Context, string) error { return nil }})
	return &rig{t: t, h: h, s: st, e: e}
}

func (r *rig) do(method, path, body string, out any) int {
	r.t.Helper()
	q := httptest.NewRequest(method, path, strings.NewReader(body))
	q.Host = "192.0.2.5:8087"
	for _, c := range r.c {
		q.AddCookie(c)
	}
	w := httptest.NewRecorder()
	r.h.ServeHTTP(w, q)
	if c := w.Result().Cookies(); len(c) > 0 {
		r.c = c
	}
	if out != nil {
		if err := json.Unmarshal(w.Body.Bytes(), out); err != nil {
			r.t.Fatalf("%s %s: %v in %s", method, path, err, w.Body)
		}
	}
	return w.Code
}

func TestOverview(t *testing.T) {
	r := build(t)
	var o struct {
		Counts map[string]int
		Rows   []struct {
			Name    string
			Verdict scan.Verdict
			Hits    []string
		}
		Live scan.Live
	}
	if c := r.do("GET", "/api/overview", "", &o); c != 200 {
		t.Fatal(c)
	}
	if n := o.Counts; n["urgent"] != 0 || n["urgent"]+n["wait"]+n["fine"]+n["unknown"] != 4 || n["total"] != 4 || n["fine"] != 1 || n["unknown"] != 1 {
		t.Errorf("%v", n)
	}
	if len(o.Rows) != 4 || o.Live.Running[0].Step != "testing" {
		t.Errorf("%+v", o)
	}
	for q, want := range map[string]string{"NGINX": "web", "cve-3-0": "my 100% db", "CVE-7-7002": "web", "clean": "clean", "zzz": ""} {
		o.Rows = nil
		r.do("GET", "/api/overview?q="+q, "", &o)
		got := ""
		if len(o.Rows) == 1 {
			got = o.Rows[0].Name
		}
		if len(o.Rows) > 1 || got != want {
			t.Errorf("%s: %+v", q, o.Rows)
		}
		if q == "CVE-7-7002" && (len(o.Rows) != 1 || len(o.Rows[0].Hits) != 1 || o.Rows[0].Hits[0] != "ELSA-9") {
			t.Errorf("does not say which advisory: %+v", o.Rows)
		}
		if o.Counts["total"] != 4 {
			t.Error("the totals change while searching")
		}
	}
}

func TestContainerPage(t *testing.T) {
	r := build(t)
	var d Detail
	if c := r.do("GET", "/api/containers/web", "", &d); c != 200 {
		t.Fatal(c)
	}
	if d.Change == nil || d.Change.Before.Total != 16 || d.Change.Now.Total != 13 || d.Change.Fixed != 5 || d.Change.New != 2 {
		t.Errorf("%+v", d.Change)
	}
	if len(d.Findings) != 13 || d.Findings[0].ID != "CVE-2-0" || d.Run.User != "0" || len(d.Run.Loaded) != 0 {
		t.Errorf("%d findings, %+v", len(d.Findings), d.Run)
	}
	if c := r.do("GET", "/api/containers/my%20100%25%20db", "", &d); c != 200 {
		t.Fatal(c)
	}
	if len(d.Findings) != 1 || len(d.Findings[0].Packages) != 2 || d.Below != 1 {
		t.Errorf("one row per vulnerability, with its packages: %+v, below %d", d.Findings, d.Below)
	}
	if c := r.do("GET", "/api/containers/nope", "", nil); c != 404 {
		t.Error(c)
	}
}

func TestAcceptAndScan(t *testing.T) {
	r := build(t)
	if c := r.do("POST", "/api/containers/web/accept/CVE-2-0", "", nil); c != 200 {
		t.Fatal(c)
	}
	var d Detail
	r.do("GET", "/api/containers/web", "", &d)
	if len(d.Findings) != 12 || len(d.Accepted) != 1 || d.Accepted[0].ID != "CVE-2-0" || d.Verdict.Critical != 0 {
		t.Errorf("%d, %+v", len(d.Findings), d.Accepted)
	}
	r.do("DELETE", "/api/containers/web/accept/CVE-2-0", "", nil)
	if r.do("GET", "/api/containers/web", "", &d); len(d.Findings) != 13 {
		t.Error("not shown again")
	}
	if c := r.do("POST", "/api/containers/web/accept/CVE-none", "", nil); c != 404 {
		t.Error(c)
	}
	r.do("POST", "/api/scan", "", nil)
	r.do("POST", "/api/containers/my%20100%25%20db/scan", "", nil)
	if strings.Join(r.e.asked, "|") != "all|my 100% db" {
		t.Errorf("%v", r.e.asked)
	}
	if c := r.do("POST", "/api/containers/gone/scan", "", nil); c != 404 {
		t.Error(c)
	}
	var ev struct{ Events []model.Event }
	r.do("GET", "/api/history", "", &ev)
	if len(ev.Events) != 2 || ev.Events[1].Kind != "accepted" {
		t.Errorf("%+v", ev)
	}
}

func TestSettingsPage(t *testing.T) {
	r := build(t)
	var raw json.RawMessage
	r.do("GET", "/api/settings", "", &raw)
	if s := string(raw); strings.Contains(s, "SECRETTOKEN") || !strings.Contains(s, `"webhookSet":true`) || !strings.Contains(s, `"passwordSet":false`) || !strings.Contains(s, `"my 100% db"`) {
		t.Error(s)
	}
	g := model.Defaults()
	g.WorkFolder, g.KeepFreeGB, g.Exposed = "/evil", 20, []string{"web"}
	b, _ := json.Marshal(g)
	if c := r.do("PUT", "/api/settings", string(b), nil); c != 200 {
		t.Fatal(c)
	}
	if h, _ := r.s.Settings(); h.WorkFolder != "" || h.KeepFreeGB != 20 || len(h.Exposed) != 1 {
		t.Errorf("%+v", h)
	}
	for name, change := range map[string]func(*model.Settings){
		"no room kept": func(g *model.Settings) { g.KeepFreeGB = 0 }, "bad time": func(g *model.Settings) { g.DailyAt = "25:00" }, "bad summary time": func(g *model.Settings) { g.SummaryAt = "8" },
		"too many at once": func(g *model.Settings) { g.Parallel = 50 }, "severity": func(g *model.Settings) { g.Lowest = "none" }, "seconds": func(g *model.Settings) { g.TestSeconds = 0 },
		"writes": func(g *model.Settings) { g.TestMaxMB = 0 }, "history": func(g *model.Settings) { g.HistoryDays = 0 }, "alerts": func(g *model.Settings) { g.AlertNow = "x" }, "accept": func(g *model.Settings) { g.AcceptDays = -1 },
	} {
		g := model.Defaults()
		change(&g)
		b, _ := json.Marshal(g)
		if c := r.do("PUT", "/api/settings", string(b), nil); c != 400 {
			t.Errorf("%s: %d", name, c)
		}
	}
	if c := r.do("PUT", "/api/webhook", `{"url":"https://evil.example/x"}`, nil); c != 400 {
		t.Error(c)
	}
	r.do("DELETE", "/api/webhook", "", nil)
	if v, _ := r.s.Get("webhook"); v != "" {
		t.Error("webhook not removed")
	}
}

func TestDisksAndFolder(t *testing.T) {
	r := build(t)
	var o struct {
		Disks []struct {
			Path, Folder     string
			Suggested, Avoid bool
		}
	}
	r.do("GET", "/api/disks", "", &o)
	if len(o.Disks) != 3 || o.Disks[0].Path != "/mnt/fast" || !o.Disks[0].Suggested || o.Disks[0].Folder != "/mnt/fast/hullcheck" || o.Disks[1].Avoid || o.Disks[2].Path != "/mnt/cache" || !o.Disks[2].Avoid {
		t.Errorf("%+v", o)
	}
	r.e.disks = []model.Disk{{Path: "/", Source: "/dev/a", Free: 100e9, Docker: true}} // an ordinary server with one disk
	r.e.now = r.e.now.Add(time.Hour)
	r.do("GET", "/api/disks", "", &o)
	if len(o.Disks) != 1 || !o.Disks[0].Suggested || o.Disks[0].Avoid || o.Disks[0].Folder != "/var/lib/hullcheck" {
		t.Errorf("%+v", o)
	}
	for _, p := range []string{"", "hullcheck", "/", "/mnt/user/appdata/x", "/mnt/user0/x", "/mnt/fast/../cache/x", "/mnt/fast/", "/etc/x", "/proc/1", "/var/lib/docker/x", "/mnt/a\\nb", "/mnt/remotes/nas"} {
		if c := r.do("PUT", "/api/workfolder", `{"path":"`+p+`"}`, nil); c != 400 || r.e.folder != "" {
			t.Errorf("%q: %d", p, c)
		}
	}
	if c := r.do("PUT", "/api/workfolder", `{"path":"/mnt/fast/hullcheck"}`, nil); c != 200 || r.e.folder != "/mnt/fast/hullcheck" {
		t.Errorf("%d %q", c, r.e.folder)
	}
}

func TestSuggestsAFastDiskWithRoom(t *testing.T) {
	ds := []model.Disk{{Path: "/mnt/big", Free: 1100e9}, {Path: "/mnt/ssd", Free: 700e9, Fast: true}, {Path: "/mnt/small-ssd", Free: 30e9, Fast: true}, {Path: "/mnt/cache", Free: 900e9, Fast: true, Docker: true}}
	if r := rate(ds, ""); r[0].Path != "/mnt/ssd" || !r[0].Suggested || r[1].Path != "/mnt/big" || r[3].Path != "/mnt/cache" || !r[3].Avoid {
		t.Errorf("%+v", r)
	}
}

func TestPassword(t *testing.T) {
	r := build(t)
	if c := r.do("PUT", "/api/password", `{"password":"short"}`, nil); c != 400 {
		t.Error(c)
	}
	if c := r.do("PUT", "/api/password", `{"password":"correct horse"}`, nil); c != 200 {
		t.Fatal(c)
	}
	if v, _ := r.s.Get("password"); v == "" || strings.Contains(v, "horse") {
		t.Errorf("stored as %q", v)
	}
	if c := r.do("GET", "/api/overview", "", nil); c != 200 {
		t.Error("whoever sets the password should stay in: ", c)
	}
	mine := r.c
	if !mine[0].HttpOnly || mine[0].SameSite != http.SameSiteStrictMode {
		t.Errorf("%+v", mine[0])
	}
	r.c = nil
	for _, p := range []string{"GET /api/overview", "GET /api/containers/web", "POST /api/scan", "GET /api/queue", "GET /api/history", "GET /api/settings", "PUT /api/settings", "GET /api/disks", "PUT /api/workfolder",
		"PUT /api/webhook", "DELETE /api/webhook", "POST /api/webhook/test", "PUT /api/password", "POST /api/containers/web/scan", "POST /api/containers/web/accept/x", "GET /api/anything"} {
		m, u, _ := strings.Cut(p, " ")
		if c := r.do(m, u, "{}", nil); c != 401 {
			t.Errorf("%s without a session: %d", p, c)
		}
	}
	r.c = []*http.Cookie{{Name: mine[0].Name, Value: mine[0].Value[:len(mine[0].Value)-2] + "00"}}
	if c := r.do("GET", "/api/overview", "", nil); c != 401 {
		t.Error("forged session accepted")
	}
	r.c = nil
	if c := r.do("POST", "/api/login", `{"password":"correct horse"}`, nil); c != 200 {
		t.Fatal(c)
	}
	if c := r.do("GET", "/api/overview", "", nil); c != 200 {
		t.Error(c)
	}
	if c := r.do("PUT", "/api/password", `{"password":""}`, nil); c != 200 {
		t.Error(c)
	}
	r.c = nil
	if c := r.do("GET", "/api/overview", "", nil); c != 200 {
		t.Error("password switched off, still asked: ", c)
	}
}

func TestLoginLimit(t *testing.T) {
	r := build(t)
	r.do("PUT", "/api/password", `{"password":"correct horse"}`, nil)
	r.c = nil
	for i := range 5 {
		if c := r.do("POST", "/api/login", `{"password":"wrong"}`, nil); c != 401 {
			t.Errorf("try %d: %d", i, c)
		}
	}
	if c := r.do("POST", "/api/login", `{"password":"correct horse"}`, nil); c != 429 {
		t.Errorf("sixth try: %d", c)
	}
}

// The page only asks for the rest when rev changed.
func TestQueueTellsWhatChanged(t *testing.T) {
	r := build(t)
	var a, b struct {
		Rev         int64
		Now         time.Time
		TestSeconds int
		DailyAt     string
		Running     []scan.Job
	}
	r.do("GET", "/api/queue", "", &a)
	if len(a.Running) != 1 || time.Since(a.Now) > time.Minute || a.TestSeconds != 60 || a.DailyAt != "04:00" {
		t.Errorf("%+v", a)
	}
	r.do("POST", "/api/containers/web/accept/CVE-2-0", "", nil)
	if r.do("GET", "/api/queue", "", &b); b.Rev == a.Rev {
		t.Error("accepting a finding does not reach other open pages")
	}
}

func TestAppdataOnZFS(t *testing.T) {
	ds := []model.Disk{{Path: "/mnt/cache", Source: "cache", Free: 900e9, Fast: true}, {Path: "/mnt/disk1", Source: "/dev/md1p1", Free: 500e9, Array: true}}
	for _, src := range []string{"cache", "cache/appdata", "cache/appdata/hullcheck"} {
		if r := rate(ds, src); r[0].Path != "/mnt/disk1" || !r[1].Avoid || !r[1].AppData {
			t.Errorf("%s: %+v", src, r)
		}
	}
	if r := rate(ds, "cache2/appdata"); r[0].Path != "/mnt/cache" {
		t.Errorf("%+v", r)
	}
}

func TestDisksAreNotListedForEveryRequest(t *testing.T) {
	r := build(t)
	var wg sync.WaitGroup
	for range 20 {
		wg.Add(1)
		go func() { defer wg.Done(); r.do("GET", "/api/disks", "", nil) }()
	}
	wg.Wait()
	if n := r.e.listed.Load(); n != 1 {
		t.Errorf("the disks were listed %d times", n)
	}
	r.e.now = r.e.now.Add(2 * time.Minute)
	r.do("GET", "/api/disks", "", nil)
	if n := r.e.listed.Load(); n != 2 {
		t.Errorf("not listed again later: %d", n)
	}
}

func TestGroupsOnThePage(t *testing.T) {
	r := build(t)
	open, doubted, likely := finding("CVE-4-0", "high", "a"), finding("CVE-4-1", "critical", "b"), finding("CVE-4-2", "medium", "c")
	open.FixState, open.FixVersion = "wont-fix", ""
	doubted.FixState, doubted.FixVersion, doubted.Past, doubted.InUse = "not-fixed", "", "1.5", true
	likely.EPSS = 0.25
	r.s.SaveScan(model.Scan{ImageID: "img1", State: "done", At: time.Now()}, []model.Finding{open, doubted, likely, finding("CVE-4-3", "high", "d")})
	r.s.SaveScan(model.Scan{ImageID: "newer:sha256:n", State: "done", At: time.Now()}, []model.Finding{open, doubted, likely})
	r.s.SaveNewer(model.Newer{ImageID: "img1", State: "scanned", Digest: "sha256:n"})
	var d Detail
	r.do("GET", "/api/containers/web", "", &d)
	got := map[string]string{}
	for _, i := range d.Findings {
		got[i.ID] = i.Group + " " + i.Fix + " " + i.Past
	}
	want := map[string]string{"CVE-4-0": "none never ", "CVE-4-1": "doubt none 1.5", "CVE-4-2": "risk made ", "CVE-4-3": "now newer "}
	if !maps.Equal(got, want) {
		t.Errorf("%v", got)
	}
	if d.Findings[0].ID != "CVE-4-2" {
		t.Errorf("likely attacks do not come first: %v", d.Findings[0])
	}
	if d.InUse != 0 || d.Verdict.Doubt != 1 || d.Change.Now.Total != 3 || d.Change.New != 3 {
		t.Errorf("a false alarm is counted: %+v %+v", d, d.Change)
	}
}

// "Not seen in use" may only be said when there was something to see.
func TestSeen(t *testing.T) {
	r := build(t)
	for want, run := range map[string]model.TestRun{"seen": {Outcome: "ran", Loaded: []string{"/a"}}, "seen too": {Outcome: "wrote_too_much", Loaded: []string{"/a"}},
		"": {Outcome: "stopped_early", Loaded: []string{"/a"}}, " ": {Outcome: "ran"}, "  ": {Outcome: "not_started"}} {
		run.ImageID = "img1"
		r.s.SaveTestRun(run)
		var d Detail
		r.do("GET", "/api/containers/web", "", &d)
		if d.Seen != (strings.TrimSpace(want) != "") {
			t.Errorf("%+v: %v", run, d.Seen)
		}
	}
}
