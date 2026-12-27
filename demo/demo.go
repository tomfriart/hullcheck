// Package demo fills the page with invented containers, to try and test it
// without Docker. Nothing in it comes from a real server.
package demo

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"

	"hullcheck/model"
	"hullcheck/scan"
	"hullcheck/store"
	"hullcheck/web"
)

type engine struct {
	st      *store.Store
	mu      sync.Mutex
	state   string
	waiting []scan.Job
}

func (e *engine) State() scan.Live {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := time.Now()
	set, _ := e.st.Settings()
	l := scan.Live{Running: []scan.Job{}, Waiting: []scan.Job{}, NeedFolder: set.WorkFolder == "", ListBuilt: now.Add(-9 * time.Hour)}
	switch e.state {
	case "first", "empty":
		l.ListBuilt = time.Time{}
	case "docker":
		l.DockerError = "Docker cannot be reached: dial unix /var/run/docker.sock: connect: no such file or directory"
	case "oldlist":
		l.ListBuilt, l.ListError = now.AddDate(0, 0, -5), "grype: could not reach the download server"
	case "noroom":
		l.NoRoom = "The disk of the work folder has 12 GB free. 10 GB must stay free, and the next step needs 5 GB."
		l.Waiting = []scan.Job{{Kind: "update", Why: "daily check", Since: now, NoRoom: l.NoRoom}}
	default:
		l.Running = []scan.Job{{Kind: "scan", ImageID: "img-photos", Names: []string{"photos"}, Why: "asked for", Step: "testing", Since: now.Add(-20 * time.Second), Until: now.Add(time.Duration(60-now.Unix()%60) * time.Second)}}
		l.Waiting = append([]scan.Job{{Kind: "scan", Names: []string{"cloud"}, Why: "new image", Since: now}, {Kind: "newer", Names: []string{"wiki"}, Why: "look for a newer image", Since: now}}, e.waiting...)
	}
	return l
}

func (e *engine) ScanAll() error { return e.ScanContainer("everything") }
func (e *engine) ScanContainer(n string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.waiting = append(e.waiting, scan.Job{Kind: "scan", Names: []string{n}, Why: "asked for", Since: time.Now()})
	return nil
}
func (e *engine) SetFolder(_ context.Context, p string) error {
	if strings.Contains(p, "photos") {
		return errors.New("This folder already has other files in it. Choose an empty one.")
	}
	g, err := e.st.Settings()
	if err != nil {
		return err
	}
	g.WorkFolder = p
	return e.st.SaveSettings(g)
}

func findings(seed, critical, high, medium, low int, fixed bool) (out []model.Finding) {
	pk := []string{"openssl", "libxml2", "curl", "zlib", "imagemagick", "ffmpeg", "glibc", "python3.12", "busybox", "sqlite", "nginx", "a-package-with-a-remarkably-long-name-in-it"}
	n := 0
	for _, x := range []struct {
		sev string
		n   int
	}{{"critical", critical}, {"high", high}, {"medium", medium}, {"low", low}} {
		for i := range x.n {
			f := model.Finding{ID: fmt.Sprintf("CVE-0000-%04d", seed*100+n), Severity: x.sev, Package: pk[(seed+n)%len(pk)], Version: fmt.Sprintf("1.%d.%d", seed, i), Type: "deb",
				InUse: n%3 == 0, EPSS: float64(n%8) / 300, FixState: "fixed", FixVersion: "9.9"}
			if !fixed || n%4 == 3 {
				f.FixState, f.FixVersion = []string{"not-fixed", "wont-fix"}[n%2], ""
			}
			out = append(out, f)
			n++
		}
	}
	return
}

// New returns what the page needs, filled with an invented server. state picks
// one of the situations to look at: "", first, empty, docker, oldlist, noroom or login.
func New(state string) (web.Deps, error) {
	dir, err := os.MkdirTemp("", "hullcheck-demo-")
	if err != nil {
		return web.Deps{}, err
	}
	st, err := store.Open(filepath.Join(dir, "demo.db"))
	if err != nil {
		return web.Deps{}, err
	}
	e := &engine{st: st, state: state}
	now := time.Now()
	g := model.Defaults()
	g.Exposed = []string{"cloud", "chat", "media"}
	if state != "first" {
		g.WorkFolder = "/mnt/fast/hullcheck"
	}
	st.SaveSettings(g)
	st.Set("webhook", "demo")

	type c struct {
		name, ref               string
		cr, hi, me, lo          int
		newer                   string // none, available, scanned, unknown, local
		left                    [3]int // of critical, high and medium, still in the newer image
		age                     int    // days
		outcome, user, lastLine string
		ports                   []int
		state                   string
	}
	list := []c{
		{"old-database", "example/sql:8.1", 9, 41, 60, 12, "none", [3]int{}, 1100, "stopped_early", "999", "[ERROR] Database is not set up and no password was given", nil, "done"},
		{"cloud", "example/cloud:latest", 1, 4, 8, 3, "scanned", [3]int{1, 1, 2}, 20, "ran", "0", "", []int{80, 443}, "done"},
		{"chat", "example/chat-server:latest", 2, 14, 22, 9, "none", [3]int{}, 45, "ran", "991", "", []int{8008}, "done"},
		{"photos", "example/photos:v2", 1, 7, 12, 30, "scanned", [3]int{}, 60, "ran", "0", "", []int{2283}, "done"},
		{"homegrown", "homegrown:local", 1, 2, 6, 2, "local", [3]int{}, 90, "ran", "1000", "", []int{8080}, "done"},
		{"broken-image", "example/broken:latest", 0, 0, 0, 0, "none", [3]int{}, 30, "", "", "", nil, "incomplete"},
		{"wiki", "example/wiki:23", 0, 4, 11, 5, "scanned", [3]int{0, 2, 4}, 100, "ran", "0", "", []int{80}, "done"},
		{"cache", "example/kv:7", 2, 5, 9, 1, "none", [3]int{}, 25, "ran", "999", "", []int{6379}, "done"},
		{"a-container-with-quite-a-long-name-for-small-screens", "registry.example.org:5000/some/deeply/nested/image-name:2026.12.1", 0, 2, 5, 0, "unknown", [3]int{}, 12, "wrote_too_much", "0", "", nil, "done"},
		{"media", "example/media:latest", 1, 0, 11, 4, "none", [3]int{}, 14, "ran", "0", "", []int{8096}, "done"},
		{"dns", "example/dns:latest", 0, 0, 0, 2, "none", [3]int{}, 9, "ran", "0", "", []int{53, 3000}, "done"},
		{"notes", "example/notes:3", 0, 0, 0, 0, "available", [3]int{}, 40, "ran", "1000", "", []int{4000}, "done"},
		{"git", "example/git:1.22", 0, 0, 0, 0, "none", [3]int{}, 15, "stopped_early", "", "", nil, "done"},
		{"metrics", "example/metrics:latest", 0, 0, 0, 1, "none", [3]int{}, 33, "not_started", "", "no command specified", nil, "done"},
		{"proxy", "example/proxy:v3", 0, 0, 0, 0, "none", [3]int{}, 5, "ran", "0", "", []int{80}, "done"},
		{"backup", "example/backup:latest", 0, 0, 0, 0, "none", [3]int{}, 8, "ran", "0", "", nil, "done"},
	}
	var cs, before []model.Container
	for i, x := range list {
		if state == "empty" {
			break
		}
		id := "img-" + x.name
		run := "running"
		if x.name == "backup" {
			run = "exited"
		}
		k := model.Container{Name: x.name, ID: x.name, Ref: x.ref, ImageID: id, State: run}
		cs = append(cs, k)
		if x.name == "cloud" {
			k.ImageID = "img-cloud-before"
			st.SaveScan(model.Scan{ImageID: k.ImageID, State: "done", At: now.AddDate(0, 0, -3)}, append(findings(1, 1, 4, 8, 3, true)[2:], findings(40, 0, 1, 4, 0, true)...))
		}
		before = append(before, k)
		if state == "first" {
			continue
		}
		digests := []string{"example@sha256:1"}
		if x.newer == "local" {
			digests = nil
		}
		st.SaveImage(model.Image{ID: id, Ref: x.ref, Size: int64(80+i*97) * 1e6, Created: now.AddDate(0, 0, -x.age), RepoDigests: digests})
		fs := findings(i, x.cr, x.hi, x.me, x.lo, x.name != "cache")
		if x.name == "cache" || x.name == "old-database" {
			fs[0].Exploited = x.name == "old-database"
			fs[1].Aliases = []string{"CVE-0000-7001", "CVE-0000-7002"}
			fs[1].ID = fmt.Sprintf("EXSA-0000-%04d", i)
		}
		if x.name == "chat" {
			fs[2].EPSS = 0.42
		}
		if x.name == "cloud" { // a list that is behind, and a newer version
			for n, sev := range []string{"critical", "high", "medium"} {
				fs = append(fs, model.Finding{ID: fmt.Sprintf("CVE-0000-90%02d", n), Severity: sev, Package: "openssl", Version: "3.6.5-1", Type: "alpm", FixState: "not-fixed", Past: "3.0.4", EPSS: 0.3})
			}
		}
		if x.name == "cache" {
			st.SaveSmaller(model.Smaller{ImageID: id, Ref: x.ref + "-alpine", Digest: "sha256:small", At: now})
			st.SaveScan(model.Scan{ImageID: "smaller:sha256:small", State: "done", At: now}, findings(50, 0, 1, 2, 0, true))
		}
		sc := model.Scan{ImageID: id, State: x.state, OS: "Example Linux 12", Packages: 60 + i*31, Types: map[string]int{"deb": 60}, At: now.Add(-time.Duration(8*60+i) * time.Minute)}
		if x.state == "incomplete" {
			sc.Error = "the image could not be read fully: it has a list of rpm packages (var/lib/rpm/Packages), but none of them were found"
		}
		if x.name == "cloud" {
			sc.At = now.Add(-8 * time.Minute)
		}
		st.SaveScan(sc, fs)
		if x.outcome != "" {
			st.SaveTestRun(model.TestRun{ImageID: id, Outcome: x.outcome, User: x.user, Ports: x.ports, LastLine: x.lastLine, ExitCode: map[bool]int{true: 1}[x.outcome == "stopped_early"], Seconds: map[bool]int{true: 2, false: 60}[x.outcome == "stopped_early"], At: now, Loaded: []string{"/usr/bin/" + x.name}})
		}
		n := model.Newer{ImageID: id, State: x.newer, At: now}
		if x.newer == "scanned" {
			n.Digest = "sha256:" + x.name
			var still []model.Finding
			for sev, keep := range map[string]int{"critical": x.left[0], "high": x.left[1], "medium": x.left[2]} {
				for _, f := range fs {
					if f.Severity == sev && (keep > 0 || x.name != "photos" && f.FixState != "fixed") {
						still = append(still, f)
						keep--
					}
				}
			}
			st.SaveScan(model.Scan{ImageID: "newer:" + n.Digest, State: "done", At: now}, still)
		}
		if x.newer == "unknown" {
			n.Error = "denied: requested access to the resource is denied"
		}
		st.SaveNewer(n)
	}
	st.SaveContainers(before, now.AddDate(0, 0, -3))
	st.SaveContainers(cs, now.Add(-10*time.Minute))
	if state != "first" && state != "empty" {
		st.Accept("wiki", "CVE-0000-0600", now.AddDate(0, 0, 40))
		for i, ev := range []model.Event{
			{Kind: "new_image", Container: "cloud", Text: "Moved to a new image"}, {Kind: "scanned", Container: "cloud", Text: "Scanned: 1 critical, 4 high, 8 medium, 3 low"},
			{Kind: "found", Container: "chat", Text: "2 new: CVE-0000-0201, CVE-0000-0202"}, {Kind: "newer", Container: "photos", Text: "A newer image exists"},
			{Kind: "accepted", Container: "wiki", Text: "Accepted CVE-0000-0600 for 90 days"}, {Kind: "error", Container: "broken-image", Text: "Could not be read fully: it has a list of rpm packages, but none of them were found"},
			{Kind: "error", Text: "The vulnerability list could not be updated: grype: could not reach the download server"},
		} {
			ev.At = now.Add(-time.Duration(i*i*7) * time.Hour)
			st.AddEvent(ev)
		}
	}
	d := web.Deps{Store: st, Scanner: e, Now: time.Now, DataSource: "/dev/cache", Version: "demo", Demo: true,
		FreeData: func() [2]uint64 { return [2]uint64{120e9, 500e9} }, FreeDocker: func() [2]uint64 { return [2]uint64{35e9, 100e9} },
		Disks: func(context.Context) ([]model.Disk, error) {
			return []model.Disk{{Path: "/mnt/fast", Source: "/dev/fast", Free: 610e9, Total: 1000e9, Fast: true}, {Path: "/mnt/usb", Source: "/dev/usb", Free: 1500e9, Total: 2000e9}, {Path: "/mnt/disk1", Source: "/dev/md1", Free: 2100e9, Total: 8000e9, Array: true},
				{Path: "/mnt/cache", Source: "/dev/cache", Free: 120e9, Total: 500e9, Docker: true}}, nil
		},
		CheckWebhook: func(u string) error {
			if !strings.HasPrefix(u, "https://discord.com/api/webhooks/") {
				return errors.New("The Discord address must look like https://discord.com/api/webhooks/…")
			}
			return nil
		},
		TestAlert: func(context.Context, string) error { return errors.New("The demo does not send messages.") }}
	if state == "login" {
		b, err := bcrypt.GenerateFromPassword([]byte("demo-demo"), bcrypt.MinCost)
		if err != nil {
			return d, err
		}
		st.Set("password", string(b))
	}
	return d, nil
}
