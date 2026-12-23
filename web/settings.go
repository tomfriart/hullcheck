package web

import (
	"context"
	"net/http"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"

	"hullcheck/model"
)

func (s *server) settings(w http.ResponseWriter, r *http.Request) {
	g, err := s.Store.Settings()
	if err != nil {
		oops(w, err)
		return
	}
	cs, err := s.Store.Containers()
	if err != nil {
		oops(w, err)
		return
	}
	names := []string{}
	for _, c := range cs {
		names = append(names, c.Name)
	}
	hook, _ := s.Store.Get("webhook")
	pass, _ := s.Store.Get("password")
	writeJSON(w, http.StatusOK, map[string]any{"settings": g, "containers": names, "webhookSet": hook != "", "passwordSet": pass != ""})
}

var clockTime = regexp.MustCompile(`^([01]\d|2[0-3]):[0-5]\d$`)

// check returns what is wrong with the settings, or "".
func check(g model.Settings) string {
	in := func(n, low, high int) bool { return n >= low && n <= high }
	switch {
	case !in(g.KeepFreeGB, 1, 1000):
		return "Keep between 1 and 1000 GB free."
	case !in(g.HistoryDays, 1, 3650):
		return "Keep history for 1 to 3650 days."
	case !clockTime.MatchString(g.DailyAt), !clockTime.MatchString(g.SummaryAt):
		return "Fill in a time such as 04:00."
	case !in(g.Parallel, 1, 8):
		return "Scan 1 to 8 images at the same time."
	case !in(g.TestSeconds, 10, 600):
		return "Let a test copy run for 10 to 600 seconds."
	case !in(g.TestMaxMB, 100, 20000):
		return "Let a test copy write between 100 MB and 20 GB."
	case !slices.Contains([]string{"low", "medium", "high", "critical"}, g.Lowest):
		return "Choose the lowest severity to show."
	case !in(g.AcceptDays, 0, 3650):
		return "Let accepted findings return within 3650 days, or never."
	case !slices.Contains([]string{"critical", "high", "none"}, g.AlertNow):
		return "Choose what to send at once."
	}
	return ""
}

func (s *server) saveSettings(w http.ResponseWriter, r *http.Request) {
	old, err := s.Store.Settings()
	if err != nil {
		oops(w, err)
		return
	}
	g := old
	if !read(w, r, &g) {
		return
	}
	g.WorkFolder = old.WorkFolder // has its own request, because it moves files
	if msg := check(g); msg != "" {
		writeErr(w, http.StatusBadRequest, msg)
		return
	}
	if err := s.Store.SaveSettings(g); err != nil {
		oops(w, err)
		return
	}
	done(w)
}

type disk struct {
	model.Disk
	Folder    string `json:"folder"` // what the work folder would be called
	Suggested bool   `json:"suggested,omitempty"`
	Avoid     bool   `json:"avoid,omitempty"`
	AppData   bool   `json:"appdata,omitempty"`
}

// rate orders the disks: away from appdata and Docker, fast and roomy first.
func rate(ds []model.Disk, dataSource string) []disk {
	out := []disk{}
	for _, d := range ds {
		x := disk{Disk: d, Folder: path.Join(d.Path, "hullcheck"), AppData: sameDisk(d.Source, dataSource)}
		if d.Path == "/" {
			x.Folder = "/var/lib/hullcheck"
		}
		x.Avoid = x.AppData || d.Docker || d.Free < 20e9
		out = append(out, x)
	}
	rank := func(d disk) int {
		switch {
		case d.Avoid:
			return 3
		case d.Array:
			return 2
		case d.Fast && d.Free >= 50e9:
			return 0
		}
		return 1
	}
	sort.SliceStable(out, func(i, j int) bool {
		if a, b := rank(out[i]), rank(out[j]); a != b {
			return a < b
		}
		return out[i].Free > out[j].Free
	})
	if len(out) > 0 {
		out[0].Suggested, out[0].Avoid = true, false // when there is no better disk, this is the one
	}
	return out
}

// sameDisk compares what two folders are on: a disk, or a part of a ZFS pool
// such as cache/appdata.
func sameDisk(a, b string) bool {
	pool := func(s string) string {
		if strings.HasPrefix(s, "/") {
			return s
		}
		p, _, _ := strings.Cut(s, "/")
		return p
	}
	return b != "" && pool(a) == pool(b)
}

// diskList asks at most every 30 seconds: every answer takes a worker.
func (s *server) diskList(ctx context.Context) ([]model.Disk, error) {
	s.listing.Lock()
	defer s.listing.Unlock()
	if age := s.Now().Sub(s.listAt); s.listed != nil && age >= 0 && age < 30*time.Second {
		return s.listed, nil
	}
	ds, err := s.Disks(ctx)
	if err == nil {
		s.listed, s.listAt = ds, s.Now()
	}
	return ds, err
}

func (s *server) disks(w http.ResponseWriter, r *http.Request) {
	ds, err := s.diskList(r.Context())
	if err != nil {
		writeErr(w, http.StatusBadGateway, "The disks could not be listed: "+err.Error())
		return
	}
	v := map[string]any{"disks": rate(ds, s.DataSource)}
	if s.FreeData != nil {
		v["appdata"] = s.FreeData()
	}
	if s.FreeDocker != nil {
		v["docker"] = s.FreeDocker()
	}
	writeJSON(w, http.StatusOK, v)
}

// folders of the system itself, and Unraid's combined shares: writing there
// could fill the wrong disk or break something
var offLimits = []string{"/mnt/user", "/mnt/user0", "/mnt/remotes", "/mnt/rootshare", "/mnt/addons", "/proc", "/sys", "/dev", "/run", "/tmp", "/boot", "/etc", "/bin", "/sbin", "/lib", "/lib64", "/usr",
	"/var/lib/docker", "/var/lib/containerd", "/var/run", "/var/log"}

// validFolder returns what is wrong with a work folder, or "".
func validFolder(p string) string {
	switch {
	case p == "" || !strings.HasPrefix(p, "/"):
		return "Fill in the full path of a folder, such as /mnt/disk/hullcheck."
	case p != path.Clean(p) || p == "/" || strings.IndexFunc(p, unicode.IsControl) >= 0:
		return "This path is not written as a plain folder name."
	}
	for _, x := range offLimits {
		if p == x || strings.HasPrefix(p, x+"/") {
			if strings.HasPrefix(x, "/mnt/user") {
				return "Shares under " + x + " can end up on any disk. Choose one disk, such as /mnt/cache or /mnt/disk1."
			}
			return "Folders under " + x + " cannot be used."
		}
	}
	return ""
}

func (s *server) workFolder(w http.ResponseWriter, r *http.Request) {
	var v struct{ Path string }
	if !read(w, r, &v) {
		return
	}
	if msg := validFolder(v.Path); msg != "" {
		writeErr(w, http.StatusBadRequest, msg)
		return
	}
	if err := s.Scanner.SetFolder(r.Context(), v.Path); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	done(w)
}

func (s *server) saveWebhook(w http.ResponseWriter, r *http.Request) {
	var v struct{ URL string }
	if !read(w, r, &v) {
		return
	}
	v.URL = strings.TrimSpace(v.URL)
	if err := s.CheckWebhook(v.URL); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.Store.Set("webhook", v.URL); err != nil {
		oops(w, err)
		return
	}
	done(w)
}

func (s *server) removeWebhook(w http.ResponseWriter, r *http.Request) {
	if err := s.Store.Set("webhook", ""); err != nil {
		oops(w, err)
		return
	}
	done(w)
}

func (s *server) testWebhook(w http.ResponseWriter, r *http.Request) {
	u, err := s.Store.Get("webhook")
	if err != nil {
		oops(w, err)
		return
	}
	if u == "" {
		writeErr(w, http.StatusBadRequest, "Save a webhook address first.")
		return
	}
	if err := s.TestAlert(r.Context(), u); err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	done(w)
}
