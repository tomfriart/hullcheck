package scan

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"hullcheck/model"
	"hullcheck/store"
)

// newerWorld has one scanned container whose image has 26 findings.
func newerWorld(t *testing.T, w *world, ref string, digests []string, prepare func(*store.Store)) (*Scanner, *store.Store, func() model.Newer) {
	w.cs = []model.Container{{Name: "web", ID: "c", Ref: ref, ImageID: "img1", State: "running"}}
	s, st, ctx := setup(t, w, func(st *store.Store) {
		st.SaveContainers(w.cs, time.Now())
		st.SaveImage(model.Image{ID: "img1", RepoDigests: digests, Size: gb, Created: time.Now()})
		st.SaveScan(model.Scan{ImageID: "img1", State: "done", At: time.Now(), Types: map[string]int{"deb": 9}}, found(26, "critical", false))
		st.Set("listBuilt", time.Now().Format(time.RFC3339))
		if prepare != nil {
			prepare(st)
		}
	})
	return s, st, func() model.Newer {
		s.jobs = ctx
		if err := s.newer(ctx, &Job{Kind: "newer", ImageID: "img1", Names: []string{"web"}}); err != nil {
			t.Fatal(err)
		}
		n, _, _ := st.Newer("img1")
		return n
	}
}

func there(d string) func(string) (string, error) {
	return func(string) (string, error) { return d, nil }
}

func TestNewerNone(t *testing.T) {
	// one image can be known under several names, each with its own id
	w := &world{digest: there("sha256:d2")}
	_, _, check := newerWorld(t, w, "redis:latest", []string{"mirror/redis@sha256:d1", "redis@sha256:d2"}, nil)
	if n := check(); n.State != "none" || w.did("ask redis:latest") != 1 || w.did("fetch") != 0 {
		t.Errorf("%+v %v", n, w.log)
	}
}

func TestNewerIsScanned(t *testing.T) {
	w := &world{digest: there("sha256:new"), match: func(id string) ([]model.Finding, error) { return nil, nil }}
	_, st, check := newerWorld(t, w, "ghcr.io:443/me/web:1.2", []string{"ghcr.io:443/me/web@sha256:d1"}, nil)
	if n := check(); n.State != "scanned" || n.Digest != "sha256:new" || w.did("fetch newer:sha256:new ghcr.io:443/me/web@sha256:new") != 1 || w.did("copy") != 0 {
		t.Errorf("%+v %v", n, w.log)
	}
	rows, _ := Rows(st, time.Now())
	if v := rows[0].Verdict; v.Action != "Update" || v.Reason != "Fixes all 26" || v.Level != "urgent" {
		t.Errorf("%+v", v)
	}
	check() // the next day: same newer image, so only matched again
	if w.did("fetch") != 1 || w.did("match newer:sha256:new") != 2 {
		t.Errorf("%v", w.log)
	}
}

func TestNewerNotScanned(t *testing.T) {
	w := &world{digest: there("sha256:new")}
	_, st, check := newerWorld(t, w, "web:1", []string{"web@sha256:d1"}, func(st *store.Store) { g, _ := st.Settings(); g.NewerImages = false; st.SaveSettings(g) })
	if n := check(); n.State != "available" || w.did("fetch") != 0 {
		t.Errorf("%+v %v", n, w.log)
	}
	if rows, _ := Rows(st, time.Now()); rows[0].Verdict.Reason != "A newer image exists" {
		t.Errorf("%+v", rows[0].Verdict)
	}
}

// Nothing to fix: the download would tell nothing.
func TestNewerOfCleanImage(t *testing.T) {
	w := &world{digest: there("sha256:new")}
	_, _, check := newerWorld(t, w, "web:1", []string{"web@sha256:d1"}, func(st *store.Store) {
		st.SaveScan(model.Scan{ImageID: "img1", State: "done", At: time.Now()}, found(3, "low", false))
	})
	if n := check(); n.State != "available" || w.did("fetch") != 0 {
		t.Errorf("%+v %v", n, w.log)
	}
}

func TestNewerNotAsked(t *testing.T) {
	for name, c := range map[string]struct {
		ref     string
		digests []string
		want    string
	}{
		"built here":             {"mine:local", nil, "local"},
		"fixed to one image":     {"redis@sha256:abc", []string{"redis@sha256:abc"}, "none"},
		"name and fixed":         {"redis:7@sha256:abc", []string{"redis@sha256:abc"}, "none"},
		"started without a name": {"", []string{"redis@sha256:abc"}, "unknown"},
	} {
		w := &world{}
		_, _, check := newerWorld(t, w, c.ref, c.digests, nil)
		if n := check(); n.State != c.want || w.did("ask") != 0 {
			t.Errorf("%s: %+v %v", name, n, w.log)
		}
	}
}

// lscr.io really answers the first question with "too many requests".
func TestNewerRetries(t *testing.T) {
	n := 0
	w := &world{digest: func(string) (string, error) {
		if n++; n < 3 {
			return "", errors.New("toomanyrequests: retry-after: 402.748µs, allowed: 44000/minute")
		}
		return "sha256:d1", nil
	}}
	s, _, check := newerWorld(t, w, "web:1", []string{"web@sha256:d1"}, nil)
	var waits []time.Duration
	s.sleep = func(_ context.Context, d time.Duration) { waits = append(waits, d) }
	if got := check(); got.State != "none" || !slices.Equal(waits, []time.Duration{2 * time.Second, 8 * time.Second}) {
		t.Errorf("%+v %v", got, waits)
	}
}

func TestNewerRefused(t *testing.T) {
	w := &world{digest: func(string) (string, error) {
		return "", errors.New("denied: requested access to the resource is denied")
	}}
	s, st, check := newerWorld(t, w, "private/web:1", []string{"private/web@sha256:d1"}, nil)
	s.sleep = func(context.Context, time.Duration) {}
	if n := check(); n.State != "unknown" || !strings.Contains(n.Error, "denied") || w.did("ask") != 1 {
		t.Errorf("%+v %v", n, w.log)
	}
	rows, _ := Rows(st, time.Now())
	if v := rows[0].Verdict; v.Reason != "Could not check for a newer image" || v.Critical != 26 {
		t.Errorf("%+v", v)
	}
	// what was known yesterday stays when the registry is down today
	st.SaveNewer(model.Newer{ImageID: "img1", State: "available", Digest: "sha256:new"})
	if n := check(); n.State != "available" || n.Error != "" && !strings.Contains(n.Error, "denied") {
		t.Errorf("%+v", n)
	}
}

func TestNewerCannotBeRead(t *testing.T) {
	for name, read := range map[string]func(string) (model.Info, error){
		"fails": func(string) (model.Info, error) { return model.Info{}, errors.New("syft: broken") },
		"lost its whole system": func(string) (model.Info, error) {
			return model.Info{Packages: 2, Types: map[string]int{"python": 2}}, nil
		},
	} {
		w := &world{digest: there("sha256:new"), read: read}
		_, st, check := newerWorld(t, w, "web:1", []string{"web@sha256:d1"}, nil)
		if n := check(); n.State != "available" || n.Error == "" {
			t.Errorf("%s: %+v", name, n)
		}
		if rows, _ := Rows(st, time.Now()); rows[0].Verdict.Reason != "A newer image exists" { // and no claim about what it fixes
			t.Errorf("%s: %+v", name, rows[0].Verdict)
		}
	}
}

func TestNewerNoRoom(t *testing.T) {
	w := &world{digest: there("sha256:new"), free: 11 * gb} // image 1 GB: needs 2, keeps 10
	s, _, _ := newerWorld(t, w, "web:1", []string{"web@sha256:d1"}, nil)
	if err := s.newer(context.Background(), &Job{Kind: "newer", ImageID: "img1"}); !errors.Is(err, ErrNoRoom) || w.did("fetch") != 0 {
		t.Errorf("%v %v", err, w.log)
	}
}

func TestPinned(t *testing.T) {
	for ref, want := range map[string]string{"redis": "redis@sha256:x", "redis:7": "redis@sha256:x", "host:5000/a/b": "host:5000/a/b@sha256:x", "host:5000/a/b:v1": "host:5000/a/b@sha256:x"} {
		if got := pinned(ref, "sha256:x"); got != want {
			t.Errorf("%s: %s", ref, got)
		}
	}
}

func TestOverviewSaysProtect(t *testing.T) {
	for state, want := range map[string]string{"none": "Protect", "available": "Wait"} { // the newer image is about to be read
		_, st, _ := newerWorld(t, &world{}, "web:1", []string{"web@sha256:d1"}, func(st *store.Store) {
			st.SaveScan(model.Scan{ImageID: "img1", State: "done", At: time.Now()}, with(found(1, "high", false), "", 0.5))
			st.SaveNewer(model.Newer{ImageID: "img1", State: state})
		})
		if rows, _ := Rows(st, time.Now()); rows[0].Verdict.Action != want || rows[0].Verdict.Level != "urgent" {
			t.Errorf("%s: %+v", state, rows[0].Verdict)
		}
	}
}
