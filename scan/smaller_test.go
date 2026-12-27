package scan

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"hullcheck/model"
	"hullcheck/store"
)

func TestEditions(t *testing.T) {
	for _, c := range [][3]string{
		{"redis:latest", "Debian GNU/Linux 13 (trixie)", "redis:alpine redis:slim"},
		{"redis", "Debian GNU/Linux 13 (trixie)", "redis:alpine redis:slim"},
		{"registry.example.org:5000/me/db:16", "Ubuntu 24.04", "registry.example.org:5000/me/db:16-alpine registry.example.org:5000/me/db:16-slim"},
		{"redis:7-alpine", "", ""}, {"redis:7-alpine3.22", "", ""}, {"python:3.12-slim", "Debian GNU/Linux 13", ""},
		{"redis:latest", "Alpine Linux v3.22", ""}, {"redis:latest", "Wolfi", ""}, {"redis@sha256:abc", "Debian", ""}, {"", "Debian", ""},
	} {
		if got := strings.Join(editions(c[0], c[1]), " "); got != c[2] {
			t.Errorf("%s on %s: %q, want %q", c[0], c[1], got, c[2])
		}
	}
}

// smallerWorld has one scanned container; tags are the names the registry knows, with how much is found in each.
func smallerWorld(t *testing.T, ref string, now *time.Time, tags map[string]int, prepare func(*store.Store)) (*world, *store.Store, func() model.Smaller) {
	w := &world{}
	w.cs = []model.Container{{Name: "web", ID: "c", Ref: ref, ImageID: "img1", State: "running"}}
	w.digest = func(ref string) (string, error) {
		if _, ok := tags[ref]; !ok {
			return "", errors.New("manifest unknown")
		}
		return "sha256:" + strings.NewReplacer(":", "-", "/", "-").Replace(ref), nil
	}
	w.read = func(string) (model.Info, error) {
		return model.Info{Packages: 5, Types: map[string]int{"apk": 5}, Created: *now}, nil
	}
	w.match = func(id string) ([]model.Finding, error) {
		for tag, n := range tags {
			if strings.HasSuffix(id, strings.ReplaceAll(tag, ":", "-")) {
				return found(n, "high", false), nil
			}
		}
		return nil, fmt.Errorf("%w: no such file", ErrNoList)
	}
	s, st, ctx := setup(t, w, func(st *store.Store) {
		st.SaveContainers(w.cs, *now)
		st.SaveImage(model.Image{ID: "img1", RepoDigests: []string{"x@sha256:here"}, Size: gb, Created: *now})
		st.SaveScan(model.Scan{ImageID: "img1", State: "done", At: *now, OS: "Debian GNU/Linux 13", Types: map[string]int{"deb": 9}}, found(40, "high", false))
		st.SaveNewer(model.Newer{ImageID: "img1", State: "none"})
		if prepare != nil {
			prepare(st)
		}
	})
	s.now, s.sleep = func() time.Time { return *now }, func(context.Context, time.Duration) {}
	return w, st, func() model.Smaller {
		t.Helper()
		s.jobs = ctx
		if err := s.smaller(ctx, &Job{Kind: "smaller", ImageID: "img1", Names: []string{"web"}}); err != nil {
			t.Fatal(err)
		}
		n, _, err := st.Smaller("img1")
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
}

func TestSmallerIsSuggested(t *testing.T) {
	now := time.Now()
	tags := map[string]int{"redis:alpine": 6, "redis:slim": 30}
	w, st, look := smallerWorld(t, "redis:latest", &now, tags, nil)
	if n := look(); n.Ref != "redis:alpine" || n.Digest != "sha256:redis-alpine" || w.did("fetch smaller:sha256:redis-alpine redis@sha256:redis-alpine") != 1 || w.did("ask") != 1 || w.did("copy") != 0 {
		t.Errorf("%+v %v", n, w.log)
	}
	e := func() *Edition {
		rows, err := Rows(st, now)
		if err != nil {
			t.Fatal(err)
		}
		return rows[0].Smaller
	}
	if x := e(); x == nil || *x != (Edition{Ref: "redis:alpine", Total: 6, Left: 40}) {
		t.Errorf("%+v", x)
	}

	// in the days after, only the comparison is made again
	now = now.AddDate(0, 0, 1)
	tags["redis:alpine"] = 8
	look()
	if x := e(); x == nil || x.Total != 8 || w.did("ask") != 1 || w.did("fetch") != 1 {
		t.Errorf("%+v %v", x, w.log)
	}
	// and it is only suggested as long as it is clearly better
	now = now.AddDate(0, 0, 1)
	tags["redis:alpine"] = 21
	if look(); e() != nil {
		t.Error("suggested although it is hardly better")
	}
	// a week later the registry is asked again
	now = now.AddDate(0, 0, 6)
	tags["redis:slim"] = 5
	if n := look(); n.Ref != "redis:slim" || w.did("ask") != 3 {
		t.Errorf("%+v %v", n, w.log)
	}

	set, _ := st.Settings()
	set.Smaller = false
	st.SaveSettings(set)
	if before := len(w.log); e() != nil || look().Ref == "" || len(w.log) != before {
		t.Error("still looked for or shown after it was switched off")
	}
}

func TestSmallerIsNotSuggested(t *testing.T) {
	now := time.Now()
	both := map[string]int{"web:1-alpine": 2, "web:1-slim": 2}
	for name, c := range map[string]struct {
		ref     string
		tags    map[string]int
		prepare func(*store.Store)
		asked   int
	}{
		"there is none": {"web:1", nil, nil, 2},
		"hardly better": {"web:1", map[string]int{"web:1-slim": 21}, nil, 2},
		"built here":    {"web:1", both, func(st *store.Store) { st.SaveImage(model.Image{ID: "img1", Created: now}) }, 0},
		"little to gain": {"web:1", both, func(st *store.Store) {
			st.SaveScan(model.Scan{ImageID: "img1", State: "done", At: now}, found(9, "high", false))
		}, 0},
		"an update does it": {"web:1", both, func(st *store.Store) {
			st.SaveNewer(model.Newer{ImageID: "img1", State: "scanned", Digest: "sha256:n"})
		}, 0},
		"not scanned":          {"web:1", both, func(st *store.Store) { st.SaveState("img1", "incomplete", "no rpm") }, 0},
		"already that edition": {"web:1-alpine", both, nil, 0},
	} {
		w, st, look := smallerWorld(t, c.ref, &now, c.tags, c.prepare)
		if n := look(); n.Ref != "" || w.did("ask") != c.asked {
			t.Errorf("%s: %+v %v", name, n, w.log)
		}
		if rows, _ := Rows(st, now); rows[0].Smaller != nil {
			t.Errorf("%s: shown", name)
		}
	}
	// an edition nobody makes any more is worse, whatever the numbers say
	w, _, look := smallerWorld(t, "web:1", &now, both, nil)
	w.read = func(string) (model.Info, error) {
		return model.Info{Types: map[string]int{"apk": 5}, Created: now.AddDate(0, -4, 0)}, nil
	}
	if n := look(); n.Ref != "" || w.did("fetch") != 2 {
		t.Errorf("an old one: %+v %v", n, w.log)
	}
	// and one the scanner could not read is not clean
	w, _, look = smallerWorld(t, "web:1", &now, both, nil)
	w.read = func(string) (model.Info, error) { return model.Info{Types: map[string]int{"go-module": 5}}, nil }
	if n := look(); n.Ref != "" {
		t.Errorf("one without a package system: %+v", n)
	}
}

func TestSmallerKeepsWhatItKnows(t *testing.T) {
	now := time.Now()
	w, st, look := smallerWorld(t, "web:1", &now, map[string]int{"web:1-alpine": 2}, nil)
	look()
	now = now.AddDate(0, 0, 8)
	w.digest = func(string) (string, error) { return "", errors.New("503 service unavailable") }
	if n := look(); n.Ref != "web:1-alpine" {
		t.Errorf("forgotten because the registry was away: %+v", n)
	}
	if n, _, _ := st.Smaller("img1"); now.Sub(n.At) < 7*24*time.Hour {
		t.Error("asked again only in a week")
	}
}

// One day without a good scan says nothing about the smaller edition.
func TestSmallerSurvivesABadScan(t *testing.T) {
	now := time.Now()
	_, st, look := smallerWorld(t, "web:1", &now, map[string]int{"web:1-alpine": 2}, nil)
	look()
	now = now.AddDate(0, 0, 8)
	st.SaveState("img1", "incomplete", "no rpm")
	if n := look(); n.Ref != "web:1-alpine" || now.Sub(n.At) < 24*time.Hour {
		t.Errorf("%+v", n)
	}
}

// It needs to know what an update leaves, so it goes last, and it must never wait for a job that waits for it.
func TestSmallerGoesLast(t *testing.T) {
	w := &world{match: func(id string) ([]model.Finding, error) { return found(40, "high", false), nil }}
	_, st := daily(t, w)
	i := slices.IndexFunc(w.log, func(l string) bool { return l == "ask a:alpine" })
	j := slices.IndexFunc(w.log, func(l string) bool { return l == "ask a:latest" })
	if i < 0 || j < 0 || i < j {
		t.Errorf("%v", w.log)
	}
	if n, ok, _ := st.Smaller("img1"); !ok || n.At.IsZero() {
		t.Errorf("%+v", n)
	}
	// what is still in use is not cleaned away
	st.SaveSmaller(model.Smaller{ImageID: "img1", Ref: "web:1-alpine", Digest: "sha256:s", At: time.Now()})
	s := New(w, w, w, st, time.Now)
	if err := s.clean(context.Background()); err != nil || !slices.Contains(w.kept, "smaller:sha256:s") {
		t.Errorf("%v %v", err, w.kept)
	}
}

// "Scan again" also looks for a smaller edition when that was not done yet; the first scan of everything does not.
func TestAskedScanLooksForSmaller(t *testing.T) {
	w := &world{cs: []model.Container{ctr("a", "img1")}, match: func(string) ([]model.Finding, error) { return found(40, "high", false), nil }}
	s, _, ctx := setup(t, w, nil)
	s.Start(ctx)
	eventually(t, "first scan", func() bool { return w.did("ask a:latest") == 1 && idle(s)() })
	if w.did("ask a:alpine") != 0 {
		t.Errorf("the first scan does more than it has to: %v", w.log)
	}
	if err := s.ScanContainer("a"); err != nil {
		t.Fatal(err)
	}
	eventually(t, "looked for", func() bool { return w.did("ask a:alpine") == 1 && idle(s)() })
	s.ScanContainer("a")
	eventually(t, "scanned again", func() bool { return w.did("read") == 3 && idle(s)() })
	if w.did("ask a:alpine") != 1 {
		t.Errorf("asked every time: %v", w.log)
	}
}
