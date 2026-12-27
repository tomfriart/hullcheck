package store

import (
	"path/filepath"
	"testing"
	"time"

	"hullcheck/model"
)

var t0 = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

func open(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "h.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func save(t *testing.T, s *Store, at time.Time, cs ...model.Container) []Change {
	t.Helper()
	ch, err := s.SaveContainers(cs, at)
	if err != nil {
		t.Fatal(err)
	}
	return ch
}

func TestImageChangeIsReported(t *testing.T) {
	s := open(t)
	a := model.Container{Name: "cloud", ID: "c1", Ref: "example/cloud", ImageID: "sha256:a", State: "running"}
	b := a
	b.ID, b.ImageID = "c2", "sha256:b"
	if ch := save(t, s, t0, a); len(ch) != 0 {
		t.Errorf("a new container is not a change: %v", ch)
	}
	ch := save(t, s, t0.Add(time.Hour), b)
	if len(ch) != 1 || ch[0] != (Change{Name: "cloud", OldImage: "sha256:a", NewImage: "sha256:b"}) {
		t.Errorf("changes %v", ch)
	}
	if ch := save(t, s, t0.Add(2*time.Hour), b); len(ch) != 0 {
		t.Errorf("reported twice: %v", ch)
	}
	got, err := s.Containers()
	if err != nil || len(got) != 1 || got[0].ImageID != "sha256:b" || got[0].PrevImage != "sha256:a" || !got[0].ChangedAt.Equal(t0.Add(time.Hour)) {
		t.Errorf("%+v %v", got, err)
	}
}

// An update removes the container and creates it again; a comparison can fall in between.
func TestRecreatedContainerIsAChange(t *testing.T) {
	s := open(t)
	a := model.Container{Name: "sonarr", ID: "c1", ImageID: "sha256:a"}
	save(t, s, t0, a)
	save(t, s, t0.Add(time.Second))
	if got, _ := s.Containers(); len(got) != 0 {
		t.Errorf("removed container still listed: %v", got)
	}
	a.ID, a.ImageID = "c2", "sha256:b"
	if ch := save(t, s, t0.Add(2*time.Second), a); len(ch) != 1 || ch[0].OldImage != "sha256:a" {
		t.Errorf("changes %v", ch)
	}
}

// Docker reports the bare id once the tag points at a newer image.
func TestNameSurvivesMovedTag(t *testing.T) {
	s := open(t)
	save(t, s, t0, model.Container{Name: "redis", Ref: "redis:latest", ImageID: "sha256:a"})
	save(t, s, t0, model.Container{Name: "redis", Ref: "sha256:a", ImageID: "sha256:a"})
	if got, _ := s.Containers(); got[0].Ref != "redis:latest" {
		t.Errorf("ref %q", got[0].Ref)
	}
}

func TestScanRoundTrip(t *testing.T) {
	s := open(t)
	f := []model.Finding{{ID: "CVE-2026-1", Aliases: []string{"ELSA-1"}, Package: "openssl", Version: "1", Severity: "critical", FixState: "fixed", Exploited: true, EPSS: 0.5, InUse: true}}
	sc := model.Scan{ImageID: "sha256:a", State: "done", Packages: 143, Types: map[string]int{"rpm": 122}, At: t0}
	if err := s.SaveScan(sc, f); err != nil {
		t.Fatal(err)
	}
	got, ok, err := s.Scan("sha256:a")
	if err != nil || !ok || got.Packages != 143 || got.Types["rpm"] != 122 || !got.At.Equal(t0) {
		t.Errorf("%+v %v %v", got, ok, err)
	}
	fs, err := s.Findings("sha256:a")
	if err != nil || len(fs) != 1 || !fs[0].Exploited || !fs[0].InUse || fs[0].Aliases[0] != "ELSA-1" {
		t.Errorf("%+v %v", fs, err)
	}
	// a state change alone keeps the last findings on the page
	sc.State = "scanning"
	if err := s.SaveState(sc.ImageID, "scanning", ""); err != nil {
		t.Fatal(err)
	}
	if fs, _ := s.Findings("sha256:a"); len(fs) != 1 {
		t.Error("findings lost while scanning again")
	}
}

func TestAcceptReturns(t *testing.T) {
	s := open(t)
	if err := s.Accept("redis", "CVE-2026-1", t0.AddDate(0, 0, 90)); err != nil {
		t.Fatal(err)
	}
	s.Accept("redis", "CVE-2026-2", time.Time{}) // never returns
	d89, _ := s.Accepted("redis", t0.AddDate(0, 0, 89))
	d91, _ := s.Accepted("redis", t0.AddDate(0, 0, 91))
	if !d89["CVE-2026-1"] || d91["CVE-2026-1"] || !d91["CVE-2026-2"] {
		t.Errorf("day 89 %v, day 91 %v", d89, d91)
	}
	if other, _ := s.Accepted("mysql", t0); len(other) != 0 {
		t.Errorf("accepted for another container: %v", other)
	}
	s.Unaccept("redis", "CVE-2026-2")
	if m, _ := s.Accepted("redis", t0.AddDate(0, 0, 91)); len(m) != 0 {
		t.Errorf("not withdrawn: %v", m)
	}
}

func TestPruneKeepsCurrent(t *testing.T) {
	s := open(t)
	save(t, s, t0, model.Container{Name: "x", ImageID: "sha256:prev"})
	save(t, s, t0, model.Container{Name: "x", ImageID: "sha256:cur"})
	for _, id := range []string{"sha256:old", "sha256:cur", "sha256:prev", "newer:sha256:n", "newer:sha256:gone", "smaller:sha256:s", "smaller:sha256:gone"} {
		s.SaveScan(model.Scan{ImageID: id, State: "done", At: t0}, nil)
	}
	s.SaveNewer(model.Newer{ImageID: "sha256:cur", State: "scanned", Digest: "sha256:n", At: t0})
	s.SaveSmaller(model.Smaller{ImageID: "sha256:cur", Ref: "x:alpine", Digest: "sha256:s", At: t0})
	s.SaveSmaller(model.Smaller{ImageID: "sha256:old", At: t0})
	save(t, s, t0.AddDate(0, 0, 60), model.Container{Name: "x", ImageID: "sha256:cur"}, model.Container{Name: "own", ImageID: "sha256:local"})
	s.SaveNewer(model.Newer{ImageID: "sha256:local", State: "local", At: t0}) // has no digest
	s.AddEvent(model.Event{At: t0, Kind: "scanned", Container: "x", Text: "old"})
	s.AddEvent(model.Event{At: t0.AddDate(0, 0, 100), Kind: "scanned", Container: "x", Text: "recent"})
	if err := s.Prune(t0.AddDate(0, 0, 50)); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]bool{"sha256:old": false, "sha256:cur": true, "sha256:prev": false, "newer:sha256:n": true, "newer:sha256:gone": false, "smaller:sha256:s": true, "smaller:sha256:gone": false} {
		if _, ok, _ := s.Scan(id); ok != want {
			t.Errorf("%s kept=%v, want %v", id, ok, want)
		}
	}
	if n, ok, err := s.Smaller("sha256:cur"); !ok || err != nil || n.Ref != "x:alpine" {
		t.Errorf("%+v %v", n, err)
	}
	if _, ok, _ := s.Smaller("sha256:old"); ok {
		t.Error("the smaller edition of a gone image is kept")
	}
	if ev, _ := s.Events(10); len(ev) != 1 || ev[0].Text != "recent" {
		t.Errorf("events %v", ev)
	}
}

func TestDefaults(t *testing.T) {
	s := open(t)
	g, err := s.Settings()
	if err != nil {
		t.Fatal(err)
	}
	if g.WorkFolder != "" || g.KeepFreeGB != 10 || g.HistoryDays != 90 || !g.ScanNew || g.DailyAt != "04:00" || !g.Stopped || g.Parallel != 2 ||
		!g.TestRun || g.TestSeconds != 60 || g.TestMaxMB != 1000 || g.Lowest != "medium" || !g.Smaller || g.AcceptDays != 90 ||
		g.AlertNow != "critical" || g.SummaryAt != "08:00" || !g.NewerImages {
		t.Errorf("%+v", g)
	}
	if v, _ := s.Get("password"); v != "" {
		t.Error("a password is set by default")
	}
	g.KeepFreeGB, g.Exposed = 20, []string{"cloud"}
	if err := s.SaveSettings(g); err != nil {
		t.Fatal(err)
	}
	if h, _ := s.Settings(); h.KeepFreeGB != 20 || len(h.Exposed) != 1 || h.DailyAt != "04:00" {
		t.Errorf("%+v", h)
	}
}

func TestRevChangesWithData(t *testing.T) {
	s := open(t)
	r := s.Rev()
	s.AddEvent(model.Event{At: t0, Kind: "scanned"})
	if s.Rev() == r {
		t.Error("the page would keep showing old data")
	}
}

func TestSentKeysGoWithTheirContainer(t *testing.T) {
	s := open(t)
	now := time.Now()
	s.SaveContainers([]model.Container{{Name: "web", ImageID: "a"}}, now)
	s.MarkSent(now, "first", "f|web|CVE-1", "f|gone|CVE-1", "x|gone|CVE-1")
	if err := s.Prune(now.AddDate(0, 0, -90)); err != nil {
		t.Fatal(err)
	}
	k, err := s.SentKeys()
	if err != nil || len(k) != 2 || !k["first"] || !k["f|web|CVE-1"] {
		t.Errorf("%v %v", k, err)
	}
}
