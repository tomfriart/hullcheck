package scan

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"hullcheck/model"
	"hullcheck/store"
)

// world stands in for Docker, the workers and the test copies.
type world struct {
	mu       sync.Mutex
	log      []string
	cs       []model.Container
	ev       chan struct{}
	sweeps   int
	listed   error // Docker's list fails
	read     func(id string) (model.Info, error)
	match    func(id string) ([]model.Finding, error)
	update   func() (time.Time, error)
	free     uint64
	old      bool
	digest   func(ref string) (string, error)
	kept     []string
	cleaning func()
	dropping func(context.Context) error
}

func (w *world) note(f string, a ...any) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.log = append(w.log, fmt.Sprintf(f, a...))
}
func (w *world) did(prefix string) (n int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, l := range w.log {
		if strings.HasPrefix(l, prefix) {
			n++
		}
	}
	return
}
func (w *world) Containers(context.Context) ([]model.Container, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Clone(w.cs), w.listed
}
func (w *world) set(cs ...model.Container) { w.mu.Lock(); w.cs = cs; w.mu.Unlock() }
func (w *world) Image(_ context.Context, id string) (model.Image, error) {
	return model.Image{ID: id, RepoDigests: []string{"repo@sha256:here"}, Size: 1 * gb, Created: time.Now()}, nil
}
func (w *world) Events(context.Context) <-chan struct{} { return w.ev }
func (w *world) Sweep(context.Context) (int, error) {
	w.mu.Lock()
	w.sweeps++
	w.mu.Unlock()
	return 0, nil
}
func (w *world) RemoteDigest(_ context.Context, ref string) (string, error) {
	w.note("ask %s", ref)
	if w.digest != nil {
		return w.digest(ref)
	}
	return "sha256:here", nil
}
func (w *world) Read(_ context.Context, i model.Image) (model.Info, error) {
	w.note("read %s", i.ID)
	if w.read != nil {
		return w.read(i.ID)
	}
	return model.Info{Packages: 5, Types: map[string]int{"deb": 5}}, nil
}
func (w *world) Fetch(_ context.Context, id, ref string) (model.Info, error) {
	w.note("fetch %s %s", id, ref)
	if w.read != nil {
		return w.read(id)
	}
	return model.Info{Packages: 5, Types: map[string]int{"deb": 5}}, nil
}
func (w *world) Match(_ context.Context, id string, loaded []string) ([]model.Finding, error) {
	w.note("match %s %d", id, len(loaded))
	if w.match != nil {
		return w.match(id)
	}
	return nil, nil
}
func (w *world) Update(context.Context) (time.Time, error) {
	w.note("update")
	if w.update != nil {
		return w.update()
	}
	return time.Now(), nil
}
func (w *world) Clean(_ context.Context, keep []string) error {
	if w.cleaning != nil {
		w.cleaning()
	}
	w.note("clean")
	w.kept = keep
	return nil
}
func (w *world) FreeWork(context.Context) (uint64, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.free, nil
}
func (w *world) Disks(context.Context) ([]model.Disk, error) {
	return []model.Disk{{Path: "/mnt/fast", Source: "/dev/n", Free: w.free}}, nil
}
func (w *world) Init(_ context.Context, p string) error { w.note("init %s", p); return nil }
func (w *world) Drop(ctx context.Context, p string) error {
	w.note("drop %s", p)
	if w.dropping != nil {
		return w.dropping(ctx)
	}
	return nil
}
func (w *world) Unpacks() bool { return w.old }
func (w *world) Run(_ context.Context, i model.Image, _ model.Settings) (model.TestRun, error) {
	w.note("copy %s", i.ID)
	return model.TestRun{ImageID: i.ID, Outcome: "ran", Loaded: []string{"/a", "/b"}}, nil
}

func setup(t *testing.T, w *world, prepare func(*store.Store)) (*Scanner, *store.Store, context.Context) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "h.db"))
	if err != nil {
		t.Fatal(err)
	}
	if w.ev == nil {
		w.ev = make(chan struct{}, 1)
	}
	if w.free == 0 {
		w.free = 700 * gb
	}
	g, _ := st.Settings()
	g.WorkFolder = "/mnt/fast/hullcheck"
	st.SaveSettings(g)
	if prepare != nil {
		prepare(st)
	}
	s := New(w, w, w, st, time.Now)
	s.FreeData, s.FreeDocker = func() uint64 { return 40 * gb }, func() uint64 { return 40 * gb }
	s.settle, s.compare, s.retry = time.Millisecond, 20*time.Millisecond, 10*time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); s.Wait(); st.Close() })
	return s, st, ctx
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) { // a busy machine needs long
		if ok() {
			return
		}
	}
	t.Fatal("did not happen: " + what)
}

func state(st *store.Store, id string) string { sc, _, _ := st.Scan(id); return sc.State }

func ctr(name, image string) model.Container {
	return model.Container{Name: name, ID: name + image, Ref: name + ":latest", ImageID: image, State: "running"}
}

func idle(s *Scanner) func() bool {
	return func() bool { l := s.State(); return len(l.Running)+len(l.Waiting) == 0 }
}

func TestSharedImageScannedOnce(t *testing.T) {
	w := &world{cs: []model.Container{ctr("a", "img1"), ctr("b", "img1"), ctr("c", "img2")}}
	s, st, ctx := setup(t, w, nil)
	s.Start(ctx)
	w.ev <- struct{}{}
	eventually(t, "both done", func() bool { return state(st, "img1") == "done" && state(st, "img2") == "done" && idle(s)() })
	if w.did("read img1") != 1 || w.did("read img2") != 1 || w.did("copy img1") != 1 || w.did("update") != 1 {
		t.Errorf("%v", w.log)
	}
	// matched before the test copy, so results show early, and again with the files in use
	if w.did("match img1 0") != 1 || w.did("match img1 2") != 1 {
		t.Errorf("%v", w.log)
	}
	if ev, _ := st.Events(10); !slices.ContainsFunc(ev, func(e model.Event) bool { return e.Kind == "scanned" && e.Container == "a, b" }) {
		t.Errorf("%v", ev)
	}
}

func TestNewImageQueuesFirst(t *testing.T) {
	hold := make(chan struct{})
	w := &world{cs: []model.Container{ctr("a", "img1"), ctr("b", "img2"), ctr("c", "img3"), ctr("d", "img4")}}
	w.read = func(string) (model.Info, error) { <-hold; return model.Info{Packages: 1}, nil }
	s, st, ctx := setup(t, w, func(st *store.Store) { g, _ := st.Settings(); g.Parallel = 1; st.SaveSettings(g) })
	s.Start(ctx)
	w.ev <- struct{}{}
	eventually(t, "first scan under way", func() bool { return w.did("read") == 1 && len(s.State().Waiting) == 7 }) // 3 scans, and 4 looks for a newer image
	w.set(ctr("a", "img1"), ctr("b", "img2"), ctr("c", "img3"), ctr("d", "img5"))
	w.ev <- struct{}{}
	eventually(t, "the new image is next", func() bool {
		q := s.State().Waiting
		return len(q) > 0 && q[0].ImageID == "img5" && q[0].Why == "new image"
	})
	if ev, _ := st.Events(5); len(ev) == 0 || ev[0].Kind != "new_image" || ev[0].Container != "d" {
		t.Errorf("%v", ev)
	}
	close(hold)
	eventually(t, "done", func() bool { return state(st, "img5") == "done" })
	if w.did("read img4") != 0 {
		t.Error("the image nobody uses any more was still read")
	}
}

func TestMissedEvent(t *testing.T) {
	w := &world{cs: []model.Container{ctr("a", "img1")}}
	s, st, ctx := setup(t, w, nil)
	s.Start(ctx) // no event at all
	eventually(t, "found by the comparison", func() bool { return state(st, "img1") == "done" })
	_ = s
}

func TestContainerGoneMidScan(t *testing.T) {
	w := &world{cs: []model.Container{ctr("a", "img1"), ctr("b", "img2")}}
	w.read = func(id string) (model.Info, error) {
		if id == "img1" {
			w.set(ctr("b", "img2"))
			w.ev <- struct{}{}
			time.Sleep(20 * time.Millisecond)
			return model.Info{}, errors.New("No such image: img1")
		}
		return model.Info{Packages: 1}, nil
	}
	s, st, ctx := setup(t, w, nil)
	s.Start(ctx)
	w.ev <- struct{}{}
	eventually(t, "the other one done", func() bool { return state(st, "img2") == "done" && idle(s)() })
	ev, _ := st.Events(10)
	for _, e := range ev {
		if e.Kind == "error" {
			t.Errorf("complains about a container that is gone: %v", e)
		}
	}
}

func TestRestartMidScan(t *testing.T) {
	w := &world{cs: []model.Container{ctr("a", "img1"), ctr("b", "img2")}}
	s, st, ctx := setup(t, w, func(st *store.Store) {
		st.SaveContainers(w.cs, time.Now())
		st.SaveScan(model.Scan{ImageID: "img1", State: "done", At: time.Now()}, nil)
		st.SaveState("img1", "scanning", "")
		st.SaveScan(model.Scan{ImageID: "img2", State: "done", At: time.Now()}, nil)
		st.Set("listBuilt", time.Now().Format(time.RFC3339))
	})
	s.Start(ctx)
	w.ev <- struct{}{}
	eventually(t, "scanned again", func() bool { return state(st, "img1") == "done" && idle(s)() })
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.sweeps == 0 || !slices.Contains(w.log, "read img1") || slices.Contains(w.log, "read img2") {
		t.Errorf("sweeps %d, %v", w.sweeps, w.log)
	}
}

func TestNoRoomWaits(t *testing.T) {
	w := &world{cs: []model.Container{ctr("a", "img1")}, free: 12 * gb} // keeps 10, the list needs 5
	s, st, ctx := setup(t, w, nil)
	s.Start(ctx)
	w.ev <- struct{}{}
	eventually(t, "says why it waits", func() bool { return strings.Contains(s.State().NoRoom, "work folder") })
	if got := s.State().NoRoom; !strings.Contains(got, "12 GB free") || !strings.Contains(got, "5 GB") || !strings.Contains(got, "10 GB") {
		t.Errorf("%q", got)
	}
	if w.did("update") != 0 || w.did("read") != 0 {
		t.Errorf("started anyway: %v", w.log)
	}
	w.mu.Lock()
	w.free = 700 * gb
	w.mu.Unlock()
	eventually(t, "goes on by itself", func() bool { return state(st, "img1") == "done" && s.State().NoRoom == "" })
}

func TestNoRoomDuringScan(t *testing.T) {
	first := true
	w := &world{cs: []model.Container{ctr("a", "img1")}}
	w.read = func(string) (model.Info, error) {
		if first {
			first = false
			return model.Info{}, fmt.Errorf("%w: stopped", ErrNoRoom)
		}
		return model.Info{Packages: 1}, nil
	}
	s, st, ctx := setup(t, w, func(st *store.Store) { g, _ := st.Settings(); g.Parallel = 1; st.SaveSettings(g) })
	s.Start(ctx)
	w.ev <- struct{}{}
	eventually(t, "tried again", func() bool { return state(st, "img1") == "done" })
	if w.did("read") != 2 {
		t.Errorf("%v", w.log)
	}
}

func TestIncompleteIsKept(t *testing.T) {
	w := &world{cs: []model.Container{ctr("a", "img1")}}
	w.read = func(string) (model.Info, error) { return model.Info{}, fmt.Errorf("%w: no rpm", ErrIncomplete) }
	s, st, ctx := setup(t, w, nil)
	s.Start(ctx)
	w.ev <- struct{}{}
	eventually(t, "marked", func() bool { return state(st, "img1") == "incomplete" && idle(s)() })
	rows, _ := Rows(st, time.Now())
	if rows[0].Verdict.Level != "unknown" || w.did("match") != 0 {
		t.Errorf("%+v %v", rows[0].Verdict, w.log)
	}
}

func TestNoWorkFolder(t *testing.T) {
	w := &world{cs: []model.Container{ctr("a", "img1")}}
	s, st, ctx := setup(t, w, func(st *store.Store) { g, _ := st.Settings(); g.WorkFolder = ""; st.SaveSettings(g) })
	s.Start(ctx)
	w.ev <- struct{}{}
	eventually(t, "container listed", func() bool { cs, _ := st.Containers(); return len(cs) == 1 })
	time.Sleep(30 * time.Millisecond)
	if len(w.log) != 0 || !s.State().NeedFolder {
		t.Errorf("%v", w.log)
	}
	if err := s.SetFolder(ctx, "/mnt/fast/hullcheck"); err != nil {
		t.Fatal(err)
	}
	eventually(t, "starts once there is a folder", func() bool { return state(st, "img1") == "done" })
	if err := s.SetFolder(ctx, "/mnt/nvm/typo"); err == nil {
		t.Error("took a folder that is not on any disk")
	}
	if err := s.SetFolder(ctx, "/mnt/fast/other"); err != nil {
		t.Fatal(err)
	}
	eventually(t, "read again into the new folder", func() bool { return w.did("read img1") == 2 && idle(s)() })
	if w.did("drop /mnt/fast/hullcheck") != 1 || w.did("update") != 2 {
		t.Errorf("%v", w.log)
	}
}

func daily(t *testing.T, w *world) (*Scanner, *store.Store) {
	w.cs = []model.Container{ctr("a", "img1"), ctr("b", "img2")}
	old := time.Now().Add(-24 * time.Hour)
	s, st, ctx := setup(t, w, func(st *store.Store) {
		st.SaveContainers(w.cs, old)
		for _, c := range w.cs {
			st.SaveImage(model.Image{ID: c.ImageID, RepoDigests: []string{"repo@sha256:here"}})
			st.SaveScan(model.Scan{ImageID: c.ImageID, State: "done", At: old, Types: map[string]int{"deb": 5}}, nil)
			st.SaveNewer(model.Newer{ImageID: c.ImageID, State: "none", At: old})
		}
		st.SaveTestRun(model.TestRun{ImageID: "img1", Outcome: "ran", Loaded: []string{"/a"}})
		st.Set("listBuilt", old.Format(time.RFC3339))
	})
	s.Start(ctx)
	w.ev <- struct{}{}
	eventually(t, "tidied at the start", func() bool { return w.did("clean") == 1 && idle(s)() })
	s.Daily()
	eventually(t, "daily work done", func() bool { return w.did("clean") == 2 && idle(s)() })
	return s, st
}

func TestDailyOpensNoImage(t *testing.T) {
	w := &world{match: func(id string) ([]model.Finding, error) { return found(1, "critical", false), nil }}
	_, st := daily(t, w)
	if w.did("read")+w.did("copy")+w.did("fetch") != 0 || w.did("update") != 1 || w.did("match img1 1") != 1 || w.did("match img2 0") != 1 || w.did("ask") != 2 {
		t.Errorf("%v", w.log)
	}
	if fs, _ := st.Findings("img1"); len(fs) != 1 {
		t.Errorf("%v", fs)
	}
	if ev, _ := st.Events(10); !slices.ContainsFunc(ev, func(e model.Event) bool { return e.Kind == "found" && e.Container == "a" }) {
		t.Errorf("%v", ev)
	}
	if !slices.Contains(w.kept, "img1") || !slices.Contains(w.kept, "img2") {
		t.Errorf("kept %v", w.kept)
	}
}

func TestHistoryLeavesOutFalseAlarms(t *testing.T) {
	fs := join(found(2, "critical", false), past(found(3, "high", false)))
	w := &world{match: func(id string) ([]model.Finding, error) { return fs, nil }}
	_, st := daily(t, w)
	ev, _ := st.Events(10)
	if !slices.ContainsFunc(ev, func(e model.Event) bool { return strings.HasPrefix(e.Text, "2 new: CVE-critical-0") }) {
		t.Errorf("%v", ev)
	}
	if s := summary(fs); s != "2 critical" {
		t.Error(s)
	}
}

func TestUpdateFails(t *testing.T) {
	w := &world{update: func() (time.Time, error) { return time.Time{}, errors.New("no internet") }}
	s, st := daily(t, w)
	l := s.State()
	if l.ListError != "no internet" || time.Since(l.ListBuilt) < 23*time.Hour || state(st, "img1") != "done" || w.did("match") != 0 {
		t.Errorf("%+v %v", l, w.log)
	}
}

func TestDueDaily(t *testing.T) {
	loc := time.FixedZone("x", 3600)
	at := func(h, m int) time.Time { return time.Date(2026, 12, 23, h, m, 0, 0, loc) }
	for _, c := range []struct {
		now  time.Time
		last string
		want bool
	}{{at(3, 59), "2026-12-22", false}, {at(4, 0), "2026-12-22", true}, {at(4, 1), "2026-12-23", false}, {at(23, 0), "2026-12-22", true}, {at(1, 0), "2026-12-21", false}, {at(5, 0), "", true}} {
		if got := due(c.now, c.last, "04:00"); got != c.want {
			t.Errorf("%v after %q: %v", c.now, c.last, got)
		}
	}
}

func TestDockerAway(t *testing.T) {
	w := &world{cs: []model.Container{ctr("a", "img1")}, listed: errors.New("Docker cannot be reached")}
	s, st, ctx := setup(t, w, nil)
	s.Start(ctx)
	eventually(t, "says so", func() bool { return strings.Contains(s.State().DockerError, "cannot be reached") })
	w.mu.Lock()
	w.listed = nil
	w.mu.Unlock()
	eventually(t, "recovers", func() bool { return s.State().DockerError == "" && state(st, "img1") == "done" })
}

func TestNeed(t *testing.T) {
	g := model.Defaults()
	for _, c := range []struct {
		step string
		want uint64
	}{{"unpack", 6 * gb}, {"fetch", 6 * gb}, {"update", 5 * gb}, {"copy", 1 * gb}, {"read", 0}, {"match", 0}} {
		if got := Need(c.step, 3*gb, g); got != c.want {
			t.Errorf("%s: %d", c.step, got)
		}
	}
}

func TestOutdatedImageLeavesTheQueue(t *testing.T) {
	w := &world{cs: []model.Container{ctr("a", "img1"), ctr("b", "img9")}}
	s, _, ctx := setup(t, w, func(st *store.Store) { g, _ := st.Settings(); g.WorkFolder = ""; st.SaveSettings(g) })
	waiting := func() string {
		var out []string
		for _, j := range s.State().Waiting {
			if j.Kind == "scan" {
				out = append(out, j.ImageID+"="+strings.Join(j.Names, "+"))
			}
		}
		slices.Sort(out)
		return strings.Join(out, " ")
	}
	s.Start(ctx)
	eventually(t, "both wait for a folder", func() bool { return waiting() == "img1=a img9=b" })
	w.set(ctr("a", "img2"), ctr("b", "img9"), ctr("c", "img9"))
	w.ev <- struct{}{}
	eventually(t, "only images in use wait, with all their containers", func() bool { return waiting() == "img2=a img9=b+c" })
}

func TestFirstDownloadFails(t *testing.T) {
	w := &world{cs: []model.Container{ctr("a", "img1")}, update: func() (time.Time, error) { return time.Time{}, errors.New("no internet") }}
	s, st, ctx := setup(t, w, nil)
	begin := time.Now()
	s.Start(ctx)
	eventually(t, "it tries again", func() bool { return w.did("update") >= 2 })
	time.Sleep(200*time.Millisecond - time.Since(begin))
	if n, took := w.did("update"), time.Since(begin); n > 6 && took < 300*time.Millisecond { // pauses of 10, 20, 40, 80 and 160 ms
		t.Errorf("%d tries in %s", n, took)
	}
	eventually(t, "it is written down", func() bool { return s.State().ListError != "" })
	n := 0
	ev, _ := st.Events(100)
	for _, e := range ev {
		if e.Kind == "error" {
			n++
		}
	}
	if n != 1 || s.State().ListError != "no internet" {
		t.Errorf("%d lines in the history, %+v", n, s.State())
	}
	w.mu.Lock()
	w.update = nil
	w.mu.Unlock()
	s.ScanAll()
	eventually(t, "asking for a scan tries again at once", func() bool { return state(st, "img1") == "done" })
}

// gone answers like a worker whose package list was cleaned away, until the image is read again.
func (w *world) gone(ids ...string) {
	w.match = func(id string) ([]model.Finding, error) {
		if slices.Contains(ids, id) && w.did("read "+id) == 0 {
			return nil, fmt.Errorf("%w: no such file", ErrNoList)
		}
		return found(1, "critical", false), nil
	}
}

func TestDailyReadsAgainWhatWasCleaned(t *testing.T) {
	w := &world{}
	w.gone("img1")
	s, st := daily(t, w)
	eventually(t, "read again", func() bool { return w.did("read img1") == 1 && idle(s)() })
	if fs, _ := st.Findings("img1"); len(fs) != 1 || w.did("read img2") != 0 || state(st, "img1") != "done" {
		t.Errorf("%v %v", fs, w.log)
	}
	if ev, _ := st.Events(20); slices.ContainsFunc(ev, func(e model.Event) bool { return e.Kind == "error" }) {
		t.Errorf("%v", ev)
	}
}

func TestBackToAnEarlierImage(t *testing.T) {
	w := &world{}
	w.gone("img2")
	s, st := daily(t, w)
	w.set(ctr("a", "img2"), ctr("b", "img2"))
	w.ev <- struct{}{}
	eventually(t, "looked at again right away", func() bool { fs, _ := st.Findings("img2"); return len(fs) == 1 && idle(s)() })
}

func TestCleanRunsAlone(t *testing.T) {
	w := &world{cs: []model.Container{ctr("a", "img1"), ctr("b", "img2"), ctr("c", "img3")}}
	busy, clash := 0, false
	enter := func(clean bool) func() {
		w.mu.Lock()
		defer w.mu.Unlock()
		clash = clash || busy > 0 && clean || busy >= 100
		if clean {
			busy += 100
			return func() { w.mu.Lock(); busy -= 100; w.mu.Unlock() }
		}
		busy++
		return func() { w.mu.Lock(); busy--; w.mu.Unlock() }
	}
	w.digest = func(string) (string, error) {
		defer enter(false)()
		time.Sleep(5 * time.Millisecond)
		return "sha256:here", nil
	}
	w.read = func(string) (model.Info, error) {
		defer enter(false)()
		time.Sleep(5 * time.Millisecond)
		return model.Info{Packages: 1}, nil
	}
	w.cleaning = func() { defer enter(true)(); time.Sleep(20 * time.Millisecond) }
	s, _, ctx := setup(t, w, func(st *store.Store) { g, _ := st.Settings(); g.Parallel = 3; st.SaveSettings(g) })
	s.Start(ctx)
	eventually(t, "scanned", func() bool { return w.did("read") == 3 && idle(s)() })
	s.Daily()
	eventually(t, "cleaned", func() bool { return w.did("clean") == 2 && idle(s)() })
	if clash {
		t.Errorf("something else ran during the clean: %v", w.log)
	}
}

func TestCleansFirstAndWhenThereIsNoRoom(t *testing.T) {
	w := &world{cs: []model.Container{ctr("a", "img1")}, free: 12 * gb}
	s, _, ctx := setup(t, w, nil)
	s.Start(ctx)
	eventually(t, "cleaned at the start and again for room", func() bool { return w.did("clean") >= 2 && s.State().NoRoom != "" })
	if w.did("update")+w.did("read") != 0 {
		t.Errorf("%v", w.log)
	}
}

func TestDailyDuringAnotherUpdate(t *testing.T) {
	hold, begun := make(chan struct{}), make(chan struct{}, 9)
	w := &world{update: func() (time.Time, error) { begun <- struct{}{}; <-hold; return time.Now(), nil }}
	w.cs = []model.Container{ctr("a", "img1")}
	s, _, ctx := setup(t, w, nil)
	s.Start(ctx)
	<-begun
	s.Daily()
	close(hold)
	eventually(t, "the daily work still happens", func() bool { return w.did("clean") == 2 && w.did("ask") >= 1 && idle(s)() })
}

func TestSkipIsKeptWhenTheContainerGoes(t *testing.T) {
	w := &world{cs: []model.Container{ctr("a", "img1")}}
	w.read = func(string) (model.Info, error) {
		w.set()
		w.ev <- struct{}{}
		time.Sleep(30 * time.Millisecond)
		return model.Info{Packages: 1}, nil
	}
	s, _, ctx := setup(t, w, func(st *store.Store) { g, _ := st.Settings(); g.SkipTest = []string{"a"}; st.SaveSettings(g) })
	s.Start(ctx)
	eventually(t, "scanned", func() bool { return w.did("match") > 0 && idle(s)() })
	if w.did("copy") != 0 {
		t.Errorf("started a copy of an image that is on the skip list: %v", w.log)
	}
}

func TestFolderChangeOutlivesThePage(t *testing.T) {
	w := &world{cs: []model.Container{ctr("a", "img1")}}
	s, _, ctx := setup(t, w, nil)
	s.Start(ctx)
	eventually(t, "scanned", func() bool { return w.did("read") == 1 && idle(s)() })
	page, leave := context.WithCancel(ctx)
	w.dropping = func(c context.Context) error { leave(); return c.Err() }
	if err := s.SetFolder(page, "/mnt/fast/other"); err != nil || w.did("drop") != 1 {
		t.Errorf("%v %v", err, w.log)
	}
	if ev, _ := s.s.Events(20); slices.ContainsFunc(ev, func(e model.Event) bool { return strings.Contains(e.Text, "could not be emptied") }) {
		t.Errorf("%v", ev)
	}
}

// The queue holds all planned work from the start, so what is left only goes down.
func TestQueueOnlyGoesDown(t *testing.T) {
	w := &world{}
	for i := range 8 {
		w.cs = append(w.cs, ctr(fmt.Sprint("c", i), fmt.Sprint("img", i)))
	}
	w.read = func(string) (model.Info, error) {
		time.Sleep(10 * time.Millisecond)
		return model.Info{Packages: 1}, nil
	}
	early := false
	w.digest = func(string) (string, error) {
		early = early || w.did("match") < 8
		time.Sleep(5 * time.Millisecond)
		return "sha256:here", nil
	}
	s, _, ctx := setup(t, w, nil)
	s.Start(ctx)
	left := func() (n int) {
		l := s.State()
		for _, j := range append(l.Running, l.Waiting...) {
			if j.Kind == "scan" || j.Kind == "newer" {
				n++
			}
		}
		return n
	}
	eventually(t, "everything planned", func() bool { return left() >= 15 })
	last := left()
	for !idle(s)() {
		if n := left(); n > last {
			t.Fatalf("%d jobs left, after %d", n, last)
		} else {
			last = n
		}
		time.Sleep(time.Millisecond)
	}
	if w.did("ask") != 8 || early {
		t.Errorf("newer images asked %d times, before the scan: %v", w.did("ask"), early)
	}
}

func TestNewerWaitsForItsOwnScan(t *testing.T) {
	first := true
	w := &world{cs: []model.Container{ctr("a", "img1")}}
	w.read = func(string) (model.Info, error) {
		if first {
			first = false
			return model.Info{}, fmt.Errorf("%w: stopped", ErrNoRoom)
		}
		return model.Info{Packages: 1}, nil
	}
	w.digest = func(string) (string, error) {
		if w.did("match") == 0 {
			t.Error("looked for a newer image before the image itself was scanned")
		}
		return "sha256:here", nil
	}
	s, _, ctx := setup(t, w, nil)
	s.Start(ctx)
	eventually(t, "both done", func() bool { return w.did("ask") == 1 && idle(s)() })
}

// Tools start containers that are gone again within a minute; those are not the user's to look after.
func TestThrowawayContainersAreLeftOut(t *testing.T) {
	young := func(c model.Container, age time.Duration) model.Container { c.Born = time.Now().Add(-age); return c }
	w := &world{cs: []model.Container{young(ctr("old", "img1"), time.Hour), young(ctr("bold_name", "img2"), time.Second)}}
	s, st, ctx := setup(t, w, nil)
	s.Start(ctx)
	eventually(t, "the old one is scanned", func() bool { return state(st, "img1") == "done" && idle(s)() })
	if cs, _ := st.Containers(); len(cs) != 1 || w.did("read img2") != 0 {
		t.Errorf("%v %v", cs, w.log)
	}
	// a known container on a new image is seen at once, also after it was away for a moment
	w.set()
	w.ev <- struct{}{}
	eventually(t, "gone", func() bool { cs, _ := st.Containers(); return len(cs) == 0 })
	w.set(young(ctr("old", "img3"), time.Second))
	w.ev <- struct{}{}
	eventually(t, "the new image is scanned", func() bool { return state(st, "img3") == "done" })
	// and a new one that stays is seen a little later
	w.set(young(ctr("old", "img3"), time.Minute), young(ctr("stays", "img4"), 3*time.Minute))
	eventually(t, "the one that stays is scanned", func() bool { return state(st, "img4") == "done" })
}

func TestSweepsEveryTimeItLooks(t *testing.T) {
	w := &world{cs: []model.Container{ctr("a", "img1")}}
	s, _, ctx := setup(t, w, nil)
	s.Start(ctx)
	sweeps := func(n int) func() bool {
		return func() bool { w.mu.Lock(); defer w.mu.Unlock(); return w.sweeps >= n }
	}
	eventually(t, "the first", sweeps(1))
	w.ev <- struct{}{}
	eventually(t, "another one", sweeps(2))
}
