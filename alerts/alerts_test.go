package alerts

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hullcheck/model"
	"hullcheck/scan"
	"hullcheck/store"
)

type rig struct {
	t    *testing.T
	s    *store.Store
	a    *Alerts
	live scan.Live
	now  time.Time
	got  []Message
	fail error
}

func build(t *testing.T) *rig {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "h.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	r := &rig{t: t, s: st, now: time.Date(2026, 12, 23, 14, 0, 0, 0, time.Local)}
	st.Set("webhook", "https://discord.com/api/webhooks/1/x")
	r.a = r.fresh()
	return r
}

// fresh is hullcheck after a restart.
func (r *rig) fresh() *Alerts {
	return &Alerts{Store: r.s, Live: func() scan.Live { return r.live }, Now: func() time.Time { return r.now }, Send: func(_ context.Context, _ string, m []Message) error {
		if r.fail != nil {
			return r.fail
		}
		r.got = append(r.got, m...)
		return nil
	}}
}

func f(id, sev string, exploited bool) model.Finding {
	return model.Finding{ID: id, Severity: sev, Package: "openssl", Version: "1", Exploited: exploited, FixState: "fixed", FixVersion: "2"}
}

func (r *rig) has(name string, fs ...model.Finding) {
	r.t.Helper()
	cs, _ := r.s.Containers()
	found := false
	for _, c := range cs {
		found = found || c.Name == name
	}
	if !found {
		if _, err := r.s.SaveContainers(append(cs, model.Container{Name: name, ImageID: "i-" + name, Ref: name, State: "running"}), r.now); err != nil {
			r.t.Fatal(err)
		}
		r.newer(name, "local") // so a fix that exists can be used
	}
	if err := r.s.SaveScan(model.Scan{ImageID: "i-" + name, State: "done", At: r.now}, fs); err != nil {
		r.t.Fatal(err)
	}
}

// newer sets what is known about a newer image of a container.
func (r *rig) newer(name, state string) {
	r.t.Helper()
	n := model.Newer{ImageID: "i-" + name, State: state}
	if state == "scanned" {
		n.Digest = "sha256:n"
	}
	if err := r.s.SaveNewer(n); err != nil {
		r.t.Fatal(err)
	}
}

// step looks once and returns what was sent.
func (r *rig) step() []Message {
	r.t.Helper()
	r.got = nil
	if err := r.a.Step(context.Background()); err != nil && r.fail == nil {
		r.t.Fatal(err)
	}
	return r.got
}

func text(m []Message) string { return fmt.Sprint(m) }

func TestFirstScanGivesOneSummary(t *testing.T) {
	r := build(t)
	for i := range 45 {
		r.has(fmt.Sprint("c", i), f("CVE-1", "critical", true), f("CVE-2", "high", false))
	}
	r.live.Running = []scan.Job{{Kind: "scan"}}
	if m := r.step(); len(m) != 0 {
		t.Fatalf("sent while the first scan still runs: %v", m)
	}
	r.live.Running = nil
	m := r.step()
	if len(m) != 1 || !strings.Contains(m[0].Text, "45 urgent") || len(m[0].Text) > 3900 {
		t.Fatalf("%v", m)
	}
	if m := r.step(); len(m) != 0 {
		t.Errorf("again: %v", m)
	}
}

func TestNewFindingAtOnceAndOnlyOnce(t *testing.T) {
	r := build(t)
	r.has("web", f("CVE-1", "high", false))
	r.has("db", f("CVE-1", "high", false))
	r.step()
	r.has("web", f("CVE-1", "high", false), f("CVE-9", "critical", false), f("CVE-8", "high", false))
	r.has("db", f("CVE-1", "high", true))
	m := r.step()
	if len(m) != 1 || !strings.Contains(m[0].Text, "CVE-9") || !strings.Contains(m[0].Text, "used in attacks") || strings.Contains(m[0].Text, "CVE-8") {
		t.Fatalf("%v", m)
	}
	r.a = r.fresh()
	if m := r.step(); len(m) != 0 {
		t.Errorf("sent again after a restart: %v", m)
	}
	r.has("web")
	r.step()
	r.has("web", f("CVE-9", "critical", false))
	if m := r.step(); len(m) != 0 {
		t.Errorf("sent again when it came back: %v", m)
	}
}

func TestWhatIsSentAtOnceIsAChoice(t *testing.T) {
	for choice, want := range map[string]int{"none": 0, "critical": 0, "high": 1} {
		r := build(t)
		g := model.Defaults()
		g.AlertNow = choice
		r.s.SaveSettings(g)
		r.has("web")
		r.step()
		r.has("web", f("CVE-8", "high", false))
		if m := r.step(); len(m) != want {
			t.Errorf("%s: %v", choice, m)
		}
	}
	r := build(t)
	g := model.Defaults()
	g.AlertNow = "none"
	r.s.SaveSettings(g)
	r.has("web")
	r.step()
	r.has("web", f("CVE-9", "critical", true))
	if m := r.step(); len(m) != 0 {
		t.Errorf("nothing at once: %v", m)
	}
}

func TestAcceptedAndLessSevereAreQuiet(t *testing.T) {
	r := build(t)
	r.has("web")
	r.step()
	r.s.Accept("web", "CVE-9", time.Time{})
	r.has("web", f("CVE-9", "critical", false), f("CVE-5", "low", false))
	r.now = r.now.AddDate(0, 0, 1)
	if m := r.step(); len(m) != 0 {
		t.Errorf("%v", m)
	}
}

func TestSummaryInTheMorning(t *testing.T) {
	r := build(t)
	r.has("web")
	r.step()
	r.has("web", f("CVE-8", "high", false), f("CVE-7", "medium", false))
	r.newer("web", "scanned")
	if m := r.step(); len(m) != 0 {
		t.Fatalf("too early: %v", m)
	}
	r.now = time.Date(2026, 12, 24, 7, 59, 0, 0, time.Local)
	if m := r.step(); len(m) != 0 {
		t.Fatalf("too early: %v", m)
	}
	r.now = r.now.Add(2 * time.Minute)
	m := r.step()
	if len(m) != 1 || !strings.Contains(text(m), "1 high, 1 medium") || !strings.Contains(text(m), "newer image") {
		t.Fatalf("%v", m)
	}
	r.a = r.fresh()
	if m := r.step(); len(m) != 0 {
		t.Errorf("twice: %v", m)
	}
	r.now = r.now.AddDate(0, 0, 1)
	if m := r.step(); len(m) != 0 {
		t.Errorf("a summary while nothing changed: %v", m)
	}
}

func TestNoRoomOnce(t *testing.T) {
	r := build(t)
	r.has("web")
	r.step()
	r.live.NoRoom = "The disk of the work folder has 9 GB free."
	r.live.Waiting = []scan.Job{{Kind: "scan", NoRoom: r.live.NoRoom}}
	if m := r.step(); len(m) != 1 || !strings.Contains(text(m), "9 GB") {
		t.Fatalf("%v", m)
	}
	r.live.NoRoom = "The disk of the work folder has 8 GB free."
	if m := r.step(); len(m) != 0 {
		t.Errorf("%v", m)
	}
	r.live.NoRoom = ""
	r.step()
	r.live.NoRoom = "The disk of the work folder has 7 GB free."
	if m := r.step(); len(m) != 1 {
		t.Errorf("full again, but nothing is said: %v", m)
	}
}

func TestDiscordDownThenUp(t *testing.T) {
	r := build(t)
	r.has("web")
	r.step()
	r.has("web", f("CVE-9", "critical", false))
	r.fail = errors.New("could not reach Discord")
	r.step()
	r.fail = nil
	if m := r.step(); len(m) != 1 {
		t.Errorf("a message was lost: %v", m)
	}
}

func TestWaitsForRunningScansButNotForever(t *testing.T) {
	r := build(t)
	r.has("web")
	r.step()
	r.live.Waiting = []scan.Job{{Kind: "match"}}
	r.has("web", f("CVE-9", "critical", false))
	if m := r.step(); len(m) != 0 {
		t.Fatalf("one message per image: %v", m)
	}
	r.now = r.now.Add(11 * time.Minute)
	if m := r.step(); len(m) != 1 {
		t.Errorf("kept back too long: %v", m)
	}
}

func TestNewAddressStartsWithASummary(t *testing.T) {
	r := build(t)
	r.has("web")
	r.step()
	r.s.Set("webhook", "")
	r.step()
	r.has("web", f("CVE-9", "critical", false))
	r.step()
	r.s.Set("webhook", "https://discord.com/api/webhooks/2/y")
	if m := r.step(); len(m) != 1 || !strings.Contains(m[0].Text, "1 urgent") && !strings.Contains(m[0].Text, "1 can wait") {
		t.Errorf("%v", m)
	}
	if m := r.step(); len(m) != 0 {
		t.Errorf("%v", m)
	}
}

// A restart in the middle of the first full scan: the queue is empty for a moment, but most containers have no result yet.
func TestRestartDuringTheFirstScan(t *testing.T) {
	r := build(t)
	r.has("a", f("CVE-1", "high", false))
	for _, name := range []string{"b", "c", "d"} {
		cs, _ := r.s.Containers()
		r.s.SaveContainers(append(cs, model.Container{Name: name, ImageID: "i-" + name, Ref: name, State: "running"}), r.now)
	}
	r.s.SaveState("i-b", "waiting", "")
	r.s.SaveState("i-c", "noroom", "")
	r.a = r.fresh()
	if m := r.step(); len(m) != 0 {
		t.Errorf("told about 1 of 4 containers: %v", m)
	}
	r.has("b")
	r.has("c")
	if m := r.step(); len(m) != 0 {
		t.Errorf("told before d was looked at: %v", m)
	}
	r.s.SaveState("i-d", "failed", "broken")
	if m := r.step(); len(m) != 1 || !strings.Contains(m[0].Title, "4 containers") {
		t.Errorf("%v", m)
	}
}

func TestSummaryWithoutScanningNewImages(t *testing.T) {
	r := build(t)
	g, _ := r.s.Settings()
	g.ScanNew = false
	r.s.SaveSettings(g)
	r.has("a", f("CVE-1", "high", false))
	cs, _ := r.s.Containers()
	r.s.SaveContainers(append(cs, model.Container{Name: "b", ImageID: "i-b", Ref: "b", State: "running"}), r.now)
	if m := r.step(); len(m) != 1 {
		t.Errorf("waits for a container that is not going to be scanned: %v", m)
	}
}

// Nobody can do anything about a finding without a fix, so it is only told when that changes.
func TestQuietUntilItCanBeDealtWith(t *testing.T) {
	r := build(t)
	known, late := f("CVE-1", "critical", false), f("CVE-2", "critical", false)
	known.FixState = "not-fixed"
	r.has("web", known)
	r.newer("web", "none")
	if m := r.step(); len(m) != 1 { // the first message
		t.Fatalf("%v", m)
	}
	r.has("web", known, late)
	r.now = r.now.AddDate(0, 0, 1)
	if m := r.step(); len(m) != 0 {
		t.Fatalf("told about something nobody can do anything about: %v", m)
	}
	r.newer("web", "scanned")
	m := r.step()
	if len(m) != 1 || !strings.Contains(text(m), "CVE-1") || !strings.Contains(text(m), "CVE-2") || !strings.Contains(text(m), "Update: fixes all 2") || !strings.Contains(m[0].Title, "1 container needs attention") {
		t.Errorf("%v", m)
	}
	if m := r.step(); len(m) != 0 {
		t.Errorf("twice: %v", m)
	}
}

func TestAttacksBecomeLikely(t *testing.T) {
	r := build(t)
	x := f("CVE-1", "medium", false)
	r.has("web", x)
	r.step()
	x.EPSS = 0.4
	r.has("web", x)
	if m := r.step(); len(m) != 1 || !strings.Contains(text(m), "CVE-1 (medium, openssl, attacks are likely)") || !strings.HasPrefix(m[0].Title, "Attacks are likely") {
		t.Fatalf("%v", m)
	}
	x.EPSS = 0.09
	r.has("web", x)
	r.step()
	x.EPSS = 0.11
	r.has("web", x)
	if m := r.step(); len(m) != 0 {
		t.Errorf("again every time the estimate moves: %v", m)
	}
	x.Past = "2"
	x.ID = "CVE-2"
	r.has("web", x)
	if m := r.step(); len(m) != 0 {
		t.Errorf("a false alarm is sent: %v", m)
	}
}
