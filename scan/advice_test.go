package scan

import (
	"fmt"
	"maps"
	"sort"
	"strings"
	"testing"
	"time"

	"hullcheck/model"
)

var now = time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)

func found(n int, sev string, exploited bool) (out []model.Finding) {
	for i := range n {
		out = append(out, model.Finding{ID: fmt.Sprintf("CVE-%s-%d", sev, i), Package: "p", Severity: sev, Exploited: exploited})
	}
	return
}

func with(fs []model.Finding, state string, epss float64) (out []model.Finding) {
	for _, f := range fs {
		f.FixState, f.EPSS = state, epss
		out = append(out, f)
	}
	return
}

func past(fs []model.Finding) (out []model.Finding) {
	for _, f := range fs {
		f.Past = "2.0"
		out = append(out, f)
	}
	return
}

func join(fs ...[]model.Finding) (out []model.Finding) {
	for _, f := range fs {
		out = append(out, f...)
	}
	return
}

func TestJudge(t *testing.T) {
	old, recent := now.AddDate(-3, 0, 0), now.AddDate(0, -2, 0)
	crit := join(found(1, "critical", false), found(8, "high", false), found(17, "medium", false))
	cases := []struct {
		name                  string
		in                    Input
		level, action, reason string
	}{
		{"exploited", Input{Findings: found(1, "medium", true), Created: recent, Newer: "none"}, "urgent", "Protect", "No newer image yet"},
		{"attacks are likely", Input{Findings: with(found(1, "medium", false), "", 0.1), Created: recent, Newer: "none"}, "urgent", "Protect", "No newer image yet"},
		{"attacks are possible", Input{Findings: with(found(1, "high", false), "", 0.09), Created: recent, Newer: "none"}, "can wait", "Wait", "No newer image yet"},
		{"exploited, and an update helps", Input{Findings: found(1, "medium", true), Created: recent, Newer: "scanned"}, "urgent", "Update", "Fixes all 1"},
		{"updating fixes a high one", Input{Findings: found(3, "high", false), Created: recent, Newer: "scanned", NewerFindings: found(2, "high", false)}, "urgent", "Update", "Fixes 1 of 3"},
		{"updating fixes medium ones", Input{Findings: found(3, "medium", false), Created: recent, Newer: "scanned"}, "can wait", "Update", "Fixes all 3"},
		{"updating fixes a critical one", Input{Findings: crit, Created: recent, Newer: "scanned", NewerFindings: nil}, "urgent", "Update", "Fixes all 26"},
		{"updating fixes only lesser ones", Input{Findings: crit, Created: recent, Newer: "scanned", NewerFindings: join(found(1, "critical", false), found(8, "high", false))}, "can wait", "Update", "Fixes 17 of 26"},
		{"updating fixes nothing", Input{Findings: found(3, "high", false), Created: recent, Newer: "scanned", NewerFindings: found(4, "high", false)}, "can wait", "Wait", "The newer image fixes none of these"},
		{"old and no newer image", Input{Findings: with(crit, "fixed", 0), Created: old, Newer: "none"}, "urgent", "Replace", "The image is 3 years old"},
		{"old, but nobody has a fix", Input{Findings: crit, Created: old, Newer: "none"}, "can wait", "Replace", "The image is 3 years old"},
		{"recent and no newer image", Input{Findings: crit, Created: recent, Newer: "none"}, "can wait", "Wait", "No newer image yet"},
		{"the same, reachable from the internet", Input{Findings: crit, Created: recent, Newer: "none", Exposed: true}, "can wait", "Keep an eye on it", "No newer image yet"},
		{"reachable, nothing critical", Input{Findings: found(8, "high", false), Created: recent, Newer: "none", Exposed: true}, "can wait", "Wait", "No newer image yet"},
		{"newer image not read yet", Input{Findings: crit, Created: recent, Newer: "available", Fetching: true}, "can wait", "Wait", "New image is next in line"},
		{"newer images are not scanned", Input{Findings: crit, Created: recent, Newer: "available"}, "can wait", "Update", "A newer image exists"},
		{"registry did not answer", Input{Findings: crit, Created: recent, Newer: "unknown"}, "can wait", "Wait", "Could not check for a newer image"},
		{"built here", Input{Findings: with(crit, "fixed", 0), Created: recent, Newer: "local"}, "urgent", "Rebuild", "Built on this server"},
		{"built here, but nobody has a fix", Input{Findings: crit, Created: recent, Newer: "local"}, "can wait", "Rebuild", "Built on this server"},
		{"only false alarms", Input{Findings: past(found(2, "critical", false)), Created: recent, Newer: "none", Exposed: true}, "fine", "", ""},
		{"built here, nothing to fix", Input{Created: old, Newer: "local"}, "fine", "", ""},
		{"only low", Input{Findings: found(9, "low", false), Created: old, Newer: "none"}, "fine", "", ""},
		{"not rated counts as medium", Input{Findings: found(1, "unrated", false), Created: recent, Newer: "none"}, "can wait", "Wait", "No newer image yet"},
		{"no date in the image", Input{Findings: crit, Created: time.Unix(0, 0), Newer: "none"}, "can wait", "Wait", "No newer image yet"},
		{"clean", Input{Created: recent, Newer: "available"}, "fine", "", ""},
	}
	for _, c := range cases {
		c.in.Lowest, c.in.Now, c.in.State = "medium", now, "done"
		v := Judge(c.in)
		if v.Level != c.level || v.Action != c.action || v.Reason != c.reason {
			t.Errorf("%s: %q %q %q, want %q %q %q", c.name, v.Level, v.Action, v.Reason, c.level, c.action, c.reason)
		}
	}
}

func TestJudgeCounts(t *testing.T) {
	fs := join(found(2, "critical", false), found(3, "high", false), found(4, "medium", false), found(5, "low", false), found(1, "unrated", false))
	fs = append(fs, model.Finding{ID: "CVE-critical-0", Package: "other", Severity: "medium"}) // same one in a second package
	v := Judge(Input{Findings: fs, Accepted: map[string]bool{"CVE-high-0": true}, Lowest: "medium", Now: now, Created: now, State: "done"})
	if v.Critical != 2 || v.High != 2 || v.Medium != 4 || v.Unrated != 1 || v.Low != 5 || v.Total != 9 || v.Accepted != 1 {
		t.Errorf("%+v", v)
	}
	all := map[string]bool{}
	for _, f := range fs {
		all[f.ID] = true
	}
	if v := Judge(Input{Findings: fs, Accepted: all, Lowest: "low", Now: now, State: "done"}); v.Level != "fine" || v.Accepted != 15 {
		t.Errorf("everything accepted: %+v", v)
	}
}

// Whatever went wrong must never look like a clean result.
func TestUnreadIsNeverFine(t *testing.T) {
	for state, want := range map[string]string{"incomplete": "Could not be read fully", "failed": "Could not be scanned", "noroom": "Waits for free space", "waiting": "Not scanned yet", "scanning": "Not scanned yet", "": "Not scanned yet"} {
		v := Judge(Input{State: state, Lowest: "medium", Now: now, NeverDone: true})
		if v.Level != "unknown" || v.Reason != want {
			t.Errorf("%s: %q %q", state, v.Level, v.Reason)
		}
	}
	// being scanned again keeps the last verdict
	if v := Judge(Input{State: "scanning", Findings: found(1, "critical", true), Lowest: "medium", Now: now, Newer: "none", Created: now}); v.Level != "urgent" {
		t.Errorf("%+v", v)
	}
	// a full read that failed later is not trusted either
	if v := Judge(Input{State: "incomplete", Lowest: "medium", Now: now}); v.Level != "unknown" {
		t.Errorf("%+v", v)
	}
}

func TestOrder(t *testing.T) {
	r := func(name, level string, exploited, exposed bool, c, h int) Row {
		return Row{Name: name, Exposed: exposed, Verdict: Verdict{Level: level, Exploited: b2i(exploited), Critical: c, High: h}}
	}
	rows := []Row{r("zoo", "fine", false, false, 0, 0), r("apple", "fine", false, false, 0, 0), r("few", "can wait", false, false, 1, 2), r("many", "can wait", false, false, 1, 9),
		r("web", "urgent", false, true, 1, 0), r("db", "urgent", false, false, 9, 0), r("hit", "urgent", true, false, 0, 0), r("broken", "unknown", false, false, 0, 0)}
	sort.Slice(rows, func(i, j int) bool { return Less(rows[i], rows[j]) })
	var s []string
	for _, x := range rows {
		s = append(s, x.Name)
	}
	if got := strings.Join(s, " "); got != "hit web db broken many few apple zoo" {
		t.Error(got)
	}
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

func TestGroups(t *testing.T) {
	f := func(id, sev, state string, epss float64) model.Finding {
		return model.Finding{ID: id, Package: "p", Severity: sev, FixState: state, EPSS: epss}
	}
	hit := f("hit", "low", "", 0)
	hit.Exploited = true
	halfDoubt := f("half", "medium", "not-fixed", 0)
	halfDoubt.Past = "2"
	doubted := f("doubted", "critical", "not-fixed", 0.96)
	doubted.Past = "2"
	hitDoubt := f("hitdoubt", "high", "not-fixed", 0)
	hitDoubt.Past, hitDoubt.Exploited = "2", true
	fs := []model.Finding{hit, f("updated", "high", "fixed", 0.5), f("likely", "medium", "wont-fix", 0.4), f("crit", "critical", "", 0), f("made", "high", "fixed", 0), f("never", "high", "wont-fix", 0),
		f("two", "medium", "", 0), f("two", "medium", "fixed", 0), f("low", "low", "fixed", 0.9), halfDoubt, f("half", "medium", "not-fixed", 0), doubted, hitDoubt, f("ok", "critical", "", 0)}
	in := Input{State: "done", Findings: fs, Lowest: "medium", Now: now, Created: now, Newer: "scanned", Accepted: map[string]bool{"ok": true}}
	for _, x := range fs {
		if x.ID != "updated" {
			in.NewerFindings = append(in.NewerFindings, x)
		}
	}
	check := func(what string, in Input, want map[string]string) {
		t.Helper()
		v := Judge(in)
		if !maps.Equal(v.Of, want) {
			t.Errorf("%s: %v\nwant %v", what, v.Of, want)
		}
		n := map[string]int{}
		for _, g := range want {
			n[g]++
		}
		if !maps.Equal(v.Groups, n) || v.Doubt != n["doubt"] || v.Total != len(want)-n["doubt"] {
			t.Errorf("%s: %+v", what, v)
		}
	}
	want := map[string]string{"hit": "risk", "updated": "now", "likely": "risk", "crit": "later", "made": "later", "never": "none", "two": "later", "half": "none", "doubted": "doubt", "hitdoubt": "risk"}
	want["crit"] = "none"
	check("an update", in, want)
	in.Exposed = true
	want["crit"] = "watch"
	check("reachable", in, want)
	in.Newer, in.NewerFindings = "local", nil
	want["updated"], want["made"], want["two"] = "now", "now", "now"
	check("built here", in, want)
	in.Newer, in.Created = "none", now.AddDate(-2, 0, 0)
	check("old", in, want)
	in.Created = now
	want["updated"], want["made"], want["two"] = "risk", "later", "later"
	check("nothing newer", in, want)

	// a newer version that is only on the list by mistake is a fix too
	doubtful := f("updated", "high", "not-fixed", 0)
	doubtful.Past = "2"
	if v := Judge(Input{State: "done", Findings: fs[1:2], NewerFindings: []model.Finding{doubtful}, Lowest: "medium", Now: now, Created: now, Newer: "scanned"}); v.Of["updated"] != "now" {
		t.Errorf("%+v", v)
	}

	// what a person can do something about, for the overview
	v := Judge(in)
	if a := v.Act; a.Critical != 1 || a.High != 2 || a.Medium != 1 || a.Low != 1 || a.Total != 5 || v.Exploited != 2 || v.Likely != 2 {
		t.Errorf("%+v exploited %d likely %d", a, v.Exploited, v.Likely)
	}
	if v.Critical != 1 {
		t.Errorf("a false alarm or an accepted one is counted: %+v", v)
	}
}

func TestWhatCanBeDoneGoesFirst(t *testing.T) {
	r := func(name string, act Tally, c int) Row {
		return Row{Name: name, Verdict: Verdict{Level: "can wait", Act: act, Critical: c}}
	}
	rows := []Row{r("many", Tally{}, 9), r("some", Tally{Medium: 2, Total: 2}, 0), r("few", Tally{High: 1, Total: 1}, 0)}
	sort.Slice(rows, func(i, j int) bool { return Less(rows[i], rows[j]) })
	if rows[0].Name != "few" || rows[1].Name != "some" {
		t.Error(rows[0].Name, rows[1].Name, rows[2].Name)
	}
}
