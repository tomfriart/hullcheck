package scan

import (
	"fmt"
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
		{"exploited", Input{Findings: found(1, "medium", true), Created: recent, Newer: "none"}, "urgent", "Wait", "No newer image yet"},
		{"updating fixes a critical one", Input{Findings: crit, Created: recent, Newer: "scanned", NewerFindings: nil}, "urgent", "Update", "Fixes all 26"},
		{"updating fixes only lesser ones", Input{Findings: crit, Created: recent, Newer: "scanned", NewerFindings: found(1, "critical", false)}, "can wait", "Update", "Fixes 25 of 26"},
		{"updating fixes nothing", Input{Findings: found(3, "high", false), Created: recent, Newer: "scanned", NewerFindings: found(4, "high", false)}, "can wait", "Wait", "The newer image fixes none of these"},
		{"old and no newer image", Input{Findings: crit, Created: old, Newer: "none"}, "urgent", "Replace", "The image is 3 years old"},
		{"recent and no newer image", Input{Findings: crit, Created: recent, Newer: "none"}, "can wait", "Wait", "No newer image yet"},
		{"the same, reachable from the internet", Input{Findings: crit, Created: recent, Newer: "none", Exposed: true}, "urgent", "Wait", "No newer image yet"},
		{"newer image not read yet", Input{Findings: crit, Created: recent, Newer: "available", Fetching: true}, "can wait", "Wait", "New image is next in line"},
		{"newer images are not scanned", Input{Findings: crit, Created: recent, Newer: "available"}, "can wait", "Update", "A newer image exists"},
		{"registry did not answer", Input{Findings: crit, Created: recent, Newer: "unknown"}, "can wait", "Wait", "Could not check for a newer image"},
		{"built here", Input{Findings: crit, Created: recent, Newer: "local"}, "urgent", "Rebuild", "Built on this server"},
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
