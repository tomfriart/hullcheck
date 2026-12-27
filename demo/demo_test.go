package demo

import (
	"testing"
	"time"

	"hullcheck/scan"
)

// The demo must show every verdict there is, or the page is not really tested with it.
func TestDemoShowsEverything(t *testing.T) {
	d, err := New("")
	if err != nil {
		t.Fatal(err)
	}
	rows, err := scan.Rows(d.Store, time.Now())
	if err != nil || len(rows) != 16 {
		t.Fatal(len(rows), err)
	}
	seen := map[string]bool{}
	for _, r := range rows {
		seen[r.Verdict.Level], seen[r.Verdict.Action] = true, true
		for g := range r.Verdict.Groups {
			seen["group "+g] = true
		}
		if r.Smaller != nil {
			seen["smaller"] = true
		}
		if r.Verdict.Likely > 0 {
			seen["likely"] = true
		}
		if r.Verdict.Exploited > 0 {
			seen["exploited"] = true
		}
		if r.Run != nil {
			seen[r.Run.Outcome] = true
		}
	}
	for _, w := range []string{"urgent", "can wait", "fine", "unknown", "Update", "Wait", "Replace", "Rebuild", "Protect", "Keep an eye on it", "group now", "group risk", "group watch", "group later", "group none", "group doubt", "smaller", "likely", "exploited", "ran", "stopped_early", "wrote_too_much"} {
		if !seen[w] {
			t.Errorf("no example of %q", w)
		}
	}
	for _, s := range []string{"first", "empty", "docker", "oldlist", "noroom", "login"} {
		if _, err := New(s); err != nil {
			t.Errorf("%s: %v", s, err)
		}
	}
}
