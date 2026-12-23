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
		if r.Run != nil {
			seen[r.Run.Outcome] = true
		}
	}
	for _, w := range []string{"urgent", "can wait", "fine", "unknown", "Update", "Wait", "Replace", "Rebuild", "ran", "stopped_early", "wrote_too_much"} {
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
