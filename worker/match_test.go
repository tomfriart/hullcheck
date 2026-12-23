package worker

import (
	"fmt"
	"testing"

	"hullcheck/model"
)

func counts(fs []model.Finding) string {
	n, ex := map[string]int{}, map[string]bool{}
	for _, sev := range model.Distinct(fs) {
		n[sev]++
	}
	for _, f := range fs {
		if f.Exploited {
			ex[f.ID] = true
		}
	}
	return fmt.Sprint(n["critical"], n["high"], n["medium"], n["low"], n["unrated"], " exploited ", len(ex))
}

func TestParseGrype(t *testing.T) {
	for name, want := range map[string]string{"redis_latest": "2 36 62 40 0 exploited 0", "mysql_8_1_0": "9 129 147 23 0 exploited 2"} {
		fs, err := ParseGrype(fixture(t, name+".grype"), nil, nil)
		if err != nil || counts(fs) != want {
			t.Errorf("%s: %s, want %s (%v)", name, counts(fs), want, err)
		}
	}
}

func TestAdvisoryKeepsItsCVEs(t *testing.T) {
	fs, err := ParseGrype(fixture(t, "mysql_8_1_0.grype"), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	several, seen := map[string]bool{}, map[string]bool{}
	for _, f := range fs {
		k := f.ID + " " + f.Package + " " + f.Version
		if seen[k] {
			t.Errorf("twice: %s", k)
		}
		seen[k] = true
		if len(f.Aliases) == 1 {
			t.Errorf("%s stands for one CVE and should carry its number", f.ID)
		}
		if len(f.Aliases) > 1 {
			several[f.ID] = true
		}
	}
	if len(several) != 60 {
		t.Errorf("%d advisories for several CVEs, want 60", len(several))
	}
}

func TestInUse(t *testing.T) {
	l, err := ReadSyft(fixture(t, "redis_latest.syft"))
	if err != nil {
		t.Fatal(err)
	}
	// Debian lists /lib/... while the running program reports /usr/lib/...
	loaded := map[string]bool{"/usr/lib/x86_64-linux-gnu/libc.so.6": true}
	fs, err := ParseGrype(fixture(t, "redis_latest.grype"), loaded, l.Files)
	if err != nil {
		t.Fatal(err)
	}
	used := map[string]bool{}
	for _, f := range fs {
		if f.InUse {
			used[f.Package] = true
		}
	}
	if len(used) != 1 || !used["libc6"] {
		t.Errorf("in use: %v, want only libc6", used)
	}
}
