package worker

import (
	"database/sql"
	"path/filepath"
	"strings"
	"testing"

	"hullcheck/model"
)

func TestUpstreamVersion(t *testing.T) {
	for v, want := range map[string]string{"26.15.1-1nodesource1": "26.15.1", "7:7.1.5-0+deb13u1": "7.1.5", "3.6.5-1": "3.6.5", "2.5.13+dfsg-5": "2.5.13", "1.0.2zf": "1.0.2zf", "1:4.16.0-2+really2.41.5-0+deb13u1": ""} {
		if got := upstream(v); got != want {
			t.Errorf("%s: %s, want %s", v, got, want)
		}
	}
}

func TestVersionOrder(t *testing.T) {
	for _, s := range []string{"1.0.2 < 1.0.2zf", "1.0.2zf < 1.1.1", "1.1.1p < 3.0.4", "3.0.4 < 3.6.5", "9.9 < 9.12", "26.15.0 < 26.15.1", "4.7.2 = 4.7.2", "3.0 = 3.0.0", "5.44.0 > 5.9.5", "2.0rc1 < 2.0"} {
		f := strings.Fields(s)
		want := map[string]int{"<": -1, "=": 0, ">": 1}[f[1]]
		if got := versions(f[0], f[2]); got != want {
			t.Errorf("%s: %d", s, got)
		}
		if got := versions(f[2], f[0]); got != -want {
			t.Errorf("%s, the other way round: %d", s, got)
		}
	}
}

func TestPast(t *testing.T) {
	openssl := []string{">= 1.0.2, < 1.0.2zf", ">= 1.1.1, < 1.1.1p", ">= 3.0.0, < 3.0.4"}
	for _, c := range []struct {
		v      string
		ranges []string
		want   string
	}{
		{"3.6.5", openssl, "3.0.4"},
		{"3.0.4", openssl, "3.0.4"},
		{"3.0.3", openssl, ""},
		{"1.1.1z", openssl, "1.1.1p"},
		{"26.15.1", []string{">= 26.0.0, < 26.15.1"}, "26.15.1"},
		{"24.20", []string{">= 25, < 25.8.2"}, ""},              // older than what was looked at: not proof of a fix
		{"4.0", []string{"<= 3.9"}, ""},                         // only what was affected then, no word of a fix
		{"4.0", []string{"= 3.9"}, ""},                          // the same
		{"4.0", []string{"< 3.9", "= 4.0"}, ""},                 // named itself
		{"4.0", []string{"< 3.9", ""}, ""},                      // every version
		{"4.0", nil, ""},                                        // nothing known
		{"4.0", []string{"< 3.9 || >= 5"}, ""},                  // not understood
		{"4.0", []string{"< 3.9", ">= 3.95"}, ""},               // no end
		{"0.0.0-dev", []string{"< 3.9"}, ""}, {"", openssl, ""}, // no real version
	} {
		if got := past(c.v, c.ranges); got != c.want {
			t.Errorf("%s in %q: %q, want %q", c.v, c.ranges, got, c.want)
		}
	}
}

// The Linux maker's own packages can carry a fix, or lack one, that a version number does not show.
func TestForeign(t *testing.T) {
	for v, want := range map[string]bool{"26.15.1-1nodesource1": true, "16.11-1.pgdg13+1": true, "3.6.5-1": false, "7:7.1.5-0+deb13u1": false, "4.13.3-1build1": false, "2.39-0ubuntu8.6": false,
		"2.41.5-0+deb13u1": false, "1.2.3": false, "8.14.1-2+deb13u2+b1": false, "3.0.13-0ubuntu3.6+esm1": false, "1.2-3~bpo13+1": false, "1.2-3+nmu1": false} {
		if got := foreign("deb", v); got != want {
			t.Errorf("%s: %v", v, got)
		}
	}
	if !foreign("alpm", "3.6.5-1") {
		t.Error("nobody keeps Arch's list up to date")
	}
	if foreign("apk", "3.6.5-r1") || foreign("npm", "1.0.0") {
		t.Error("only deb and alpm")
	}
}

func listOf(t *testing.T, rows ...[4]string) string { // name, vendor, product, ranges as JSON
	t.Helper()
	p := filepath.Join(t.TempDir(), "vulnerability.db")
	db, err := sql.Open("sqlite", p)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	do := func(q string, a ...any) {
		if _, err := db.Exec(q, a...); err != nil {
			t.Fatal(err)
		}
	}
	do(`CREATE TABLE vulnerability_handles (id integer PRIMARY KEY, name text, provider_id text)`)
	do(`CREATE TABLE cpes (id integer PRIMARY KEY, vendor text, product text)`)
	do(`CREATE TABLE affected_cpe_handles (id integer PRIMARY KEY, vulnerability_id integer, cpe_id integer, blob_id integer)`)
	do(`CREATE TABLE blobs (id integer PRIMARY KEY, value text)`)
	for i, r := range rows {
		do(`INSERT INTO vulnerability_handles VALUES (?, ?, 'nvd')`, i, r[0])
		do(`INSERT INTO cpes VALUES (?, ?, ?)`, i, r[1], r[2])
		do(`INSERT INTO blobs VALUES (?, ?)`, i, r[3])
		do(`INSERT INTO affected_cpe_handles VALUES (?, ?, ?, ?)`, i, i, i, i)
	}
	return p
}

func TestDoubt(t *testing.T) {
	node := `{"ranges":[{"version":{"constraint":"< 20.20.2"}},{"version":{"constraint":">= 25, < 25.8.2"}}]}`
	p := listOf(t, [4]string{"CVE-1", "nodejs", "node.js", node}, [4]string{"CVE-2", "openssl", "openssl", `{"ranges":[{"version":{"constraint":">= 3.0.0, < 3.0.4"}}]}`},
		[4]string{"CVE-3", "openssl", "openssl", `{"ranges":[{"version":{"constraint":"< 3.9"}}]}`}, [4]string{"CVE-4", "mit", "krb5", `{"ranges":[{"version":{"constraint":"< 1.16"}}]}`})
	f := func(id, pkg, version, kind, state string) model.Finding {
		return model.Finding{ID: id, Package: pkg, Version: version, Type: kind, FixState: state}
	}
	fs := []model.Finding{
		f("CVE-1", "nodejs", "26.15.1-1nodesource1", "deb", "not-fixed"),
		f("CVE-1", "nodejs", "18.1.0-1nodesource1", "deb", "not-fixed"),
		f("CVE-2", "openssl", "3.6.5-1", "alpm", "not-fixed"),
		f("CVE-3", "openssl", "3.6.5-1", "alpm", "not-fixed"),
		f("CVE-4", "krb5", "1.21.3-5+deb13u1", "deb", "wont-fix"),
		f("CVE-2", "openssl", "3.6.5-1", "alpm", "fixed"),
		f("CVE-9", "openssl", "3.6.5-1", "alpm", ""),
	}
	both := f("AVG-1", "openssl", "3.6.5-1", "alpm", "not-fixed")
	both.Aliases = []string{"CVE-2", "CVE-3"}
	hit := f("CVE-2", "openssl", "3.6.5-1", "alpm", "not-fixed")
	hit.Exploited = true
	fs = append(fs, both, hit)
	if err := doubt(p, fs); err != nil {
		t.Fatal(err)
	}
	for i, want := range []string{"25.8.2", "", "3.0.4", "", "", "", "", "", ""} {
		if fs[i].Past != want {
			t.Errorf("%d %s %s: %q, want %q", i, fs[i].ID, fs[i].Version, fs[i].Past, want)
		}
	}
	if err := doubt(filepath.Join(t.TempDir(), "none.db"), fs[2:3]); err == nil {
		t.Error("a missing list gives no error")
	}
	if err := doubt("nowhere", fs[4:5]); err != nil {
		t.Error("the list is opened although nothing has to be looked up:", err)
	}
}
