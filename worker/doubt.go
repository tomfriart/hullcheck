package worker

import (
	"database/sql"
	"encoding/json"
	"regexp"
	"strings"

	_ "modernc.org/sqlite"

	"hullcheck/model"
)

// Some findings are false alarms: the list of a Linux maker says that every
// version of a package is affected, but the package was built by somebody else,
// or nobody keeps that list up to date. The national list (NVD) is in the same
// file and names the versions. Only when it is sure about a fix, and the
// version is past everything it calls affected, a finding is doubted.

// words a Linux maker itself puts in the last part of a version
var own = map[string]bool{"deb": true, "u": true, "ubuntu": true, "build": true, "b": true, "bpo": true, "nmu": true, "esm": true, "exp": true, "really": true, "fips": true}

var letters = regexp.MustCompile(`[a-z]+`)

// foreign tells whether a package was not built by the Linux maker whose list
// it is compared with, or whether that list is not kept up to date (Arch).
func foreign(kind, version string) bool {
	if kind == "alpm" {
		return true
	}
	i := strings.LastIndex(version, "-")
	if kind != "deb" || i < 0 {
		return false
	}
	for _, w := range letters.FindAllString(strings.ToLower(version[i:]), -1) {
		if !own[w] {
			return true
		}
	}
	return false
}

// upstream is the version the program's own makers gave it: without the parts
// a Linux maker adds. Empty when that cannot be told.
func upstream(v string) string {
	if strings.Contains(v, "really") {
		return ""
	}
	if i := strings.Index(v, ":"); i >= 0 {
		v = v[i+1:]
	}
	if i := strings.LastIndex(v, "-"); i >= 0 {
		v = v[:i]
	}
	if i := strings.IndexAny(v, "+~"); i >= 0 {
		v = v[:i]
	}
	return v
}

var pieces = regexp.MustCompile(`[0-9]+|[a-z]+`)

// versions compares two versions: -1, 0 or 1. Letters behind a number make it
// newer (1.0.2zf), except the words for a test version (2.0rc1).
func versions(a, b string) int {
	x, y := pieces.FindAllString(strings.ToLower(a), -1), pieces.FindAllString(strings.ToLower(b), -1)
	rank := func(l []string, i int) (int, string) {
		if i >= len(l) {
			return 1, ""
		}
		switch p := l[i]; {
		case p[0] <= '9':
			if p = strings.TrimLeft(p, "0"); p == "" {
				return 1, ""
			}
			return 3, p
		case p == "rc" || p == "alpha" || p == "beta" || p == "pre" || p == "dev":
			return 0, p
		default:
			return 2, p
		}
	}
	for i := range max(len(x), len(y)) {
		r, p := rank(x, i)
		s, q := rank(y, i)
		if r == s && r == 3 && len(p) != len(q) {
			r, s = len(p), len(q)
		}
		if r != s {
			return map[bool]int{true: 1, false: -1}[r > s]
		}
		if c := strings.Compare(p, q); c != 0 {
			return c
		}
	}
	return 0
}

// past returns the version that fixed it, when v has that fix and is in none
// of the affected ranges, such as ">= 3.0.0, < 3.0.4". In doubt it is empty.
func past(v string, ranges []string) string {
	fixed := ""
	if v == "" {
		return ""
	}
	for _, r := range ranges {
		in := true
		for _, c := range strings.Split(r, ",") {
			f := strings.Fields(c)
			if len(f) != 2 {
				return ""
			}
			d := versions(v, f[1])
			switch f[0] {
			case "<":
				if in = in && d < 0; d >= 0 && (fixed == "" || versions(f[1], fixed) > 0) {
					fixed = f[1]
				}
			case "<=":
				in = in && d <= 0
			case ">":
				in = in && d > 0
			case ">=":
				in = in && d >= 0
			case "=":
				in = in && d == 0
			default:
				return ""
			}
		}
		if in {
			return ""
		}
	}
	return fixed
}

// names under which the national list has a package that is called otherwise
var alias = map[string]string{"nodejs": "node.js"}

// doubt marks the findings that are probably false alarms with the version
// that fixed them. One that is used in attacks is never doubted.
func doubt(list string, fs []model.Finding) error {
	var db *sql.DB
	for i := range fs {
		f := &fs[i]
		if f.Exploited || f.FixState == "fixed" || !foreign(f.Type, f.Version) {
			continue
		}
		if db == nil {
			var err error
			if db, err = sql.Open("sqlite", "file:"+list+"?mode=ro&immutable=1"); err != nil {
				return err
			}
			defer db.Close()
		}
		ids := f.Aliases
		if strings.HasPrefix(f.ID, "CVE-") {
			ids = []string{f.ID}
		}
		v, last := upstream(f.Version), ""
		for _, id := range ids {
			rs, err := affected(db, id, f.Package, alias[f.Package])
			if err != nil {
				return err
			}
			p := past(v, rs)
			if p == "" {
				last = ""
				break
			}
			if last == "" || versions(p, last) > 0 {
				last = p
			}
		}
		f.Past = last
	}
	return nil
}

// affected are the ranges the national list has for a vulnerability in a program.
func affected(db *sql.DB, id, name, other string) (ranges []string, err error) {
	rows, err := db.Query(`SELECT b.value FROM cpes c JOIN affected_cpe_handles a ON a.cpe_id = c.id JOIN vulnerability_handles v ON v.id = a.vulnerability_id
		JOIN blobs b ON b.id = a.blob_id WHERE c.product COLLATE NOCASE IN (?, ?) AND v.name = ? AND v.provider_id = 'nvd'`, name, other, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		var b struct {
			Ranges []struct{ Version struct{ Constraint string } }
		}
		if err := json.Unmarshal([]byte(s), &b); err != nil {
			return nil, err
		}
		for _, r := range b.Ranges {
			ranges = append(ranges, r.Version.Constraint)
		}
	}
	return ranges, rows.Err()
}
