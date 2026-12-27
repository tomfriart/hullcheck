package worker

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"sort"
	"strings"
	"time"

	"hullcheck/model"
)

const twoSeconds = 2 * time.Second

type vuln struct {
	ID       string
	Severity string
	Fix      struct {
		State    string
		Versions []string
	}
	EPSS           []struct{ EPSS float64 }
	KnownExploited []json.RawMessage
}

var severities = map[string]string{"critical": "critical", "high": "high", "medium": "medium", "low": "low", "negligible": "low"}

func severity(s string) string {
	if v := severities[strings.ToLower(s)]; v != "" {
		return v
	}
	return "unrated"
}

// norm makes /lib/x and /usr/lib/x the same: on most systems one is a link to
// the other, and the package list and the running program name different ones.
func norm(p string) string { return strings.TrimPrefix(p, "/usr") }

// ParseGrype reads what Grype found. loaded are the files a test copy had in
// use; files gives the files of a package.
func ParseGrype(r io.Reader, loaded map[string]bool, files func(pkg string) []string) ([]model.Finding, error) {
	var v struct {
		Matches []struct {
			Vulnerability          vuln
			RelatedVulnerabilities []vuln
			Artifact               struct{ ID, Name, Version, Type string }
		}
	}
	if err := json.NewDecoder(r).Decode(&v); err != nil {
		return nil, fmt.Errorf("the list of findings is not readable: %w", err)
	}
	inUse := map[string]bool{}
	if files != nil && len(loaded) > 0 {
		have := map[string]bool{}
		for p := range loaded {
			have[norm(p)] = true
		}
		for _, m := range v.Matches {
			if _, done := inUse[m.Artifact.ID]; !done {
				inUse[m.Artifact.ID] = slices.ContainsFunc(files(m.Artifact.ID), func(p string) bool { return have[norm(p)] })
			}
		}
	}
	at := map[string]int{}
	var out []model.Finding
	for _, m := range v.Matches {
		x := m.Vulnerability
		f := model.Finding{ID: x.ID, Package: m.Artifact.Name, Version: m.Artifact.Version, Type: m.Artifact.Type, Severity: severity(x.Severity),
			FixVersion: strings.Join(x.Fix.Versions, ", "), Exploited: len(x.KnownExploited) > 0, InUse: inUse[m.Artifact.ID]}
		if x.Fix.State != "unknown" {
			f.FixState = x.Fix.State
		}
		for _, e := range x.EPSS {
			f.EPSS = max(f.EPSS, e.EPSS)
		}
		if !strings.HasPrefix(x.ID, "CVE-") {
			for _, rel := range m.RelatedVulnerabilities {
				if strings.HasPrefix(rel.ID, "CVE-") && !slices.Contains(f.Aliases, rel.ID) {
					f.Aliases = append(f.Aliases, rel.ID)
				}
			}
			if len(f.Aliases) == 1 {
				f.ID, f.Aliases = f.Aliases[0], nil
			}
			slices.Sort(f.Aliases)
		}
		k := f.ID + "\x00" + f.Package + "\x00" + f.Version
		i, twice := at[k]
		if !twice {
			at[k] = len(out)
			out = append(out, f)
			continue
		}
		o := &out[i]
		if model.Rank(f.Severity) > model.Rank(o.Severity) {
			o.Severity = f.Severity
		}
		if o.FixState != "fixed" && f.FixState == "fixed" {
			o.FixState, o.FixVersion = f.FixState, f.FixVersion
		}
		o.Exploited, o.InUse, o.EPSS = o.Exploited || f.Exploited, o.InUse || f.InUse, max(o.EPSS, f.EPSS)
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Exploited != b.Exploited {
			return a.Exploited
		}
		if x, y := model.Rank(a.Severity), model.Rank(b.Severity); x != y {
			return x > y
		}
		if a.EPSS != b.EPSS {
			return a.EPSS > b.EPSS
		}
		return a.ID < b.ID
	})
	return out, nil
}

// match compares a saved package list with the vulnerability list.
func match(ctx context.Context, id string, loaded []string) (any, error) {
	p, err := ListPath(work, id)
	if err != nil {
		return nil, err
	}
	open := func() (*gzip.Reader, func(), error) {
		f, err := os.Open(p)
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil, errNoList
		}
		if err != nil {
			return nil, nil, err
		}
		z, err := gzip.NewReader(f)
		return z, func() { f.Close() }, err
	}
	z, done, err := open()
	if err != nil {
		return nil, err
	}
	l, err := ReadSyft(z)
	done()
	if err != nil {
		return nil, err
	}
	if z, done, err = open(); err != nil {
		return nil, err
	}
	defer done()
	set := map[string]bool{}
	for _, x := range loaded {
		set[x] = true
	}
	pr, pw := io.Pipe()
	errc := make(chan error, 1)
	go func() {
		err := tool(ctx, 0, "/tmp", func(c *exec.Cmd) { c.Stdin, c.Stdout = z, pw }, "grype", "-o", "json")
		pw.CloseWithError(err) // nil: the end of the list
		errc <- err
	}()
	fs, err := ParseGrype(pr, set, l.Files)
	io.Copy(io.Discard, pr)
	if e := <-errc; e != nil {
		return nil, e
	}
	if err != nil {
		return nil, err
	}
	if fs == nil {
		fs = []model.Finding{}
	}
	if err := doubt(work+"/db/6/vulnerability.db", fs); err != nil { // the findings are complete without it
		fmt.Fprintln(os.Stderr, "false alarms could not be told apart:", err)
	}
	return fs, nil
}
