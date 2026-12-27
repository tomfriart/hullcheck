package web

import (
	"errors"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"hullcheck/model"
	"hullcheck/scan"
)

// all returns the overview; it is only built again when the data changed or
// a minute has passed, because an accepted finding can return.
func (s *server) all() ([]scan.Row, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rev := s.Store.Rev()
	if s.rows != nil && rev == s.rowsRev && s.Now().Sub(s.rowsAt) < time.Minute {
		return s.rows, nil
	}
	rows, err := scan.Rows(s.Store, s.Now())
	if err != nil {
		return nil, err
	}
	s.rows, s.rowsRev, s.rowsAt = rows, rev, s.Now()
	return rows, nil
}

type overviewRow struct {
	scan.Row
	Hits []string `json:"hits,omitempty"`
}

func (s *server) overview(w http.ResponseWriter, r *http.Request) {
	rows, err := s.all()
	if err != nil {
		oops(w, err)
		return
	}
	set, err := s.Store.Settings()
	if err != nil {
		oops(w, err)
		return
	}
	n := map[string]int{"urgent": 0, "wait": 0, "fine": 0, "unknown": 0, "total": len(rows)}
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	out := []overviewRow{}
	for _, x := range rows {
		n[map[string]string{"can wait": "wait"}[x.Verdict.Level]+strings.TrimPrefix(x.Verdict.Level, "can wait")]++
		o := overviewRow{Row: x}
		if q != "" {
			if len(q) >= 3 {
				for _, f := range x.Findings {
					if contains(f.ID, q) || contains(f.Package, q) || slices.ContainsFunc(f.Aliases, func(a string) bool { return contains(a, q) }) {
						if !slices.Contains(o.Hits, f.ID) {
							o.Hits = append(o.Hits, f.ID)
						}
					}
				}
			}
			if len(o.Hits) == 0 && !contains(x.Name, q) && !contains(x.Ref, q) {
				continue
			}
			o.Hits = o.Hits[:min(len(o.Hits), 3)]
		}
		out = append(out, o)
	}
	writeJSON(w, http.StatusOK, map[string]any{"counts": n, "rows": out, "live": s.Scanner.State(), "lowest": set.Lowest, "version": s.Version, "demo": s.Demo})
}

// Item is one vulnerability on a container's page, with every package it is in.
type Item struct {
	ID        string   `json:"id"`
	Aliases   []string `json:"aliases,omitempty"`
	Severity  string   `json:"severity"`
	Exploited bool     `json:"exploited,omitempty"`
	InUse     bool     `json:"inUse,omitempty"`
	EPSS      float64  `json:"epss,omitempty"`
	Group     string   `json:"group,omitempty"` // what can be done about it, see scan.Now
	Fix       string   `json:"fix"`             // newer: the newer image has it; made: fixed, but in no image yet; none; never
	Past      string   `json:"past,omitempty"`  // the version that fixed it, of a false alarm
	Packages  []Pkg    `json:"packages"`
}

// Pkg is a package with a vulnerability.
type Pkg struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Fixed   string `json:"fixed,omitempty"`
}

// Change compares the image in use with the one before.
type Change struct {
	At     time.Time    `json:"at"`
	Before scan.Verdict `json:"before"`
	Now    scan.Verdict `json:"now"`
	Fixed  int          `json:"fixed"`
	New    int          `json:"new"`
}

// Detail is a container's page.
type Detail struct {
	scan.Row
	Size       int64   `json:"size"`
	Local      bool    `json:"local"`
	Change     *Change `json:"change,omitempty"`
	Findings   []Item  `json:"findings"`
	Accepted   []Item  `json:"acceptedFindings"`
	Below      int     `json:"below"` // less severe than the lowest that is shown
	InUse      int     `json:"inUse"`
	Lowest     string  `json:"lowest"`
	TestOff    bool    `json:"testOff"`
	AcceptDays int     `json:"acceptDays"`
}

func (s *server) row(name string) (scan.Row, bool, error) {
	rows, err := s.all()
	i := slices.IndexFunc(rows, func(r scan.Row) bool { return r.Name == name })
	if err != nil || i < 0 {
		return scan.Row{}, false, err
	}
	return rows[i], true, nil
}

// find writes the answer itself when there is no such container.
func (s *server) find(w http.ResponseWriter, r *http.Request) (scan.Row, bool) {
	x, ok, err := s.row(r.PathValue("name"))
	if err != nil {
		oops(w, err)
	} else if !ok {
		writeErr(w, http.StatusNotFound, scan.ErrUnknown.Error())
	}
	return x, ok && err == nil
}

// group makes one item of a vulnerability that is in several packages; the
// most important stay in front.
func group(fs []model.Finding, newer map[string]string, scanned bool) []Item {
	at := map[string]int{}
	out := []Item{}
	highest := model.Distinct(fs)
	for _, f := range fs {
		i, ok := at[f.ID]
		if !ok {
			i = len(out)
			at[f.ID] = i
			it := Item{ID: f.ID, Aliases: f.Aliases, Severity: highest[f.ID], Fix: "none", Past: f.Past}
			if _, still := newer[f.ID]; scanned && !still {
				it.Fix = "newer"
			}
			out = append(out, it)
		}
		it := &out[i]
		it.Exploited, it.InUse, it.EPSS = it.Exploited || f.Exploited, it.InUse || f.InUse, max(it.EPSS, f.EPSS)
		it.Packages = append(it.Packages, Pkg{f.Package, f.Version, f.FixVersion})
		if it.Fix != "newer" {
			if f.FixState == "fixed" {
				it.Fix = "made"
			} else if f.FixState == "wont-fix" && it.Fix == "none" {
				it.Fix = "never"
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Exploited != b.Exploited {
			return a.Exploited
		}
		if x, y := a.EPSS >= scan.LikelyFrom, b.EPSS >= scan.LikelyFrom; x != y {
			return x
		}
		if x, y := model.Rank(a.Severity), model.Rank(b.Severity); x != y {
			return x > y
		}
		if a.InUse != b.InUse {
			return a.InUse
		}
		return a.EPSS > b.EPSS
	})
	return out
}

func (s *server) container(w http.ResponseWriter, r *http.Request) {
	x, ok := s.find(w, r)
	if !ok {
		return
	}
	set, err := s.Store.Settings()
	if err != nil {
		oops(w, err)
		return
	}
	accepted, err := s.Store.Accepted(x.Name, s.Now())
	if err != nil {
		oops(w, err)
		return
	}
	img, _, _ := s.Store.Image(x.ImageID)
	d := Detail{Row: x, Size: img.Size, Local: x.Newer.State == "local", Findings: []Item{}, Accepted: []Item{}, Lowest: set.Lowest,
		TestOff: !set.TestRun || slices.Contains(set.SkipTest, x.Name), AcceptDays: set.AcceptDays}
	newer := map[string]string{}
	if x.Newer.State == "scanned" {
		fs, err := s.Store.Findings("newer:" + x.Newer.Digest)
		if err != nil {
			oops(w, err)
			return
		}
		newer = model.Distinct(model.Sure(fs))
	}
	for _, it := range group(x.Findings, newer, x.Newer.State == "scanned") {
		it.Group = x.Verdict.Of[it.ID]
		if it.Group == scan.Doubt {
			it.Fix = "none"
		} else {
			it.Past = ""
		}
		switch {
		case accepted[it.ID]:
			d.Accepted = append(d.Accepted, it)
		case !scan.Counts(it.Severity, it.Exploited, set.Lowest):
			d.Below++
		default:
			d.Findings = append(d.Findings, it)
			if it.InUse && it.Group != scan.Doubt {
				d.InUse++
			}
		}
	}
	if d.Change, err = s.change(x, set); err != nil {
		oops(w, err)
		return
	}
	writeJSON(w, http.StatusOK, d)
}

// change tells what moving to the present image did, when both were scanned.
func (s *server) change(x scan.Row, set model.Settings) (*Change, error) {
	cs, err := s.Store.Containers()
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(cs, func(c model.Container) bool { return c.Name == x.Name })
	if i < 0 || cs[i].PrevImage == "" || x.Scan.At.IsZero() {
		return nil, nil
	}
	if sc, ok, err := s.Store.Scan(cs[i].PrevImage); err != nil || !ok || sc.At.IsZero() {
		return nil, err
	}
	old, err := s.Store.Findings(cs[i].PrevImage)
	if err != nil {
		return nil, err
	}
	judge := func(fs []model.Finding) scan.Verdict {
		return scan.Judge(scan.Input{State: "done", Findings: fs, Lowest: set.Lowest, Now: s.Now()})
	}
	c := &Change{At: x.ChangedAt, Before: judge(old), Now: judge(x.Findings)}
	shown := func(v scan.Verdict, id string) bool { g := v.Of[id]; return g != "" && g != scan.Doubt }
	for id := range c.Before.Of {
		if shown(c.Before, id) && !shown(c.Now, id) {
			c.Fixed++
		}
	}
	for id := range c.Now.Of {
		if shown(c.Now, id) && !shown(c.Before, id) {
			c.New++
		}
	}
	return c, nil
}

func (s *server) scanAll(w http.ResponseWriter, r *http.Request) {
	if err := s.Scanner.ScanAll(); err != nil {
		oops(w, err)
		return
	}
	done(w)
}

func (s *server) scanOne(w http.ResponseWriter, r *http.Request) {
	err := s.Scanner.ScanContainer(r.PathValue("name"))
	switch {
	case errors.Is(err, scan.ErrUnknown):
		writeErr(w, http.StatusNotFound, err.Error())
	case err != nil:
		oops(w, err)
	default:
		done(w)
	}
}

func (s *server) accept(w http.ResponseWriter, r *http.Request) {
	x, ok := s.find(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	if !slices.ContainsFunc(x.Findings, func(f model.Finding) bool { return f.ID == id }) {
		writeErr(w, http.StatusNotFound, "This container does not have that finding any more.")
		return
	}
	set, err := s.Store.Settings()
	if err != nil {
		oops(w, err)
		return
	}
	until := time.Time{}
	text := "Accepted " + id
	if set.AcceptDays > 0 {
		until = s.Now().AddDate(0, 0, set.AcceptDays)
		text += " for " + strconv.Itoa(set.AcceptDays) + " days"
	}
	if err := s.Store.Accept(x.Name, id, until); err != nil {
		oops(w, err)
		return
	}
	s.Store.AddEvent(model.Event{At: s.Now(), Kind: "accepted", Container: x.Name, Text: text})
	done(w)
}

func (s *server) unaccept(w http.ResponseWriter, r *http.Request) {
	x, ok := s.find(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	if err := s.Store.Unaccept(x.Name, id); err != nil {
		oops(w, err)
		return
	}
	s.Store.AddEvent(model.Event{At: s.Now(), Kind: "accepted", Container: x.Name, Text: "No longer accepted: " + id})
	done(w)
}

type live struct {
	scan.Live
	Rev         int64     `json:"rev"`
	Now         time.Time `json:"now"`
	TestSeconds int       `json:"testSeconds"`
	DailyAt     string    `json:"dailyAt"`
}

// queue is asked for every two seconds; rev tells whether anything else has to be.
func (s *server) queue(w http.ResponseWriter, r *http.Request) {
	set, err := s.Store.Settings()
	if err != nil {
		oops(w, err)
		return
	}
	writeJSON(w, http.StatusOK, live{s.Scanner.State(), s.Store.Rev(), s.Now(), set.TestSeconds, set.DailyAt})
}

func (s *server) history(w http.ResponseWriter, r *http.Request) {
	n, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if n < 1 || n > 2000 {
		n = 200
	}
	ev, err := s.Store.Events(n + 1)
	if err != nil {
		oops(w, err)
		return
	}
	more := len(ev) > n
	if ev == nil {
		ev = []model.Event{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": ev[:min(n, len(ev))], "more": more})
}
