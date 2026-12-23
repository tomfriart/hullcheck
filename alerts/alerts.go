package alerts

import (
	"context"
	"fmt"
	"log"
	"slices"
	"sort"
	"strings"
	"time"

	"hullcheck/model"
	"hullcheck/scan"
	"hullcheck/store"
)

// Alerts decides what is worth a message. What was sent is remembered in the
// database, so nothing is sent twice, also not after a restart.
type Alerts struct {
	Store *store.Store
	Live  func() scan.Live
	Now   func() time.Time
	Send  func(ctx context.Context, webhook string, msgs []Message) error

	since time.Time // since when something urgent waits for the scans to finish
	rev   int64
	next  time.Time
	pause time.Duration
}

const (
	patience = 10 * time.Minute // how long an urgent message waits for running scans
	most     = 12               // containers named in one message
)

// Run looks every few seconds until ctx ends.
func (a *Alerts) Run(ctx context.Context) {
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	for {
		if now := a.Now(); !now.Before(a.next) {
			if err := a.Step(ctx); err != nil && ctx.Err() == nil {
				a.pause = min(max(time.Minute, 2*a.pause), time.Hour)
				a.next = now.Add(a.pause)
				log.Print("Discord: ", err, " Trying again in ", a.pause, ".")
			} else {
				a.pause = 0
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// item is a finding nobody was told about yet.
type item struct {
	f         model.Finding
	sev       string
	exploited bool // known to be used in attacks, and that is new
	keys      []string
}

// Step looks once and sends what there is to tell.
func (a *Alerts) Step(ctx context.Context) error {
	hook, err := a.Store.Get("webhook")
	if err != nil {
		return err
	}
	if hook == "" {
		if a.Store.Sent("first") {
			return a.Store.Unsend("first") // a new address starts with a summary
		}
		return nil
	}
	set, err := a.Store.Settings()
	if err != nil {
		return err
	}
	live, now := a.Live(), a.Now()
	if err := a.room(ctx, hook, live, now); err != nil {
		return err
	}
	busy := slices.ContainsFunc(append(live.Running, live.Waiting...), func(j scan.Job) bool { return j.NoRoom == "" && (j.Kind == "scan" || j.Kind == "match") })
	first := !a.Store.Sent("first")
	if first && busy {
		return nil
	}
	last, err := a.Store.Get("summary")
	if err != nil {
		return err
	}
	today := now.Format(time.DateOnly)
	due := last != today && now.Format("15:04") >= set.SummaryAt
	rev := a.Store.Rev()
	if !first && !due && rev == a.rev && a.since.IsZero() {
		return nil
	}
	rows, err := scan.Rows(a.Store, now)
	if err != nil {
		return err
	}
	sent, err := a.Store.SentKeys()
	if err != nil {
		return err
	}
	if first {
		if slices.ContainsFunc(rows, func(r scan.Row) bool { return pending(r, set) }) {
			return nil // also when the queue is empty for a moment, such as after a restart
		}
		return a.hello(ctx, hook, rows, now, today)
	}
	atOnce, later := map[string][]item{}, map[string][]item{}
	for _, r := range rows {
		items, err := a.fresh(r, set, sent, now)
		if err != nil {
			return err
		}
		for _, i := range items {
			if urgent(i, set.AlertNow) {
				atOnce[r.Name] = append(atOnce[r.Name], i)
			} else {
				later[r.Name] = append(later[r.Name], i)
			}
		}
	}
	if len(atOnce) == 0 {
		a.since = time.Time{}
	} else if a.since.IsZero() {
		a.since = now
	}
	if len(atOnce) > 0 && (!busy || now.Sub(a.since) > patience) {
		if err := a.send(ctx, hook, now, newFindings(rows, atOnce), keysOf(atOnce)); err != nil {
			return err
		}
		a.since = time.Time{}
	}
	if due && !busy {
		if m, keys := summary(rows, later, sent); len(keys) > 0 {
			if err := a.send(ctx, hook, now, m, keys); err != nil {
				return err
			}
		}
		if err := a.Store.Set("summary", today); err != nil {
			return err
		}
	}
	a.rev = rev
	return nil
}

// pending tells whether the first result of a container is still to come.
func pending(r scan.Row, set model.Settings) bool {
	switch r.Scan.State {
	case "failed", "incomplete":
		return false
	case "":
		return set.ScanNew
	}
	return r.Scan.At.IsZero()
}

func (a *Alerts) send(ctx context.Context, hook string, now time.Time, m Message, keys []string) error {
	if err := a.Send(ctx, hook, []Message{m}); err != nil {
		return err
	}
	return a.Store.MarkSent(now, keys...)
}

// room tells once that the scans wait for free space.
func (a *Alerts) room(ctx context.Context, hook string, live scan.Live, now time.Time) error {
	told := a.Store.Sent("noroom")
	switch {
	case live.NoRoom != "" && !told:
		return a.send(ctx, hook, now, Message{"Scans wait for free space", plain(live.NoRoom) + " They go on by themselves when there is room.", amber}, []string{"noroom"})
	case live.NoRoom == "" && told:
		return a.Store.Unsend("noroom")
	}
	return nil
}

func key(kind, name, id string) string { return kind + "|" + name + "|" + id }

func newerKey(r scan.Row) string {
	if r.Newer.Digest == "" || r.Newer.State != "available" && r.Newer.State != "scanned" {
		return ""
	}
	return key("n", r.Name, r.Newer.Digest)
}

// fresh returns the findings of a container that were not sent yet.
func (a *Alerts) fresh(r scan.Row, set model.Settings, sent map[string]bool, now time.Time) ([]item, error) {
	if r.Scan.At.IsZero() {
		return nil, nil
	}
	accepted, err := a.Store.Accepted(r.Name, now)
	if err != nil {
		return nil, err
	}
	at := map[string]int{}
	var out []item
	sev := model.Distinct(r.Findings)
	for _, f := range r.Findings {
		if accepted[f.ID] {
			continue
		}
		i, ok := at[f.ID]
		if !ok {
			i = len(out)
			at[f.ID] = i
			out = append(out, item{f: f, sev: sev[f.ID], keys: []string{key("f", r.Name, f.ID)}})
		}
		if f.Exploited && !out[i].exploited {
			out[i].exploited = true
			out[i].keys = append(out[i].keys, key("x", r.Name, f.ID))
		}
	}
	// keep what counts and is new, or is new as used in attacks
	return slices.DeleteFunc(out, func(i item) bool {
		return !scan.Counts(i.sev, i.exploited, set.Lowest) || sent[i.keys[0]] && (!i.exploited || sent[key("x", r.Name, i.f.ID)])
	}), nil
}

func urgent(i item, choice string) bool {
	switch choice {
	case "critical":
		return i.exploited || i.sev == "critical"
	case "high":
		return i.exploited || i.sev == "critical" || i.sev == "high"
	}
	return false
}

func keysOf(m map[string][]item) (keys []string) {
	for _, l := range m {
		for _, i := range l {
			keys = append(keys, i.keys...)
		}
	}
	return keys
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

// lines joins what there is to say about containers, a limited number of them.
func lines(l []string) string {
	if len(l) > most {
		l = append(l[:most:most], fmt.Sprintf("And %d more; open hullcheck to see them.", len(l)-most))
	}
	return strings.Join(l, "\n")
}

func todo(r scan.Row) string {
	if r.Verdict.Action == "" {
		return ""
	}
	return " " + r.Verdict.Action + ": " + strings.ToLower(r.Verdict.Reason[:1]) + r.Verdict.Reason[1:] + "."
}

func bold(name string) string { return "**" + plain(name) + "**" }

func newFindings(rows []scan.Row, by map[string][]item) Message {
	var l []string
	attacked := false
	for _, r := range rows {
		items := by[r.Name]
		if len(items) == 0 {
			continue
		}
		sort.SliceStable(items, func(i, j int) bool { return items[i].exploited && !items[j].exploited })
		var ids []string
		for _, i := range items[:min(3, len(items))] {
			t := i.sev + ", " + plain(i.f.Package)
			if i.exploited {
				t += ", used in attacks"
				attacked = true
			}
			ids = append(ids, plain(i.f.ID)+" ("+t+")")
		}
		s := bold(r.Name) + " " + strings.Join(ids, "; ")
		if n := len(items) - 3; n > 0 {
			s += fmt.Sprintf("; and %d more", n)
		}
		l = append(l, s+"."+todo(r))
	}
	m := Message{"New vulnerabilities in " + plural(len(l), "container", "containers"), lines(l), red}
	if attacked {
		m.Title = "Used in attacks: " + strings.ToLower(m.Title[:1]) + m.Title[1:]
	}
	return m
}

func count(items []item) string {
	n := map[string]int{}
	for _, i := range items {
		n[i.sev]++
	}
	var p []string
	for _, s := range []string{"critical", "high", "medium", "unrated", "low"} {
		if n[s] > 0 {
			p = append(p, fmt.Sprintf("%d %s", n[s], s))
		}
	}
	return strings.Join(p, ", ")
}

// summary tells what is new since the last one and was not sent at once.
func summary(rows []scan.Row, later map[string][]item, sent map[string]bool) (Message, []string) {
	keys := keysOf(later)
	var l []string
	for _, r := range rows {
		var p []string
		if items := later[r.Name]; len(items) > 0 {
			p = append(p, "new: "+count(items))
		}
		if k := newerKey(r); k != "" && !sent[k] {
			keys = append(keys, k)
			p = append(p, "a newer image is out")
		}
		if len(p) > 0 {
			l = append(l, bold(r.Name)+" "+strings.Join(p, "; ")+"."+todo(r))
		}
	}
	return Message{"New since the last summary", lines(l), indigo}, keys
}

// hello is the first message to a channel: how everything is now.
func (a *Alerts) hello(ctx context.Context, hook string, rows []scan.Row, now time.Time, today string) error {
	n := map[string]int{}
	var keys, l []string
	for _, r := range rows {
		if r.Scan.At.IsZero() && r.Scan.State != "failed" && r.Scan.State != "incomplete" {
			continue // not scanned yet
		}
		n[r.Verdict.Level]++
		if r.Verdict.Level == "urgent" {
			l = append(l, bold(r.Name)+todo(r))
		}
		for _, f := range r.Findings {
			keys = append(keys, key("f", r.Name, f.ID))
			if f.Exploited {
				keys = append(keys, key("x", r.Name, f.ID))
			}
		}
		if k := newerKey(r); k != "" {
			keys = append(keys, k)
		}
	}
	total := n["urgent"] + n["can wait"] + n["fine"] + n["unknown"]
	if total == 0 {
		return nil
	}
	text := fmt.Sprintf("%d urgent, %d can wait, %d fine", n["urgent"], n["can wait"], n["fine"])
	if n["unknown"] > 0 {
		text += fmt.Sprintf(", %d could not be read", n["unknown"])
	}
	m := Message{"hullcheck looked at " + plural(total, "container", "containers"), text + ".", indigo}
	if len(l) > 0 {
		m.Text += "\n\n" + lines(l)
	}
	if err := a.send(ctx, hook, now, m, append(keys, "first")); err != nil {
		return err
	}
	return a.Store.Set("summary", today)
}
