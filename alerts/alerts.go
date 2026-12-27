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

// item is a finding to do something about that nobody was told about yet.
type item struct {
	f         model.Finding
	sev       string
	exploited bool // known to be used in attacks
	likely    bool // or attacks are likely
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
		for _, i := range fresh(r, sent) {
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

// quiet tells whether nothing can be done about findings of a group. They are
// told when that changes.
func quiet(group string) bool {
	return group == scan.Later || group == scan.None || group == scan.Doubt
}

// fresh returns the findings of a container that were not sent yet.
func fresh(r scan.Row, sent map[string]bool) []item {
	if r.Scan.At.IsZero() {
		return nil
	}
	at := map[string]int{}
	var out []item
	sev := model.Distinct(r.Findings)
	for _, f := range r.Findings {
		if g := r.Verdict.Of[f.ID]; g == "" || quiet(g) { // accepted or not severe enough, or nothing can be done
			continue
		}
		i, ok := at[f.ID]
		if !ok {
			i = len(out)
			at[f.ID] = i
			out = append(out, item{f: f, sev: sev[f.ID], keys: []string{key("f", r.Name, f.ID)}})
		}
		out[i].exploited = out[i].exploited || f.Exploited
		out[i].likely = out[i].likely || f.EPSS >= scan.LikelyFrom
	}
	for i := range out {
		if x := &out[i]; x.exploited {
			x.likely = false
			x.keys = append(x.keys, key("x", r.Name, x.f.ID))
		} else if x.likely {
			x.keys = append(x.keys, key("l", r.Name, x.f.ID))
		}
	}
	// keep what is new, or is new as used in attacks
	return slices.DeleteFunc(out, func(i item) bool {
		return !slices.ContainsFunc(i.keys, func(k string) bool { return !sent[k] })
	})
}

func urgent(i item, choice string) bool {
	attack := i.exploited || i.likely
	switch choice {
	case "critical":
		return attack || i.sev == "critical"
	case "high":
		return attack || i.sev == "critical" || i.sev == "high"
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
	attacked, likely := false, false
	for _, r := range rows {
		items := by[r.Name]
		if len(items) == 0 {
			continue
		}
		rank := func(i item) int {
			switch {
			case i.exploited:
				return 0
			case i.likely:
				return 1
			}
			return 2
		}
		sort.SliceStable(items, func(i, j int) bool { return rank(items[i]) < rank(items[j]) })
		var ids []string
		for _, i := range items[:min(3, len(items))] {
			t := i.sev + ", " + plain(i.f.Package)
			if i.exploited {
				t += ", used in attacks"
				attacked = true
			} else if i.likely {
				t += ", attacks are likely"
				likely = true
			}
			ids = append(ids, plain(i.f.ID)+" ("+t+")")
		}
		s := bold(r.Name) + " " + strings.Join(ids, "; ")
		if n := len(items) - 3; n > 0 {
			s += fmt.Sprintf("; and %d more", n)
		}
		l = append(l, s+"."+todo(r))
	}
	m := Message{plural(len(l), "container needs", "containers need") + " attention", lines(l), red}
	if attacked {
		m.Title = "Used in attacks: " + m.Title
	} else if likely {
		m.Title = "Attacks are likely: " + m.Title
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
			if quiet(r.Verdict.Of[f.ID]) {
				continue
			}
			keys = append(keys, key("f", r.Name, f.ID))
			if f.Exploited {
				keys = append(keys, key("x", r.Name, f.ID))
			} else if f.EPSS >= scan.LikelyFrom {
				keys = append(keys, key("l", r.Name, f.ID))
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
