package scan

import (
	"fmt"
	"strings"
	"time"

	"hullcheck/model"
)

// Input is everything the advice for one container depends on.
type Input struct {
	State         string // of the scan
	NeverDone     bool   // there is no finished scan to fall back on
	Findings      []model.Finding
	Accepted      map[string]bool
	Lowest        string // lowest severity that counts
	Exposed       bool   // reachable from the internet
	Created, Now  time.Time
	Newer         string // none, available, scanned, unknown, local; empty: not checked yet
	Fetching      bool   // the newer image will be scanned
	NewerFindings []model.Finding
}

// Verdict is what the page says about a container.
type Verdict struct {
	Level     string `json:"level"`            // urgent, can wait, fine or unknown
	Action    string `json:"action,omitempty"` // Update, Replace, Rebuild, Protect, Keep an eye on it or Wait
	Reason    string `json:"reason,omitempty"`
	Exploited int    `json:"exploited"` // known to be used in attacks
	Likely    int    `json:"likely"`    // not known to be, but attacks are likely
	Critical  int    `json:"critical"`
	High      int    `json:"high"`
	Medium    int    `json:"medium"`
	Unrated   int    `json:"unrated"`
	Low       int    `json:"low"`
	Fixes     int    `json:"fixes"`    // of Total, how many the newer image does not have
	Total     int    `json:"total"`    // at or above the lowest severity
	Accepted  int    `json:"accepted"` // hidden because they were accepted
	Doubt     int    `json:"doubt"`    // probably false alarms, not in any of the numbers above

	Act    Tally             `json:"act"`    // the ones to do something about: groups now, risk and watch
	Groups map[string]int    `json:"groups"` // how many are in each group
	Of     map[string]string `json:"-"`      // the group of each finding that counts
}

// Tally counts findings by severity.
type Tally struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Unrated  int `json:"unrated"`
	Low      int `json:"low"`
	Total    int `json:"total"`
}

func (t *Tally) add(sev string) {
	t.Total++
	switch sev {
	case "critical":
		t.Critical++
	case "high":
		t.High++
	case "medium":
		t.Medium++
	case "low":
		t.Low++
	default:
		t.Unrated++
	}
}

// The groups a finding can be in, by what can be done about it.
const (
	Now   = "now"   // updating, replacing or rebuilding removes it
	Risk  = "risk"  // it stays for now, and attacks are likely
	Watch = "watch" // it stays for now, is critical, and the container can be reached from the internet
	Later = "later" // it is fixed, but not in an image to update to
	None  = "none"  // nobody has a fix, and there is no sign of attacks
	Doubt = "doubt" // probably a false alarm
)

// LikelyFrom is the chance of an attack in the next 30 days (EPSS) from which
// a finding is treated like one that is used in attacks.
const LikelyFrom = 0.1

// Counts reports whether a finding matters with the given lowest severity.
// One that attackers are known to use always does; one without a rating is
// treated as medium.
func Counts(sev string, exploited bool, lowest string) bool {
	r := model.Rank(sev)
	if sev == "unrated" {
		r = model.Rank("medium")
	}
	return exploited || r >= model.Rank(lowest)
}

// Judge decides how urgent a container is and what to do about it.
func Judge(in Input) Verdict {
	v := Verdict{Level: "unknown"}
	switch {
	case in.State == "incomplete":
		v.Reason = "Could not be read fully"
		return v
	case in.NeverDone && in.State == "failed":
		v.Reason = "Could not be scanned"
		return v
	case in.NeverDone && in.State == "noroom":
		v.Reason = "Waits for free space"
		return v
	case in.NeverDone:
		v.Reason = "Not scanned yet"
		return v
	}
	accepted := map[string]bool{}
	exploited, likely, fixed, sure := map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}
	var open []model.Finding
	for _, f := range in.Findings {
		if in.Accepted[f.ID] {
			accepted[f.ID] = true
			continue
		}
		open = append(open, f)
		exploited[f.ID] = exploited[f.ID] || f.Exploited
		likely[f.ID] = likely[f.ID] || f.EPSS >= LikelyFrom
		fixed[f.ID] = fixed[f.ID] || f.FixState == "fixed"
		sure[f.ID] = sure[f.ID] || f.Past == "" || f.Exploited
	}
	v.Accepted = len(accepted)
	still := map[string]bool{}
	for _, f := range in.NewerFindings {
		still[f.ID] = still[f.ID] || f.Past == "" || f.Exploited
	}
	years := 0
	if in.Created.Year() >= 2013 { // Docker's first year; some images carry no real date
		years = int(in.Now.Sub(in.Created).Hours() / 24 / 365)
	}
	// there is another image to move to, or one can be made, but what it fixes was not looked at
	other := in.Newer == "local" || in.Newer == "available" && !in.Fetching || in.Newer == "none" && years > 0
	v.Groups, v.Of = map[string]int{}, map[string]string{}
	var all, gone Tally // gone: what updating, replacing or rebuilding removes
	for id, sev := range model.Distinct(open) {
		counts := Counts(sev, exploited[id], in.Lowest)
		if !sure[id] {
			if counts {
				v.Of[id] = Doubt
				v.Groups[Doubt]++
			}
			continue
		}
		all.add(sev)
		if !counts {
			continue
		}
		v.Total++
		if exploited[id] {
			v.Exploited++
		} else if likely[id] {
			v.Likely++
		}
		g := None
		switch {
		case in.Newer == "scanned" && !still[id]:
			g = Now
			v.Fixes++
		case other && fixed[id]:
			g = Now
		case exploited[id] || likely[id]:
			g = Risk
		case in.Exposed && sev == "critical":
			g = Watch
		case fixed[id]:
			g = Later
		}
		v.Of[id] = g
		v.Groups[g]++
		if g == Now {
			gone.add(sev)
		}
		if g == Now || g == Risk || g == Watch {
			v.Act.add(sev)
		}
	}
	v.Critical, v.High, v.Medium, v.Unrated, v.Low, v.Doubt = all.Critical, all.High, all.Medium, all.Unrated, all.Low, v.Groups[Doubt]
	if v.Total == 0 {
		v.Level = "fine"
		return v
	}
	v.Action = "Wait"
	switch {
	case in.Newer == "local":
		v.Action, v.Reason = "Rebuild", "Built on this server"
	case in.Newer == "scanned" && v.Fixes == 0:
		v.Reason = "The newer image fixes none of these"
	case in.Newer == "scanned" && v.Fixes == v.Total:
		v.Action, v.Reason = "Update", fmt.Sprintf("Fixes all %d", v.Total)
	case in.Newer == "scanned":
		v.Action, v.Reason = "Update", fmt.Sprintf("Fixes %d of %d", v.Fixes, v.Total)
	case in.Newer == "available" && in.Fetching:
		v.Reason = "New image is next in line"
	case in.Newer == "available":
		v.Action, v.Reason = "Update", "A newer image exists"
	case in.Newer == "unknown":
		v.Reason = "Could not check for a newer image"
	case in.Newer == "":
		v.Reason = "Not checked for a newer image yet"
	case years == 1:
		v.Action, v.Reason = "Replace", "The image is over a year old"
	case years > 1:
		v.Action, v.Reason = "Replace", fmt.Sprintf("The image is %d years old", years)
	default:
		v.Reason = "No newer image yet"
	}
	if v.Action == "Wait" && !in.Fetching {
		if v.Groups[Risk] > 0 {
			v.Action = "Protect"
		} else if v.Groups[Watch] > 0 {
			v.Action = "Keep an eye on it"
		}
	}
	// urgent is what is worth doing something about today
	v.Level = "can wait"
	if v.Exploited+v.Likely > 0 || gone.Critical > 0 || in.Newer == "scanned" && gone.High > 0 {
		v.Level = "urgent"
	}
	return v
}

var levels = map[string]int{"urgent": 0, "unknown": 1, "can wait": 2, "fine": 3}

// Less puts the container to deal with first in front.
func Less(a, b Row) bool {
	x, y := a.Verdict, b.Verdict
	switch {
	case levels[x.Level] != levels[y.Level]:
		return levels[x.Level] < levels[y.Level]
	case x.Exploited != y.Exploited:
		return x.Exploited > y.Exploited
	case x.Likely != y.Likely:
		return x.Likely > y.Likely
	case a.Exposed != b.Exposed && x.Level != "fine":
		return a.Exposed
	case x.Act.Critical != y.Act.Critical:
		return x.Act.Critical > y.Act.Critical
	case x.Act.High != y.Act.High:
		return x.Act.High > y.Act.High
	case x.Act.Total != y.Act.Total:
		return x.Act.Total > y.Act.Total
	case x.Critical != y.Critical:
		return x.Critical > y.Critical
	case x.High != y.High:
		return x.High > y.High
	}
	return strings.ToLower(a.Name) < strings.ToLower(b.Name)
}
