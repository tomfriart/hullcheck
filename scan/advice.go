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
	Action    string `json:"action,omitempty"` // Update, Wait, Replace or Rebuild
	Reason    string `json:"reason,omitempty"`
	Exploited int    `json:"exploited"`
	Critical  int    `json:"critical"`
	High      int    `json:"high"`
	Medium    int    `json:"medium"`
	Unrated   int    `json:"unrated"`
	Low       int    `json:"low"`
	Fixes     int    `json:"fixes"`    // of Total, how many the newer image does not have
	Total     int    `json:"total"`    // at or above the lowest severity
	Accepted  int    `json:"accepted"` // hidden because they were accepted
}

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
	exploited, accepted := map[string]bool{}, map[string]bool{}
	var open []model.Finding
	for _, f := range in.Findings {
		if in.Accepted[f.ID] {
			accepted[f.ID] = true
			continue
		}
		open = append(open, f)
		if f.Exploited {
			exploited[f.ID] = true
		}
	}
	v.Accepted, v.Exploited = len(accepted), len(exploited)
	still := model.Distinct(in.NewerFindings)
	criticalFixed := false
	for id, sev := range model.Distinct(open) {
		switch sev {
		case "critical":
			v.Critical++
		case "high":
			v.High++
		case "medium":
			v.Medium++
		case "low":
			v.Low++
		default:
			v.Unrated++
		}
		if !Counts(sev, exploited[id], in.Lowest) {
			continue
		}
		v.Total++
		if _, ok := still[id]; !ok && in.Newer == "scanned" {
			v.Fixes++
			criticalFixed = criticalFixed || sev == "critical"
		}
	}
	if v.Total == 0 {
		v.Level = "fine"
		return v
	}
	years := 0
	if in.Created.Year() >= 2013 { // Docker's first year; some images carry no real date
		years = int(in.Now.Sub(in.Created).Hours() / 24 / 365)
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
	v.Level = "can wait"
	if v.Exploited > 0 || v.Critical > 0 && (in.Exposed || criticalFixed || v.Action == "Replace" || v.Action == "Rebuild") {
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
	case a.Exposed != b.Exposed && x.Level != "fine":
		return a.Exposed
	case x.Critical != y.Critical:
		return x.Critical > y.Critical
	case x.High != y.High:
		return x.High > y.High
	}
	return strings.ToLower(a.Name) < strings.ToLower(b.Name)
}
