package scan

import (
	"slices"
	"sort"
	"time"

	"hullcheck/model"
	"hullcheck/store"
)

// Row is one container on the overview.
type Row struct {
	Name      string         `json:"name"`
	Ref       string         `json:"ref"`
	ImageID   string         `json:"imageId"`
	State     string         `json:"state"`
	Exposed   bool           `json:"exposed"`
	ChangedAt time.Time      `json:"changedAt"`
	Created   time.Time      `json:"created"`
	Verdict   Verdict        `json:"verdict"`
	Scan      model.Scan     `json:"scan"`
	Run       *model.TestRun `json:"run,omitempty"`
	Newer     model.Newer    `json:"newer"`
	Seen      bool           `json:"seen"`              // the copy ran as long as it may, and what it used is known
	Smaller   *Edition       `json:"smaller,omitempty"` // only when it is clearly better

	Findings []model.Finding `json:"-"`
}

// newerID is the name under which a newer image's scan is kept.
func newerID(digest string) string { return "newer:" + digest }

// Rows builds the overview from what is stored, the container to deal with
// first in front.
func Rows(s *store.Store, now time.Time) ([]Row, error) {
	set, err := s.Settings()
	if err != nil {
		return nil, err
	}
	cs, err := s.Containers()
	if err != nil {
		return nil, err
	}
	rows := []Row{}
	for _, c := range cs {
		if !set.Stopped && c.State != "running" {
			continue
		}
		r := Row{Name: c.Name, Ref: c.Ref, ImageID: c.ImageID, State: c.State, ChangedAt: c.ChangedAt, Exposed: slices.Contains(set.Exposed, c.Name)}
		img, _, err := s.Image(c.ImageID)
		if err != nil {
			return nil, err
		}
		r.Created = img.Created
		if r.Scan, _, err = s.Scan(c.ImageID); err != nil {
			return nil, err
		}
		if r.Findings, err = s.Findings(c.ImageID); err != nil {
			return nil, err
		}
		if run, ok, err := s.TestRun(c.ImageID); err != nil {
			return nil, err
		} else if ok {
			r.Seen = (run.Outcome == "ran" || run.Outcome == "wrote_too_much") && len(run.Loaded) > 0
			run.Loaded = nil
			r.Run = &run
		}
		if r.Newer, _, err = s.Newer(c.ImageID); err != nil {
			return nil, err
		}
		in := Input{State: r.Scan.State, NeverDone: r.Scan.At.IsZero(), Findings: r.Findings, Lowest: set.Lowest, Exposed: r.Exposed,
			Created: img.Created, Now: now, Newer: r.Newer.State, Fetching: r.Newer.State == "available" && set.NewerImages && r.Newer.Error == ""}
		if in.Accepted, err = s.Accepted(c.Name, now); err != nil {
			return nil, err
		}
		if in.Newer == "scanned" {
			if in.NewerFindings, err = s.Findings(newerID(r.Newer.Digest)); err != nil {
				return nil, err
			}
		}
		r.Verdict = Judge(in)
		if set.Smaller && r.Verdict.Level != "unknown" {
			if r.Smaller, err = edition(s, c.ImageID, r.Verdict, in.Accepted, set.Lowest); err != nil {
				return nil, err
			}
		}
		rows = append(rows, r)
	}
	sort.SliceStable(rows, func(i, j int) bool { return Less(rows[i], rows[j]) })
	return rows, nil
}
