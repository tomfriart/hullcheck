package scan

import (
	"context"
	"time"
)

// Daily starts the daily check: a new vulnerability list, and with it a new
// look at every saved package list. No image is opened for that.
func (s *Scanner) Daily() {
	s.s.Set("daily", s.now().Format(time.DateOnly))
	s.add(Job{Kind: "update", Why: "daily check", prio: prioDaily, daily: true})
}

// updateList fetches the vulnerability list; for the daily check it then
// queues the rest of that.
func (s *Scanner) updateList(ctx context.Context, j *Job) error {
	s.step(j, "updating", time.Time{})
	before, err := s.s.Get("listBuilt")
	if err != nil {
		return err
	}
	if err := s.room(ctx, "update", 0); err != nil {
		return err
	}
	s.list.Lock()
	built, err := s.w.Update(ctx)
	s.list.Unlock()
	after := before
	if err == nil {
		after = built.UTC().Format(time.RFC3339)
		s.s.Set("listBuilt", after)
		s.s.Set("listError", "")
	}
	s.mu.Lock()
	daily := j.daily
	j.closed = true
	s.mu.Unlock()
	if daily && ctx.Err() == nil {
		if e := s.queueDaily(after != before); err == nil {
			err = e
		}
	}
	return err
}

func (s *Scanner) queueDaily(newList bool) error {
	ids, names, err := s.images()
	if err != nil {
		return err
	}
	set, err := s.s.Settings()
	if err != nil {
		return err
	}
	for _, id := range ids {
		sc, _, err := s.s.Scan(id)
		if err != nil {
			return err
		}
		switch {
		case sc.State != "done": // not read yet, or that went wrong: try again
			s.scan(id, names[id], "daily check", prioDaily)
		case newList:
			s.add(Job{Kind: "match", ImageID: id, Names: names[id], Why: "daily check", prio: prioDaily})
		}
		s.add(Job{Kind: "newer", ImageID: id, Names: names[id], Why: "look for a newer image", prio: prioNewer})
		if set.Smaller {
			s.add(Job{Kind: "smaller", ImageID: id, Names: names[id], Why: "look for a smaller edition", prio: prioSmaller})
		}
	}
	s.add(Job{Kind: "clean", Why: "daily check", prio: prioClean})
	return nil
}

// clean removes package lists and history nobody needs any more.
func (s *Scanner) clean(ctx context.Context) error {
	set, err := s.s.Settings()
	if err != nil {
		return err
	}
	if err := s.s.Prune(s.now().AddDate(0, 0, -set.HistoryDays)); err != nil {
		return err
	}
	ids, _, err := s.images()
	if err != nil {
		return err
	}
	keep := []string{}
	for _, id := range ids {
		keep = append(keep, id)
		if n, ok, _ := s.s.Newer(id); ok && n.Digest != "" {
			keep = append(keep, newerID(n.Digest))
		}
		if n, ok, _ := s.s.Smaller(id); ok && n.Digest != "" {
			keep = append(keep, smallerID(n.Digest))
		}
	}
	return s.w.Clean(ctx, keep)
}
