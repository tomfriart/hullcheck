package scan

import (
	"context"
	"fmt"
	"log"
	"slices"
	"time"

	"hullcheck/model"
)

// watch compares Docker's containers with the known ones: soon after Docker
// reports a change, and every minute in case a report was missed.
func (s *Scanner) watch(ctx context.Context) {
	ev := s.d.Events(ctx)
	every := time.NewTicker(s.compare)
	defer every.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ev:
			// an update removes, creates and starts: wait until that is over
			select {
			case <-ctx.Done():
				return
			case <-time.After(s.settle):
			}
			select {
			case <-ev:
			default:
			}
		case <-every.C:
		}
		s.look(ctx)
	}
}

// settled is how long a container with a new name must exist before it counts.
// Tools start containers that are gone again within a minute.
const settled = 2 * time.Minute

// look does one comparison.
func (s *Scanner) look(ctx context.Context) {
	s.seeing.Lock()
	defer s.seeing.Unlock()
	tidy := false
	if !s.swept { // what an earlier run left behind
		if n, err := s.d.Sweep(ctx); err == nil {
			s.swept, tidy = true, true
			if n > 0 {
				log.Printf("removed %d containers left over from an earlier run", n)
			}
		}
	}
	cs, err := s.d.Containers(ctx)
	if ctx.Err() != nil {
		return
	}
	s.mu.Lock()
	was := s.dockerErr
	s.dockerErr = ""
	if err != nil {
		s.dockerErr = err.Error()
	}
	now := s.dockerErr
	s.mu.Unlock()
	if was != now {
		if now != "" {
			log.Print(now)
		}
		s.changed()
	}
	if err != nil {
		return
	}
	known, err := s.s.Known()
	if err != nil {
		log.Print("containers: ", err)
		return
	}
	cs = slices.DeleteFunc(cs, func(c model.Container) bool { return !known[c.Name] && s.now().Sub(c.Born) < settled })
	changes, err := s.s.SaveContainers(cs, s.now())
	if err != nil {
		log.Print("containers: ", err)
		return
	}
	set, err := s.s.Settings()
	if err != nil {
		return
	}
	ids, names, err := s.images()
	if err != nil {
		return
	}
	if s.tidy(names) {
		defer s.changed()
	}
	if tidy && set.WorkFolder != "" {
		s.add(Job{Kind: "clean", Why: "start", prio: prioTidy})
	}
	for _, c := range changes {
		s.event("new_image", c.Name, "Moved to a new image")
		if !set.ScanNew || names[c.NewImage] == nil {
			continue
		}
		if sc, known, _ := s.s.Scan(c.NewImage); !known {
			s.scan(c.NewImage, names[c.NewImage], "new image", prioNew)
		} else if sc.State == "done" { // an earlier image again: its results may be old
			s.add(Job{Kind: "match", ImageID: c.NewImage, Names: names[c.NewImage], Why: "new image", prio: prioNew})
		}
	}
	for _, id := range ids {
		if _, ok, _ := s.s.Image(id); !ok {
			if img, err := s.d.Image(ctx, id); err == nil {
				s.s.SaveImage(img)
			}
		}
		sc, known, _ := s.s.Scan(id)
		if !known && !set.ScanNew || s.busy(id) {
			continue
		}
		switch sc.State {
		case "", "waiting", "scanning", "noroom": // never scanned, or interrupted
			why := "first scan"
			if !sc.At.IsZero() {
				why = "was interrupted"
			}
			s.scan(id, names[id], why, prioFirst)
		}
	}
	if len(changes) > 0 {
		s.changed()
	}
}

// busy tells whether an image is being scanned or waits for it.
func (s *Scanner) busy(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, q := range [][]*Job{s.queue, s.running} {
		for _, j := range q {
			if j.Kind == "scan" && j.ImageID == id {
				return true
			}
		}
	}
	return s.paused
}

// due tells whether the daily check should start: its time has come today and
// it has not run today.
func due(now time.Time, last, at string) bool {
	var h, m int
	if n, _ := fmt.Sscanf(at, "%d:%d", &h, &m); n != 2 {
		return false
	}
	return last != now.Format(time.DateOnly) && now.Hour()*60+now.Minute() >= h*60+m
}

func (s *Scanner) clock(ctx context.Context) {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			set, err := s.s.Settings()
			last, _ := s.s.Get("daily")
			if err == nil && set.WorkFolder != "" && due(s.now(), last, set.DailyAt) {
				s.Daily()
			}
		}
	}
}

// tidy drops waiting work for images no container uses any more, and tells
// whether the queue is different now.
func (s *Scanner) tidy(names map[string][]string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	n, changed := len(s.queue), false
	s.queue = slices.DeleteFunc(s.queue, func(j *Job) bool { return j.ImageID != "" && names[j.ImageID] == nil })
	for i, j := range s.queue {
		if j.ImageID != "" && !slices.Equal(j.Names, names[j.ImageID]) {
			x := *j // others may still be reading the old one
			x.Names = names[j.ImageID]
			s.queue[i], changed = &x, true
		}
	}
	return changed || len(s.queue) != n
}
