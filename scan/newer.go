package scan

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"hullcheck/model"
)

// newer looks for a newer image under the same name and, when the image in
// use has something to fix, scans it. It is unpacked in the work folder,
// never in Docker, and deleted right after.
func (s *Scanner) newer(ctx context.Context, j *Job) error {
	s.step(j, "asking", time.Time{})
	img, _, err := s.s.Image(j.ImageID)
	if err != nil {
		return err
	}
	ref := s.refOf(j.ImageID)
	n := model.Newer{ImageID: j.ImageID, At: s.now()}
	switch {
	case len(img.RepoDigests) == 0:
		n.State = "local"
		return s.s.SaveNewer(n)
	case strings.Contains(ref, "@sha256:"): // fixed to one image on purpose
		n.State = "none"
		return s.s.SaveNewer(n)
	case ref == "":
		n.State, n.Error = "unknown", "The name this container was started with is not known."
		return s.s.SaveNewer(n)
	}
	last, _, err := s.s.Newer(j.ImageID)
	if err != nil {
		return err
	}
	digest, err := s.ask(ctx, ref)
	if err != nil {
		if ctx.Err() != nil {
			return err
		}
		n.State, n.Error = "unknown", err.Error()
		if last.Digest != "" { // still true, whatever the registry says today
			n = last
		}
		return s.s.SaveNewer(n)
	}
	if slices.ContainsFunc(img.RepoDigests, func(d string) bool { return strings.HasSuffix(d, "@"+digest) }) {
		n.State = "none"
		return s.s.SaveNewer(n)
	}
	n.State, n.Digest = "available", digest
	known := last.Digest == digest
	if known {
		n.State = last.State
	} else {
		s.event("newer", strings.Join(j.Names, ", "), "A newer image exists")
	}
	if err := s.s.SaveNewer(n); err != nil {
		return err
	}
	if err := s.scanNewer(ctx, j, img, ref, digest, known && last.State == "scanned"); err != nil {
		if errors.Is(err, errNothingToFix) {
			return nil
		}
		if errors.Is(err, ErrNoRoom) || ctx.Err() != nil {
			return err
		}
		n.State, n.Error = "available", "The newer image could not be scanned: "+err.Error()
		return s.s.SaveNewer(n)
	}
	n.State = "scanned"
	return s.s.SaveNewer(n)
}

var errNothingToFix = errors.New("nothing to fix")

func (s *Scanner) scanNewer(ctx context.Context, j *Job, img model.Image, ref, digest string, haveList bool) error {
	set, err := s.s.Settings()
	if err != nil {
		return err
	}
	now, _, err := s.s.Scan(j.ImageID)
	if err != nil {
		return err
	}
	fs, err := s.s.Findings(j.ImageID)
	if err != nil {
		return err
	}
	if !set.NewerImages || !slices.ContainsFunc(fs, func(f model.Finding) bool {
		return Counts(f.Severity, f.Exploited, set.Lowest) && (f.Past == "" || f.Exploited)
	}) {
		return errNothingToFix
	}
	id := newerID(digest)
	sc := model.Scan{ImageID: id, State: "done"}
	if haveList {
		s.step(j, "matching", time.Time{})
		if sc, _, err = s.s.Scan(id); err != nil {
			return err
		}
		sc.State = "done"
		if _, err := s.match(ctx, sc, nil); err == nil || ctx.Err() != nil {
			return err
		} // the package list is gone: fetch the image again
	}
	if err := s.room(ctx, "fetch", img.Size); err != nil {
		return err
	}
	s.step(j, "fetching", time.Time{})
	info, err := s.w.Fetch(ctx, id, pinned(ref, digest))
	if err != nil {
		return err
	}
	if lostSystem(now.Types, info.Types) {
		return ErrIncomplete
	}
	s.step(j, "matching", time.Time{})
	sc.Packages, sc.Types, sc.OS = info.Packages, info.Types, info.OS
	_, err = s.match(ctx, sc, nil)
	return err
}

// lostSystem tells whether the image in use has a package system and the
// newer one has none at all: then the scanner missed something.
func lostSystem(now, newer map[string]int) bool {
	has := func(m map[string]int) bool { return m["deb"]+m["apk"]+m["rpm"]+m["alpm"] > 0 }
	return has(now) && !has(newer)
}

// ask asks the registry, and again when it is too busy.
func (s *Scanner) ask(ctx context.Context, ref string) (string, error) {
	s.registry.Lock()
	defer s.registry.Unlock()
	for _, wait := range []time.Duration{2 * time.Second, 8 * time.Second, 30 * time.Second, 0} {
		d, err := s.d.RemoteDigest(ctx, ref)
		if err == nil || wait == 0 || !busy(err) || ctx.Err() != nil {
			return d, err
		}
		s.sleep(ctx, wait)
	}
	return "", ctx.Err()
}

// busy tells whether asking again may help.
func busy(err error) bool {
	e := strings.ToLower(err.Error())
	return slices.ContainsFunc([]string{"toomanyrequests", "too many requests", "timeout", "deadline exceeded", "connection reset", "eof", "503", "502", "504"},
		func(w string) bool { return strings.Contains(e, w) })
}

// pinned is ref for exactly one image: the tag gives way to the digest.
func pinned(ref, digest string) string {
	if i := strings.LastIndex(ref, ":"); i > strings.LastIndex(ref, "/") {
		ref = ref[:i]
	}
	return ref + "@" + digest
}

// refOf is the name a container was started with.
func (s *Scanner) refOf(imageID string) string {
	cs, _ := s.s.Containers()
	for _, c := range cs {
		if c.ImageID == imageID && c.Ref != "" {
			return c.Ref
		}
	}
	return ""
}

func pause(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}
