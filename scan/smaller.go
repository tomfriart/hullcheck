package scan

import (
	"context"
	"errors"
	"log"
	"regexp"
	"slices"
	"strings"
	"time"

	"hullcheck/model"
	"hullcheck/store"
)

// Edition is a smaller edition of an image, to use instead.
type Edition struct {
	Ref   string `json:"ref"`
	Total int    `json:"total"` // what is found in it
	Left  int    `json:"left"`  // what is found in the image in use, after updating
}

// smallerID is the name under which the scan of a smaller edition is kept.
func smallerID(digest string) string { return "smaller:" + digest }

const (
	askSmaller = 7*24*time.Hour - 12*time.Hour // a week, whatever time the daily check starts at
	worthIt    = 10                            // with fewer findings than this there is little to gain
)

var small = regexp.MustCompile(`(?i)alpine|slim|wolfi|distroless|chainguard|busybox|scratch`)

// editions are the names a smaller edition of an image usually has.
func editions(ref, os string) []string {
	if ref == "" || strings.Contains(ref, "@") || small.MatchString(ref) || small.MatchString(os) {
		return nil
	}
	repo, tag := ref, ""
	if i := strings.LastIndex(ref, ":"); i > strings.LastIndex(ref, "/") {
		repo, tag = ref[:i], ref[i+1:]
	}
	if tag == "" || tag == "latest" {
		return []string{repo + ":alpine", repo + ":slim"}
	}
	return []string{repo + ":" + tag + "-alpine", repo + ":" + tag + "-slim"}
}

// better tells whether changing to an edition with this many findings is
// worth the work.
func better(total, left int) bool { return left >= worthIt && 2*total <= left }

// edition compares a smaller edition with what an update would leave. It is
// nil when there is none that is clearly better.
func edition(st *store.Store, imageID string, now Verdict, accepted map[string]bool, lowest string) (*Edition, error) {
	n, _, err := st.Smaller(imageID)
	if err != nil || n.Ref == "" {
		return nil, err
	}
	total, err := countIn(st, smallerID(n.Digest), accepted, lowest)
	if left := now.Total - now.Fixes; err == nil && better(total, left) {
		return &Edition{Ref: n.Ref, Total: total, Left: left}, nil
	}
	return nil, err
}

// countIn is how many findings of a scan count.
func countIn(st *store.Store, id string, accepted map[string]bool, lowest string) (int, error) {
	fs, err := st.Findings(id)
	return Judge(Input{State: "done", Findings: fs, Accepted: accepted, Lowest: lowest}).Total, err
}

// smaller looks once a week whether the image has a smaller edition with far
// fewer findings. In between, only the comparison is made again.
func (s *Scanner) smaller(ctx context.Context, j *Job) error {
	set, err := s.s.Settings()
	if err != nil || !set.Smaller {
		return err
	}
	img, _, err := s.s.Image(j.ImageID)
	if err != nil {
		return err
	}
	sc, _, err := s.s.Scan(j.ImageID)
	if err != nil || sc.State != "done" { // tomorrow, when it can be compared
		return err
	}
	last, _, err := s.s.Smaller(j.ImageID)
	if err != nil {
		return err
	}
	if s.now().Sub(last.At) < askSmaller {
		if last.Ref == "" {
			return nil
		}
		s.step(j, "matching", time.Time{})
		old, _, err := s.s.Scan(smallerID(last.Digest))
		if err != nil {
			return err
		}
		if _, err = s.match(ctx, old, nil); !errors.Is(err, ErrNoList) {
			return err
		} // the package list is gone: look again
	}
	n := model.Smaller{ImageID: j.ImageID, At: s.now()}
	names := editions(s.refOf(j.ImageID), sc.OS)
	left, err := s.left(j.ImageID, set)
	if err != nil {
		return err
	}
	if len(img.RepoDigests) == 0 || len(names) == 0 || left < worthIt {
		return s.s.SaveSmaller(n)
	}
	for _, ref := range names {
		s.step(j, "asking", time.Time{})
		digest, err := s.ask(ctx, ref)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil && busy(err) {
			return nil // what is known stays, and tomorrow it is asked again
		}
		if err != nil || slices.ContainsFunc(img.RepoDigests, func(d string) bool { return strings.HasSuffix(d, "@"+digest) }) {
			continue
		}
		total, err := s.scanSmaller(ctx, j, img, sc, ref, digest, set)
		if errors.Is(err, ErrNoRoom) || ctx.Err() != nil {
			return err
		}
		if err != nil {
			log.Printf("%s could not be compared: %s", ref, err)
			continue
		}
		if better(total, left) {
			n.Ref, n.Digest = ref, digest
			break
		}
	}
	return s.s.SaveSmaller(n)
}

var errOld = errors.New("it is an old image")

// scanSmaller unpacks a smaller edition in the work folder, and returns how
// many findings it has.
func (s *Scanner) scanSmaller(ctx context.Context, j *Job, img model.Image, now model.Scan, ref, digest string, set model.Settings) (int, error) {
	if err := s.room(ctx, "fetch", img.Size); err != nil {
		return 0, err
	}
	s.step(j, "fetching", time.Time{})
	id := smallerID(digest)
	info, err := s.w.Fetch(ctx, id, pinned(ref, digest))
	if err != nil {
		return 0, err
	}
	if lostSystem(now.Types, info.Types) {
		return 0, ErrIncomplete
	}
	// a name that is no longer refreshed looks clean only because nobody looks at it
	made, known := info.Created, info.Created.Year() >= 2013
	if known && (made.Before(s.now().AddDate(-1, 0, 0)) || made.Before(img.Created.AddDate(0, -2, 0))) {
		return 0, errOld
	}
	s.step(j, "matching", time.Time{})
	if _, err := s.match(ctx, model.Scan{ImageID: id, State: "done", OS: info.OS, Packages: info.Packages, Types: info.Types}, nil); err != nil {
		return 0, err
	}
	return countIn(s.s, id, nil, set.Lowest)
}

// left is how many findings an image keeps after updating.
func (s *Scanner) left(imageID string, set model.Settings) (int, error) {
	in := Input{State: "done", Lowest: set.Lowest}
	var err error
	if in.Findings, err = s.s.Findings(imageID); err != nil {
		return 0, err
	}
	n, _, err := s.s.Newer(imageID)
	if err != nil {
		return 0, err
	}
	if in.Newer = n.State; n.State == "scanned" {
		if in.NewerFindings, err = s.s.Findings(newerID(n.Digest)); err != nil {
			return 0, err
		}
	}
	v := Judge(in)
	return v.Total - v.Fixes, nil
}
