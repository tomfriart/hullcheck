package worker

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

// Marker is the file that says a folder belongs to hullcheck.
const Marker = ".hullcheck-work"

// Free is how many bytes are left on the disk of path, 0 when unknown.
func Free(path string) uint64 {
	f, _ := Usage(path)
	return f
}

// Usage is the free and total size of the disk path is on, 0 when unknown.
func Usage(path string) (free, total uint64) {
	var s syscall.Statfs_t
	if syscall.Statfs(path, &s) != nil {
		return 0, 0
	}
	return s.Bavail * uint64(s.Bsize), s.Blocks * uint64(s.Bsize)
}

// Guard calls stop once when free drops below keep. The returned function
// tells whether that happened.
func Guard(ctx context.Context, free func() uint64, keep uint64, every time.Duration, stop func()) func() bool {
	var low atomic.Bool
	go func() {
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if free() < keep {
					low.Store(true)
					stop()
					return
				}
			}
		}
	}()
	return low.Load
}

// Init makes dir a work folder. It takes only an empty folder or its own.
func Init(dir string) error {
	var s syscall.Statfs_t
	if err := syscall.Statfs(dir, &s); err != nil {
		return err
	}
	es, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(dir, Marker)); err != nil && len(es) > 0 {
		return errors.New("This folder already has other files in it. Choose an empty one.")
	}
	if err := os.WriteFile(filepath.Join(dir, Marker), []byte("This folder belongs to hullcheck. It deletes only db, sboms and tmp in here.\n"), 0o644); err != nil {
		return err
	}
	for _, d := range []string{"db", "sboms", "tmp"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o755); err != nil {
			return err
		}
	}
	return nil
}

var validID = regexp.MustCompile(`^[a-z0-9]+(:[a-z0-9]+)*$`)

// ListPath is where the package list of an image is kept.
func ListPath(dir, id string) (string, error) {
	if !validID.MatchString(id) {
		return "", errors.New("not an image id: " + id)
	}
	return filepath.Join(dir, "sboms", strings.ReplaceAll(id, ":", "-")+".json.gz"), nil
}

// Clean removes temporary files and the package lists of images not in keep;
// with all, everything hullcheck made in the folder.
func Clean(dir string, keep []string, all bool) error {
	if _, err := os.Stat(filepath.Join(dir, Marker)); err != nil {
		return errors.New("this is not a hullcheck work folder, nothing was removed")
	}
	if all {
		var errs []error
		for _, d := range []string{"db", "sboms", "tmp", Marker} {
			errs = append(errs, os.RemoveAll(filepath.Join(dir, d)))
		}
		return errors.Join(errs...)
	}
	names := map[string]bool{}
	for _, id := range keep {
		if p, err := ListPath(dir, id); err == nil {
			names[p] = true
		}
	}
	var errs []error
	tidyDB(filepath.Join(dir, "db"))
	for _, d := range []string{"tmp", "sboms"} {
		es, err := os.ReadDir(filepath.Join(dir, d))
		errs = append(errs, err)
		for _, e := range es {
			if p := filepath.Join(dir, d, e.Name()); !names[p] {
				errs = append(errs, os.RemoveAll(p)) // removes a link, never what it points at
			}
		}
	}
	return errors.Join(errs...)
}
