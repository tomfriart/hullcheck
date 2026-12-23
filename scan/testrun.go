// Package scan decides what is checked when, and what the results mean.
package scan

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"hullcheck/dock"
	"hullcheck/model"
	"hullcheck/worker"
)

// ErrNoRoom means a disk is too full to go on; the step waits for room.
var ErrNoRoom = errors.New("not enough free space")

// Copies is what a test run needs from Docker.
type Copies interface {
	Start(ctx context.Context, s dock.Spec, stdin io.Reader, line func([]byte)) (id string, done <-chan struct{}, err error)
	Run(ctx context.Context, s dock.Spec, stdin io.Reader, line func([]byte)) (dock.Result, error)
	Wait(ctx context.Context, id string) (int, error)
	Remove(ctx context.Context, id string) error
}

// Tester runs sealed copies of images.
type Tester struct {
	Docker Copies
	Image  func() string // hullcheck's own image, for the probe
	Free   func() uint64 // room left in Docker's storage

	second, every time.Duration // shorter in tests

	alone   sync.RWMutex // held for writing by a copy that must run alone
	alive   atomic.Int64
	started atomic.Int64
}

// NewTester returns a Tester with real time.
func NewTester(d Copies, image func() string, free func() uint64) *Tester {
	return &Tester{Docker: d, Image: image, Free: free, second: time.Second, every: 2 * time.Second}
}

// Run starts a copy of img without network, folders, passwords or settings,
// watches it, and removes it.
func (t *Tester) Run(ctx context.Context, img model.Image, set model.Settings) (model.TestRun, error) {
	t.alone.RLock()
	r, company, err := t.once(ctx, img, set)
	t.alone.RUnlock()
	if err != nil || r.Outcome != "wrote_too_much" || !company {
		return r, err
	}
	// another copy ran at the same time and may be the one that wrote
	t.alone.Lock()
	defer t.alone.Unlock()
	r, _, err = t.once(ctx, img, set)
	return r, err
}

func (t *Tester) once(ctx context.Context, img model.Image, set model.Settings) (r model.TestRun, company bool, err error) {
	limit, keep := uint64(set.TestMaxMB)*1e6, uint64(set.KeepFreeGB)*1e9
	before := t.Free()
	if before < keep+limit {
		return r, false, ErrNoRoom
	}
	n := t.started.Add(1)
	busy := t.alive.Add(1) > 1
	defer t.alive.Add(-1)
	defer func() { company = busy || t.started.Load() != n }()

	r = model.TestRun{ImageID: img.ID}
	var mu sync.Mutex
	begin := time.Now()
	var said lastWords
	id, printed, err := t.Docker.Start(ctx, dock.Spec{Kind: "testcopy", Image: img.ID, Memory: 2 << 30, CPUs: 2, Pids: 512, ErrLines: true}, nil, func(b []byte) {
		if l := plain(string(b)); l != "" {
			mu.Lock()
			said.add(l)
			mu.Unlock()
		}
	})
	if err != nil {
		return r, false, err
	}
	cctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var probe sync.WaitGroup
	probe.Add(1)
	go func() {
		defer probe.Done()
		t.Docker.Run(cctx, dock.Spec{Kind: "worker", Image: t.Image(), Cmd: []string{"worker", "probe"}, Join: id, Locked: true,
			Caps: []string{"SYS_PTRACE", "DAC_READ_SEARCH"}, Memory: 256 << 20}, nil, func(b []byte) {
			var s worker.Seen
			if json.Unmarshal(b, &s) != nil {
				return
			}
			mu.Lock()
			defer mu.Unlock()
			if s.User != "" {
				r.User = s.User
			}
			r.Ports, r.Loaded = union(r.Ports, s.Ports), union(r.Loaded, s.Loaded)
		})
	}()
	ended := make(chan int, 1)
	go func() {
		if code, err := t.Docker.Wait(cctx, id); err == nil {
			ended <- code
		}
	}()

	over := time.NewTimer(time.Duration(set.TestSeconds) * t.second)
	defer over.Stop()
	look := time.NewTicker(t.every)
	defer look.Stop()
	outcome, code := "", 0
	for outcome == "" && err == nil {
		select {
		case <-ctx.Done():
			err = ctx.Err()
		case code = <-ended:
			outcome = "stopped_early"
			select { // its last words may still be on the way
			case <-printed:
			case <-time.After(5 * t.second):
			}
		case <-over.C:
			outcome = "ran"
		case <-look.C:
			switch free := t.Free(); {
			case free < keep:
				err = ErrNoRoom
			case free+limit < before:
				outcome = "wrote_too_much"
			}
		}
	}
	// the copy goes, also when the work was cancelled
	rctx, rcancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer rcancel()
	if e := t.Docker.Remove(rctx, id); err == nil {
		err = e
	}
	cancel()
	probe.Wait()
	mu.Lock()
	defer mu.Unlock()
	r.Outcome, r.ExitCode, r.At = outcome, code, time.Now().UTC()
	if outcome == "stopped_early" {
		r.LastLine = said.String()
	}
	r.Seconds = min(int(time.Since(begin)/t.second), set.TestSeconds)
	return r, false, err
}

func union[T int | string](a, b []T) []T {
	for _, x := range b {
		if !slices.Contains(a, x) {
			a = append(a, x)
		}
	}
	slices.Sort(a)
	return a
}

// words of a line that says why a program gave up
var explains = regexp.MustCompile(`(?i)\b(error|fatal|must|required?|need|missing|cannot|denied|not (set|specified|found))\b`)

var escapes = regexp.MustCompile(`\x1b\[[0-9;?]*[A-Za-z]`)

// plain is a printed line without colours and control characters.
// lastWords is what a copy said that explains best why it stopped.
type lastWords struct {
	why, last string
	open      bool // the next line may still belong to why
}

func (w *lastWords) add(l string) {
	l = strings.TrimSpace(l)
	w.last = l
	first, _ := utf8.DecodeRuneInString(l)
	switch {
	case explains.MatchString(l):
		w.why, w.open = l, true
		return
	case w.open && (strings.HasSuffix(w.why, ":") || len(w.why) >= 40 && unicode.IsLower(first) && !strings.ContainsAny(w.why[len(w.why)-1:], ".!?")):
		w.why = plain(w.why + " " + l)
	}
	w.open = false
}

func (w *lastWords) String() string {
	if w.why == "" {
		return w.last
	}
	return w.why
}

func plain(s string) string {
	s = strings.TrimSpace(strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f {
			return -1
		}
		return r
	}, escapes.ReplaceAllString(s, "")))
	if r := []rune(s); len(r) > 200 {
		s = string(r[:200]) + "…"
	}
	return s
}
