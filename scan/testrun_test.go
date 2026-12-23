package scan

import (
	"context"
	"errors"
	"io"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"hullcheck/dock"
	"hullcheck/model"
)

// copies is a stand-in for Docker that runs one kind of test copy.
type copies struct {
	mu       sync.Mutex
	started  []dock.Spec
	removed  int
	exitIn   time.Duration // 0: runs until it is removed
	code     int
	prints   string   // lines
	seen     []string // what the probe reports, line by line
	gone     map[string]chan struct{}
	onStart  func()
	maxAlive int
	alive    int
}

func (c *copies) Start(ctx context.Context, s dock.Spec, in io.Reader, line func([]byte)) (string, <-chan struct{}, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.gone == nil {
		c.gone = map[string]chan struct{}{}
	}
	id := string(rune('a' + len(c.started)))
	c.started = append(c.started, s)
	ch := make(chan struct{})
	c.gone[id] = ch
	c.alive++
	c.maxAlive = max(c.maxAlive, c.alive)
	for _, l := range strings.Split(c.prints, "\n") {
		line([]byte(l))
	}
	if c.onStart != nil {
		c.onStart()
	}
	done := make(chan struct{})
	close(done)
	return id, done, nil
}

func (c *copies) Wait(ctx context.Context, id string) (int, error) {
	c.mu.Lock()
	gone := c.gone[id]
	c.mu.Unlock()
	var end <-chan time.Time
	if c.exitIn > 0 {
		end = time.After(c.exitIn)
	}
	select {
	case <-end:
		return c.code, nil
	case <-gone:
		return 137, nil
	case <-ctx.Done():
		return 0, ctx.Err()
	}
}

func (c *copies) Remove(ctx context.Context, id string) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.removed++
	c.alive--
	close(c.gone[id])
	return nil
}

func (c *copies) Run(ctx context.Context, s dock.Spec, in io.Reader, line func([]byte)) (dock.Result, error) {
	c.mu.Lock()
	c.started = append(c.started, s)
	c.mu.Unlock()
	for _, l := range c.seen {
		line([]byte(l))
	}
	<-ctx.Done()
	return dock.Result{}, ctx.Err()
}

func tester(c *copies, free func() uint64) *Tester {
	return &Tester{Docker: c, Image: func() string { return "app" }, Free: free, second: time.Millisecond, every: 2 * time.Millisecond}
}

const gb = 1_000_000_000

var full = func() uint64 { return 50 * gb }

func TestRunOutcomes(t *testing.T) {
	img := model.Image{ID: "sha256:a"}
	set := model.Defaults()

	c := &copies{seen: []string{`{"user":"0","ports":[80],"loaded":["/a"]}`, `{"user":"911","ports":[80,443],"loaded":["/b"]}`}, prints: "ready"}
	r, err := tester(c, full).Run(context.Background(), img, set)
	if err != nil || r.Outcome != "ran" || r.Seconds != 60 || r.User != "911" || r.LastLine != "" || !c.started[0].ErrLines || !slices.Equal(r.Ports, []int{80, 443}) || !slices.Equal(r.Loaded, []string{"/a", "/b"}) || c.removed != 1 {
		t.Errorf("full time: %+v %v removed %d", r, err, c.removed)
	}
	s := c.started[0]
	if s.Kind != "testcopy" || s.Image != "sha256:a" || s.Memory != 2<<30 || s.CPUs != 2 || s.Pids != 512 || len(s.Binds) != 0 || s.Network != "" || s.Join != "" {
		t.Errorf("copy: %+v", s)
	}
	if p := c.started[1]; p.Kind != "worker" || p.Join != "a" || !p.Locked || !slices.Equal(p.Caps, []string{"SYS_PTRACE", "DAC_READ_SEARCH"}) {
		t.Errorf("probe: %+v", p)
	}

	c = &copies{exitIn: 5 * time.Millisecond, code: 1, prints: "starting\n\x1b[31m[ERROR]\x1b[0m You need to specify a password\n  - RANDOM_PASSWORD"}
	r, err = tester(c, full).Run(context.Background(), img, set)
	if err != nil || r.Outcome != "stopped_early" || r.ExitCode != 1 || r.LastLine != "[ERROR] You need to specify a password" || c.removed != 1 {
		t.Errorf("stops by itself: %+v %v removed %d", r, err, c.removed)
	}

	left := uint64(50 * gb)
	c = &copies{onStart: func() { left -= 11 * gb / 10 }}
	r, err = tester(c, func() uint64 { return left }).Run(context.Background(), img, set)
	if err != nil || r.Outcome != "wrote_too_much" || r.Seconds > 10 || c.removed != 1 {
		t.Errorf("writes 1.1 GB: %+v %v removed %d", r, err, c.removed)
	}

	c = &copies{}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Millisecond)
	defer cancel()
	if _, err = tester(c, full).Run(ctx, img, set); !errors.Is(err, context.DeadlineExceeded) || c.removed != 1 {
		t.Errorf("cancelled: %v removed %d", err, c.removed)
	}
}

func TestNoRoomForACopy(t *testing.T) {
	c := &copies{}
	// 10.5 GB free, 10 to keep and 1 to write: not enough
	if _, err := tester(c, func() uint64 { return 105 * gb / 10 }).Run(context.Background(), model.Image{ID: "x"}, model.Defaults()); !errors.Is(err, ErrNoRoom) || len(c.started) != 0 {
		t.Errorf("%v, started %d", err, len(c.started))
	}
}

// With two copies at once it is unclear which of them wrote; the verdict needs a run alone.
func TestSuspectRunsAlone(t *testing.T) {
	var mu sync.Mutex
	left, n := uint64(50*gb), 0
	c := &copies{onStart: func() {
		mu.Lock()
		defer mu.Unlock()
		if n++; n == 2 {
			left -= 2 * gb // written once, while both ran
		}
	}}
	tr := tester(c, func() uint64 { mu.Lock(); defer mu.Unlock(); return left })
	var wg sync.WaitGroup
	out := make([]string, 2)
	for i := range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, _ := tr.Run(context.Background(), model.Image{ID: "x"}, model.Defaults())
			out[i] = r.Outcome
		}()
	}
	wg.Wait()
	if out[0] != "ran" || out[1] != "ran" || c.removed != 4 {
		t.Errorf("%v, removed %d", out, c.removed)
	}
}

func TestLastWordsAreWhole(t *testing.T) {
	for _, c := range []struct{ said, want string }{
		{"Error: Database is uninitialized and superuser password is not specified.\n  You must specify POSTGRES_PASSWORD to a non-empty value for the\n  superuser. For example, -e NAME=x\n  more", "You must specify POSTGRES_PASSWORD to a non-empty value for the superuser. For example, -e NAME=x"},
		{"You need to specify one of the following as an environment variable:\n- MYSQL_ROOT_PASSWORD\n- MYSQL_X", "You need to specify one of the following as an environment variable: - MYSQL_ROOT_PASSWORD"},
		{"error: no key\nerror: no lock\nbye", "error: no lock"},
		{"config is missing.\nbye", "config is missing."},
		{"hello\nbye", "bye"},
		{"it must be set", "it must be set"},
	} {
		var l lastWords
		for _, line := range strings.Split(c.said, "\n") {
			l.add(line)
		}
		if got := l.String(); got != c.want {
			t.Errorf("%q\nwant %q", got, c.want)
		}
	}
}
