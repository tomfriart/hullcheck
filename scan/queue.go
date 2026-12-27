package scan

import (
	"context"
	"errors"
	"fmt"
	"log"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"hullcheck/model"
	"hullcheck/store"
	"hullcheck/worker"
)

// Docker is what the scanner asks Docker itself.
type Docker interface {
	Containers(ctx context.Context) ([]model.Container, error)
	Image(ctx context.Context, id string) (model.Image, error)
	Events(ctx context.Context) <-chan struct{}
	RemoteDigest(ctx context.Context, ref string) (string, error)
	Sweep(ctx context.Context) (int, error)
}

// Workers does the work inside short-lived containers.
type Workers interface {
	Read(ctx context.Context, img model.Image) (model.Info, error)
	Fetch(ctx context.Context, id, ref string) (model.Info, error)
	Match(ctx context.Context, id string, loaded []string) ([]model.Finding, error)
	Update(ctx context.Context) (built time.Time, err error)
	Clean(ctx context.Context, keep []string) error
	FreeWork(ctx context.Context) (uint64, error)
	Disks(ctx context.Context) ([]model.Disk, error)
	Init(ctx context.Context, folder string) error
	Drop(ctx context.Context, folder string) error
	Unpacks() bool
}

// Copier runs sealed test copies.
type Copier interface {
	Run(ctx context.Context, img model.Image, set model.Settings) (model.TestRun, error)
}

// Job is one piece of work, waiting or under way.
type Job struct {
	Kind    string    `json:"kind"` // scan, match, newer, smaller, update or clean
	ImageID string    `json:"imageId,omitempty"`
	Names   []string  `json:"names,omitempty"` // the containers it is for
	Why     string    `json:"why"`
	Step    string    `json:"step,omitempty"`
	Since   time.Time `json:"since"`
	Until   time.Time `json:"until"`            // when the test copy will be removed
	NoRoom  string    `json:"noRoom,omitempty"` // why it waits for room

	prio      int
	daily     bool
	closed    bool // too late to make this running update the daily one
	tries     int
	notBefore time.Time
}

// order of work: what just changed goes first
const (
	prioTidy = iota
	prioNew
	prioAsked
	prioFirst
	prioDaily
	prioNewer
	prioSmaller
	prioClean
)

// Live is what is going on right now.
type Live struct {
	Running     []Job     `json:"running"`
	Waiting     []Job     `json:"waiting"`
	NoRoom      string    `json:"noRoom,omitempty"`
	NeedFolder  bool      `json:"needFolder"`
	DockerError string    `json:"dockerError,omitempty"`
	ListBuilt   time.Time `json:"listBuilt"`
	ListError   string    `json:"listError,omitempty"`
}

// Scanner decides what is checked when.
type Scanner struct {
	FreeData, FreeDocker func() uint64
	Changed              func() // called when results or containers changed

	d   Docker
	w   Workers
	t   Copier
	s   *store.Store
	now func() time.Time

	settle, compare, retry time.Duration // shorter in tests
	sleep                  func(context.Context, time.Duration)

	mu        sync.Mutex
	queue     []*Job
	running   []*Job
	paused    bool // the work folder is being changed
	dockerErr string
	swept     bool
	jobs      context.Context
	stopJobs  context.CancelFunc
	root      context.Context
	kick      chan struct{}

	list     sync.RWMutex // held for writing while the vulnerability list is replaced
	registry sync.Mutex   // one question at a time
	seeing   sync.Mutex   // one comparison at a time
	wg       sync.WaitGroup
}

// New returns a scanner; Start sets it to work.
func New(d Docker, w Workers, t Copier, st *store.Store, now func() time.Time) *Scanner {
	return &Scanner{d: d, w: w, t: t, s: st, now: now, settle: 2 * time.Second, compare: time.Minute, retry: 30 * time.Second, sleep: pause,
		kick: make(chan struct{}, 1), FreeData: func() uint64 { return 0 }, FreeDocker: func() uint64 { return 0 }}
}

// Start begins watching and scanning until ctx ends.
func (s *Scanner) Start(ctx context.Context) {
	s.root = ctx
	s.jobs, s.stopJobs = context.WithCancel(ctx)
	if v, _ := s.s.Get("daily"); v == "" { // a new installation: everything is scanned now anyway
		s.s.Set("daily", s.now().Format(time.DateOnly))
	}
	for _, f := range []func(context.Context){s.watch, s.dispatch, s.clock} {
		s.wg.Add(1)
		go func() { defer s.wg.Done(); f(ctx) }()
	}
}

// Wait returns when everything has stopped, after the context of Start ended.
func (s *Scanner) Wait() { s.wg.Wait() }

func (s *Scanner) changed() {
	if s.Changed != nil {
		s.Changed()
	}
}

func (s *Scanner) wake() {
	select {
	case s.kick <- struct{}{}:
	default:
	}
}

func (s *Scanner) event(kind, container, text string) {
	if err := s.s.AddEvent(model.Event{At: s.now(), Kind: kind, Container: container, Text: text}); err != nil {
		log.Print("history: ", err)
	}
}

// State tells what is going on.
func (s *Scanner) State() Live {
	set, _ := s.s.Settings()
	built, _ := s.s.Get("listBuilt")
	l := Live{Running: []Job{}, Waiting: []Job{}, NeedFolder: set.WorkFolder == ""}
	l.ListBuilt, _ = time.Parse(time.RFC3339, built)
	l.ListError, _ = s.s.Get("listError")
	s.mu.Lock()
	defer s.mu.Unlock()
	l.DockerError = s.dockerErr
	for _, j := range s.running {
		l.Running = append(l.Running, *j)
	}
	for _, j := range s.queue {
		l.Waiting = append(l.Waiting, *j)
		if l.NoRoom == "" {
			l.NoRoom = j.NoRoom
		}
	}
	return l
}

// add queues a job, or moves the one already waiting forward.
func (s *Scanner) add(j Job) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.addLocked(j)
	s.wake()
}

func (s *Scanner) addLocked(j Job) {
	same := func(x *Job) bool { return x.Kind == j.Kind && x.ImageID == j.ImageID }
	if i := slices.IndexFunc(s.running, same); i >= 0 && j.Kind != "scan" {
		if x := s.running[i]; !j.daily || !x.closed {
			x.daily = x.daily || j.daily
			return
		}
	}
	if i := slices.IndexFunc(s.queue, same); i >= 0 {
		x := s.queue[i]
		x.daily = x.daily || j.daily
		if j.prio < x.prio || j.Why == asked {
			x.prio, x.Why, x.notBefore = min(j.prio, x.prio), j.Why, time.Time{}
		}
	} else {
		j.Since = s.now()
		s.queue = append(s.queue, &j)
	}
	sort.SliceStable(s.queue, func(a, b int) bool { return s.queue[a].prio < s.queue[b].prio })
}

// scan queues an image for reading, matching and a test copy, and after that
// a first look for a newer image. Both at once, so the queue only gets shorter.
func (s *Scanner) scan(imageID string, names []string, why string, prio int) {
	s.s.SaveState(imageID, "waiting", "")
	s.add(Job{Kind: "scan", ImageID: imageID, Names: names, Why: why, prio: prio})
	if _, known, _ := s.s.Newer(imageID); !known {
		s.add(Job{Kind: "newer", ImageID: imageID, Names: names, Why: "look for a newer image", prio: prioNewer})
	}
	if _, known, _ := s.s.Smaller(imageID); !known && prio == prioAsked { // otherwise with the next daily check
		s.add(Job{Kind: "smaller", ImageID: imageID, Names: names, Why: "look for a smaller edition", prio: prioSmaller})
	}
}

// images returns the images in use, each with its containers.
func (s *Scanner) images() (ids []string, names map[string][]string, err error) {
	set, err := s.s.Settings()
	if err != nil {
		return nil, nil, err
	}
	cs, err := s.s.Containers()
	names = map[string][]string{}
	for _, c := range cs {
		if !set.Stopped && c.State != "running" {
			continue
		}
		if names[c.ImageID] == nil {
			ids = append(ids, c.ImageID)
		}
		names[c.ImageID] = append(names[c.ImageID], c.Name)
	}
	return ids, names, err
}

// ScanAll queues every image, with a fresh vulnerability list first when the
// present one is not from today.
func (s *Scanner) ScanAll() error {
	ids, names, err := s.images()
	if err != nil {
		return err
	}
	if s.now().Sub(s.State().ListBuilt) > 12*time.Hour {
		s.add(Job{Kind: "update", Why: asked, prio: prioNew})
	}
	for _, id := range ids {
		s.scan(id, names[id], asked, prioAsked)
	}
	return nil
}

// asked is the reason of work a person asked for: that never waits for a next try.
const asked = "asked for"

// ErrUnknown means there is no container with that name.
var ErrUnknown = errors.New("There is no container with that name.")

// ScanContainer queues the image of one container.
func (s *Scanner) ScanContainer(name string) error {
	cs, err := s.s.Containers()
	if err != nil {
		return err
	}
	for _, c := range cs {
		if c.Name == name {
			s.scan(c.ImageID, []string{name}, asked, prioAsked)
			return nil
		}
	}
	return ErrUnknown
}

// after is the order of the work on one image: what a newer image fixes is
// only known after the scan of the image itself, and whether a smaller edition
// is better only after that.
var after = map[string]int{"scan": 0, "match": 0, "newer": 1, "smaller": 2}

// next takes the first job that may start now.
func (s *Scanner) next(set model.Settings, haveList bool) *Job {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.paused || set.WorkFolder == "" || len(s.running) >= max(1, set.Parallel) {
		return nil
	}
	alone := func(j *Job) bool { return j.Kind == "clean" } // it would delete the files others work with
	if slices.ContainsFunc(s.running, alone) {
		return nil
	}
	if !haveList && slices.ContainsFunc(s.queue, func(j *Job) bool { return !alone(j) }) { // nothing can be matched before the list is there
		if len(s.running) > 0 {
			return nil
		}
		s.addLocked(Job{Kind: "update", Why: "first download", prio: prioNew})
	}
	for i, j := range s.queue {
		if j.notBefore.After(s.now()) || !haveList && j.Kind != "update" && !alone(j) {
			continue
		}
		if alone(j) && len(s.running) > 0 {
			return nil
		}
		if after[j.Kind] > 0 {
			own := func(x *Job) bool { return x.ImageID == j.ImageID && after[x.Kind] < after[j.Kind] }
			if slices.ContainsFunc(s.queue, own) || slices.ContainsFunc(s.running, own) {
				continue
			}
		}
		s.queue = slices.Delete(s.queue, i, i+1)
		s.running = append(s.running, j)
		j.Since, j.NoRoom = s.now(), ""
		return j
	}
	return nil
}

func (s *Scanner) dispatch(ctx context.Context) {
	for {
		for {
			set, err := s.s.Settings()
			built, _ := s.s.Get("listBuilt")
			if err != nil {
				break
			}
			if s.idle() && built == "" { // wait until there is something to scan
				break
			}
			j := s.next(set, built != "")
			if j == nil {
				break
			}
			s.wg.Add(1)
			go func() {
				defer s.wg.Done()
				s.work(j)
			}()
		}
		select {
		case <-ctx.Done():
			return
		case <-s.kick:
		case <-time.After(s.retry):
		}
	}
}

func (s *Scanner) idle() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.queue)+len(s.running) == 0
}

func (s *Scanner) step(j *Job, step string, until time.Time) {
	s.mu.Lock()
	j.Step, j.Until = step, until
	s.mu.Unlock()
}

// work does one job and takes care of how it ended.
func (s *Scanner) work(j *Job) {
	s.mu.Lock()
	ctx := s.jobs
	s.mu.Unlock()
	var err error
	if j.ImageID != "" && !s.used(j.ImageID) {
		err = errGone
	} else {
		switch j.Kind {
		case "update":
			err = s.updateList(ctx, j)
		case "scan":
			err = s.scanImage(ctx, j)
		case "match":
			err = s.matchAgain(ctx, j)
		case "newer":
			err = s.newer(ctx, j)
		case "smaller":
			err = s.smaller(ctx, j)
		case "clean":
			err = s.clean(ctx)
		}
	}
	again, short := false, errors.Is(err, ErrNoRoom)
	switch {
	case err == nil || ctx.Err() != nil || errors.Is(err, errGone): // stopped or outdated: not an error
	case short:
		again = true
		if j.Kind == "scan" {
			s.s.SaveState(j.ImageID, "noroom", err.Error())
		}
	default:
		again = s.failed(ctx, j, err)
	}
	s.mu.Lock()
	s.running = slices.DeleteFunc(s.running, func(x *Job) bool { return x == j })
	if again {
		x := *j
		x.NoRoom, x.Step, x.Until, x.closed = "", "", time.Time{}, false
		if short {
			x.NoRoom = err.Error()
			if j.Kind != "clean" {
				s.addLocked(Job{Kind: "clean", Why: "make room", prio: prioTidy})
			}
		}
		x.tries++
		x.notBefore = s.now().Add(min(s.retry<<min(x.tries-1, 6), time.Hour))
		s.queue = append(s.queue, &x)
		sort.SliceStable(s.queue, func(a, b int) bool { return s.queue[a].prio < s.queue[b].prio })
	}
	s.mu.Unlock()
	s.changed()
	s.wake()
}

var errGone = errors.New("no container uses this image any more")

func (s *Scanner) used(imageID string) bool {
	_, names, err := s.images()
	return err != nil || names[imageID] != nil
}

// failed notes what went wrong and tells whether to try again later.
func (s *Scanner) failed(ctx context.Context, j *Job, err error) (again bool) {
	if j.ImageID != "" {
		s.look(ctx) // it may have failed because the container is gone
		if !s.used(j.ImageID) {
			return false
		}
	}
	text := err.Error()
	log.Printf("%s of %s: %s", j.Kind, strings.Join(j.Names, ", "), text)
	switch {
	case j.Kind == "update":
		if last, _ := s.s.Get("listError"); last != text { // the page shows it as long as it lasts
			s.event("error", "", "The vulnerability list could not be updated: "+text)
		}
		s.s.Set("listError", text)
		built, _ := s.s.Get("listBuilt")
		return built == "" // nothing works without the first list
	case errors.Is(err, ErrIncomplete):
		s.s.SaveState(j.ImageID, "incomplete", text)
		s.event("error", strings.Join(j.Names, ", "), "Could not be read fully: "+strings.TrimPrefix(text, ErrIncomplete.Error()+": "))
	case j.Kind == "scan":
		s.s.SaveState(j.ImageID, "failed", text)
		s.event("error", strings.Join(j.Names, ", "), "Could not be scanned: "+text)
	default:
		s.event("error", strings.Join(j.Names, ", "), text)
	}
	return false
}

// scanImage reads, matches, runs a test copy, and matches again with what the
// copy had in use.
func (s *Scanner) scanImage(ctx context.Context, j *Job) error {
	set, err := s.s.Settings()
	if err != nil {
		return err
	}
	s.step(j, "reading", time.Time{})
	s.s.SaveState(j.ImageID, "scanning", "")
	img, err := s.d.Image(ctx, j.ImageID)
	if err != nil {
		return err
	}
	if err := s.s.SaveImage(img); err != nil {
		return err
	}
	how := "read"
	if s.w.Unpacks() {
		how = "unpack"
	}
	if err := s.room(ctx, how, img.Size); err != nil {
		return err
	}
	info, err := s.w.Read(ctx, img)
	if err != nil {
		return err
	}
	last, _, err := s.s.TestRun(j.ImageID)
	if err != nil {
		return err
	}
	s.step(j, "matching", time.Time{})
	sc := model.Scan{ImageID: j.ImageID, State: "scanning", OS: info.OS, Packages: info.Packages, Types: info.Types}
	fs, err := s.match(ctx, sc, last.Loaded)
	if err != nil {
		return err
	}
	s.changed()
	_, names, _ := s.images()
	who := names[j.ImageID]
	if who == nil { // the container went away meanwhile; its settings still count
		who = j.Names
	}
	s.event("scanned", strings.Join(who, ", "), "Scanned: "+summary(fs))

	if set.TestRun && !slices.ContainsFunc(who, func(n string) bool { return slices.Contains(set.SkipTest, n) }) {
		if err := s.room(ctx, "copy", 0); err != nil {
			return err
		}
		s.step(j, "testing", s.now().Add(time.Duration(set.TestSeconds)*time.Second))
		run, err := s.t.Run(ctx, img, set)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, ErrNoRoom) {
				return err
			}
			// the scan itself worked; only the test copy could not be made
			run = model.TestRun{ImageID: j.ImageID, Outcome: "not_started", LastLine: err.Error(), At: s.now()}
		}
		if err := s.s.SaveTestRun(run); err != nil {
			return err
		}
		if len(run.Loaded) > 0 {
			s.step(j, "matching", time.Time{})
			if _, err := s.match(ctx, sc, run.Loaded); err != nil {
				return err
			}
		}
	}
	return s.s.SaveState(j.ImageID, "done", "")
}

// match compares a package list and saves the result with sc.
func (s *Scanner) match(ctx context.Context, sc model.Scan, loaded []string) ([]model.Finding, error) {
	s.list.RLock()
	defer s.list.RUnlock()
	fs, err := s.w.Match(ctx, sc.ImageID, loaded)
	if err != nil {
		return nil, err
	}
	sc.At = s.now()
	return fs, s.s.SaveScan(sc, fs)
}

// matchAgain is the daily check of one image. The image is not opened.
func (s *Scanner) matchAgain(ctx context.Context, j *Job) error {
	s.step(j, "matching", time.Time{})
	sc, _, err := s.s.Scan(j.ImageID)
	if err != nil {
		return err
	}
	old, err := s.s.Findings(j.ImageID)
	if err != nil {
		return err
	}
	run, _, err := s.s.TestRun(j.ImageID)
	if err != nil {
		return err
	}
	fs, err := s.match(ctx, sc, run.Loaded)
	if errors.Is(err, ErrNoList) { // cleaned away while no container used the image
		s.scan(j.ImageID, j.Names, j.Why, j.prio)
		return nil
	}
	if err != nil {
		return err
	}
	set, _ := s.s.Settings()
	was, exploited := model.Distinct(model.Sure(old)), map[string]bool{}
	for _, f := range fs {
		exploited[f.ID] = exploited[f.ID] || f.Exploited
	}
	var fresh []string
	for id, sev := range model.Distinct(model.Sure(fs)) {
		if _, known := was[id]; !known && Counts(sev, exploited[id], set.Lowest) {
			fresh = append(fresh, id)
		}
	}
	if len(fresh) > 0 {
		slices.Sort(fresh)
		text := fmt.Sprintf("%d new: %s", len(fresh), strings.Join(fresh[:min(3, len(fresh))], ", "))
		if len(fresh) > 3 {
			text += " and more"
		}
		s.event("found", strings.Join(j.Names, ", "), text)
	}
	return nil
}

// summary is "2 critical, 36 high, 62 medium".
func summary(fs []model.Finding) string {
	n := map[string]int{}
	for _, sev := range model.Distinct(model.Sure(fs)) {
		n[sev]++
	}
	var p []string
	for _, sev := range []string{"critical", "high", "medium", "low"} {
		if n[sev] > 0 {
			p = append(p, fmt.Sprintf("%d %s", n[sev], sev))
		}
	}
	if n["unrated"] > 0 {
		p = append(p, fmt.Sprintf("%d not rated", n["unrated"]))
	}
	if len(p) == 0 {
		return "nothing found"
	}
	return strings.Join(p, ", ")
}

// SetFolder moves the work folder. Running scans are stopped, and because the
// package lists and the vulnerability list stay behind, everything is read again.
func (s *Scanner) SetFolder(ctx context.Context, folder string) error {
	ds, err := s.w.Disks(ctx)
	if err != nil {
		return err
	}
	if worker.Holds(ds, folder) < 0 {
		return errors.New("This folder is not on one of the server's disks. Check the name.")
	}
	set, err := s.s.Settings()
	if err != nil {
		return err
	}
	if set.WorkFolder == folder {
		return nil
	}
	if err := s.w.Init(ctx, folder); err != nil {
		return err
	}
	if s.root != nil {
		ctx = s.root // from here on it must be finished, also when the page is closed
	}
	s.halt()
	defer s.resume(ctx)
	old := set.WorkFolder
	set.WorkFolder = folder
	if err := s.s.SaveSettings(set); err != nil {
		return err
	}
	s.s.Set("listBuilt", "")
	s.s.Set("listError", "")
	if old != "" {
		if err := s.w.Drop(ctx, old); err != nil {
			s.event("error", "", "The old work folder "+old+" could not be emptied: "+err.Error())
		}
	}
	ids, names, err := s.images()
	for _, id := range ids {
		s.scan(id, names[id], "new work folder", prioFirst)
	}
	return err
}

// halt stops the running jobs and waits until they have ended.
func (s *Scanner) halt() {
	s.mu.Lock()
	s.paused, s.queue = true, nil
	stop := s.stopJobs
	s.mu.Unlock()
	if stop != nil {
		stop()
	}
	for {
		s.mu.Lock()
		n := len(s.running)
		s.mu.Unlock()
		if n == 0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func (s *Scanner) resume(context.Context) {
	s.mu.Lock()
	s.jobs, s.stopJobs = context.WithCancel(s.root)
	s.paused = false
	s.mu.Unlock()
	s.wake()
}
