package scan

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"strconv"
	"strings"
	"time"

	"hullcheck/dock"
	"hullcheck/model"
	"hullcheck/worker"
)

// ErrIncomplete means the scanner missed part of an image.
var ErrIncomplete = errors.New("the image could not be read fully")

// ErrNoList means the package list of an image is not in the work folder.
var ErrNoList = errors.New("its package list is gone")

// Engine is what the workers need from Docker.
type Engine interface {
	Run(ctx context.Context, s dock.Spec, stdin io.Reader, line func([]byte)) (dock.Result, error)
	SaveImage(ctx context.Context, id string) (io.ReadCloser, error)
	ReadsImages() bool
}

// Crew starts workers and turns what they print into values.
type Crew struct {
	Docker Engine
	Image  func() string // hullcheck's own image
	Folder func() string // the work folder
	Keep   func() uint64 // bytes to keep free
}

// run starts one worker with binds and returns its one line of answer.
func (c *Crew) run(ctx context.Context, limit time.Duration, s dock.Spec, in io.Reader, answer any) error {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	s.Kind, s.Image, s.Locked = "worker", c.Image(), true
	s.Cmd = append([]string{"worker"}, s.Cmd...)
	if s.Memory == 0 {
		s.Memory = 3 << 30
	}
	s.CPUs, s.Pids = 4, 512
	if s.Caps == nil {
		s.Caps = []string{"DAC_READ_SEARCH"} // every file of an image must be readable
	}
	var out []byte
	r, err := c.Docker.Run(ctx, s, in, func(b []byte) { out = b })
	if err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return fmt.Errorf("stopped after %d minutes without a result", int(limit.Minutes()))
		}
		return err
	}
	why := strings.TrimSpace(r.Stderr)
	switch {
	case r.Exit == worker.ExitNoRoom:
		return fmt.Errorf("%w: %s", ErrNoRoom, why)
	case r.Exit == worker.ExitIncomplete:
		return fmt.Errorf("%w: %s", ErrIncomplete, why)
	case r.Exit == worker.ExitNoList:
		return fmt.Errorf("%w: %s", ErrNoList, why)
	case r.Exit == 137:
		return errors.New("the worker was stopped from outside, or needed more memory than it may use")
	case r.Exit != 0 && why == "":
		return fmt.Errorf("the worker ended with code %d", r.Exit)
	case r.Exit != 0:
		return errors.New(why)
	}
	if why != "" {
		log.Print(s.Cmd[1], ": ", why)
	}
	if answer == nil {
		return nil
	}
	if len(out) == 0 {
		return errors.New("the worker gave no answer")
	}
	return json.Unmarshal(out, answer)
}

func (c *Crew) work() []dock.Bind { return []dock.Bind{{Source: c.Folder(), Target: "/work"}} }
func (c *Crew) keep() []string {
	return []string{"--keep-free", strconv.FormatUint(c.Keep(), 10)}
}

func input(v any) io.Reader {
	var b bytes.Buffer
	json.NewEncoder(&b).Encode(v)
	return &b
}

// Unpacks tells whether reading an image needs room in the work folder.
func (c *Crew) Unpacks() bool { return !c.Docker.ReadsImages() }

// Read lists the packages of an image on this server.
func (c *Crew) Read(ctx context.Context, img model.Image) (i model.Info, err error) {
	s := dock.Spec{Cmd: append([]string{"sbom", "--image-id", img.ID}, c.keep()...), Binds: c.work(), ImageMount: img.ID}
	var in io.Reader
	if c.Unpacks() {
		s.Cmd[0], s.ImageMount = "unpack", ""
		tar, err := c.Docker.SaveImage(ctx, img.ID)
		if err != nil {
			return i, err
		}
		defer tar.Close()
		in = tar
	}
	return i, c.run(ctx, 15*time.Minute, s, in, &i)
}

// Fetch lists the packages of an image straight from its registry.
func (c *Crew) Fetch(ctx context.Context, id, ref string) (i model.Info, err error) {
	return i, c.run(ctx, 40*time.Minute, dock.Spec{Cmd: append([]string{"fetch", "--image-id", id, "--ref", ref}, c.keep()...), Binds: c.work(), Network: "bridge"}, nil, &i)
}

// Match compares a saved package list with the vulnerability list.
func (c *Crew) Match(ctx context.Context, id string, loaded []string) (fs []model.Finding, err error) {
	if loaded == nil {
		loaded = []string{}
	}
	return fs, c.run(ctx, 10*time.Minute, dock.Spec{Cmd: []string{"match", "--image-id", id}, Binds: c.work()}, input(loaded), &fs)
}

// Update fetches the newest vulnerability list.
func (c *Crew) Update(ctx context.Context) (time.Time, error) {
	var v struct{ Built time.Time }
	err := c.run(ctx, 40*time.Minute, dock.Spec{Cmd: append([]string{"update"}, c.keep()...), Binds: c.work(), Network: "bridge"}, nil, &v)
	return v.Built, err
}

// Clean removes temporary files and package lists not in keep.
func (c *Crew) Clean(ctx context.Context, keep []string) error {
	return c.run(ctx, 5*time.Minute, dock.Spec{Cmd: []string{"clean"}, Binds: c.work()}, input(keep), nil)
}

// FreeWork is the room left on the work folder's disk.
func (c *Crew) FreeWork(ctx context.Context) (uint64, error) {
	var v struct{ Free uint64 }
	return v.Free, c.run(ctx, time.Minute, dock.Spec{Cmd: []string{"free"}, Binds: c.work()}, nil, &v)
}

// Disks lists the server's disks.
func (c *Crew) Disks(ctx context.Context) (ds []model.Disk, err error) {
	return ds, c.run(ctx, time.Minute, dock.Spec{Cmd: []string{"disks"}, Binds: []dock.Bind{{Source: "/", Target: "/host", ReadOnly: true}}}, nil, &ds)
}

// Init makes folder a work folder.
func (c *Crew) Init(ctx context.Context, folder string) error {
	return c.run(ctx, time.Minute, dock.Spec{Cmd: []string{"init"}, Binds: []dock.Bind{{Source: folder, Target: "/work", Create: true}}, Caps: []string{"DAC_OVERRIDE"}}, nil, nil)
}

// Drop removes what hullcheck made in a folder it no longer uses.
func (c *Crew) Drop(ctx context.Context, folder string) error {
	return c.run(ctx, 5*time.Minute, dock.Spec{Cmd: []string{"clean", "--all"}, Binds: []dock.Bind{{Source: folder, Target: "/work"}}, Caps: []string{"DAC_OVERRIDE"}}, input([]string{}), nil)
}
