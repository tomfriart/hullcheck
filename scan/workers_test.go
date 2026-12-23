package scan

import (
	"context"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"

	"hullcheck/dock"
	"hullcheck/model"
)

type runner struct {
	specs []dock.Spec
	in    string
	out   string
	res   dock.Result
	old   bool
}

func (r *runner) Run(ctx context.Context, s dock.Spec, in io.Reader, line func([]byte)) (dock.Result, error) {
	r.specs = append(r.specs, s)
	if in != nil {
		b, _ := io.ReadAll(in)
		r.in = string(b)
	}
	if r.out != "" {
		line([]byte(r.out))
	}
	return r.res, nil
}
func (r *runner) ReadsImages() bool { return !r.old }
func (r *runner) SaveImage(ctx context.Context, id string) (io.ReadCloser, error) {
	return io.NopCloser(strings.NewReader("tar of " + id)), nil
}

func crew(r *runner) *Crew {
	return &Crew{Docker: r, Image: func() string { return "app" }, Folder: func() string { return "/mnt/fast/hullcheck" }, Keep: func() uint64 { return 10 * gb }}
}

func TestCrewRead(t *testing.T) {
	r := &runner{out: `{"packages":143,"types":{"rpm":122},"os":"Oracle"}`}
	i, err := crew(r).Read(context.Background(), model.Image{ID: "sha256:a"})
	if err != nil || i.Packages != 143 || i.Types["rpm"] != 122 {
		t.Errorf("%+v %v", i, err)
	}
	s := r.specs[0]
	if !s.Locked || s.ImageMount != "sha256:a" || s.Network != "" || len(s.Binds) != 1 || s.Binds[0].Source != "/mnt/fast/hullcheck" || s.Binds[0].Target != "/work" ||
		!slices.Equal(s.Caps, []string{"DAC_READ_SEARCH"}) || strings.Join(s.Cmd, " ") != "worker sbom --image-id sha256:a --keep-free 10000000000" {
		t.Errorf("%+v", s)
	}
}

// A Docker that cannot open images read-only: the image is unpacked in the work folder.
func TestOldDocker(t *testing.T) {
	r := &runner{old: true, out: `{"packages":1}`}
	c := crew(r)
	if _, err := c.Read(context.Background(), model.Image{ID: "sha256:a"}); err != nil {
		t.Fatal(err)
	}
	if r.specs[0].Cmd[1] != "unpack" || r.specs[0].ImageMount != "" || r.in != "tar of sha256:a" || !c.Unpacks() {
		t.Errorf("%+v %q", r.specs[0], r.in)
	}
}

func TestCrewReasons(t *testing.T) {
	for code, want := range map[int]error{75: ErrNoRoom, 76: ErrIncomplete, 77: ErrNoList} {
		_, err := crew(&runner{res: dock.Result{Exit: code, Stderr: "because"}}).Read(context.Background(), model.Image{ID: "a"})
		if !errors.Is(err, want) {
			t.Errorf("%d: %v", code, err)
		}
	}
	_, err := crew(&runner{res: dock.Result{Exit: 1, Stderr: "syft: broken\n"}}).Read(context.Background(), model.Image{ID: "a"})
	if err == nil || err.Error() != "syft: broken" {
		t.Errorf("%v", err)
	}
	if _, err := crew(&runner{}).Read(context.Background(), model.Image{ID: "a"}); err == nil {
		t.Error("a worker without an answer was accepted")
	}
}

// Only the two modes that must download may use the network.
func TestCrewNetwork(t *testing.T) {
	r := &runner{out: "[]"}
	c := crew(r)
	ctx := context.Background()
	c.Match(ctx, "sha256:a", []string{"/x"})
	if r.in != `["/x"]`+"\n" {
		t.Errorf("%q", r.in)
	}
	c.Disks(ctx)
	c.Init(ctx, "/mnt/new")
	c.Clean(ctx, []string{"sha256:a"})
	c.Drop(ctx, "/mnt/old")
	r.out = "{}"
	c.Update(ctx)
	c.Fetch(ctx, "newer:sha256:b", "redis@sha256:b")
	for _, s := range r.specs {
		online := s.Cmd[1] == "update" || s.Cmd[1] == "fetch"
		if (s.Network == "bridge") != online || !s.Locked {
			t.Errorf("%v: network %q locked %v", s.Cmd, s.Network, s.Locked)
		}
	}
	if d := r.specs[1]; d.Binds[0].Source != "/" || !d.Binds[0].ReadOnly || len(d.Binds) != 1 {
		t.Errorf("disk list: %+v", d.Binds)
	}
	if d := r.specs[4]; !slices.Contains(d.Caps, "DAC_OVERRIDE") {
		t.Errorf("a folder of another user cannot be emptied: %+v", d)
	}
	if i := r.specs[2]; i.Binds[0].Source != "/mnt/new" || !i.Binds[0].Create {
		t.Errorf("init: %+v", i.Binds)
	}
	if d := r.specs[4]; d.Binds[0].Source != "/mnt/old" || !slices.Contains(d.Cmd, "--all") {
		t.Errorf("drop: %+v", d)
	}
}
