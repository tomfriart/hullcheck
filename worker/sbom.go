package worker

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"hullcheck/model"
)

// List is a package list as Syft writes it.
type List struct {
	Info  model.Info
	files map[string][]string
}

// Files are the files of a package, by the id it has in the list.
func (l *List) Files(id string) []string { return l.files[id] }

// ReadSyft reads a package list.
func ReadSyft(r io.Reader) (*List, error) {
	var v struct {
		Artifacts []struct {
			ID, Type  string
			Locations []struct{ Path string }
			Metadata  json.RawMessage
		}
		Distro struct{ PrettyName, Name, Version string }
		Source struct{ Metadata json.RawMessage }
	}
	if err := json.NewDecoder(r).Decode(&v); err != nil {
		return nil, fmt.Errorf("the package list is not readable: %w", err)
	}
	l := &List{Info: model.Info{Packages: len(v.Artifacts), Types: map[string]int{}, OS: v.Distro.PrettyName}, files: map[string][]string{}}
	if l.Info.OS == "" {
		l.Info.OS = strings.TrimSpace(v.Distro.Name + " " + v.Distro.Version)
	}
	var image struct{ Config []byte }
	if json.Unmarshal(v.Source.Metadata, &image) == nil { // a folder has none
		json.Unmarshal(image.Config, &struct{ Created *time.Time }{&l.Info.Created})
	}
	for _, a := range v.Artifacts {
		l.Info.Types[a.Type]++
		var ps []string
		for _, x := range a.Locations {
			ps = append(ps, x.Path)
		}
		var m struct{ Files []struct{ Path string } }
		if json.Unmarshal(a.Metadata, &m) == nil { // other kinds of package have no such list
			for _, x := range m.Files {
				ps = append(ps, x.Path)
			}
		}
		l.files[a.ID] = ps
	}
	return l, nil
}

// package systems, and where each keeps its database
var databases = []struct{ kind, path string }{
	{"deb", "var/lib/dpkg/status"}, {"deb", "var/lib/dpkg/status.d"},
	{"apk", "lib/apk/db/installed"}, {"apk", "usr/lib/apk/db/installed"},
	{"rpm", "var/lib/rpm/Packages"}, {"rpm", "var/lib/rpm/Packages.db"}, {"rpm", "var/lib/rpm/rpmdb.sqlite"},
	{"rpm", "usr/lib/sysimage/rpm/Packages"}, {"rpm", "usr/lib/sysimage/rpm/Packages.db"}, {"rpm", "usr/lib/sysimage/rpm/rpmdb.sqlite"},
	{"alpm", "var/lib/pacman/local"},
}

// Complete checks that every package system the image has is also in the
// list. The scanner can skip one without saying so; that would look clean.
func Complete(root fs.FS, types map[string]int) error {
	for _, d := range databases {
		if types[d.kind] > 0 {
			continue
		}
		st, err := fs.Stat(root, d.path)
		if err != nil {
			continue
		}
		if st.IsDir() {
			es, _ := fs.ReadDir(root, d.path)
			if d.kind == "alpm" { // a version file is there even without packages
				n := 0
				for _, e := range es {
					if e.IsDir() {
						n++
					}
				}
				es = es[:min(n, len(es))]
			}
			if len(es) == 0 {
				continue
			}
		} else if st.Size() == 0 {
			continue
		}
		return fmt.Errorf("%w: it has a list of %s packages (%s), but none of them were found", errIncomplete, d.kind, d.path)
	}
	return nil
}

// scan runs Syft on source and keeps the package list.
func scan(ctx context.Context, id string, keep uint64, tmp, source string, extra ...string) (*List, error) {
	dst, err := ListPath(work, id)
	if err != nil {
		return nil, err
	}
	raw := filepath.Join(tmp, "list.json")
	f, err := os.Create(raw)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	err = tool(ctx, keep, tmp, func(c *exec.Cmd) { c.Stdout = f }, "syft", append([]string{"scan", source, "-o", "syft-json"}, extra...)...)
	if err != nil {
		return nil, err
	}
	if _, err := f.Seek(0, 0); err != nil {
		return nil, err
	}
	l, err := ReadSyft(f)
	if err != nil {
		return nil, err
	}
	f.Seek(0, 0)
	z, err := os.Create(filepath.Join(tmp, "list.json.gz"))
	if err != nil {
		return nil, err
	}
	defer z.Close()
	gz := gzip.NewWriter(z)
	if _, err := io.Copy(gz, f); err != nil {
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	return l, os.Rename(z.Name(), dst)
}

func tempDir() (string, func(), error) {
	d, err := os.MkdirTemp(work+"/tmp", "job-")
	return d, func() { os.RemoveAll(d) }, err
}

// sbom lists the packages of the image that Docker opened read-only at /image.
func sbom(ctx context.Context, id string, keep uint64) (any, error) {
	tmp, done, err := tempDir()
	if err != nil {
		return nil, err
	}
	defer done()
	l, err := scan(ctx, id, keep, tmp, "dir:/image", "--base-path", "/image", "--override-default-catalogers", "image")
	if err != nil {
		return nil, err
	}
	// a Root never follows a link out of the image into this container
	root, err := os.OpenRoot("/image")
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return l.Info, Complete(root.FS(), l.Info.Types)
}

// unpack lists the packages of an image given as a tar file on standard
// input, for a Docker that cannot open images read-only.
func unpack(ctx context.Context, id string, keep uint64, in io.Reader) (any, error) {
	tmp, done, err := tempDir()
	if err != nil {
		return nil, err
	}
	defer done()
	f, err := os.Create(filepath.Join(tmp, "image.tar"))
	if err != nil {
		return nil, err
	}
	cctx, cancel := context.WithCancel(ctx)
	defer cancel()
	low := Guard(cctx, func() uint64 { return Free(work) }, keep, twoSeconds, func() { f.Close() })
	_, err = io.Copy(f, in)
	cancel()
	f.Close()
	if low() {
		return nil, errNoRoom
	}
	if err != nil {
		return nil, err
	}
	l, err := scan(ctx, id, keep, tmp, "docker-archive:"+f.Name())
	if err != nil {
		return nil, err
	}
	return l.Info, completeFile(f.Name(), filepath.Join(tmp, "files"), l.Info.Types)
}

// fetch lists the packages of an image straight from its registry. It is
// unpacked in the work folder and deleted again.
func fetch(ctx context.Context, id, ref string, keep uint64) (any, error) {
	if ref == "" || strings.HasPrefix(ref, "-") {
		return nil, fmt.Errorf("not an image name: %q", ref)
	}
	tmp, done, err := tempDir()
	if err != nil {
		return nil, err
	}
	defer done()
	l, err := scan(ctx, id, keep, tmp, "registry:"+ref)
	if err != nil {
		return nil, err
	}
	return l.Info, nil
}
