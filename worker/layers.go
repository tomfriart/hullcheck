package worker

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"strings"
)

// completeFile does what Complete does for an image that Docker saved as a
// tar file. In dir it notes which package lists the image has.
func completeFile(image, dir string, types map[string]int) error {
	f, err := os.Open(image)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	root, err := os.OpenRoot(dir) // names in an image can never lead out of it
	if err != nil {
		return err
	}
	defer root.Close()

	parts, links := map[string]*io.SectionReader{}, map[string]string{}
	var list []struct{ Layers []string }
	t := tar.NewReader(f)
	for {
		h, err := t.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		switch {
		case h.Name == "manifest.json":
			if err := json.NewDecoder(t).Decode(&list); err != nil {
				return err
			}
		case h.Typeflag == tar.TypeSymlink: // a layer that is in the file already
			links[h.Name] = path.Join(path.Dir(h.Name), h.Linkname)
		case h.Typeflag == tar.TypeReg:
			at, err := f.Seek(0, io.SeekCurrent)
			if err != nil {
				return err
			}
			parts[h.Name] = io.NewSectionReader(f, at, h.Size)
		}
	}
	if len(list) == 0 {
		return errors.New("Docker saved this image in an unknown way")
	}
	unread := false
	for _, name := range list[0].Layers {
		if to := links[name]; to != "" {
			name = to
		}
		l := parts[name]
		if l == nil {
			unread = true
			continue
		}
		l.Seek(0, io.SeekStart)
		if err := layer(root, l); err == errPacking {
			unread = true
		} else if err != nil {
			return err
		}
	}
	if err := Complete(root.FS(), types); err != nil {
		return err
	}
	if unread {
		for _, d := range databases {
			if types[d.kind] > 0 {
				return nil
			}
		}
		return fmt.Errorf("%w: it is packed in a way that cannot be checked", errIncomplete)
	}
	return nil
}

var errPacking = errors.New("unknown packing")

// layer applies one layer to the notes in root.
func layer(root *os.Root, l io.ReadSeeker) error {
	var in io.Reader = l
	magic, _ := bufio.NewReaderSize(l, 16).Peek(4)
	l.Seek(0, io.SeekStart)
	switch {
	case strings.HasPrefix(string(magic), "\x1f\x8b"):
		z, err := gzip.NewReader(l)
		if err != nil {
			return err
		}
		in = z
	case string(magic) == "\x28\xb5\x2f\xfd":
		return errPacking
	}
	var emptied, removed []string // said about lower layers, wherever in this one it stands
	var own []*tar.Header
	t := tar.NewReader(in)
	for {
		h, err := t.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		name := strings.TrimPrefix(path.Clean("/"+h.Name), "/")
		dir, base := path.Split(name)
		dir = strings.TrimSuffix(dir, "/")
		if gone, ok := strings.CutPrefix(base, ".wh."); ok {
			if gone == ".wh..opq" {
				emptied = append(emptied, dir)
			} else {
				removed = append(removed, path.Join(dir, gone))
			}
		} else if ofDatabase(name) {
			h.Name = name
			own = append(own, h)
		}
	}
	for _, dir := range emptied {
		es, _ := readDir(root, dir)
		for _, e := range es {
			root.RemoveAll(path.Join(dir, e.Name()))
		}
	}
	for _, name := range removed {
		root.RemoveAll(name)
	}
	folder := func(name string) error {
		if st, err := root.Stat(name); err == nil && !st.IsDir() { // it was a file in a lower layer
			root.RemoveAll(name)
		}
		return root.MkdirAll(name, 0o755)
	}
	for _, h := range own {
		if h.Typeflag == tar.TypeDir {
			if err := folder(h.Name); err != nil {
				return err
			}
			continue
		}
		if err := folder(path.Dir(h.Name)); err != nil {
			return err
		}
		root.RemoveAll(h.Name)
		var note []byte
		if h.Size > 0 || h.Typeflag != tar.TypeReg {
			note = []byte("x")
		}
		if err := root.WriteFile(h.Name, note, 0o644); err != nil {
			return err
		}
	}
	return nil
}

func readDir(root *os.Root, dir string) ([]os.DirEntry, error) {
	d, err := root.Open(path.Join(".", dir))
	if err != nil {
		return nil, err
	}
	defer d.Close()
	return d.ReadDir(-1)
}

func ofDatabase(name string) bool {
	for _, d := range databases {
		if name == d.path || strings.HasPrefix(name, d.path+"/") {
			return true
		}
	}
	return false
}
