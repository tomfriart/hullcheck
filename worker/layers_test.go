package worker

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// tarOf packs name, content pairs; a name ending in / is a folder, a content starting with -> a link.
func tarOf(t *testing.T, pairs ...string) string {
	t.Helper()
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	for i := 0; i < len(pairs); i += 2 {
		h := &tar.Header{Name: pairs[i], Mode: 0o644, Typeflag: tar.TypeReg, Size: int64(len(pairs[i+1]))}
		if strings.HasSuffix(h.Name, "/") {
			h.Typeflag = tar.TypeDir
		} else if to, ok := strings.CutPrefix(pairs[i+1], "->"); ok {
			h.Typeflag, h.Linkname, h.Size = tar.TypeSymlink, to, 0
		}
		if err := w.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if h.Size > 0 {
			w.Write([]byte(pairs[i+1]))
		}
	}
	w.Close()
	return b.String()
}

func zip(s string) string {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	w.Write([]byte(s))
	w.Close()
	return b.String()
}

// An older Docker hands the image over as a tar file; a package system the scanner skipped must be noticed there too.
func TestCompleteInAnImageFile(t *testing.T) {
	rpm := tarOf(t, "var/", "", "var/lib/rpm/Packages", "x", "app", "y")
	list := func(l ...string) string { return `[{"Layers":["` + strings.Join(l, `","`) + `"]}]` }
	for _, c := range []struct {
		name, image, missing string
		types                map[string]int
	}{
		{"skipped", tarOf(t, "a/layer.tar", rpm, "manifest.json", list("a/layer.tar")), "rpm", nil},
		{"found", tarOf(t, "a/layer.tar", rpm, "manifest.json", list("a/layer.tar")), "", map[string]int{"rpm": 9}},
		{"compressed", tarOf(t, "blobs/sha256/a", zip(rpm), "manifest.json", list("blobs/sha256/a")), "rpm", nil},
		{"written with ./", tarOf(t, "a", tarOf(t, "./lib/apk/db/installed", "x"), "manifest.json", list("a")), "apk", nil},
		{"folder of lists", tarOf(t, "a", tarOf(t, "var/lib/pacman/local/bash-5/desc", "x"), "manifest.json", list("a")), "alpm", nil},
		{"same layer twice", tarOf(t, "b/layer.tar", "->../a/layer.tar", "a/layer.tar", rpm, "manifest.json", list("b/layer.tar")), "rpm", nil},
		{"removed in a later layer", tarOf(t, "b", tarOf(t, "var/lib/.wh.rpm", ""), "a", rpm, "manifest.json", list("a", "b")), "", nil},
		{"folder replaced in a later layer", tarOf(t, "b", tarOf(t, "var/lib/.wh..wh..opq", ""), "a", rpm, "manifest.json", list("a", "b")), "", nil},
		{"replaced within one layer", tarOf(t, "b", tarOf(t, "var/lib/dpkg/status", "x", "var/lib/.wh..wh..opq", "", "var/lib/.wh.dpkg", ""), "a", rpm, "manifest.json", list("a", "b")), "deb", nil},
		{"emptied in a later layer", tarOf(t, "b", tarOf(t, "var/lib/rpm/Packages", ""), "a", rpm, "manifest.json", list("a", "b")), "", nil},
		{"file becomes folder", tarOf(t, "a", tarOf(t, "var/lib/dpkg/status.d", "x"), "b", tarOf(t, "var/lib/dpkg/status.d/", "", "var/lib/dpkg/status.d/base", "x"), "manifest.json", list("a", "b")), "deb", nil},
		{"folder becomes file", tarOf(t, "a", tarOf(t, "var/lib/rpm/Packages/", ""), "b", rpm, "manifest.json", list("a", "b")), "rpm", nil},
		{"no package system", tarOf(t, "a", tarOf(t, "app", "x"), "manifest.json", list("a")), "", nil},
		{"outside the image", tarOf(t, "a", tarOf(t, "../../var/lib/rpm/Packages", "x", "/var/lib/dpkg/status/../../../../x", "x"), "manifest.json", list("a")), "rpm", nil},
		{"unknown packing", tarOf(t, "a", "\x28\xb5\x2f\xfd....", "manifest.json", list("a")), "cannot be checked", nil},
		{"unknown packing, but packages found", tarOf(t, "a", "\x28\xb5\x2f\xfd....", "manifest.json", list("a")), "", map[string]int{"deb": 9}},
	} {
		d := t.TempDir()
		f := filepath.Join(d, "image.tar")
		os.WriteFile(f, []byte(c.image), 0o644)
		err := completeFile(f, filepath.Join(d, "files"), c.types)
		if c.missing == "" && err != nil || c.missing != "" && (!errors.Is(err, errIncomplete) || !strings.Contains(err.Error(), c.missing)) {
			t.Errorf("%s: %v", c.name, err)
		}
		if es, _ := os.ReadDir(d); len(es) != 2 {
			t.Errorf("%s: wrote outside its folder: %v", c.name, es)
		}
	}
}

func TestMatchWithoutList(t *testing.T) {
	if _, err := match(context.Background(), "sha256:notthere", nil); !errors.Is(err, errNoList) {
		t.Errorf("%v", err)
	}
}
