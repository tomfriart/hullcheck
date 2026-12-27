package worker

import (
	"compress/gzip"
	"io"
	"os"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

func fixture(t *testing.T, name string) io.Reader {
	t.Helper()
	f, err := os.Open("testdata/" + name + ".json.gz")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	z, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	return z
}

func TestReadSyft(t *testing.T) {
	l, err := ReadSyft(fixture(t, "mysql_8_1_0.syft"))
	if err != nil || l.Info.Packages != 143 || l.Info.Types["rpm"] != 122 || l.Info.Types["python"] != 17 || l.Info.Types["file"] != 0 || !strings.Contains(l.Info.OS, "8.8") {
		t.Errorf("%+v %v", l.Info, err)
	}
	// {"created":"2026-11-02T03:04:05Z","os":"linux"}
	l, err = ReadSyft(strings.NewReader(`{"artifacts":[],"source":{"type":"image","metadata":{"config":"eyJjcmVhdGVkIjoiMjAyNi0xMS0wMlQwMzowNDowNVoiLCJvcyI6ImxpbnV4In0="}}}`))
	if err != nil || l.Info.Created.Format(time.DateOnly) != "2026-11-02" {
		t.Errorf("%+v %v", l, err)
	}
	if _, err := ReadSyft(strings.NewReader(`{"artifacts":`)); err == nil {
		t.Error("a cut-off list was accepted")
	}
}

// Seen for real: the scanner skipped all 122 system packages of mysql and ended without an error.
func TestComplete(t *testing.T) {
	full, _ := ReadSyft(fixture(t, "mysql_8_1_0.syft"))
	short, _ := ReadSyft(fixture(t, "mysql_missing_rpm.syft"))
	x := &fstest.MapFile{Data: []byte("x")}
	empty := &fstest.MapFile{}
	rpm := fstest.MapFS{"var/lib/rpm/Packages": x}
	if err := Complete(rpm, short.Info.Types); err == nil || !strings.Contains(err.Error(), "rpm") {
		t.Errorf("missing rpm packages not noticed: %v", err)
	}
	if err := Complete(rpm, full.Info.Types); err != nil {
		t.Error(err)
	}
	for path, typ := range map[string]string{
		"var/lib/dpkg/status": "deb", "var/lib/dpkg/status.d/base": "deb", "lib/apk/db/installed": "apk", "usr/lib/apk/db/installed": "apk",
		"var/lib/rpm/rpmdb.sqlite": "rpm", "var/lib/rpm/Packages.db": "rpm", "usr/lib/sysimage/rpm/rpmdb.sqlite": "rpm", "var/lib/pacman/local/bash-5/desc": "alpm",
	} {
		if err := Complete(fstest.MapFS{path: x}, map[string]int{"python": 3}); err == nil || !strings.Contains(err.Error(), typ) {
			t.Errorf("%s: %v", path, err)
		}
		if err := Complete(fstest.MapFS{path: x}, map[string]int{typ: 1}); err != nil {
			t.Errorf("%s: %v", path, err)
		}
	}
	for name, fs := range map[string]fstest.MapFS{"no package system": {"app/server": x}, "emptied database": {"var/lib/dpkg/status": empty, "lib/apk/db/installed": empty}} {
		if err := Complete(fs, nil); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestReasonIsTheScannersOwn(t *testing.T) {
	log := "[0000]  WARN no explicit name\n[0001] ERROR could not open /image: no such file\n[0001]  INFO bye\n"
	if got := reason(log, io.EOF); got != "could not open /image: no such file" {
		t.Errorf("%q", got)
	}
	if got := reason("  \n", io.EOF); got != "EOF" {
		t.Errorf("%q", got)
	}
	if got := reason("a\nplain last words\n", io.EOF); got != "plain last words" {
		t.Errorf("%q", got)
	}
}
