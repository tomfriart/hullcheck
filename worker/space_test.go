package worker

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestGuardStops(t *testing.T) {
	free := uint64(12)
	stopped := make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	low := Guard(ctx, func() uint64 { free--; return free }, 10, time.Millisecond, func() { close(stopped) })
	select {
	case <-stopped:
	case <-time.After(time.Second):
		t.Fatal("kept writing below the limit")
	}
	if !low() || free != 9 {
		t.Errorf("stopped at %d", free)
	}
}

func write(t *testing.T, p, s string) {
	t.Helper()
	os.MkdirAll(filepath.Dir(p), 0o755)
	if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestInitRefuses(t *testing.T) {
	d := t.TempDir()
	write(t, d+"/photo.jpg", "x")
	if err := Init(d); err == nil {
		t.Error("took a folder with other files in it")
	}
	if es, _ := os.ReadDir(d); len(es) != 1 {
		t.Errorf("wrote into it: %v", es)
	}
	d = t.TempDir()
	if err := Init(d); err != nil {
		t.Fatal(err)
	}
	if err := Init(d); err != nil {
		t.Errorf("refused its own folder: %v", err)
	}
	for _, p := range []string{Marker, "db", "sboms", "tmp"} {
		if _, err := os.Stat(d + "/" + p); err != nil {
			t.Error(err)
		}
	}
}

func TestCleanStaysInside(t *testing.T) {
	out, d := t.TempDir(), t.TempDir()
	write(t, out+"/keep.txt", "x")
	if err := Clean(d, nil, true); err == nil {
		t.Error("cleaned a folder without the marker")
	}
	Init(d)
	write(t, d+"/tmp/a/b", "x")
	write(t, d+"/db/6/vulnerability.db", "x")
	write(t, d+"/db/grype-db-download123/vulnerability.db", "half a list")
	write(t, d+"/sboms/sha256-aa.json.gz", "x")
	write(t, d+"/sboms/sha256-bb.json.gz", "x")
	write(t, d+"/mine.txt", "added by the user later")
	os.Symlink(out, d+"/tmp/link")
	if err := Clean(d, []string{"sha256:aa"}, false); err != nil {
		t.Fatal(err)
	}
	exists := func(p string) bool { _, err := os.Lstat(p); return err == nil }
	if exists(d+"/tmp/a") || exists(d+"/db/grype-db-download123") || exists(d+"/tmp/link") || exists(d+"/sboms/sha256-bb.json.gz") {
		t.Error("left something behind")
	}
	if !exists(out+"/keep.txt") || !exists(d+"/sboms/sha256-aa.json.gz") || !exists(d+"/db/6/vulnerability.db") {
		t.Error("removed too much")
	}
	if err := Clean(d, nil, true); err != nil {
		t.Fatal(err)
	}
	if es, _ := os.ReadDir(d); len(es) != 1 || es[0].Name() != "mine.txt" {
		t.Errorf("after moving out: %v", es)
	}
}

func TestListFileNames(t *testing.T) {
	if p, err := ListPath("/w", "sha256:ab12"); err != nil || p != "/w/sboms/sha256-ab12.json.gz" {
		t.Error(p, err)
	}
	for _, id := range []string{"", "../x", "sha256:ab/..", "a b"} {
		if _, err := ListPath("/w", id); err == nil {
			t.Errorf("accepted %q", id)
		}
	}
}

func TestDisks(t *testing.T) {
	unraid := `1 0 0:2 / /host rw - rootfs rootfs rw
2 1 8:1 / /host/boot rw - vfat /dev/sda1 rw
3 1 9:1 / /host/mnt/disk1 rw - xfs /dev/md1p1 rw
4 1 0:40 / /host/mnt/cache rw - btrfs /dev/sdx1 rw
5 1 0:41 / /host/mnt/fast rw - xfs /dev/nvme0n1p1 rw
6 1 0:42 / /host/mnt/user rw - fuse.shfs shfs rw
7 1 0:43 / /host/mnt/addons rw - tmpfs tmpfs rw
8 4 0:40 /lxc /host/mnt/cache/lxc/x/rootfs rw - btrfs /dev/sdx1 rw
9 1 7:2 / /host/var/lib/docker rw - btrfs /dev/loop2 rw
10 1 0:50 / /host/mnt/remotes/nas rw - cifs //nas/x rw
11 1 8:9 / /host/mnt/usb\040disk rw - ext4 /dev/sdj1 rw
14 1 7:3 / /host/etc/libvirt rw - btrfs /dev/loop3 rw
12 0 0:60 / / rw - overlay overlay rw
13 12 8:7 /etc /etc/hosts rw - ext4 /dev/sdz1 rw
`
	got := ParseMounts(strings.NewReader(unraid), "/host")
	var s []string
	for _, m := range got {
		s = append(s, m.Path)
	}
	if strings.Join(s, "|") != "/mnt/cache|/mnt/disk1|/mnt/fast|/mnt/usb disk" {
		t.Errorf("%q", s)
	}
	if !got[1].Array || got[0].Array {
		t.Errorf("%+v", got)
	}
	linux := `1 0 8:2 / /host rw - ext4 /dev/sda2 rw
2 1 8:1 / /host/boot/efi rw - vfat /dev/sda1 rw
3 1 0:30 / /host/data rw - zfs tank/data rw
4 1 0:31 / /host/data/media rw - zfs tank/data/media rw
5 1 0:5 / /host/proc rw - proc proc rw
`
	s = nil
	for _, m := range ParseMounts(strings.NewReader(linux), "/host") {
		s = append(s, m.Path)
	}
	if strings.Join(s, "|") != "/|/data" {
		t.Errorf("%q", s)
	}
}

func TestSourceOf(t *testing.T) {
	m := `1 0 0:60 / / rw - overlay overlay rw
2 1 0:40 /appdata/some-folder /data rw - btrfs /dev/sdx1 rw
3 1 0:41 / /database rw - xfs /dev/other rw
`
	for p, want := range map[string]string{"/data": "/dev/sdx1", "/data/x.db": "/dev/sdx1", "/": "overlay"} {
		if got := sourceOf(strings.NewReader(m), p); got != want {
			t.Errorf("%s: %q", p, got)
		}
	}
}

func TestFast(t *testing.T) {
	sys := t.TempDir()
	disk := func(name, part, rotational string) {
		d := filepath.Join(sys, "devices", name)
		os.MkdirAll(filepath.Join(d, part), 0o755)
		os.MkdirAll(filepath.Join(d, "queue"), 0o755)
		os.WriteFile(filepath.Join(d, "queue", "rotational"), []byte(rotational+"\n"), 0o644)
		os.MkdirAll(filepath.Join(sys, "class/block"), 0o755)
		os.Symlink(filepath.Join(d, part), filepath.Join(sys, "class/block", part))
		os.Symlink(d, filepath.Join(sys, "class/block", name))
	}
	disk("nvme0n1", "nvme0n1p1", "0")
	disk("sda", "sda1", "1")
	for dev, want := range map[string]bool{"/dev/nvme0n1p1": true, "/dev/nvme0n1": true, "/dev/sda1": false, "/dev/sda": false, "/dev/mapper/x": false, "pool/data": false, "/dev/../nvme0n1": false} {
		if got := fast(sys, dev); got != want {
			t.Errorf("%s: %v", dev, got)
		}
	}
}
