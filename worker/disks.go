package worker

import (
	"bufio"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"hullcheck/model"
)

// kinds of storage a work folder can be on; network shares, memory and
// Unraid's combined /mnt/user are left out
var diskTypes = map[string]bool{"ext2": true, "ext3": true, "ext4": true, "xfs": true, "btrfs": true, "zfs": true, "f2fs": true,
	"bcachefs": true, "reiserfs": true, "jfs": true, "fuse.mergerfs": true}

// ParseMounts picks the disks out of /proc/self/mountinfo, for a server whose
// files are mounted at root. Each disk is listed once, at its shortest path.
func ParseMounts(r io.Reader, root string) []model.Disk {
	var all []model.Disk
	sc := bufio.NewScanner(r)
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		left, right, ok := strings.Cut(sc.Text(), " - ")
		l, r := strings.Fields(left), strings.Fields(right)
		if !ok || len(l) < 5 || len(r) < 2 || !diskTypes[r[0]] || strings.HasPrefix(r[1], "/dev/loop") {
			continue
		}
		p := unescape(l[4])
		if p != root && !strings.HasPrefix(p, root+"/") {
			continue
		}
		if p = strings.TrimPrefix(p, root); p == "" {
			p = "/"
		}
		if under(p, "/boot") || under(p, "/var/lib/docker") || under(p, "/var/lib/containerd") || under(p, "/snap") {
			continue
		}
		all = append(all, model.Disk{Path: p, Source: unescape(r[1]), Array: strings.HasPrefix(r[1], "/dev/md") && strings.HasPrefix(p, "/mnt/disk")})
	}
	sort.SliceStable(all, func(i, j int) bool { return len(all[i].Path) < len(all[j].Path) })
	seen := map[string]bool{}
	var out []model.Disk
	for _, d := range all {
		dev := d.Source
		if !strings.HasPrefix(dev, "/") {
			dev, _, _ = strings.Cut(dev, "/") // the pool of a ZFS dataset
		}
		if !seen[dev] {
			seen[dev] = true
			out = append(out, d)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

func under(p, dir string) bool { return p == dir || strings.HasPrefix(p, dir+"/") }

// unescape turns \040 and the like back into the characters they stand for.
func unescape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// Holds returns the index of the disk that p is on, or -1.
func Holds(ds []model.Disk, p string) int {
	best := -1
	for i, d := range ds {
		if (d.Path == "/" || under(p, d.Path)) && (best < 0 || len(d.Path) > len(ds[best].Path)) {
			best = i
		}
	}
	return best
}

// Disks lists the server's disks with their free space.
func Disks(root string) ([]model.Disk, error) {
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	ds := ParseMounts(f, root)
	for i := range ds {
		ds[i].Free, ds[i].Total = Usage(path.Join(root, ds[i].Path))
		ds[i].Fast = !ds[i].Array && fast("/sys", ds[i].Source)
	}
	if i := Holds(ds, dockerPlace(root)); i >= 0 {
		ds[i].Docker = true
	}
	return ds, nil
}

// dockerPlace is where Docker keeps its storage; when that is a disk image,
// as on Unraid, where the image is.
func dockerPlace(root string) string {
	const dir = "/var/lib/docker"
	if f, err := os.Open("/proc/self/mountinfo"); err == nil {
		defer f.Close()
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			left, right, _ := strings.Cut(sc.Text(), " - ")
			l, r := strings.Fields(left), strings.Fields(right)
			if len(l) > 4 && len(r) > 1 && l[4] == root+dir && strings.HasPrefix(r[1], "/dev/loop") {
				if b, err := os.ReadFile("/sys/block/" + path.Base(r[1]) + "/loop/backing_file"); err == nil {
					return strings.TrimSpace(string(b))
				}
			}
		}
	}
	return dir
}

// SourceOf is the disk a folder inside this container really is on.
func SourceOf(p string) string {
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return ""
	}
	defer f.Close()
	return sourceOf(f, p)
}

func sourceOf(r io.Reader, p string) string {
	best, src := "", ""
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		left, right, _ := strings.Cut(sc.Text(), " - ")
		l, r := strings.Fields(left), strings.Fields(right)
		if len(l) < 5 || len(r) < 2 {
			continue
		}
		if m := unescape(l[4]); (m == "/" || under(p, m)) && len(m) >= len(best) {
			best, src = m, unescape(r[1])
		}
	}
	return src
}

// fast tells whether a disk has no turning parts.
func fast(sys, source string) bool {
	name, ok := strings.CutPrefix(source, "/dev/")
	if !ok || name != path.Base(name) {
		return false
	}
	dir, err := filepath.EvalSymlinks(filepath.Join(sys, "class/block", name))
	if err != nil {
		return false
	}
	b, err := os.ReadFile(filepath.Join(dir, "queue/rotational"))
	if err != nil { // a partition: ask the disk it is on
		b, err = os.ReadFile(filepath.Join(filepath.Dir(dir), "queue/rotational"))
	}
	return err == nil && strings.TrimSpace(string(b)) == "0"
}
