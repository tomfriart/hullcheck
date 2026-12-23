package worker

import (
	"bufio"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Seen is what the probe saw of a test copy at one moment.
type Seen struct {
	User   string   `json:"user"` // user number
	Ports  []int    `json:"ports"`
	Loaded []string `json:"loaded"`
}

// Probe reads a copy's processes from proc, leaving out itself.
func Probe(proc string, self int) Seen {
	var s Seen
	files := map[string]bool{}
	es, _ := os.ReadDir(proc)
	first := 0
	for _, e := range es {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid == self {
			continue
		}
		if first == 0 || pid < first {
			first = pid
		}
		lines(filepath.Join(proc, e.Name(), "maps"), func(f []string) {
			if len(f) == 6 && strings.HasPrefix(f[5], "/") { // more fields: the file is deleted
				files[f[5]] = true
			}
		})
	}
	for f := range files {
		s.Loaded = append(s.Loaded, f)
	}
	slices.Sort(s.Loaded)
	users := map[string]bool{}
	for _, t := range []string{"tcp", "tcp6"} {
		lines(filepath.Join(proc, "net", t), func(f []string) {
			if len(f) < 8 || f[3] != "0A" { // 0A: waiting for connections
				return
			}
			addr, port, _ := strings.Cut(f[1], ":")
			if (len(addr) == 8 || strings.Contains(addr, "0000FFFF0000")) && strings.HasSuffix(addr, "7F") || addr == "00000000000000000000000001000000" {
				return // only reachable from inside
			}
			if n, err := strconv.ParseUint(port, 16, 16); err == nil {
				users[f[7]] = true
				if !slices.Contains(s.Ports, int(n)) {
					s.Ports = append(s.Ports, int(n))
				}
			}
		})
	}
	slices.Sort(s.Ports)
	if len(users) > 0 {
		for u := range users {
			if s.User == "" || u == "0" || s.User != "0" && u < s.User {
				s.User = u
			}
		}
		return s
	}
	lines(filepath.Join(proc, strconv.Itoa(first), "status"), func(f []string) {
		if len(f) > 1 && f[0] == "Uid:" {
			s.User = f[1]
		}
	})
	return s
}

func lines(path string, do func(fields []string)) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		do(strings.Fields(sc.Text()))
	}
}

// probe reports what a test copy does, soon after its start and then every 5
// seconds, so that something is known even when the copy ends early. It ends
// with the copy, whose process space it shares.
func probe(out io.Writer) {
	enc := json.NewEncoder(out)
	for _, wait := range []time.Duration{0, time.Second, 2 * time.Second} {
		time.Sleep(wait)
		enc.Encode(Probe("/proc", os.Getpid()))
	}
	for {
		time.Sleep(5 * time.Second)
		enc.Encode(Probe("/proc", os.Getpid()))
	}
}
