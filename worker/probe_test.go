package worker

import (
	"fmt"
	"slices"
	"testing"
)

const tcpHead = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"

func TestProbeParse(t *testing.T) {
	p := t.TempDir()
	write(t, p+"/1/status", "Name:\tredis-server\nUid:\t999\t999\t999\t999\n")
	write(t, p+"/1/maps", "55d0-55d1 r-xp 00000000 00:2f 1 /usr/local/bin/redis-server\n7f00-7f01 r--p 0 00:2f 2 /usr/lib/x86_64-linux-gnu/libc.so.6\n7f01-7f02 r-xp 0 00:2f 2 /usr/lib/x86_64-linux-gnu/libc.so.6\n7ffd-7ffe rw-p 0 00:00 0 [stack]\n7f03-7f04 r-xp 0 00:2f 9 /tmp/gone.so (deleted)\n7f05-7f06 r-xp 0 00:00 0 \n")
	write(t, p+"/42/status", "Name:\thullcheck\nUid:\t0\t0\t0\t0\n") // the probe itself
	write(t, p+"/42/maps", "1-2 r-xp 0 0:1 1 /usr/local/bin/hullcheck\n")
	write(t, p+"/net/tcp", tcpHead+
		"   0: 00000000:18EB 00000000:0000 0A 00000000:00000000 00:00000000 00000000   999        0 1 1\n"+
		"   1: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000   999        0 1 1\n"+ // only reachable from inside
		"   2: 0200A8C0:C001 0100A8C0:01BB 01 00000000:00000000 00:00000000 00000000   999        0 1 1\n")
	write(t, p+"/net/tcp6", tcpHead+"   0: 00000000000000000000000000000000:18EB 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000   999        0 1 1\n")
	s := Probe(p, 42)
	if s.User != "999" || !slices.Equal(s.Ports, []int{6379}) || !slices.Equal(s.Loaded, []string{"/usr/lib/x86_64-linux-gnu/libc.so.6", "/usr/local/bin/redis-server"}) {
		t.Errorf("%+v", s)
	}
}

// Many images start as root and hand over to a normal user; what counts is who answers on the network.
func TestProbeUser(t *testing.T) {
	for want, uids := range map[string][2]int{"0": {0, 0}, "911": {0, 911}} {
		p := t.TempDir()
		write(t, p+"/1/status", fmt.Sprintf("Uid:\t%d\t0\t0\t0\n", uids[0]))
		write(t, p+"/net/tcp", tcpHead+fmt.Sprintf("   0: 00000000:0050 00000000:0000 0A 0:0 00:0 0   %d        0 1 1\n", uids[1]))
		if s := Probe(p, 42); s.User != want {
			t.Errorf("user %q, want %q", s.User, want)
		}
	}
	p := t.TempDir() // nothing listens: the first program decides
	write(t, p+"/1/status", "Uid:\t1000\t1000\t1000\t1000\n")
	if s := Probe(p, 42); s.User != "1000" || len(s.Ports) != 0 {
		t.Errorf("%+v", s)
	}
}
