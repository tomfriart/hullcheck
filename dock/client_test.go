package dock

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeC struct {
	ID, Name, Image, ImageID, State string
	Created                         int64
	Labels                          map[string]string
}

// daemon is a small stand-in for Docker on a socket.
type daemon struct {
	mu       sync.Mutex
	cs       []fakeC
	requests []string // METHOD path
	created  []map[string]any
	out      string // what a started container prints
	errOut   string
	exit     int
	stdin    []byte
	hang     bool // the container runs until it is killed
	killed   chan struct{}
	late     chan struct{} // creating takes longer than the client waits; closed when it is there
	stuck    bool          // removing fails
	events   chan string
	digest   func() (int, string)
	api      string
}

func start(t *testing.T, d *daemon) *Client {
	t.Helper()
	if d.api == "" {
		d.api = "1.56"
	}
	d.killed = make(chan struct{})
	sock := filepath.Join(t.TempDir(), "d.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: d}
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close() })
	c := New(sock, "inst1")
	c.retry = 10 * time.Millisecond
	return c
}

func (d *daemon) seen(prefix string) (n int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, r := range d.requests {
		if strings.HasPrefix(r, prefix) {
			n++
		}
	}
	return
}

func (d *daemon) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	if strings.HasPrefix(path, "/v1.") {
		path = path[strings.Index(path[1:], "/")+1:]
	}
	d.mu.Lock()
	d.requests = append(d.requests, r.Method+" "+path)
	d.mu.Unlock()
	switch {
	case path == "/version":
		fmt.Fprintf(w, `{"ApiVersion":%q}`, d.api)
	case path == "/containers/json":
		var f struct{ Label, ID []string }
		json.Unmarshal([]byte(r.URL.Query().Get("filters")), &f)
		out := []map[string]any{}
		d.mu.Lock()
		for _, c := range d.cs {
			ok := len(f.ID) == 0 || strings.HasPrefix(c.ID, f.ID[0])
			for _, l := range f.Label {
				k, v, _ := strings.Cut(l, "=")
				ok = ok && c.Labels[k] == v
			}
			if ok {
				out = append(out, map[string]any{"Id": c.ID, "Names": []string{"/" + c.Name}, "Image": c.Image, "ImageID": c.ImageID, "State": c.State, "Created": c.Created, "Labels": c.Labels})
			}
		}
		d.mu.Unlock()
		json.NewEncoder(w).Encode(out)
	case path == "/containers/create":
		var b map[string]any
		json.NewDecoder(r.Body).Decode(&b)
		id := strings.Repeat("e", 64)
		if d.late != nil {
			<-r.Context().Done()
			defer close(d.late)
		}
		labels := map[string]string{}
		for k, v := range b["Labels"].(map[string]any) {
			labels[k] = v.(string)
		}
		d.mu.Lock()
		b["name"] = r.URL.Query().Get("name")
		d.created = append(d.created, b)
		d.cs = append(d.cs, fakeC{ID: id, Name: r.URL.Query().Get("name"), Labels: labels})
		d.mu.Unlock()
		w.WriteHeader(201)
		fmt.Fprintf(w, `{"Id":%q}`, id)
	case strings.HasSuffix(path, "/attach"):
		conn, rw, _ := w.(http.Hijacker).Hijack()
		io.WriteString(conn, "HTTP/1.1 101 UPGRADED\r\nContent-Type: application/vnd.docker.raw-stream\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n")
		go func() {
			defer conn.Close()
			var b []byte
			if r.URL.Query().Get("stdin") == "1" { // a test copy gets no input
				b, _ = io.ReadAll(bufio.NewReader(rw))
			}
			d.mu.Lock()
			d.stdin = b
			d.mu.Unlock()
			frame(conn, 1, d.out)
			frame(conn, 2, d.errOut)
			if d.hang {
				<-d.killed
			}
		}()
	case strings.HasSuffix(path, "/start"):
		w.WriteHeader(204)
	case strings.HasSuffix(path, "/wait"):
		if d.hang {
			w.(http.Flusher).Flush()
			select {
			case <-d.killed:
			case <-r.Context().Done():
				return
			}
		}
		fmt.Fprintf(w, `{"StatusCode":%d}`, d.exit)
	case r.Method == "DELETE":
		id := strings.TrimPrefix(path, "/containers/")
		if d.stuck {
			w.WriteHeader(500)
			return
		}
		d.mu.Lock()
		d.requests = append(d.requests, "removed "+id+" v="+r.URL.Query().Get("v")+" force="+r.URL.Query().Get("force"))
		var keep []fakeC
		for _, c := range d.cs {
			if c.ID != id {
				keep = append(keep, c)
			}
		}
		d.cs = keep
		d.mu.Unlock()
		if d.hang {
			close(d.killed)
		}
		w.WriteHeader(204)
	case path == "/events":
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		if e, ok := <-d.events; ok {
			io.WriteString(w, e+"\n")
		} // then the connection ends, as when Docker restarts
	case strings.HasPrefix(path, "/distribution/"):
		code, body := d.digest()
		w.WriteHeader(code)
		io.WriteString(w, body)
	case strings.HasPrefix(path, "/images/"):
		io.WriteString(w, `{"Id":"sha256:a","RepoDigests":["redis@sha256:d1"],"RepoTags":["redis:latest"],"Size":146,"Created":"2026-01-02T03:04:05.123Z","Config":{"Volumes":{"/data":{}},"Env":["SECRET=1"]}}`)
	default:
		w.WriteHeader(404)
		io.WriteString(w, `{"message":"no such thing"}`)
	}
}

func frame(w io.Writer, stream byte, s string) {
	// split in the middle of a line, as Docker does
	for len(s) > 0 {
		n := min(len(s), 7)
		h := make([]byte, 8)
		h[0] = stream
		binary.BigEndian.PutUint32(h[4:], uint32(n))
		w.Write(h)
		io.WriteString(w, s[:n])
		s = s[n:]
	}
}

func own(id string) fakeC {
	return fakeC{ID: id, Name: "hullcheck-worker-1", Labels: map[string]string{OwnerLabel: "inst1"}}
}

func TestContainersLeavesOutOwn(t *testing.T) {
	d := &daemon{cs: []fakeC{{ID: "c1", Name: "redis", Image: "redis:latest", ImageID: "sha256:a", State: "running", Created: 1766500000}, own("w1"),
		{ID: "w2", Name: "hullcheck-testcopy-2", Labels: map[string]string{OwnerLabel: "another"}}}}
	got, err := start(t, d).Containers(context.Background())
	if err != nil || len(got) != 1 || got[0].Name != "redis" || got[0].Ref != "redis:latest" || got[0].ImageID != "sha256:a" || got[0].State != "running" || got[0].Born.Unix() != 1766500000 {
		t.Errorf("%+v %v", got, err)
	}
}

// The list is enough: asking for one container would return its variables, with passwords.
func TestNeverInspectsForeign(t *testing.T) {
	d := &daemon{}
	for i := range 45 {
		d.cs = append(d.cs, fakeC{ID: fmt.Sprint("c", i), Name: fmt.Sprint("n", i)})
	}
	got, err := start(t, d).Containers(context.Background())
	if err != nil || len(got) != 45 {
		t.Fatal(len(got), err)
	}
	if n := d.seen("GET /containers/"); n != 1 {
		t.Errorf("%d requests about containers, want only the list", n)
	}
}

func TestRemoveRefusesForeign(t *testing.T) {
	a, b, mine := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64)
	d := &daemon{cs: []fakeC{{ID: a, Name: "cloud"}, {ID: b, Labels: map[string]string{OwnerLabel: "another"}}, own(mine)}}
	c := start(t, d)
	for _, id := range []string{a, b, "", "c", strings.Repeat("d", 64)} {
		if err := c.Remove(context.Background(), id); !errors.Is(err, ErrNotOurs) {
			t.Errorf("%.8q: %v", id, err)
		}
	}
	if n := d.seen("DELETE"); n != 0 {
		t.Fatalf("%d containers removed", n)
	}
	if err := c.Remove(context.Background(), mine); err != nil {
		t.Error(err)
	}
	if n := d.seen("removed " + mine + " v=1 force=1"); n != 1 {
		t.Errorf("own container: %v", d.requests)
	}
}

func TestSweep(t *testing.T) {
	d := &daemon{cs: []fakeC{own(strings.Repeat("1", 64)), own(strings.Repeat("2", 64)), own(strings.Repeat("3", 64)),
		{ID: strings.Repeat("a", 64), Name: "cloud"}, {ID: strings.Repeat("b", 64), Labels: map[string]string{OwnerLabel: "another"}}}}
	n, err := start(t, d).Sweep(context.Background())
	if err != nil || n != 3 || len(d.cs) != 2 {
		t.Errorf("removed %d, left %d, %v", n, len(d.cs), err)
	}
}

// Docker can be so slow that a container appears after nobody waits for it any more.
func TestSweepTakesWhatCameTooLate(t *testing.T) {
	d := &daemon{late: make(chan struct{})}
	c := start(t, d)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, err := c.Run(ctx, Spec{Kind: "worker", Image: "app"}, nil, nil); err == nil {
		t.Error("no error")
	}
	<-d.late
	if n, err := c.Sweep(context.Background()); n != 1 || err != nil || len(d.cs) != 0 {
		t.Errorf("removed %d, left %d, %v", n, len(d.cs), err)
	}
}

func TestSweepLeavesWhatIsInUse(t *testing.T) {
	d := &daemon{hang: true, stuck: true}
	c := start(t, d)
	id, _, err := c.Start(context.Background(), Spec{Kind: "testcopy", Image: "app"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := c.Sweep(context.Background()); n != 0 || err != nil || len(d.cs) != 1 {
		t.Errorf("in use: removed %d, left %d, %v", n, len(d.cs), err)
	}
	if c.Remove(context.Background(), id) == nil {
		t.Error("removing should fail here")
	}
	d.stuck = false
	if n, err := c.Sweep(context.Background()); n != 1 || err != nil || len(d.cs) != 0 {
		t.Errorf("after a failed removal: removed %d, left %d, %v", n, len(d.cs), err)
	}
}

func dig(m map[string]any, path ...string) any {
	var v any = m
	for _, p := range path {
		mm, ok := v.(map[string]any)
		if !ok {
			return nil
		}
		v = mm[p]
	}
	return v
}

func TestTestcopySpec(t *testing.T) {
	d := &daemon{out: "hello\n"}
	c := start(t, d)
	if _, err := c.Run(context.Background(), Spec{Kind: "testcopy", Image: "sha256:a", Memory: 2 << 30, CPUs: 2, Pids: 512}, nil, nil); err != nil {
		t.Fatal(err)
	}
	b := d.created[0]
	js, _ := json.Marshal(b)
	for path, want := range map[string]string{
		"HostConfig.NetworkMode": `"none"`, "HostConfig.SecurityOpt": `["no-new-privileges"]`, "HostConfig.LogConfig": `{"Type":"none"}`,
		"HostConfig.Memory": "2147483648", "HostConfig.NanoCpus": "2000000000", "HostConfig.PidsLimit": "512",
		"Healthcheck": `{"Test":["NONE"]}`, "Env": "null", "HostConfig.Binds": "null", "HostConfig.Mounts": "null", "HostConfig.Privileged": "null", "Cmd": "null", "Entrypoint": "null",
	} {
		got, _ := json.Marshal(dig(b, strings.Split(path, ".")...))
		if string(got) != want {
			t.Errorf("%s = %s, want %s", path, got, want)
		}
	}
	if dig(b, "Labels", OwnerLabel) != "inst1" || !strings.HasPrefix(b["name"].(string), "hullcheck-testcopy-") {
		t.Errorf("not marked as ours: %s", js)
	}
}

func TestWorkerSpec(t *testing.T) {
	d := &daemon{}
	c := start(t, d)
	_, err := c.Run(context.Background(), Spec{Kind: "worker", Image: "app", Cmd: []string{"worker", "sbom"}, Locked: true, ImageMount: "sha256:a",
		Caps: []string{"DAC_READ_SEARCH"}, Binds: []Bind{{Source: "/w", Target: "/work"}, {Source: "/", Target: "/host", ReadOnly: true}}, Memory: 3 << 30}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	h, _ := json.Marshal(d.created[0]["HostConfig"])
	for _, want := range []string{`"ReadonlyRootfs":true`, `"CapDrop":["ALL"]`, `"CapAdd":["DAC_READ_SEARCH"]`, `"NetworkMode":"none"`, `"Tmpfs":{"/tmp":"size=1g"}`,
		`{"ReadOnly":true,"Source":"sha256:a","Target":"/image","Type":"image"}`, `"Source":"/w","Target":"/work","Type":"bind"`} {
		if !strings.Contains(string(h), want) {
			t.Errorf("missing %s in %s", want, h)
		}
	}
	if d.created[0]["User"] != "0" {
		t.Errorf("user %v", d.created[0]["User"])
	}
}

func TestRunPassesDataBothWays(t *testing.T) {
	d := &daemon{out: "first line\nsecond line\nno newline", errOut: "a warning", exit: 76}
	c := start(t, d)
	var lines []string
	r, err := c.Run(context.Background(), Spec{Kind: "worker", Image: "app"}, strings.NewReader("the input"), func(b []byte) { lines = append(lines, string(b)) })
	if err != nil || r.Exit != 76 || r.Stderr != "a warning" || strings.Join(lines, "|") != "first line|second line|no newline" || string(d.stdin) != "the input" {
		t.Errorf("%+v %v %q %q", r, err, lines, d.stdin)
	}
	if len(d.cs) != 0 {
		t.Error("container left behind")
	}
}

func TestCopyErrorsAreLines(t *testing.T) {
	d := &daemon{out: "started\n", errOut: "password needed\n"}
	var lines []string
	_, err := start(t, d).Run(context.Background(), Spec{Kind: "testcopy", Image: "x", ErrLines: true}, nil, func(b []byte) { lines = append(lines, string(b)) })
	if err != nil || strings.Join(lines, "|") != "started|password needed" {
		t.Errorf("%q %v", lines, err)
	}
}

func TestRunCancelledRemoves(t *testing.T) {
	d := &daemon{hang: true}
	c := start(t, d)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, err := c.Run(ctx, Spec{Kind: "worker", Image: "app"}, nil, nil); err == nil {
		t.Error("no error")
	}
	if len(d.cs) != 0 {
		t.Error("container left behind")
	}
}

func TestEventsReconnect(t *testing.T) {
	d := &daemon{events: make(chan string)}
	c := start(t, d)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch := c.Events(ctx)
	tick := func(what string) {
		t.Helper()
		select {
		case <-ch:
		case <-time.After(2 * time.Second):
			t.Fatal("no tick: " + what)
		}
	}
	tick("on connecting")
	d.events <- `{"Type":"container","Action":"start","Actor":{"Attributes":{"name":"redis"}}}`
	tick("a container started")
	tick("after reconnecting, because something may have been missed")
	d.events <- `{"Type":"container","Action":"start","Actor":{"Attributes":{"name":"hullcheck-worker-1","hullcheck.owner":"inst1"}}}`
	tick("reconnected again")
	select {
	case <-ch:
		t.Error("woken by its own worker")
	case <-time.After(100 * time.Millisecond):
	}
}

func TestImageAndDigest(t *testing.T) {
	d := &daemon{digest: func() (int, string) { return 200, `{"Descriptor":{"digest":"sha256:d2"}}` }}
	c := start(t, d)
	i, err := c.Image(context.Background(), "sha256:a")
	if err != nil || len(i.RepoDigests) != 1 || i.RepoDigests[0] != "redis@sha256:d1" || i.Ref != "redis:latest" || i.Size != 146 || i.Created.Year() != 2026 || len(i.Declared) != 1 || i.Declared[0] != "/data" {
		t.Errorf("%+v %v", i, err)
	}
	if g, err := c.RemoteDigest(context.Background(), "ghcr.io/a/b:latest"); err != nil || g != "sha256:d2" {
		t.Error(g, err)
	}
	if d.seen("GET /distribution/ghcr.io/a/b:latest/json") != 1 {
		t.Errorf("%v", d.requests)
	}
	d.digest = func() (int, string) { return 429, `{"message":"toomanyrequests: slow down"}` }
	if _, err := c.RemoteDigest(context.Background(), "x"); err == nil || !strings.Contains(err.Error(), "toomanyrequests") {
		t.Error(err)
	}
}

func TestVersionFallsBack(t *testing.T) {
	for api, modern := range map[string]bool{"1.56": true, "1.48": true, "1.47": false} {
		d := &daemon{api: api}
		c := start(t, d)
		v, err := c.Version(context.Background())
		if err != nil || v != api || c.ReadsImages() != modern {
			t.Errorf("%s: %s %v %v", api, v, c.ReadsImages(), err)
		}
	}
}
