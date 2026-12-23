package dock

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Bind is a folder of this server given to a worker.
type Bind struct {
	Source, Target string
	ReadOnly       bool
	Create         bool // make the folder when it is not there
}

// Spec describes a container hullcheck starts. Everything not asked for
// stays off: no network, no folders, no extra rights.
type Spec struct {
	Kind       string // worker or testcopy
	Image      string
	Cmd        []string
	Network    string // empty: none
	Join       string // share the process and network space of this container
	ImageMount string // image to open read-only at /image
	Binds      []Bind
	Caps       []string
	Locked     bool // worker lock-down: read-only, no rights but Caps, small /tmp in memory
	Memory     int64
	CPUs       float64
	Pids       int64
	ErrLines   bool // error output goes to line too
}

// Result is how a container ended.
type Result struct {
	Exit   int
	Stderr string // the last part of it
}

func (c *Client) body(s Spec, stdin bool) map[string]any {
	host := map[string]any{
		"NetworkMode": "none",
		"SecurityOpt": []string{"no-new-privileges"},
		"LogConfig":   map[string]any{"Type": "none"},
	}
	if s.Network != "" {
		host["NetworkMode"] = s.Network
	}
	if s.Join != "" {
		host["NetworkMode"], host["PidMode"] = "container:"+s.Join, "container:"+s.Join
	}
	if s.Memory > 0 {
		host["Memory"] = s.Memory
	}
	if s.CPUs > 0 {
		host["NanoCpus"] = int64(s.CPUs * 1e9)
	}
	if s.Pids > 0 {
		host["PidsLimit"] = s.Pids
	}
	if len(s.Caps) > 0 {
		host["CapAdd"] = s.Caps
	}
	var mounts []map[string]any
	if s.ImageMount != "" {
		mounts = append(mounts, map[string]any{"Type": "image", "Source": s.ImageMount, "Target": "/image", "ReadOnly": true})
	}
	for _, b := range s.Binds {
		opt := map[string]any{}
		if b.Create {
			opt["CreateMountpoint"] = true
		}
		m := map[string]any{"Type": "bind", "Source": b.Source, "Target": b.Target}
		if b.ReadOnly {
			m["ReadOnly"] = true
		}
		if len(opt) > 0 {
			m["BindOptions"] = opt
		}
		mounts = append(mounts, m)
	}
	if len(mounts) > 0 {
		host["Mounts"] = mounts
	}
	body := map[string]any{
		"Image": s.Image, "Labels": map[string]string{OwnerLabel: c.instance, "hullcheck.kind": s.Kind},
		"Healthcheck": map[string]any{"Test": []string{"NONE"}},
		"HostConfig":  host,
	}
	if len(s.Cmd) > 0 {
		body["Cmd"] = s.Cmd
	}
	if stdin {
		body["AttachStdin"], body["OpenStdin"], body["StdinOnce"] = true, true, true
	}
	if s.Locked {
		host["ReadonlyRootfs"], host["CapDrop"], host["Tmpfs"] = true, []string{"ALL"}, map[string]string{"/tmp": "size=1g"}
		body["User"] = "0"
	}
	return body
}

// Start creates and starts a container. Lines it prints go to line, until it
// ends; done is closed when all output has been read.
func (c *Client) Start(ctx context.Context, s Spec, stdin io.Reader, line func([]byte)) (id string, done <-chan struct{}, err error) {
	id, out, err := c.start(ctx, s, stdin, line)
	if err != nil {
		return "", nil, err
	}
	return id, out.done, nil
}

func (c *Client) start(ctx context.Context, s Spec, stdin io.Reader, line func([]byte)) (id string, out *output, err error) {
	b := make([]byte, 4)
	rand.Read(b)
	name := "hullcheck-" + s.Kind + "-" + hex.EncodeToString(b)
	c.use(name, "")
	res, err := c.do(ctx, "POST", "/containers/create?name="+url.QueryEscape(name), c.body(s, stdin != nil))
	if err != nil {
		c.drop(name) // Docker may still make it: Sweep finds it then
		return "", nil, err
	}
	var v struct{ Id string }
	err = json.NewDecoder(res.Body).Decode(&v)
	res.Body.Close()
	if err != nil {
		c.drop(name)
		return "", nil, err
	}
	c.use(name, v.Id)
	fail := func(err error) (string, *output, error) {
		c.cleanup(v.Id)
		return "", nil, err
	}
	conn, br, err := c.attach(ctx, v.Id, stdin != nil)
	if err != nil {
		return fail(err)
	}
	out = &output{done: make(chan struct{}), conn: conn}
	res, err = c.do(ctx, "POST", "/containers/"+v.Id+"/start", nil)
	if err != nil {
		conn.Close()
		return fail(err)
	}
	res.Body.Close()
	if stdin != nil {
		go func() {
			io.Copy(conn, stdin)
			if u, ok := conn.(*net.UnixConn); ok {
				u.CloseWrite()
			}
		}()
	}
	go out.read(br, line, s.ErrLines)
	return v.Id, out, nil
}

// output is what a container prints.
type output struct {
	done   chan struct{}
	conn   net.Conn
	stderr tail
}

// tail keeps the last 4 kB written to it.
type tail struct{ b []byte }

func (t *tail) Write(p []byte) (int, error) {
	t.b = append(t.b, p...)
	if n := len(t.b) - 4096; n > 0 {
		t.b = append([]byte(nil), t.b[n:]...)
	}
	return len(p), nil
}

// read splits Docker's stream: 8 bytes of header (which stream, how long),
// then the data.
func (o *output) read(br io.Reader, line func([]byte), errLines bool) {
	defer close(o.done)
	defer o.conn.Close()
	pr, pw := io.Pipe()
	var lines = make(chan struct{})
	go func() {
		defer close(lines)
		r := bufio.NewReaderSize(pr, 1<<16)
		for {
			b, err := r.ReadBytes('\n')
			if b = bytes.TrimRight(b, "\r\n"); len(b) > 0 && line != nil {
				line(b)
			}
			if err != nil {
				return
			}
		}
	}()
	h := make([]byte, 8)
	for {
		if _, err := io.ReadFull(br, h); err != nil {
			break
		}
		var w io.Writer = pw
		if h[0] == 2 && !errLines {
			w = &o.stderr
		}
		if _, err := io.CopyN(w, br, int64(binary.BigEndian.Uint32(h[4:]))); err != nil {
			break
		}
	}
	pw.Close()
	<-lines
}

func (c *Client) attach(ctx context.Context, id string, stdin bool) (net.Conn, *bufio.Reader, error) {
	base, err := c.base(ctx)
	if err != nil {
		return nil, nil, err
	}
	conn, err := c.dial(ctx)
	if err != nil {
		return nil, nil, unreachable(err)
	}
	in := "0"
	if stdin {
		in = "1"
	}
	conn.SetDeadline(time.Now().Add(30 * time.Second))
	fmt.Fprintf(conn, "POST %s/containers/%s/attach?stream=1&stdout=1&stderr=1&stdin=%s HTTP/1.1\r\nHost: docker\r\nConnection: Upgrade\r\nUpgrade: tcp\r\nContent-Length: 0\r\n\r\n", base, id, in)
	br := bufio.NewReader(conn)
	res, err := http.ReadResponse(br, nil)
	if err != nil {
		conn.Close()
		return nil, nil, err
	}
	if res.StatusCode != 101 && res.StatusCode != 200 {
		conn.Close()
		return nil, nil, fmt.Errorf("Docker did not attach: %s", res.Status)
	}
	conn.SetDeadline(time.Time{})
	return conn, br, nil
}

// Wait returns the exit code once the container has ended.
func (c *Client) Wait(ctx context.Context, id string) (int, error) {
	res, err := c.do(ctx, "POST", "/containers/"+id+"/wait", nil)
	if err != nil {
		return 0, err
	}
	defer res.Body.Close()
	var v struct{ StatusCode int }
	if err := json.NewDecoder(res.Body).Decode(&v); err != nil {
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		return 0, err
	}
	return v.StatusCode, nil
}

// Run starts a container, waits for it and removes it, whatever happens.
func (c *Client) Run(ctx context.Context, s Spec, stdin io.Reader, line func([]byte)) (Result, error) {
	id, out, err := c.start(ctx, s, stdin, line)
	if err != nil {
		return Result{}, err
	}
	defer c.cleanup(id)
	code, err := c.Wait(ctx, id)
	if err != nil {
		return Result{}, err
	}
	select {
	case <-out.done:
	case <-ctx.Done():
		return Result{}, ctx.Err()
	}
	return Result{Exit: code, Stderr: string(out.stderr.b)}, nil
}

// cleanup removes one of our containers even when the work was cancelled.
func (c *Client) cleanup(id string) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	c.Remove(ctx, id)
}

func (c *Client) use(name, id string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.live[name] = id
}

// drop says that a container, by name or id, is not in use any more.
func (c *Client) drop(which string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	maps.DeleteFunc(c.live, func(name, id string) bool { return name == which || id == which })
}

func (c *Client) inUse(x listed) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, n := range x.Names {
		if _, ok := c.live[strings.TrimPrefix(n, "/")]; ok {
			return true
		}
	}
	return false
}

func (c *Client) mine(ctx context.Context, id string) ([]listed, error) {
	f := map[string][]string{"label": {OwnerLabel + "=" + c.instance}}
	if id != "" {
		f["id"] = []string{id}
	}
	var l []listed
	return l, c.get(ctx, "/containers/json?all=1&"+filter(f), &l)
}

// Remove stops and removes a container, with the volumes made for it. It
// refuses every container that does not carry this installation's label.
func (c *Client) Remove(ctx context.Context, id string) error {
	if len(id) != 64 {
		return ErrNotOurs
	}
	defer c.drop(id) // also when it fails: Sweep tries again
	l, err := c.mine(ctx, id)
	if err != nil {
		return err
	}
	if len(l) != 1 || l[0].Id != id || l[0].Labels[OwnerLabel] != c.instance {
		return ErrNotOurs
	}
	res, err := c.do(ctx, "DELETE", "/containers/"+id+"?force=1&v=1", nil)
	if err != nil {
		return err
	}
	return res.Body.Close()
}

// Sweep removes our containers that are not in use: left behind by an earlier
// run, made by Docker after nobody waited any more, or not removed the first time.
func (c *Client) Sweep(ctx context.Context) (int, error) {
	l, err := c.mine(ctx, "")
	if err != nil {
		return 0, err
	}
	n := 0
	var errs []error
	for _, x := range l {
		if c.inUse(x) {
			continue
		}
		if err := c.Remove(ctx, x.Id); err != nil {
			errs = append(errs, err)
		} else {
			n++
		}
	}
	return n, errors.Join(errs...)
}
