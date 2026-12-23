// Package dock is everything hullcheck can do with Docker. It lists real
// containers and reads their images; it starts, stops and removes only
// containers it created itself.
package dock

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"hullcheck/model"
)

// OwnerLabel marks the containers this installation created.
const OwnerLabel = "hullcheck.owner"

// ErrNotOurs is returned for containers hullcheck did not create.
var ErrNotOurs = errors.New("hullcheck did not create this container, so it will not touch it")

// newest version of Docker's interface this client was written for; it is
// also the first that can open an image read-only
const wantAPI = "1.48"

// Client talks to Docker over its socket.
type Client struct {
	socket, instance string
	http             *http.Client
	retry            time.Duration

	mu   sync.Mutex
	api  string            // agreed version, empty until asked
	has  string            // what the daemon speaks
	self string            // the image hullcheck runs from
	live map[string]string // name and id of our containers that are in use
}

// New returns a client. instance tells this installation's containers from
// those of another one on the same server.
func New(socket, instance string) *Client {
	c := &Client{socket: socket, instance: instance, retry: 2 * time.Second, live: map[string]string{}}
	c.http = &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) { return c.dial(ctx) }}}
	return c
}

func (c *Client) dial(ctx context.Context) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, "unix", c.socket)
}

func minor(v string) int {
	_, m, _ := strings.Cut(v, ".")
	n, _ := strconv.Atoi(m)
	return n
}

// Version returns the version of Docker's interface.
func (c *Client) Version(ctx context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", "http://docker/version", nil)
	res, err := c.http.Do(req)
	if err != nil {
		return "", unreachable(err)
	}
	defer res.Body.Close()
	var v struct{ ApiVersion string }
	if err := json.NewDecoder(res.Body).Decode(&v); err != nil || v.ApiVersion == "" {
		return "", errors.New("Docker gave an answer hullcheck does not understand")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.has, c.api = v.ApiVersion, wantAPI
	if minor(v.ApiVersion) < minor(wantAPI) {
		c.api = v.ApiVersion
	}
	return v.ApiVersion, nil
}

// ReadsImages reports whether this Docker can open an image read-only.
func (c *Client) ReadsImages() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return minor(c.has) >= minor(wantAPI)
}

func (c *Client) base(ctx context.Context) (string, error) {
	c.mu.Lock()
	api := c.api
	c.mu.Unlock()
	if api == "" {
		if _, err := c.Version(ctx); err != nil {
			return "", err
		}
		return c.base(ctx)
	}
	return "/v" + api, nil
}

func unreachable(err error) error {
	if errors.Is(err, os.ErrPermission) {
		return errors.New("hullcheck may not use the Docker socket: check group_add in docker-compose.yml")
	}
	return fmt.Errorf("Docker cannot be reached: %w", err)
}

// do sends a request and returns the answer when its status is a success.
func (c *Client) do(ctx context.Context, method, path string, body any) (*http.Response, error) {
	base, err := c.base(ctx)
	if err != nil {
		return nil, err
	}
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://docker"+base+path, rd)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := c.http.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, unreachable(err)
	}
	if res.StatusCode >= 300 {
		defer res.Body.Close()
		var m struct{ Message string }
		json.NewDecoder(io.LimitReader(res.Body, 1<<16)).Decode(&m)
		if m.Message == "" {
			m.Message = res.Status
		}
		return nil, errors.New(m.Message)
	}
	return res, nil
}

func (c *Client) get(ctx context.Context, path string, v any) error {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	res, err := c.do(ctx, "GET", path, nil)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	return json.NewDecoder(res.Body).Decode(v)
}

type listed struct {
	Id, Image, ImageID, State string
	Created                   int64
	Names                     []string
	Labels                    map[string]string
}

// Containers lists the real containers, without hullcheck's own workers and
// test copies. It uses only Docker's list, which has no variables in it.
func (c *Client) Containers(ctx context.Context) ([]model.Container, error) {
	var l []listed
	if err := c.get(ctx, "/containers/json?all=1", &l); err != nil {
		return nil, err
	}
	var out []model.Container
	for _, x := range l {
		if _, ours := x.Labels[OwnerLabel]; ours || len(x.Names) == 0 {
			continue
		}
		out = append(out, model.Container{Name: strings.TrimPrefix(x.Names[0], "/"), ID: x.Id, Ref: x.Image, ImageID: x.ImageID, State: x.State, Born: time.Unix(x.Created, 0)})
	}
	return out, nil
}

// SelfImage finds the image hullcheck itself runs from, for its workers.
func (c *Client) SelfImage(ctx context.Context) string {
	c.mu.Lock()
	self := c.self
	c.mu.Unlock()
	if self != "" {
		return self
	}
	if h, err := os.Hostname(); err == nil && len(h) == 12 {
		if cs, err := c.Containers(ctx); err == nil {
			for _, x := range cs {
				if strings.HasPrefix(x.ID, h) {
					c.mu.Lock()
					c.self = x.ImageID
					c.mu.Unlock()
					return x.ImageID
				}
			}
		}
	}
	if v := os.Getenv("HULLCHECK_IMAGE"); v != "" {
		return v
	}
	return "hullcheck:local"
}

// Image returns what Docker knows about an image.
func (c *Client) Image(ctx context.Context, id string) (model.Image, error) {
	var v struct {
		Id                    string
		RepoDigests, RepoTags []string
		Size                  int64
		Created               time.Time
		Config                struct{ Volumes map[string]struct{} }
	}
	if err := c.get(ctx, "/images/"+id+"/json", &v); err != nil {
		return model.Image{}, err
	}
	i := model.Image{ID: v.Id, Size: v.Size, Created: v.Created, RepoDigests: v.RepoDigests}
	if len(v.RepoTags) > 0 {
		i.Ref = v.RepoTags[0]
	}
	for p := range v.Config.Volumes {
		i.Declared = append(i.Declared, p)
	}
	slices.Sort(i.Declared)
	return i, nil
}

// RemoteDigest asks the registry which image a name stands for now. Nothing
// is downloaded.
func (c *Client) RemoteDigest(ctx context.Context, ref string) (string, error) {
	var v struct{ Descriptor struct{ Digest string } }
	if err := c.get(ctx, "/distribution/"+ref+"/json", &v); err != nil {
		return "", err
	}
	if v.Descriptor.Digest == "" {
		return "", errors.New("the registry gave no answer hullcheck understands")
	}
	return v.Descriptor.Digest, nil
}

// SaveImage streams an image as a tar file, for a Docker too old to open
// images read-only.
func (c *Client) SaveImage(ctx context.Context, id string) (io.ReadCloser, error) {
	res, err := c.do(ctx, "GET", "/images/"+id+"/get", nil)
	if err != nil {
		return nil, err
	}
	return res.Body, nil
}

func filter(m map[string][]string) string {
	b, _ := json.Marshal(m)
	return "filters=" + url.QueryEscape(string(b))
}

// Events ticks when a real container is created, started, renamed or
// removed, and each time the connection to Docker is made, because something
// may have been missed before that. It reconnects by itself.
func (c *Client) Events(ctx context.Context) <-chan struct{} {
	out := make(chan struct{}, 1)
	tick := func() {
		select {
		case out <- struct{}{}:
		default:
		}
	}
	listen := func() {
		res, err := c.do(ctx, "GET", "/events?"+filter(map[string][]string{"type": {"container"}, "event": {"create", "start", "rename", "destroy"}}), nil)
		if err != nil {
			return
		}
		defer res.Body.Close()
		tick()
		dec := json.NewDecoder(res.Body)
		for {
			var e struct {
				Actor struct{ Attributes map[string]string }
			}
			if dec.Decode(&e) != nil {
				return
			}
			if _, ours := e.Actor.Attributes[OwnerLabel]; !ours {
				tick()
			}
		}
	}
	go func() {
		for ctx.Err() == nil {
			listen()
			select {
			case <-ctx.Done():
			case <-time.After(c.retry):
			}
		}
	}()
	return out
}
