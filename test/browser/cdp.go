// Command browser opens every page of the demo in Chrome, on phone and
// desktop sizes, and fails when something is missing, cut off, too small to
// tap, hard to read or out of reach of the keyboard.
package main

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// chrome talks to a browser over a pipe; no library is needed for that.
type chrome struct {
	cmd  *exec.Cmd
	w    io.Writer
	mu   sync.Mutex
	n    int
	wait map[int]chan reply
	sess string
	errs []string // script errors and refused files
}

type reply struct {
	ID     int             `json:"id"`
	Method string          `json:"method"`
	Result json.RawMessage `json:"result"`
	Params json.RawMessage `json:"params"`
	Error  *struct{ Message string }
}

var profiles atomic.Int32

func open(bin string) (*chrome, error) {
	inR, inW, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	c := &chrome{w: inW, wait: map[int]chan reply{}}
	c.cmd = exec.Command(bin, "--headless=new", "--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage", "--hide-scrollbars", "--remote-debugging-pipe",
		"--no-first-run", "--disable-background-networking", fmt.Sprintf("--user-data-dir=/tmp/profile%d", profiles.Add(1)))
	c.cmd.ExtraFiles = []*os.File{inR, outW}
	if err := c.cmd.Start(); err != nil {
		return nil, err
	}
	outW.Close()
	go func() {
		r := bufio.NewReaderSize(outR, 1<<20)
		for {
			b, err := r.ReadBytes(0)
			if err != nil {
				return
			}
			var m reply
			if json.Unmarshal(b[:len(b)-1], &m) != nil {
				continue
			}
			c.mu.Lock()
			if ch := c.wait[m.ID]; ch != nil && m.Method == "" {
				ch <- m
				delete(c.wait, m.ID)
			}
			switch m.Method {
			case "Runtime.exceptionThrown":
				c.errs = append(c.errs, "script error: "+short(string(m.Params)))
			case "Log.entryAdded":
				// Chrome sometimes reports a good icon as broken when a page is left at once; main checks the icon itself.
				if s := string(m.Params); strings.Contains(s, `"level":"error"`) && !strings.Contains(s, "/api/containers/gone") && !strings.Contains(s, "status of 401") && !strings.Contains(s, "status of 400") && !strings.Contains(s, "status of 502") && !strings.Contains(s, "icon from the Manifest") {
					c.errs = append(c.errs, "browser error: "+short(s))
				}
			}
			c.mu.Unlock()
		}
	}()
	var t struct{ TargetID string }
	if err := c.call("Target.createTarget", map[string]any{"url": "about:blank"}, &t); err != nil {
		return nil, err
	}
	var s struct{ SessionID string }
	if err := c.call("Target.attachToTarget", map[string]any{"targetId": t.TargetID, "flatten": true}, &s); err != nil {
		return nil, err
	}
	c.sess = s.SessionID
	for _, m := range []string{"Page.enable", "Runtime.enable", "Log.enable"} {
		if err := c.call(m, nil, nil); err != nil {
			return nil, err
		}
	}
	return c, nil
}

func short(s string) string { return s[:min(len(s), 500)] }

func (c *chrome) call(method string, params any, out any) error {
	ch := make(chan reply, 1)
	c.mu.Lock()
	c.n++
	c.wait[c.n] = ch
	m := map[string]any{"id": c.n, "method": method}
	if params != nil {
		m["params"] = params
	}
	if c.sess != "" {
		m["sessionId"] = c.sess
	}
	b, _ := json.Marshal(m)
	c.w.Write(append(b, 0))
	c.mu.Unlock()
	select {
	case r := <-ch:
		if r.Error != nil {
			return fmt.Errorf("%s: %s", method, r.Error.Message)
		}
		if out != nil {
			return json.Unmarshal(r.Result, out)
		}
		return nil
	case <-time.After(20 * time.Second):
		return fmt.Errorf("%s: the browser does not answer", method)
	}
}

// js runs an expression in the page and returns its value.
func (c *chrome) js(expr string, out any) error {
	var r struct {
		Result struct {
			Value json.RawMessage `json:"value"`
		} `json:"result"`
		ExceptionDetails *struct {
			Exception struct{ Description string }
		} `json:"exceptionDetails"`
	}
	if err := c.call("Runtime.evaluate", map[string]any{"expression": expr, "awaitPromise": true, "returnByValue": true}, &r); err != nil {
		return err
	}
	if r.ExceptionDetails != nil {
		return fmt.Errorf("in the page: %s", short(r.ExceptionDetails.Exception.Description))
	}
	if out != nil && len(r.Result.Value) > 0 {
		return json.Unmarshal(r.Result.Value, out)
	}
	return nil
}

// until waits for an expression to become true.
func (c *chrome) until(expr string) error {
	for range 75 {
		var ok bool
		if err := c.js("!!("+expr+")", &ok); err == nil && ok {
			return nil
		}
		time.Sleep(40 * time.Millisecond)
	}
	return fmt.Errorf("never became true: %s", expr)
}

func (c *chrome) size(w, h int) error {
	phone := w <= 760
	if err := c.call("Emulation.setDeviceMetricsOverride", map[string]any{"width": w, "height": h, "deviceScaleFactor": 1, "mobile": phone}, nil); err != nil {
		return err
	}
	return c.call("Emulation.setTouchEmulationEnabled", map[string]any{"enabled": phone}, nil)
}

func (c *chrome) visit(url string) error {
	if err := c.call("Page.navigate", map[string]any{"url": url}, nil); err != nil {
		return err
	}
	return c.until(`document.readyState==="complete" && document.querySelector("main[aria-busy=false] h1")`)
}

// tap presses on an element the way a finger or a mouse does, so something
// lying on top of it is noticed.
func (c *chrome) tap(sel string) error {
	var p struct {
		X, Y  float64
		Phone bool
		Why   string
	}
	err := c.js(`(async()=>{const e=`+pick(sel)+`; if(!e) return {why:"is not there"};
		e.scrollIntoView({block:"center"}); await new Promise(r=>requestAnimationFrame(()=>requestAnimationFrame(r)));
		const r=e.getBoundingClientRect(), x=r.x+r.width/2, y=r.y+r.height/2, t=document.elementFromPoint(x,y);
		const l=e.closest("label"); if(!t||!(e.contains(t)||t.contains(e)||l&&l.contains(t))) return {why:"is covered by "+(t?t.outerHTML.slice(0,120):"nothing")};
		return {x,y,phone:innerWidth<=760}})()`, &p)
	if err != nil {
		return err
	}
	if p.Why != "" {
		return fmt.Errorf("%s %s", sel, p.Why)
	}
	if p.Phone {
		pt := []map[string]any{{"x": p.X, "y": p.Y}}
		if err := c.call("Input.dispatchTouchEvent", map[string]any{"type": "touchStart", "touchPoints": pt}, nil); err != nil {
			return err
		}
		return c.call("Input.dispatchTouchEvent", map[string]any{"type": "touchEnd", "touchPoints": []any{}}, nil)
	}
	for _, t := range []string{"mousePressed", "mouseReleased"} {
		if err := c.call("Input.dispatchMouseEvent", map[string]any{"type": t, "x": p.X, "y": p.Y, "button": "left", "clickCount": 1}, nil); err != nil {
			return err
		}
	}
	return nil
}

// pick finds a visible element by selector, or by selector and text: "button=Save".
func pick(sel string) string {
	q, text, _ := strings.Cut(sel, "~")
	a, _ := json.Marshal(q)
	b, _ := json.Marshal(text)
	return fmt.Sprintf(`[...document.querySelectorAll(%s)].find(e=>e.checkVisibility()&&e.textContent.includes(%s))`, a, b)
}

func (c *chrome) typeIn(sel, text string) error {
	if err := c.tap(sel); err != nil {
		return err
	}
	if err := c.js(pick(sel)+`.select()`, nil); err != nil {
		return err
	}
	return c.call("Input.insertText", map[string]any{"text": text}, nil)
}

func (c *chrome) key(k string, code int) error {
	for _, t := range []string{"rawKeyDown", "keyUp"} {
		if err := c.call("Input.dispatchKeyEvent", map[string]any{"type": t, "key": k, "code": k, "windowsVirtualKeyCode": code}, nil); err != nil {
			return err
		}
	}
	return nil
}

func (c *chrome) picture(file string, full bool) error {
	var r struct{ Data string }
	p := map[string]any{"format": "png"}
	if full {
		var h float64
		var w float64
		c.js("document.documentElement.scrollHeight", &h)
		c.js("innerWidth", &w)
		p["captureBeyondViewport"] = true
		p["clip"] = map[string]any{"x": 0, "y": 0, "width": w, "height": min(h, 5000), "scale": 1}
	}
	if err := c.call("Page.captureScreenshot", p, &r); err != nil {
		return err
	}
	b, err := base64.StdEncoding.DecodeString(r.Data)
	if err != nil {
		return err
	}
	return os.WriteFile(file, b, 0o644)
}
