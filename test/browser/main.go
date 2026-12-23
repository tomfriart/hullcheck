package main

import (
	_ "embed"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

//go:embed audit.js
var audit string

type look struct {
	Bad      []string
	Features []string
}

var (
	failed  int
	failing sync.Mutex
)

func fail(where string, format string, a ...any) {
	failing.Lock()
	defer failing.Unlock()
	failed++
	fmt.Printf("FAIL %s: %s\n", where, fmt.Sprintf(format, a...))
}

func must(err error) {
	if err != nil {
		fmt.Println("FAIL", err)
		os.Exit(1)
	}
}

// start runs a demo server and returns its address.
func start(state string, port int) string {
	c := exec.Command("/hullcheck", "demo", state)
	c.Env = append(os.Environ(), fmt.Sprintf("LISTEN=127.0.0.1:%d", port))
	must(c.Start())
	url := fmt.Sprintf("http://127.0.0.1:%d", port)
	for range 400 {
		if r, err := http.Get(url + "/healthz"); err == nil {
			r.Body.Close()
			return url
		}
		time.Sleep(50 * time.Millisecond)
	}
	must(fmt.Errorf("the demo %q does not start", state))
	return ""
}

const browser = "/usr/bin/chromium-browser"

func main() {
	pictures := os.Getenv("PICTURES")
	only := os.Getenv("ONLY") // pages, keys or flows
	probe, err := open(browser)
	must(err)
	must(probe.size(390, 844))
	if err := probe.visit(start("", 9099) + "/"); err != nil {
		must(fmt.Errorf("the overview does not even open: %v %v", err, probe.errs))
	}
	if err := probe.js(`(async()=>{const i=new Image(); i.src="/icon.svg"; await i.decode()})()`, nil); err != nil {
		must(fmt.Errorf("the icon is not a picture: %v", err))
	}
	probe.cmd.Process.Kill()

	var all sync.WaitGroup
	run := func(what string, f func(c *chrome)) {
		if !strings.Contains(what, only) {
			return
		}
		all.Add(1)
		go func() {
			defer all.Done()
			c, err := open(browser)
			must(err)
			defer c.cmd.Process.Kill()
			t := time.Now()
			f(c)
			c.mu.Lock()
			for _, e := range c.errs {
				fail(what, "%s", e)
			}
			c.mu.Unlock()
			fmt.Printf("%s: %.0f s\n", what, time.Since(t).Seconds())
		}()
	}
	addresses()
	if pictures != "" && (only == "" || only == "readme") {
		run("readme", func(c *chrome) { readme(c, pictures) })
	}
	for part := range 3 {
		run(fmt.Sprint("pages ", part+1), func(c *chrome) { pages(c, pictures, part, 3) })
	}
	for i, w := range []int{390, 1360} {
		run(fmt.Sprint("keys ", w), func(c *chrome) { keys(c, w, 9110+i) })
	}
	for i, w := range []int{360, 1360} {
		run(fmt.Sprint("flows ", w), func(c *chrome) { flows(c, w, 9120+10*i) })
	}
	all.Wait()
	if only == "" || only == "pages" {
		compare()
	}
	if failed > 0 {
		fmt.Printf("%d problems\n", failed)
		os.Exit(1)
	}
	fmt.Println("ok: every page works on phone and desktop sizes")
}

type place struct{ state, path, name string }

var places = []place{{"", "/", "overview"}, {"", "/container/cloud", "container-changed"}, {"", "/container/old-database", "container-many"}, {"", "/container/broken-image", "container-unread"},
	{"", "/container/a-container-with-quite-a-long-name-for-small-screens", "container-long"}, {"", "/container/proxy", "container-fine"}, {"", "/container/gone", "container-gone"},
	{"", "/queue", "queue"}, {"", "/history", "history"}, {"", "/settings", "settings"},
	{"first", "/", "first"}, {"first", "/history", "first-history"}, {"empty", "/", "empty"}, {"docker", "/", "docker"}, {"oldlist", "/", "oldlist"}, {"noroom", "/queue", "noroom"}, {"login", "/", "login"}}

var (
	base   = map[string]string{}
	seen   = map[bool]map[string]bool{true: {}, false: {}} // features found on a phone, and on a desktop
	seenMu sync.Mutex
)

func addresses() {
	for i, s := range []string{"", "first", "empty", "docker", "oldlist", "noroom", "login"} {
		base[s] = start(s, 9100+i)
	}
}

// pages looks at its share of the pages, in each size and colour mode.
func pages(c *chrome, pictures string, part, parts int) {
	for i, p := range places {
		if i%parts != part {
			continue
		}
		at := map[int][]string{}
		for _, mode := range []string{"mixed", "dark", "darker"} {
			for _, w := range []int{320, 360, 390, 768, 1024, 1360} {
				if mode != "mixed" && w != 390 && w != 1360 {
					continue
				}
				where := fmt.Sprintf("%s %d px %s", p.name, w, mode)
				must(c.size(w, map[bool]int{true: 844, false: 900}[w <= 760]))
				err := c.visit(base[p.state] + p.path)
				if err == nil && mode != "mixed" {
					must(c.js(`localStorage.setItem("mode","`+mode+`")`, nil))
					err = c.visit(base[p.state] + p.path)
				}
				var l look
				if err == nil {
					err = c.js(audit, &l)
				}
				if err != nil {
					fail(where, "%v", err)
					continue
				}
				for _, b := range l.Bad {
					fail(where, "%s", b)
				}
				if mode == "mixed" {
					at[w] = l.Features
				}
				if pictures != "" && (w == 390 || w == 1360) {
					must(c.picture(filepath.Join(pictures, fmt.Sprintf("%s-%d-%s.png", p.name, w, mode)), true))
				}
			}
		}
		must(c.js(`localStorage.clear()`, nil))
		seenMu.Lock()
		for w, f := range at {
			for _, x := range f {
				seen[w <= 760][x] = true
			}
			// the colours and the list's age are in the menu of a desktop
			// page, and in Settings and Queue on a phone
			strip := func(l []string) []string {
				return slices.DeleteFunc(slices.Clone(l), func(s string) bool { return s == "colours" || s == "list-age" })
			}
			if a, b := strip(f), strip(at[1360]); !slices.Equal(a, b) {
				fail(p.name, "%d px has %v, 1360 px has %v", w, a, b)
			}
		}
		seenMu.Unlock()
	}
}

// readme takes the pictures for the README.
func readme(c *chrome, dir string) {
	for _, p := range []struct {
		name, path, mode string
		w, h             int
	}{{"overview", "/", "mixed", 1360, 980}, {"container", "/container/cloud", "dark", 1360, 980}, {"settings", "/settings", "darker", 1360, 980}, {"phone-overview", "/", "mixed", 390, 844}, {"phone-container", "/container/cloud", "dark", 390, 844}, {"phone-settings", "/settings", "darker", 390, 844}} {
		must(c.size(p.w, p.h))
		must(c.visit(base[""] + p.path))
		must(c.js(`localStorage.setItem("mode","`+p.mode+`")`, nil))
		must(c.visit(base[""] + p.path))
		must(c.picture(filepath.Join(dir, "readme-"+p.name+".png"), false))
	}
}

// compare fails when a phone lacks something a desktop has.
func compare() {
	for x := range seen[false] {
		if !seen[true][x] {
			fail("phone", "nowhere to be found: %s", x)
		}
	}
	if n := len(seen[true]); n < 35 {
		fail("features", "only %d are marked", n)
	}
	fmt.Printf("%d features, all on a phone too\n", len(seen[true]))
}

// keys walks through the pages with the Tab key.
func keys(c *chrome, w, port int) {
	url := start("", port)
	for _, path := range []string{"/", "/container/cloud", "/queue", "/history", "/settings"} {
		where := fmt.Sprintf("%s %d px by keyboard", path, w)
		must(c.size(w, 844))
		if err := c.visit(url + path); err != nil {
			fail(where, "%v", err)
			continue
		}
		for range 250 {
			must(c.key("Tab", 9))
			var r struct {
				Again bool
				Bad   string
			}
			must(c.js(`(()=>{const e=document.activeElement; if(!e||e===document.body) return {again:!!window.tabbed};
					window.tabbed??=new Set(); if(window.tabbed.has(e)) return {again:true}; window.tabbed.add(e);
					const r=e.getBoundingClientRect(), s=getComputedStyle(e), a=getComputedStyle(e,"::after"), n=(e.dataset.feature||"")+" "+e.outerHTML.slice(0,90);
					if(!(s.outlineStyle!=="none"&&parseFloat(s.outlineWidth)>=2)&&!(a.outlineStyle!=="none"&&parseFloat(a.outlineWidth)>=2)) return {bad:"no visible focus: "+n};
					const x=Math.min(innerWidth-1,Math.max(0,r.x+r.width/2)), y=r.y+Math.min(r.height/2,20), t=document.elementFromPoint(x,y);
					if(!t||!(e.contains(t)||t.contains(e)||e.closest("label")?.contains(t))) return {bad:"hidden while it has the focus: "+n+" behind "+(t?t.outerHTML.slice(0,90):"the edge")};
					return {}})()`, &r))
			if r.Bad != "" {
				fail(where, "%s", r.Bad)
			}
			if r.Again {
				break
			}
		}
		var missed []string
		must(c.js(`[...document.querySelectorAll("a[href],button,input,select,summary")].filter(e=>e.checkVisibility({visibilityProperty:true})&&!e.disabled&&!window.tabbed?.has(e)&&!(e.type==="radio")).map(e=>e.outerHTML.slice(0,100))`, &missed))
		for _, m := range missed {
			fail(where, "cannot be reached: %s", m)
		}
	}
}
