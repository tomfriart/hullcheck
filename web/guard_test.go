package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestGuard(t *testing.T) {
	h := Guard(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("in")) }), "hull.lan, other.lan")
	cases := []struct {
		name, method, host string
		hdr                map[string]string
		want               int
	}{
		{"by address", "GET", "192.0.2.5:8087", nil, 200},
		{"by IPv6 address", "GET", "[fd00::5]:8087", nil, 200},
		{"hostile name", "GET", "evil.example", nil, 421},
		{"known name", "GET", "hull.lan", nil, 200},
		{"known name, other case and port", "GET", "Hull.LAN:8087", nil, 200},
		{"cross-site change", "POST", "192.0.2.5:8087", map[string]string{"Sec-Fetch-Site": "cross-site"}, 403},
		{"other port on this machine", "POST", "192.0.2.5:8087", map[string]string{"Sec-Fetch-Site": "same-site"}, 403},
		{"change from this page", "POST", "192.0.2.5:8087", map[string]string{"Sec-Fetch-Site": "same-origin"}, 200},
		{"old browser, other origin", "PUT", "192.0.2.5:8087", map[string]string{"Origin": "http://evil.example"}, 403},
		{"old browser, this origin", "PUT", "192.0.2.5:8087", map[string]string{"Origin": "http://192.0.2.5:8087"}, 200},
		{"command line", "DELETE", "192.0.2.5:8087", nil, 200},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := httptest.NewRequest(c.method, "/x", nil)
			r.Host = c.host
			for k, v := range c.hdr {
				r.Header.Set(k, v)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != c.want {
				t.Errorf("got %d, want %d", w.Code, c.want)
			}
			if got := w.Header().Get("X-Frame-Options"); got != "DENY" {
				t.Errorf("X-Frame-Options %q", got)
			}
			if got := w.Header().Get("Content-Security-Policy"); !strings.HasPrefix(got, "default-src 'self'") {
				t.Errorf("CSP %q", got)
			}
		})
	}
}

func TestHealth(t *testing.T) {
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/healthz", nil)
	r.Host = "localhost"
	New(Deps{}).ServeHTTP(w, r)
	if w.Code != 200 || w.Body.String() != "ok" {
		t.Errorf("%d %q", w.Code, w.Body.String())
	}
}
