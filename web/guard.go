package web

import (
	"net"
	"net/http"
	"net/url"
	"strings"
)

// Guard protects a page that can start and stop containers from other web
// pages open in the same browser:
//   - cross-site changes: a page elsewhere could otherwise send a POST here;
//   - DNS rebinding: a hostile name that points itself at this address could
//     read and write as if it were this page, so only known names are accepted.
//
// It also keeps the page out of frames and from loading anything but its own files.
func Guard(next http.Handler, hosts string) http.Handler {
	known := map[string]bool{"localhost": true}
	for _, h := range strings.FieldsFunc(hosts, func(r rune) bool { return r == ',' || r == ' ' }) {
		known[strings.ToLower(h)] = true
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
		h.Set("X-Frame-Options", "DENY")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		if name := hostOnly(r.Host); net.ParseIP(name) == nil && !known[name] {
			http.Error(w, "hullcheck: unknown host name "+name+". Open it by its IP address, or add this name to ALLOWED_HOSTS in docker-compose.yml.", http.StatusMisdirectedRequest)
			return
		}
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
		default:
			if !sameOrigin(r) {
				writeErr(w, http.StatusForbidden, "This request did not come from the hullcheck page.")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func hostOnly(hostport string) string {
	h := hostport
	if hh, _, err := net.SplitHostPort(hostport); err == nil {
		h = hh
	}
	return strings.ToLower(strings.Trim(h, "[]"))
}

// sameOrigin accepts requests from this page and from tools like curl, which
// send neither header; it refuses anything a browser marks as from elsewhere.
func sameOrigin(r *http.Request) bool {
	switch r.Header.Get("Sec-Fetch-Site") {
	case "same-origin", "none":
		return true
	case "":
	default:
		return false
	}
	o := r.Header.Get("Origin")
	if o == "" {
		return true
	}
	u, err := url.Parse(o)
	return err == nil && u.Host != "" && strings.EqualFold(u.Host, r.Host)
}
