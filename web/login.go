package web

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
)

const (
	cookie     = "hullcheck_session"
	stay       = 30 * 24 * time.Hour
	maxTries   = 5
	triesCount = time.Minute
)

// sign seals a session's end time with a secret of this installation and the
// present password, so a new password ends every session.
func (s *server) sign(until string) (string, error) {
	secret, err := s.Store.Get("secret")
	if err != nil {
		return "", err
	}
	if secret == "" {
		b := make([]byte, 32)
		rand.Read(b)
		secret = hex.EncodeToString(b)
		if err := s.Store.Set("secret", secret); err != nil {
			return "", err
		}
	}
	pass, err := s.Store.Get("password")
	if err != nil {
		return "", err
	}
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte(until + "|" + pass))
	return hex.EncodeToString(m.Sum(nil)), nil
}

func (s *server) letIn(w http.ResponseWriter) error {
	until := strconv.FormatInt(s.Now().Add(stay).Unix(), 10)
	sig, err := s.sign(until)
	if err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{Name: cookie, Value: until + "." + sig, Path: "/", MaxAge: int(stay.Seconds()), HttpOnly: true, SameSite: http.SameSiteStrictMode})
	return nil
}

func (s *server) isIn(r *http.Request) bool {
	c, err := r.Cookie(cookie)
	if err != nil {
		return false
	}
	until, sig, _ := strings.Cut(c.Value, ".")
	want, err := s.sign(until)
	if err != nil || !hmac.Equal([]byte(sig), []byte(want)) {
		return false
	}
	n, err := strconv.ParseInt(until, 10, 64)
	return err == nil && s.Now().Unix() < n
}

// members lets only a signed-in browser through, when a password is set.
func (s *server) members(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pass, err := s.Store.Get("password")
		if err != nil {
			oops(w, err)
			return
		}
		if pass != "" && !s.isIn(r) {
			writeErr(w, http.StatusUnauthorized, "Sign in first.")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *server) login(w http.ResponseWriter, r *http.Request) {
	var v struct{ Password string }
	if !read(w, r, &v) {
		return
	}
	s.mu.Lock()
	recent := s.tries[:0]
	for _, t := range s.tries {
		if s.Now().Sub(t) < triesCount {
			recent = append(recent, t)
		}
	}
	s.tries = recent
	blocked := len(s.tries) >= maxTries
	if !blocked {
		s.tries = append(s.tries, s.Now()) // counted before checking, so tries at the same moment count too
	}
	s.mu.Unlock()
	if blocked {
		writeErr(w, http.StatusTooManyRequests, "Too many wrong passwords. Wait a minute.")
		return
	}
	pass, err := s.Store.Get("password")
	if err != nil {
		oops(w, err)
		return
	}
	if pass != "" && bcrypt.CompareHashAndPassword([]byte(pass), []byte(v.Password)) != nil {
		writeErr(w, http.StatusUnauthorized, "That is not the password.")
		return
	}
	s.mu.Lock()
	s.tries = nil
	s.mu.Unlock()
	if err := s.letIn(w); err != nil {
		oops(w, err)
		return
	}
	done(w)
}

func (s *server) savePassword(w http.ResponseWriter, r *http.Request) {
	var v struct{ Password string }
	if !read(w, r, &v) {
		return
	}
	hash := ""
	if v.Password != "" {
		if n := len(v.Password); n < 8 || n > 72 {
			writeErr(w, http.StatusBadRequest, "Use a password of 8 to 72 characters.")
			return
		}
		b, err := bcrypt.GenerateFromPassword([]byte(v.Password), bcrypt.DefaultCost)
		if err != nil {
			oops(w, err)
			return
		}
		hash = string(b)
	}
	if err := s.Store.Set("password", hash); err != nil {
		oops(w, err)
		return
	}
	if hash != "" {
		if err := s.letIn(w); err != nil {
			oops(w, err)
			return
		}
	}
	done(w)
}
