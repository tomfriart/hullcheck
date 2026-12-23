package alerts

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestValidate(t *testing.T) {
	for u, ok := range map[string]bool{"https://discord.com/api/webhooks/1/x": true, "https://ptb.discord.com/api/webhooks/1/x": true, "http://discord.com/api/webhooks/1/x": false,
		"https://evil.example/api/webhooks/1/x": false, "https://discord.com.evil.example/api/webhooks/1/x": false, "https://discord.com/": false, "": false, "https://u:p@discord.com/api/webhooks/1": false} {
		if (Validate(u) == nil) != ok {
			t.Errorf("%q", u)
		}
	}
}

func TestDeliverWaitsWhenDiscordSaysSo(t *testing.T) {
	n := 0
	var got map[string]any
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if n++; n == 1 {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(429)
			io.WriteString(w, `{"retry_after":0.2}`)
			return
		}
		json.NewDecoder(r.Body).Decode(&got)
		w.WriteHeader(204)
	}))
	defer s.Close()
	at := time.Now()
	if err := Deliver(context.Background(), s.URL, []Message{{Title: "t", Text: "x"}}); err != nil {
		t.Fatal(err)
	}
	if n != 2 || time.Since(at) < 200*time.Millisecond {
		t.Errorf("%d tries in %v", n, time.Since(at))
	}
	if m := got["allowed_mentions"].(map[string]any)["parse"].([]any); len(m) != 0 {
		t.Error("mentions are allowed")
	}
}

func TestDeliverHidesTheAddress(t *testing.T) {
	err := Deliver(context.Background(), "http://127.0.0.1:1/api/webhooks/1/SECRET", []Message{{Title: "t"}})
	if err == nil || strings.Contains(err.Error(), "SECRET") {
		t.Error(err)
	}
	s := httptest.NewServer(http.NotFoundHandler())
	defer s.Close()
	if err := Deliver(context.Background(), s.URL, []Message{{Title: "t"}}); err == nil || !strings.Contains(err.Error(), "404") {
		t.Error(err)
	}
}

func TestPlain(t *testing.T) {
	for in, bad := range map[string]string{"@everyone": "@everyone", "https://evil.example": "://", "[a](b)": "[a]", "**x**": "**x", "<@123>": "<@", "`x`": "`x`", "a\nb\x1b[0m": "\n"} {
		if got := plain(in); strings.Contains(strings.ReplaceAll(got, `\`+bad[:1], ""), bad) || strings.ContainsRune(got, 0x1b) {
			t.Errorf("%q → %q", in, got)
		}
	}
	if plain("libssl3t64") != "libssl3t64" || plain("CVE-2026-1") != "CVE-2026-1" {
		t.Error("ordinary names are changed")
	}
}
