// Package alerts tells about findings on Discord.
package alerts

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// Message is one message in the channel.
type Message struct {
	Title, Text string
	Colour      int
}

const (
	red    = 0xC41F38
	amber  = 0xF2B632
	indigo = 0x3D4FD1
)

// Validate checks that u is the address of a Discord webhook.
func Validate(u string) error {
	p, err := url.Parse(u)
	if err == nil && p.Scheme == "https" && p.User == nil && p.Port() == "" && strings.HasPrefix(p.Path, "/api/webhooks/") {
		if h := p.Hostname(); h == "discord.com" || h == "discordapp.com" || strings.HasSuffix(h, ".discord.com") {
			return nil
		}
	}
	return errors.New("The Discord address must look like https://discord.com/api/webhooks/…")
}

// plain makes text from an image harmless: no mentions, links or layout.
func plain(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case unicode.IsControl(r):
			b.WriteByte(' ')
		case strings.ContainsRune("\\`*_~|[]()<>#", r):
			b.WriteByte('\\')
			b.WriteRune(r)
		case r == '@' || r == ':':
			b.WriteRune(r)
			b.WriteRune('\u200b')
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func short(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}

func (m Message) body() []byte {
	b, _ := json.Marshal(map[string]any{
		"username":         "hullcheck",
		"embeds":           []any{map[string]any{"title": short(m.Title, 250), "description": short(m.Text, 3900), "color": m.Colour}},
		"allowed_mentions": map[string]any{"parse": []string{}},
	})
	return b
}

var client = &http.Client{Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

// Deliver posts the messages, waiting when Discord asks for that. Errors
// never contain the address, because who has it can post in the channel.
func Deliver(ctx context.Context, webhook string, msgs []Message) error {
	for _, m := range msgs {
		if err := post(ctx, webhook, m.body()); err != nil {
			return err
		}
	}
	return nil
}

func post(ctx context.Context, webhook string, body []byte) error {
	for try := 0; ; try++ {
		req, err := http.NewRequestWithContext(ctx, "POST", webhook, bytes.NewReader(body))
		if err != nil {
			return errors.New("The Discord address is not valid.")
		}
		req.Header.Set("Content-Type", "application/json")
		res, err := client.Do(req)
		if err != nil {
			var ue *url.Error
			if errors.As(err, &ue) {
				err = ue.Err
			}
			return fmt.Errorf("Discord could not be reached: %s", strings.ReplaceAll(err.Error(), webhook, "…"))
		}
		b, _ := io.ReadAll(io.LimitReader(res.Body, 1<<16))
		res.Body.Close()
		switch {
		case res.StatusCode/100 == 2:
			return nil
		case res.StatusCode == 404 || res.StatusCode == 401:
			return fmt.Errorf("Discord does not know this webhook (any more), it answered %d.", res.StatusCode)
		case res.StatusCode != 429 || try >= 4:
			return fmt.Errorf("Discord answered with error %d.", res.StatusCode)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(retryAfter(res.Header, b)):
		}
	}
}

func retryAfter(h http.Header, body []byte) time.Duration {
	var r struct {
		RetryAfter float64 `json:"retry_after"`
	}
	d := time.Second
	if json.Unmarshal(body, &r) == nil && r.RetryAfter > 0 {
		d = time.Duration(r.RetryAfter * float64(time.Second))
	} else if s, err := strconv.ParseFloat(h.Get("Retry-After"), 64); err == nil && s > 0 {
		d = time.Duration(s * float64(time.Second))
	}
	return min(d, time.Minute)
}

// Test sends a message that shows the address works.
func Test(ctx context.Context, webhook string) error {
	return Deliver(ctx, webhook, []Message{{Title: "This is a test", Text: "hullcheck can reach this channel.", Colour: indigo}})
}
