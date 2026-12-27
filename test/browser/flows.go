package main

import (
	"fmt"
	"strings"
	"time"
)

// flows uses every feature, by finger on a phone and by mouse on a desktop.
func flows(c *chrome, w, port int) {
	{
		must(c.size(w, 800))
		step := func(what string, url string, acts ...string) {
			where := fmt.Sprintf("%s, %d px", what, w)
			if url != "" {
				if err := c.visit(url); err != nil {
					fail(where, "%v", err)
					return
				}
			}
			for _, a := range acts {
				verb, rest, _ := strings.Cut(a, " ")
				var err error
				switch verb {
				case "tap":
					if err = c.until(pick(rest)); err == nil {
						err = c.tap(rest)
					}
				case "type":
					sel, text, _ := strings.Cut(rest, " <- ")
					err = c.typeIn(sel, text)
				case "see":
					err = c.until(pick(rest))
				case "gone":
					err = c.until("!" + pick(rest))
				case "is":
					err = c.until(rest)
				case "wait": // longer than the page takes to refresh itself
					time.Sleep(2500 * time.Millisecond)
				case "esc":
					err = c.key("Escape", 27)
				case "reload":
					var u string
					must(c.js("location.href", &u))
					err = c.visit(u)
				}
				if err == nil {
					var l look
					if err = c.js(audit, &l); err == nil && len(l.Bad) > 0 {
						err = fmt.Errorf("%s", strings.Join(l.Bad, "; "))
					}
				}
				if err != nil {
					fail(where, "at %q: %v", a, err)
					return
				}
			}
		}
		u := start("", port)
		step("find", u+"/", "type [data-feature=search] <- openssl", "is document.querySelectorAll('tbody tr').length > 1", "type [data-feature=search] <- CVE-0000-7002",
			"see .hit~EXSA", "type [data-feature=search] <- zzz", "see .empty", "type [data-feature=search] <- wiki", "is document.querySelectorAll('tbody tr').length === 1", "tap a~wiki", "see h1~wiki", "tap [data-feature=back]", "see h1~Overview")
		step("filter", u+"/", "tap [data-feature=only-unknown]", "is document.querySelectorAll('tbody tr').length === 1", "tap [data-feature=only-unknown]", "tap [data-feature=only-fine]", "see a~backup", "tap [data-feature=only-fine]", "tap [data-feature=show-all]", "is document.querySelectorAll('tbody tr').length === 16")
		step("scan", u+"/", "tap [data-feature=scan-all]", "see .toast", "tap nav [data-feature=queue]", "see h1~Scan queue", "see main~everything")
		step("scan one", u+"/container/media", "tap [data-feature=scan-again]", "see .toast~media")
		step("accept", u+"/container/media", "see h2~12 findings", "tap [data-feature=accept]", "see .toast~Accepted", "see h2~11 findings", "tap [data-feature=accepted]", "tap [data-feature=show-again]", "see h2~12 findings")
		step("folded away", u+"/container/cloud", "see h3~Fix now, by updating", "is !document.querySelector('details[open]')", "tap [data-feature=no-fix]", "see details[open] .c-use~%", "wait", "see details[open]", "tap [data-feature=no-fix]",
			"tap [data-feature=doubts]", "see details[open] .c-fix~Fixed in 3.0.4, this is 3.6.5", "is !document.querySelector('details[open] [data-feature=accept]')")
		step("keep an eye on", u+"/container/media", "see .advice~Keep an eye on it", "see h3~Keep an eye on")
		step("smaller edition", u+"/container/cache", "see section~example/kv:7-alpine", "see section~backup", "tap [data-feature=back]", "tap [data-feature=show-all]", "see tr~A smaller edition has 3")
		step("use not known", u+"/container/old-database", "see .c-use~Use not known", "see h3~Fix now, by replacing the image", "is ![...document.querySelectorAll('.c-fix')].some(e=>/not in an image/.test(e.textContent))", "is ![...document.querySelectorAll('.c-use')].some(e=>/Not seen/.test(e.textContent))")
		step("more findings", u+"/container/old-database", "tap [data-feature=show-all]", "is document.querySelectorAll('tbody tr').length > 50")
		step("settings", u+"/settings", "tap [data-feature=keep-free] label~20 GB", "tap [data-feature=stopped]", "tap [data-feature=smaller]", "tap [data-feature=skip-test]", "see dialog[open]", "type dialog [data-feature=find-container] <- wiki", "tap dialog label~wiki", "tap dialog button~Done",
			"see main~wiki", "tap [data-feature=save]", "see .toast~Saved", "reload", "is document.querySelector('[data-feature=keep-free] input:checked').value==='20'", "see main~wiki", "is !document.querySelector('[data-feature=stopped]').checked", "is !document.querySelector('[data-feature=smaller]').checked")
		step("unsaved", u+"/settings", "tap [data-feature=keep-free] label~5 GB", "tap nav [data-feature=history]", "see dialog[open]", "tap dialog button~Stay", "see h1~Settings", "tap nav [data-feature=history]", "tap dialog button~Leave", "see h1~History")
		step("work folder", u+"/settings", "tap [data-feature=work-folder]", "see dialog[open]", "tap dialog label~/mnt/usb", "is document.querySelector('[data-feature=folder-path]').value==='/mnt/usb/hullcheck'",
			"type [data-feature=folder-path] <- /mnt/usb/photos", "tap dialog [data-feature=use-folder]", "see dialog .error~other files", "type [data-feature=folder-path] <- /mnt/usb/scan", "tap dialog [data-feature=use-folder]", "is !document.querySelector('dialog[open]')", "see main~/mnt/usb/scan",
			"tap [data-feature=work-folder]", "see dialog[open]", "esc", "is !document.querySelector('dialog[open]')")
		step("discord", u+"/settings", "type [data-feature=webhook] <- https://example.org/", "tap [data-feature=save]", "see .error~Discord", "type [data-feature=webhook] <- https://discord.com/api/webhooks/1/x", "tap [data-feature=keep-free] label~20 GB", "wait",
			"is document.querySelector('[data-feature=webhook]').value.endsWith('/1/x')", "tap [data-feature=save]", "see .toast~Saved", "is document.querySelector('[data-feature=webhook]').value===''",
			"tap [data-feature=webhook-test]", "see .toast~demo", "tap [data-feature=webhook-remove]", "gone [data-feature=webhook-remove]")
		for _, m := range []string{"dark", "darker", "mixed"} {
			step("colours", u+"/settings", "tap [data-feature=colours] [value="+m+"]", "is document.documentElement.dataset.mode==='"+m+"'")
		}
		step("password", u+"/settings", "tap [data-feature=password]", "see dialog[open]", "type [data-feature=new-password] <- short", "tap dialog [data-feature=set-password]", "see dialog .error", "type [data-feature=new-password] <- correct horse", "tap dialog h2", "wait", "tap dialog [data-feature=set-password]",
			"see .toast", "is document.querySelector('[data-feature=password]').checked")
		must(c.call("Network.clearBrowserCookies", nil, nil))
		step("sign in", u+"/history", "see h1~hullcheck", "type [data-feature=login-password] <- nope", "tap [data-feature=login]", "see .error", "type [data-feature=login-password] <- correct horse", "tap [data-feature=login]", "see h1~History",
			"tap nav [data-feature=settings]", "tap [data-feature=password]", "see .toast", "is !document.querySelector('[data-feature=password]').checked")
		step("history", u+"/history", "tap a~cloud", "see h1~cloud")
		step("copy that never started", u+"/container/metrics", "see .deep~no command specified", "is !document.querySelector('.deep .chip')", "is !/No ports|Ran /.test(document.querySelector('.deep').textContent)")
		step("copy nobody saw", u+"/container/git", "see .deep~Not seen", "is !document.querySelector('.deep .chip')", "is !/No ports/.test(document.querySelector('.deep').textContent)")
		step("urgent without an update", u+"/container/chat", "see .advice~Protect", "see section~limit who can reach it", "see h3~Attacks are likely", "see .c-use~42%", "is !document.body.textContent.includes('nothing to do')")
		step("what is next", u+"/", "see .next~It got a new image")
		step("copies on the overview", u+"/", "tap [data-feature=show-all]", "see tr~Not started", "is ![...document.querySelectorAll('tr')].some(r=>/^(git|metrics)\b/.test(r.textContent)&&/root|no ports/.test(r.textContent))")
		f := start("first", port+1)
		step("first start", f+"/", "tap [data-feature=choose-folder]", "see dialog .chip~Suggested", "tap dialog [data-feature=use-folder]", "see .toast", "gone [data-feature=choose-folder]")
	}
}
