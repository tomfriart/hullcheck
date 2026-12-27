// The page of hullcheck. Everything on it is built with h(), never from text
// as HTML, because names and messages come from images nobody has checked.

/* ---------- building and refreshing the page ---------- */

const $ = s => document.querySelector(s);

function h(tag, attrs, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === false || v == null) continue;
    if (k === "css") for (const [p, x] of Object.entries(v)) e.style.setProperty(p, x);
    else if (k === "checked") e.checked = true;
    else if (k === "value") { e.setAttribute("value", v); e.value = v; }
    else e.setAttribute(k, v === true ? "" : v);
  }
  add(e, kids);
  return e;
}

function add(e, kids) {
  for (const k of kids.flat(Infinity)) if (k !== false && k != null && k !== "") e.append(k);
}

function icon(name, cls = "") {
  const s = document.createElementNS("http://www.w3.org/2000/svg", "svg"), u = document.createElementNS("http://www.w3.org/2000/svg", "use");
  s.setAttribute("class", ("icon " + cls).trim());
  s.setAttribute("aria-hidden", "true");
  u.setAttribute("href", "#i-" + name);
  s.append(u);
  return s;
}

// morph makes the page look like a freshly built one while keeping every
// element that is still needed, so nothing blinks and typing goes on.
function morph(to, from) {
  for (const a of [...to.attributes]) if (!from.hasAttribute(a.name) && a.name !== "open") to.removeAttribute(a.name);
  for (const a of from.attributes) {
    if (to.getAttribute(a.name) === a.value) continue;
    if (a.name === "style") to.style.cssText = from.style.cssText;
    else to.setAttribute(a.name, a.value);
  }
  if (to.tagName === "INPUT") {
    if (to.type === "checkbox" || to.type === "radio") to.checked = from.checked;
    else if (to !== document.activeElement && !("typed" in to.dataset) && to.value !== from.value) to.value = from.value; // what is typed and not saved yet stays
  }
  const keyed = new Map([...to.children].filter(c => c.dataset?.key).map(c => [c.dataset.key, c]));
  let at = to.firstChild;
  for (const want of [...from.childNodes]) {
    const key = want.dataset?.key;
    let have = key ? keyed.get(key) : at;
    if (!key && have?.dataset?.key) have = null;
    if (have && have.nodeType === want.nodeType && have.nodeName === want.nodeName) {
      if (have !== at) to.insertBefore(have, at);
      if (have.nodeType === 3) { if (have.data !== want.data) have.data = want.data; } else morph(have, want);
      at = have.nextSibling;
    } else to.insertBefore(want, at);
  }
  while (at) { const next = at.nextSibling; at.remove(); at = next; }
  if (to.tagName === "SELECT" && to !== document.activeElement) to.value = from.value;
}

function show(el, ...kids) {
  const fresh = el.cloneNode(false), focus = document.activeElement;
  add(fresh, kids);
  morph(el, fresh);
  if (focus !== document.activeElement && focus?.isConnected && focus !== document.body) focus.focus({ preventScroll: true });
}

/* ---------- words ---------- */

const plural = (n, one, many = one + "s") => n + " " + (n === 1 ? one : many);
const cap = s => s.charAt(0).toUpperCase() + s.slice(1);
const real = t => t && !t.startsWith("0001");
const now = () => Date.now() + state.ahead;
const clock = d => new Intl.DateTimeFormat("en-GB", { hour: "2-digit", minute: "2-digit", hour12: false }).format(d);

function day(d) {
  const start = x => new Date(x.getFullYear(), x.getMonth(), x.getDate()).getTime();
  const days = Math.round((start(new Date(now())) - start(d)) / 864e5);
  if (days === 0) return "Today";
  if (days === 1) return "Yesterday";
  if (days > 1 && days < 7) return new Intl.DateTimeFormat("en-GB", { weekday: "short" }).format(d);
  return new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "short", year: days > 300 ? "numeric" : undefined }).format(d);
}
const when = t => { const d = new Date(t); return day(d) + " " + clock(d); };
const whenIn = t => { const [a, ...b] = when(t).split(" "); return (/^(Today|Yesterday)$/.test(a) ? a.toLowerCase() : "on " + a + " " + b.slice(0, -1).join(" ")).trim() + " at " + b.at(-1); };

function ago(t) {
  const m = Math.round((now() - new Date(t)) / 6e4);
  if (m < 1) return "just now";
  if (m < 60) return plural(m, "minute") + " ago";
  if (m < 48 * 60) return plural(Math.round(m / 60), "hour") + " ago";
  return plural(Math.round(m / 1440), "day") + " ago";
}
function size(b) {
  if (b >= 1e12) return (b / 1e12).toFixed(1) + " TB";
  if (b >= 1e9) return Math.round(b / 1e9) + " GB";
  return Math.round(b / 1e6) + " MB";
}
function names(l, max = 2) {
  if (!l || !l.length) return "";
  if (l.length > max + 1) return l.slice(0, max).join(", ") + " and " + (l.length - max) + " more";
  return l.length === 1 ? l[0] : l.slice(0, -1).join(", ") + " and " + l.at(-1);
}
const severities = ["critical", "high", "medium", "unrated", "low"];
const rank = { critical: 4, high: 3, medium: 2, unrated: 2, low: 1 };
const shown = lowest => severities.filter(s => rank[s] >= rank[lowest || "medium"]);
const chip = (cls, text, more) => h("span", { class: "chip " + (cls || ""), ...more }, text);

/* ---------- what the page knows ---------- */

const state = { ahead: 0, live: null, data: null, draft: null, saved: null, dialog: null, login: false, lost: false, q: "", only: "", all: {}, limit: 100, error: "", busy: "" };

const routes = { "/": "overview", "/queue": "queue", "/history": "history", "/settings": "settings" };
function route() {
  const p = location.pathname, m = p.match(/^\/container\/(.+)$/);
  return m ? { page: "container", name: decodeURIComponent(m[1]) } : { page: routes[p] || "overview" };
}
let at = route();

class Refused extends Error { constructor(status, text) { super(text); this.status = status; } }

async function api(method, path, body) {
  let r;
  try {
    r = await fetch("/api/" + path, { method, headers: body ? { "Content-Type": "application/json" } : {}, body: body && JSON.stringify(body) });
  } catch { throw new Refused(0, "hullcheck does not answer. Is it still running?"); }
  const v = await r.json().catch(() => ({}));
  if (r.status === 401 && path !== "login") { state.login = true; state.dialog = null; }
  if (!r.ok) throw new Refused(r.status, v.error || "hullcheck answered with error " + r.status + ".");
  return v;
}

const seg = encodeURIComponent;
function source() {
  if (at.page === "overview") return "overview" + (state.q ? "?q=" + seg(state.q) : "");
  if (at.page === "container") return "containers/" + seg(at.name);
  if (at.page === "history") return "history?limit=" + state.limit;
  return at.page;
}

let turn = 0;
async function load() {
  const mine = ++turn, from = source();
  try {
    if (!state.live) await live();
    const jobs = [api("GET", from)];
    if (at.page === "settings") jobs.push(api("GET", "disks").catch(e => ({ disks: [], error: e.message })));
    const [d, disks] = await Promise.all(jobs);
    if (mine !== turn) return;
    if (at.page === "settings") {
      d.disks = disks;
      if (!state.draft || !changed()) state.draft = structuredClone(d.settings);
      state.saved = d.settings;
    }
    state.data = d; state.failed = null; state.rev = state.live?.rev; state.loaded = Date.now();
    state.login = false;
  } catch (e) {
    if (mine !== turn) return;
    if (e.status !== 401) state.failed = e;
    if (e.status === 404) state.data = null;
  }
  paint();
}

async function live() {
  const l = await api("GET", "queue");
  state.ahead = new Date(l.now) - Date.now();
  state.live = l;
}

async function refresh() {
  if (document.hidden || state.login) return;
  try {
    await live();
    state.lost = false;
    if (state.live.rev !== state.rev || Date.now() - state.loaded > 60e3) return load();
  } catch (e) { state.lost = e.status === 0; }
  paint();
}

const changed = () => state.draft && state.saved && (JSON.stringify(state.draft) !== JSON.stringify(state.saved) || !!$("[data-feature=webhook]")?.value);

/* ---------- parts used on several pages ---------- */

function note(title, text, ...actions) {
  return h("section", { class: "note" }, icon("warn"), h("div", null, h("strong", null, title), h("div", null, text)), actions);
}

function notices(l) {
  const out = [];
  if (state.lost) out.push(note("hullcheck does not answer", "What you see may be old. The page keeps trying by itself."));
  if (!l) return out;
  if (l.dockerError) out.push(note("Docker cannot be reached", ["Check that the Docker socket is passed on to hullcheck. It tries again by itself every few seconds.", h("small", { css: { color: "inherit" } }, l.dockerError.replace(/^Docker cannot be reached: /, ""))]));
  if (l.needFolder) out.push(note("Choose a work folder first", "hullcheck keeps the vulnerability list there, about 4 GB, and unpacks images there when it has to. Nothing is scanned until you choose one.",
    h("button", { type: "button", class: "btn", "data-act": "folder", "data-feature": "choose-folder" }, "Choose a folder")));
  if (l.noRoom) out.push(note("Waiting for free space", l.noRoom + " Free some space, or choose another work folder.", h("a", { class: "btn", href: "/settings", "data-feature": "to-settings" }, "Open Settings")));
  const old = real(l.listBuilt) && now() - new Date(l.listBuilt) > 3 * 864e5, busy = [...l.running, ...l.waiting].some(j => j.kind === "update");
  const again = !busy && h("button", { type: "button", class: "btn", "data-act": "scan-all", "data-feature": "try-again" }, "Try again");
  if (old) out.push(note("The vulnerability list is " + plural(Math.floor((now() - new Date(l.listBuilt)) / 864e5), "day") + " old", "New vulnerabilities can be missing from these results. " + (l.listError ? "The last try failed: " + l.listError : ""), again));
  else if (!real(l.listBuilt) && !l.needFolder && l.listError) out.push(note("The vulnerability list could not be downloaded", "Nothing can be scanned without it. " + l.listError, again));
  else if (!real(l.listBuilt) && !l.needFolder && busy && !l.noRoom) out.push(note("The vulnerability list is being downloaded", "That is about 240 MB. The first scan starts right after it."));
  return out;
}

const doing = { updating: () => ["Downloading the vulnerability list"], asking: n => ["Looking for a newer image of ", n], reading: n => ["Reading the image of ", n], testing: n => ["Testing a sealed copy of ", n],
  matching: n => ["Comparing ", n, " with the vulnerability list"], fetching: n => ["Fetching the newer image of ", n] };
const doingSmaller = { asking: n => ["Looking for a smaller edition of ", n], fetching: n => ["Fetching a smaller edition of ", n] };
const jobs = { scan: n => ["Scan ", n], match: n => ["Compare ", n, " with the newest list"], newer: n => ["Look for a newer image of ", n], smaller: n => ["Look for a smaller edition of ", n], update: () => ["Refresh the vulnerability list"], clean: () => ["Clean up the work folder"] };
const reasons = { "asked for": "You asked for it", "new image": "It got a new image", "look for a newer image": "", "look for a smaller edition": "", start: "After a start", "make room": "To make room" };
const why = j => j.noRoom ? "Waits for free space" : reasons[j.why] ?? cap(j.why);
const named = j => h("strong", null, names(j.names));

function running(j) {
  const text = (j.kind === "smaller" && doingSmaller[j.step] || doing[j.step] || jobs[j.kind])(named(j));
  const left = real(j.until) ? Math.max(0, Math.round((new Date(j.until) - now()) / 1000)) : null;
  const done = left === null ? null : Math.round(100 - 100 * Math.min(1, left / (state.live.testSeconds || 60)));
  return h("div", { class: "now" },
    h("div", null, h("span", null, text), h("span", { class: "left" }, left === null ? "" : left === 0 ? "removing it" : "stops in " + plural(left, "second"))),
    done !== null && h("div", { class: "bar", role: "progressbar", "aria-label": "Test run", "aria-valuenow": done, "aria-valuemin": 0, "aria-valuemax": 100 }, h("i", { css: { "--w": done + "%" } })));
}

function scanBar(l) {
  if (!l?.running.length) return null;
  const next = l.waiting[0];
  return h("section", { class: "deep scan", "aria-label": "Scanning now" }, icon("box", "tile"), h("div", { class: "body" }, running(l.running[0]),
    (next || l.running[1]) && h("div", { class: "next" }, l.running[1] ? [h("strong", null, "Also: " + (names(l.running[1].names) || "the vulnerability list")), l.waiting.length ? l.waiting.length + " more waiting" : "nothing else is waiting"]
      : [h("strong", null, "Next: " + (names(next.names) || "the vulnerability list")), why(next) || cap(next.why)])));
}

function listAge(l) {
  if (!l) return null;
  const old = real(l.listBuilt) && now() - new Date(l.listBuilt) > 3 * 864e5;
  return [h("span", { class: "dot " + (!real(l.listBuilt) ? "" : old ? "amber" : "mint") }), h("span", null, real(l.listBuilt) ? "Vulnerability list from " + whenIn(l.listBuilt) : "No vulnerability list yet")];
}

function colours(name) {
  let mode = document.documentElement.dataset.mode;
  return h("div", { class: "g", role: "radiogroup", "aria-label": "Colours", "data-feature": "colours" }, [["mixed", "Mixed"], ["dark", "Dark"], ["darker", "Darker"]].map(([v, t]) =>
    h("label", null, h("input", { type: "radio", name, value: v, checked: mode === v, "data-change": "mode" }), t)));
}

function menu() {
  const l = state.live, busy = l ? l.running.length + l.waiting.length : 0;
  const link = (href, page, ic, text, long = text) => h("a", { href, "aria-current": at.page === page && "page", "data-feature": page }, icon(ic), h("span", { class: "long" }, long), h("span", { class: "short" }, text),
    page === "queue" && busy > 0 && h("span", { class: "badge" }, h("span", { class: "vh" }, "busy with "), String(busy)));
  show($("#nav"), h("div", { class: "brand" }, icon("logo", "logo"), "hullcheck"),
    link("/", "overview", "overview", "Overview"), link("/queue", "queue", "search", "Queue", "Scan queue"), link("/history", "history", "history", "History"), link("/settings", "settings", "settings", "Settings"),
    colours("mode-menu"), h("div", { class: "age", "data-feature": "list-age" }, listAge(l)));
}

const head = (cls, ...kids) => h("header", { class: "head " + cls }, kids);
const cell = (cls, ...kids) => h("td", { role: "cell", class: cls }, kids);
const column = (w, text) => h("th", { role: "columnheader", scope: "col", css: { width: w } }, text);
const table = (cls, label, cols, rows) => h("table", { class: "t cards " + cls, role: "table", "aria-label": label }, h("thead", { role: "rowgroup" }, h("tr", { role: "row" }, cols)), h("tbody", { role: "rowgroup" }, rows));

/* ---------- overview ---------- */

const groups = [["urgent", "urgent"], ["unknown", "no result"], ["wait", "can wait"], ["fine", "fine"]];
const levelOf = { urgent: "urgent", unknown: "unknown", "can wait": "wait", fine: "fine" };

function strip(n) {
  const many = n.total > 90, bars = (k, c) => many ? h("i", { class: k, css: { "flex-grow": c } }) : Array.from({ length: c }, () => h("i", { class: k }));
  const have = groups.filter(([k]) => n[k] > 0);
  return h("section", { class: "card strip", "aria-label": "All containers by urgency" }, h("div", { class: "segs bars", "aria-hidden": "true" }, have.map(([k]) => bars(k, n[k]))),
    have.map(([k, text]) => h("button", { type: "button", class: "group " + k, "aria-pressed": String(state.only === k), "data-act": "only", "data-value": k, "data-feature": "only-" + k, css: { "--n": n[k] } },
      h("span", { class: "segs", "aria-hidden": "true" }, bars(k, n[k])), h("span", { class: "label" }, h("strong", null, String(n[k])), h("span", null, text)))));
}

// the ones to do something about in colour, the rest in one quiet line
const inWords = v => severities.filter(s => v[s] > 0).map(s => v[s] + " " + (s === "unrated" ? "without a rating" : s)).join(", ");
function found(r) {
  const v = r.verdict, a = v.act;
  if (v.level === "unknown") return h("div", { class: "chips" }, chip("", { waiting: "Waiting", scanning: "Scanning", incomplete: "Not read", failed: "Not read", noroom: "Waiting" }[r.scan.state] || "Waiting"));
  if (v.total === 0) return h("div", { class: "chips" }, chip("good", "Nothing found"));
  const one = s => a[s] > 0 ? chip(s, a[s] + " " + s) : h("span"), rest = v.total - a.total;
  if (!a.total) return h("div", { class: "found" }, h("small", { class: "full" }, plural(rest, "finding") + ", nothing to do yet"));
  return h("div", { class: "found" }, one("critical"), one("high"), one("medium"), v.exploited > 0 && chip("critical full", v.exploited + " used in attacks"), v.likely > 0 && chip("high full", v.likely + " likely to be attacked"),
    a.unrated > 0 && chip("full", a.unrated + " without a rating"), a.low > 0 && chip("full", a.low + " low"), rest > 0 && h("small", { class: "full" }, rest + " more, nothing to do yet"));
}

function advice(r) {
  const v = r.verdict;
  if (v.level === "unknown") return ["No result", v.reason];
  if (v.level === "fine") {
    const less = v.critical + v.high + v.medium + v.unrated + v.low;
    return ["Nothing", [less && less + " less severe", v.accepted && v.accepted + " accepted", v.doubt && plural(v.doubt, "false alarm")].filter(Boolean).join(", ")];
  }
  return [v.action, v.reason];
}

function toGo(jobs) {
  const n = jobs.filter(j => j.kind === "newer").length, m = jobs.filter(j => j.kind === "smaller").length, scans = jobs.filter(j => j.kind === "scan" || j.kind === "match").length;
  return cap([scans && plural(scans, "scan"), n && plural(n, "check") + " for a newer image", m && plural(m, "check") + " for a smaller edition"].filter(Boolean).join(", ") || plural(jobs.length, "job")) + " to go";
}

const isRoot = u => u === "0" || u === "root";
const portText = p => !p?.length ? "Opened no ports" : p.length === 1 ? "Opened port " + p[0] : "Opened " + p.length + " ports";
function testRun(run) {
  if (!run) return ["", "Not tested", ""];
  if (run.outcome === "skipped") return ["", "Not tested", "Switched off"];
  if (run.outcome === "stopped_early") return ["", "Stopped early", run.exitCode ? "With error " + run.exitCode : "Without an error"];
  if (run.outcome === "wrote_too_much") return ["amber", "Wrote too much", "Stopped at the limit"];
  if (run.outcome === "not_started") return ["", "Not started", "No copy could be made"];
  if (!run.user) return ["", "Not seen", "How it behaves is not known"];
  return isRoot(run.user) ? ["amber", "Runs as root", portText(run.ports)] : ["green", "Normal user", portText(run.ports)];
}

function containerRow(r, busy) {
  const [what, reason] = advice(r), [dot, test, more] = testRun(r.run);
  return h("tr", { role: "row", "data-key": r.name },
    h("th", { role: "rowheader", scope: "row", class: "c-name" }, h("a", { class: "cover", href: "/container/" + seg(r.name), "data-feature": "open-container" }, r.name), r.exposed && [icon("globe", "globe"), h("span", { class: "vh" }, "Reachable from the internet")],
      h("small", { class: "ref" }, r.ref + (r.state !== "running" ? ", stopped" : "")), r.hits?.length > 0 && h("small", { class: "hit" }, "Has " + names(r.hits, 3))),
    cell("c-found", found(r)), cell("c-do", h("strong", null, what), h("small", null, reason), r.smaller && h("small", null, "A smaller edition has " + r.smaller.total)),
    cell("c-test", h("span", { class: "dot " + dot }), test, h("small", { class: "under" }, more)),
    cell("when", busy ? "Scanning now" : real(r.scan.at) ? [when(r.scan.at), h("small", null, ago(r.scan.at))] : "Not yet"));
}

function overview(d) {
  const n = d.counts, l = state.live, rows = d.rows.filter(r => !state.only || levelOf[r.verdict.level] === state.only);
  const few = 8, all = state.all.rows || state.q || state.only || rows.length <= few + 1, busy = new Set((l?.running || []).flatMap(j => j.names || []));
  const sub = !n.total ? "" : n.urgent ? n.urgent + " of your " + n.total + " containers " + (n.urgent === 1 ? "needs" : "need") + " attention now" : n.unknown === n.total ? "None of your " + plural(n.total, "container") + " is scanned yet" : "Nothing urgent in your " + plural(n.total, "container");
  return [head("of-overview wrap", icon("logo", "logo"), h("div", { class: "titles" }, h("div", { class: "name" }, h("h1", null, "Overview"), d.demo && chip("", "Example data")), h("p", { class: "sub" }, sub)),
    n.total > 0 && [h("div", { class: "find" }, icon("search"), h("input", { type: "search", "aria-label": "Find a container or CVE", placeholder: "Find a container or CVE", value: state.q, "data-input": "find", "data-feature": "search", autocomplete: "off", spellcheck: "false", enterkeyhint: "search" })),
      h("button", { type: "button", class: "btn", "data-act": "scan-all", "data-feature": "scan-all" }, "Scan all")]),
    notices(l), n.total > 0 && strip(n), scanBar(l),
    n.total === 0 ? !l?.dockerError && h("section", { class: "card empty" }, h("h2", null, "No containers yet"), h("p", null, "Containers on this server show up here by themselves, a few seconds after they start."))
      : h("section", { class: "card list", "aria-label": "Containers" },
        rows.length ? table("boxes", "Containers", [column("25%", "Container"), column("28%", "Found"), column("18%", "What to do"), column("16%", "Test run"), column("13%", "Last scan")], (all ? rows : rows.slice(0, few)).map(r => containerRow(r, busy.has(r.name))))
          : h("div", { class: "empty" }, h("h2", null, "Nothing matches"), h("p", null, state.q ? "No container, image, package or CVE is called “" + state.q + "”." : "There is no container in this group any more.")),
        !all && h("button", { type: "button", class: "wide", "data-act": "all", "data-value": "rows", "data-feature": "show-all" }, "Show the other " + (rows.length - few)))];
}

/* ---------- one container ---------- */

const actions = {
  Update: "Update this container the way you normally do. hullcheck never updates anything itself.",
  Wait: "There is nothing to do yet. hullcheck looks for a newer image every day.",
  Replace: "Nobody seems to refresh this version any more. Look for a newer version, or for another image that does the same.",
  Rebuild: "This image was built on this server, so only you can refresh it: build it again on a newer base image.",
  "Keep an eye on it": "It can be reached from the internet and has a critical vulnerability without a fix for you, but there is no sign that attackers use it. hullcheck looks for a newer image every day.",
};

function nowWhat(d) {
  const until = d.exposed ? "limit who can reach it from the internet" : "stop it if you can do without it";
  if (d.verdict.action === "Protect") return "Attacks are likely, so until a newer image fixes this, " + until + ". hullcheck looks for one every day.";
  return actions[d.verdict.action] + (d.verdict.groups.risk && d.verdict.action !== "Wait" ? " Some of what attackers use will still be in it, so " + until + "." : "");
}

function fixText(f, local) {
  const fixed = [...new Set(f.packages.map(p => p.fixed).filter(Boolean))].slice(0, 2).join(" or ");
  return { newer: "In the newer image", made: (fixed ? "Fixed in " + fixed : "Fixed") + (local ? ", rebuild to get it" : f.group === "now" ? "" : ", not in an image yet"), never: "Will not be fixed", none: "Not released yet" }[f.fix];
}
const where = id => /^CVE-/.test(id) ? "https://nvd.nist.gov/vuln/detail/" + seg(id) : /^GHSA-/.test(id) ? "https://github.com/advisories/" + seg(id) : "https://osv.dev/vulnerability/" + seg(id);

// the estimated chance that attackers use it in the next 30 days
function chance(f) {
  if (f.exploited) return chip("critical", "Used in attacks");
  const n = Math.round(100 * (f.epss || 0)), text = !f.epss ? "not known" : f.epss < 0.01 ? "under 1%" : n + "%";
  return [h("span", { class: "say" }, "Chance of attack: "), f.epss >= 0.1 ? chip("high", text) : h("span", { class: "cap" }, text)];
}

function findingRow(d, f, accepted) {
  const use = !d.run || d.run.outcome === "skipped" ? ["", "Not tested"] : f.inUse ? ["amber", "In use"] : ["", d.seen ? "Not seen in use" : "Use not known"], pk = names([...new Set(f.packages.map(p => p.name))], 2);
  return h("tr", { role: "row", "data-key": f.id }, cell("c-sev", chip(f.severity, cap(f.severity))),
    h("th", { role: "rowheader", scope: "row", class: "c-id" }, h("a", { class: "cve", href: where(f.id), target: "_blank", rel: "noopener noreferrer", "data-feature": "read-more" }, f.id, h("span", { class: "vh" }, " (opens in a new tab)")),
      h("small", null, pk), f.aliases?.length > 0 && h("small", null, "Covers " + names(f.aliases, 2))),
    cell("c-fix", f.past ? "Fixed in " + f.past + ", this is " + f.packages[0].version : fixText(f, d.local)), cell("c-use", h("div", null, chance(f)), h("small", null, h("span", { class: "dot " + use[0] }), use[1])),
    cell("c-btn", f.past ? "" : accepted ? h("button", { type: "button", class: "pick", "data-act": "unaccept", "data-id": f.id, "data-feature": "show-again", "aria-label": "Show " + f.id + " again" }, "Show again")
      : h("button", { type: "button", class: "pick", "data-act": "accept", "data-id": f.id, "data-feature": "accept", "aria-label": "Accept " + f.id }, "Accept")));
}

const findingTable = (d, l, label, accepted) => table("finds", label, [column("14%", "Severity"), column("25%", "Vulnerability"), column("22%", "Fix"), column("22%", "Chance of attack"), column("17%", h("span", { class: "vh" }, "Action"))], l.map(f => findingRow(d, f, accepted)));

function part(d, l, key, label) {
  const few = 8, all = state.all[key] || l.length <= few + 1;
  return [findingTable(d, all ? l : l.slice(0, few), label), !all && h("button", { type: "button", class: "wide", "data-act": "all", "data-value": key, "data-feature": "show-all" }, "Show the other " + (l.length - few))];
}

const by = { Update: ", by updating", Rebuild: ", by building it again", Replace: ", by replacing the image" };
const sections = d => [
  ["now", "Fix now" + (by[d.verdict.action] || ""), d.newer.state === "scanned" ? "The newer image does not have these." : "The makers fixed these, so a newer version should not have them."],
  ["risk", "Attacks are likely", "There is no image with a fix for you yet."],
  ["watch", "Keep an eye on", "Critical, and this container can be reached from the internet. There is no fix for you yet, and no sign of attacks."],
  ["later", "Waiting for a new image", "Fixed by the makers, but not in an image you can update to."]];
const folded = [
  ["none", n => n + " without a fix, and no sign of attacks", "no-fix", "Nobody has a fix, and there is nothing you have to do. One moves up by itself when a fix comes out or attacks become likely."],
  ["doubt", n => n === 1 ? "1 is probably a false alarm" : n + " are probably false alarms", "doubts", "The list names these, but the version in this image is newer than the one that fixed them. They are not counted."]];

function findingsCard(d) {
  const l = d.findings, of = g => l.filter(f => f.group === g), sure = l.filter(f => f.group !== "doubt"), count = s => sure.filter(f => f.severity === s).length;
  return h("section", { class: "card list", "aria-label": "Findings" },
    h("div", { class: "listhead" }, h("h2", null, sure.length ? plural(sure.length, "finding") : "Nothing found"), severities.filter(count).map(s => chip(s, count(s) + " " + (s === "unrated" ? "without a rating" : s)))),
    !sure.length && h("p", { class: "foot" }, d.below || l.length || d.acceptedFindings.length ? "Nothing that needs your attention." : "No known vulnerabilities in " + plural(d.scan.packages, "package") + ". It is checked again every day."),
    sections(d).map(([g, title, text]) => of(g).length > 0 && [h("div", { class: "apart", "data-key": "t-" + g }, h("h3", null, title + " ", chip("", String(of(g).length))), h("p", null, text)), part(d, of(g), g, title)]),
    folded.map(([g, title, feature, text]) => of(g).length > 0 && h("details", { "data-key": g }, h("summary", { "data-feature": feature }, title(of(g).length)), h("p", { class: "about" }, text), part(d, of(g), g, title(of(g).length)))),
    d.acceptedFindings.length > 0 && h("details", { "data-key": "accepted" }, h("summary", { "data-feature": "accepted" }, plural(d.acceptedFindings.length, "accepted finding")), findingTable(d, d.acceptedFindings, "Accepted findings", true)),
    d.below > 0 && h("p", { class: "foot" }, plural(d.below, "less severe one is", "less severe ones are") + " not shown. You can change that in Settings."),
    l.length > 0 && h("p", { class: "foot" }, "The chance of attack is an estimate (EPSS) for the next 30 days, for all servers in the world together. It does not look at yours."));
}

function compare(label, v, most) {
  const parts = [["critical", v.critical], ["high", v.high], ["medium", v.medium + v.unrated], ["low", v.low]].filter(([s, n]) => n && shown(state.data.lowest).includes(s)), sum = parts.reduce((a, [, n]) => a + n, 0);
  return [h("span", null, label), h("div", { class: "seg", role: "img", "aria-label": label + ": " + (parts.map(([s, n]) => n + " " + s).join(", ") || "nothing") }, parts.map(([s, n]) => h("i", { class: s, css: { "--n": n } })), sum < most && h("i", { css: { "--n": most - sum } })), h("strong", null, String(v.total))];
}

function changeCard(d) {
  const c = d.change;
  if (!c) return null;
  const most = Math.max(c.before.total, c.now.total);
  return h("section", { class: "card change", "aria-label": "What changed" }, h("div", null, h("h2", null, "It moved to a new image " + whenIn(c.at)), h("p", null, new Date(d.scan.at) >= new Date(c.at) ? "So it was scanned again right away." : "hullcheck had already scanned this image."),
    h("div", { class: "chips" }, chip("good", c.fixed + " fixed"), chip(c.new ? "high" : "", c.new + " new"))), h("div", { class: "compare" }, compare("Before", c.before, most), compare("Now", c.now, most)));
}

function testCard(d) {
  const r = d.run, v = d.verdict, f = (k, ...v) => h("div", { class: "f" }, h("dt", null, k), h("dd", null, v));
  const did = !r ? d.testOff ? "Switched off for this container" : "Not run yet" : { ran: "Ran " + plural(r.seconds, "second") + ", then removed", stopped_early: "Stopped by itself after " + plural(r.seconds, "second"), wrote_too_much: "Stopped, because it wrote too much", skipped: "Switched off for this container", not_started: "The copy could not be started" }[r.outcome];
  const ran = r && !["skipped", "not_started"].includes(r.outcome), seen = ran && !!r.user;
  return h("section", { class: "deep", "aria-label": "Sealed test run" }, h("div", { class: "test" }, icon("box", "tile"), h("div", null, h("h2", null, "Sealed test run"), h("p", null, did))),
    h("dl", null, ran && [f("Runs as", !seen ? "Not seen, it stopped too soon or could not be looked at" : isRoot(r.user) ? chip("medium", "root") : "A normal user (" + r.user + ")"), seen && f("Opened", !r.ports?.length ? "No ports" : (r.ports.length === 1 ? "Port " : "Ports ") + names(r.ports.map(String), 6)),
      r.outcome === "stopped_early" && f("Last words", r.lastLine || "It said nothing"), r.outcome === "stopped_early" && f("Why", "Many programs stop when they get no settings. The scan itself does not need the test run."),
      seen && f("In use", !v.total ? "Nothing to look for" : !d.seen && !d.inUse ? "Not known, it stopped too soon" : (d.seen ? "" : "At least ") + d.inUse + " of the " + plural(v.total, "finding") + (d.inUse === 1 ? " is" : " are") + " in parts that were running")],
      r?.outcome === "not_started" && [f("Why", r.lastLine || "Docker gave no reason"), f("Scan", "It does not need the test run, so the findings are complete.")],
      f("Network", "None"), f("Your data", "A test copy gets no folders, passwords or settings")));
}

function container(d) {
  const v = d.verdict, unread = v.level === "unknown", s = d.scan;
  const sub = d.ref + (real(s.at) ? ", scanned " + whenIn(s.at) : "") + (d.state !== "running" ? ", stopped" : "");
  const facts = [s.os, s.packages > 0 && plural(s.packages, "package"), d.size > 0 && size(d.size)].filter(Boolean).join(", ");
  return [head("of-container", back(), h("div", { class: "titles" }, h("div", { class: "name" }, h("h1", null, d.name), d.exposed && chip("accent", "Reachable from the internet")), h("p", { class: "sub" }, sub), facts && h("p", { class: "sub" }, facts)),
    h("button", { type: "button", class: "btn", "data-act": "scan-one", "data-feature": "scan-again" }, "Scan again")),
    notices(state.live), scanBar(state.live && { running: state.live.running.filter(j => j.names?.includes(d.name)), waiting: [] }),
    unread && (s.state === "incomplete" || s.state === "failed") && note(s.state === "incomplete" ? "This image could not be read fully" : "This image could not be scanned", [s.error ? cap(s.error) + ". " : "", "There may be vulnerabilities hullcheck cannot see. Scan it again; if that does not help, treat this image as not checked."]),
    unread && !["incomplete", "failed"].includes(s.state) && h("section", { class: "card empty" }, h("h2", null, v.reason), h("p", null, "The result shows up here by itself.")),
    !unread && s.state !== "done" && s.error && note("The last scan failed", cap(s.error) + ". Below is the result from before."),
    v.action && h("section", { class: "card advice", "aria-label": "What to do" }, h("h2", null, v.action), h("p", null, v.reason + ". " + nowWhat(d))),
    d.smaller && h("section", { class: "card advice", "aria-label": "Smaller edition" }, h("h2", null, "There is a smaller edition"), h("p", null, h("strong", null, d.smaller.ref), " has " + (d.smaller.total ? plural(d.smaller.total, "finding") : "no findings") + ". This image keeps " + d.smaller.left + (v.fixes ? " after updating" : "") + ". The smaller one leaves out programs most people do not need. If this container keeps a database or other data, make a backup first and read how to move it: another edition can handle old data differently.")),
    changeCard(d), h("div", { class: "sides" }, !unread && findingsCard(d), testCard(d))];
}
const back = () => h("a", { class: "back", href: "/", "data-feature": "back" }, icon("back"), h("span", null, "Overview"));

/* ---------- queue and history ---------- */

function queue() {
  const l = state.live, few = 30;
  if (!l) return null;
  return [head("wrap", icon("logo", "logo"), h("div", { class: "titles" }, h("h1", null, "Scan queue"), h("p", { class: "sub" }, l.running.length + l.waiting.length ? toGo([...l.running, ...l.waiting]) : "Everything is scanned")),
    h("button", { type: "button", class: "btn", "data-act": "scan-all", "data-feature": "scan-all" }, "Scan all")), notices(l),
    l.running.map((j, i) => h("section", { class: "deep scan", "aria-label": "Running", "data-key": "run" + i }, icon("box", "tile"), h("div", { class: "body" }, running(j)))),
    l.waiting.length > 0 ? h("section", { class: "card", "aria-label": "Waiting" }, h("ul", { class: "lines" }, l.waiting.slice(0, few).map(j => h("li", null, h("span", { class: "what" }, jobs[j.kind](named(j))), h("span", { class: "why" }, why(j)))),
      l.waiting.length > few && h("li", null, "And " + (l.waiting.length - few) + " more")))
      : h("section", { class: "card empty" }, h("h2", null, l.running.length ? "Nothing else is waiting" : "All scans are done"), h("p", null, "A container that gets a new image is scanned by itself. Everything is checked again every day at " + (l.dailyAt || "04:00") + ".")),
    h("section", { class: "card pad age-card only-phone" }, h("div", { "data-feature": "list-age" }, listAge(l)))];
}

const dots = { new_image: "blue", scanned: "green", found: "red", newer: "blue", accepted: "", error: "amber" };
function history(d) {
  const days = [];
  for (const e of d.events) {
    const name = day(new Date(e.at));
    if (days.at(-1)?.name !== name) days.push({ name, events: [] });
    days.at(-1).events.push(e);
  }
  return [head("", icon("logo", "logo"), h("div", { class: "titles" }, h("h1", null, "History"))), notices(state.live),
    !days.length && h("section", { class: "card empty" }, h("h2", null, "Nothing has happened yet"), h("p", null, "New images, scan results and what you accept are written down here.")),
    days.map(x => [h("h2", { class: "day", "data-key": "h" + x.name }, x.name), h("section", { class: "card", "data-key": x.name, "aria-label": x.name }, h("ul", { class: "lines" }, x.events.map(e => h("li", { "data-key": String(e.id) }, h("time", { datetime: e.at }, clock(new Date(e.at))),
      h("span", { class: "what" }, h("span", { class: "dot " + (dots[e.kind] || "") }), e.container ? [e.container.includes(", ") ? h("strong", null, names(e.container.split(", "))) : h("a", { class: "cover", href: "/container/" + seg(e.container), "data-feature": "open-container" }, e.container), " "] : "", h("span", { class: "why" }, e.text))))))]),
    d.more && h("button", { type: "button", class: "pick", "data-act": "more", "data-feature": "more-history" }, "Show older")];
}

/* ---------- settings ---------- */

const label = (text, more) => h("span", null, text, more && h("small", null, more));
const toggle = (key, text, more, feature) => h("label", { class: "r" }, label(text, more), h("input", { type: "checkbox", role: "switch", class: "sw", checked: state.draft[key], "data-change": "toggle", "data-key2": key, "data-feature": feature || key.toLowerCase() }));
function choice(key, text, more, options, feature) {
  const v = state.draft[key], all = options.some(o => o[0] === v) ? options : [...options, [v, String(v)]];
  return h("div", { class: "r" }, label(text, more), h("div", { class: "g", role: "radiogroup", "aria-label": text, "data-feature": feature || key.toLowerCase() }, all.map(([o, t]) => h("label", null, h("input", { type: "radio", name: key, value: String(o), checked: o === v, "data-change": "choice", "data-key2": key, "data-kind": typeof o }), t))));
}
function time(key, text, more, feature) {
  const v = state.draft[key], all = Array.from({ length: 48 }, (_, i) => String(i >> 1).padStart(2, "0") + ":" + (i % 2 ? "30" : "00"));
  if (!all.includes(v)) all.push(v);
  const s = h("select", { "aria-label": text, "data-change": "pick", "data-key2": key, "data-feature": feature }, all.sort().map(t => h("option", { value: t }, t)));
  s.value = v;
  return h("div", { class: "r" }, label(text, more), s);
}
const some = (key, text, none, after, feature) => h("div", { class: "r" }, label(text, (state.draft[key]?.length ? names(state.draft[key], 3) + "." : none) + (after ? " " + after : "")), h("button", { type: "button", class: "pick", "data-act": "choose", "data-value": key, "data-feature": feature, "aria-label": "Choose containers: " + text }, "Choose"));

function meter(name, more, v) {
  if (!v || !v[1]) return null;
  const used = 100 * (1 - v[0] / v[1]);
  return h("div", { class: "d" }, h("strong", null, name), h("span", null, size(v[0]) + " free of " + size(v[1])), h("small", null, more), h("div", { class: "meter" + (used > 85 ? " tight" : ""), role: "img", "aria-label": Math.round(used) + "% used" }, h("i", { css: { "--w": used + "%" } })));
}

function settings(d) {
  const g = state.draft, k = d.disks || { disks: [] }, on = k.disks.filter(x => g.workFolder && (x.path === "/" || g.workFolder.startsWith(x.path + "/"))).sort((a, b) => b.path.length - a.path.length)[0];
  return [head("stick", icon("logo", "logo"), h("div", { class: "titles" }, h("h1", null, "Settings")), h("button", { type: "button", class: "btn", "data-act": "save", "data-feature": "save" }, "Save changes")),
    state.error && h("p", { class: "error", role: "alert" }, state.error), notices(state.live),
    h("section", { class: "card s only-phone" }, h("h2", null, "Colours"), colours("mode-settings")),
    h("section", { class: "card s storage" }, h("h2", null, "Storage"), h("div", null,
      h("div", { class: "r" }, label("Work folder", g.workFolder || "Not chosen yet"), h("button", { type: "button", class: "pick", "data-act": "folder", "data-feature": "work-folder" }, g.workFolder ? "Change" : "Choose")),
      choice("keepFreeGB", "Always keep free", "Scans wait if a disk would drop below this", [[5, "5 GB"], [10, "10 GB"], [20, "20 GB"]], "keep-free"),
      choice("historyDays", "Keep history for", "", [[30, "30 days"], [90, "90 days"], [365, "1 year"]], "keep-history")),
      h("div", { class: "meters" }, on && meter("Work folder", "Vulnerability list, and anything that has to be unpacked", [on.free, on.total]), meter("appdata", "Only your settings and results", k.appdata), meter("Docker storage", "Only what a test copy writes while it runs", k.docker), k.error && h("p", { class: "error" }, k.error))),
    h("div", { class: "cols" }, h("div", null,
      h("section", { class: "card s" }, h("h2", null, "Scanning"), toggle("scanNew", "Scan when a container gets a new image", "", "scan-new"), time("dailyAt", "Check everything again each day at", "New vulnerabilities also turn up in old images", "daily-at"),
        toggle("stopped", "Include stopped containers", "", "stopped"), choice("parallel", "Scans at the same time", "", [[1, "1"], [2, "2"], [4, "4"]], "parallel"), toggle("newerImages", "Scan a newer image before I update", "Unpacked in the work folder, then deleted", "newer-images"), toggle("smaller", "Look for smaller editions of my images", "Such as redis:alpine, once a week", "smaller")),
      h("section", { class: "card s" }, h("h2", null, "Sealed test run"), toggle("testRun", "Run a test copy of each image", "No network, folders, passwords or settings", "test-run"),
        choice("testSeconds", "Remove it after", "", [[30, "30 seconds"], [60, "60 seconds"], [120, "2 minutes"]], "test-seconds"), choice("testMaxMB", "It may write at most", "Stopped if it goes over", [[500, "500 MB"], [1000, "1 GB"], [2000, "2 GB"]], "test-writes"),
        some("skipTest", "Skip the test run for", "No containers", "", "skip-test"))),
      h("div", null,
        h("section", { class: "card s" }, h("h2", null, "Findings"), choice("lowest", "Lowest severity to show", "", [["low", "Low"], ["medium", "Medium"], ["high", "High"], ["critical", "Critical"]], "lowest"),
          choice("acceptDays", "Accepted findings return after", "", [[30, "30 days"], [90, "90 days"], [0, "Never"]], "accept-days"),
          some("exposed", "Reachable from the internet", "No containers chosen.", "These move up in the overview.", "exposed")),
        h("section", { class: "card s" }, h("h2", null, "Discord alerts"),
          h("div", { class: "r" }, h("label", { for: "webhook" }, "Webhook address", h("small", null, d.webhookSet ? "Saved. It is never shown again." : "Not set, so nothing is sent.")), h("input", { id: "webhook", type: "password", "data-typed": "", placeholder: d.webhookSet ? "Paste a new one" : "Paste it here", autocomplete: "off", "data-input": "webhook", "data-feature": "webhook" })),
          d.webhookSet && h("div", { class: "r" }, label("Try it out"), h("div", { class: "btns" }, h("button", { type: "button", class: "pick", "data-act": "webhook-test", "data-feature": "webhook-test" }, "Send a test"), h("button", { type: "button", class: "pick", "data-act": "webhook-remove", "data-feature": "webhook-remove" }, "Remove"))),
          choice("alertNow", "Send at once", "Only what you can do something about", [["critical", "Critical or exploited"], ["high", "High and up"], ["none", "Nothing"]], "alert-now"), time("summaryAt", "Send the rest as a summary at", "", "summary-at")),
        h("section", { class: "card s" }, h("h2", null, "Access"), h("label", { class: "r" }, label("Ask for a password", "This app can control Docker, so keep it on your own network"), h("input", { type: "checkbox", role: "switch", class: "sw", checked: d.passwordSet, "data-change": "password", "data-feature": "password" })))))];
}

/* ---------- dialogs ---------- */

const ends = (text, feature, no = "Cancel") => h("div", { class: "ends" }, h("button", { type: "button", class: "pick", "data-act": "close" }, no), h("button", { type: "submit", class: "btn", "data-feature": feature }, text));
const oops = d => d.error && h("p", { class: "error", role: "alert" }, d.error);

const dialogs = {
  folder: d => [h("div", null, h("h2", { id: "dialog-title" }, "Choose a work folder"), h("p", null, "It holds the vulnerability list, about 4 GB. Images are unpacked here too when that is needed. hullcheck only deletes its own files.")),
    !d.disks && !d.error && h("p", null, "Looking at your disks…"),
    d.disks?.length > 0 && h("div", { class: "options", role: "radiogroup", "aria-label": "Disk", "data-feature": "disk" }, d.disks.map(x => h("label", { class: "k", "data-key": x.path }, h("input", { type: "radio", name: "disk", value: x.folder, checked: d.path === x.folder, "data-change": "disk" }),
      h("span", null, h("strong", null, x.path), h("small", null, size(x.free) + " free of " + size(x.total) + "." + (x.array ? " Array disk, so slower." : x.fast ? " SSD, so fast." : "") + (x.appdata && x.docker ? " Your appdata and Docker storage are on it." : x.appdata ? " Your appdata is on it." : x.docker ? " Docker’s storage is on it." : ""))),
      x.suggested ? chip("good", "Suggested") : x.avoid && chip("medium", "Avoid")))),
    h("label", { class: "field" }, "Folder", h("input", { type: "text", name: "path", value: d.path || "", placeholder: "/mnt/disk/hullcheck", autocomplete: "off", spellcheck: "false", autocapitalize: "off", "data-input": "path", "data-feature": "folder-path" })), oops(d), ends(state.busy === "folder" ? "One moment…" : "Use this folder", "use-folder")],
  choose: d => [h("div", null, h("h2", { id: "dialog-title" }, d.key === "exposed" ? "Reachable from the internet" : "Skip the test run"), h("p", null, d.key === "exposed" ? "Tick the containers people can reach from outside, for example through a proxy or a forwarded port." : "Tick the containers whose image should not be started as a test copy.")),
    state.data.containers.length > 8 && h("label", { class: "field" }, "Find", h("input", { type: "search", value: d.q || "", autocomplete: "off", "data-input": "choose-find", "data-feature": "find-container" })),
    h("div", { class: "many" }, state.data.containers.filter(n => n.toLowerCase().includes((d.q || "").toLowerCase())).map(n => h("label", { "data-key": n }, h("input", { type: "checkbox", value: n, checked: d.picked.includes(n), "data-change": "tick" }), h("span", null, n)))), ends("Done", "done")],
  unsaved: () => [h("div", null, h("h2", { id: "dialog-title" }, "Leave without saving?"), h("p", null, "You changed something on this page that is not saved yet.")), ends("Leave", "leave", "Stay")],
  password: d => [h("div", null, h("h2", { id: "dialog-title" }, "Choose a password"), h("p", null, "Everyone who opens hullcheck has to fill it in, once every 30 days. You stay signed in here.")),
    h("input", { type: "text", name: "username", value: "hullcheck", autocomplete: "username", hidden: true }), h("label", { class: "field" }, "New password", h("input", { type: "password", name: "password", "data-typed": "", autocomplete: "new-password", "data-feature": "new-password" })), oops(d), ends("Set password", "set-password")],
};

function dialog() {
  const el = $("#dialog"), d = state.dialog;
  if (!d) { if (el.open) el.close(); return; }
  if (el.dataset.kind !== d.kind) { el.replaceChildren(); el.dataset.kind = d.kind; }
  show(el, h("form", { method: "dialog", novalidate: true }, dialogs[d.kind](d)));
  if (!el.open) el.showModal();
}

function login() {
  return h("section", { class: "card login" }, h("div", { class: "name" }, icon("logo", "logo"), h("h1", null, "hullcheck")), h("form", { "data-form": "login" }, h("input", { type: "text", name: "username", value: "hullcheck", autocomplete: "username", hidden: true }),
    h("label", { class: "field" }, "Password", h("input", { type: "password", name: "password", "data-typed": "", autocomplete: "current-password", "data-feature": "login-password" })), state.error && h("p", { class: "error", role: "alert" }, state.error), h("button", { type: "submit", class: "btn", "data-feature": "login" }, "Sign in")));
}

/* ---------- putting it on the screen ---------- */

const titles = { overview: "Overview", queue: "Scan queue", history: "History", settings: "Settings" };
const views = { overview, container, queue, history, settings };

function paint() {
  const main = $("#main");
  document.body.classList.toggle("out", state.login);
  let view;
  if (state.login) view = login();
  else if (state.failed && !state.data) {
    const gone = state.failed.status === 404;
    view = [head("of-container", at.page === "container" ? back() : icon("logo", "logo"), h("div", { class: "titles" }, h("h1", null, at.name || titles[at.page]))), h("section", { class: "card empty" }, h("h2", null, gone ? "This container is not here any more" : "This page could not be opened"),
      h("p", null, gone ? "It was removed or renamed, or it is stopped and stopped containers are left out in Settings." : state.failed.message + " It tries again by itself."))];
  } else if (state.data || at.page === "queue" && state.live) view = views[at.page](state.data);
  else return;
  document.title = (state.login ? "Sign in" : at.name || titles[at.page]) + " · hullcheck";
  if (!state.login) menu();
  show(main, view);
  main.setAttribute("aria-busy", "false");
  dialog();
}

let toastTimer;
function toast(text, bad) {
  const t = $("#toast");
  t.hidden = false; t.textContent = text; t.classList.toggle("bad", !!bad);
  t.setAttribute("role", bad ? "alert" : "status");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { t.hidden = true; }, bad ? 7000 : 4000);
}

/* ---------- doing things ---------- */

async function go(url, first) {
  if (url) window.history.pushState(null, "", url);
  at = route();
  const p = new URLSearchParams(location.search);
  Object.assign(state, { data: null, failed: null, draft: null, saved: null, dialog: null, error: "", all: {}, limit: 100, q: p.get("q") || "", only: p.get("show") || "" });
  await load();
  if (first) return; // the keyboard starts at the top of a page that was just opened
  scrollTo(0, 0);
  $("#main").focus({ preventScroll: true });
}

function remember() {
  const p = new URLSearchParams();
  if (state.q) p.set("q", state.q);
  if (state.only) p.set("show", state.only);
  window.history.replaceState(null, "", location.pathname + (p.size ? "?" + p : ""));
}

// act runs something that talks to the server, once at a time.
async function act(name, f) {
  if (state.busy) return;
  state.busy = name;
  try { await f(); } catch (e) { if (!state.login) toast(e.message, true); }
  state.busy = "";
  paint();
}

const one = path => "containers/" + seg(at.name) + "/" + path;
const acts = {
  "scan-all": () => act("scan", async () => { await api("POST", "scan"); toast("All containers are in the queue."); await refresh(); }),
  "scan-one": () => act("scan", async () => { await api("POST", one("scan")); toast(at.name + " is in the queue."); await refresh(); }),
  accept: e => act("accept", async () => { await api("POST", one("accept/" + seg(e.dataset.id))); toast("Accepted " + e.dataset.id + (state.data.acceptDays ? ". It returns after " + state.data.acceptDays + " days." : ".")); await load(); }),
  unaccept: e => act("accept", async () => { await api("DELETE", one("accept/" + seg(e.dataset.id))); toast(e.dataset.id + " is shown again."); await load(); }),
  only: e => { state.only = state.only === e.dataset.value ? "" : e.dataset.value; remember(); paint(); },
  all: e => { state.all[e.dataset.value] = true; paint(); },
  more: () => { state.limit = Math.min(2000, state.limit * 2); load(); },
  close: () => { state.dialog = null; dialog(); },
  async folder() {
    const d = state.dialog = { kind: "folder", path: (state.saved || state.data?.settings)?.workFolder || "" };
    dialog();
    try {
      d.disks = (await api("GET", "disks")).disks;
      if (!d.path) d.path = d.disks.find(x => x.suggested)?.folder || "";
    } catch (e) { d.error = e.message; }
    if (state.dialog === d) dialog();
  },
  choose: e => { const key = e.dataset.value; state.dialog = { kind: "choose", key, picked: [...(state.draft[key] || [])] }; dialog(); },
  save: () => act("save", async () => {
    state.error = "";
    const hook = $("[data-feature=webhook]");
    try {
      if (hook.value.trim()) { await api("PUT", "webhook", { url: hook.value }); hook.value = ""; }
      await api("PUT", "settings", state.draft);
      state.saved = structuredClone(state.draft);
      toast("Saved.");
      await load();
    } catch (e) {
      if (e.status !== 400) throw e;
      state.error = e.message;
      scrollTo(0, 0);
    }
  }),
  "webhook-test": () => act("webhook", async () => { await api("POST", "webhook/test"); toast("Sent. Look in Discord."); }),
  "webhook-remove": () => act("webhook", async () => { await api("DELETE", "webhook"); toast("Removed. Nothing is sent any more."); await load(); }),
};

const submits = {
  async folder(d, form) {
    d.error = ""; state.busy = "folder"; dialog();
    try {
      const path = form.elements.path.value.trim();
      await api("PUT", "workfolder", { path });
      state.dialog = null;
      if (state.saved) state.saved.workFolder = state.draft.workFolder = path;
      toast("The work folder is " + path + ".");
    } catch (e) { d.error = e.message; }
    state.busy = "";
    dialog();
    if (!state.dialog) { await live().catch(() => {}); await load(); }
  },
  choose(d) { state.draft[d.key] = d.picked.sort(); state.dialog = null; paint(); },
  unsaved(d) { state.dialog = null; state.draft = null; dialog(); go(d.to); },
  async password(d, form) {
    d.error = "";
    const password = form.elements.password.value;
    try {
      if (!password) throw new Error("Fill in a password, or cancel.");
      await api("PUT", "password", { password });
      state.dialog = null;
      toast("From now on hullcheck asks for this password.");
      dialog();
      return load();
    } catch (e) { d.error = e.message; }
    dialog();
  },
  async login(form) {
    try { await api("POST", "login", { password: form.elements.password.value }); state.error = ""; state.login = false; state.live = null; await load(); $("#main").focus(); }
    catch (e) { state.error = e.message; paint(); $("[data-feature=login-password]").select(); }
  },
};

const changes = {
  mode(e) { document.documentElement.dataset.mode = e.value; try { localStorage.setItem("mode", e.value); } catch { /* it holds until the page closes */ } paint(); },
  toggle(e) { state.draft[e.dataset.key2] = e.checked; },
  choice(e) { state.draft[e.dataset.key2] = e.dataset.kind === "number" ? Number(e.value) : e.value; paint(); },
  pick(e) { state.draft[e.dataset.key2] = e.value; },
  disk(e) { state.dialog.path = e.value; state.dialog.error = ""; $("[data-feature=folder-path]").value = e.value; dialog(); },
  tick(e) { const p = state.dialog.picked; e.checked ? p.push(e.value) : p.splice(p.indexOf(e.value), 1); },
  password(e) {
    if (e.checked) { e.checked = false; state.dialog = { kind: "password" }; dialog(); }
    else { e.checked = true; act("password", async () => { await api("PUT", "password", { password: "" }); toast("hullcheck no longer asks for a password."); await load(); }); }
  },
};

let typing;
const inputs = {
  find(e) { state.q = e.value.trim(); remember(); clearTimeout(typing); typing = setTimeout(load, 150); },
  path(e) { state.dialog.path = e.value; dialog(); },
  "choose-find"(e) { state.dialog.q = e.value; dialog(); },
  webhook() {},
};

document.addEventListener("click", e => {
  const b = e.target.closest("[data-act]");
  if (b) { e.preventDefault(); acts[b.dataset.act](b); return; }
  const a = e.target.closest("a[href^='/']");
  if (!a || e.defaultPrevented || e.button || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
  e.preventDefault();
  const to = a.getAttribute("href");
  if (at.page === "settings" && changed()) { state.dialog = { kind: "unsaved", to }; dialog(); } else go(to);
});
document.addEventListener("change", e => changes[e.target.dataset?.change]?.(e.target));
document.addEventListener("input", e => inputs[e.target.dataset?.input]?.(e.target));
document.addEventListener("submit", e => {
  e.preventDefault();
  if (e.target.dataset.form === "login") submits.login(e.target);
  else if (!state.busy) submits[state.dialog.kind](state.dialog, e.target);
});
$("#dialog").addEventListener("close", () => { state.dialog = null; });
addEventListener("popstate", () => go());
addEventListener("beforeunload", e => { if (at.page === "settings" && changed()) e.preventDefault(); });
addEventListener("storage", e => { if (e.key === "mode") { document.documentElement.dataset.mode = e.newValue || "mixed"; paint(); } });
document.addEventListener("visibilitychange", () => { if (!document.hidden) refresh(); });
setInterval(refresh, 2000);
setInterval(() => { if (!document.hidden && !state.login && state.live?.running.some(j => real(j.until))) paint(); }, 1000);

go(null, true);
