// Looks at the page as it stands and returns what is wrong with it.
(() => {
  const bad = [], wide = document.documentElement.clientWidth, phone = wide <= 760; // innerWidth grows along with a page that is too wide
  const name = e => e.tagName.toLowerCase() + (e.dataset.feature ? "[" + e.dataset.feature + "]" : e.className ? "." + e.getAttribute("class").split(" ")[0] : "") + " \"" + (e.textContent || e.value || "").trim().slice(0, 30) + "\"";
  const top = document.querySelector("dialog[open]") || document;
  const all = [...top.querySelectorAll("*")].filter(e => !e.closest("svg") && e.checkVisibility({ opacityProperty: true, visibilityProperty: true }));
  const box = e => e.getBoundingClientRect();

  if (document.documentElement.scrollWidth > wide) bad.push("scrolls sideways: " + document.documentElement.scrollWidth + " px wide; " + all.filter(e => box(e).right > wide + 1).slice(0, 3).map(name).join(", "));
  // a part with its own size rules hides what sticks out of it, so the page not scrolling says nothing
  for (const e of all.filter(e => !e.matches(".vh, .vh *, .skip"))) {
    const r = box(e), c = e.parentElement?.closest(".card, .deep, .note, nav");
    if (r.right > wide + 1 || r.left < -1 || c && (r.right > box(c).right + 1 || r.left < box(c).left - 1)) bad.push("sticks out: " + name(e));
  }
  for (const e of all) {
    const s = getComputedStyle(e);
    if (["hidden", "clip"].includes(s.overflowX) && e.scrollWidth > e.clientWidth + 1 && !e.matches(".vh, .vh *, input")) bad.push("cut off: " + name(e) + " " + e.scrollWidth + " > " + e.clientWidth);
    if (s.overflowX === "auto" && e.scrollWidth > e.clientWidth + 1) bad.push("part scrolls sideways: " + name(e));
  }
  for (const e of all.filter(e => e.matches("a[href], button, input, select, summary, textarea"))) {
    const wrap = e.matches(".cover") ? e.closest("[role=row], li") : e.matches("[type=checkbox], [type=radio]") ? e.closest("label") : e;
    const r = box(wrap);
    if (phone && !e.matches(".inline") && (r.height < 43.5 || r.width < 43.5)) bad.push("too small to tap: " + name(e) + " " + Math.round(r.width) + "×" + Math.round(r.height));
    if (phone && e.matches("input:not([type=checkbox], [type=radio]), select, textarea") && parseFloat(getComputedStyle(e).fontSize) < 16) bad.push("phone would zoom in on: " + name(e));
    const label = e.getAttribute("aria-label") || e.textContent.trim() || (e.labels && e.labels[0] && e.labels[0].textContent.trim()) || (e.getAttribute("aria-labelledby") && document.getElementById(e.getAttribute("aria-labelledby")));
    if (!label) bad.push("has no name: " + e.outerHTML.slice(0, 120));
  }

  // a short word split over two lines, such as "Accep-t" on a button that is too narrow
  const split = new Set(), range = document.createRange();
  for (const e of all.filter(e => !e.matches(".vh, .vh *"))) for (const n of e.childNodes) if (n.nodeType === 3) for (const m of n.data.matchAll(/(?<!\S)[A-Za-z]{2,14}(?![^\s.,:;!?])/g)) {
    range.setStart(n, m.index); range.setEnd(n, m.index + m[0].length);
    if (new Set([...range.getClientRects()].map(r => Math.round(r.top))).size > 1) split.add(m[0]);
  }
  if (split.size) bad.push("words split over two lines: " + [...split].slice(0, 6).join(", "));

  const rgba = c => { const m = c.match(/[\d.]+/g).map(Number); return m.length < 4 ? [...m, 1] : m; };
  const over = (a, b) => { const k = a[3]; return [0, 1, 2].map(i => a[i] * k + b[i] * (1 - k)).concat(1); };
  const ground = e => { const l = []; for (let x = e; x; x = x.parentElement) { const b = rgba(getComputedStyle(x).backgroundColor); if (b[3] > 0) l.push(b); if (b[3] === 1) break; } return l.reverse().reduce((a, b) => over(b, a), [255, 255, 255, 1]); };
  const light = c => { const [r, g, b] = c.map(v => (v /= 255) <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4); return 0.2126 * r + 0.7152 * g + 0.0722 * b; };
  const ratio = (a, b) => { const [x, y] = [light(a), light(b)].sort((p, q) => q - p); return (x + 0.05) / (y + 0.05); };
  const low = new Map();
  for (const e of all) {
    const own = [...e.childNodes].some(n => n.nodeType === 3 && n.textContent.trim());
    const field = e.matches("input:not([type=checkbox], [type=radio])");
    if (!own && !field) continue;
    const g = ground(e), t = over(rgba(getComputedStyle(e).color), g), k = ratio(t, g);
    if (k < 4.5) low.set(k.toFixed(2) + " " + name(e).split(" ")[0], name(e));
    if (field && e.placeholder) { const p = ratio(over(rgba(getComputedStyle(e, "::placeholder").color), g), g); if (p < 4.5) low.set("placeholder " + p.toFixed(2), name(e)); }
  }
  for (const [k, v] of low) bad.push("hard to read, contrast " + k + ": " + v);

  const ids = [...document.querySelectorAll("[id]")].map(e => e.id), twice = ids.filter((x, i) => ids.indexOf(x) !== i);
  if (twice.length) bad.push("same id twice: " + twice);
  if (document.querySelectorAll("h1").length !== 1) bad.push("needs exactly one h1");
  if (/undefined|NaN|\[object|Invalid Date/.test(document.body.innerText)) bad.push("nonsense in the text: " + document.body.innerText.match(/.{0,40}(undefined|NaN|\[object|Invalid Date).{0,20}/)[0]);
  const features = [...new Set(all.filter(e => e.dataset.feature).map(e => e.dataset.feature))].sort();
  return { bad: bad.slice(0, 12), features };
})()
