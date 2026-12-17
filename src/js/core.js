// Core helpers: backend calls, safe HTML templating, icons, router, toasts, modals.

const T = window.__TAURI__;
export const invoke = (cmd, args) => T.core.invoke(cmd, args);
export const listen = (ev, cb) => T.event.listen(ev, cb);
// ---------------------------------------------------------------- i18n
// t('English text', {n: 3}) returns the text in the UI language. English is the
// source and the key; src/i18n/<lang>.json maps it. A missing entry shows the
// English, and scripts/check.sh fails on any key missing from tr.json.
const LANGS = ["en", "tr"];
let LANG = "en";
let CATALOG = {};
let CAT_NAMES = {}; // slug -> { name, tagline, description } in the UI language
let PRIMERS = {}; // slug -> { root_cause, exploitation, detection, ctf_tips }
let PLAYBOOK = {}; // English remediation/tool text -> UI language ({} = a value in the English)
let MESSAGES = {}; // backend errors and sync progress, same {} convention
export async function initI18n(pref) {
  const sys = (navigator.language || "en").toLowerCase().startsWith("tr") ? "tr" : "en";
  LANG = LANGS.includes(pref) ? pref : sys;
  document.documentElement.lang = LANG;
  const load = (f) => fetch(`i18n/${f}`).then((r) => r.json()).catch(() => ({}));
  [CATALOG, CAT_NAMES, PRIMERS, PLAYBOOK, MESSAGES] = LANG === "en" ? [{}, {}, {}, {}, {}]
    : await Promise.all([load(`${LANG}.json`), load(`${LANG}.categories.json`), load(`${LANG}.primers.json`), load(`${LANG}.playbook.json`), load(`${LANG}.messages.json`)]);
  PLAYBOOK_PATTERNS = patterns(PLAYBOOK);
  MESSAGE_PATTERNS = patterns(MESSAGES);
}
// "{}" entries as regexes, most specific first ("Upgrade {} to a fixed
// release" before "Upgrade {} to {}").
const patterns = (cat) => Object.entries(cat)
  .filter(([en]) => en.includes("{}"))
  .sort((a, b) => b[0].replace(/\{\}/g, "").length - a[0].replace(/\{\}/g, "").length)
  .map(([en, tr]) => [new RegExp("^" + en.split("{}").map((p) => p.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("(.+?)") + "$", "s"), tr]);
export const lang = () => LANG;

// ---------------------------------------------------------------- theme
// "system" (default), "dark" or "light", kept in localStorage: it only concerns
// this window. <html data-theme> drives the CSS; the native title bar follows.
const THEME_KEY = "gedik-theme";
const media = window.matchMedia("(prefers-color-scheme: light)");
export const themePref = () => localStorage.getItem(THEME_KEY) || "system";
export function applyColorScheme() {
  const pref = themePref();
  const theme = pref === "system" ? (media.matches ? "light" : "dark") : pref;
  document.documentElement.dataset.theme = theme;
  window.__TAURI__?.window?.getCurrentWindow?.().setTheme(pref === "system" ? null : theme).catch(() => {});
}
export function setThemePref(pref) {
  localStorage.setItem(THEME_KEY, pref);
  applyColorScheme();
}
media.addEventListener("change", () => themePref() === "system" && applyColorScheme());
/** Marks a literal for translation where it is defined; t() translates it where shown. */
export const N_ = (s) => s;
export const locale = () => (LANG === "tr" ? "tr-TR" : "en-GB");
export function t(s, vars) {
  let out = CATALOG[s] || s;
  if (vars) out = out.replace(/\{(\w+)\}/g, (m, k) => (k in vars ? String(vars[k]) : m));
  return out;
}

// Modifier key label for shortcut hints: Cmd on macOS, Ctrl elsewhere.
export const MOD = /Mac/.test(navigator.platform) ? "⌘" : "Ctrl+";

// ---------------------------------------------------------------- templating
// html`...${x}...` escapes every interpolation unless wrapped in raw().
class Raw { constructor(s) { this.s = s; } toString() { return this.s; } }
export const raw = (s) => new Raw(s ?? "");
const ESC = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
// Markdown → sanitized HTML. Images and media are dropped: rendered text can come
// from an AI model that read untrusted advisories, and a remote image URL is a way
// to smuggle data out.
const MD_FORBID = { FORBID_TAGS: ["img", "picture", "video", "audio", "source", "iframe", "object", "embed", "form", "input", "style"], FORBID_ATTR: ["style", "srcset"] };
export const md = (text) => window.DOMPurify.sanitize(window.marked.parse(text || ""), MD_FORBID);
// Same, but keeps images: only for documents fetched from a known source (lab
// write-ups), never for model output.
export const mdWithImages = (text) =>
  window.DOMPurify.sanitize(window.marked.parse(text || ""), { FORBID_TAGS: MD_FORBID.FORBID_TAGS.filter((t) => t !== "img"), FORBID_ATTR: MD_FORBID.FORBID_ATTR });
export const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ESC[c]);
function part(v) {
  if (v == null || v === false) return "";
  if (v instanceof Raw) return v.s;
  if (Array.isArray(v)) return v.map(part).join("");
  return esc(v);
}
export function html(strings, ...vals) {
  let out = strings[0];
  for (let i = 0; i < vals.length; i++) out += part(vals[i]) + strings[i + 1];
  return new Raw(out);
}
export const $ = (sel, root = document) => root.querySelector(sel);
export const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];

// ---------------------------------------------------------------- icons
// "lucide:flame" -> <use href="#lucide-flame">, "si:python" -> #si-python
export function iconId(name) {
  if (!name) return "lucide-circle";
  const [set, n] = name.includes(":") ? name.split(":") : ["lucide", name];
  return `${set}-${n}`;
}
export const icon = (name, cls = "") =>
  raw(`<svg class="i ${cls}" aria-hidden="true"><use href="#${iconId(name)}"/></svg>`);

export async function loadSprite() {
  const txt = await fetch("vendor/icons.svg").then((r) => r.text());
  const d = document.createElement("div");
  d.id = "sprite";
  d.innerHTML = txt;
  document.body.prepend(d);
}

// ---------------------------------------------------------------- formatting
// Numbers follow the UI language: 437.208 / %12,5 / 1,9 B in Turkish,
// 437,208 / 12.5% / 1.9K in English. CVSS scores stay "9.8" (a score
// written the same everywhere, like a version).
const numLocale = () => (LANG === "tr" ? "tr-TR" : "en-US");
export const fmtNum = (n) => (n ?? 0).toLocaleString(numLocale());
/** A decimal with exactly `d` fraction digits. */
export const fmtDec = (x, d = 1) =>
  Number(x ?? 0).toLocaleString(numLocale(), { minimumFractionDigits: d, maximumFractionDigits: d });
export const fmtCompact = (n) =>
  new Intl.NumberFormat(numLocale(), { notation: "compact", maximumFractionDigits: n >= 1e4 && n < 1e6 ? 0 : 1 }).format(n ?? 0);
export const fmtDate = (s) => {
  if (!s) return "";
  const d = new Date(s.length <= 10 ? s + "T00:00:00Z" : s.endsWith("Z") ? s : s + "Z");
  if (isNaN(d)) return s.slice(0, 10);
  return d.toLocaleDateString(locale(), { day: "numeric", month: "short", year: "numeric" });
};
export const ago = (s) => {
  if (!s) return "";
  const d = new Date(s.length <= 10 ? s + "T00:00:00Z" : s.endsWith("Z") ? s : s + "Z");
  const sec = (Date.now() - d) / 1000;
  if (isNaN(sec)) return "";
  if (sec < 60) return t("just now");
  const rtf = new Intl.RelativeTimeFormat(locale(), { numeric: "always", style: "short" });
  if (sec < 3600) return rtf.format(-Math.floor(sec / 60), "minute");
  if (sec < 86400) return rtf.format(-Math.floor(sec / 3600), "hour");
  if (sec < 86400 * 30) return rtf.format(-Math.floor(sec / 86400), "day");
  if (sec < 86400 * 365) return rtf.format(-Math.floor(sec / 86400 / 30), "month");
  return rtf.format(-Math.floor(sec / 86400 / 365), "year");
};
export const pct = (x, d = 1) =>
  x == null ? "—" : new Intl.NumberFormat(numLocale(), { style: "percent", minimumFractionDigits: d, maximumFractionDigits: d }).format(x);
export const host = (u) => { try { return new URL(u).hostname.replace(/^www\./, ""); } catch { return u; } };
export function hash(s) {
  let h = 2166136261;
  for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 16777619); }
  return h >>> 0;
}

// ---------------------------------------------------------------- shared state
export const store = {
  cats: [],            // category list with counts
  catMap: new Map(),   // slug -> category
  stats: null,
  settings: null,
};
export async function loadCategories() {
  store.cats = (await invoke("categories")).map(localCat);
  store.catMap = new Map(store.cats.map((c) => [c.slug, c]));
}
export const cat = (slug) => store.catMap.get(slug);
/** A category object with its name and tagline in the UI language. */
export const localCat = (c) => (c && CAT_NAMES[c.slug] ? { ...c, ...CAT_NAMES[c.slug] } : c);
let PLAYBOOK_PATTERNS = [];
/** Remediation steps and tool hints come from playbook.rs in English: the
 * exact sentence, or a pattern like "Upgrade {} to {}" whose values (package,
 * version) are kept and themselves translated when they are phrases. */
export function tPlaybook(s) {
  if (!s || LANG === "en") return s;
  if (PLAYBOOK[s]) return PLAYBOOK[s];
  for (const [re, tr] of PLAYBOOK_PATTERNS) {
    const m = s.match(re);
    if (m) return tr.replace(/\{(\d)\}/g, (_, i) => PLAYBOOK[m[+i + 1]] || m[+i + 1]);
  }
  return s;
}

let MESSAGE_PATTERNS = [];
/** A message from the backend (an error, a sync step) in the UI language: the
 * exact text, a "{}" pattern whose values are translated in turn ("Vulhub
 * labs: 3 records"), or "context: message" translated part by part. */
export function tMsg(s, depth = 0) {
  s = String(s ?? "");
  if (!s || LANG === "en" || depth > 4) return s;
  if (MESSAGES[s]) return MESSAGES[s];
  for (const [re, tr] of MESSAGE_PATTERNS) {
    const m = s.match(re);
    // {1n}: the value is a number ("12.3" -> "12,3"); plain {1} is translated as text
    if (m) return tr.replace(/\{(\d)(n?)\}/g, (_, i, n) => (n && /^\d+(\.\d+)?$/.test(m[+i + 1]) ? fmtDec(m[+i + 1], (m[+i + 1].split(".")[1] || "").length) : tMsg(m[+i + 1], depth + 1)));
  }
  const i = s.indexOf(": ");
  if (i > 0) return `${tMsg(s.slice(0, i), depth + 1)}: ${tMsg(s.slice(i + 2), depth + 1)}`;
  return s;
}

/** A bug-class primer in the UI language (the code example stays as it is). */
export const localPrimer = (p) => (p && PRIMERS[p.slug] ? { ...p, ...PRIMERS[p.slug] } : p);

// ---------------------------------------------------------------- toast / modal / clipboard
let toastT;
export function toast(msg) {
  let t = $(".toast");
  if (!t) { t = document.createElement("div"); t.className = "toast"; document.body.append(t); }
  t.textContent = msg;
  t.classList.add("on");
  clearTimeout(toastT);
  toastT = setTimeout(() => t.classList.remove("on"), 1900);
}
export async function copy(text, what) {
  try { await navigator.clipboard.writeText(text); toast(what || t("Copied to clipboard")); }
  catch { toast(t("Clipboard not available")); }
}
// ---------------------------------------------------------------- new release
/** Show (or hide) the top-bar chip for a newer release; `u` is update_check's answer. */
export function showUpdate(u) {
  const b = $("#top-update");
  if (!b) return;
  b.hidden = !(u && u.newer);
  if (b.hidden) return;
  $("span", b).textContent = t("Gedik {v}", { v: u.latest });
  b.title = t("A new version is available");
  b.onclick = () => updateModal(u);
}

export function updateModal(u) {
  const brew = "brew upgrade --cask gedik";
  const m = modal(t("Gedik {v} is available", { v: u.latest }), html`<div style="padding:18px 22px;display:grid;gap:14px">
      <p>${t("You have {current}. The release page lists what changed and has the installers for every system.", { current: u.current })}</p>
      ${u.brew ? html`<div><p class="faint" style="font-size:12px;margin-bottom:6px">${t("Installed with Homebrew: update with")}</p>
        <div style="display:flex;gap:8px;align-items:center"><code class="mono" style="flex:1">${brew}</code><button class="btn" data-copy>${icon("lucide:copy")}${t("Copy")}</button></div></div>` : ""}
      <div><button class="btn primary" data-open>${icon("lucide:download")}${t("Open the release page")}</button></div>
    </div>`, { wide: false });
  const c = $("[data-copy]", m.body);
  if (c) c.onclick = () => copy(brew);
  $("[data-open]", m.body).onclick = () => { invoke("open_url", { url: u.url }).catch((e) => toast(tMsg(e))); m.close(); };
}

export function modal(title, body, { wide = true } = {}) {
  const bg = document.createElement("div");
  bg.className = "modal-bg";
  bg.innerHTML = html`<div class="modal" style="${wide ? "" : "width:min(720px,100%)"}">
      <div class="mh"><b>${title}</b><button class="ibtn" data-close>${icon("lucide:x")}</button></div>
      <div class="mb">${raw(String(body))}</div></div>`;
  const close = () => { bg.remove(); document.removeEventListener("keydown", onKey); };
  const onKey = (e) => e.key === "Escape" && close();
  bg.addEventListener("click", (e) => { if (e.target === bg || e.target.closest("[data-close]")) close(); });
  document.addEventListener("keydown", onKey);
  document.body.append(bg);
  return { el: bg, close, body: $(".mb", bg) };
}
export const openUrl = (url) => invoke("open_url", { url }).catch((e) => toast(tMsg(e)));

// ---------------------------------------------------------------- router
// Routes: #/home  #/browse  #/c/<slug>  #/v/<id>  #/search?q=  #/list?f=<json>  #/library  #/settings
const routes = [];
export function route(pattern, handler) { routes.push({ pattern, handler }); }
export function go(path) { if (location.hash !== "#" + path) location.hash = path; else render(); }
export function parseHash() {
  const h = location.hash.replace(/^#/, "") || "/home";
  const [path, qs] = h.split("?");
  return { path, query: new URLSearchParams(qs || "") };
}
let renderSeq = 0;
export async function render() {
  const { path, query } = parseHash();
  const seq = ++renderSeq;
  for (const r of routes) {
    const m = path.match(r.pattern);
    if (m) {
      // Fresh element per navigation so listeners never pile up across views.
      const old = $("#view");
      const view = old.cloneNode(false);
      view.removeAttribute("style");
      old.replaceWith(view);
      const scroller = $("#scroller");
      try {
        await r.handler({ params: m.slice(1).map(decodeURIComponent), query, view, isCurrent: () => seq === renderSeq });
      } catch (e) {
        console.error(e);
        if (seq === renderSeq) view.innerHTML = html`<div class="empty">${icon("lucide:triangle-alert")}<b>${t("Something went wrong")}</b>${tMsg(e)}</div>`;
      }
      if (seq === renderSeq && !sessionStorage.getItem("keep-scroll")) scroller.scrollTop = 0;
      sessionStorage.removeItem("keep-scroll");
      document.dispatchEvent(new CustomEvent("routed", { detail: { path } }));
      return;
    }
  }
  go("/home");
}
