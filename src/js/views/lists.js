import { practiceBox } from "./learn.js";
// List ("see all"), browse (all categories), category page, search, library.

import { html, raw, icon, invoke, go, $, $$, esc, fmtNum, fmtCompact, cat, store, parseHash, openUrl, t, N_, localPrimer } from "../core.js";
import {
  infiniteTracks, filterBar, wireFilters, wireCards, gradient, card, cover, shelf, wireRows, trackTable, catArt,
} from "../ui.js";

// ------------------------------------------------------------------ list
export async function list({ view, query }) {
  let f = {};
  try { f = JSON.parse(query.get("f") || "{}"); } catch {}
  f.sort = f.sort || "new";
  const title = query.get("t") || t("Vulnerabilities");
  view.className = "view";
  view.innerHTML = String(html`
    <div style="padding:10px 0 4px"><div class="eyebrow">${t("Collection")}</div><h1 class="h-xl" style="font-size:44px">${title}</h1>
    <div class="muted" id="l-total" style="margin-top:6px">&nbsp;</div></div>
    <div id="l-f">${filterBar(f)}</div><div id="l-t"></div>`);
  const load = () => infiniteTracks($("#l-t", view), (offset, limit) => invoke("list", { filters: f, offset, limit }), {
    onTotal: (n) => ($("#l-total", view).textContent = t("{n} vulnerabilities", { n: fmtNum(n) })),
  });
  wireFilters($("#l-f", view), f, () => {
    history.replaceState(null, "", `#/list?f=${encodeURIComponent(JSON.stringify(f))}&t=${encodeURIComponent(title)}`);
    load();
  });
  wireCards($("#l-t", view));
  await load();
}

// ------------------------------------------------------------------ browse
export const GROUPS = [
  ["domain", N_("CTF & pentest domains"), N_("Where the bug lives — the categories CTF boards and engagements are organised by")],
  ["class", N_("Bug classes"), N_("What went wrong — from SQL injection to use-after-free")],
  ["lang", N_("Languages & runtimes"), N_("The language of the vulnerable code, from C to Solidity")],
];

export function tile(k) {
  return html`<div class="tile" data-cat="${k.slug}" title="${k.tagline}">
    <div class="bg" style="background:${gradient(k.hue, 50, 22)}"></div>
    <b>${k.name}</b><small>${k.count ? fmtCompact(k.count) + " " + t("vulns") : "—"}${k.kev ? ` · ${fmtCompact(k.kev)} KEV` : ""}</small>
    <div class="art">${icon(k.icon)}</div>
  </div>`;
}

export async function browse({ view }) {
  view.className = "view";
  view.innerHTML = String(html`
    <div style="padding:10px 0 0"><div class="eyebrow">${t("Browse")}</div><h1 class="h-xl" style="font-size:46px">${t("All categories")}</h1>
    <p class="lead" style="margin-top:8px">${t("{n} categories. Every vulnerability is classified automatically from its CWE weaknesses, affected products (CPE), package ecosystems, exploit metadata and description — most belong to several.", { n: store.cats.length })}</p></div>
    ${GROUPS.map(([g, name, s]) => {
      const list = store.cats.filter((c) => c.group === g).sort((a, b) => b.count - a.count);
      return html`<div class="section-title"><h2>${t(name)}</h2><span>${list.length} · ${t(s)}</span></div><div class="tiles">${list.map(tile)}</div>`;
    })}`);
  view.addEventListener("click", (e) => {
    const el = e.target.closest("[data-cat]");
    if (el) go("/c/" + el.dataset.cat);
  });
}

// ------------------------------------------------------------------ category
export async function category({ view, params, query, isCurrent }) {
  const slug = params[0];
  const data = await invoke("category", { slug });
  if (!isCurrent()) return;
  const k = { ...data.category, ...(cat(slug) || {}) };
  const s = data.stats;
  const f = { category: slug, sort: query.get("sort") || "heat" };
  view.className = "view flush";
  view.style.setProperty("--h", `hsl(${k.hue} 60% 45%)`);
  const p = localPrimer(data.primer);
  view.innerHTML = String(html`
    <div class="hero">
      <div class="bg" style="background:${gradient(k.hue, 46, 12)}"></div>
      <div class="art icon" style="background:${gradient(k.hue, 58, 26)}">${icon(k.icon)}</div>
      <div class="meta">
        <div class="eyebrow" style="color:rgba(255,255,255,.8)">${k.group === "lang" ? t("Language") : k.group === "class" ? t("Bug class") : t("Domain")}</div>
        <div class="title">${k.name}</div>
        <div class="line" style="font-size:15px">${k.tagline}</div>
        <div class="line"><b>${t("{n} vulnerabilities", { n: fmtNum(s.total) })}</b><span class="dotsep"></span>${t("{n} exploited in the wild", { n: fmtNum(s.kev) })}<span class="dotsep"></span>${t("{n} with public exploits", { n: fmtNum(s.exploits) })}<span class="dotsep"></span>${fmtNum(s.msf)} Metasploit<span class="dotsep"></span>${t("{n} this year", { n: fmtNum(s.this_year) })}</div>
      </div>
    </div>
    <div class="under-hero" style="--hero-fade:linear-gradient(180deg, hsl(${k.hue} 45% 18% / .55), transparent)">
      <div class="actions">
        <button class="play" id="c-play" title="${t("Open the hottest one")}">${icon("lucide:play")}</button>
        <button class="btn" id="c-kev">${icon("lucide:flame")}${t("Exploited only")}</button>
        <button class="btn" id="c-msf">${icon("lucide:crosshair")}${t("Metasploit-ready")}</button>
      </div>
      <div style="padding:0 28px">
        <div class="cols" style="margin:8px 0 26px">
          <div class="box tint">
            <h3>${icon("lucide:book-open")}${t("About {name}", { name: k.name })}</h3>
            <p class="desc s">${k.description}</p>
            ${p ? html`
              <div class="group-h" style="font-size:14px;margin-top:16px">${icon("lucide:microscope")}${t("Root cause")}</div><p class="desc s">${p.root_cause}</p>
              <div class="group-h" style="font-size:14px">${icon("lucide:swords")}${t("How it is exploited")}</div><p class="desc s">${p.exploitation}</p>
              <div class="group-h" style="font-size:14px">${icon("lucide:flag")}${t("In CTFs")}</div><p class="desc s">${p.ctf_tips}</p>` : ""}
          </div>
          <div>
            ${p ? html`<div class="box"><h3>${icon("lucide:code")}${t("Example")}</h3><pre class="code"><code>${p.example}</code></pre></div>` : ""}
            ${data.products.length ? html`<div class="box"><h3>${icon("lucide:package")}${t("Most affected products")}</h3>
              <div class="tags">${data.products.map((x) => html`<span class="tag" data-q="${x.product}">${x.product}<span class="faint mono">${x.count}</span></span>`)}</div></div>` : ""}
            <div id="c-practice"></div>
          </div>
        </div>
        ${data.featured.length ? shelf({ key: "featured", title: N_("Essentials"), subtitle: t("The {name} vulnerabilities to know first", { name: k.name }), items: data.featured }) : ""}
        <div class="section-title" style="margin-top:6px"><h2>${t("All {name}", { name: k.name })}</h2><span id="c-total"></span></div>
        <div id="c-f">${filterBar(f)}</div>
        <div id="c-t"></div>
      </div>
    </div>`);
  for (const pre of $$("pre code", view)) window.hljs?.highlightElement(pre);
  practiceBox([slug]).then((h) => { const el = $("#c-practice", view); if (el) { el.innerHTML = h; el.onclick = (e) => { const u = e.target.closest("[data-u]"); if (u) { e.preventDefault(); openUrl(u.dataset.u); } }; } });
  wireRows(view);
  wireCards(view);
  $$("[data-q]", view).forEach((t) => (t.onclick = () => go("/search?q=" + encodeURIComponent(t.dataset.q))));
  $("#c-play", view).onclick = () => data.featured[0] && go("/v/" + data.featured[0].id);
  const load = () => infiniteTracks($("#c-t", view), (offset, limit) => invoke("list", { filters: f, offset, limit }), {
    onTotal: (n) => ($("#c-total", view).textContent = t("{n} matching", { n: fmtNum(n) })),
  });
  wireFilters($("#c-f", view), f, load);
  $("#c-kev", view).onclick = () => { f.kev = !f.kev; $("#c-f", view).innerHTML = String(filterBar(f)); load(); };
  $("#c-msf", view).onclick = () => { f.msf = !f.msf; $("#c-f", view).innerHTML = String(filterBar(f)); load(); };
  await load();
}

// ------------------------------------------------------------------ search
export async function search({ view, query, isCurrent }) {
  const q = (query.get("q") || "").trim();
  const input = $("#search");
  if (input && document.activeElement !== input) input.value = q;
  view.className = "view";
  if (!q) {
    view.innerHTML = String(html`<div style="padding-top:8px"><h1 class="h-m" style="margin-bottom:14px">${t("Browse all")}</h1>
      ${GROUPS.map(([g, name]) => html`<div class="section-title"><h2 style="font-size:19px">${t(name)}</h2></div>
        <div class="tiles">${store.cats.filter((c) => c.group === g).sort((a, b) => b.count - a.count).map(tile)}</div>`)}</div>`);
    view.addEventListener("click", (e) => { const el = e.target.closest("[data-cat]"); if (el) go("/c/" + el.dataset.cat); });
    return;
  }
  const f = { sort: "" };
  const ql = q.toLowerCase();
  const cats = store.cats.filter((c) => c.name.toLowerCase().includes(ql) || c.slug.includes(ql)).slice(0, 8);
  view.innerHTML = String(html`<div id="s-f">${filterBar({ ...f, sort: "heat" })}</div><div id="s-r"><div style="padding:30px;text-align:center"><span class="loader"></span></div></div>`);
  const run = async () => {
    const rows = await invoke("search", { query: q, filters: f, limit: 300 });
    if (!isCurrent()) return;
    const top = rows[0];
    $("#s-r", view).innerHTML = String(html`
      ${cats.length ? html`<div class="section-title" style="margin-top:4px"><h2 style="font-size:20px">${t("Categories")}</h2></div><div class="tiles" style="margin-bottom:10px">${cats.map(tile)}</div>` : ""}
      ${top ? html`
        <div class="cols" style="grid-template-columns:minmax(300px,420px) minmax(0,1fr);margin-top:14px">
          <div><div class="section-title" style="margin-top:0"><h2 style="font-size:20px">${t("Top result")}</h2></div>
            <div class="card" data-id="${top.id}" style="padding:20px;background:var(--panel-2)">
              <div style="display:flex;gap:18px;align-items:center"><div class="cv" style="width:110px;flex:none">${cover(top)}</div>
              <div style="min-width:0"><div class="mono faint" style="font-size:12px">${top.id}</div><div style="font-size:22px;font-weight:800;letter-spacing:-.02em;line-height:1.15">${top.title}</div>
              <div class="muted" style="font-size:13px;margin-top:6px">${[top.vendor, top.product].filter(Boolean).join(" · ")}</div></div></div>
              <p class="desc s" style="margin-top:14px;display:-webkit-box;-webkit-line-clamp:4;-webkit-box-orient:vertical;overflow:hidden">${top.summary}</p>
            </div></div>
          <div style="min-width:0"><div class="section-title" style="margin-top:0"><h2 style="font-size:20px">${t("Vulnerabilities")}</h2><span>${t("{n} results", { n: fmtNum(rows.length) + (rows.length >= 300 ? "+" : "") })}</span></div>
            ${trackTable(rows.slice(0, 300))}</div>
        </div>` : html`<div class="empty">${icon("lucide:search-x")}<b>${t("No results for “{q}”", { q })}</b>${t("Try a CVE id, a product, a vendor or a bug class.")}</div>`}`);
  };
  wireFilters($("#s-f", view), f, run);
  wireCards($("#s-r", view));
  $("#s-r", view).addEventListener("click", (e) => { const el = e.target.closest("[data-cat]"); if (el) go("/c/" + el.dataset.cat); });
  await run();
}

// ------------------------------------------------------------------ library
export async function library({ view, query }) {
  const tab = query.get("tab") || "saved";
  const data = await invoke("library");
  const tabs = [["saved", N_("Saved"), "lucide:bookmark"], ["notes", N_("With notes"), "lucide:notebook-pen"], ["history", N_("History"), "lucide:history"]];
  const rows = data[tab] || [];
  view.className = "view";
  view.innerHTML = String(html`
    <div style="padding:10px 0 4px"><div class="eyebrow">${t("Your library")}</div><h1 class="h-xl" style="font-size:44px">${t("Library")}</h1></div>
    <div class="filters">${tabs.map(([k, l, i]) => html`<button class="chipf ${k === tab ? "on" : ""}" data-tab="${k}">${icon(i)}${t(l)}<span class="mono faint">${data[k].length}</span></button>`)}</div>
    ${rows.length ? trackTable(rows) : html`<div class="empty">${icon(tabs.find((x) => x[0] === tab)[2])}<b>${t("Nothing here yet")}</b>
      ${tab === "saved" ? t("Save vulnerabilities with the bookmark button on their page.") : tab === "notes" ? t("Write notes on any vulnerability page — they stay local.") : t("Vulnerabilities you open appear here.")}</div>`}`);
  $$("[data-tab]", view).forEach((b) => (b.onclick = () => go("/library?tab=" + b.dataset.tab)));
  wireCards(view);
}
