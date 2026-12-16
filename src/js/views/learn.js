// Learn: training platforms, tools (how to install, use and interface them), practice per category.

import { html, raw, icon, $, $$, openUrl, copy, store } from "../core.js";
import { gradient } from "../ui.js";

let DATA = null;
export async function learnData() {
  if (!DATA) DATA = await fetch("data/learn.json").then((r) => r.json()).catch(() => ({ platforms: [], tools: [], practice_by_category: {} }));
  return DATA;
}

const hueFor = (s) => { let h = 7; for (const c of s) h = (h * 31 + c.charCodeAt(0)) % 360; return h; };
const cmd = (c) => html`<div class="lcmd"><code>${c}</code><button class="ibtn" data-copy="${c}" title="Copy">${icon("lucide:copy")}</button></div>`;
const catName = (slug) => store.cats?.find?.((c) => c.slug === slug)?.name || slug;

function wire(view) {
  view.addEventListener("click", (e) => {
    const c = e.target.closest("[data-copy]");
    if (c) { e.preventDefault(); copy(c.dataset.copy); return; }
    const u = e.target.closest("[data-u]");
    if (u) { e.preventDefault(); openUrl(u.dataset.u); }
  });
}

function platTile(p) {
  const hue = hueFor(p.id);
  return html`<a class="tile" href="#/learn/p/${p.id}" style="aspect-ratio:1.7">
    <div class="bg" style="background:${gradient(hue, 44, 16)}"></div>
    <b>${p.name}</b><small>${p.kind} · ${p.level}</small><div class="art">${icon(p.icon || "lucide:graduation-cap")}</div></a>`;
}

function toolTile(t) {
  const hue = hueFor(t.category + t.id);
  return html`<a class="tile" href="#/learn/t/${t.id}" style="aspect-ratio:2.2">
    <div class="bg" style="background:${gradient(hue, 34, 14)}"></div>
    <b>${t.name}</b><small>${t.category}</small><div class="art">${icon(t.icon || "lucide:wrench")}</div></a>`;
}

export async function learnHome({ view, query }) {
  const d = await learnData();
  const tab = query.get("t") || "platforms";
  view.className = "view";
  const kinds = [...new Set(d.platforms.map((p) => p.kind))];
  const toolCats = [...new Set(d.tools.map((t) => t.category))];
  view.innerHTML = String(html`
    <div style="padding:10px 0 6px"><div class="eyebrow">Learn</div><h1 class="h-xl" style="font-size:46px">Get better at hacking</h1>
    <p class="lead" style="margin-top:8px">Where to practise, how each platform works, the tools you need and how to drive them — and for every category, the labs that train it.</p></div>
    <div class="pills" style="margin:18px 0 6px">${[["platforms", "Platforms", d.platforms.length], ["tools", "Tools", d.tools.length], ["practice", "Practice by category", Object.keys(d.practice_by_category).length]].map(([k, l, n]) =>
      html`<a class="${tab === k ? "on" : ""}" href="#/learn?t=${k}">${l}<span class="n">${n}</span></a>`)}</div>
    <div id="l-body"></div>`);
  const body = $("#l-body", view);
  if (tab === "platforms") {
    body.innerHTML = String(html`${kinds.map((k) => html`<div class="section-title"><h2 style="text-transform:capitalize">${k}</h2></div>
      <div class="tiles">${d.platforms.filter((p) => p.kind === k).map(platTile)}</div>`)}`);
  } else if (tab === "tools") {
    body.innerHTML = String(html`${toolCats.map((k) => html`<div class="section-title"><h2 style="text-transform:capitalize">${k.replace(/-/g, " ")}</h2></div>
      <div class="tiles">${d.tools.filter((t) => t.category === k).map(toolTile)}</div>`)}`);
  } else {
    const plat = Object.fromEntries(d.platforms.map((p) => [p.id, p]));
    body.innerHTML = String(html`<div class="cols" style="grid-template-columns:repeat(auto-fill,minmax(340px,1fr))">${Object.entries(d.practice_by_category).map(([slug, items]) => html`
      <div class="box"><h3><a href="#/c/${slug}" style="color:inherit">${catName(slug)}</a><span class="right">${items.length}</span></h3>
      <div class="ref-list">${items.map((it) => html`<a href="#" data-u="${it.url}">${icon(plat[it.platform]?.icon || "lucide:flask-conical", "s")}<span class="u" style="color:var(--text)">${it.name}</span><span class="tg"><span>${plat[it.platform]?.name || it.platform}</span></span></a>`)}</div></div>`)}</div>`);
  }
  wire(view);
}

export async function learnPlatform({ view, params }) {
  const d = await learnData();
  const p = d.platforms.find((x) => x.id === params[0]);
  view.className = "view flush";
  if (!p) { view.innerHTML = String(html`<div class="empty">${icon("lucide:circle-help")}<b>Unknown platform</b></div>`); return; }
  const hue = hueFor(p.id);
  view.innerHTML = String(html`
    <div class="hero"><div class="bg" style="background:${gradient(hue, 42, 10)}"></div>
      <div class="art icon" style="background:${gradient(hue, 56, 24)}">${icon(p.icon || "lucide:graduation-cap")}</div>
      <div class="meta"><div class="eyebrow" style="color:rgba(255,255,255,.8)">${p.kind} · ${p.level}</div><div class="title">${p.name}</div>
        <div class="line">${p.pricing}</div>
        <div class="tags" style="margin-top:14px"><button class="btn accent" data-u="${p.url}">${icon("lucide:external-link")}Open ${p.name}</button></div></div></div>
    <div class="under-hero" style="--hero-fade:linear-gradient(180deg, hsl(${hue} 40% 14% / .6), transparent)"><div style="padding:22px 28px 30px">
      <p class="lead">${p.summary}</p>
      ${p.best_for?.length ? html`<div class="tags" style="margin:14px 0 20px">${p.best_for.map((s) => html`<a class="tag" href="#/c/${s}">${catName(s)}</a>`)}</div>` : ""}
      <div class="cols"><div>
        <div class="group-h">${icon("lucide:rocket")}Getting started</div>
        <div class="steps">${(p.getting_started || []).map((s, i) => html`<div class="box" style="margin-bottom:10px"><h3><span class="mono faint">${String(i + 1).padStart(2, "0")}</span> ${s.title}</h3><p class="desc s">${s.detail}</p>${s.command ? cmd(s.command) : ""}</div>`)}</div>
        <div class="group-h">${icon("lucide:route")}How a challenge is approached</div>
        <div class="box"><ul class="bul">${(p.workflow || []).map((w) => html`<li>${w}</li>`)}</ul></div>
      </div><div>
        <div class="box"><h3>${icon("lucide:lightbulb")}Tips and pitfalls</h3><ul class="bul">${(p.tips || []).map((w) => html`<li>${w}</li>`)}</ul></div>
        ${p.paths?.length ? html`<div class="box"><h3>${icon("lucide:map")}Learning paths</h3><div class="ref-list">${p.paths.map((x) => html`<a href="#" data-u="${x.url}">${icon("lucide:arrow-up-right", "s")}<span class="u" style="color:var(--text)">${x.name}</span><span class="tg">${(x.covers || []).slice(0, 3).map((c) => html`<span>${catName(c)}</span>`)}</span></a>`)}</div></div>` : ""}
      </div></div></div></div>`);
  wire(view);
}

export async function learnTool({ view, params }) {
  const d = await learnData();
  const t = d.tools.find((x) => x.id === params[0]);
  view.className = "view flush";
  if (!t) { view.innerHTML = String(html`<div class="empty">${icon("lucide:circle-help")}<b>Unknown tool</b></div>`); return; }
  const hue = hueFor(t.category + t.id);
  view.innerHTML = String(html`
    <div class="hero"><div class="bg" style="background:${gradient(hue, 38, 10)}"></div>
      <div class="art icon" style="background:${gradient(hue, 50, 22)}">${icon(t.icon || "lucide:wrench")}</div>
      <div class="meta"><div class="eyebrow" style="color:rgba(255,255,255,.8)">Tool · ${t.category}</div><div class="title">${t.name}</div>
        <div class="line">${t.summary}</div>
        <div class="tags" style="margin-top:14px"><button class="btn accent" data-u="${t.url}">${icon("lucide:external-link")}Official site</button></div></div></div>
    <div class="under-hero" style="--hero-fade:linear-gradient(180deg, hsl(${hue} 40% 14% / .6), transparent)"><div style="padding:22px 28px 30px">
      <div class="cols"><div>
        <div class="group-h">${icon("lucide:download")}Install</div><div class="box md">${raw(window.DOMPurify.sanitize(window.marked.parse(t.install || "")))}</div>
        <div class="group-h">${icon("lucide:terminal")}Essential commands</div>
        ${(t.basics || []).map((b) => html`<div class="box" style="margin-bottom:10px"><h3>${b.title}</h3>${cmd(b.command)}${b.note ? html`<p class="desc s" style="margin-top:8px">${b.note}</p>` : ""}</div>`)}
      </div><div>
        <div class="box"><h3>${icon("lucide:plug")}Interfacing and automation</h3><div class="md">${raw(window.DOMPurify.sanitize(window.marked.parse(t.interfacing || "")))}</div></div>
        ${t.docs?.length ? html`<div class="box"><h3>${icon("lucide:book-open")}Documentation</h3><div class="ref-list">${t.docs.map((x) => html`<a href="#" data-u="${x.url}">${icon("lucide:arrow-up-right", "s")}<span class="u" style="color:var(--text)">${x.name}</span></a>`)}</div></div>` : ""}
      </div></div></div></div>`);
  for (const pre of $$(".md pre code", view)) window.hljs?.highlightElement(pre);
  for (const a of $$(".md a", view)) { const u = a.getAttribute("href"); a.onclick = (ev) => { ev.preventDefault(); if (u) openUrl(u); }; }
  wire(view);
}

/** Practice block for a category page / vuln page. */
export async function practiceBox(slugs) {
  const d = await learnData();
  const plat = Object.fromEntries(d.platforms.map((p) => [p.id, p]));
  const items = [];
  for (const s of slugs) for (const it of d.practice_by_category[s] || []) if (!items.some((x) => x.url === it.url)) items.push(it);
  if (!items.length) return "";
  return String(html`<div class="box"><h3>${icon("lucide:flask-conical")}Practise this<span class="right"><a href="#/learn?t=practice">all labs</a></span></h3>
    <div class="ref-list">${items.slice(0, 10).map((it) => html`<a href="#" data-u="${it.url}">${icon(plat[it.platform]?.icon || "lucide:flask-conical", "s")}<span class="u" style="color:var(--text)">${it.name}</span><span class="tg"><span>${plat[it.platform]?.name || it.platform}</span></span></a>`)}</div></div>`);
}
