// Learn: training platforms, tools (how to install, use and interface them), practice per category.

import { html, raw, icon, $, $$, openUrl, copy, store, md, t, N_, lang } from "../core.js";
import { gradient } from "../ui.js";

let DATA = null;
export async function learnData() {
  if (!DATA) {
    DATA = await fetch("data/learn.json").then((r) => r.json()).catch(() => ({ platforms: [], tools: [], practice_by_category: {} }));
    const tr = lang() === "en" ? {} : await fetch(`i18n/${lang()}.learn.json`).then((r) => r.json()).catch(() => ({}));
    localize(DATA, tr);
  }
  return DATA;
}

/** Overlay the UI-language prose on the guides. Lists merge by position, so
 * commands, URLs and names always come from data/learn.json; the *_label
 * fields are for display, grouping stays on the raw values. */
function localize(d, tr) {
  for (const p of d.platforms) {
    const o = tr.platforms?.[p.id];
    if (o) {
      Object.assign(p, { pricing: o.pricing, summary: o.summary, workflow: o.workflow, tips: o.tips });
      p.getting_started = (p.getting_started || []).map((g, i) => ({ ...g, ...o.getting_started?.[i] }));
    }
    p.kind_label = tr.kinds?.[p.kind] || p.kind;
    p.level_label = tr.levels?.[p.level] || p.level;
  }
  for (const tool of d.tools) {
    const o = tr.tools?.[tool.id];
    if (o) {
      Object.assign(tool, { summary: o.summary, install: o.install, interfacing: o.interfacing });
      tool.basics = (tool.basics || []).map((b, i) => ({ ...b, ...o.basics?.[i] }));
    }
    tool.category_label = tr.tool_categories?.[tool.category] || tool.category.replace(/-/g, " ");
  }
  d.kind_labels = tr.kinds || {};
  d.category_labels = tr.tool_categories || {};
}

const hueFor = (s) => { let h = 7; for (const c of s) h = (h * 31 + c.charCodeAt(0)) % 360; return h; };
const cmd = (c) => html`<div class="lcmd"><code>${c}</code><button class="ibtn" data-copy="${c}" title="${t("Copy")}">${icon("lucide:copy")}</button></div>`;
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
    <b>${p.name}</b><small>${p.kind_label} · ${p.level_label}</small><div class="art">${icon(p.icon || "lucide:graduation-cap")}</div></a>`;
}

function toolTile(tool) {
  const hue = hueFor(tool.category + tool.id);
  return html`<a class="tile" href="#/learn/t/${tool.id}" style="aspect-ratio:2.2">
    <div class="bg" style="background:${gradient(hue, 34, 14)}"></div>
    <b>${tool.name}</b><small>${tool.category_label}</small><div class="art">${icon(tool.icon || "lucide:wrench")}</div></a>`;
}

export async function learnHome({ view, query }) {
  const d = await learnData();
  const tab = query.get("t") || "platforms";
  view.className = "view";
  const kinds = [...new Set(d.platforms.map((p) => p.kind))];
  const toolCats = [...new Set(d.tools.map((x) => x.category))];
  view.innerHTML = String(html`
    <div style="padding:10px 0 6px"><div class="eyebrow">${t("Learn")}</div><h1 class="h-xl" style="font-size:46px">${t("Get better at hacking")}</h1>
    <p class="lead" style="margin-top:8px">${t("Where to practise, how each platform works, the tools you need and how to drive them — and for every category, the labs that train it.")}</p></div>
    <div class="pills" style="margin:18px 0 6px">${[["platforms", N_("Platforms"), d.platforms.length], ["tools", N_("Tools"), d.tools.length], ["practice", N_("Practice by category"), Object.keys(d.practice_by_category).length]].map(([k, l, n]) =>
      html`<a class="${tab === k ? "on" : ""}" href="#/learn?t=${k}">${t(l)}<span class="n">${n}</span></a>`)}</div>
    <div id="l-body"></div>`);
  const body = $("#l-body", view);
  if (tab === "platforms") {
    body.innerHTML = String(html`${kinds.map((k) => html`<div class="section-title"><h2 style="text-transform:capitalize">${d.kind_labels[k] || k}</h2></div>
      <div class="tiles">${d.platforms.filter((p) => p.kind === k).map(platTile)}</div>`)}`);
  } else if (tab === "tools") {
    body.innerHTML = String(html`${toolCats.map((k) => html`<div class="section-title"><h2 style="text-transform:capitalize">${d.category_labels[k] || k.replace(/-/g, " ")}</h2></div>
      <div class="tiles">${d.tools.filter((x) => x.category === k).map(toolTile)}</div>`)}`);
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
  if (!p) { view.innerHTML = String(html`<div class="empty">${icon("lucide:circle-help")}<b>${t("Unknown platform")}</b></div>`); return; }
  const hue = hueFor(p.id);
  view.innerHTML = String(html`
    <div class="hero"><div class="bg" style="background:${gradient(hue, 42, 10)}"></div>
      <div class="art icon" style="background:${gradient(hue, 56, 24)}">${icon(p.icon || "lucide:graduation-cap")}</div>
      <div class="meta"><div class="eyebrow" style="color:rgba(255,255,255,.8)">${p.kind_label} · ${p.level_label}</div><div class="title">${p.name}</div>
        <div class="line">${p.pricing}</div>
        <div class="tags" style="margin-top:14px"><button class="btn accent" data-u="${p.url}">${icon("lucide:external-link")}${t("Open {name}", { name: p.name })}</button></div></div></div>
    <div class="under-hero" style="--hero-fade:linear-gradient(180deg, hsl(${hue} 40% 14% / .6), transparent)"><div style="padding:22px 28px 30px">
      <p class="lead">${p.summary}</p>
      ${p.best_for?.length ? html`<div class="tags" style="margin:14px 0 20px">${p.best_for.map((s) => html`<a class="tag" href="#/c/${s}">${catName(s)}</a>`)}</div>` : ""}
      <div class="cols"><div>
        <div class="group-h">${icon("lucide:rocket")}${t("Getting started")}</div>
        <div class="steps">${(p.getting_started || []).map((s, i) => html`<div class="box" style="margin-bottom:10px"><h3><span class="mono faint">${String(i + 1).padStart(2, "0")}</span> ${s.title}</h3><p class="desc s">${s.detail}</p>${s.command ? cmd(s.command) : ""}</div>`)}</div>
        <div class="group-h">${icon("lucide:route")}${t("How a challenge is approached")}</div>
        <div class="box"><ul class="bul">${(p.workflow || []).map((w) => html`<li>${w}</li>`)}</ul></div>
      </div><div>
        <div class="box"><h3>${icon("lucide:lightbulb")}${t("Tips and pitfalls")}</h3><ul class="bul">${(p.tips || []).map((w) => html`<li>${w}</li>`)}</ul></div>
        ${p.paths?.length ? html`<div class="box"><h3>${icon("lucide:map")}${t("Learning paths")}</h3><div class="ref-list">${p.paths.map((x) => html`<a href="#" data-u="${x.url}">${icon("lucide:arrow-up-right", "s")}<span class="u" style="color:var(--text)">${x.name}</span><span class="tg">${(x.covers || []).slice(0, 3).map((c) => html`<span>${catName(c)}</span>`)}</span></a>`)}</div></div>` : ""}
      </div></div></div></div>`);
  wire(view);
}

export async function learnTool({ view, params }) {
  const d = await learnData();
  const tool = d.tools.find((x) => x.id === params[0]);
  view.className = "view flush";
  if (!tool) { view.innerHTML = String(html`<div class="empty">${icon("lucide:circle-help")}<b>${t("Unknown tool")}</b></div>`); return; }
  const hue = hueFor(tool.category + tool.id);
  view.innerHTML = String(html`
    <div class="hero"><div class="bg" style="background:${gradient(hue, 38, 10)}"></div>
      <div class="art icon" style="background:${gradient(hue, 50, 22)}">${icon(tool.icon || "lucide:wrench")}</div>
      <div class="meta"><div class="eyebrow" style="color:rgba(255,255,255,.8)">${t("Tool")} · ${tool.category_label}</div><div class="title">${tool.name}</div>
        <div class="line">${tool.summary}</div>
        <div class="tags" style="margin-top:14px"><button class="btn accent" data-u="${tool.url}">${icon("lucide:external-link")}${t("Official site")}</button></div></div></div>
    <div class="under-hero" style="--hero-fade:linear-gradient(180deg, hsl(${hue} 40% 14% / .6), transparent)"><div style="padding:22px 28px 30px">
      <div class="cols"><div>
        <div class="group-h">${icon("lucide:download")}${t("Install")}</div><div class="box md">${raw(md(tool.install || ""))}</div>
        <div class="group-h">${icon("lucide:terminal")}${t("Essential commands")}</div>
        ${(tool.basics || []).map((b) => html`<div class="box" style="margin-bottom:10px"><h3>${b.title}</h3>${cmd(b.command)}${b.note ? html`<p class="desc s" style="margin-top:8px">${b.note}</p>` : ""}</div>`)}
      </div><div>
        <div class="box"><h3>${icon("lucide:plug")}${t("Interfacing and automation")}</h3><div class="md">${raw(md(tool.interfacing || ""))}</div></div>
        ${tool.docs?.length ? html`<div class="box"><h3>${icon("lucide:book-open")}${t("Documentation")}</h3><div class="ref-list">${tool.docs.map((x) => html`<a href="#" data-u="${x.url}">${icon("lucide:arrow-up-right", "s")}<span class="u" style="color:var(--text)">${x.name}</span></a>`)}</div></div>` : ""}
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
  return String(html`<div class="box"><h3>${icon("lucide:flask-conical")}${t("Practise this")}<span class="right"><a href="#/learn?t=practice">${t("all labs")}</a></span></h3>
    <div class="ref-list">${items.slice(0, 10).map((it) => html`<a href="#" data-u="${it.url}">${icon(plat[it.platform]?.icon || "lucide:flask-conical", "s")}<span class="u" style="color:var(--text)">${it.name}</span><span class="tg"><span>${plat[it.platform]?.name || it.platform}</span></span></a>`)}</div></div>`);
}
