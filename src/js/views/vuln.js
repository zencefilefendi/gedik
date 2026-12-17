import { askAbout } from "../chat.js";

/** "top 0.01%" style percentile label without rounding to zero. */
const topPct = (p) => {
  const x = (1 - (p || 0)) * 100;
  return t("top {p}%", { p: x >= 1 ? fmtDec(x, 0) : x >= 0.1 ? fmtDec(x, 1) : x > 0 ? fmtDec(x, 2) : fmtDec(0.01, 2) });
};
import { practiceBox } from "./learn.js";
// The vulnerability page: everything known about one CVE / advisory.

import { html, raw, icon, invoke, go, $, $$, esc, fmtNum, fmtDec, fmtDate, ago, pct, host, copy, modal, toast, openUrl, cat, store, md, mdWithImages, t, N_, localCat, localPrimer, tPlaybook, tMsg } from "../core.js";
import { cover, gradient, hueOf, sevBadge, sevName, primaryCat, shelf, wireRows, wireCards, SEV_COLOR } from "../ui.js";

const MSF_RANK = { 600: N_("Excellent"), 500: N_("Great"), 400: N_("Good"), 300: N_("Normal"), 200: N_("Average"), 100: N_("Low"), 0: N_("Manual") };
const SRC = {
  metasploit: ["Metasploit", "lucide:crosshair"],
  exploitdb: ["Exploit-DB", "lucide:bug"],
  nuclei: ["Nuclei", "lucide:radar"],
  github: ["GitHub", "si:github"],
  vulhub: [N_("Vulhub lab"), "lucide:container"],
};

const TACTIC = (s) => s.replace(/-/g, " ").replace(/\b\w/g, (m) => m.toUpperCase());

export async function viewMarkdown(url, title, original) {
  const m = modal(title, html`<div class="md" style="padding:20px 24px"><span class="loader"></span></div>`);
  try {
    const text = await invoke("source_code", { url });
    const box = $(".md", m.el);
    box.innerHTML = mdWithImages(text);
    const base = url.replace(/[^/]*$/, "");
    for (const img of $$("img", box)) { const src = img.getAttribute("src"); if (src && !/^https?:/.test(src)) img.src = base + src; img.style.maxWidth = "100%"; img.style.borderRadius = "8px"; }
    for (const pre of $$("pre code", box)) window.hljs?.highlightElement(pre);
    for (const a of $$("a", box)) { const u = a.getAttribute("href"); a.onclick = (ev) => { ev.preventDefault(); if (u) openUrl(/^https?:/.test(u) ? u : (original || url)); }; }
  } catch (e) {
    $(".md", m.el).textContent = t("Could not fetch: {e}", { e: tMsg(e) });
  }
}

// ---------------------------------------------------------------- CVSS
const CVSS3 = {
  AV: [N_("Attack vector"), { N: [N_("Network"), 2], A: [N_("Adjacent"), 1], L: [N_("Local"), 0], P: [N_("Physical"), 0] }],
  AC: [N_("Attack complexity"), { L: [N_("Low"), 2], H: [N_("High"), 0] }],
  AT: [N_("Attack requirements"), { N: [N_("None"), 2], P: [N_("Present"), 0] }],
  PR: [N_("Privileges required"), { N: [N_("None"), 2], L: [N_("Low"), 1], H: [N_("High"), 0] }],
  Au: [N_("Authentication"), { N: [N_("None"), 2], S: [N_("Single"), 1], M: [N_("Multiple"), 0] }],
  UI: [N_("User interaction"), { N: [N_("None"), 2], R: [N_("Required"), 0], P: [N_("Passive"), 1], A: [N_("Active"), 0] }],
  S: [N_("Scope"), { U: [N_("Unchanged"), 0], C: [N_("Changed"), 2] }],
  C: [N_("Confidentiality"), { H: [N_("High"), 2], L: [N_("Low"), 1], N: [N_("None"), 0], C: [N_("Complete"), 2], P: [N_("Partial"), 1] }],
  I: [N_("Integrity"), { H: [N_("High"), 2], L: [N_("Low"), 1], N: [N_("None"), 0], C: [N_("Complete"), 2], P: [N_("Partial"), 1] }],
  A: [N_("Availability"), { H: [N_("High"), 2], L: [N_("Low"), 1], N: [N_("None"), 0], C: [N_("Complete"), 2], P: [N_("Partial"), 1] }],
  VC: [N_("Confidentiality (system)"), { H: [N_("High"), 2], L: [N_("Low"), 1], N: [N_("None"), 0] }],
  VI: [N_("Integrity (system)"), { H: [N_("High"), 2], L: [N_("Low"), 1], N: [N_("None"), 0] }],
  VA: [N_("Availability (system)"), { H: [N_("High"), 2], L: [N_("Low"), 1], N: [N_("None"), 0] }],
  SC: [N_("Confidentiality (subsequent)"), { H: [N_("High"), 2], L: [N_("Low"), 1], N: [N_("None"), 0] }],
  SI: [N_("Integrity (subsequent)"), { H: [N_("High"), 2], L: [N_("Low"), 1], N: [N_("None"), 0] }],
  SA: [N_("Availability (subsequent)"), { H: [N_("High"), 2], L: [N_("Low"), 1], N: [N_("None"), 0] }],
};
function vectorParts(v) {
  if (!v) return [];
  return v.split("/").map((p) => p.split(":")).filter(([k]) => CVSS3[k]).map(([k, val]) => {
    const [label, map] = CVSS3[k];
    const [text, lvl] = map[val] || [val, 1];
    return { label: t(label), text: t(text), cls: lvl === 2 ? "bad" : lvl === 1 ? "mid" : "ok" };
  });
}
function gauge(score, color) {
  const r = 32, c = 2 * Math.PI * r, f = Math.max(0, Math.min(1, (score ?? 0) / 10));
  return html`<div class="gauge"><svg viewBox="0 0 76 76"><circle cx="38" cy="38" r="${r}" fill="none" stroke="rgba(255,255,255,.08)" stroke-width="7"/>
    <circle cx="38" cy="38" r="${r}" fill="none" stroke="${color}" stroke-width="7" stroke-linecap="round" stroke-dasharray="${c * f} ${c}"/></svg>
    <b>${score != null ? Number(score).toFixed(1) : "—"}</b></div>`;
}
function spark(series) {
  if (!series?.length) return "";
  const W = 320, H = 70, max = Math.max(0.0001, ...series.map((p) => p.epss || 0));
  const pts = series.map((p, i) => [(i / Math.max(1, series.length - 1)) * W, H - 4 - ((p.epss || 0) / max) * (H - 10)]);
  const d = pts.map((p, i) => (i ? "L" : "M") + p[0].toFixed(1) + " " + p[1].toFixed(1)).join(" ");
  return raw(`<svg class="spark" viewBox="0 0 ${W} ${H}" preserveAspectRatio="none">
    <defs><linearGradient id="sg" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="var(--accent)" stop-opacity=".35"/><stop offset="1" stop-color="var(--accent)" stop-opacity="0"/></linearGradient></defs>
    <path d="${d} L ${W} ${H} L 0 ${H} Z" fill="url(#sg)"/><path d="${d}" fill="none" stroke="var(--accent)" stroke-width="2" vector-effect="non-scaling-stroke"/></svg>`);
}

const cmd = (c) => html`<div class="cmd">${c}<button class="cp" data-copy="${c}" title="${t("Copy")}">${icon("lucide:copy")}</button></div>`;

function langOf(url) {
  const ext = (url.split("?")[0].split(".").pop() || "").toLowerCase();
  return { rb: "ruby", py: "python", c: "c", h: "c", cpp: "cpp", cc: "cpp", txt: "plaintext", sh: "bash", pl: "perl", php: "php",
    js: "javascript", ts: "typescript", yaml: "yaml", yml: "yaml", go: "go", java: "java", html: "xml", xml: "xml", ps1: "powershell",
    rs: "rust", cs: "csharp", md: "markdown", json: "json", asm: "x86asm", s: "x86asm", lua: "lua", jsp: "java", asp: "vbscript", sql: "sql" }[ext] || "";
}

export async function viewCode(url, title, original) {
  const m = modal(title, html`<pre class="code"><code><span class="loader"></span> ${t("Fetching source…")}</code></pre>`);
  const head = $(".mh", m.el);
  head.insertAdjacentHTML("beforeend", String(html`<button class="btn sm" data-cp>${icon("lucide:copy")}${t("Copy")}</button><button class="btn sm" data-open>${icon("lucide:external-link")}${t("Open")}</button>`));
  try {
    const text = await invoke("source_code", { url });
    const code = $("code", m.el);
    code.textContent = text;
    const lang = langOf(url);
    if (window.hljs) {
      try {
        const r = lang && hljs.getLanguage(lang) ? hljs.highlight(text, { language: lang }) : hljs.highlightAuto(text.slice(0, 200000));
        code.innerHTML = r.value;
      } catch {}
    }
    $("[data-cp]", m.el).onclick = () => copy(text, t("Source copied"));
  } catch (e) {
    $("code", m.el).textContent = t("Could not fetch the source: {e}", { e: tMsg(e) });
  }
  $("[data-open]", m.el).onclick = () => openUrl(original || url);
}

// ---------------------------------------------------------------- page
export async function vuln({ view, params, query, isCurrent }) {
  const id = params[0];
  view.className = "view flush";
  view.innerHTML = String(html`<div class="hero"><div class="bg skeleton" style="border-radius:0"></div></div>`);
  let d;
  try { d = await invoke("vuln", { id }); }
  catch (e) {
    view.innerHTML = String(html`<div class="empty" style="padding-top:120px">${icon("lucide:search-x")}<b>${t("{id} is not in your library yet", { id })}</b>
      ${t("It may be too new for the last sync, or rejected by NVD.")}<div style="margin-top:16px;display:flex;gap:8px;justify-content:center">
      <button class="btn" data-u="https://nvd.nist.gov/vuln/detail/${id}">${t("Open on {site}", { site: "NVD" })}</button><button class="btn" data-u="https://www.cve.org/CVERecord?id=${id}">${t("Open on {site}", { site: "cve.org" })}</button></div></div>`);
    $$("[data-u]", view).forEach((b) => (b.onclick = () => openUrl(b.dataset.u)));
    return;
  }
  if (!isCurrent()) return;
  d.categories = d.categories.map(localCat);
  d.primers = d.primers.map(localPrimer);
  d.fix = d.fix.map((f) => ({ ...f, title: tPlaybook(f.title), detail: tPlaybook(f.detail) }));
  d.tools = d.tools.map((x) => ({ ...x, why: tPlaybook(x.why) }));
  const v = d.vuln, c = v.card;
  const k = primaryCat(c);
  const hue = hueOf(c);
  const ex = d.exploits;
  const counts = {
    metasploit: ex.filter((e) => e.source === "metasploit").length,
    exploitdb: ex.filter((e) => e.source === "exploitdb").length,
    nuclei: ex.filter((e) => e.source === "nuclei").length,
    github: ex.filter((e) => e.source === "github").length,
    vulhub: ex.filter((e) => e.source === "vulhub").length,
  };
  const state = { tab: "overview", enrich: null, d };
  const refs = Array.isArray(v.refs) ? v.refs : [];
  const tabs = [
    ["overview", N_("Overview"), "lucide:layout-dashboard"],
    ["exploits", N_("Exploits"), "lucide:swords", ex.length],
    ["patch", N_("Patch & fix"), "lucide:shield-check"],
    ["tools", N_("Tools"), "lucide:wrench", d.tools.length],
    ["explain", N_("Explanation"), "lucide:graduation-cap", d.attack.length || null],
    ["affected", N_("Affected"), "lucide:package", d.packages.length || null],
    ["refs", N_("References"), "lucide:link", refs.length],
    ["timeline", N_("Timeline"), "lucide:calendar-clock"],
    ["notes", N_("Notes"), "lucide:notebook-pen"],
    ["ai", N_("AI deep dive"), "lucide:sparkles"],
  ];

  view.innerHTML = String(html`
    <div class="hero">
      <div class="bg" style="background:${gradient(hue, 40, 9)}"></div>
      <div class="art">${cover(c, { big: true })}</div>
      <div class="meta">
        <div>${c.kev ? html`<span class="live">${t("Exploited in the wild")}${c.ransomware ? " · " + t("ransomware") : ""}</span>` : html`<span class="eyebrow" style="color:rgba(255,255,255,.8)">${k ? k.name : t("Vulnerability")}${v.source === "osv" ? " · " + t("advisory") : ""}</span>`}</div>
        <div class="title sel">${c.title || c.id}</div>
        <div class="line">
          <b class="mono sel">${c.id}</b>
          ${c.vendor || c.product ? html`<span class="dotsep"></span><span>${[c.vendor, c.product].filter(Boolean).join(" · ")}</span>` : ""}
          ${c.published ? html`<span class="dotsep"></span><span>${t("Published {date}", { date: fmtDate(c.published) })}</span>` : ""}
          ${v.aliases.length ? html`<span class="dotsep"></span><span class="mono" style="font-size:12px">${v.aliases.slice(0, 3).join(" · ")}</span>` : ""}
        </div>
        <div class="line" style="margin-top:2px">${sevBadge(c.severity, c.cvss)}
          ${c.epss != null ? html`<span class="tag" style="background:rgba(0,0,0,.35)">EPSS ${pct(c.epss, 2)} · ${topPct(c.epss_pct)}</span>` : ""}
          ${d.categories.slice(0, 5).map((x) => html`<span class="tag" data-cat="${x.slug}" style="background:rgba(0,0,0,.35)">${icon(x.icon)}${x.name}</span>`)}
        </div>
      </div>
    </div>
    <div class="under-hero" style="--hero-fade:linear-gradient(180deg, hsl(${hue} 40% 14% / .6), transparent)">
      <div class="actions">
        <button class="play" id="v-play" title="${t("Open the best available exploit")}">${icon("lucide:play")}</button>
        <button class="ibtn ${d.saved ? "on" : ""}" id="v-save" title="${t("Save to library")}">${icon(d.saved ? "lucide:bookmark-check" : "lucide:bookmark")}</button>
        <button class="ibtn" id="v-copy" title="${t("Copy ID")}">${icon("lucide:copy")}</button>
        <button class="btn accent" id="v-ask" title="${t("Ask the assistant about this vulnerability")}">${icon("lucide:sparkles")}${t("Ask about it")}</button>
        <button class="btn" data-u="${c.id.startsWith("CVE-") ? `https://nvd.nist.gov/vuln/detail/${c.id}` : `https://osv.dev/vulnerability/${c.id}`}">${icon("lucide:external-link")}${c.id.startsWith("CVE-") ? "NVD" : "OSV"}</button>
        ${c.id.startsWith("CVE-") ? html`<button class="btn" data-u="https://www.cve.org/CVERecord?id=${c.id}">${icon("lucide:external-link")}cve.org</button>` : ""}
        <span class="grow" style="flex:1"></span>
        <span class="faint mono" style="font-size:12px" id="v-enrich-state"><span class="loader" style="width:12px;height:12px"></span> ${t("live sources")}</span>
      </div>
      <div class="tabs" id="v-tabs">${tabs.map(([key, l, i, n]) => html`<button data-tab="${key}" class="${key === (query?.get("tab") && TABS[query.get("tab")] ? query.get("tab") : "overview") ? "on" : ""}">${icon(i)}${t(l)}${n ? html`<span class="n">${n}</span>` : ""}</button>`)}</div>
      <div class="tabpane" id="v-pane"></div>
    </div>`);

  const pane = $("#v-pane", view);
  wireCards(pane);
  const show = (tab) => {
    state.tab = tab;
    $$("#v-tabs button", view).forEach((b) => b.classList.toggle("on", b.dataset.tab === tab));
    pane.innerHTML = String(TABS[tab](state));
    if (tab === "tools") practiceBox(state.d.categories?.map?.((c) => c.slug || c) || state.d.vuln.card.cats || []).then((h) => { const el = $("#v-practice", pane); if (el) el.innerHTML = h; });
    pane.classList.remove("fade-in"); void pane.offsetWidth; pane.classList.add("fade-in");
    after(pane, state);
  };
  state.show = show;
  $("#v-tabs", view).onclick = (e) => {
    const b = e.target.closest("[data-tab]");
    if (b) { show(b.dataset.tab); const top = $("#v-tabs", view).offsetTop - 60; const sc = $("#scroller"); if (sc.scrollTop > top) sc.scrollTop = top; }
  };
  view.addEventListener("click", (e) => {
    const u = e.target.closest("[data-u]"); if (u) { e.preventDefault(); return openUrl(u.dataset.u); }
    const cp = e.target.closest("[data-copy]"); if (cp) return copy(cp.dataset.copy);
    const ct = e.target.closest("[data-cat]"); if (ct) return go("/c/" + ct.dataset.cat);
    const code = e.target.closest("[data-code]"); if (code) return viewCode(code.dataset.code, code.dataset.title || t("Source"), code.dataset.orig);
    const mdl = e.target.closest("[data-md]"); if (mdl) return viewMarkdown(mdl.dataset.md, mdl.dataset.title || t("Write-up"), mdl.dataset.orig);
    const shot = e.target.closest("[data-shot]"); if (shot) return modal(t("Screenshot"), html`<img src="${shot.dataset.shot}" alt="">`);
    const goto = e.target.closest("[data-goto]"); if (goto) return show(goto.dataset.goto);
    const vid = e.target.closest("[data-vid]"); if (vid) return go("/v/" + vid.dataset.vid);
  });
  $("#v-ask", view).onclick = () => askAbout(t("Explain {id} like a CTF write-up: root cause, how to exploit it in a lab with the tools recorded here, and how it is patched.", { id: c.id }));
  $("#v-save", view).onclick = async (e) => {
    const on = await invoke("toggle_saved", { id: c.id });
    const b = e.currentTarget; b.classList.toggle("on", on);
    b.innerHTML = String(icon(on ? "lucide:bookmark-check" : "lucide:bookmark"));
    toast(on ? t("Saved to your library") : t("Removed from your library"));
    document.dispatchEvent(new CustomEvent("library-changed"));
  };
  $("#v-copy", view).onclick = () => copy(c.id, t("{id} copied", { id: c.id }));
  $("#v-play", view).onclick = () => {
    const best = ex.find((e) => e.source === "metasploit") || ex.find((e) => e.source === "exploitdb") || ex.find((e) => e.source === "nuclei");
    if (best) return viewCode(best.raw_url, `${t(SRC[best.source][0])} — ${best.title}`, best.url);
    const gh = ex.find((e) => e.source === "github");
    if (gh) return openUrl(gh.url);
    show("exploits");
  };
  // #/v/<id>?tab=patch opens a tab directly (links, bookmarks).
  const wanted = query?.get("tab");
  show(wanted && TABS[wanted] ? wanted : "overview");

  // live enrichment
  invoke("enrich", { id: c.id, force: false }).then((en) => {
    if (!document.body.contains(pane)) return;
    state.enrich = en;
    const st = $("#v-enrich-state", view);
    if (st) st.innerHTML = en.errors?.length ? String(html`<span title="${en.errors.join("\n")}">${icon("lucide:cloud-off", "s")} ${t("partial live data")}</span>`) : String(html`${icon("lucide:cloud-check", "s")} ${t("live sources")}`);
    if (["overview", "exploits", "patch", "affected", "timeline", "refs"].includes(state.tab)) {
      const y = $("#scroller").scrollTop; show(state.tab); $("#scroller").scrollTop = y;
    }
  }).catch(() => {});
}

// ---------------------------------------------------------------- tab bodies
function avail(label, ic, n) {
  return html`<div class="${n ? "yes" : "no"}">${icon(n ? ic : "lucide:minus")}${t(label)}<b>${n || "—"}</b></div>`;
}

// Where the vulnerable code is, from the advisory's GitHub references
// (fixfuncs.rs): the function around a line the advisory points at, or the
// functions its fix commit / pull request changed. Always an estimate.
const KIND = { line: N_("the advisory points here"), commit: N_("fix commit"), pull: N_("fix pull request") };
function codeBox(fx) {
  const commits = (fx?.commits || []).filter((c) => (c.files || []).some((f) => f.functions?.length));
  if (!commits.length) return "";
  return html`<div class="box"><h3>${icon("lucide:code")}${t("Likely vulnerable code")}<span class="right">GitHub</span></h3>
    ${commits.map((c) => html`<div style="margin-bottom:12px"><div class="ref-list"><a href="#" data-u="${c.url}">${icon("lucide:external-link", "s")}<span class="u">${t(KIND[c.kind] || KIND.commit)}<span class="faint"> ${c.url.replace(/^https:\/\/github\.com\//, "").slice(0, 70)}</span></span></a></div>
      ${(c.files || []).filter((f) => f.functions?.length).map((f) => html`<div style="margin:6px 0 0 4px"><span class="faint mono" style="font-size:12px">${f.path}</span><div class="mono" style="font-size:12.5px">${f.functions.slice(0, 12).join(", ")}${f.functions.length > 12 ? " " + t("+{n} more", { n: f.functions.length - 12 }) : ""}</div></div>`)}</div>`)}
    <p class="faint" style="font-size:12px;margin:4px 0 0">${t("Found from the advisory's references: the function at the line it points to, or the functions its fix changed. A fix can also touch code that was not vulnerable.")}</p></div>`;
}

const TABS = {
  overview(s) {
    const { d, enrich: en } = s;
    const v = d.vuln, c = v.card;
    const parts = vectorParts(v.cvss_vector);
    const ex = d.exploits;
    const n = (src) => ex.filter((e) => e.source === src).length;
    const gh = en?.github?.total ?? null;
    const ssvc = en?.cve?.ssvc;
    const cnaTitle = en?.cve?.title;
    return html`<div class="cols">
      <div>
        <div class="box">
          <h3>${icon("lucide:file-text")}${t("Description")}<span class="right">${v.source === "osv" ? t("GitHub / OSV advisory") : "NVD"}</span></h3>
          ${cnaTitle && cnaTitle !== c.title ? html`<div class="h-s sel" style="margin-bottom:8px">${cnaTitle}</div>` : ""}
          <div class="desc">${v.description || t("No description published yet.")}</div>
        </div>
        <div class="box">
          <h3>${icon("lucide:swords")}${t("Exploitation at a glance")}<button type="button" class="right" data-goto="exploits" style="color:var(--text-2)">${t("see exploits →")}</button></h3>
          <div class="avail">
            ${avail(N_("Exploited in the wild (CISA KEV)"), "lucide:flame", c.kev ? t("Yes") : 0)}
            ${avail(N_("Metasploit modules"), "lucide:crosshair", n("metasploit"))}
            ${avail(N_("Exploit-DB exploits"), "lucide:bug", n("exploitdb"))}
            ${avail(N_("Nuclei templates"), "lucide:radar", n("nuclei"))}
            ${avail(N_("PoC repos (indexed)"), "si:github", n("github"))}
            ${avail(N_("GitHub repos (live search)"), "lucide:search-code", gh)}
            ${avail(N_("Practice lab (Vulhub)"), "lucide:container", n("vulhub"))}
            ${avail(N_("ATT&CK techniques"), "lucide:target", d.attack.length)}
          </div>
          ${ssvc ? html`<div class="vector" style="margin-top:12px">
            ${Object.entries(ssvc).filter(([k2]) => k2 !== "timestamp").map(([k2, val]) => html`<div class="${/active|yes|total/i.test(val) ? "bad" : /poc|partial/i.test(val) ? "mid" : "ok"}"><span>CISA SSVC · ${k2}</span><b>${String(val)}</b></div>`)}
          </div>` : ""}
        </div>
        ${en?.epss?.series?.length > 1 ? html`<div class="box">
          <h3>${icon("lucide:activity")}${t("Exploitation probability — last 30 days")}<span class="right">FIRST EPSS</span></h3>
          ${spark(en.epss.series)}
          <div class="muted" style="font-size:12px;display:flex;justify-content:space-between;margin-top:6px"><span>${fmtDate(en.epss.series[0].date)}</span><span>${t("now {p} · percentile {q}", { p: pct(en.epss.epss, 2), q: pct(en.epss.pct, 1) })}</span></div>
        </div>` : ""}
        ${en?.virustotal ? html`<div class="box"><h3>${icon("lucide:biohazard")}${t("VirusTotal — files tagged {id}", { id: c.id })}<span class="right">${en.virustotal.total ?? ""}</span></h3>
          ${en.virustotal.error ? html`<p class="desc s">${en.virustotal.error}</p>` : html`<table class="data-table"><thead><tr><th>${t("File")}</th><th>${t("Type")}</th><th>${t("Detections")}</th><th>${t("Threat label")}</th></tr></thead><tbody>
          ${(en.virustotal.items || []).map((f) => html`<tr><td><a href="#" data-u="https://www.virustotal.com/gui/file/${f.sha256}" class="mono" style="font-size:12px;text-decoration:underline">${f.name || String(f.sha256).slice(0, 16) + "…"}</a></td><td>${f.type}</td><td style="color:var(--red)">${f.malicious ?? 0}</td><td>${f.label || "—"}</td></tr>`)}</tbody></table>`}</div>` : ""}
        ${en?.cvedetails && typeof en.cvedetails === "object" ? html`<div class="box"><h3>${icon("lucide:database")}CVE Details<span class="right">cvedetails.com</span></h3>
          <dl class="kv">${Object.entries(en.cvedetails).filter(([, val]) => val !== null && typeof val !== "object" && String(val).length < 200).slice(0, 24).map(([k2, val]) => html`<dt>${k2}</dt><dd>${String(val)}</dd>`)}</dl></div>` : ""}
        ${d.cpe_products?.length ? html`<div class="box"><h3>${icon("lucide:boxes")}${t("Affected products")}<span class="right">${t("by version")}</span></h3>
          <div class="tags">${d.cpe_products.map((p) => html`<a class="tag" href="#/p/${encodeURIComponent(p.vendor)}/${encodeURIComponent(p.product)}">${p.product.replace(/_/g, " ")}<span class="faint">${p.vendor}</span></a>`)}</div>
          <p class="faint" style="font-size:12px;margin-top:8px">${t("Open a product to see which of its versions are hit, and by what else.")}</p></div>` : ""}
        <div class="box">
          <h3>${icon("lucide:tags")}${t("Categories")}</h3>
          <div class="tags">${d.categories.map((x) => html`<span class="tag" data-cat="${x.slug}">${icon(x.icon)}${x.name}</span>`)}</div>
          ${v.cwes.length ? html`<div class="tags" style="margin-top:10px">${v.cwes.map((w) => {
            const row = d.cwes.find((r) => "CWE-" + r.id === w);
            return html`<span class="tag" data-goto="explain">${icon("lucide:microscope")}<span class="mono">${w}</span>${row ? html`<span class="muted">${row.name.length > 60 ? row.name.slice(0, 58) + "…" : row.name}</span>` : ""}</span>`;
          })}</div>` : ""}
        </div>
      </div>
      <div>
        ${c.kev ? html`<div class="box kev-box">
          <h3>${icon("lucide:flame")}${t("Known exploited (CISA KEV)")}</h3>
          <dl class="kv"><dt>${t("Added")}</dt><dd>${fmtDate(c.kev_added)} · ${ago(c.kev_added)}</dd>
          <dt>${t("Federal due date")}</dt><dd>${fmtDate(v.kev_due)}</dd>
          <dt>${t("Ransomware use")}</dt><dd>${c.ransomware ? html`<b style="color:var(--red)">${t("Known")}</b>` : t("Unknown")}</dd>
          <dt>${t("Required action")}</dt><dd>${v.kev_action}</dd></dl>
        </div>` : ""}
        <div class="box">
          <h3>${icon("lucide:gauge")}${t("Severity")}<span class="right">CVSS ${v.cvss_version || ""}</span></h3>
          <div class="metric">${gauge(c.cvss, SEV_COLOR[c.severity] || "var(--text-3)")}
            <div><div class="lbl">${t("Base score")}</div><div class="val">${c.severity ? sevName(c.severity) : t("Not scored yet")}</div><div class="sub mono" style="font-size:11px;word-break:break-all">${v.cvss_vector}</div></div></div>
          ${parts.length ? html`<div class="vector">${parts.map((p) => html`<div class="${p.cls}"><span>${p.label}</span><b>${p.text}</b></div>`)}</div>` : ""}
        </div>
        <div class="box">
          <h3>${icon("lucide:trending-up")}${t("Exploit prediction")}<span class="right">EPSS</span></h3>
          <div class="metric">${gauge(c.epss != null ? c.epss * 10 : null, "var(--accent)")}
            <div><div class="lbl">${t("Probability of exploitation in 30 days")}</div><div class="val">${pct(c.epss, 2)}</div>
            <div class="sub">${c.epss_pct != null ? t("More likely than {p} of all CVEs", { p: pct(c.epss_pct, 1) }) : t("No EPSS score yet")}</div></div></div>
        </div>
        <div class="box">
          <h3>${icon("lucide:fingerprint")}${t("Identifiers")}</h3>
          <dl class="kv"><dt>ID</dt><dd class="mono">${c.id}</dd>
            ${v.aliases.length ? html`<dt>${t("Aliases")}</dt><dd class="mono" style="font-size:12px">${v.aliases.join(", ")}</dd>` : ""}
            <dt>${t("Status")}</dt><dd>${v.status || "—"}</dd>
            ${en?.cve?.assigner ? html`<dt>${t("Assigned by")}</dt><dd>${en.cve.assigner}</dd>` : ""}
            <dt>${t("Last modified")}</dt><dd>${fmtDate(v.modified)}</dd>
            ${en?.cve?.credits?.length ? html`<dt>${t("Credits")}</dt><dd>${en.cve.credits.slice(0, 6).join(", ")}</dd>` : ""}
          </dl>
        </div>
      </div>
    </div>
    <div style="margin-top:26px">
      ${d.related.length >= 3 ? shelf({ key: "rel", title: t("More from {name}", { name: c.product || c.vendor }), subtitle: N_("Same product, hottest first"), items: d.related }) : ""}
      ${d.similar.length >= 3 ? shelf({ key: "sim", title: N_("Same weakness, already weaponised"), subtitle: t("Exploited or exploitable vulnerabilities with {cwe}", { cwe: v.cwes[0] }), items: d.similar }) : ""}
    </div>`;
  },

  exploits(s) {
    const { d, enrich: en } = s;
    const v = d.vuln, c = v.card;
    const ex = d.exploits;
    const msf = ex.filter((e) => e.source === "metasploit");
    const edb = ex.filter((e) => e.source === "exploitdb");
    const nuc = ex.filter((e) => e.source === "nuclei");
    const ghIdx = ex.filter((e) => e.source === "github");
    const labs = ex.filter((e) => e.source === "vulhub");
    const ghLive = en?.github?.items || [];
    const ghNames = new Set(ghLive.map((r) => String(r.name).toLowerCase()));
    const ghExtra = ghIdx.filter((g) => !ghNames.has(g.reference.toLowerCase()));
    const none = !ex.length && !ghLive.length;
    return html`
      <div class="box" style="margin-bottom:18px;border-color:color-mix(in srgb,var(--yellow) 30%,transparent)">
        <div class="muted" style="font-size:12.5px;display:flex;gap:10px;align-items:center">${icon("lucide:scale", "s")}${t("For authorised testing, CTFs and research only. Third-party exploit code is shown as published — read it before running it, never against systems you do not own or have permission to test.")}</div>
      </div>
      ${none ? html`<div class="empty">${icon("lucide:shield-question")}<b>${t("No public exploit is known yet")}</b>
        ${t("No Metasploit module, Exploit-DB entry, nuclei template or PoC repository references {id}.", { id: c.id })}
        ${c.kev ? " " + t("It is nevertheless exploited in the wild (CISA KEV) — exploits exist privately.") : ""}
        <div style="margin-top:14px"><button class="btn" data-goto="tools">${icon("lucide:wrench")}${t("Tools to test it yourself")}</button></div></div>` : ""}

      ${labs.length ? html`<div class="group-h">${icon("lucide:container")}${t("Practice lab — spin it up locally")}<span class="n">${labs.length}</span></div>
        <div class="xl">${labs.map((e) => html`<div class="x" style="grid-template-columns:42px minmax(0,1fr)">
          <div class="src">${icon("lucide:container")}</div>
          <div class="bd"><b>${e.title}</b><div class="m"><span>${icon("lucide:box")}Vulhub · docker compose</span><span class="mono">${e.reference}</span></div>
            <p style="-webkit-line-clamp:3">${t("A ready-made vulnerable environment reproducing this CVE, with a step-by-step exploitation write-up. Run it on your own machine, exploit it, then tear it down.")}</p>
            ${cmd("git clone --depth 1 https://github.com/vulhub/vulhub.git")}${cmd(`cd vulhub/${e.reference} && docker compose up -d`)}${cmd("docker compose down -v   # " + t("when you are done"))}
            <div class="tags" style="margin-top:10px">${e.raw_url ? html`<button class="btn sm accent" data-md="${e.raw_url}" data-title="${e.title}" data-orig="${e.url}">${icon("lucide:book-open")}${t("Read the lab write-up")}</button>` : ""}
              <button class="btn sm" data-u="${e.url}">${icon("si:github")}${t("Lab on GitHub")}</button></div></div></div>`)}</div>` : ""}

      ${msf.length ? html`<div class="group-h">${icon("lucide:crosshair")}${t("Metasploit modules")}<span class="n">${msf.length}</span></div>
        <div class="xl">${msf.map((e) => html`<div class="x" style="grid-template-columns:42px minmax(0,1fr)">
          <div class="src">${icon("lucide:crosshair")}</div>
          <div class="bd"><b>${e.title}</b>
            <div class="m"><span class="mono">${e.reference}</span><span>${icon("lucide:award")}${t("{rank} rank", { rank: MSF_RANK[e.rank] ? t(MSF_RANK[e.rank]) : e.rank })}</span>
              ${e.extra?.check ? html`<span>${icon("lucide:check-check")}${t("supports check")}</span>` : ""}
              ${e.extra?.rport ? html`<span>${icon("lucide:plug")}${t("port {n}", { n: e.extra.rport })}</span>` : ""}
              ${e.platform ? html`<span>${icon("lucide:monitor")}${e.platform}</span>` : ""}
              ${e.date ? html`<span>${icon("lucide:calendar")}${fmtDate(e.date)}</span>` : ""}
              ${e.extra?.post_auth ? html`<span>${icon("lucide:key-round")}${t("authenticated")}</span>` : ""}</div>
            ${e.detail ? html`<p style="-webkit-line-clamp:4">${e.detail}</p>` : ""}
            ${Array.isArray(e.extra?.targets) && e.extra.targets.length ? html`<div class="tags" style="margin-top:8px">${e.extra.targets.slice(0, 8).map((tg) => html`<span class="tag" style="cursor:default">${tg}</span>`)}</div>` : ""}
            ${cmd(`msfconsole -q -x "use ${e.reference}; set RHOSTS <target>;${e.extra?.check ? " check;" : ""} show options"`)}
            <div class="tags" style="margin-top:10px"><button class="btn sm" data-code="${e.raw_url}" data-title="${e.reference}" data-orig="${e.url}">${icon("lucide:code")}${t("View module source")}</button>
              <button class="btn sm" data-u="${e.url}">${icon("si:github")}GitHub</button>
              <button class="btn sm" data-u="https://www.rapid7.com/db/modules/${e.reference}/">${icon("lucide:book-open")}${t("Rapid7 docs")}</button></div>
          </div></div>`)}</div>` : ""}

      ${edb.length ? html`<div class="group-h">${icon("lucide:bug")}Exploit-DB<span class="n">${edb.length}</span></div>
        <div class="xl">${edb.map((e) => html`<div class="x">
          <div class="src">${icon("lucide:bug")}</div>
          <div class="bd"><b>${e.title}</b>
            <div class="m"><span class="mono">EDB-${e.reference}</span>
              ${e.verified ? html`<span style="color:var(--green)">${icon("lucide:badge-check")}${t("verified")}</span>` : html`<span>${icon("lucide:badge-help")}${t("unverified")}</span>`}
              ${e.kind ? html`<span>${icon("lucide:target")}${e.kind}</span>` : ""}${e.platform ? html`<span>${icon("lucide:monitor")}${e.platform}</span>` : ""}
              ${e.extra?.lang ? html`<span>${icon("lucide:file-code")}.${e.extra.lang}</span>` : ""}
              ${e.author ? html`<span>${icon("lucide:user")}${e.author}</span>` : ""}${e.date ? html`<span>${icon("lucide:calendar")}${fmtDate(e.date)}</span>` : ""}
              ${e.extra?.port ? html`<span>${icon("lucide:plug")}${t("port {n}", { n: e.extra.port })}</span>` : ""}</div>
            ${cmd(`searchsploit -m ${e.reference}`)}
          </div>
          <div class="ac" style="flex-direction:column;align-items:flex-end">
            ${e.screenshot ? html`<img class="shot" src="${e.screenshot}" data-shot="${e.screenshot}" alt="${t("Screenshot")}" loading="lazy" data-drop-on-error>` : ""}
            <div style="display:flex;gap:6px"><button class="btn sm" data-code="${e.raw_url}" data-title="EDB-${e.reference} — ${e.title}" data-orig="${e.url}">${icon("lucide:code")}${t("Code")}</button>
            <button class="btn sm" data-u="${e.url}">${icon("lucide:external-link")}${t("Open")}</button></div>
          </div></div>`)}</div>` : ""}

      ${nuc.length ? html`<div class="group-h">${icon("lucide:radar")}${t("Nuclei detection templates")}<span class="n">${nuc.length}</span></div>
        <div class="xl">${nuc.map((e) => html`<div class="x" style="grid-template-columns:42px minmax(0,1fr)">
          <div class="src">${icon("lucide:radar")}</div>
          <div class="bd"><b>${e.title}</b><div class="m"><span class="mono">${e.reference}</span>${e.extra?.severity ? html`<span>${icon("lucide:gauge")}${e.extra.severity}</span>` : ""}</div>
            ${e.detail ? html`<p>${e.detail}</p>` : ""}
            ${cmd(`nuclei -id ${c.id} -u https://<target>`)}${cmd(`nuclei -t ${e.reference} -l targets.txt -o findings.txt`)}
            <div class="tags" style="margin-top:10px"><button class="btn sm" data-code="${e.raw_url}" data-title="${e.reference}" data-orig="${e.url}">${icon("lucide:code")}${t("View template")}</button>
            <button class="btn sm" data-u="${e.url}">${icon("si:github")}GitHub</button></div></div></div>`)}</div>` : ""}

      ${ghLive.length || ghExtra.length ? html`<div class="group-h">${icon("si:github")}${t("Proof-of-concepts & tooling on GitHub")}<span class="n">${(en?.github?.total ?? 0) || ghIdx.length}</span></div>
        <div class="xl">${ghLive.map((r) => html`<div class="x">
            <div class="src">${r.owner_avatar ? html`<img src="${r.owner_avatar}" alt="" style="width:42px;height:42px;border-radius:10px" data-drop-on-error>` : icon("si:github")}</div>
            <div class="bd"><b>${r.name}</b>
              <div class="m"><span>${icon("lucide:star")}${fmtNum(r.stars)}</span><span>${icon("lucide:git-fork")}${fmtNum(r.forks)}</span>
                ${r.lang ? html`<span>${icon("lucide:file-code")}${r.lang}</span>` : ""}<span>${icon("lucide:clock")}${t("updated {ago}", { ago: ago(r.updated) })}</span>
                ${r.archived ? html`<span>${icon("lucide:archive")}${t("archived")}</span>` : ""}</div>
              ${r.desc ? html`<p>${r.desc}</p>` : ""}</div>
            <div class="ac"><button class="btn sm" data-copy="git clone https://github.com/${r.name}.git">${icon("lucide:copy")}clone</button><button class="btn sm" data-u="${r.url}">${icon("lucide:external-link")}${t("Open")}</button></div></div>`)}
          ${ghExtra.map((g) => html`<div class="x"><div class="src">${icon("si:github")}</div>
            <div class="bd"><b>${g.reference}</b><div class="m"><span>${icon("lucide:list")}${t("PoC-in-GitHub index")}</span></div></div>
            <div class="ac"><button class="btn sm" data-copy="git clone ${g.url}.git">${icon("lucide:copy")}clone</button><button class="btn sm" data-u="${g.url}">${icon("lucide:external-link")}${t("Open")}</button></div></div>`)}
        </div>` : ""}
      ${en?.cve?.exploits?.length ? html`<div class="group-h">${icon("lucide:message-square-warning")}${t("Exploitation notes from the CNA")}</div>
        <div class="box">${en.cve.exploits.map((x) => html`<p class="desc s">${x}</p>`)}</div>` : ""}`;
  },

  patch(s) {
    const { d, enrich: en } = s;
    const v = d.vuln, c = v.card;
    const refs = Array.isArray(v.refs) ? v.refs : [];
    const patchy = refs.filter((r) => (r.tags || []).some((tag) => /patch|vendor advisory|mitigation|release notes|fix/i.test(tag)));
    const pk = dedupePkgs(d.packages);
    const mitig = d.cwes.flatMap((w) => (w.mitigations || []).filter((m) => typeof m === "object").slice(0, 4).map((m) => ({ ...m, cwe: w.id })));
    return html`<div class="cols"><div>
      ${c.kev ? html`<div class="box kev-box"><h3>${icon("lucide:siren")}${t("CISA required action")}</h3><p class="desc">${v.kev_action}</p>
        <div class="muted" style="font-size:12.5px">${t("US federal agencies must remediate by {date}.", { date: fmtDate(v.kev_due) })}</div></div>` : ""}
      ${en?.cve?.solutions?.length ? html`<div class="box"><h3>${icon("lucide:badge-check")}${t("Vendor solution")}<span class="right">${t("from the CNA record")}</span></h3>${en.cve.solutions.map((x) => html`<p class="desc s" style="white-space:pre-line">${x}</p>`)}</div>` : ""}
      ${en?.cve?.workarounds?.length ? html`<div class="box"><h3>${icon("lucide:construction")}${t("Workarounds")}</h3>${en.cve.workarounds.map((x) => html`<p class="desc s" style="white-space:pre-line">${x}</p>`)}</div>` : ""}
      ${pk.length ? html`<div class="box"><h3>${icon("lucide:package-check")}${t("Upgrade these packages")}<span class="right">OSV / GitHub Advisories</span></h3>
        <table class="data-table"><thead><tr><th>${t("Ecosystem")}</th><th>${t("Package")}</th><th>${t("Affected from")}</th><th>${t("Fixed in")}</th></tr></thead><tbody>
        ${pk.map((p) => html`<tr><td>${p.ecosystem}</td><td class="mono">${p.name}</td><td class="bad-v">${p.introduced || "—"}</td><td>${p.fixed ? html`<span class="fixed-v">${p.fixed}</span>` : html`<span class="faint">${t("no fix yet")}</span>`}</td></tr>`)}
        </tbody></table></div>` : ""}
      ${codeBox(en?.fixfn)}
      ${d.fix.length ? html`<div class="box"><h3>${icon("lucide:list-checks")}${t("Remediation plan")}</h3><div class="steps">${d.fix.map((f) => html`<div class="step"><div><b>${f.title}</b><p>${f.detail}</p>${f.command ? cmd(f.command) : ""}</div></div>`)}</div></div>` : ""}
      ${!pk.length && !d.fix.length && !patchy.length && !c.kev ? html`<div class="empty">${icon("lucide:shield-question")}<b>${t("No patch information published")}</b>${t("Check the references and the vendor's site.")}</div>` : ""}
    </div><div>
      ${patchy.length ? html`<div class="box"><h3>${icon("lucide:link")}${t("Patches & advisories")}<span class="right">${patchy.length}</span></h3>
        <div class="ref-list">${patchy.map((r) => html`<a href="#" data-u="${r.url}">${icon("lucide:external-link", "s")}<span class="u">${host(r.url)}<span class="faint"> ${r.url.replace(/^https?:\/\/[^/]+/, "").slice(0, 60)}</span></span><span class="tg">${(r.tags || []).slice(0, 2).map((tag) => html`<span>${tag}</span>`)}</span></a>`)}</div></div>` : ""}
      ${mitig.length ? html`<div class="box"><h3>${icon("lucide:shield")}${t("Mitigations for the weakness")}<span class="right">MITRE CWE</span></h3>
        ${mitig.slice(0, 6).map((m) => html`<div style="margin-bottom:12px"><div class="eyebrow" style="font-size:10px">${[].concat(m.phase || []).join(" · ")}${m.strategy ? " · " + m.strategy : ""}</div><p class="desc s" style="margin:4px 0 0">${m.description}</p></div>`)}</div>` : ""}
    </div></div>`;
  },

  tools(s) {
    const { d } = s;
    const order = ["recon", "detect", "exploit", "post", "analyze", "defend"];
    const groups = order.map((p) => [p, d.tools.filter((tool) => tool.phase === p)]).filter(([, l]) => l.length);
    return html`${groups.map(([p, list]) => html`<div class="group-h"><span class="phase ${p}">${p}</span><span class="n">${t("{n} tools", { n: list.length })}</span></div>
      <div class="tools">${list.map((tool) => html`<div class="tool">
        <div class="hd"><div class="ti">${icon(tool.icon, "l")}</div><div><b>${tool.name}</b><div class="faint" style="font-size:11.5px">${host(tool.url)}</div></div><button class="ibtn" data-u="${tool.url}" style="margin-left:auto" title="${t("Project page")}">${icon("lucide:external-link")}</button></div>
        <p>${tool.why}</p>${tool.commands.map((c) => cmd(c))}
      </div>`)}</div>`)}
      ${!groups.length ? html`<div class="empty">${icon("lucide:wrench")}<b>${t("No tool suggestions")}</b></div>` : ""}
      <div id="v-practice" style="margin-top:18px;max-width:720px"></div>
      <p class="faint" style="font-size:12.5px;margin-top:10px">${t("Full guides for each tool — install, essential commands, how to chain them — are in")} <a href="#/learn?t=tools" style="text-decoration:underline">${t("Learn")} → ${t("Tools")}</a>.</p>`;
  },

  explain(s) {
    const { d } = s;
    return html`
      ${d.primers.map((p) => {
        const k = cat(p.slug);
        return html`<div class="box tint" style="--h:hsl(${k?.hue ?? 260} 60% 45%);margin-bottom:14px">
          <h3>${k ? icon(k.icon) : icon("lucide:graduation-cap")}${t("{name} — how this bug class works", { name: k?.name || p.slug })}</h3>
          <div class="cols" style="grid-template-columns:minmax(0,1fr) minmax(0,1fr)">
            <div><div class="eyebrow">${t("Root cause")}</div><p class="desc s">${p.root_cause}</p>
              <div class="eyebrow" style="margin-top:12px">${t("Exploitation")}</div><p class="desc s">${p.exploitation}</p>
              <div class="eyebrow" style="margin-top:12px">${t("Detection")}</div><p class="desc s">${p.detection}</p>
              <div class="eyebrow" style="margin-top:12px">${t("In CTFs")}</div><p class="desc s">${p.ctf_tips}</p></div>
            <div><div class="eyebrow">${t("Illustrative example")}</div><pre class="code"><code>${p.example}</code></pre></div>
          </div></div>`;
      })}
      ${d.attack.length ? html`<div class="group-h">${icon("lucide:target")}${t("MITRE ATT&CK — what the attacker does with it")}<span class="n">${d.attack.length}</span></div>
        <div class="tools" style="margin-bottom:18px">${d.attack.map((tq) => html`<div class="tool">
          <div class="hd"><div class="ti">${icon("lucide:target", "l")}</div><div style="min-width:0"><b><span class="mono">${tq.id}</span> ${tq.name}</b>
            <div class="faint" style="font-size:11.5px">${tq.domain} · ${(tq.tactics || []).map(TACTIC).join(", ")}</div></div>
            <button class="ibtn" data-u="${tq.url}" style="margin-left:auto">${icon("lucide:external-link")}</button></div>
          <p style="font-size:12px;color:var(--accent)">${tq.why}</p>${tq.comment ? html`<p>${tq.comment}</p>` : ""}
          <p style="display:-webkit-box;-webkit-line-clamp:4;-webkit-box-orient:vertical;overflow:hidden">${tq.description}</p>
          ${tq.detection ? html`<div class="eyebrow" style="margin-top:10px">${t("Detection")}</div><p style="display:-webkit-box;-webkit-line-clamp:4;-webkit-box-orient:vertical;overflow:hidden">${tq.detection}</p>` : ""}
          ${tq.mitigations?.length ? html`<div class="eyebrow" style="margin-top:10px">${t("Mitigations")}</div><div class="tags" style="margin-top:6px">${tq.mitigations.map((m) => html`<span class="tag" title="${m.how || m.description}" style="cursor:help"><span class="mono">${m.id}</span>${m.name}</span>`)}</div>` : ""}
        </div>`)}</div>` : ""}
      ${d.cwes.map((w) => html`<div class="box" style="margin-bottom:14px">
        <h3>${icon("lucide:microscope")}<span class="mono">CWE-${w.id}</span> ${w.name}<span class="right">${w.abstraction}${w.likelihood ? " · " + t("likelihood {v}", { v: w.likelihood }) : ""}</span></h3>
        <p class="desc s">${w.description}</p>${w.extended ? html`<p class="desc s">${w.extended}</p>` : ""}
        ${w.consequences?.length ? html`<div class="eyebrow" style="margin:14px 0 8px">${t("Consequences")}</div>
          <div class="vector">${w.consequences.filter((x) => typeof x === "object").map((x) => html`<div class="bad"><span>${[].concat(x.scope || []).join(", ")}</span><b>${[].concat(x.impact || []).join(", ")}</b></div>`)}</div>` : ""}
        ${w.detection?.length ? html`<div class="eyebrow" style="margin:16px 0 8px">${t("Detection methods")}</div>
          ${w.detection.filter((x) => typeof x === "object").slice(0, 5).map((x) => html`<p class="desc s"><b style="color:var(--text)">${x.method}</b>${x.effectiveness ? html` <span class="faint">(${x.effectiveness})</span>` : ""} — ${x.description}</p>`)}` : ""}
        ${w.examples?.length ? html`<div class="eyebrow" style="margin:16px 0 8px">${t("Observed in the wild")}</div>
          <div class="ref-list">${w.examples.filter((x) => typeof x === "object").slice(0, 8).map((x) => html`<a href="#" data-vid="${x.reference}"><span class="mono" style="color:var(--text)">${x.reference}</span><span class="u">${x.description}</span></a>`)}</div>` : ""}
        ${w.capec?.map((p) => html`<div class="box" style="margin-top:14px;background:var(--panel)">
          <h3>${icon("lucide:route")}<span class="mono">CAPEC-${p.id}</span> ${p.name}<span class="right">${p.likelihood ? t("likelihood {v}", { v: p.likelihood }) : ""}${p.severity ? " · " + t("severity {v}", { v: p.severity }) : ""}</span></h3>
          <p class="desc s">${p.description}</p>
          ${p.flow?.length ? html`<div class="eyebrow" style="margin:12px 0 10px">${t("Attack flow")}</div><div class="steps">${p.flow.filter((x) => typeof x === "object").map((x) => html`<div class="step"><div>
            <b>${(x.description || "").replace(/^\[([^\]]+)\].*/s, "$1")}<span class="phase-lbl">${x.phase}</span></b>
            <p>${(x.description || "").replace(/^\[[^\]]+\]\s*/, "")}</p>
            ${x.technique?.length ? html`<ul>${x.technique.map((tc) => html`<li>${tc}</li>`)}</ul>` : ""}</div></div>`)}</div>` : ""}
          ${p.prerequisites?.length ? html`<div class="eyebrow" style="margin:14px 0 6px">${t("Prerequisites")}</div><ul class="desc s" style="padding-left:18px;margin:0">${p.prerequisites.map((pr) => html`<li>${typeof pr === "string" ? pr : JSON.stringify(pr)}</li>`)}</ul>` : ""}
          ${p.skills?.length ? html`<div class="eyebrow" style="margin:14px 0 6px">${t("Skills required")}</div>${p.skills.filter((x) => typeof x === "object").map((x) => html`<p class="desc s"><b style="color:var(--text)">${x.level}</b> — ${x.skill}</p>`)}` : ""}
        </div>`)}
      </div>`)}
      ${!d.primers.length && !d.cwes.length && !d.attack.length ? html`<div class="empty">${icon("lucide:graduation-cap")}<b>${t("No weakness classification yet")}</b>${t("NVD has not mapped this vulnerability to a CWE. Try the AI deep dive.")}</div>` : ""}`;
  },

  affected(s) {
    const { d, enrich: en } = s;
    const v = d.vuln;
    const nvdAff = Array.isArray(v.affected) ? v.affected : [];
    const live = en?.cve?.affected || [];
    const list = live.length ? live : nvdAff;
    const ver = (x) => {
      if (typeof x !== "object" || !x) return String(x ?? "");
      if (x.cpe) return `${x.from ? (x.from_excl ? "> " : "≥ ") + x.from : ""}${x.from && x.to ? " … " : ""}${x.to ? (x.to_incl ? "≤ " : "< ") + x.to : ""}` || t("all versions");
      let s2 = x.version || "";
      if (x.lessThan) s2 = `${s2 && s2 !== "0" ? s2 + " … " : ""}< ${x.lessThan}`;
      if (x.lessThanOrEqual) s2 = `${s2 && s2 !== "0" ? s2 + " … " : ""}≤ ${x.lessThanOrEqual}`;
      return `${s2}${x.status && x.status !== "affected" ? ` (${x.status})` : ""}`;
    };
    return html`
      ${list.length ? html`<div class="box"><h3>${icon("lucide:boxes")}${t("Affected products")}<span class="right">${live.length ? "cve.org (CNA)" : "NVD"}</span></h3>
        <table class="data-table"><thead><tr><th>${t("Vendor")}</th><th>${t("Product")}</th><th>${t("Versions")}</th></tr></thead><tbody>
        ${list.slice(0, 60).map((a) => a.cpe ? html`<tr><td>${a.cpe.split(":")[3]}</td><td class="mono" style="font-size:12px">${a.cpe.split(":").slice(4, 6).join(" ")}</td><td class="bad-v">${ver(a)}</td></tr>`
          : html`<tr><td>${a.vendor}</td><td>${a.product}${a.package ? html` <span class="mono faint">${a.package}</span>` : ""}</td>
            <td>${(a.versions || []).slice(0, 8).map((x) => html`<div class="${x.status === "unaffected" ? "fixed-v" : "bad-v"}" style="font-size:12px">${ver(x)}</div>`)}${!(a.versions || []).length ? html`<span class="faint">${t("see advisory")}</span>` : ""}</td></tr>`)}
        </tbody></table></div>` : ""}
      ${d.packages.length ? html`<div class="box"><h3>${icon("lucide:package")}${t("Package advisories")}<span class="right">OSV</span></h3>
        <table class="data-table"><thead><tr><th>${t("Ecosystem")}</th><th>${t("Package")}</th><th>${t("Introduced")}</th><th>${t("Fixed")}</th><th>${t("Advisory")}</th></tr></thead><tbody>
        ${d.packages.map((p) => html`<tr><td>${p.ecosystem}</td><td class="mono">${p.name}</td><td class="bad-v">${p.introduced || "—"}</td><td class="fixed-v">${p.fixed || "—"}</td>
          <td><a href="#" data-u="https://osv.dev/vulnerability/${p.advisory}" class="mono" style="font-size:12px;text-decoration:underline">${p.advisory}</a></td></tr>`)}
        </tbody></table></div>` : ""}
      ${Array.isArray(v.cpes) && v.cpes.length ? html`<div class="box"><h3>${icon("lucide:cpu")}${t("CPE match strings")}<span class="right">${v.cpes.length}</span></h3>
        <div class="mono sel" style="font-size:12px;color:var(--text-2);line-height:1.9">${v.cpes.map((x) => html`<div>${x}</div>`)}</div></div>` : ""}
      ${!list.length && !d.packages.length ? html`<div class="empty">${icon("lucide:package-search")}<b>${t("No structured product data")}</b>${t("See the description and references.")}</div>` : ""}`;
  },

  refs(s) {
    const { d, enrich: en } = s;
    const v = d.vuln, c = v.card;
    const refs = Array.isArray(v.refs) ? v.refs : [];
    const buckets = [
      [N_("Exploit"), /exploit/i, "lucide:bug"], [N_("Patch"), /patch/i, "lucide:shield-check"],
      [N_("Vendor advisory"), /vendor advisory|^advisory$/i, "lucide:building-2"], [N_("Mitigation"), /mitigation|release notes/i, "lucide:construction"],
      [N_("Third-party analysis"), /third party|technical description|us government|report/i, "lucide:newspaper"],
      [N_("Issue tracking"), /issue|mailing|discussion/i, "lucide:message-square"],
    ];
    const used = new Set();
    const groups = buckets.map(([name, re, ic]) => {
      const l = refs.filter((r) => !used.has(r.url) && (r.tags || []).some((tag) => re.test(tag)));
      l.forEach((r) => used.add(r.url));
      return [name, ic, l];
    });
    groups.push([N_("Other"), "lucide:link", refs.filter((r) => !used.has(r.url))]);
    const q = encodeURIComponent(c.id);
    const intel = c.id.startsWith("CVE-") ? [
      ["NVD", `https://nvd.nist.gov/vuln/detail/${c.id}`], ["cve.org", `https://www.cve.org/CVERecord?id=${c.id}`],
      ["CISA KEV", `https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=${q}`],
      ["Exploit-DB search", `https://www.exploit-db.com/search?cve=${c.id.slice(4)}`], ["AttackerKB", `https://attackerkb.com/search?q=${q}`],
      ["GitHub code search", `https://github.com/search?q=${q}&type=repositories`], ["Vulners", `https://vulners.com/cve/${c.id}`],
      ["OpenCVE", `https://app.opencve.io/cve/${c.id}`], ["OSV", `https://osv.dev/vulnerability/${c.id}`],
      ["EPSS", `https://api.first.org/data/v1/epss?cve=${c.id}`], ["Shodan (exploits)", `https://exploits.shodan.io/?q=${q}`],
      ["MITRE CVE", `https://cve.mitre.org/cgi-bin/cvename.cgi?name=${c.id}`], ["CVE Details", `https://www.cvedetails.com/cve/${c.id}/`],
      ["VirusTotal", `https://www.virustotal.com/gui/search/${q}`], ["Vulnerability Lab", `https://www.google.com/search?q=site%3Avulnerability-lab.com+${q}`],
      ["Packet Storm", `https://packetstorm.news/search?q=${q}`], ["Rapid7 DB", `https://www.rapid7.com/db/?q=${q}&type=nexpose`],
      ["Snyk", `https://security.snyk.io/vuln?search=${q}`], ["Vulhub", `https://github.com/search?q=repo%3Avulhub%2Fvulhub+${q}&type=code`],
      ["Google", `https://www.google.com/search?q=${q}+exploit`],
    ] : [["OSV", `https://osv.dev/vulnerability/${c.id}`], ["GitHub advisory", `https://github.com/advisories/${c.id}`]];
    return html`<div class="cols"><div>
      ${groups.filter(([, , l]) => l.length).map(([name, ic, l]) => html`<div class="group-h">${icon(ic)}${t(name)}<span class="n">${l.length}</span></div>
        <div class="box ref-list" style="padding:8px">${l.map((r) => html`<a href="#" data-u="${r.url}">${icon("lucide:external-link", "s")}<span class="u"><span style="color:var(--text)">${host(r.url)}</span><span class="faint"> ${r.url.replace(/^https?:\/\/[^/]+/, "").slice(0, 90)}</span></span><span class="tg">${(r.tags || []).slice(0, 3).map((tag) => html`<span>${tag}</span>`)}</span></a>`)}</div>`)}
      ${!refs.length ? html`<div class="empty">${icon("lucide:link")}<b>${t("No references")}</b></div>` : ""}
    </div><div>
      <div class="box"><h3>${icon("lucide:globe")}${t("Look it up elsewhere")}</h3><div class="ref-list">${intel.map(([n, u]) => html`<a href="#" data-u="${u}">${icon("lucide:arrow-up-right", "s")}<span class="u" style="color:var(--text)">${n}</span><span class="tg"><span>${host(u)}</span></span></a>`)}</div></div>
    </div></div>`;
  },

  timeline(s) {
    const { d, enrich: en } = s;
    const v = d.vuln, c = v.card;
    const ev = [];
    if (en?.cve?.reserved) ev.push([en.cve.reserved, t("CVE id reserved"), en.cve.assigner || ""]);
    if (c.published) ev.push([c.published, t("Published"), v.source === "osv" ? t("advisory") : "NVD"]);
    if (en?.cve?.published && !c.published) ev.push([en.cve.published, t("Published (CVE record)"), ""]);
    for (const x of en?.cve?.timeline || []) ev.push([x.time, x.value, "CNA"]);
    for (const e of d.exploits) if (e.date && SRC[e.source] && e.source !== "github") ev.push([e.date, `${t(SRC[e.source][0])}: ${e.title}`, e.source === "metasploit" ? t("disclosure date") : t("exploit published"), e.source === "metasploit"]);
    if (c.kev_added) ev.push([c.kev_added, t("Added to CISA KEV — exploited in the wild"), "CISA", true]);
    if (v.kev_due) ev.push([v.kev_due, t("CISA remediation due date"), t("federal agencies")]);
    if (v.modified) ev.push([v.modified, t("Last modified"), "NVD"]);
    if (en?.cve?.updated) ev.push([en.cve.updated, t("CVE record updated"), "cve.org"]);
    ev.sort((a, b) => String(a[0]).localeCompare(String(b[0])));
    return html`<div class="box" style="max-width:820px"><div class="timeline">${ev.map(([when, l, sub, red]) => html`<div class="ev ${red ? "red" : ""}"><b>${l}</b><span>${fmtDate(when)}${sub ? " · " + sub : ""}</span></div>`)}</div></div>`;
  },

  notes(s) {
    return html`<div style="max-width:900px"><div class="field"><label>${t("Your notes — stored locally, Markdown welcome")}</label>
      <textarea class="input" id="v-note" placeholder="${t("Recon notes, payloads that worked, flags, links…")}">${s.d.note}</textarea></div>
      <div class="faint" id="v-note-st" style="font-size:12px">${t("Saved automatically.")}</div></div>`;
  },

  ai(s) {
    const set = store.settings;
    return html`<div style="max-width:980px">
      <div class="box tint" style="--h:hsl(275 60% 50%)"><h3>${icon("lucide:sparkles")}${t("AI deep dive")}</h3>
        <p class="desc s">${t("A full walk-through of this vulnerability — root cause, exploitation path, detection, patch and its CTF angle — written from everything Gedik knows about it.")}
        ${t("Uses your own API key ({model}). AI output can be wrong; the sources in the other tabs are authoritative.", { model: (set?.ai_provider || "anthropic") + (set?.ai_model ? " · " + set.ai_model : "") })}</p>
        ${set?.ai_key_set ? "" : html`<p class="desc s" style="color:var(--yellow)">${t("No API key configured yet — add one in Settings.")}</p>`}
        <div style="display:flex;gap:8px;margin-top:10px"><input class="input" id="v-q" placeholder="${t("Optional: ask something specific (e.g. how would I exploit this in a CTF?)")}" style="flex:1">
        <button class="btn accent" id="v-ai">${icon("lucide:sparkles")}${t("Generate")}</button></div></div>
      <div class="faint" id="v-ai-meta" style="font-size:12px;margin:12px 2px 6px"></div>
      <div class="box md" id="v-ai-out" style="display:none"></div></div>`;
  },
};

function dedupePkgs(pk) {
  const m = new Map();
  for (const p of pk) {
    const k = `${p.ecosystem}|${p.name}|${p.fixed}`;
    if (!m.has(k)) m.set(k, p);
  }
  return [...m.values()];
}

function after(pane, s) {
  for (const pre of $$("pre.code code", pane)) window.hljs?.highlightElement(pre);
  wireRows(pane);
  if (s.tab === "notes") {
    const ta = $("#v-note", pane);
    let timer;
    ta.addEventListener("input", () => {
      $("#v-note-st", pane).textContent = t("Saving…");
      clearTimeout(timer);
      timer = setTimeout(async () => {
        await invoke("save_note", { id: s.d.vuln.card.id, body: ta.value });
        s.d.note = ta.value;
        $("#v-note-st", pane).textContent = t("Note saved.");
        document.dispatchEvent(new CustomEvent("library-changed"));
      }, 500);
    });
  }
  if (s.tab === "ai") {
    const out = $("#v-ai-out", pane);
    const renderMd = (text) => {
      out.style.display = "block";
      out.innerHTML = md(text);
      for (const pre of $$("pre code", out)) window.hljs?.highlightElement(pre);
      for (const a of $$("a", out)) { const u = a.getAttribute("href"); a.onclick = (ev) => { ev.preventDefault(); if (u) openUrl(u); }; }
    };
    invoke("ai_cached", { id: s.d.vuln.card.id }).then((c) => {
      if (!c?.text || !document.body.contains(out)) return;
      renderMd(c.text);
      $("#v-ai-meta", pane).textContent = `${c.auto ? t("Written automatically after a sync") : t("Generated")} ${ago(c.at)} · ${c.provider}${c.model ? " · " + c.model : ""}`;
      $("#v-ai", pane).innerHTML = String(html`${icon("lucide:refresh-cw")}${t("Regenerate")}`);
    });
    $("#v-ai", pane).onclick = async (e) => {
      const b = e.currentTarget;
      b.disabled = true;
      b.innerHTML = String(html`<span class="loader"></span> ${t("Thinking…")}`);
      out.style.display = "block";
      out.innerHTML = '<span class="loader"></span>';
      try {
        const text = await invoke("ai_explain", { id: s.d.vuln.card.id, question: $("#v-q", pane).value });
        renderMd(text);
        $("#v-ai-meta", pane).textContent = t("Generated just now");
      } catch (err) {
        out.innerHTML = String(html`<p style="color:var(--red)">${tMsg(err)}</p>`);
      }
      b.disabled = false;
      b.innerHTML = String(html`${icon("lucide:sparkles")}${t("Generate")}`);
    };
  }
}
