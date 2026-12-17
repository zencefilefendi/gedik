// Projects ("stacks"): import a lockfile or SBOM, see which dependencies the
// library's advisories hit, and what to upgrade to.

import { html, icon, invoke, go, $, $$, fmtNum, ago, toast, copy, t, tMsg, N_ } from "../core.js";
import { sevBadge, exIcons, sevName } from "../ui.js";

const SUPPORTED = [
  ["npm", "package-lock.json · yarn.lock · pnpm-lock.yaml · bun.lock"],
  ["Rust", "Cargo.lock"],
  ["Python", "requirements.txt · poetry.lock · uv.lock · Pipfile.lock"],
  ["Go", "go.mod · go.sum"],
  ["Ruby", "Gemfile.lock"],
  ["PHP", "composer.lock"],
  [".NET", "packages.lock.json"],
  ["Java", "gradle.lockfile · pom.xml"],
  ["Elixir", "mix.lock"],
  ["Dart / Flutter", "pubspec.lock"],
  ["Swift", "Package.resolved"],
  ["Julia", "Manifest.toml"],
  ["GitHub Actions", N_("workflows · action.yml")],
  [N_("Any stack"), N_("CycloneDX or SPDX JSON SBOM")],
];

async function importFiles(files, id = null) {
  let last = null;
  for (const f of files) {
    try {
      const content = await f.text();
      last = await invoke("stack_import", { name: id ? "" : f.name, filename: f.name, content, id });
      toast(t("{name} imported", { name: f.name }));
    } catch (e) {
      toast(tMsg(e));
    }
  }
  return last;
}

function picker(onFiles) {
  const input = document.createElement("input");
  input.type = "file";
  input.multiple = true;
  input.onchange = () => input.files.length && onFiles([...input.files]);
  input.click();
}

function sevCounts(s) {
  return html`<span class="sev-row">
    ${s.kev ? html`<span class="chip red">${icon("lucide:flame", "s")}${s.kev} KEV</span>` : ""}
    ${s.critical ? html`<span class="sev CRITICAL">${s.critical} ${sevName("CRITICAL")}</span>` : ""}
    ${s.high ? html`<span class="sev HIGH">${s.high} ${sevName("HIGH")}</span>` : ""}
    ${s.medium ? html`<span class="sev MEDIUM">${s.medium} ${sevName("MEDIUM")}</span>` : ""}
    ${s.low ? html`<span class="sev LOW">${s.low} ${sevName("LOW")}</span>` : ""}
    ${!s.vulns ? html`<span class="chip green">${icon("lucide:shield-check", "s")}${t("No known vulnerabilities")}</span>` : ""}
  </span>`;
}

// ------------------------------------------------------------------ list
export async function stacksHome({ view }) {
  const list = await invoke("stacks");
  view.className = "view";
  view.innerHTML = String(html`
    <div style="padding:10px 0 6px"><div class="eyebrow">${t("Does it hit me?")}</div><h1 class="h-xl" style="font-size:46px">${t("Projects")}</h1>
    <p class="lead" style="margin-top:8px">${t("Add a lockfile or an SBOM: every dependency is matched against the advisories in your library, offline, and you get what is affected, how badly, and which version fixes it.")}</p></div>
    <div class="drop" id="st-drop">
      ${icon("lucide:file-up", "xl")}
      <b>${t("Drop lockfiles or SBOMs here")}</b>
      <span class="muted">${t("or")} <button type="button" class="link-all" id="st-pick">${t("choose files")}</button></span>
      <div class="supported">${SUPPORTED.map(([eco, files]) => html`<span><b>${t(eco)}</b> ${t(files)}</span>`)}</div>
    </div>
    ${list.length ? html`<div class="section-title"><h2>${t("Your projects")}</h2><span>${list.length}</span></div>
      <div class="stack-list">${list.map((s) => html`
        <a class="stack-card" href="#/stacks/${s.id}">
          <div class="hd"><b>${s.name}</b><span class="faint mono">${s.kind}</span></div>
          <div class="muted" style="font-size:12.5px">${t("{n} dependencies · {a} affected · updated {ago}", { n: fmtNum(s.deps), a: fmtNum(s.summary.affected_deps), ago: ago(s.updated) })}</div>
          ${sevCounts(s.summary)}
        </a>`)}</div>` : ""}
    <p class="faint" style="font-size:12.5px;margin-top:22px">${t("In a terminal or CI:")} <span class="mono">gedik scan package-lock.json --fail-on high</span> — ${t("exits with 3 when the threshold is hit.")}</p>`);
  const drop = $("#st-drop", view);
  const after = async (files) => {
    const id = await importFiles(files);
    if (id != null) go(files.length === 1 ? `/stacks/${id}` : "/stacks");
  };
  $("#st-pick", view).onclick = () => picker(after);
  drop.addEventListener("dragover", (e) => { e.preventDefault(); drop.classList.add("over"); });
  drop.addEventListener("dragleave", () => drop.classList.remove("over"));
  drop.addEventListener("drop", (e) => { e.preventDefault(); drop.classList.remove("over"); if (e.dataTransfer.files.length) after([...e.dataTransfer.files]); });
}

// ------------------------------------------------------------------ report
// RustSec "unmaintained" / "notice" advisories are maintenance notices, not
// vulnerabilities (scan.rs Finding::is_notice); "unsound" stays a finding.
// The functions an advisory names as vulnerable (Go symbols, RustSec
// functions): if the code never calls them, the finding may not apply.
// Go names lose their module path ("http2.Server.ServeConn"); hover for all.
const symbols = (f) => {
  const s = f.symbols?.length ? f.symbols : (f.fix_functions || []).map((x) => x.split(": ").pop());
  if (!s.length) return "";
  const label = f.symbols?.length ? t("Vulnerable code") : t("Changed in the fix");
  const short = s.map((x) => x.slice(x.lastIndexOf("/") + 1));
  const more = s.length > 2 ? " " + t("+{n} more", { n: s.length - 2 }) : "";
  return html`<div class="faint ell" style="font-size:11.5px;max-width:300px" title="${s.join("\n")}">${label}: <span class="mono">${short.slice(0, 2).join(", ")}</span>${more}</div>`;
};
const isNotice = (f) => f.notice === "unmaintained" || f.notice === "notice";
const NOTICE = { unmaintained: N_("unmaintained"), unsound: N_("unsound"), notice: N_("notice") };
export async function stackPage({ view, params, isCurrent }) {
  const id = Number(params[0]);
  const d = await invoke("stack_report", { id }).catch(() => null);
  if (!isCurrent()) return;
  view.className = "view";
  if (!d) { view.innerHTML = String(html`<div class="empty">${icon("lucide:circle-help")}<b>${t("Unknown project")}</b></div>`); return; }
  const { stack: st, report: r } = d;
  const s = r.summary;
  const confirmed = r.findings.filter((f) => !f.unconfirmed && !isNotice(f));
  const vague = r.findings.filter((f) => f.unconfirmed);
  const notices = r.findings.filter((f) => !f.unconfirmed && isNotice(f));
  const plan = r.upgrades || []; // computed by scan.rs with the ecosystem's version order
  const filt = { kev: false, fix: false };
  const rows = () => confirmed.filter((f) => (!filt.kev || f.vuln.kev) && (!filt.fix || f.fix));
  const table = (list) => list.length ? html`<table class="data-table findings"><thead><tr>
      <th>${t("Severity")}</th><th>${t("Vulnerability")}</th><th>${t("Package")}</th><th>${t("Fixed in")}</th><th>${t("Exploitation")}</th></tr></thead><tbody>
      ${list.map((f) => html`<tr data-vid="${f.vuln.id}">
        <td>${sevBadge(f.vuln.severity, f.vuln.cvss)}</td>
        <td><b class="mono">${f.vuln.id}</b>${f.notice ? html` <span class="tag">${t(NOTICE[f.notice] || f.notice)}</span>` : ""}<div class="muted ell" style="max-width:420px">${f.vuln.title}</div></td>
        <td><span class="mono">${f.dep.name}</span> <span class="bad-v mono">${f.dep.version}</span><div class="faint" style="font-size:11.5px">${f.dep.ecosystem}</div>${symbols(f)}</td>
        <td>${f.fix ? html`<span class="fixed-v mono">${f.fix}</span>` : html`<span class="faint">${t("no fix yet")}</span>`}</td>
        <td>${exIcons(f.vuln)}</td></tr>`)}
      </tbody></table>` : html`<div class="empty">${icon("lucide:shield-check")}<b>${t("Nothing matches")}</b></div>`;

  view.innerHTML = String(html`
    <div style="padding:10px 0 4px"><div class="eyebrow">${t("Project")} · ${st.kind}</div><h1 class="h-xl" style="font-size:44px">${st.name}</h1>
      <div class="muted" style="margin-top:6px">${t("{n} dependencies from {file} · updated {ago}", { n: fmtNum(st.deps), file: st.filename, ago: ago(st.updated) })}</div></div>
    <div class="actions" style="padding:14px 0 6px">
      <button class="btn" id="sp-update">${icon("lucide:file-up")}${t("Update from a newer file")}</button>
      <button class="btn" id="sp-cmd">${icon("lucide:terminal")}${t("Copy CI command")}</button>
      <span class="grow" style="flex:1"></span>
      <button class="btn" id="sp-del">${icon("lucide:trash-2")}${t("Remove")}</button>
    </div>
    <div class="stat-row">
      <div class="stat"><b>${fmtNum(s.affected_deps)}<small>/${fmtNum(s.deps)}</small></b><span>${t("affected dependencies")}</span></div>
      <div class="stat"><b>${fmtNum(s.vulns)}</b><span>${t("vulnerabilities")}</span></div>
      <div class="stat"><b style="color:var(--red)">${fmtNum(s.kev)}</b><span>${t("exploited in the wild")}</span></div>
      <div class="stat"><b style="color:var(--sev-critical)">${fmtNum(s.critical)}</b><span>${t("critical")}</span></div>
      <div class="stat"><b>${fmtNum(s.with_exploit)}</b><span>${t("with public exploit")}</span></div>
      <div class="stat"><b style="color:var(--green)">${fmtNum(s.fixable)}</b><span>${t("fixable by upgrading")}</span></div>
    </div>
    ${r.missing_ecosystems.length ? html`<div class="box warn">${icon("lucide:triangle-alert")}
      ${t("No advisories are imported for {list}, so those dependencies were not checked. Turn them on in Settings → Package ecosystems and sync.", { list: r.missing_ecosystems.join(", ") })}
      <a href="#/settings" class="link-all">${t("Settings")}</a></div>` : ""}
    ${plan.length ? html`<div class="section-title"><h2>${t("Upgrade plan")}</h2><span>${t("one line per package: the version that clears every fixable finding")}</span></div>
      <div class="box" style="padding:6px 8px"><table class="data-table"><tbody>${plan.map((p) => html`<tr>
        <td>${p.kev ? icon("lucide:flame", "s") : ""}</td>
        <td><span class="mono">${p.dep.name}</span> <span class="faint">${p.dep.ecosystem}</span></td>
        <td class="mono"><span class="bad-v">${p.dep.version}</span> → ${p.to ? html`<span class="fixed-v">${p.to}</span>` : html`<span class="faint">${t("no fix yet")}</span>`}</td>
        <td class="muted">${t("{n} fixed", { n: p.fixes })}${p.open ? " · " + t("{n} without a fix", { n: p.open }) : ""}</td></tr>`)}
      </tbody></table></div>` : ""}
    <div class="section-title"><h2>${t("Findings")}</h2><span>${t("most urgent first: exploited, then severity and exploit probability")}</span></div>
    <div class="filters"><button class="chipf" data-f="kev">${icon("lucide:flame")}${t("Exploited only")}</button><button class="chipf" data-f="fix">${icon("lucide:package-check")}${t("Has a fix")}</button></div>
    <div id="sp-t">${table(rows())}</div>
    ${vague.length ? html`<details class="box" style="margin-top:18px"><summary>${t("{n} advisories name a dependency without version data", { n: vague.length })}</summary>
      <p class="faint" style="font-size:12.5px">${t("These advisories do not say which versions are affected, so they are not counted above. Check them by hand.")}</p>
      ${table(vague)}</details>` : ""}
    ${notices.length ? html`<details class="box" style="margin-top:18px"><summary>${t("{n} maintenance notices", { n: notices.length })}</summary>
      <p class="faint" style="font-size:12.5px">${t("These packages are no longer maintained. That is not a vulnerability by itself, so they are not counted above, but nobody will fix the next one: plan a replacement.")}</p>
      ${table(notices)}</details>` : ""}`);

  view.addEventListener("click", (e) => {
    const tr = e.target.closest("tr[data-vid]"); if (tr) go("/v/" + tr.dataset.vid);
  });
  $$("[data-f]", view).forEach((b) => (b.onclick = () => {
    filt[b.dataset.f] = !filt[b.dataset.f];
    b.classList.toggle("on", filt[b.dataset.f]);
    $("#sp-t", view).innerHTML = String(table(rows()));
  }));
  $("#sp-update", view).onclick = () => picker(async (files) => { if ((await importFiles(files.slice(0, 1), id)) != null) stackPage({ view, params, isCurrent }); });
  $("#sp-cmd", view).onclick = () => copy(`gedik scan ${st.filename} --fail-on high`, t("Command copied"));
  $("#sp-del", view).onclick = async () => {
    if (!confirm(t("Remove the project “{name}”? The file itself is not touched.", { name: st.name }))) return;
    await invoke("stack_delete", { id });
    go("/stacks");
  };
}
