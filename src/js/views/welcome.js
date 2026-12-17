import { html, icon, invoke, $, t, tMsg, esc, N_ } from "../core.js";

const SOURCES = [
  ["MITRE CWE / CAPEC", N_("Weakness and attack-pattern catalogs — the explanations")],
  ["NVD", N_("Every CVE since 1999 from NIST (430k+ records)")],
  ["CISA KEV", N_("Vulnerabilities confirmed exploited in the wild")],
  ["EPSS", N_("Daily exploitation probability for every CVE")],
  ["Exploit-DB", N_("OffSec's public exploit archive")],
  ["Metasploit", N_("Rapid7 module metadata — ready-to-run exploits")],
  ["Nuclei", N_("ProjectDiscovery detection templates")],
  ["GitHub PoCs", N_("Proof-of-concept repositories per CVE")],
  ["OSV / GitHub Advisories", N_("Affected packages + fixed versions for 17 ecosystems")],
  ["Indexing", N_("Categories, ranking and full-text search")],
];

export function welcome(view) {
  view.innerHTML = String(html`<div class="welcome fade-in">
    <img class="logo-big" src="img/logo.svg" alt="">
    <h1 class="h-l">${t("Building your vulnerability library")}</h1>
    <p class="lead" style="margin:10px auto 0">${t("The first sync pulls the complete public record — every CVE, every known exploit, module, template and patch — into a local database, so everything after this is instant and works offline. It downloads about 700 MB and takes 5–25 minutes depending on your connection. You can browse as soon as it finishes.")}</p>
    <div style="margin-top:22px;display:flex;gap:10px;justify-content:center">
      <button class="btn primary" id="w-start">${icon("lucide:download")}${t("Start the sync")}</button>
    </div>
    <div class="src-grid" id="w-src">${SOURCES.map(([n, d]) => html`<div data-src="${n}"><b>${n === "Indexing" ? t("Indexing") : n}</b><span>${t(d)}</span></div>`)}</div>
  </div>`);
  $("#w-start", view).onclick = () => invoke("sync_start", { full: false });
  document.addEventListener("sync-status", function upd(e) {
    const grid = $("#w-src");
    if (!grid) return document.removeEventListener("sync-status", upd);
    const s = e.detail;
    let passed = true;
    for (const el of grid.children) {
      const cur = s.running && el.dataset.src === s.stage;
      if (cur) passed = false;
      el.classList.toggle("cur", cur);
      el.classList.toggle("done", s.running ? passed && !cur : !!s.finished);
    }
    const b = $("#w-start");
    if (b) { b.disabled = s.running; b.innerHTML = s.running ? `<span class="loader"></span> ${esc(t("Syncing"))} — ${esc(tMsg(s.stage))}` : b.innerHTML; }
  });
}
