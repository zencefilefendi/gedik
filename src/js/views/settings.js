import { html, icon, invoke, $, $$, toast, fmtNum, fmtDate, ago, store, openUrl, t, tMsg, N_, lang, themePref, setThemePref, showUpdate, updateModal } from "../core.js";

const T_version = () => window.__TAURI__.app.getVersion().catch(() => "");

const PROVIDERS = [["anthropic", "Anthropic (Claude)"], ["openai", "OpenAI"], ["gemini", "Google Gemini"]];

export async function settings({ view }) {
  const s = (store.settings = await invoke("get_settings"));
  const st = await invoke("stats");
  const sync = await invoke("sync_status");
  view.className = "view";
  view.innerHTML = String(html`
    <div style="padding:10px 0 18px"><div class="eyebrow">${t("Preferences")}</div><h1 class="h-xl" style="font-size:44px">${t("Settings")}</h1></div>
    <div class="cols" style="grid-template-columns:minmax(0,1fr) minmax(0,1fr)">
      <div>
        <div class="box"><h3>${icon("lucide:globe")}${t("Language and appearance")}</h3>
          <div class="field"><label>${t("Theme")}</label><select class="input" id="s-theme">${[["system", N_("Same as the system")], ["dark", N_("Dark")], ["light", N_("Light")]].map(([v, l]) => html`<option value="${v}" ${themePref() === v ? "selected" : ""}>${t(l)}</option>`)}</select></div>
          <div class="field"><label>${t("Language")}</label><select class="input" id="s-lang">${[["", N_("Same as the system")], ["en", "English"], ["tr", "Türkçe"]].map(([v, l]) => html`<option value="${v}" ${(s.ui_lang || "") === v ? "selected" : ""}>${t(l)}</option>`)}</select></div>
          <p class="faint" style="font-size:12px">${t("The interface, and the AI write-ups and assistant answers, use this language. Vulnerability descriptions come from the sources in English.")}</p>
        </div>
        <div class="box"><h3>${icon("lucide:refresh-cw")}${t("Sync")}</h3>
          <dl class="kv"><dt>${t("Last sync")}</dt><dd>${st.last_sync ? `${fmtDate(st.last_sync)} · ${ago(st.last_sync)}` : t("never")}</dd>
            <dt>${t("Newest entry")}</dt><dd>${fmtDate(st.newest)}</dd>
            <dt>${t("Database")}</dt><dd>${fmtNum(Math.round(st.db_bytes / 1048576))} MB · <span class="mono" style="font-size:12px">${s.data_dir}</span></dd></dl>
          <div class="field" style="margin-top:14px"><label>${t("Automatic sync when the data is older than")}</label>
            <select class="input" id="s-auto">${[[0, N_("Never (manual only)")], [3, N_("3 hours")], [6, N_("6 hours")], [12, N_("12 hours")], [24, N_("1 day")], [72, N_("3 days")]].map(([v, l]) => html`<option value="${v}" ${s.auto_sync_hours == v ? "selected" : ""}>${t(l)}</option>`)}</select></div>
          <div style="display:flex;gap:8px;flex-wrap:wrap">
            <button class="btn primary" id="s-sync" ${sync.running ? "disabled" : ""}>${icon("lucide:refresh-cw")}${t("Sync now")}</button>
            <button class="btn" id="s-full" ${sync.running ? "disabled" : ""}>${icon("lucide:database")}${t("Full rebuild")}</button>
          </div>
          <p class="faint" style="font-size:12px;margin-top:10px">${t("A normal sync only downloads feeds that changed. A full rebuild re-downloads the complete NVD history and every source.")}
            ${t("Headless:")} <span class="mono">gedik --sync</span> (${t("add {flag} to rebuild", { flag: "--full" })}).</p>
        </div>
        <div class="box"><h3>${icon("lucide:boxes")}${t("Package ecosystems (OSV / GitHub Advisories)")}</h3>
          <p class="desc s">${t("Affected packages and fixed versions are imported for these ecosystems. npm is large (≈220 MB, mostly malware reports that are skipped).")}</p>
          <div class="switches">${s.osv_all.map((e) => html`<button class="chipf ${s.osv_ecosystems.includes(e) ? "on" : ""}" data-eco="${e}">${e}</button>`)}</div>
        </div>
      </div>
      <div>
        <div class="box"><h3>${icon("lucide:sparkles")}${t("AI deep dive")}</h3>
          <div class="field"><label>${t("Provider")}</label><select class="input" id="s-prov">${PROVIDERS.map(([v, l]) => html`<option value="${v}" ${s.ai_provider === v ? "selected" : ""}>${l}</option>`)}</select></div>
          <div class="field"><label>${t("Model (empty = provider default)")}</label><input class="input" id="s-model" value="${s.ai_model}" placeholder="claude-opus-5-5"></div>
          <div class="field"><label>${t("API key")} ${s.ai_key_set ? "— " + t("a key is saved") : ""}</label><input class="input" id="s-key" type="password" placeholder="${s.ai_key_set ? "••••••••  (" + t("leave empty to keep") + ")" : t("paste your key")}"></div>
          <div class="field"><label>${t("Automatic write-ups after each sync")}</label>
            <div style="display:flex;gap:8px"><select class="input" id="s-aiauto" style="flex:1"><option value="1" ${s.ai_auto ? "selected" : ""}>${t("On — new KEV entries and fresh critical / exploited CVEs")}</option><option value="0" ${!s.ai_auto ? "selected" : ""}>${t("Off")}</option></select>
            <input class="input" id="s-aicount" type="number" min="1" max="200" value="${s.ai_auto_count}" style="width:90px" title="${t("Max write-ups per sync")}"></div></div>
          <button class="btn primary" id="s-ai-save">${icon("lucide:save")}${t("Save AI settings")}</button>
          <p class="faint" style="font-size:12px;margin-top:10px">${t("Keys and tokens are kept in your system keychain (Keychain on macOS, Credential Manager on Windows, Secret Service on Linux) and are only sent to their own service.")}</p>
        </div>
        <div class="box"><h3>${icon("si:github")}${t("GitHub token (optional)")}</h3>
          <p class="desc s">${t("Live PoC search uses GitHub's API: 10 searches/minute without a token, 30 with one. A fine-grained token with no permissions is enough.")}</p>
          <div style="display:flex;gap:8px"><input class="input" id="s-gh" type="password" style="flex:1" placeholder="${s.github_token_set ? t("a token is saved") : "github_pat_…"}"><button class="btn" id="s-gh-save">${t("Save")}</button></div>
        </div>
        <div class="box"><h3>${icon("si:virustotal")}VirusTotal (${t("optional")})</h3>
          <p class="desc s">${t("Lists files (exploits, malware) tagged with the CVE. VirusTotal only allows this search with an Intelligence / Premium key; a free key returns nothing. Without a key the vulnerability page links to VirusTotal instead.")}</p>
          <div style="display:flex;gap:8px"><input class="input" id="s-vt" type="password" style="flex:1" placeholder="${s.vt_key_set ? t("a key is saved") : "VirusTotal API key"}"><button class="btn" data-key="vt_key" data-in="s-vt">${t("Save")}</button></div>
        </div>
        <div class="box"><h3>${icon("lucide:database")}CVE Details (${t("optional")})</h3>
          <p class="desc s">${t("cvedetails.com's API needs a token (free account, Settings → API). Adds its product, exploit and scoring data to each vulnerability.")}</p>
          <div style="display:flex;gap:8px"><input class="input" id="s-cd" type="password" style="flex:1" placeholder="${s.cvedetails_key_set ? t("a token is saved") : "CVE Details API token"}"><button class="btn" data-key="cvedetails_key" data-in="s-cd">${t("Save")}</button></div>
        </div>
        <div class="box"><h3>${icon("lucide:info")}${t("About")}</h3>
          <dl class="kv"><dt>${t("Version")}</dt><dd>Gedik <span id="s-ver"></span></dd><dt>${t("Library")}</dt><dd>${t("{n} vulnerabilities", { n: fmtNum(st.total) })} · ${fmtNum(st.cwe)} CWE · ${fmtNum(st.capec)} CAPEC</dd>
          <dt>${t("Exploits")}</dt><dd>${fmtNum(st.edb)} Exploit-DB · ${fmtNum(st.msf)} Metasploit · ${fmtNum(st.nuclei)} nuclei · ${fmtNum(st.poc)} GitHub PoC</dd>
          <dt>${t("Packages")}</dt><dd>${t("{n} affected-package records", { n: fmtNum(st.packages) })}</dd>
          <dt>${t("Theme")}</dt><dd>${t("On Linux, follows your desktop theme (~/.config/themes/current.json) live.")}</dd></dl>
          <div class="field" style="margin-top:14px"><label>${t("New versions")}</label>
            <div style="display:flex;gap:8px"><select class="input" id="s-upd" style="flex:1;min-width:0"><option value="1" ${s.update_check ? "selected" : ""}>${t("On — asks GitHub once a day")}</option><option value="0" ${!s.update_check ? "selected" : ""}>${t("Off")}</option></select>
            <button class="btn" id="s-updnow" style="white-space:nowrap">${icon("lucide:refresh-cw")}${t("Check now")}</button></div></div>
          <p class="faint" style="font-size:12px;margin-top:10px">${t("Data:")} NIST NVD, CISA KEV, FIRST EPSS, Exploit-DB (OffSec), Rapid7 Metasploit, ProjectDiscovery nuclei-templates, nomi-sec PoC-in-GitHub, OSV.dev / GitHub Advisory Database, MITRE CWE, CAPEC & ATT&CK, CTID mappings, Vulhub, cve.org.</p>
        </div>
      </div>
    </div>`);
  T_version().then((v) => { const el = $("#s-ver", view); if (el) el.textContent = v; });
  $("#s-theme", view).onchange = (e) => setThemePref(e.target.value);
  $("#s-upd", view).onchange = async (e) => {
    await invoke("set_setting", { key: "update_check", value: e.target.value });
    showUpdate(await invoke("update_check", { force: false }).catch(() => null));
    toast(t("Changes saved"));
  };
  $("#s-updnow", view).onclick = async (e) => {
    const btn = e.currentTarget;
    btn.disabled = true;
    try {
      const u = await invoke("update_check", { force: true });
      showUpdate(u);
      if (u.newer) updateModal(u);
      else toast(t("Gedik {v} is the latest version", { v: u.current }));
    } catch (err) {
      toast(tMsg(err));
    } finally {
      btn.disabled = false;
    }
  };
  $("#s-lang", view).onchange = async (e) => {
    await invoke("set_setting", { key: "ui_lang", value: e.target.value });
    location.reload();
  };
  $("#s-auto", view).onchange = (e) => invoke("set_setting", { key: "auto_sync_hours", value: e.target.value }).then(() => toast(t("Changes saved")));
  $("#s-sync", view).onclick = () => { invoke("sync_start", { full: false }); toast(t("Sync started")); };
  $("#s-full", view).onclick = () => { invoke("sync_start", { full: true }); toast(t("Full rebuild started")); };
  $$("[data-eco]", view).forEach((b) => (b.onclick = async () => {
    b.classList.toggle("on");
    const on = $$("[data-eco].on", view).map((x) => x.dataset.eco);
    await invoke("set_setting", { key: "osv_ecosystems", value: on.length ? on.join(",") : "-" });
    toast(t("Saved — applies on the next sync"));
  }));
  $("#s-ai-save", view).onclick = async () => {
    await invoke("set_setting", { key: "ai_provider", value: $("#s-prov", view).value });
    await invoke("set_setting", { key: "ai_model", value: $("#s-model", view).value });
    const k = $("#s-key", view).value.trim();
    if (k) await invoke("set_setting", { key: "ai_key", value: k });
    store.settings = await invoke("get_settings");
    await invoke("set_setting", { key: "ai_auto", value: $("#s-aiauto", view).value });
    await invoke("set_setting", { key: "ai_auto_count", value: String($("#s-aicount", view).value || 12) });
    toast(t("AI settings saved"));
  };
  $("#s-gh-save", view).onclick = async () => {
    await invoke("set_setting", { key: "github_token", value: $("#s-gh", view).value.trim() });
    toast(t("GitHub token saved"));
  };
  for (const b of view.querySelectorAll("[data-key]")) b.onclick = async () => {
    await invoke("set_setting", { key: b.dataset.key, value: $("#" + b.dataset.in, view).value.trim() });
    toast(t("Changes saved"));
  };
}
