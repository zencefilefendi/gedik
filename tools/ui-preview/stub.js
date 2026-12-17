// ?theme=light|dark|system picks the theme preference for this render.
const __theme = new URLSearchParams(location.search).get("theme");
if (__theme) localStorage.setItem("gedik-theme", __theme);
window.__violations = [];
document.addEventListener("securitypolicyviolation", (e) => window.__violations.push(e.violatedDirective));
// ?update=1 pretends a newer release exists (top-bar chip, update dialog).
const __update = new URLSearchParams(location.search).get("update")
  ? { current: "0.11.0", latest: "0.12.0", url: "https://github.com/zencefilefendi/gedik/releases/tag/v0.12.0", newer: true, brew: true, enabled: true, checked_at: 0 }
  : { current: "0.11.0", latest: "0.11.0", url: "", newer: false, brew: false, enabled: true, checked_at: 0 };
if (new URLSearchParams(location.search).get("update") === "open")
  setTimeout(() => document.querySelector("#top-update")?.click(), 2500);
window.__TAURI__ = {
  core: { invoke: async (cmd) => cmd === "update_check" ? structuredClone(__update) : (cmd in window.__STUB ? structuredClone(window.__STUB[cmd]) : (["set_setting","startup_route","desktop_theme","ai_cached"].includes(cmd) ? null : [])) },
  event: { listen: async () => () => {} },
  app: { getVersion: async () => "0.3.0" },
};
