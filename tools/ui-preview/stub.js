// ?theme=light|dark|system picks the theme preference for this render.
const __theme = new URLSearchParams(location.search).get("theme");
if (__theme) localStorage.setItem("gedik-theme", __theme);
window.__violations = [];
document.addEventListener("securitypolicyviolation", (e) => window.__violations.push(e.violatedDirective));
window.__TAURI__ = {
  core: { invoke: async (cmd) => (cmd in window.__STUB ? structuredClone(window.__STUB[cmd]) : (["set_setting","startup_route","desktop_theme","ai_cached"].includes(cmd) ? null : [])) },
  event: { listen: async () => () => {} },
  app: { getVersion: async () => "0.3.0" },
};
