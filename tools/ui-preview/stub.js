window.__violations = [];
document.addEventListener("securitypolicyviolation", (e) => window.__violations.push(e.violatedDirective));
window.__TAURI__ = {
  core: { invoke: async (cmd) => (cmd in window.__STUB ? structuredClone(window.__STUB[cmd]) : (["set_setting","startup_route","desktop_theme","ai_cached"].includes(cmd) ? null : [])) },
  event: { listen: async () => () => {} },
  app: { getVersion: async () => "0.3.0" },
};
