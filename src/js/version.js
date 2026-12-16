// Version ordering, the same rules as src-tauri/src/versions.rs (Ver): numeric
// runs compare as numbers, other runs as lowercase text; a trailing text run
// (1.0-rc1) sorts before the release (1.0), extra numbers after it (1.0.1).

function parse(s) {
  const out = [];
  for (const m of String(s ?? "").trim().replace(/^[vV]/, "").matchAll(/(\d+)|([^\d.\-_+:]+)/g)) {
    out.push(m[1] !== undefined ? { n: BigInt(m[1]) } : { s: m[2].toLowerCase() });
  }
  return out;
}

export const Ver = {
  cmp(a, b) {
    const x = parse(a), y = parse(b);
    for (let i = 0; i < Math.max(x.length, y.length); i++) {
      const p = x[i], q = y[i];
      if (!p && !q) return 0;
      if (!p) return "s" in q ? 1 : -1;
      if (!q) return "s" in p ? -1 : 1;
      if ("n" in p && "n" in q) { if (p.n !== q.n) return p.n < q.n ? -1 : 1; continue; }
      if ("s" in p && "s" in q) { if (p.s !== q.s) return p.s < q.s ? -1 : 1; continue; }
      return "n" in p ? 1 : -1;
    }
    return 0;
  },
};
