// Checks src/i18n/tr.json against the strings the code asks to translate:
// every t("…") / N_("…") literal in src/js, plus the static home-shelf titles in
// src-tauri/src/lib.rs. Fails on missing keys, unused keys, and translations
// whose {placeholders} differ from the English.
//   node tools/i18n-check.mjs            check (used by scripts/check.sh)
//   node tools/i18n-check.mjs --missing  print missing keys as JSON to fill in
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";

const root = new URL("..", import.meta.url).pathname;
const files = (d) => readdirSync(d).flatMap((f) => (statSync(join(d, f)).isDirectory() ? files(join(d, f)) : [join(d, f)]));
const used = new Map();
const add = (k, where) => used.set(k, used.get(k) || where);

for (const f of files(join(root, "src/js")).filter((f) => f.endsWith(".js"))) {
  const s = readFileSync(f, "utf8");
  for (const m of s.matchAll(/\b(?:t|N_)\(\s*"((?:[^"\\]|\\.)*)"/g)) add(JSON.parse(`"${m[1]}"`), f.slice(root.length));
}
const lib = readFileSync(join(root, "src-tauri/src/lib.rs"), "utf8");
for (const m of lib.matchAll(/shelf\(\s*conn,\s*"[a-z]+",\s*"([^"]+)",\s*"([^"]+)"/g)) { add(m[1], "lib.rs"); add(m[2], "lib.rs"); }

const cat = JSON.parse(readFileSync(join(root, "src/i18n/tr.json"), "utf8"));

// Category names/taglines: one entry per taxonomy slug, nothing extra.
const tax = readFileSync(join(root, "src-tauri/src/taxonomy.rs"), "utf8");
const slugs = new Set([...tax.matchAll(/cat!\(\s*"([^"]+)"/g)].map((m) => m[1]));
const cats = JSON.parse(readFileSync(join(root, "src/i18n/tr.categories.json"), "utf8"));
const catProblems = [
  ...[...slugs].filter((s) => !cats[s]?.name || !cats[s]?.tagline || !cats[s]?.description).map((s) => `missing category name/tagline/description: ${s}`),
  ...Object.keys(cats).filter((s) => !slugs.has(s)).map((s) => `unknown category ${s}`),
];
const missing = [...used.keys()].filter((k) => !(k in cat));
if (process.argv.includes("--missing")) {
  console.log(JSON.stringify(Object.fromEntries(missing.map((k) => [k, ""])), null, 1));
  process.exit(0);
}
const unused = Object.keys(cat).filter((k) => !used.has(k));
const ph = (s) => [...s.matchAll(/\{(\w+)\}/g)].map((m) => m[1]).sort().join(",");
const badPh = Object.entries(cat).filter(([k, v]) => used.has(k) && ph(k) !== ph(v));
const empty = Object.entries(cat).filter(([, v]) => !v.trim()).map(([k]) => k);

let bad = false;
const report = (title, list) => { if (list.length) { bad = true; console.error(`${title} (${list.length}):`); for (const x of list) console.error("  " + x); } };
report("missing from src/i18n/tr.json", missing.map((k) => `${JSON.stringify(k)}  (${used.get(k)})`));
report("unused in src/i18n/tr.json", unused.map((k) => JSON.stringify(k)));
report("placeholder mismatch", badPh.map(([k, v]) => `${JSON.stringify(k)} -> ${JSON.stringify(v)}`));
report("empty translation", empty.map((k) => JSON.stringify(k)));
report("src/i18n/tr.categories.json", catProblems);

// Bug-class primers: every class_primer slug, all four prose fields.
const pb = readFileSync(join(root, "src-tauri/src/playbook.rs"), "utf8");
const primerSlugs = new Set([...pb.matchAll(/primer!\(\s*"([^"]+)"/g)].map((m) => m[1]));
const primers = JSON.parse(readFileSync(join(root, "src/i18n/tr.primers.json"), "utf8"));
const fields = ["root_cause", "exploitation", "detection", "ctf_tips"];
report("src/i18n/tr.primers.json", [
  ...[...primerSlugs].filter((s) => fields.some((f) => !primers[s]?.[f]?.trim())).map((s) => `missing or incomplete primer: ${s}`),
  ...Object.keys(primers).filter((s) => !primerSlugs.has(s)).map((s) => `unknown primer: ${s}`),
]);
if (bad) process.exit(1);
// Remediation steps and tool hints (playbook.rs, before the primers): every
// step title/detail, tool "why", and upgrade description; keys must still
// exist in the source (a "{}" stands for a formatted value).
const pbSrc = pb.slice(0, pb.indexOf("pub fn class_primer"));
const lit = String.raw`"((?:[^"\\]|\\.)*)"`;
const unq = (s) => JSON.parse(`"${s}"`);
const pbNeeded = new Set();
for (const m of pbSrc.matchAll(new RegExp(String.raw`step\(\s*` + lit + String.raw`,\s*` + lit, "g"))) { pbNeeded.add(unq(m[1])); pbNeeded.add(unq(m[2])); }
for (const m of pbSrc.matchAll(new RegExp(String.raw`\bth\(\s*` + [lit, lit, lit, lit, lit].join(String.raw`,\s*`), "g"))) pbNeeded.add(unq(m[5]));
for (const m of pbSrc.matchAll(new RegExp(String.raw`why:\s*` + lit, "g"))) pbNeeded.add(unq(m[1]));
for (const m of pbSrc.matchAll(new RegExp(lit + String.raw`\.to_string\(\),`, "g"))) if (/^[A-Z][a-z]+ .* /.test(unq(m[1]))) pbNeeded.add(unq(m[1]));
for (const m of pbSrc.matchAll(new RegExp(String.raw`format!\(\s*` + lit, "g"))) if (/^(Upgrade|Raise|Pin) /.test(unq(m[1]))) pbNeeded.add(unq(m[1]));
const pbCat = JSON.parse(readFileSync(join(root, "src/i18n/tr.playbook.json"), "utf8"));
report("src/i18n/tr.playbook.json", [
  ...[...pbNeeded].filter((s) => !pbCat[s]?.trim()).map((s) => `missing: ${JSON.stringify(s)}`),
  // Phrases that playbook.rs passes into a "{}" slot count as values too.
  ...Object.keys(pbCat).filter((k) => !k.replace(/a fixed release|the patched release/g, (p) => (pbSrc.includes(`"${p}"`) ? "{}" : p))
    .split("{}").every((part) => pbSrc.includes(part.replace(/"/g, '\\"')))).map((k) => `not in playbook.rs: ${JSON.stringify(k)}`),
  ...Object.entries(pbCat).filter(([k, v]) => (k.match(/\{\}/g) || []).length !== new Set(v.match(/\{\d\}/g) || []).size).map(([k]) => `placeholder count: ${JSON.stringify(k)}`),
]);

// Learn guides: every platform and tool, lists aligned by position (commands
// stay in data/learn.json), inline `code` unchanged, vocabulary complete.
const learn = JSON.parse(readFileSync(join(root, "src/data/learn.json"), "utf8"));
const tl = JSON.parse(readFileSync(join(root, "src/i18n/tr.learn.json"), "utf8"));
const codeSpans = (s) => JSON.stringify([...(s || "").matchAll(/`[^`]+`/g)].map((m) => m[0]).sort());
const lp = [];
const filled = (s) => typeof s === "string" && s.trim() !== "";
for (const p of learn.platforms) {
  const o = tl.platforms?.[p.id];
  if (!o) { lp.push(`missing platform ${p.id}`); continue; }
  if (!filled(o.summary) || !filled(o.pricing)) lp.push(`platform ${p.id}: summary/pricing`);
  for (const f of ["getting_started", "workflow", "tips"]) if ((o[f] || []).length !== (p[f] || []).length) lp.push(`platform ${p.id}: ${f} length`);
  (o.getting_started || []).forEach((g, i) => { if (!filled(g.title) || !filled(g.detail)) lp.push(`platform ${p.id}: getting_started[${i}]`); });
  if (!(p.kind in (tl.kinds || {})) || !(p.level in (tl.levels || {}))) lp.push(`platform ${p.id}: kind/level label`);
}
for (const tool of learn.tools) {
  const o = tl.tools?.[tool.id];
  if (!o) { lp.push(`missing tool ${tool.id}`); continue; }
  if (!filled(o.summary)) lp.push(`tool ${tool.id}: summary`);
  if ((o.basics || []).length !== (tool.basics || []).length) lp.push(`tool ${tool.id}: basics length`);
  (tool.basics || []).forEach((b, i) => {
    if (!filled(o.basics?.[i]?.title)) lp.push(`tool ${tool.id}: basics[${i}].title`);
    if (!!b.note !== filled(o.basics?.[i]?.note)) lp.push(`tool ${tool.id}: basics[${i}].note`);
  });
  for (const f of ["install", "interfacing"]) if (codeSpans(o[f]) !== codeSpans(tool[f])) lp.push(`tool ${tool.id}: ${f} code spans differ`);
  if (!(tool.category in (tl.tool_categories || {}))) lp.push(`tool ${tool.id}: category label`);
}
for (const k of Object.keys(tl.platforms || {})) if (!learn.platforms.some((p) => p.id === k)) lp.push(`unknown platform ${k}`);
for (const k of Object.keys(tl.tools || {})) if (!learn.tools.some((x) => x.id === k)) lp.push(`unknown tool ${k}`);
report("src/i18n/tr.learn.json", lp);
if (bad) process.exit(1);
console.log(`i18n: ${used.size} strings, ${slugs.size} categories, ${primerSlugs.size} primers, ${pbNeeded.size} remediation/tool texts, ${learn.platforms.length} platforms, ${learn.tools.length} tools, all translated`);
