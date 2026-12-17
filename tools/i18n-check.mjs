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
console.log(`i18n: ${used.size} strings, ${slugs.size} categories, ${primerSlugs.size} primers, all translated`);
