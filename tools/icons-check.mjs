// Every "lucide:<name>" / "si:<slug>" the app references must be in the sprite
// (src/vendor/icons.svg), or it renders as an empty box. Regenerate the sprite
// with tools/gen-icons.py after adding an icon.
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";

const root = new URL("..", import.meta.url).pathname;
const files = (d) => readdirSync(d).flatMap((f) => (statSync(join(d, f)).isDirectory() ? files(join(d, f)) : [join(d, f)]));
const sprite = readFileSync(join(root, "src/vendor/icons.svg"), "utf8");
const have = new Set([...sprite.matchAll(/<symbol id="([^"]+)"/g)].map((m) => m[1]));
const sources = [
  ...files(join(root, "src/js")).filter((f) => f.endsWith(".js")),
  join(root, "src-tauri/src/taxonomy.rs"),
  join(root, "src-tauri/src/playbook.rs"),
];
const missing = new Set();
for (const f of sources) {
  for (const m of readFileSync(f, "utf8").matchAll(/["'](lucide|si):([a-z0-9](?:[a-z0-9.-]*[a-z0-9])?)["']/g)) {
    if (!have.has(`${m[1]}-${m[2]}`)) missing.add(`${m[1]}:${m[2]}  (${f.slice(root.length)})`);
  }
}
if (missing.size) {
  console.error(`icons missing from src/vendor/icons.svg (${missing.size}):`);
  for (const x of missing) console.error("  " + x);
  process.exit(1);
}
console.log(`icons: all ${have.size} referenced icons present`);
