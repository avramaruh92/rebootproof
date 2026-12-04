// Fills in (or checks) the expected output of the shared scrub cases with
// pasteproof's own engine, so the Go port in internal/scrub and pasteproof
// cannot drift apart without a test failing.
//
//   node scripts/scrub-cases.mjs <path to pasteproof/dist/index.js> [--check]
//
// Each case: {"name", "inputs": [...], "deny"?, "keep"?, "wants": [...]}.
// All inputs of one case go through one Scrubber, so placeholders carry over.
import { readFileSync, writeFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { resolve } from "node:path";

const [lib, flag] = process.argv.slice(2);
if (!lib) {
  console.error("usage: node scripts/scrub-cases.mjs <pasteproof/dist/index.js> [--check]");
  process.exit(2);
}
const { Scrubber } = await import(pathToFileURL(resolve(lib)).href);
const file = new URL("../internal/scrub/testdata/cases.json", import.meta.url);
const cases = JSON.parse(readFileSync(file, "utf8"));

let diff = 0;
for (const c of cases) {
  const s = new Scrubber({ deny: c.deny ?? [], keep: c.keep ?? [] });
  const wants = c.inputs.map((t) => s.scrub(t).text);
  if (JSON.stringify(wants) !== JSON.stringify(c.wants ?? [])) {
    diff++;
    if (flag === "--check") console.error(`case "${c.name}" differs`);
  }
  c.wants = wants;
}
if (flag === "--check") {
  process.exit(diff === 0 ? 0 : 1);
}
writeFileSync(file, JSON.stringify(cases, null, 2) + "\n");
console.log(`${cases.length} cases written, ${diff} changed`);
