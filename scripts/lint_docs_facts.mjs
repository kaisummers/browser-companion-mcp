#!/usr/bin/env node
// Fail if docs outside generated regions hard-code a package version or a tool count (AG-CR-259).
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const START = /<!-- bcm:generated:[a-z0-9_-]+ -->/g;
const END = "<!-- /bcm:generated -->";

const allow_files = new Set([
  "CHANGELOG.md",
]);
const allow_prefixes = ["docs/release/", "docs/design/"];

function allowed(rel) {
  if (allow_files.has(rel)) return true;
  // Historical release notes and design notes keep their versions.
  if (rel.startsWith("docs/design/")) return true;
  if (rel.startsWith("docs/release/") && !/upgrade\.(md|html)$/.test(rel)) return true;
  return false;
}

function strip_generated(text) {
  let out = "";
  let i = 0;
  START.lastIndex = 0;
  let m;
  while ((m = START.exec(text))) {
    const end = text.indexOf(END, m.index);
    if (end < 0) throw new Error("unclosed generated region");
    out += text.slice(i, m.index);
    i = end + END.length;
    START.lastIndex = i;
  }
  return out + text.slice(i);
}

function walk(dir, acc = []) {
  if (!fs.existsSync(dir)) return acc;
  for (const name of fs.readdirSync(dir)) {
    const p = path.join(dir, name);
    if (fs.statSync(p).isDirectory()) walk(p, acc);
    else if (/\.(md|html)$/.test(name)) acc.push(p);
  }
  return acc;
}

const version_re = /(?<![\d.])v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?!\.?\d)/g;
const tools_re = /\b\d+\s+(?:[A-Za-z][A-Za-z-]*\s+){0,3}[Tt]ools\b/g;
const ip_re = /^\d{1,3}(?:\.\d{1,3}){3}$/;

const files = [path.join(root, "README.md"), ...walk(path.join(root, "docs"))];
const problems = [];
for (const file of files) {
  const rel = path.relative(root, file).split(path.sep).join("/");
  if (allowed(rel)) continue;
  const text = strip_generated(fs.readFileSync(file, "utf8"));
  const lines = text.split(/\n/);
  lines.forEach((line, idx) => {
    for (const m of line.matchAll(version_re)) {
      const token = m[0].replace(/^v/, "");
      if (ip_re.test(token)) continue;
      // Protocol example versions in the locked family target spec are not the package version.
      if (/min_client_version|bcm-cli\//.test(line)) continue;
      problems.push(rel + ":" + (idx + 1) + ": hard-coded version " + m[0]);
    }
    for (const m of line.matchAll(tools_re)) {
      problems.push(rel + ":" + (idx + 1) + ": hard-coded tool count " + m[0]);
    }
  });
}
if (problems.length) {
  console.error("docs facts lint failed:\n" + problems.join("\n"));
  process.exit(1);
}
console.log("docs facts lint passed");
