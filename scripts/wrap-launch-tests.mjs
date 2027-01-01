// Load test-only launch setters before test modules and their dependencies are linked.
// dist/test is excluded from the published package.
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const dir = fileURLToPath(new URL("../dist/test/", import.meta.url));
const marker = "// test-only launch identity wrapper";
const uses_preload = /from ["']\.\/(?:stub_launch_identity_gate|enable_writable_browser_for_tests)\.js["']|import ["']\.\/(?:stub_launch_identity_gate|enable_writable_browser_for_tests)\.js["']/;

const files = fs.readdirSync(dir).filter((name) => name.endsWith(".test.js"));
let changed = true;
const selected = new Set(files.filter((name) => uses_preload.test(fs.readFileSync(path.join(dir, name), "utf8"))));

// Include tests that import another test which uses one of these preloads.
while (changed) {
  changed = false;
  for (const name of files) {
    if (selected.has(name)) continue;
    const source = fs.readFileSync(path.join(dir, name), "utf8");
    for (const other of selected) {
      if (source.includes('"./' + other + '"') || source.includes("'./" + other + "'")) {
        selected.add(name);
        changed = true;
        break;
      }
    }
  }
}

for (const name of selected) {
  const file = path.join(dir, name);
  const source = fs.readFileSync(file, "utf8");
  if (source.startsWith(marker)) continue;
  const body = name.replace(/\.test\.js$/, ".test-body.js");
  fs.renameSync(file, path.join(dir, body));
  fs.writeFileSync(file, [
    marker,
    'import { register } from "node:module";',
    'register("./launch_identity_loader.js", import.meta.url);',
    "await import(" + JSON.stringify("./" + body) + ");",
    "",
  ].join(String.fromCharCode(10)));
}
