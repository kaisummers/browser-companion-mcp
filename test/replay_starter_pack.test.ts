import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, test } from "node:test";
import { fileURLToPath } from "node:url";
import { list_run_scripts, load_run_script, validate_run_script } from "../src/run_script.js";

// Compiled tests run from dist/test; the examples stay in the repository root.
const examples_dir = fileURLToPath(new URL("../../examples/replay-scripts/", import.meta.url));
const temp_dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-starter-pack-"));
const scripts_dir = path.join(temp_dir, "scripts");
fs.mkdirSync(scripts_dir, { mode: 0o700 });

after(() => fs.rmSync(temp_dir, { recursive: true, force: true }));

const files = fs.readdirSync(examples_dir).filter((name) => name.endsWith(".json")).sort();

test("starter pack contains three to five example scripts", () => {
  assert.ok(files.length >= 3 && files.length <= 5, "expected 3 to 5 example scripts, found " + files.length);
});

for (const file of files) {
  test("starter script " + file + " loads through the script loader", () => {
    const source = fs.readFileSync(path.join(examples_dir, file), "utf8");
    const raw = JSON.parse(source);
    fs.copyFileSync(path.join(examples_dir, file), path.join(scripts_dir, file));

    const loaded = load_run_script(file, scripts_dir).script;
    assert.deepEqual(loaded, validate_run_script(raw));
    assert.deepEqual(loaded, raw);

    for (const step of loaded.steps) {
      if (step.action === "navigate_tab") {
        const origin = new URL(step.url).origin;
        assert.ok(origin === "https://example.com" || origin === "http://127.0.0.1:8765", "unexpected origin: " + origin);
      }
      if (step.action === "type_text") assert.notEqual(step.submit, true);
      if ("person_enters" in step) assert.fail("starter scripts must not contain sensitive fields");
    }
  });
}

test("starter scripts can be listed", () => {
  for (const file of files) fs.copyFileSync(path.join(examples_dir, file), path.join(scripts_dir, file));
  assert.deepEqual(list_run_scripts(scripts_dir).map((s) => s.name).sort(), files);
});
