import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { loadConfig } from "../src/config.js";
import { build_server_instructions } from "../src/server_instructions.js";

const root = process.cwd();

test("release manifest matches its schema and the tools the server lists", async () => {
  const ajv_mod = await import("ajv/dist/2020.js") as unknown as { default: new (opts: object) => { compile: (schema: object) => ((data: unknown) => boolean) & { errors: unknown } } };
  const Ajv2020 = ajv_mod.default;
  const schema = JSON.parse(fs.readFileSync(path.join(root, "schemas", "release-manifest.schema.json"), "utf8"));
  const manifest = JSON.parse(fs.readFileSync(path.join(root, "dist", "release-manifest.json"), "utf8"));
  const ajv = new Ajv2020({ strict: true, allErrors: true });
  const validate = ajv.compile(schema);
  assert.equal(validate(manifest), true, JSON.stringify(validate.errors));
  assert.equal(manifest.tools.count, manifest.tools.names.length);
  assert.equal(manifest.flags.http_bearer_required_on_loopback, true);
  const pkg = JSON.parse(fs.readFileSync(path.join(root, "package.json"), "utf8"));
  assert.equal(manifest.version, pkg.version);
  assert.equal(manifest.npm_dist_tag, "beta");
});

test("docs facts lint passes, and fails when a version is hard-coded outside a generated region", () => {
  const ok = spawnSync(process.execPath, ["scripts/lint_docs_facts.mjs"], { cwd: root, encoding: "utf8" });
  assert.equal(ok.status, 0, ok.stderr);
  const readme = path.join(root, "README.md");
  const before = fs.readFileSync(readme, "utf8");
  try {
    fs.writeFileSync(readme, before + "\nHard-coded version 9.9.9 and 12 MCP tools.\n");
    const bad = spawnSync(process.execPath, ["scripts/lint_docs_facts.mjs"], { cwd: root, encoding: "utf8" });
    assert.notEqual(bad.status, 0);
    assert.match(bad.stderr, /9\.9\.9/);
    assert.match(bad.stderr, /12 MCP tools/);
  } finally {
    fs.writeFileSync(readme, before);
  }
});

test("rendered docs stay in sync with the release manifest", () => {
  const before = fs.readFileSync(path.join(root, "README.md"), "utf8");
  const run = spawnSync(process.execPath, ["scripts/render_docs.mjs"], { cwd: root, encoding: "utf8" });
  assert.equal(run.status, 0, run.stderr);
  const after = fs.readFileSync(path.join(root, "README.md"), "utf8");
  assert.equal(after, before);
  const manifest = JSON.parse(fs.readFileSync(path.join(root, "dist", "release-manifest.json"), "utf8"));
  assert.ok(after.includes("npx -y " + manifest.npm_install_spec));
  assert.match(after, /--browser", "firefox"/);
});

test("server.json is generated from the manifest and uses the rippleweave registry name", () => {
  const manifest = JSON.parse(fs.readFileSync(path.join(root, "dist", "release-manifest.json"), "utf8"));
  const server = JSON.parse(fs.readFileSync(path.join(root, "server.json"), "utf8"));
  const pkg = JSON.parse(fs.readFileSync(path.join(root, "package.json"), "utf8"));
  assert.equal(pkg.mcpName, "com.rippleweave/browser-companion-mcp");
  assert.equal(server.name, pkg.mcpName);
  assert.equal(server.version, manifest.version);
  assert.equal(server.packages[0].version, manifest.version);
});

function initialize_instructions(extra_args: string[] = []): Promise<string> {
  return new Promise((resolve, reject) => {
    const home = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-instr-"));
    const child = spawn(process.execPath, [path.join(root, "dist", "src", "index.js"), ...extra_args], {
      cwd: root,
      env: { ...process.env, HOME: home, BROWSER_COMPANION_PROFILE_DIR: path.join(home, "profile") },
      stdio: ["pipe", "pipe", "pipe"],
    });
    let buf = "";
    const timer = setTimeout(() => { child.kill(); reject(new Error("initialize timed out")); }, 15000);
    child.stdout.on("data", (chunk) => {
      buf += chunk.toString("utf8");
      for (const line of buf.split("\n")) {
        if (!line.trim()) continue;
        let msg: { id?: number; result?: { instructions?: string } };
        try { msg = JSON.parse(line); } catch { continue; }
        if (msg.id === 1) {
          clearTimeout(timer);
          child.kill();
          fs.rmSync(home, { recursive: true, force: true });
          resolve(msg.result?.instructions ?? "");
        }
      }
    });
    child.on("error", reject);
    child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "test", version: "0" } } }) + "\n");
  });
}

test("initialize returns short instructions naming enabled browsers and how to enable others", async () => {
  const text = await initialize_instructions();
  const lines = text.split("\n");
  assert.ok(lines.length >= 2 && lines.length <= 4, text);
  assert.match(text, /primary browser only/);
  assert.match(text, /--allowed-browsers/);
  assert.match(text, /Firefox/);
  assert.match(text, /Safari is not supported/);
  assert.doesNotMatch(text, /\/home\/|\/tmp\/|token|secret/i);

  const all = await initialize_instructions(["--allowed-browsers", "all"]);
  assert.match(all, /all installed supported browsers/);

  const firefox = build_server_instructions(loadConfig({}, { BCM_ALLOWED_BROWSERS: "firefox" }));
  assert.match(firefox, /Enabled browsers: firefox/);
});

test("docs lint catches a version at the end of a sentence and wordy tool counts", () => {
  const readme = path.join(root, "README.md");
  const before = fs.readFileSync(readme, "utf8");
  const cases = [
    "Now on 0.6.0.",
    "Ships 39 browser tools.",
    "Ships 39 MCP browser tools.",
  ];
  try {
    for (const line of cases) {
      fs.writeFileSync(readme, before + "\n" + line + "\n");
      const bad = spawnSync(process.execPath, ["scripts/lint_docs_facts.mjs"], { cwd: root, encoding: "utf8" });
      assert.notEqual(bad.status, 0, line);
    }
    fs.writeFileSync(readme, before + "\nSee 127.0.0.1 and the generated facts.\n");
    const ok = spawnSync(process.execPath, ["scripts/lint_docs_facts.mjs"], { cwd: root, encoding: "utf8" });
    assert.equal(ok.status, 0, ok.stderr);
  } finally {
    fs.writeFileSync(readme, before);
  }
});

test("manifest build exits non-zero when the server cannot be listed", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-manifest-missing-"));
  try {
    const output = path.join(dir, "release-manifest.json");
    const run = spawnSync(process.execPath, [
      "scripts/build_release_manifest.mjs",
      "--server-entry=" + path.join(dir, "missing.js"),
      "--output=" + output,
    ], { cwd: root, encoding: "utf8", timeout: 25000, env: local_manifest_env() });
    assert.ok(run.status !== null && run.status !== 0, String(run.error ?? run.stderr));
    assert.match(run.stderr, /exited before tools\/list/);
    assert.equal(fs.existsSync(output), false);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("manifest build exits non-zero and writes nothing when the manifest fails schema validation", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-manifest-invalid-"));
  try {
    const stub = path.join(dir, "stub.mjs");
    fs.writeFileSync(stub, `import readline from "node:readline";
readline.createInterface({ input: process.stdin }).on("line", (line) => {
  const msg = JSON.parse(line);
  if (msg.id === 2) console.log(JSON.stringify({ jsonrpc: "2.0", id: 2, result: { tools: [] } }));
});`);
    const output = path.join(dir, "release-manifest.json");
    const run = spawnSync(process.execPath, [
      "scripts/build_release_manifest.mjs",
      "--server-entry=" + stub,
      "--output=" + output,
    ], { cwd: root, encoding: "utf8", timeout: 25000, env: local_manifest_env() });
    assert.ok(run.status !== null && run.status !== 0, String(run.error ?? run.stderr));
    assert.match(run.stderr, /release manifest failed schema validation/);
    assert.equal(fs.existsSync(output), false);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("manifest records generated_at and commit, and support cells carry provenance", () => {
  const manifest = JSON.parse(fs.readFileSync(path.join(root, "dist", "release-manifest.json"), "utf8"));
  assert.match(manifest.generated_at, /^\d{4}-\d{2}-\d{2}T.*Z$/);
  assert.match(manifest.commit, /^([0-9a-f]{7,40}|unknown)$/);
  assert.equal(manifest.browsers.firefox.os_default_ignored, true);
  for (const row of manifest.support_table) {
    for (const os_name of ["linux", "macos", "windows"]) {
      assert.equal(typeof row[os_name].status, "string");
      assert.ok(["build", "human_tested", "not_tested"].includes(row[os_name].source));
    }
  }
  const vivaldi = manifest.support_table.find((r: { browser: string }) => r.browser === "Vivaldi");
  assert.equal(vivaldi.linux.source, "not_tested");
  assert.equal(vivaldi.macos.source, "build");
});

function local_manifest_env(): NodeJS.ProcessEnv {
  const env = { ...process.env };
  delete env.CI;
  return env;
}

test("manifest build refuses server-entry and output overrides in CI", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-manifest-ci-"));
  try {
    const output = path.join(dir, "release-manifest.json");
    fs.writeFileSync(output, "unchanged");
    const cases = [
      ["--server-entry=" + path.join(dir, "missing.js")],
      ["--output=" + output],
      ["--server-entry=" + path.join(dir, "missing.js"), "--output=" + output],
      ["--server-entry", path.join(dir, "missing.js")],
      ["--output", output],
    ];
    for (const args of cases) {
      const run = spawnSync(process.execPath, ["scripts/build_release_manifest.mjs", ...args], {
        cwd: root, encoding: "utf8", timeout: 25000, env: { ...process.env, CI: "true" },
      });
      assert.equal(run.status, 1, String(run.error ?? run.stderr));
      assert.match(run.stderr, /--(?:server-entry|output) is not allowed when CI is set/);
      assert.doesNotMatch(run.stderr, /exited before tools\/list/);
      assert.equal(fs.readFileSync(output, "utf8"), "unchanged");
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("release manifest includes restricted tools and records which are hidden by default", () => {
  const manifest = JSON.parse(fs.readFileSync(path.join(root, "dist", "release-manifest.json"), "utf8"));
  const groups = loadConfig({}, {});
  assert.equal(manifest.tool_groups.available, true);
  assert.deepEqual(manifest.tool_groups.hidden_by_default.filter((name: string) => !manifest.tools.names.includes(name)), []);
  for (const name of ["add_network_mock", "list_network_mocks", "clear_network_mocks", "request_user_browser_session", "user_browser_tab_action"]) {
    assert.ok(manifest.tools.names.includes(name), name);
    assert.ok(manifest.tool_groups.hidden_by_default.includes(name), name);
  }
  assert.ok(!manifest.tool_groups.hidden_by_default.includes("end_user_browser_session"));
  assert.equal(manifest.tool_groups.standard.count + manifest.tool_groups.hidden_by_default.length, manifest.tools.count);
  assert.deepEqual([...groups.tool_groups!.groups], ["core", "forms", "debug", "display"]);
});
