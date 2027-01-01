import test from "node:test";
import assert from "node:assert/strict";
import cp from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const repo = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
const unsupported = /Writable browsers are not supported in beta\.1\..*Use a system-installed browser, or --browser with a system-owned binary\./s;

test("the released package refuses both the writable-browser flag and environment variable", { timeout: 60_000 }, (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-beta1-release-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const env = { ...process.env };
  delete env.NODE_OPTIONS;
  delete env.BROWSER_COMPANION_ALLOW_WRITABLE_BROWSER;

  // npm is a command script; invoke the installed npm CLI with Node so this also works on Windows.
  const npm_cli = [
    process.env.npm_execpath,
    path.resolve(path.dirname(process.execPath), "..", "lib", "node_modules", "npm", "bin", "npm-cli.js"),
  ].find((candidate) => candidate && path.basename(candidate) === "npm-cli.js" && fs.existsSync(candidate));
  const pack_args = ["pack", "--ignore-scripts", "--offline", "--json", "--pack-destination", dir];
  const packed = npm_cli
    ? cp.spawnSync(process.execPath, [npm_cli, ...pack_args], { cwd: repo, env, encoding: "utf8" })
    : cp.spawnSync("npm", pack_args, { cwd: repo, env, encoding: "utf8", shell: process.platform === "win32" });
  assert.equal(packed.status, 0, packed.stderr || String(packed.error ?? ""));
  const manifest = JSON.parse(packed.stdout) as { filename: string; files: { path: string }[] }[];
  assert.equal(manifest[0]!.files.some((file) => file.path.startsWith("dist/test/")), false);
  const unpack = cp.spawnSync("tar", ["-xzf", path.join(dir, manifest[0]!.filename), "-C", dir], { encoding: "utf8" });
  assert.equal(unpack.status, 0, unpack.stderr);
  const released = path.join(dir, "package");
  fs.symlinkSync(path.join(repo, "node_modules"), path.join(released, "node_modules"), process.platform === "win32" ? "junction" : "dir");

  const run = (entry: string, args: string[], extra: NodeJS.ProcessEnv = {}) =>
    cp.spawnSync(process.execPath, [path.join(released, entry), ...args], {
      cwd: dir,
      env: { ...env, ...extra },
      encoding: "utf8",
      timeout: 10_000,
    });

  for (const entry of ["bin/browser-companion-mcp", "bin/browser-companion-launch"]) {
    const help = run(entry, ["--help"]);
    assert.equal(help.status, 0, help.stderr);
    assert.match(help.stdout.replace(/\s+/g, " "), /Writable browsers are not supported in beta\.1\./);
    assert.match(help.stdout.replace(/\s+/g, " "), /Use a system-installed browser, or --browser with a system-owned binary\./);

    const cases: { args: string[]; extra?: NodeJS.ProcessEnv }[] = [
      { args: ["--allow-writable-browser", "--help"] },
      { args: ["--allow-writable-browser=true", "--help"] },
      { args: ["--help"], extra: { BROWSER_COMPANION_ALLOW_WRITABLE_BROWSER: "1" } },
      { args: ["--help"], extra: { BROWSER_COMPANION_ALLOW_WRITABLE_BROWSER: "0" } },
    ];
    if (entry.endsWith("browser-companion-mcp")) {
      cases.push({ args: ["install-gnome-helper", "--allow-writable-browser"] });
    }
    for (const item of cases) {
      const result = run(entry, item.args, item.extra);
      assert.equal(result.status, 1, entry + " " + item.args.join(" ") + ": " + result.stdout + result.stderr);
      assert.match(result.stderr, unsupported);
    }
  }

  if (process.platform === "linux") {
    const writable = path.join(dir, "chrome");
    fs.copyFileSync("/bin/true", writable);
    fs.chmodSync(writable, 0o755);
    const module_url = pathToFileURL(path.join(released, "dist/src/browser_launch_identity.js")).href;
    const code = [
      "const m = await import(process.argv[1]);",
      "try { m.capture_browser_launch_identity(process.argv[2]); process.exitCode = 3; }",
      "catch (e) { process.stderr.write(e.message); process.exitCode = 1; }",
    ].join("\n");
    for (const extra of [{}, { BROWSER_COMPANION_ALLOW_WRITABLE_BROWSER: "1" }]) {
      const result = cp.spawnSync(process.execPath, ["--input-type=module", "-e", code, module_url, writable], {
        cwd: dir, env: { ...env, ...extra }, encoding: "utf8", timeout: 10_000,
      });
      assert.equal(result.status, 1, result.stdout + result.stderr);
      assert.match(result.stderr, /Writable browsers are not supported in beta\.1\./);
    }
  }
});
