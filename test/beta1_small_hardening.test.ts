import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import vm from "node:vm";
import { spawnSync } from "node:child_process";
import { fileURLToPath, pathToFileURL } from "node:url";
import { detectSensitiveUrl } from "../src/privacy.js";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");

test("standalone launcher refuses a different browser and reuses the same one", (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-hardening-launch-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const binary = (relative: string): string => {
    const file = path.join(dir, relative);
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, "", { mode: 0o755 });
    return file;
  };
  const chrome = binary("one/chrome");
  const firefox = binary("one/firefox");
  const custom = binary("one/my-browser");
  const other_custom = binary("two/my-browser");
  const log = path.join(dir, "calls");
  const esm_preload = path.join(dir, "preload.mjs");
  fs.writeFileSync(esm_preload, [
    "import fs from 'node:fs';",
    "import { BrowserManager } from " + JSON.stringify(pathToFileURL(path.join(root, "dist", "src", "browser.js")).href) + ";",
    "const running = { pid: 12345, port: 34971, browserBin: process.env.BCM_TEST_RUNNING, protocol: 'cdp', profileDir: " + JSON.stringify(dir) + " };",
    "const record = (s) => fs.appendFileSync(" + JSON.stringify(log) + ", s + String.fromCharCode(10));",
    "BrowserManager.prototype.findRunning = async () => running;",
    "BrowserManager.prototype.readMarker = () => running;",
    "BrowserManager.prototype.launch = async () => { record('launch'); return { reused: true, port: running.port, pid: running.pid, browser: 'simulated' }; };",
    "BrowserManager.prototype.stop = async () => { record('stop'); throw new Error('unexpected stop'); };",
    "BrowserManager.prototype.disconnect = () => {};",
  ].join(String.fromCharCode(10)));

  const run = (requested: string | undefined, running = chrome) => {
    fs.rmSync(log, { force: true });
    const env: NodeJS.ProcessEnv = { ...process.env, BCM_TEST_RUNNING: running };
    delete env.BROWSER_COMPANION_BIN;
    const result = spawnSync(process.execPath, [
      "--import", pathToFileURL(esm_preload).href,
      path.join(root, "dist", "src", "launch.js"),
      "--profile-dir", path.join(dir, "profile"), "--headless", "--json",
      ...(requested !== undefined ? ["--browser", requested] : []),
    ], { env, encoding: "utf8", timeout: 15000 });
    return { ...result, calls: fs.existsSync(log) ? fs.readFileSync(log, "utf8").trim() : "" };
  };

  const mismatch = run(firefox);
  assert.equal(mismatch.status, 1, mismatch.stderr);
  assert.match(mismatch.stderr, /Cannot reuse the running browser "chrome" because "firefox" was requested/);
  assert.equal(mismatch.stdout, "");
  assert.equal(mismatch.calls, "");

  const unsupported = run("safari");
  assert.equal(unsupported.status, 1, unsupported.stderr);
  assert.match(unsupported.stderr, /Unsupported browser "safari"/);
  assert.equal(unsupported.calls, "");

  for (const requested of [chrome, undefined]) {
    const same = run(requested);
    assert.equal(same.status, 0, same.stderr);
    assert.equal(JSON.parse(same.stdout).reused, true);
    assert.equal(same.calls, "launch");
  }
  const same_custom = run(custom, custom);
  assert.equal(same_custom.status, 0, same_custom.stderr);
  const different_custom = run(other_custom, custom);
  assert.equal(different_custom.status, 1, different_custom.stderr);
  assert.match(different_custom.stderr, /Cannot reuse the running browser/);
  assert.equal(different_custom.calls, "");
});

test("privacy host checks strip one trailing dot and do not match lookalike hosts", () => {
  assert.equal(detectSensitiveUrl("https://accounts.google.com./"), "auth-url");
  assert.equal(detectSensitiveUrl("https://accounts.google.com/"), "auth-url");
  assert.equal(detectSensitiveUrl("https://google.com./recaptcha/api2/anchor"), "captcha");
  assert.equal(detectSensitiveUrl("https://www.google.com./recaptcha/api2/anchor"), "captcha");
  assert.equal(detectSensitiveUrl("https://team.cloudflareaccess.com./"), "cloudflare-access");
  assert.equal(detectSensitiveUrl("https://google.com.evil.test/recaptcha/api2/anchor"), undefined);
  assert.equal(detectSensitiveUrl("https://accounts.google.com.evil.test/"), undefined);
  assert.equal(detectSensitiveUrl("https://evilgoogle.com/recaptcha/api2/anchor"), undefined);
  assert.equal(detectSensitiveUrl("https://accounts.google.com../"), undefined);
  assert.equal(detectSensitiveUrl("https://google.com../recaptcha/api2/anchor"), undefined);
});

test("user-session bridge matches google.com exactly or by dot suffix", () => {
  const source = fs.readFileSync(path.join(root, "extension", "user-session-bridge", "background.js"), "utf8");
  const start = source.indexOf("const KNOWN_IDP_HOSTS");
  const end = source.indexOf("let native_port", start);
  assert.ok(start >= 0 && end > start, "bridge classifier not found");
  const detect = vm.runInNewContext(source.slice(start, end) + "\ndetect_sensitive_url;", { URL }) as (url: string) => string | null;
  assert.equal(detect("https://evilgoogle.com/recaptcha/api2/anchor"), null);
  assert.equal(detect("https://google.com.evil.test/recaptcha/api2/anchor"), null);
  assert.equal(detect("https://evil.test/recaptcha/google.com"), null);
  assert.equal(detect("https://google.com/recaptcha/api2/anchor"), "captcha");
  assert.equal(detect("https://sub.google.com/recaptcha/api2/anchor"), "captcha");
  assert.equal(detect("https://sub.google.com./recaptcha/api2/anchor"), "captcha");
  assert.equal(detect("https://accounts.google.com./"), "auth-url");
  assert.equal(detect("https://google.com../recaptcha/api2/anchor"), null);
});
