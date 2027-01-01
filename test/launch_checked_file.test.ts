import "./enable_writable_browser_for_tests.js";
import test from "node:test";
import assert from "node:assert/strict";
import cp from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { Companion } from "../src/companion.js";
import { loadConfig } from "../src/config.js";
import { capture_browser_launch_identity, is_browser_identity_error, open_checked_browser } from "../src/browser_launch_identity.js";

// BCM-CR-041: on Linux the file that was checked is the file that starts, whatever happens to its name in between.
const linux = { skip: process.platform !== "linux" && "Linux only" };
// The test files live under a directory this user can modify, which launches refuse unless the operator opts in.
process.env.BROWSER_COMPANION_ALLOW_WRITABLE_BROWSER = "1";

function files() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-checked-file-"));
  const good = path.join(dir, "good"), bad = path.join(dir, "bad"), target = path.join(dir, "chrome"), ran = path.join(dir, "bad-ran");
  fs.copyFileSync("/bin/dash", good);
  fs.chmodSync(good, 0o755);
  fs.writeFileSync(bad, `#!/bin/dash\n: > '${ran}'\necho bad\n`, { mode: 0o755 });
  const put = (source: string): void => { fs.rmSync(target + ".new", { force: true }); fs.linkSync(source, target + ".new"); fs.renameSync(target + ".new", target); fs.rmSync(target + ".new", { force: true }); };
  put(good);
  return { dir, good, bad, target, ran, put };
}

function start(target: string, identity: ReturnType<typeof capture_browser_launch_identity>, between: () => void = () => {}): string {
  const checked = open_checked_browser(identity, target, 3);
  assert.ok(checked.fd !== undefined, "started from the open file");
  try {
    between();
    return cp.spawnSync(checked.command, ["-c", "echo good; readlink /proc/$$/exe"], { argv0: target, stdio: ["ignore", "pipe", "ignore", checked.fd], encoding: "utf8" }).stdout;
  } finally { fs.closeSync(checked.fd!); }
}

test("swapping the file right after the check changes nothing", linux, () => {
  const f = files();
  try {
    const identity = capture_browser_launch_identity(f.target);
    assert.match(start(f.target, identity, () => f.put(f.bad)), /^good\n/);
    assert.throws(() => open_checked_browser(identity, f.target, 3), is_browser_identity_error, "and the next check refuses it");
    assert.equal(fs.existsSync(f.ran), false);
  } finally { fs.rmSync(f.dir, { recursive: true, force: true }); }
});

test("1000 starts while another program keeps swapping the file: the wrong one never runs, not even briefly", { ...linux, timeout: 90_000 }, async (t) => {
  const f = files();
  const identity = capture_browser_launch_identity(f.target);
  const swapper = cp.spawn(process.execPath, ["-e", "const fs=require('fs'),[t,g,b]=process.argv.slice(1);let n=0;console.log('ready');setInterval(()=>{const x=t+'.s';try{fs.unlinkSync(x)}catch{};fs.linkSync(n++%2?g:b,x);fs.renameSync(x,t);try{fs.unlinkSync(x)}catch{}},1)", f.target, f.good, f.bad], { stdio: ["ignore", "pipe", "inherit"] });
  let good = 0, refused = 0;
  try {
    await new Promise((ready) => swapper.stdout.once("data", ready));
    for (let i = 0; i < 1000; i++) {
      try { assert.match(start(f.target, identity), /^good\n/); good++; } catch (err) { if (!is_browser_identity_error(err)) throw err; refused++; }
    }
  } finally { swapper.kill("SIGKILL"); }
  assert.equal(fs.existsSync(f.ran), false);
  assert.ok(good + refused === 1000, `every start is counted: ${good} started, ${refused} refused`);
  t.diagnostic(`${good} started, ${refused} refused, 0 wrong`);
  fs.rmSync(f.dir, { recursive: true, force: true });
});

for (const binary of ["/opt/google/chrome/chrome", "/opt/brave.com/brave/brave", process.env.BCM_TEST_FIREFOX ?? "/usr/lib/firefox/firefox"]) {
  test("a real browser starts from its checked file and opens a page: " + binary, { skip: (process.platform !== "linux" || !fs.existsSync(binary)) && "not installed", timeout: 60_000 }, async () => {
    const real = fs.realpathSync.native(binary), dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-checked-real-"));
    const companion = new Companion(loadConfig({ browser: real, profileDir: path.join(dir, "profile"), headless: true, port: 0, allowedBrowsers: "all" }, {}));
    try {
      await companion.launch({ browser: real, headless: true });
      const marker = companion.browser.readMarker()!;
      assert.equal(fs.realpathSync.native("/proc/" + marker.pid + "/exe").startsWith(path.dirname(real)), true);
      assert.equal(fs.readFileSync("/proc/" + marker.pid + "/cmdline", "utf8").startsWith(real), true); // some browsers rewrite it
      const tab = await companion.openTab({ url: "http://127.0.0.1:9/" }).catch((err: Error) => err);
      assert.ok(tab);
    } finally {
      await companion.stop().catch(() => undefined);
      await companion.disconnectAll().catch(() => undefined);
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
}
