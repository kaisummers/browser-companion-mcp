// AG-CR-060 (c) foundation: cleanup-owned lists/stops only companion-launched browsers recorded for this profile.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn, execFile } from "node:child_process";
import { promisify } from "node:util";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { OwnedBrowserStore, ownedBrowsersStatePath, defaultIsPidAlive } from "../src/owned-state.js";

const ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), "..", "..");
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

// Asynchronous on purpose: a synchronous child-process call would block this process from reaping
// the dummy children it spawned, and an exited-but-unreaped child still looks alive.
async function cli(args: string[], profile: string): Promise<any> {
  const { stdout } = await promisify(execFile)(process.execPath, [path.join(ROOT, "bin", "browser-companion-mcp"), "cleanup-owned", ...args], {
    env: { ...process.env, BROWSER_COMPANION_PROFILE_DIR: profile }, encoding: "utf8", timeout: 30000,
  });
  return JSON.parse(stdout);
}

test("AG-CR-060: cleanup-owned lists and stops only recorded companion browsers, never an unrelated process", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-cleanup-"));
  const owned = spawn(process.execPath, ["-e", "setTimeout(() => {}, 60000)", "--", "--user-data-dir=" + dir], { stdio: "ignore", detached: true });
  const other = spawn(process.execPath, ["-e", "setTimeout(() => {}, 60000)", "--", "--user-data-dir=" + dir + "-personal"], { stdio: "ignore", detached: true });
  const stale = spawn(process.execPath, ["-e", "setTimeout(() => {}, 60000)"], { stdio: "ignore", detached: true });
  try {
    await sleep(300);
    const store = new OwnedBrowserStore(ownedBrowsersStatePath(dir));
    store.record({ browser: "chrome", pid: owned.pid!, profileDir: dir, port: 0, protocol: "cdp", startedAt: new Date().toISOString() });
    // A recorded PID whose command line does not name the companion profile (PID reuse) must not be listed or stopped.
    store.record({ browser: "chromium", pid: stale.pid!, profileDir: dir, port: 0, protocol: "cdp", startedAt: new Date().toISOString() });

    const listed = await cli([], dir);
    assert.equal(listed.action, "list");
    assert.deepEqual(listed.browsers.map((b: any) => b.pid), [owned.pid]);
    assert.equal(defaultIsPidAlive(owned.pid!), true, "list does not stop anything");

    const stopped = await cli(["--stop"], dir);
    assert.equal(stopped.action, "stop");
    assert.equal(stopped.browsers.length, 1);
    assert.equal(stopped.browsers[0].stopped, true, JSON.stringify(stopped));
    await sleep(300);
    assert.equal(defaultIsPidAlive(owned.pid!), false, "owned browser stopped");
    assert.equal(defaultIsPidAlive(other.pid!), true, "unrelated process untouched");
    assert.equal(defaultIsPidAlive(stale.pid!), true, "PID whose command line does not match is untouched");
    assert.deepEqual((await cli([], dir)).browsers, []);
  } finally {
    for (const c of [owned, other, stale]) { try { process.kill(c.pid!, "SIGKILL"); } catch { /* gone */ } }
  }
});
