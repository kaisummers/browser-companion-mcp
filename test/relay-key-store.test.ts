import { test } from "node:test";
import assert from "node:assert/strict";
import { Readable } from "node:stream";
import { saveRelayKey, loadRelayKey, deleteRelayKey, relayKeyStatus, readSecretHidden, SecureStorageUnavailable, type Runner } from "../src/relay-key-store.js";

/** In-memory stand-in for secret-tool that records every call, including arguments. */
function fakeStore(opts: { installed?: boolean; busDown?: boolean } = {}) {
  let stored: string | undefined;
  const calls: Array<{ args: string[]; stdin?: string }> = [];
  const run: Runner = async (cmd, args, stdin) => {
    calls.push({ args, stdin });
    if (opts.installed === false) return { code: null, stdout: "", stderr: "", missing: true };
    if (opts.busDown) return { code: 1, stdout: "", stderr: "secret-tool: Cannot autolaunch D-Bus without X11 $DISPLAY", missing: false };
    if (args[0] === "--version") return { code: 0, stdout: "0.20", stderr: "", missing: false };
    if (args[0] === "store") { stored = stdin; return { code: 0, stdout: "", stderr: "", missing: false }; }
    if (args[0] === "lookup") return stored ? { code: 0, stdout: stored, stderr: "", missing: false } : { code: 1, stdout: "", stderr: "", missing: false };
    if (args[0] === "clear") { stored = undefined; return { code: 0, stdout: "", stderr: "", missing: false }; }
    return { code: 2, stdout: "", stderr: "", missing: false };
  };
  return { run, calls, get: () => stored };
}

const KEY = "test-key-0123456789";

test("AG-CR-033: relay key is saved to secure storage through stdin, never as an argument", async () => {
  const f = fakeStore();
  await saveRelayKey(KEY, { platform: "linux", run: f.run });
  assert.equal(f.get(), KEY);
  for (const c of f.calls) assert.ok(!c.args.some((a) => a.includes(KEY)), "key must not appear in arguments");
  assert.equal(await loadRelayKey({ platform: "linux", run: f.run }), KEY);
  assert.equal(await relayKeyStatus({ platform: "linux", run: f.run }), "key saved");
  assert.equal(await deleteRelayKey({ platform: "linux", run: f.run }), true);
  assert.equal(await relayKeyStatus({ platform: "linux", run: f.run }), "no key saved");
});

test("AG-CR-033: saving is refused when secure storage is missing, locked, or not built for this platform", async () => {
  for (const [f, platform] of [[fakeStore({ installed: false }), "linux"], [fakeStore({ busDown: true }), "linux"], [fakeStore(), "darwin"], [fakeStore(), "win32"]] as const) {
    await assert.rejects(saveRelayKey(KEY, { platform, run: f.run }), SecureStorageUnavailable);
    assert.equal(f.get(), undefined);
    assert.ok(!f.calls.some((c) => c.args[0] === "store"));
  }
});

test("AG-CR-033: empty keys and keys with whitespace are rejected, and errors never echo the key", async () => {
  const f = fakeStore();
  for (const bad of ["", "   ", "abc def"]) {
    await assert.rejects(saveRelayKey(bad, { platform: "linux", run: f.run }), (e: Error) => !e.message.includes("abc"));
  }
});

test("AG-CR-033: unattended key input is read from standard input, one line", async () => {
  const input = Readable.from([KEY + "\n"]) as unknown as NodeJS.ReadStream;
  (input as any).isTTY = false;
  assert.equal(await readSecretHidden("Key: ", input), KEY);
});
