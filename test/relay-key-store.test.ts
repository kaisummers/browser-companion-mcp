import { test } from "node:test";
import assert from "node:assert/strict";
import { Readable } from "node:stream";
import {
  save_relay_key,
  load_relay_key,
  delete_relay_key,
  relay_key_status,
  read_secret_hidden,
  detect_secure_storage,
  reset_locked_keyring_memory_for_tests,
  key_attrs,
  KEY_ACCOUNT,
  SecureStorageUnavailable,
  type runner,
} from "../src/relay-key-store.js";

/** In-memory stand-in for secret-tool that records every call, including arguments. */
function fake_store(opts: { installed?: boolean; bus_down?: boolean; locked?: boolean } = {}) {
  const stored = new Map<string, string>();
  const calls: Array<{ args: string[]; stdin?: string }> = [];
  const slot = (args: string[]) => args.slice(args[0] === "store" ? 3 : 1).join("\0");
  const run: runner = async (_cmd, args, stdin) => {
    calls.push({ args, stdin });
    if (opts.installed === false) return { code: null, stdout: "", stderr: "", missing: true };
    if (opts.bus_down) return { code: 1, stdout: "", stderr: "secret-tool: Cannot autolaunch D-Bus without X11 $DISPLAY", missing: false };
    if (opts.locked && args[0] !== "--version") return { code: 1, stdout: "", stderr: "secret-tool: The keyring is locked", missing: false };
    if (args[0] === "--version") return { code: 0, stdout: "0.20", stderr: "", missing: false };
    if (args[0] === "store") { stored.set(slot(args), stdin ?? ""); return { code: 0, stdout: "", stderr: "", missing: false }; }
    if (args[0] === "lookup") {
      const value = stored.get(slot(args));
      return value ? { code: 0, stdout: value, stderr: "", missing: false } : { code: 1, stdout: "", stderr: "", missing: false };
    }
    if (args[0] === "clear") { stored.delete(slot(args)); return { code: 0, stdout: "", stderr: "", missing: false }; }
    return { code: 2, stdout: "", stderr: "", missing: false };
  };
  return { run, calls, stored };
}

const sample_relay_value = "test-key-0123456789";

test("AG-CR-033: relay key is saved to secure storage through stdin, never as an argument", async () => {
  reset_locked_keyring_memory_for_tests();
  const f = fake_store();
  await save_relay_key(sample_relay_value, { platform: "linux", run: f.run });
  assert.equal([...f.stored.values()][0], sample_relay_value);
  for (const c of f.calls) assert.ok(!c.args.some((a) => a.includes(sample_relay_value)), "key must not appear in arguments");
  assert.equal(await load_relay_key({ platform: "linux", run: f.run }), sample_relay_value);
  assert.equal(await relay_key_status({ platform: "linux", run: f.run }), "instance default: key saved");
  assert.equal(await delete_relay_key({ platform: "linux", run: f.run }), true);
  assert.equal(await relay_key_status({ platform: "linux", run: f.run }), "instance default: no key saved");
});

test("AG-CR-033: each instance has its own key slot", async () => {
  reset_locked_keyring_memory_for_tests();
  const f = fake_store();
  await save_relay_key(sample_relay_value, { platform: "linux", run: f.run, instance: "alpha" });
  await save_relay_key("other-key-0123456789", { platform: "linux", run: f.run, instance: "beta" });
  assert.equal(await load_relay_key({ platform: "linux", run: f.run, instance: "alpha" }), sample_relay_value);
  assert.equal(await load_relay_key({ platform: "linux", run: f.run, instance: "beta" }), "other-key-0123456789");
  assert.equal(await load_relay_key({ platform: "linux", run: f.run }), undefined);
  assert.equal(await relay_key_status({ platform: "linux", run: f.run, instance: "alpha" }), "instance alpha: key saved");
  assert.equal(await delete_relay_key({ platform: "linux", run: f.run, instance: "alpha" }), true);
  assert.equal(await load_relay_key({ platform: "linux", run: f.run, instance: "beta" }), "other-key-0123456789");
  assert.deepEqual(key_attrs("alpha").slice(-2), ["instance", "alpha"]);
});

test("AG-CR-033: availability probe does not look up the stored relay key", async () => {
  reset_locked_keyring_memory_for_tests();
  const f = fake_store();
  await save_relay_key(sample_relay_value, { platform: "linux", run: f.run });
  f.calls.length = 0;
  assert.equal(await detect_secure_storage({ platform: "linux", run: f.run }), "secret-service");
  const lookups = f.calls.filter((c) => c.args[0] === "lookup");
  assert.equal(lookups.length, 1);
  assert.ok(!lookups[0].args.includes(KEY_ACCOUNT), "probe must not use the real key account");
  assert.ok(lookups[0].args.includes("relay-api-key-availability-probe"));
});

test("AG-CR-033: a locked keyring is reported once and later calls do not probe again", async () => {
  reset_locked_keyring_memory_for_tests();
  const f = fake_store({ locked: true });
  assert.equal(await detect_secure_storage({ platform: "linux", run: f.run }), "locked");
  const after_first = f.calls.length;
  assert.equal(await relay_key_status({ platform: "linux", run: f.run, instance: "alpha" }), "instance alpha: keyring locked");
  assert.equal(f.calls.length, after_first);
  await assert.rejects(save_relay_key(sample_relay_value, { platform: "linux", run: f.run }), (e: Error) => e instanceof SecureStorageUnavailable && /locked/.test(e.message) && !e.message.includes(sample_relay_value));
  assert.equal(f.calls.length, after_first);
});

test("AG-CR-033: saving is refused when secure storage is missing, down, or not built for this platform", async () => {
  for (const [f, platform] of [[fake_store({ installed: false }), "linux"], [fake_store({ bus_down: true }), "linux"], [fake_store(), "darwin"], [fake_store(), "win32"]] as const) {
    reset_locked_keyring_memory_for_tests();
    await assert.rejects(save_relay_key(sample_relay_value, { platform, run: f.run }), SecureStorageUnavailable);
    assert.equal(f.stored.size, 0);
    assert.ok(!f.calls.some((c) => c.args[0] === "store"));
  }
});

test("AG-CR-033: empty, whitespace, and overlong keys have separate errors that never echo the key", async () => {
  reset_locked_keyring_memory_for_tests();
  const f = fake_store();
  await assert.rejects(save_relay_key("", { platform: "linux", run: f.run }), (e: Error) => e.message === "The relay API key is empty.");
  await assert.rejects(save_relay_key("abc def", { platform: "linux", run: f.run }), (e: Error) => e.message === "The relay API key contains whitespace." && !e.message.includes("abc"));
  const long_key = "k".repeat(4097);
  await assert.rejects(save_relay_key(long_key, { platform: "linux", run: f.run }), (e: Error) => e.message === "The relay API key is longer than 4096 characters." && !e.message.includes(long_key));
});

test("AG-CR-033: unattended key input is read from standard input, one line", async () => {
  const input = Readable.from([sample_relay_value + "\n"]) as unknown as NodeJS.ReadStream;
  (input as any).isTTY = false;
  assert.equal(await read_secret_hidden("Key: ", input), sample_relay_value);
});
