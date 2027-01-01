import { test } from "node:test";
import assert from "node:assert/strict";
import { Readable } from "node:stream";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { run_command, run_command_with_timeout, type run_result } from "../src/relay-key-store.js";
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
function fake_store(opts: { installed?: boolean; bus_down?: boolean; locked?: boolean; locked_item?: boolean; unknown_lock?: boolean; timeout_at?: string; dbus?: "busctl" | "dbus-send" | "none"; files?: string[] } = {}) {
  const stored = new Map<string, string>();
  const calls: Array<{ cmd: string; args: string[]; stdin?: string }> = [];
  const slot = (args: string[]) => args.slice(args[0] === "store" ? 3 : 1).join("\0");
  const run: runner = async (_cmd, args, stdin) => {
    calls.push({ cmd: _cmd, args, stdin });
    const collection = "/org/freedesktop/secrets/collection/login";
    const item = collection + "/1";
    if (opts.timeout_at && args.includes(opts.timeout_at)) return { code: null, stdout: "", stderr: "", missing: false, timed_out: true };
    if (_cmd.endsWith("/busctl") && !opts.bus_down && opts.installed !== false) {
      const ok = (stdout: string): run_result => ({ code: 0, stdout, stderr: "", missing: false });
      if (args.includes("ReadAlias")) return ok('o "' + collection + '"');
      if (args.includes("Locked")) return ok(opts.unknown_lock ? "unexpected" : "v b " + String(Boolean(opts.locked)));
      if (args.includes("SearchItems")) return ok(opts.locked_item ? 'aoao 0 1 "' + item + '"' : 'aoao 1 "' + item + '" 0');
    }
    if (_cmd.endsWith("/dbus-send") && !opts.bus_down && opts.installed !== false) {
      const ok = (stdout: string): run_result => ({ code: 0, stdout: "method return time=1 sender=:1.1\n" + stdout, stderr: "", missing: false });
      if (args.some(a => a.endsWith(".ReadAlias"))) return ok('   object path "' + collection + '"');
      if (args.some(a => a.endsWith(".Get"))) return ok("   variant       boolean " + String(Boolean(opts.locked)));
      if (args.some(a => a.endsWith(".SearchItems"))) return ok(opts.locked_item
        ? '   array [\n   ]\n   array [\n      object path "' + item + '"\n   ]'
        : '   array [\n      object path "' + item + '"\n   ]\n   array [\n   ]');
    }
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
  const files = opts.files ?? [
    ...(opts.installed === false ? [] : ["/usr/bin/secret-tool"]),
    ...(opts.dbus === "none" ? [] : opts.dbus === "dbus-send" ? ["/usr/bin/dbus-send"] : ["/usr/bin/busctl"]),
  ];
  return { run, calls, stored, is_executable: (p: string) => files.includes(p) };
}

const sample_relay_value = "test-key-0123456789";

test("AG-CR-033: relay key is saved to secure storage through stdin, never as an argument", async () => {
  reset_locked_keyring_memory_for_tests();
  const f = fake_store();
  await save_relay_key(sample_relay_value, { platform: "linux", run: f.run, is_executable: f.is_executable });
  assert.equal([...f.stored.values()][0], sample_relay_value);
  for (const c of f.calls) assert.ok(!c.args.some((a) => a.includes(sample_relay_value)), "key must not appear in arguments");
  assert.equal(await load_relay_key({ platform: "linux", run: f.run, is_executable: f.is_executable }), sample_relay_value);
  assert.equal(await relay_key_status({ platform: "linux", run: f.run, is_executable: f.is_executable }), "instance default: key saved");
  assert.equal(await delete_relay_key({ platform: "linux", run: f.run, is_executable: f.is_executable }), true);
  assert.equal(await relay_key_status({ platform: "linux", run: f.run, is_executable: f.is_executable }), "instance default: no key saved");
});

test("AG-CR-033: each instance has its own key slot", async () => {
  reset_locked_keyring_memory_for_tests();
  const f = fake_store();
  await save_relay_key(sample_relay_value, { platform: "linux", run: f.run, is_executable: f.is_executable, instance: "alpha" });
  await save_relay_key("other-key-0123456789", { platform: "linux", run: f.run, is_executable: f.is_executable, instance: "beta" });
  assert.equal(await load_relay_key({ platform: "linux", run: f.run, is_executable: f.is_executable, instance: "alpha" }), sample_relay_value);
  assert.equal(await load_relay_key({ platform: "linux", run: f.run, is_executable: f.is_executable, instance: "beta" }), "other-key-0123456789");
  assert.equal(await load_relay_key({ platform: "linux", run: f.run, is_executable: f.is_executable }), undefined);
  assert.equal(await relay_key_status({ platform: "linux", run: f.run, is_executable: f.is_executable, instance: "alpha" }), "instance alpha: key saved");
  assert.equal(await delete_relay_key({ platform: "linux", run: f.run, is_executable: f.is_executable, instance: "alpha" }), true);
  assert.equal(await load_relay_key({ platform: "linux", run: f.run, is_executable: f.is_executable, instance: "beta" }), "other-key-0123456789");
  assert.deepEqual(key_attrs("alpha").slice(-2), ["instance", "alpha"]);
});

test("AG-CR-033: availability probe does not look up the stored relay key", async () => {
  reset_locked_keyring_memory_for_tests();
  const f = fake_store();
  await save_relay_key(sample_relay_value, { platform: "linux", run: f.run, is_executable: f.is_executable });
  f.calls.length = 0;
  assert.equal(await detect_secure_storage({ platform: "linux", run: f.run, is_executable: f.is_executable }), "secret-service");
  const lookups = f.calls.filter((c) => c.args[0] === "lookup");
  assert.equal(lookups.length, 1);
  assert.ok(!lookups[0].args.includes(KEY_ACCOUNT), "probe must not use the real key account");
  assert.ok(lookups[0].args.includes("relay-api-key-availability-probe"));
});

test("AG-CR-033: a locked keyring is reported once and later calls do not probe again", async () => {
  reset_locked_keyring_memory_for_tests();
  const f = fake_store({ locked: true });
  assert.equal(await detect_secure_storage({ platform: "linux", run: f.run, is_executable: f.is_executable }), "locked");
  const after_first = f.calls.length;
  assert.equal(await relay_key_status({ platform: "linux", run: f.run, is_executable: f.is_executable, instance: "alpha" }), "instance alpha: keyring locked");
  assert.equal(f.calls.length, after_first);
  await assert.rejects(save_relay_key(sample_relay_value, { platform: "linux", run: f.run, is_executable: f.is_executable }), (e: Error) => e instanceof SecureStorageUnavailable && /locked/.test(e.message) && !e.message.includes(sample_relay_value));
  assert.equal(f.calls.length, after_first);
});

test("AG-CR-033: saving is refused when secure storage is missing, down, or not built for this platform", async () => {
  for (const [f, platform] of [[fake_store({ installed: false }), "linux"], [fake_store({ bus_down: true }), "linux"], [fake_store(), "darwin"], [fake_store(), "win32"]] as const) {
    reset_locked_keyring_memory_for_tests();
    await assert.rejects(save_relay_key(sample_relay_value, { platform, run: f.run, is_executable: f.is_executable }), SecureStorageUnavailable);
    assert.equal(f.stored.size, 0);
    assert.ok(!f.calls.some((c) => c.args[0] === "store"));
  }
});

test("AG-CR-033: empty, whitespace, and overlong keys have separate errors that never echo the key", async () => {
  reset_locked_keyring_memory_for_tests();
  const f = fake_store();
  await assert.rejects(save_relay_key("", { platform: "linux", run: f.run, is_executable: f.is_executable }), (e: Error) => e.message === "The relay API key is empty.");
  await assert.rejects(save_relay_key("abc def", { platform: "linux", run: f.run, is_executable: f.is_executable }), (e: Error) => e.message === "The relay API key contains whitespace." && !e.message.includes("abc"));
  const long_key = "k".repeat(4097);
  await assert.rejects(save_relay_key(long_key, { platform: "linux", run: f.run, is_executable: f.is_executable }), (e: Error) => e.message === "The relay API key is longer than 4096 characters." && !e.message.includes(long_key));
});

test("AG-CR-033: unattended key input is read from standard input, one line", async () => {
  const input = Readable.from([sample_relay_value + "\n"]) as unknown as NodeJS.ReadStream;
  (input as any).isTTY = false;
  assert.equal(await read_secret_hidden("Key: ", input), sample_relay_value);
});


test("AG-CR-033 K1: a timed-out command kills the child even if it ignores SIGTERM", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-keyring-timeout-"));
  const pid_file = path.join(dir, "pid");
  try {
    const script = "process.on('SIGTERM', () => {}); require('fs').writeFileSync(process.argv[1], String(process.pid)); process.stdout.write('partial'); setInterval(() => {}, 1000);";
    const started = Date.now();
    const result = await run_command_with_timeout(process.execPath, ["-e", script, pid_file], undefined, 1000);
    assert.deepEqual(result, { code: null, stdout: "", stderr: "", missing: false, timed_out: true });
    assert.ok(Date.now() - started < 5000);
    const pid = Number(fs.readFileSync(pid_file, "utf8"));
    let alive = true;
    for (let i = 0; i < 50 && alive; i++) {
      try { process.kill(pid, 0); } catch { alive = false; break; }
      await new Promise((resolve) => setTimeout(resolve, 20));
    }
    assert.equal(alive, false, "timed-out child must be killed");

    const normal = await run_command(process.execPath, ["-e", "process.stdin.pipe(process.stdout)"], "input");
    assert.equal(normal.code, 0);
    assert.equal(normal.stdout, "input");
    assert.equal((await run_command(path.join(dir, "missing"), [])).missing, true);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

for (const dbus of ["busctl", "dbus-send"] as const) {
  test("AG-CR-033 K1: locked keyring is checked without unlocking through " + dbus, async () => {
    reset_locked_keyring_memory_for_tests();
    const f = fake_store({ locked: true, dbus });
    const opts = { platform: "linux" as const, run: f.run, is_executable: f.is_executable };
    assert.equal(await load_relay_key(opts), undefined);
    await assert.rejects(save_relay_key(sample_relay_value, opts), SecureStorageUnavailable);
    assert.equal(await delete_relay_key(opts), false);
    assert.equal(await relay_key_status(opts), "instance default: keyring locked");
    const secret_calls = f.calls.filter((c) => c.cmd.endsWith("/secret-tool"));
    assert.deepEqual(secret_calls.map((c) => c.args), [["--version"]]);
    assert.equal(f.calls.some((c) => c.args.some((a) => /unlock/i.test(a))), false);

    reset_locked_keyring_memory_for_tests();
    const item = fake_store({ locked_item: true, dbus });
    const item_opts = { platform: "linux" as const, run: item.run, is_executable: item.is_executable };
    assert.equal(await load_relay_key(item_opts), undefined);
    assert.equal(item.calls.some((c) => c.cmd.endsWith("/secret-tool") && c.args.includes(KEY_ACCOUNT)), false);

    reset_locked_keyring_memory_for_tests();
    const open = fake_store({ dbus });
    const open_opts = { platform: "linux" as const, run: open.run, is_executable: open.is_executable };
    await save_relay_key(sample_relay_value, open_opts);
    assert.equal(await load_relay_key(open_opts), sample_relay_value);
  });
}

test("AG-CR-033 K1: unknown lock state and timed-out calls fail closed", async () => {
  reset_locked_keyring_memory_for_tests();
  for (const f of [
    fake_store({ unknown_lock: true }),
    fake_store({ dbus: "none" }),
    fake_store({ timeout_at: "--version" }),
    fake_store({ timeout_at: "Locked" }),
    fake_store({ timeout_at: "SearchItems" }),
    fake_store({ timeout_at: "store" }),
  ]) {
    const opts = { platform: "linux" as const, run: f.run, is_executable: f.is_executable };
    await assert.rejects(save_relay_key(sample_relay_value, opts));
    assert.equal(f.stored.size, 0);
    assert.equal(await load_relay_key(opts), undefined);
  }
  reset_locked_keyring_memory_for_tests();
});

test("AG-CR-033 K2: secret-tool is resolved only from the fixed absolute paths", async () => {
  reset_locked_keyring_memory_for_tests();
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-keyring-path-"));
  const original_path = process.env.PATH;
  try {
    // A secret-tool on PATH must not be used when neither fixed path is available.
    const fake_tool = path.join(dir, "secret-tool");
    const marker = path.join(dir, "used");
    fs.writeFileSync(fake_tool, "#!/bin/sh\ntouch '" + marker + "'\n", { mode: 0o755 });
    process.env.PATH = dir;

    const missing = fake_store({ installed: false });
    const opts = { platform: "linux" as const, run: missing.run, is_executable: missing.is_executable };
    assert.equal(await detect_secure_storage(opts), null);
    await assert.rejects(save_relay_key(sample_relay_value, opts), SecureStorageUnavailable);
    assert.equal(await load_relay_key(opts), undefined);
    assert.equal(await delete_relay_key(opts), false);
    assert.equal(missing.calls.length, 0);

    const actual_present = ["/usr/bin/secret-tool", "/usr/local/bin/secret-tool"].some((p) => {
      try { fs.accessSync(p, fs.constants.X_OK); return fs.statSync(p).isFile(); } catch { return false; }
    });
    if (!actual_present) {
      const calls: string[] = [];
      const state = await detect_secure_storage({
        platform: "linux",
        run: async (cmd) => { calls.push(cmd); return { code: 0, stdout: "", stderr: "", missing: false }; },
      });
      assert.equal(state, null);
      assert.deepEqual(calls, []);
    }
    assert.equal(fs.existsSync(marker), false);

    for (const [files, expected] of [
      [["/usr/local/bin/secret-tool", "/usr/bin/busctl"], "/usr/local/bin/secret-tool"],
      [["/usr/bin/secret-tool", "/usr/local/bin/secret-tool", "/usr/bin/busctl"], "/usr/bin/secret-tool"],
    ] as const) {
      const f = fake_store({ files: [...files] });
      assert.equal(await detect_secure_storage({ platform: "linux", run: f.run, is_executable: f.is_executable }), "secret-service");
      assert.deepEqual([...new Set(f.calls.filter((c) => c.cmd.endsWith("secret-tool")).map((c) => c.cmd))], [expected]);
      assert.ok(f.calls.every((c) => path.posix.isAbsolute(c.cmd)));
    }
  } finally {
    if (original_path === undefined) delete process.env.PATH;
    else process.env.PATH = original_path;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
