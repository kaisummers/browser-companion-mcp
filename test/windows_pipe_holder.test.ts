import assert from "node:assert/strict";
import crypto from "node:crypto";
import { EventEmitter } from "node:events";
import fs from "node:fs";
import path from "node:path";
import { PassThrough } from "node:stream";
import { describe, it } from "node:test";
import { loadConfig, parseArgs } from "../src/config.js";
import { resolve_browser_transport } from "../src/browser.js";
import {
  cleanup_stale_holder_files,
  is_holder_process_alive,
  pipe_holder_paths,
  read_holder_token,
} from "../src/pipe-holder.js";
import { describe_transport } from "../src/platform_parity.js";
import {
  HELPER_FRAME_BROWSER_DATA,
  HELPER_FRAME_BROWSER_EXIT,
  HELPER_FRAME_CLIENT_CLOSE,
  HELPER_FRAME_CLIENT_DATA,
  HELPER_FRAME_CLIENT_OPEN,
  HELPER_FRAME_ERROR,
  HELPER_FRAME_READY,
  HELPER_FRAME_SHUTDOWN,
  HelperFrameDecoder,
  WINDOWS_PIPE_HELPER_MAX_BYTES,
  WindowsPipeBroker,
  build_windows_pipe_name,
  build_windows_pipe_sddl,
  default_windows_helper_binary_path,
  default_windows_helper_manifest_path,
  encode_helper_frame,
  encode_helper_launch_spec,
  is_windows_pipe_holder_enabled,
  parse_icacls_owner_only,
  read_published_helper_sha256,
  verify_windows_pipe_helper,
  verify_windows_token_file,
  windows_holder_dir,
} from "../src/windows_pipe_holder.js";

describe("AG-CR-185: Windows zero-port named-pipe holder", () => {
  it("builds sanitised per-launch pipe names with 128-bit launch_id and no token", () => {
    const launch_id = "0123456789abcdef0123456789abcdef";
    const name = build_windows_pipe_name("comp/1:id", "brave@beta", launch_id);
    assert.equal(name, "\\\\.\\pipe\\bcm-comp_1_id-brave_beta-0123456789abcdef0123456789abcdef");

    const random_name = build_windows_pipe_name("cid-1", "chrome");
    assert.match(random_name, /^\\\\\.\\pipe\\bcm-cid-1-chrome-[0-9a-f]{32}$/);
    assert.throws(() => build_windows_pipe_name("", "brave"), /Invalid companion_id/);
    assert.throws(() => build_windows_pipe_name("   ", "brave"), /Invalid companion_id/);
    assert.throws(() => build_windows_pipe_name("///", "brave"), /Invalid companion_id/);
    assert.throws(() => build_windows_pipe_name("cid", "brave", "not-hex"), /Invalid launch_id/);
    assert.throws(() => build_windows_pipe_name("a".repeat(240), "brave", launch_id), /exceeds 256/);
  });

  it("builds protected owner-only + SYSTEM SDDL denying NETWORK and ANONYMOUS", () => {
    const sid = "S-1-5-21-3623811015-3361044348-30300820-1013";
    const sddl = build_windows_pipe_sddl(sid);
    assert.equal(sddl, `D:P(A;;GA;;;${sid})(A;;GA;;;SY)(D;;GA;;;NU)(D;;GA;;;AN)`);
    assert.ok(!sddl.includes("WD"), "must not allow Everyone");
    assert.ok(!sddl.includes("BA"), "must not allow Administrators");
    assert.ok(!sddl.includes("BU"), "must not allow Users");
    assert.throws(() => build_windows_pipe_sddl("S-1-5-21-1-2-3-1000)(A;;GA;;;WD"), /Invalid Windows user SID/);
    assert.throws(() => build_windows_pipe_sddl("WD"), /Invalid Windows user SID/);
  });

  it("computes %LOCALAPPDATA% holder dir and rejects missing/UNC/traversal LOCALAPPDATA", () => {
    const dir = windows_holder_dir("comp-1", "brave", { LOCALAPPDATA: "C:\\Users\\tester\\AppData\\Local" });
    assert.equal(dir, "C:\\Users\\tester\\AppData\\Local\\browser-companion-mcp\\comp-1\\brave");
    assert.throws(() => windows_holder_dir("comp-1", "brave", {}), /LOCALAPPDATA/);
    assert.throws(() => windows_holder_dir("comp-1", "brave", { LOCALAPPDATA: "\\\\server\\share" }), /LOCALAPPDATA/);
    assert.throws(() => windows_holder_dir("comp-1", "brave", { LOCALAPPDATA: "C:\\Users\\..\\evil" }), /LOCALAPPDATA/);
  });

  it("keeps --windows-pipe-holder default off and enforces precedence rules", () => {
    const def = loadConfig({}, {});
    assert.equal(def.windows_pipe_holder, false);

    const cli = parseArgs(["--windows-pipe-holder"]);
    assert.equal(cli.windows_pipe_holder, true);
    assert.equal(loadConfig(cli, {}).windows_pipe_holder, true);
    assert.equal(loadConfig({}, { BCM_WINDOWS_PIPE_HOLDER: "1" }).windows_pipe_holder, true);
    assert.equal(loadConfig({}, { BCM_WINDOWS_PIPE_HOLDER: "0" }).windows_pipe_holder, false);

    // Flag off on Windows -> websocket
    assert.deepEqual(
      resolve_browser_transport({ is_firefox: false, platform: "win32", windows_pipe_holder: false }),
      { use_pipe: false, transport: "websocket" },
    );
    // Flag on on Windows Chromium -> pipe
    assert.deepEqual(
      resolve_browser_transport({ is_firefox: false, platform: "win32", windows_pipe_holder: true }),
      { use_pipe: true, transport: "pipe" },
    );
    // Explicit --cdp-port always wins over --windows-pipe-holder
    assert.deepEqual(
      resolve_browser_transport({ is_firefox: false, cdp_port: 9222, platform: "win32", windows_pipe_holder: true }),
      { use_pipe: false, transport: "websocket" },
    );
    // Firefox on Windows stays on loopback WebSocket even when flag is on
    assert.deepEqual(
      resolve_browser_transport({ is_firefox: true, platform: "win32", windows_pipe_holder: true }),
      { use_pipe: false, transport: "websocket" },
    );
    assert.equal(
      is_windows_pipe_holder_enabled({ platform: "linux", is_firefox: false, windows_pipe_holder: true }),
      false,
    );
    assert.equal(
      is_windows_pipe_holder_enabled({ platform: "darwin", is_firefox: false, windows_pipe_holder: true }),
      false,
    );
  });

  it("supports pipe_holder_paths on win32 for CDP and rejects Firefox BiDi on win32", () => {
    const p = pipe_holder_paths(
      "comp-1",
      "edge",
      "cdp",
      { LOCALAPPDATA: "C:\\Users\\tester\\AppData\\Local" },
      "win32",
      "abcdef0123456789abcdef0123456789",
    );
    assert.equal(p.dir, "C:\\Users\\tester\\AppData\\Local\\browser-companion-mcp\\comp-1\\edge");
    assert.equal(p.socket_path, "\\\\.\\pipe\\bcm-comp-1-edge-abcdef0123456789abcdef0123456789");
    assert.equal(p.token_path, "C:\\Users\\tester\\AppData\\Local\\browser-companion-mcp\\comp-1\\edge\\cdp.token");

    assert.throws(
      () => pipe_holder_paths("comp-1", "firefox", "bidi", { LOCALAPPDATA: "C:\\Users\\tester\\AppData\\Local" }, "win32"),
      /Firefox stays on loopback BiDi/,
    );
  });

  it("verifies helper SHA-256 and refuses missing, symlink, oversized, or mismatched helpers", () => {
    const payload = Buffer.from("fake-pe-binary-bytes");
    const good_hash = crypto.createHash("sha256").update(payload).digest("hex");
    const bad_hash = "0".repeat(64);
    const fake_stat = { isFile: () => true, isSymbolicLink: () => false, size: payload.length };

    // Exact match succeeds
    const ok = verify_windows_pipe_helper({
      helper_path: "C:\\Program Files\\bcm\\bcm-win-pipe-helper.exe",
      expected_sha256: good_hash,
      platform: "win32",
      lstat: () => fake_stat,
      read_bytes: () => payload,
    });
    assert.equal(ok.ok, true);
    assert.equal(ok.sha256, good_hash);

    // Hash mismatch fails closed
    const mismatch = verify_windows_pipe_helper({
      helper_path: "C:\\Program Files\\bcm\\bcm-win-pipe-helper.exe",
      expected_sha256: bad_hash,
      platform: "win32",
      lstat: () => fake_stat,
      read_bytes: () => payload,
    });
    assert.equal(mismatch.ok, false);
    assert.match(mismatch.reason ?? "", /SHA-256 mismatch/);

    // Missing helper fails closed
    const missing = verify_windows_pipe_helper({
      helper_path: "C:\\Program Files\\bcm\\bcm-win-pipe-helper.exe",
      expected_sha256: good_hash,
      platform: "win32",
      lstat: () => { throw new Error("ENOENT"); },
      read_bytes: () => payload,
    });
    assert.equal(missing.ok, false);
    assert.match(missing.reason ?? "", /not found/);

    // Symlink / reparse point fails closed
    const sym = verify_windows_pipe_helper({
      helper_path: "C:\\Program Files\\bcm\\bcm-win-pipe-helper.exe",
      expected_sha256: good_hash,
      platform: "win32",
      lstat: () => ({ isFile: () => true, isSymbolicLink: () => true, size: payload.length }),
      read_bytes: () => payload,
    });
    assert.equal(sym.ok, false);
    assert.match(sym.reason ?? "", /not a regular file/);

    // Oversized file fails closed
    const big = verify_windows_pipe_helper({
      helper_path: "C:\\Program Files\\bcm\\bcm-win-pipe-helper.exe",
      expected_sha256: good_hash,
      platform: "win32",
      lstat: () => ({ isFile: () => true, isSymbolicLink: () => false, size: WINDOWS_PIPE_HELPER_MAX_BYTES + 1 }),
      read_bytes: () => payload,
    });
    assert.equal(big.ok, false);
    assert.match(big.reason ?? "", /unexpected file size/);

    // Missing/invalid published hash fails closed
    const no_manifest = verify_windows_pipe_helper({
      helper_path: "C:\\Program Files\\bcm\\bcm-win-pipe-helper.exe",
      manifest_path: "/nonexistent/helper-sha256.json",
      platform: "win32",
      lstat: () => fake_stat,
      read_bytes: () => payload,
    });
    assert.equal(no_manifest.ok, false);
    assert.match(no_manifest.reason ?? "", /Published SHA-256/);

    // Unsafe UNC helper path rejected on win32
    const unc = verify_windows_pipe_helper({
      helper_path: "\\\\evil-host\\share\\bcm-win-pipe-helper.exe",
      expected_sha256: good_hash,
      platform: "win32",
      lstat: () => fake_stat,
      read_bytes: () => payload,
    });
    assert.equal(unc.ok, false);
    assert.match(unc.reason ?? "", /unsafe/);

    // Published manifest in repo is valid 64-hex and matches local cross-compiled binary when present
    const published = read_published_helper_sha256(default_windows_helper_manifest_path());
    assert.ok(published && /^[0-9a-f]{64}$/.test(published));
    const local_bin = default_windows_helper_binary_path();
    if (fs.existsSync(local_bin)) {
      const real_check = verify_windows_pipe_helper({ helper_path: local_bin, platform: "linux" });
      assert.equal(real_check.ok, true);
      assert.equal(real_check.sha256, published);
    }
  });

  it("refuses --remote-debugging-port in helper launch spec (zero TCP fallback)", () => {
    assert.throws(
      () =>
        encode_helper_launch_spec({
          pipe_name: "\\\\.\\pipe\\bcm-c1-brave-0123456789abcdef0123456789abcdef",
          holder_dir: "C:\\Users\\tester\\AppData\\Local\\browser-companion-mcp\\c1\\brave",
          token_path: "C:\\Users\\tester\\AppData\\Local\\browser-companion-mcp\\c1\\brave\\cdp.token",
          token_data: "a".repeat(64) + "\n",
          browser_bin: "C:\\Program Files\\BraveSoftware\\Brave-Browser\\Application\\brave.exe",
          browser_args: ["--user-data-dir=C:\\tmp", "--remote-debugging-port=9222"],
        }),
      /Refusing --remote-debugging-port/,
    );
  });

  it("validates Windows token file against reparse points and wider ACLs", () => {
    const valid_icacls = [
      "C:\\Users\\tester\\AppData\\Local\\browser-companion-mcp\\c1\\brave\\cdp.token DESKTOP\\tester:(F)",
      "                                                                                   NT AUTHORITY\\SYSTEM:(F)",
      "                                                                                   NT AUTHORITY\\NETWORK:(N)",
      "                                                                                   NT AUTHORITY\\ANONYMOUS LOGON:(N)",
      "Successfully processed 1 files; Failed processing 0 files",
    ].join("\r\n");
    assert.equal(parse_icacls_owner_only(valid_icacls, ["DESKTOP\\tester"]), true);

    const wider_everyone = valid_icacls.replace("NT AUTHORITY\\NETWORK:(N)", "Everyone:(R)");
    assert.equal(parse_icacls_owner_only(wider_everyone, ["DESKTOP\\tester"]), false);

    const wider_admins = valid_icacls.replace("NT AUTHORITY\\NETWORK:(N)", "BUILTIN\\Administrators:(F)");
    assert.equal(parse_icacls_owner_only(wider_admins, ["DESKTOP\\tester"]), false);

    const inherited_ace = "C:\\cdp.token DESKTOP\\tester:(I)(F)\r\nNT AUTHORITY\\SYSTEM:(I)(F)";
    assert.equal(parse_icacls_owner_only(inherited_ace, ["DESKTOP\\tester"]), false);

    const tok = "a".repeat(64);
    assert.equal(
      verify_windows_token_file("C:\\cdp.token", {
        lstat: () => ({ isFile: () => true, isSymbolicLink: () => false }),
        is_reparse_point: () => false,
        check_acl: () => true,
        read_text: () => tok + "\n",
      }),
      tok,
    );
    assert.equal(
      read_holder_token("C:\\cdp.token", {
        platform: "win32",
        windows_opts: {
          lstat: () => ({ isFile: () => true, isSymbolicLink: () => false }),
          is_reparse_point: () => false,
          check_acl: () => true,
          read_text: () => tok,
        },
      }),
      tok,
    );
    assert.throws(
      () =>
        verify_windows_token_file("C:\\cdp.token", {
          lstat: () => ({ isFile: () => true, isSymbolicLink: () => false }),
          is_reparse_point: () => true,
          check_acl: () => true,
          read_text: () => tok,
        }),
      /reparse point/,
    );
    assert.throws(
      () =>
        verify_windows_token_file("C:\\cdp.token", {
          lstat: () => ({ isFile: () => true, isSymbolicLink: () => false }),
          is_reparse_point: () => false,
          check_acl: () => false,
          read_text: () => tok,
        }),
      /ACL is too wide/,
    );
  });

  it("enforces Windows holder liveness fail-closed on missing or mismatched start time", () => {
    assert.equal(
      is_holder_process_alive(4242, "133800000000000000", undefined, undefined, {
        platform: "win32",
        is_pid_alive: () => true,
        verify_start_time: (_pid, st) => st === "133800000000000000",
      }),
      true,
    );
    assert.equal(
      is_holder_process_alive(4242, "133800000000000001", undefined, undefined, {
        platform: "win32",
        is_pid_alive: () => true,
        verify_start_time: () => false,
      }),
      false,
    );
    // Missing start time fails closed on win32
    assert.equal(
      is_holder_process_alive(4242, undefined, undefined, undefined, {
        platform: "win32",
        is_pid_alive: () => true,
        verify_start_time: () => true,
      }),
      false,
    );
    // cleanup_stale_holder_files skips rmSync on \.pipe paths
    assert.equal(
      cleanup_stale_holder_files({
        socket_path: "\\\\.\\pipe\\bcm-nonexistent-0123456789abcdef0123456789abcdef",
      }),
      true,
    );
  });

  it("keeps describe_transport text unchanged when flag is off and reports Windows pipe when on", () => {
    const off = describe_transport({ platform: "win32", is_firefox: false, use_pipe: false });
    assert.equal(off.transport, "websocket");
    assert.match(off.reason, /Windows has no Unix-socket pipe holder/);

    const on = describe_transport({ platform: "win32", is_firefox: false, use_pipe: true });
    assert.equal(on.transport, "pipe");
    assert.match(on.reason, /Windows named-pipe holder/);

    const ff = describe_transport({ platform: "win32", is_firefox: true, use_pipe: false });
    assert.equal(ff.transport, "websocket");
    assert.match(ff.reason, /Firefox uses WebDriver BiDi/);
  });

  it("brokers READY, ERROR, browser data, client data, and SHUTDOWN frames with a mock helper", async () => {
    function make_mock_proc() {
      const stdin = new PassThrough();
      const stdout = new PassThrough();
      const stderr = new PassThrough();
      const ev = new EventEmitter() as EventEmitter & {
        stdin: PassThrough;
        stdout: PassThrough;
        stderr: PassThrough;
        killed: boolean;
        kill: () => boolean;
      };
      ev.stdin = stdin;
      ev.stdout = stdout;
      ev.stderr = stderr;
      ev.killed = false;
      ev.kill = () => {
        ev.killed = true;
        ev.emit("exit", 0);
        return true;
      };
      return ev;
    }

    // 1. Fail-closed on helper ERROR frame (e.g., pipe name collision or DACL mismatch)
    const err_proc = make_mock_proc();
    const err_broker = new WindowsPipeBroker(
      "C:\\bcm-win-pipe-helper.exe",
      {
        pipe_name: "\\\\.\\pipe\\bcm-c1-brave-0123456789abcdef0123456789abcdef",
        holder_dir: "C:\\Users\\t\\AppData\\Local\\browser-companion-mcp\\c1\\brave",
        token_path: "C:\\Users\\t\\AppData\\Local\\browser-companion-mcp\\c1\\brave\\cdp.token",
        token_data: "a".repeat(64) + "\n",
        browser_bin: "C:\\brave.exe",
        browser_args: ["--remote-debugging-pipe"],
      },
      { spawn_fn: () => err_proc },
    );
    err_proc.stdout.write(encode_helper_frame(HELPER_FRAME_ERROR, "Named pipe DACL read-back verification failed"));
    await assert.rejects(err_broker.ready, /DACL read-back verification failed/);

    // 2. Full READY + browser/client data round-trip + SHUTDOWN
    const ok_proc = make_mock_proc();
    const stdin_decoder = new HelperFrameDecoder();
    const sent_types: number[] = [];
    const sent_payloads: Buffer[] = [];
    ok_proc.stdin.on("data", (chunk: Buffer) => {
      for (const f of stdin_decoder.push(chunk)) {
        sent_types.push(f.type);
        sent_payloads.push(f.payload);
      }
    });

    const broker = new WindowsPipeBroker(
      "C:\\bcm-win-pipe-helper.exe",
      {
        pipe_name: "\\\\.\\pipe\\bcm-c1-brave-0123456789abcdef0123456789abcdef",
        holder_dir: "C:\\Users\\t\\AppData\\Local\\browser-companion-mcp\\c1\\brave",
        token_path: "C:\\Users\\t\\AppData\\Local\\browser-companion-mcp\\c1\\brave\\cdp.token",
        token_data: "b".repeat(64) + "\n",
        browser_bin: "C:\\brave.exe",
        browser_args: ["--no-first-run"],
      },
      { spawn_fn: () => ok_proc },
    );

    ok_proc.stdout.write(
      encode_helper_frame(
        HELPER_FRAME_READY,
        JSON.stringify({ ok: true, browser_pid: 9876, browser_start_time: "133812345678900000" }),
      ),
    );
    const ready = await broker.ready;
    assert.equal(ready.browser_pid, 9876);
    assert.equal(ready.browser_start_time, "133812345678900000");

    // Client connects and exchanges data
    const client_chunks: string[] = [];
    let client_closed = false;
    broker.on_client((stream) => {
      stream.on("data", (d: Buffer) => {
        client_chunks.push(d.toString("utf8"));
        stream.write("reply-from-holder\0");
      });
      stream.on("close", () => { client_closed = true; });
    });

    ok_proc.stdout.write(encode_helper_frame(HELPER_FRAME_CLIENT_OPEN));
    ok_proc.stdout.write(encode_helper_frame(HELPER_FRAME_CLIENT_DATA, "hello-token\0"));
    await new Promise((r) => setTimeout(r, 20));

    // Browser sends CDP data
    const browser_chunks: string[] = [];
    broker.from_browser.on("data", (d: Buffer) => browser_chunks.push(d.toString("utf8")));
    ok_proc.stdout.write(encode_helper_frame(HELPER_FRAME_BROWSER_DATA, "{\"id\":1}\0"));
    broker.to_browser.write("{\"id\":1,\"method\":\"Browser.getVersion\"}\0");
    await new Promise((r) => setTimeout(r, 20));

    let exit_code: number | undefined;
    broker.on_browser_exit((c) => { exit_code = c; });
    const exit_buf = Buffer.alloc(4);
    exit_buf.writeUInt32BE(0, 0);
    ok_proc.stdout.write(encode_helper_frame(HELPER_FRAME_CLIENT_CLOSE));
    ok_proc.stdout.write(encode_helper_frame(HELPER_FRAME_BROWSER_EXIT, exit_buf));

    await new Promise((r) => setTimeout(r, 30));
    assert.deepEqual(client_chunks, ["hello-token\0"]);
    assert.equal(client_closed, true);
    assert.deepEqual(browser_chunks, ["{\"id\":1}\0"]);
    assert.equal(exit_code, 0);
    assert.ok(sent_types.includes(HELPER_FRAME_CLIENT_DATA));
    assert.ok(sent_types.includes(HELPER_FRAME_BROWSER_DATA));

    broker.shutdown();
    await new Promise((r) => setTimeout(r, 20));
    assert.ok(sent_types.includes(HELPER_FRAME_SHUTDOWN));
    assert.equal(ok_proc.killed, true);
  });
});
