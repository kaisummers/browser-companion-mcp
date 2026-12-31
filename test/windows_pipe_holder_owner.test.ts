import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import { PassThrough } from "node:stream";
import { describe, it } from "node:test";
import { accept_windows_holder_owner, WindowsPipeBroker } from "../src/windows_pipe_holder.js";

const USER = "S-1-5-21-1000-1000-1000-1001";
const ADMINS = "S-1-5-32-544";
const OTHER = "S-1-5-21-9-9-9-9";

describe("AG-CR-185 holder owner acceptance", () => {
  it("accepts the current user SID", () => {
    assert.equal(accept_windows_holder_owner({
      owner_sid: USER,
      user_sid: USER,
      token_owner_sid: ADMINS,
      token_owner_enabled_group: true,
    }), "user");
  });

  it("accepts the token default owner when it is an enabled group", () => {
    assert.equal(accept_windows_holder_owner({
      owner_sid: ADMINS,
      user_sid: USER,
      token_owner_sid: ADMINS,
      token_owner_enabled_group: true,
    }), "default_owner");
  });

  it("refuses the token default owner when that group is not enabled, and refuses any other SID", () => {
    assert.equal(accept_windows_holder_owner({
      owner_sid: ADMINS,
      user_sid: USER,
      token_owner_sid: ADMINS,
      token_owner_enabled_group: false,
    }), "refuse");
    assert.equal(accept_windows_holder_owner({
      owner_sid: OTHER,
      user_sid: USER,
      token_owner_sid: ADMINS,
      token_owner_enabled_group: true,
    }), "refuse");
  });
});

describe("AG-CR-185 helper stderr reason", () => {
  it("includes captured helper stderr in the exited-before-ready error", async () => {
    const stdin = new PassThrough();
    const stdout = new PassThrough();
    const stderr = new PassThrough();
    const proc = new EventEmitter() as EventEmitter & {
      stdin: PassThrough;
      stdout: PassThrough;
      stderr: PassThrough;
      kill: () => boolean;
    };
    proc.stdin = stdin;
    proc.stdout = stdout;
    proc.stderr = stderr;
    proc.kill = () => true;

    const broker = new WindowsPipeBroker(
      "C:\\bcm-win-pipe-helper.exe",
      {
        pipe_name: "\\\\.\\pipe\\bcm-c1-edge-0123456789abcdef0123456789abcdef",
        holder_dir: "C:\\holder\\browser-companion-mcp\\c1\\edge",
        token_path: "C:\\holder\\browser-companion-mcp\\c1\\edge\\cdp.token",
        token_data: "a".repeat(64) + "\n",
        browser_bin: "C:\\edge.exe",
        browser_args: ["--remote-debugging-pipe"],
      },
      { spawn_fn: () => proc as never },
    );
    const reason = "bcm_win_pipe_helper: holder_directory: directory owner is neither the current user nor this token's enabled default owner (win32 error 5)";
    stderr.write(reason + "\n");
    proc.emit("exit", 14);
    proc.emit("close", 14);
    await assert.rejects(broker.ready, (err: Error) => {
      assert.match(err.message, /exited before ready \(code 14\)/);
      assert.match(err.message, /holder_directory/);
      assert.match(err.message, /win32 error 5/);
      return true;
    });
  });
});

describe("AG-CR-185 collision error and stale stop cleanup", () => {
  it("surfaces the duplicate-pipe collision message from the helper", async () => {
    const { encode_helper_frame, HELPER_FRAME_ERROR } = await import("../src/windows_pipe_holder.js");
    const stdin = new PassThrough();
    const stdout = new PassThrough();
    const stderr = new PassThrough();
    const proc = new EventEmitter() as EventEmitter & {
      stdin: PassThrough;
      stdout: PassThrough;
      stderr: PassThrough;
      kill: () => boolean;
    };
    proc.stdin = stdin;
    proc.stdout = stdout;
    proc.stderr = stderr;
    proc.kill = () => true;

    const broker = new WindowsPipeBroker(
      "C:\\bcm-win-pipe-helper.exe",
      {
        pipe_name: "\\\\.\\pipe\\bcm-c1-chrome-0123456789abcdef0123456789abcdef",
        holder_dir: "C:\\holder\\browser-companion-mcp\\c1\\chrome",
        token_path: "C:\\holder\\browser-companion-mcp\\c1\\chrome\\cdp.token",
        token_data: "a".repeat(64) + "\n",
        browser_bin: "C:\\chrome.exe",
        browser_args: ["--remote-debugging-pipe"],
      },
      { spawn_fn: () => proc as never },
    );
    const msg = "pipe name already in use by another holder (collision); refusing to start";
    stdout.write(encode_helper_frame(HELPER_FRAME_ERROR, msg));
    await assert.rejects(broker.ready, /pipe name already in use by another holder \(collision\)/);
  });

  it("stop cleans up stale marker and cdp.token when the recorded browser and holder are dead", async () => {
    const fs = await import("node:fs");
    const os = await import("node:os");
    const path = await import("node:path");
    const { BrowserManager } = await import("../src/browser.js");
    const { loadConfig } = await import("../src/config.js");

    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-185-stale-stop-"));
    const profile_dir = path.join(dir, "profile");
    fs.mkdirSync(profile_dir, { recursive: true });
    const token_path = path.join(dir, "holder", "cdp.token");
    fs.mkdirSync(path.dirname(token_path), { recursive: true });
    fs.writeFileSync(token_path, "c".repeat(64) + "\n");
    const marker_path = path.join(profile_dir, "browser-companion-instance.json");
    fs.writeFileSync(marker_path, JSON.stringify({
      pid: 999999,
      port: 0,
      profileDir: profile_dir,
      browserBin: "C:\\chrome.exe",
      headless: true,
      startedAt: new Date().toISOString(),
      protocol: "cdp",
      transport: "pipe",
      companionId: "cid-stale-stop",
      holderPid: 999998,
      socketPath: "\\\\.\\pipe\\bcm-cid-stale-stop-chrome-0123456789abcdef0123456789abcdef",
      tokenPath: token_path,
    }));
    try {
      const cfg = loadConfig({ profileDir: profile_dir, browser: "C:\\chrome.exe", companionId: "cid-stale-stop" }, {});
      const mgr = new BrowserManager(cfg, {
        platform: "win32",
        isAlive: () => false,
        holder_endpoint_present: async () => false,
      });
      const res = await mgr.stop();
      assert.equal(res.stopped, false);
      assert.match(res.message, /not running/i);
      assert.match(res.message, /cleaned stale/i);
      assert.equal(fs.existsSync(token_path), false, "stale cdp.token removed");
      assert.equal(fs.existsSync(marker_path), false, "stale marker removed");
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
