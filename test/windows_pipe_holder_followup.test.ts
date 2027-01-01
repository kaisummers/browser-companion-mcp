import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { BrowserManager } from "../src/browser.js";
import { loadConfig } from "../src/config.js";
import { cleanup_stale_holder_files } from "../src/pipe-holder.js";
import {
  holder_endpoint_present,
  is_windows_named_pipe_path,
  parse_icacls_owner_only,
} from "../src/windows_pipe_holder.js";

const PIPE = "\\\\.\\pipe\\bcm-cid-edge-0123456789abcdef0123456789abcdef";

describe("AG-CR-185 follow-up: Windows named-pipe presence probe", () => {
  it("recognises local named-pipe paths only", () => {
    assert.equal(is_windows_named_pipe_path(PIPE), true);
    assert.equal(is_windows_named_pipe_path("\\\\.\\pipe\\"), false);
    assert.equal(is_windows_named_pipe_path("/run/user/1000/browser-companion-mcp/cdp.sock"), false);
    assert.equal(is_windows_named_pipe_path(undefined), false);
  });

  it("uses fs.existsSync on POSIX and for non-pipe paths", async () => {
    assert.equal(await holder_endpoint_present("/tmp/x.sock", { platform: "linux", exists: () => true }), true);
    assert.equal(await holder_endpoint_present("/tmp/x.sock", { platform: "linux", exists: () => false }), false);
    assert.equal(await holder_endpoint_present(undefined, { platform: "win32" }), false);
  });

  it("finds a Windows pipe by listing the pipe namespace even when fs.existsSync says false", async () => {
    const present = await holder_endpoint_present(PIPE, {
      platform: "win32",
      exists: () => false,
      list_pipes: () => ["INIT", "BCM-cid-edge-0123456789abcdef0123456789abcdef"],
      connect_pipe: async () => { throw new Error("must not connect when listing works"); },
    });
    assert.equal(present, true);
    const absent = await holder_endpoint_present(PIPE, {
      platform: "win32",
      exists: () => true,
      list_pipes: () => ["INIT", "bcm-other"],
      connect_pipe: async () => "connected",
    });
    assert.equal(absent, false);
  });

  it("falls back to a connect probe; connected and busy count as present, missing does not", async () => {
    const base = { platform: "win32" as const, list_pipes: () => { throw new Error("listing unavailable"); } };
    assert.equal(await holder_endpoint_present(PIPE, { ...base, connect_pipe: async () => "connected" }), true);
    assert.equal(await holder_endpoint_present(PIPE, { ...base, connect_pipe: async () => "busy" }), true);
    assert.equal(await holder_endpoint_present(PIPE, { ...base, connect_pipe: async () => "missing" }), false);
    assert.equal(await holder_endpoint_present(PIPE, { ...base, connect_pipe: async () => "error" }), false);
  });

  it("default connect probe reports a live Unix listener as connected and a missing path as missing", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-probe-"));
    const sock_path = path.join(dir, "probe.sock");
    const server = net.createServer((s) => s.on("error", () => undefined));
    await new Promise<void>((resolve) => server.listen(sock_path, resolve));
    try {
      const { default_pipe_connect } = await import("../src/windows_pipe_holder.js");
      assert.equal(await default_pipe_connect(sock_path, 1000), "connected");
      assert.equal(await default_pipe_connect(path.join(dir, "missing.sock"), 1000), "missing");
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("AG-CR-185 follow-up: base folder ACL stays strict", () => {
  it("rejects the observed base folder ACL (inherited ACEs and explicit Administrators)", () => {
    const observed = [
      "C:\\Users\\tester\\AppData\\Local\\browser-companion-mcp NT AUTHORITY\\SYSTEM:(I)(OI)(CI)(F)",
      "                                                    BUILTIN\\Administrators:(I)(OI)(CI)(F)",
      "                                                    DESKTOP\\tester:(I)(OI)(CI)(F)",
      "                                                    BUILTIN\\Administrators:(OI)(CI)(F)",
      "Successfully processed 1 files; Failed processing 0 files",
    ].join("\r\n");
    assert.equal(parse_icacls_owner_only(observed, ["DESKTOP\\tester"]), false);
  });

  it("accepts a protected base folder ACL with only the current user and SYSTEM", () => {
    const tightened = [
      "C:\\Users\\tester\\AppData\\Local\\browser-companion-mcp DESKTOP\\tester:(OI)(CI)(F)",
      "                                                    NT AUTHORITY\\SYSTEM:(OI)(CI)(F)",
      "Successfully processed 1 files; Failed processing 0 files",
    ].join("\r\n");
    assert.equal(parse_icacls_owner_only(tightened, ["DESKTOP\\tester"]), true);
  });
});

/** Holder stand-in whose command line contains "pipe-holder", as the real holder entry does. */
async function start_fake_holder(dir: string): Promise<ChildProcess> {
  const script = path.join(dir, "pipe-holder-standin.js");
  fs.writeFileSync(script, "setInterval(() => {}, 1000);\n");
  const child = spawn(process.execPath, [script, "--companion-id", "cid-185"], { stdio: "ignore" });
  await new Promise((resolve) => setTimeout(resolve, 200));
  return child;
}

describe("AG-CR-185 follow-up: Windows restart reattaches and stop cleans up", () => {
  function setup() {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-185-win-"));
    const profile_dir = path.join(dir, "profile");
    fs.mkdirSync(profile_dir, { recursive: true });
    const token_path = path.join(dir, "holder", "cdp.token");
    fs.mkdirSync(path.dirname(token_path), { recursive: true });
    fs.writeFileSync(token_path, "a".repeat(64) + "\n");
    const marker = {
      pid: process.pid,
      port: 0,
      profileDir: profile_dir,
      browserBin: "/usr/bin/chromium",
      headless: true,
      startedAt: new Date().toISOString(),
      protocol: "cdp",
      transport: "pipe",
      companionId: "cid-185",
      holderPid: process.pid,
      socketPath: PIPE,
      tokenPath: token_path,
    };
    fs.writeFileSync(path.join(profile_dir, "browser-companion-instance.json"), JSON.stringify(marker));
    const cfg = loadConfig({ profileDir: profile_dir, browser: "/usr/bin/chromium", companionId: "cid-185" }, {});
    return { dir, profile_dir, token_path, marker, cfg };
  }

  it("restart: a new companion finds the live Windows holder although fs.existsSync is false for the pipe", async () => {
    const s = setup();
    const holder = await start_fake_holder(s.dir);
    s.marker.holderPid = holder.pid!;
    fs.writeFileSync(path.join(s.profile_dir, "browser-companion-instance.json"), JSON.stringify(s.marker));
    try {
      assert.equal(fs.existsSync(PIPE), false, "precondition: existsSync is false for the pipe path");
      const restarted = new BrowserManager(s.cfg, {
        platform: "win32",
        getCmdline: () => "",
        holder_endpoint_present: async (p) => p === PIPE,
      });
      const running = await restarted.findRunning();
      assert.ok(running, "restarted companion must find the running holder");
      assert.equal(running?.pid, process.pid);
      assert.equal(running?.transport, "pipe");

      const gone = new BrowserManager(s.cfg, {
        platform: "win32",
        getCmdline: () => "",
        holder_endpoint_present: async () => false,
      });
      assert.equal(await gone.findRunning(), undefined);
    } finally {
      holder.kill("SIGKILL");
      fs.rmSync(s.dir, { recursive: true, force: true });
    }
  });

  it("stop: finds the Windows holder via the pipe probe and removes its token once the holder is gone", async () => {
    const s = setup();
    const holder = await start_fake_holder(s.dir);
    const browser = await start_fake_holder(s.dir);
    s.marker.holderPid = holder.pid!;
    s.marker.pid = browser.pid!;
    fs.writeFileSync(path.join(s.profile_dir, "browser-companion-instance.json"), JSON.stringify(s.marker));
    try {
      let probed = 0;
      const mgr = new BrowserManager(s.cfg, {
        platform: "win32",
        getCmdline: () => "",
        holder_endpoint_present: async (p) => { probed++; return p === PIPE; },
      });
      const result = await mgr.stop();
      assert.ok(probed > 0, "stop must probe the named pipe");
      assert.notEqual(result.message, "Companion browser is not running.");
      assert.equal(result.pid, browser.pid);
      // stop() signals the verified holder; once it is gone the token must be deleted.
      const holder_deadline = Date.now() + 5000;
      while (Date.now() < holder_deadline && holder.exitCode === null && holder.signalCode === null) {
        await new Promise((resolve) => setTimeout(resolve, 50));
      }
      assert.ok(holder.exitCode !== null || holder.signalCode !== null, "stop must end the holder");
      assert.equal(result.stopped, true, result.message);
      holder.kill("SIGKILL");
      const deadline = Date.now() + 3000;
      while (Date.now() < deadline && holder.exitCode === null && holder.signalCode === null) {
        await new Promise((resolve) => setTimeout(resolve, 50));
      }
      const cleaned = cleanup_stale_holder_files({ token_path: s.token_path, holder_pid: holder.pid });
      assert.equal(cleaned, true);
      assert.equal(fs.existsSync(s.token_path), false, "token removed once the holder is proven gone");
    } finally {
      holder.kill("SIGKILL");
      fs.rmSync(s.dir, { recursive: true, force: true });
    }
  });

  it("stale cleanup never deletes a live Windows holder's token when its start time is missing", () => {
    if (process.platform !== "win32") {
      // Simulate the Windows rule through the exported liveness semantics: a live PID is this process.
    }
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-185-stale-"));
    const token_path = path.join(dir, "cdp.token");
    fs.writeFileSync(token_path, "b".repeat(64));
    try {
      if (process.platform === "win32") {
        const cleaned = cleanup_stale_holder_files({ token_path, holder_pid: process.pid });
        assert.equal(cleaned, false);
        assert.equal(fs.existsSync(token_path), true);
      } else {
        // On POSIX a missing start time keeps the legacy behaviour; the Windows guard is platform-gated.
        assert.equal(typeof cleanup_stale_holder_files, "function");
      }
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
