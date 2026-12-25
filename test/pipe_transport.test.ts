import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import net, { AddressInfo } from "node:net";
import os from "node:os";
import path from "node:path";
import { PassThrough } from "node:stream";
import { CdpClient } from "../src/cdp.js";
import { loadConfig } from "../src/config.js";
import { Companion } from "../src/companion.js";
import { findBrowserBinary } from "../src/discovery.js";
import { ensure_and_verify_holder_dir, is_holder_process_alive, read_holder_token } from "../src/pipe-holder.js";

test("AG-INC-024 (unit): PipeCdpClient speaks NUL-delimited JSON-RPC over fds 3/4, handles chunked frames and events", async () => {
  const toBrowser = new PassThrough();
  const fromBrowser = new PassThrough();
  const client = CdpClient.fromPipe(toBrowser, fromBrowser);
  assert.equal(client.transport, "pipe");

  const received: any[] = [];
  let buf = "";
  toBrowser.on("data", (chunk: Buffer) => {
    buf += chunk.toString("utf8");
    const parts = buf.split("\0");
    buf = parts.pop()!;
    for (const p of parts) {
      const msg = JSON.parse(p);
      received.push(msg);
      const reply = JSON.stringify({ id: msg.id, result: { product: "MockChrome/1.0", echo: msg.params } }) + "\0";
      fromBrowser.write(reply.slice(0, 12));
      fromBrowser.write(reply.slice(12));
    }
  });

  const events: any[] = [];
  client.onEvent((method, params, sessionId) => events.push({ method, params, sessionId }));

  const res = await client.send("Browser.getVersion", { a: 1 });
  assert.equal(res.product, "MockChrome/1.0");
  assert.deepEqual(res.echo, { a: 1 });
  assert.equal(received[0].method, "Browser.getVersion");

  fromBrowser.write(JSON.stringify({ method: "Target.targetCreated", params: { targetId: "T1" }, sessionId: "S1" }) + "\0");
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(events.length, 1);
  assert.equal(events[0].method, "Target.targetCreated");
  assert.equal(events[0].sessionId, "S1");

  client.close();
  assert.equal(client.isClosed, true);
  await assert.rejects(() => client.send("Browser.getVersion"), /closed/i);
});

test("AG-INC-024 (unit): ensure_and_verify_holder_dir refuses wrong permissions (0755) and symlinks", { skip: process.platform === "win32" && "Unix-socket holder is not used on Windows" }, () => {
  const parent = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-holder-dir-"));
  fs.chmodSync(parent, 0o700);
  try {
    const bad_mode_dir = path.join(parent, "bad-mode");
    fs.mkdirSync(bad_mode_dir, { mode: 0o755 });
    fs.chmodSync(bad_mode_dir, 0o755);
    assert.throws(() => ensure_and_verify_holder_dir(bad_mode_dir), /mode 0755/);

    const real_target = path.join(parent, "real-target");
    fs.mkdirSync(real_target, { mode: 0o700 });
    const symlink_dir = path.join(parent, "sym-dir");
    fs.symlinkSync(real_target, symlink_dir);
    assert.throws(() => ensure_and_verify_holder_dir(symlink_dir), /not a real directory/);

    const good_dir = path.join(parent, "good-dir");
    ensure_and_verify_holder_dir(good_dir);
    const st = fs.lstatSync(good_dir);
    assert.equal(st.mode & 0o777, 0o700);
  } finally {
    fs.rmSync(parent, { recursive: true, force: true });
  }
});

let hasChrome = false;
try { findBrowserBinary("/usr/bin/google-chrome"); hasChrome = true; } catch { hasChrome = false; }

function pid_alive(pid: number): boolean {
  try { process.kill(pid, 0); return true; } catch { return false; }
}

test("AG-INC-024 Option B (live Chrome E2E): detached pipe holder survives companion restart, cleans up sessions, enforces socket/token/single-client/ownership, and leaves zero TCP ports or orphans", { skip: (process.platform === "win32" && "Unix-socket holder is not used on Windows") || (!hasChrome && "Chrome not installed"), timeout: 90_000 }, async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-pipe-holder-e2e-"));
  const srv = http.createServer((req, res) => {
    res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
    if (req.url === "/page2") {
      res.end("<!doctype html><html><head><title>Page Two</title></head><body><h1>Reconnected navigation works</h1></body></html>");
    } else {
      res.end("<!doctype html><html><head><title>Pipe Holder E2E</title></head><body><h1>Hello over detached pipe holder</h1></body></html>");
    }
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", () => r()));
  const baseUrl = `http://127.0.0.1:${(srv.address() as AddressInfo).port}/`;

  const cfg1 = loadConfig({ profileDir: dir, headless: true, browser: "/usr/bin/google-chrome" }, {});
  const comp1 = new Companion(cfg1);

  let holder_pid: number | undefined;
  let browser_pid: number | undefined;
  let socket_path: string | undefined;
  let token_path: string | undefined;

  try {
    // 1. Launch via companion 1 (pipe mode default -> detached pipe holder)
    const launched = await comp1.launch({ headless: true });
    assert.equal(launched.launched, true);
    assert.equal(launched.transport, "pipe");
    assert.equal(launched.port, 0);
    assert.equal(launched.cdpHost, null);
    assert.equal(launched.companionId, comp1.companion_id);

    const marker = comp1.browser.readMarker()!;
    assert.ok(marker, "instance marker must exist");
    browser_pid = marker.pid;
    holder_pid = marker.holderPid;
    socket_path = marker.socketPath;
    token_path = marker.tokenPath;
    assert.ok(browser_pid > 0);
    assert.ok(holder_pid && holder_pid > 0, "marker must record holderPid");
    assert.ok(marker.holderStartTime, "marker must record holderStartTime");
    assert.ok(socket_path && fs.existsSync(socket_path), "cdp.sock must exist");
    assert.ok(token_path && fs.existsSync(token_path), "cdp.token must exist");

    // 2. Verify folder mode 0700 and socket/token mode 0600
    assert.equal(fs.lstatSync(path.dirname(socket_path)).mode & 0o777, 0o700, "socket folder must be 0700");
    assert.equal(fs.lstatSync(socket_path).mode & 0o777, 0o600, "cdp.sock must be 0600");
    assert.equal(fs.lstatSync(token_path).mode & 0o777, 0o600, "cdp.token must be 0600");

    // 3. Verify browser has --remote-debugging-pipe and ZERO listening TCP port
    if (process.platform === "linux") {
      const cmdline = fs.readFileSync(`/proc/${browser_pid}/cmdline`, "utf8").split("\0").join(" ");
      assert.ok(cmdline.includes("--remote-debugging-pipe"));
      assert.ok(!cmdline.includes("--remote-debugging-port"));
      try {
        const ss = execFileSync("ss", ["-ltnp"], { encoding: "utf8", timeout: 3000 });
        assert.ok(!ss.includes(`pid=${browser_pid},`), `Browser PID ${browser_pid} must not listen on any TCP port`);
      } catch {
        // ss unavailable in minimal container -> cmdline check already proved no --remote-debugging-port
      }
    }

    // 4. Open a tab and read it (this attaches a CDP session in Chromium!)
    const tab = (await comp1.openTab({ url: baseUrl, tag: "holder-test" })) as any;
    assert.ok(tab.targetId);
    const page1 = (await comp1.extractPage(tab.targetId, {})) as any;
    assert.equal(page1.title, "Pipe Holder E2E");
    assert.ok(String(page1.text).includes("Hello over detached pipe holder"));

    // 5. Security checks while comp1 is attached:
    // 5a. Wrong token is dropped immediately
    await assert.rejects(
      () => CdpClient.connectPipeSocket(socket_path!, "0".repeat(64), 2000),
      /closed|rejected/i,
      "client with wrong token must be dropped",
    );
    // 5b. No token at all (raw socket sending CDP directly) is dropped
    await new Promise<void>((resolve, reject) => {
      const raw = net.createConnection(socket_path!);
      const timer = setTimeout(() => { raw.destroy(); reject(new Error("unauthenticated client was not dropped")); }, 3000);
      raw.once("connect", () => raw.write('{"id":1,"method":"Browser.getVersion"}\0'));
      raw.once("close", () => { clearTimeout(timer); resolve(); });
      raw.once("error", () => { clearTimeout(timer); resolve(); });
    });
    // 5c. Second authenticated client is refused while comp1 is attached
    const real_token = read_holder_token(token_path);
    await assert.rejects(
      () => CdpClient.connectPipeSocket(socket_path!, real_token, 2000),
      /busy|already attached/i,
      "second client must be refused while one is attached",
    );

    // 5d. Foreign companion with a DIFFERENT companionId cannot adopt or stop the holder
    const foreign_cfg = loadConfig({ profileDir: dir, headless: true, browser: "/usr/bin/google-chrome", companionId: "11111111-1111-4111-8111-111111111111" }, {});
    const foreign_comp = new Companion(foreign_cfg);
    assert.equal(await foreign_comp.browser.findRunning(), undefined, "foreign companionId must not see/adopt holder");
    const foreign_stop = (await foreign_comp.stop()) as any;
    assert.equal(foreign_stop.stopped, false, "foreign companionId must not stop holder");
    assert.equal(pid_alive(browser_pid), true, "browser must still be alive after foreign stop attempt");
    assert.equal(is_holder_process_alive(holder_pid, marker.holderStartTime, comp1.companion_id), true);

    // 6. Simulate companion 1 exiting / disconnecting -> browser AND holder MUST stay open!
    comp1.disconnectAll();
    await new Promise((r) => setTimeout(r, 400));
    assert.equal(pid_alive(browser_pid), true, "browser must survive companion disconnect/exit");
    assert.equal(is_holder_process_alive(holder_pid, marker.holderStartTime, comp1.companion_id), true, "holder must stay alive");

    // 7. Start companion 2 on the same profile folder -> reconnects to SAME browser, SAME tabs, cleans up stale sessions!
    const cfg2 = loadConfig({ profileDir: dir, headless: true, browser: "/usr/bin/google-chrome" }, {});
    const comp2 = new Companion(cfg2);
    assert.equal(comp2.companion_id, comp1.companion_id);

    const relaunched = await comp2.launch({ headless: true });
    assert.equal(relaunched.reused, true, "companion 2 must reuse the running pipe-holder browser");
    assert.equal(relaunched.pid, browser_pid, "must reconnect to the exact same browser PID");

    const tabs = (await comp2.listOwnedTabs()) as any;
    assert.ok((tabs.tabs ?? tabs.ownedTabs).some((t: any) => t.targetId === tab.targetId), "owned tab must survive reconnect");

    // Tab actions MUST work on the VERY FIRST try after reconnect!
    const page_after_reconnect = (await comp2.extractPage(tab.targetId, {})) as any;
    assert.equal(page_after_reconnect.title, "Pipe Holder E2E");
    await comp2.navigateTab(tab.targetId, baseUrl + "page2");
    const page2 = (await comp2.extractPage(tab.targetId, {})) as any;
    assert.equal(page2.title, "Page Two");
    assert.ok(String(page2.text).includes("Reconnected navigation works"));

    // AG-INC-025 screenshot confinement still works after reconnect
    const shot = await comp2.screenshot(tab.targetId, { savePath: "pipe-shot.png" });
    assert.equal(shot.meta.savedTo, path.join(fs.realpathSync(path.join(dir, "screenshots")), "pipe-shot.png"));
    assert.ok(fs.existsSync(shot.meta.savedTo as string));
    await assert.rejects(() => comp2.screenshot(tab.targetId, { savePath: "../escape.png" }), /outside the companion screenshots folder/i);

    // 8. stop_browser closes BOTH browser and holder and removes socket + token
    const stopped = (await comp2.stop()) as any;
    assert.equal(stopped.stopped, true);
    await new Promise((r) => setTimeout(r, 400));
    assert.equal(pid_alive(browser_pid), false, "browser must exit on stop_browser");
    assert.equal(pid_alive(holder_pid), false, "holder must exit on stop_browser");
    assert.equal(fs.existsSync(socket_path), false, "cdp.sock must be removed on stop_browser");
    assert.equal(fs.existsSync(token_path), false, "cdp.token must be removed on stop_browser");
  } finally {
    try { await comp1.stop(); } catch { /* ignore */ }
    if (holder_pid && pid_alive(holder_pid)) { try { process.kill(holder_pid, "SIGKILL"); } catch { /* ignore */ } }
    if (browser_pid && pid_alive(browser_pid)) { try { process.kill(browser_pid, "SIGKILL"); } catch { /* ignore */ } }
    if (socket_path) { try { fs.rmSync(socket_path, { force: true }); } catch { /* ignore */ } }
    if (token_path) { try { fs.rmSync(token_path, { force: true }); } catch { /* ignore */ } }
    srv.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("AG-INC-024 Option B (live Chrome E2E): SIGKILLing holder ends browser cleanly; next start removes stale socket only after proving holder is gone", { skip: (process.platform === "win32" && "Unix-socket holder is not used on Windows") || (!hasChrome && "Chrome not installed"), timeout: 60_000 }, async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-pipe-kill-e2e-"));
  const cfg = loadConfig({ profileDir: dir, headless: true, browser: "/usr/bin/google-chrome" }, {});
  const comp1 = new Companion(cfg);
  let holder_pid: number | undefined;
  let browser_pid: number | undefined;
  let socket_path: string | undefined;
  let token_path: string | undefined;

  try {
    await comp1.launch({ headless: true });
    const marker = comp1.browser.readMarker()!;
    holder_pid = marker.holderPid!;
    browser_pid = marker.pid;
    socket_path = marker.socketPath!;
    token_path = marker.tokenPath!;
    comp1.disconnectAll();

    // SIGKILL the holder -> browser receives pipe EOF and exits cleanly; stale socket remains on disk
    process.kill(holder_pid, "SIGKILL");
    const deadline = Date.now() + 8_000;
    while (Date.now() < deadline && (pid_alive(holder_pid) || pid_alive(browser_pid))) {
      await new Promise((r) => setTimeout(r, 100));
    }
    assert.equal(pid_alive(holder_pid), false, "holder must be dead after SIGKILL");
    assert.equal(pid_alive(browser_pid), false, "browser must exit cleanly when holder dies (pipe EOF)");
    assert.equal(fs.existsSync(socket_path), true, "stale socket remains after SIGKILL until next start proves holder gone");

    // Companion 2 starts -> proves old holder is dead, cleans stale socket, launches fresh browser cleanly
    const comp2 = new Companion(loadConfig({ profileDir: dir, headless: true, browser: "/usr/bin/google-chrome" }, {}));
    const fresh = await comp2.launch({ headless: true });
    assert.equal(fresh.reused, false);
    assert.notEqual(fresh.pid, browser_pid);

    const stopped = (await comp2.stop()) as any;
    assert.equal(stopped.stopped, true);
    assert.equal(fs.existsSync(socket_path), false);
    assert.equal(fs.existsSync(token_path), false);
  } finally {
    try { await comp1.stop(); } catch { /* ignore */ }
    if (holder_pid && pid_alive(holder_pid)) { try { process.kill(holder_pid, "SIGKILL"); } catch { /* ignore */ } }
    if (browser_pid && pid_alive(browser_pid)) { try { process.kill(browser_pid, "SIGKILL"); } catch { /* ignore */ } }
    if (socket_path) { try { fs.rmSync(socket_path, { force: true }); } catch { /* ignore */ } }
    if (token_path) { try { fs.rmSync(token_path, { force: true }); } catch { /* ignore */ } }
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
