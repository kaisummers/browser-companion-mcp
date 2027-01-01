import "./stub_launch_identity_gate.js";
import { fileURLToPath as stub_file_url } from "node:url";
process.env.NODE_OPTIONS = [process.env.NODE_OPTIONS, "--import=" + stub_file_url(new URL("./stub_launch_identity_gate.js", import.meta.url))].filter(Boolean).join(" ");
import { fileURLToPath } from "node:url";
import { test } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { spawn } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import type net from "node:net";
import os from "node:os";
import path from "node:path";
import {
  assertDedicatedProfileDir,
  loadConfig,
  parseAllowedBrowsers,
  secondaryProfileDir,
} from "../src/config.js";
import {
  browserKeyFromBinary,
  detectInstalledBrowsers,
  familyFromBundleId,
  familyFromDesktopId,
  familyFromProgId,
  findBrowserBinaryForKey,
  isFirefoxBinary,
  resolveBrowserBinary,
} from "../src/discovery.js";
import {
  buildFirefoxLaunchArgs,
  clearStaleFirefoxProfileLock,
  clearStaleSessionState,
  firefoxIsolatedEnv,
  firefoxProfileWasUsed,
  inspectFirefoxProfileLock,
  readFirefoxLockPid,
  snapSafeFirefoxProfileDir,
  writeFirefoxUserPrefs,
  type BrowserHandle,
  type BrowserManager,
  type InstanceMarker,
} from "../src/browser.js";
import {
  BidiProtocolAdapter,
  deserializeRemoteValue,
  probeBidi,
} from "../src/bidi.js";
import { Companion } from "../src/companion.js";
import { PrivacyStandOffError } from "../src/privacy.js";
import { remove_snap_safe_firefox_profiles } from "./firefox_profile_cleanup.js";

const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), "bcm-ff-"));

// ---------------------------------------------------------------------------
// Minimal RFC 6455 loopback WebDriver BiDi mock server (zero dependencies)
// ---------------------------------------------------------------------------

interface MockBidiServer {
  port: number;
  commands: Array<{ method: string; params: any }>;
  contexts: Map<string, { context: string; url: string; title: string; type: "tab" | "window"; background: boolean }>;
  activeContext?: string;
  browserClosed: boolean;
  sessionEnded: boolean;
  emitEvent(method: string, params: Record<string, unknown>): void;
  close(): Promise<void>;
}

function encodeWsText(text: string): Buffer {
  const payload = Buffer.from(text, "utf8");
  const len = payload.length;
  let header: Buffer;
  if (len < 126) {
    header = Buffer.from([0x81, len]);
  } else if (len < 65536) {
    header = Buffer.alloc(4);
    header[0] = 0x81;
    header[1] = 126;
    header.writeUInt16BE(len, 2);
  } else {
    header = Buffer.alloc(10);
    header[0] = 0x81;
    header[1] = 127;
    header.writeBigUInt64BE(BigInt(len), 2);
  }
  return Buffer.concat([header, payload]);
}

function encodeRemoteValue(v: unknown): Record<string, unknown> {
  if (v === undefined) return { type: "undefined" };
  if (v === null) return { type: "null" };
  if (typeof v === "string") return { type: "string", value: v };
  if (typeof v === "boolean") return { type: "boolean", value: v };
  if (typeof v === "number") return { type: "number", value: v };
  if (Array.isArray(v)) return { type: "array", value: v.map(encodeRemoteValue) };
  if (typeof v === "object") {
    return {
      type: "object",
      value: Object.entries(v as Record<string, unknown>).map(([k, val]) => [k, encodeRemoteValue(val)]),
    };
  }
  return { type: "string", value: String(v) };
}

async function startMockBidiServer(opts: { initialStarterContext?: boolean; activeSessionAlready?: string } = {}): Promise<MockBidiServer> {
  const commands: Array<{ method: string; params: any }> = [];
  const contexts = new Map<string, { context: string; url: string; title: string; type: "tab" | "window"; background: boolean }>();
  if (opts.initialStarterContext) {
    contexts.set("ctx-starter", { context: "ctx-starter", url: "about:blank", title: "", type: "tab", background: false });
  }
  let nextCtx = 1;
  let activeSessionId: string | undefined = opts.activeSessionAlready;
  const sockets = new Set<net.Socket>();

  const state: MockBidiServer = {
    port: 0,
    commands,
    contexts,
    activeContext: opts.initialStarterContext ? "ctx-starter" : undefined,
    browserClosed: false,
    sessionEnded: false,
    emitEvent(method, params) {
      const frame = encodeWsText(JSON.stringify({ type: "event", method, params }));
      for (const s of sockets) {
        if (!s.destroyed) s.write(frame);
      }
    },
    async close() {
      for (const s of sockets) {
        try { s.destroy(); } catch {}
      }
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };

  function handleCommand(socket: net.Socket, msg: { id: number; method: string; params?: any }, urlPath: string) {
    const { id, method, params = {} } = msg;
    commands.push({ method, params });

    const replyOk = (result: Record<string, unknown>) => {
      if (!socket.destroyed) socket.write(encodeWsText(JSON.stringify({ type: "success", id, result })));
    };
    const replyErr = (error: string, message: string) => {
      if (!socket.destroyed) socket.write(encodeWsText(JSON.stringify({ type: "error", id, error, message })));
    };

    switch (method) {
      case "session.status":
        return replyOk({ ready: !activeSessionId, message: activeSessionId ? "Session already started" : "" });

      case "session.new": {
        if (activeSessionId && urlPath === "/session") {
          return replyErr("session not created", "Maximum number of active sessions");
        }
        activeSessionId = "bidi-sess-1";
        return replyOk({
          sessionId: activeSessionId,
          capabilities: { browserName: "firefox", browserVersion: "142.0.1" },
        });
      }

      case "session.end":
        activeSessionId = undefined;
        state.sessionEnded = true;
        return replyOk({});

      case "session.subscribe":
        return replyOk({});

      case "browsingContext.getTree": {
        if (params.root) {
          const c = contexts.get(String(params.root));
          return replyOk({ contexts: c ? [{ context: c.context, url: c.url, clientWindow: "win-" + c.context, children: [] }] : [] });
        }
        return replyOk({
          contexts: [...contexts.values()].map((c) => ({ context: c.context, url: c.url, clientWindow: "win-" + c.context, children: [] })),
        });
      }

      case "browser.getClientWindows": {
        return replyOk({
          clientWindows: [...contexts.values()].map((c) => ({
            clientWindow: "win-" + c.context,
            state: (c as any).windowState ?? "normal",
            active: state.activeContext === c.context,
            x: 0,
            y: 0,
            width: 1280,
            height: 800,
          })),
        });
      }

      case "browser.setClientWindowState": {
        const cw = String(params.clientWindow ?? "");
        const st = String(params.state ?? "normal");
        for (const c of contexts.values()) {
          if ("win-" + c.context === cw) {
            (c as any).windowState = st;
          }
        }
        return replyOk({ clientWindow: cw, state: st });
      }

      case "browsingContext.create": {
        const context = `ctx-${nextCtx++}`;
        const type = params.type === "window" ? "window" : "tab";
        const background = Boolean(params.background);
        contexts.set(context, { context, url: "about:blank", title: "Example Firefox Page", type, background });
        if (!background) state.activeContext = context;
        return replyOk({ context });
      }

      case "browsingContext.navigate": {
        const c = contexts.get(String(params.context));
        if (!c) return replyErr("no such frame", "Unknown context");
        c.url = String(params.url ?? "about:blank");
        return replyOk({ navigation: `nav-${id}`, url: c.url });
      }

      case "browsingContext.activate": {
        state.activeContext = String(params.context);
        return replyOk({});
      }

      case "browsingContext.close": {
        contexts.delete(String(params.context));
        return replyOk({});
      }

      case "browsingContext.captureScreenshot": {
        // 1x1 transparent PNG
        const png = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII=";
        return replyOk({ data: png });
      }

      case "input.performActions":
        return replyOk({});

      case "browser.close":
        state.browserClosed = true;
        return replyOk({});

      case "script.evaluate": {
        const expr = String(params.expression ?? "");
        const ctxId = String(params.target?.context ?? "");
        const c = contexts.get(ctxId);
        if (expr.includes("THROW_TEST_ERROR")) {
          return replyOk({
            type: "exception",
            exceptionDetails: { text: "ReferenceError: boom is not defined" },
          });
        }
        if (expr.includes("readyState")) {
          return replyOk({
            type: "success",
            result: encodeRemoteValue({ ready: "complete", href: c?.url ?? "https://example.com/" }),
          });
        }
        if (expr.includes("cf-turnstile") || expr.includes("password-field")) {
          const isAuth = c?.url.includes("/login");
          return replyOk({
            type: "success",
            result: encodeRemoteValue({ reason: isAuth ? "password-field" : null }),
          });
        }
        if (expr.includes("document.title =")) {
          const m = expr.match(/document\.title\s*=\s*([^;]+)/);
          if (c && m) {
            c.title = "[Agent] Example Firefox Page";
          }
          return replyOk({ type: "success", result: encodeRemoteValue(c?.title ?? "[Agent] Example Firefox Page") });
        }
        if (expr.includes("MAX_TEXT")) {
          return replyOk({
            type: "success",
            result: encodeRemoteValue({
              url: c?.url ?? "https://example.com/",
              title: c?.title ?? "[Agent] Example Firefox Page",
              viewport: { width: 1280, height: 720, scrollX: 0, scrollY: 0, pageHeight: 1400 },
              text: "Hello from Firefox BiDi",
              textTruncated: false,
              textLength: 23,
              headings: [{ level: 1, text: "Firefox Heading" }],
              links: [{ text: "More info", href: "https://example.com/more" }],
              formFields: [],
              interactive: [],
            }),
          });
        }
        if (expr.includes("bcmFind(") && expr.includes("found: true")) {
          // AG-CR-026 ref resolver (locateRef)
          return replyOk({ type: "success", result: encodeRemoteValue({ found: true, x: 120, y: 240, visible: true, disabled: false }) });
        }
        if (expr.includes("getBoundingClientRect")) {
          return replyOk({ type: "success", result: encodeRemoteValue({ x: 120, y: 240 }) });
        }
        if (expr.includes("scrollX, y: scrollY")) {
          return replyOk({ type: "success", result: encodeRemoteValue({ x: 0, y: 600 }) });
        }
        if (expr.includes("w: innerWidth")) {
          return replyOk({ type: "success", result: encodeRemoteValue({ w: 1280, h: 720 }) });
        }
        if (expr === "1 + 41") {
          return replyOk({ type: "success", result: encodeRemoteValue(42) });
        }
        return replyOk({ type: "success", result: encodeRemoteValue(null) });
      }

      default:
        return replyErr("unknown command", `Unknown BiDi method: ${method}`);
    }
  }

  const server = http.createServer((_req, res) => {
    res.statusCode = 404;
    res.end();
  });

  server.on("upgrade", (req, socket: net.Socket) => {
    const key = req.headers["sec-websocket-key"];
    if (!key) { socket.destroy(); return; }
    const accept = crypto
      .createHash("sha1")
      .update(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")
      .digest("base64");
    socket.write(
      "HTTP/1.1 101 Switching Protocols\r\n" +
      "Upgrade: websocket\r\n" +
      "Connection: Upgrade\r\n" +
      `Sec-WebSocket-Accept: ${accept}\r\n\r\n`,
    );
    sockets.add(socket);

    let buf = Buffer.alloc(0);
    socket.on("data", (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      while (buf.length >= 2) {
        const opcode = buf[0] & 0x0f;
        const masked = (buf[1] & 0x80) !== 0;
        let payloadLen = buf[1] & 0x7f;
        let offset = 2;
        if (payloadLen === 126) {
          if (buf.length < 4) return;
          payloadLen = buf.readUInt16BE(2);
          offset = 4;
        } else if (payloadLen === 127) {
          if (buf.length < 10) return;
          payloadLen = Number(buf.readBigUInt64BE(2));
          offset = 10;
        }
        const maskLen = masked ? 4 : 0;
        if (buf.length < offset + maskLen + payloadLen) return;
        const mask = masked ? buf.subarray(offset, offset + 4) : undefined;
        const payload = Buffer.from(buf.subarray(offset + maskLen, offset + maskLen + payloadLen));
        buf = buf.subarray(offset + maskLen + payloadLen);
        if (mask) {
          for (let i = 0; i < payload.length; i++) payload[i] ^= mask[i & 3];
        }
        if (opcode === 0x08) {
          try { socket.end(Buffer.from([0x88, 0x00])); } catch {}
          return;
        }
        if (opcode === 0x01) {
          try {
            const msg = JSON.parse(payload.toString("utf8"));
            handleCommand(socket, msg, req.url ?? "/session");
          } catch { /* ignore malformed */ }
        }
      }
    });
    socket.on("close", () => sockets.delete(socket));
    socket.on("error", () => sockets.delete(socket));
  });

  await new Promise<void>((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      state.port = (server.address() as net.AddressInfo).port;
      resolve();
    });
  });

  return state;
}

// ---------------------------------------------------------------------------
// 1. Discovery, OS default mappers, personal-profile guards & launch helpers
// ---------------------------------------------------------------------------

test("Firefox discovery detects standard, ESR, Developer Edition & Nightly across Linux/macOS/Windows", () => {
  assert.equal(isFirefoxBinary("/usr/bin/firefox"), true);
  assert.equal(isFirefoxBinary("/usr/bin/firefox-esr"), true);
  assert.equal(isFirefoxBinary("/usr/bin/firefox-developer-edition"), true);
  assert.equal(isFirefoxBinary("/usr/bin/firefox-nightly"), true);
  assert.equal(isFirefoxBinary("/Applications/Firefox.app/Contents/MacOS/firefox"), true);
  assert.equal(isFirefoxBinary("C:\\Program Files\\Mozilla Firefox\\firefox.exe"), true);
  assert.equal(isFirefoxBinary("/usr/bin/google-chrome"), false);
  assert.equal(browserKeyFromBinary("/usr/bin/firefox-esr"), "firefox");

  // OS default identifiers
  assert.equal(familyFromDesktopId("firefox.desktop"), "firefox");
  assert.equal(familyFromDesktopId("firefox-esr.desktop"), "firefox");
  assert.equal(familyFromDesktopId("org.mozilla.firefox.desktop"), "firefox");
  assert.equal(familyFromBundleId("org.mozilla.firefox"), "firefox");
  assert.equal(familyFromBundleId("org.mozilla.firefoxdeveloperedition"), "firefox");
  assert.equal(familyFromBundleId("org.mozilla.nightly"), "firefox");
  assert.equal(familyFromProgId("FirefoxURL"), "firefox");
  assert.equal(familyFromProgId("FirefoxURL-308046B0AF4A39CB"), "firefox");

  // Linux detection + resolution
  const linuxPresent = new Set(["/usr/bin/firefox-esr"]);
  const linuxOpts = { env: { PATH: "" }, platform: "linux" as NodeJS.Platform, isExecutable: (p: string) => linuxPresent.has(p) };
  const detected = detectInstalledBrowsers(undefined, linuxOpts);
  assert.deepEqual(detected.find((b) => b.browser === "firefox"), {
    browser: "firefox",
    installed: true,
    executablePath: "/usr/bin/firefox-esr",
  });
  assert.equal(findBrowserBinaryForKey("firefox", undefined, linuxOpts)?.path, "/usr/bin/firefox-esr");

  // OS default Firefox does not beat an installed Chromium browser when no browser was named.
  const res = resolveBrowserBinary(undefined, {
    ...linuxOpts,
    isExecutable: (p) => p === "/usr/bin/brave-browser" || p === "/usr/bin/firefox-esr",
    detectDefault: () => "firefox-esr.desktop",
  });
  assert.deepEqual([res.path, res.source], ["/usr/bin/brave-browser", "fallback"]);
  const explicitFirefox = resolveBrowserBinary("/usr/bin/firefox-esr", {
    ...linuxOpts,
    isExecutable: (p) => p === "/usr/bin/brave-browser" || p === "/usr/bin/firefox-esr",
    detectDefault: () => "firefox-esr.desktop",
  });
  assert.equal(explicitFirefox.path, "/usr/bin/firefox-esr");
  assert.equal(explicitFirefox.source, "explicit");

  // macOS & Windows detection
  const macFound = findBrowserBinaryForKey("firefox", undefined, {
    env: {},
    platform: "darwin",
    isExecutable: (p) => p === "/Applications/Firefox Developer Edition.app/Contents/MacOS/firefox",
  });
  assert.equal(macFound?.path, "/Applications/Firefox Developer Edition.app/Contents/MacOS/firefox");

  const winFound = findBrowserBinaryForKey("firefox", undefined, {
    env: { PROGRAMFILES: "C:\\Program Files" },
    platform: "win32",
    isExecutable: (p) => p === "C:\\Program Files\\Mozilla Firefox\\firefox.exe",
  });
  assert.equal(winFound?.path, "C:\\Program Files\\Mozilla Firefox\\firefox.exe");
});

test("personal Firefox profile roots are refused and extraArgs cannot override -profile", () => {
  const home = os.homedir();
  assert.throws(
    () => assertDedicatedProfileDir(path.join(home, ".mozilla", "firefox"), {}, "linux"),
    /personal browser profile/,
  );
  assert.throws(
    () => assertDedicatedProfileDir(path.join(home, "snap", "firefox", "common", ".mozilla", "firefox"), {}, "linux"),
    /personal browser profile/,
  );
  assert.throws(
    () => assertDedicatedProfileDir(path.join(home, "Library", "Application Support", "Firefox"), {}, "darwin"),
    /personal browser profile/,
  );
  assert.throws(
    () => assertDedicatedProfileDir(path.join(home, "AppData", "Roaming", "Mozilla", "Firefox"), {}, "win32"),
    /personal browser profile/,
  );
  const okBase = path.join(home, ".local", "share", "browser-companion-mcp", "profile");
  assert.equal(secondaryProfileDir(okBase, "firefox", {}, "linux"), path.join(okBase, "browsers", "firefox"));
  assert.throws(() => loadConfig({}, { BROWSER_COMPANION_EXTRA_ARGS: "-profile /tmp/evil" }), /may not override/);
  assert.throws(() => loadConfig({}, { BROWSER_COMPANION_EXTRA_ARGS: "--profile=/tmp/evil" }), /may not override/);
  assert.deepEqual(parseAllowedBrowsers("firefox"), ["firefox"]);
});

test("writeFirefoxUserPrefs, clearStaleSessionState & buildFirefoxLaunchArgs configure isolated BiDi launch", () => {
  const dir = tmp();
  // Create stale Firefox session files
  fs.writeFileSync(path.join(dir, "sessionstore.jsonlz4"), "stale");
  fs.writeFileSync(path.join(dir, "sessionCheckpoints.json"), "{}");
  fs.mkdirSync(path.join(dir, "sessionstore-backups"), { recursive: true });
  fs.writeFileSync(path.join(dir, "sessionstore-backups", "recovery.jsonlz4"), "stale");

  clearStaleSessionState(dir);
  assert.equal(fs.existsSync(path.join(dir, "sessionstore.jsonlz4")), false);
  assert.equal(fs.existsSync(path.join(dir, "sessionstore-backups")), false);
  assert.equal(fs.existsSync(path.join(dir, "sessionCheckpoints.json")), false);

  writeFirefoxUserPrefs(dir, false);
  const freshPrefs = fs.readFileSync(path.join(dir, "user.js"), "utf8");
  assert.match(freshPrefs, /browser\.startup\.page", 0/);
  assert.match(freshPrefs, /browser\.sessionstore\.resume_from_crash", false/);
  assert.match(freshPrefs, /toolkit\.telemetry\.enabled", false/);

  writeFirefoxUserPrefs(dir, true);
  const restorePrefs = fs.readFileSync(path.join(dir, "user.js"), "utf8");
  assert.match(restorePrefs, /browser\.startup\.page", 3/);
  assert.match(restorePrefs, /browser\.sessionstore\.resume_from_crash", true/);

  const headlessArgs = buildFirefoxLaunchArgs({ profileDir: dir, port: 9333, headless: true, restoreSession: false });
  assert.deepEqual(headlessArgs, ["--no-remote", "-profile", dir, "--remote-debugging-port", "9333", "-headless", "about:blank"]);

  const headedRestore = buildFirefoxLaunchArgs({ profileDir: dir, port: 9333, headless: false, restoreSession: true });
  assert.deepEqual(headedRestore, ["--no-remote", "-profile", dir, "--remote-debugging-port", "9333"]);

  fs.rmSync(dir, { recursive: true, force: true });
});

// ---------------------------------------------------------------------------
// 2. BiDi RemoteValue deserialization
// ---------------------------------------------------------------------------

test("deserializeRemoteValue converts all W3C WebDriver BiDi primitive and compound types", () => {
  assert.equal(deserializeRemoteValue({ type: "undefined" }), undefined);
  assert.equal(deserializeRemoteValue({ type: "null" }), null);
  assert.equal(deserializeRemoteValue({ type: "string", value: "hi" }), "hi");
  assert.equal(deserializeRemoteValue({ type: "boolean", value: true }), true);
  assert.equal(deserializeRemoteValue({ type: "number", value: 42 }), 42);
  assert.ok(Number.isNaN(deserializeRemoteValue({ type: "number", value: "NaN" }) as number));
  assert.equal(deserializeRemoteValue({ type: "number", value: "Infinity" }), Infinity);
  assert.equal(deserializeRemoteValue({ type: "bigint", value: "9007199254740993" }), "9007199254740993");
  assert.equal(deserializeRemoteValue({ type: "date", value: "2026-12-18T00:00:00.000Z" }), "2026-12-18T00:00:00.000Z");
  assert.equal(deserializeRemoteValue({ type: "regexp", value: { pattern: "foo", flags: "gi" } }), "/foo/gi");
  assert.deepEqual(
    deserializeRemoteValue({
      type: "object",
      value: [
        ["a", { type: "number", value: 1 }],
        ["b", { type: "array", value: [{ type: "string", value: "x" }, { type: "boolean", value: false }] }],
      ],
    }),
    { a: 1, b: ["x", false] },
  );
});

// ---------------------------------------------------------------------------
// 3. End-to-end WebDriver BiDi client & Companion tool parity against mock server
// ---------------------------------------------------------------------------

test("probeBidi, BidiProtocolAdapter session lifecycle & full Companion MCP tool parity on Firefox", async () => {
  const srv = await startMockBidiServer({ initialStarterContext: true });
  const dir = tmp();
  try {
    // Probe verifies live WebDriver BiDi endpoint via static session.status
    const probe = await probeBidi(srv.port);
    assert.ok(probe);
    assert.equal(probe.ready, true);
    assert.equal(probe.webSocketUrl, `ws://127.0.0.1:${srv.port}/session`);

    // Connect adapter via session.new
    const adapter = await BidiProtocolAdapter.connect(srv.port);
    assert.equal(adapter.protocol, "bidi");
    assert.equal(adapter.sessionId, "bidi-sess-1");
    assert.equal(adapter.browser, "Firefox/142.0.1");

    const handle: BrowserHandle = {
      client: adapter,
      protocol: "bidi",
      port: srv.port,
      pid: 42424,
      attached: false,
      browser: adapter.browser,
    };

    let running = true;
    const starterIds = ["ctx-starter"];
    const ffManager = {
      profileDir: dir,
      readMarker: (): InstanceMarker | undefined =>
        running
          ? { pid: 42424, port: srv.port, profileDir: dir, browserBin: "/usr/bin/firefox", protocol: "bidi", headless: true, startedAt: "t" }
          : undefined,
      getStarterTargetIds: () => [...starterIds],
      clearStarterTargetIds: (ids: string[]) => {
        for (const id of ids) {
          const idx = starterIds.indexOf(id);
          if (idx >= 0) starterIds.splice(idx, 1);
        }
      },
      findRunning: async () =>
        running
          ? { pid: 42424, port: srv.port, profileDir: dir, browserBin: "/usr/bin/firefox", protocol: "bidi", headless: true, startedAt: "t" }
          : undefined,
      connect: async () => {
        if (!running) throw new Error("not running");
        return handle;
      },
      launch: async () => {
        running = true;
        return { ...handle, reused: false };
      },
      stop: async () => {
        await adapter.send("Browser.close");
        running = false;
        adapter.close();
        return { stopped: true, pid: 42424, message: "Companion browser stopped." };
      },
      disconnect: () => adapter.close(),
      status: async () => ({ running, port: srv.port, protocol: "bidi", profileDir: dir }),
    } as unknown as BrowserManager;

    const companion = new Companion(loadConfig({ profileDir: dir, port: 0, allowedBrowsers: "all" }), {
      primaryManager: ffManager,
      primaryBrowserKey: "firefox",
      detectBrowsers: () => [
        { browser: "brave", installed: false, executablePath: null },
        { browser: "chrome", installed: false, executablePath: null },
        { browser: "chromium", installed: false, executablePath: null },
        { browser: "edge", installed: false, executablePath: null },
        { browser: "firefox", installed: true, executablePath: "/usr/bin/firefox" },
      ],
    });

    // Launch + subscribe events
    const launched = (await companion.launch()) as any;
    assert.equal(launched.protocol, "bidi");
    assert.equal(launched.browserKey, "firefox");
    assert.equal(launched.browser, "Firefox/142.0.1");

    // list_browsers reports protocol: "bidi"
    const lb = (await companion.listBrowsers()) as any;
    const ffInfo = lb.browsers.find((x: any) => x.browser === "firefox");
    assert.equal(ffInfo.protocol, "bidi");
    assert.equal(ffInfo.running, true);
    assert.equal(ffInfo.cdpPort, srv.port);

    // open_tab (tab, foreground) cleans up starter blank context and sets title
    const tab1 = (await companion.openTab({ url: "https://example.com/home", tag: "ff", focusMode: "foreground" })) as any;
    assert.equal(tab1.browser, "firefox");
    assert.equal(tab1.url, "https://example.com/home");
    assert.equal(tab1.tabGroup.reason, "unsupported-browser");
    assert.equal(srv.contexts.has("ctx-starter"), false, "starter blank Firefox tab should be cleaned up");
    assert.equal(srv.activeContext, tab1.targetId);

    // open_tab (newWindow: true, background) passes type: "window", background: true to BiDi
    const winBg = (await companion.openTab({ url: "https://example.com/bg", newWindow: true, focusMode: "background" })) as any;
    const createWinCmd = [...srv.commands].reverse().find((c) => c.method === "browsingContext.create");
    assert.deepEqual(createWinCmd?.params, { type: "window", background: true });
    assert.equal(winBg.newWindow, true);

    // list_owned_tabs filters cleanly
    const owned = (await companion.listOwnedTabs({ browser: "firefox" })) as any;
    assert.equal(owned.count, 2);

    // evaluate_page & exception propagation
    const ev = (await companion.evaluatePage(tab1.targetId, "1 + 41")) as any;
    assert.equal(ev.value, 42);
    await assert.rejects(companion.evaluatePage(tab1.targetId, "THROW_TEST_ERROR"), /ReferenceError/);

    // extract_page
    const extracted = (await companion.extractPage(tab1.targetId)) as any;
    assert.equal(extracted.text, "Hello from Firefox BiDi");
    assert.equal(extracted.title, "Example Firefox Page");

    // Input actions: moveMouse, click, drag (mouse & touch), scroll, typeText, pressKey with modifiers
    await companion.moveMouse(tab1.targetId, { x: 50, y: 60 });
    await companion.click(tab1.targetId, { selector: "#btn", button: "right" });
    await companion.drag(tab1.targetId, { fromX: 10, fromY: 10, toX: 40, toY: 40, steps: 2, durationMs: 40, mode: "mouse" });
    await companion.drag(tab1.targetId, { fromX: 10, fromY: 10, toX: 40, toY: 40, steps: 2, durationMs: 40, mode: "touch" });
    const scrolled = (await companion.scroll(tab1.targetId, { deltaY: 600 })) as any;
    assert.deepEqual(scrolled.scroll, { x: 0, y: 600 });
    const typed = (await companion.typeText(tab1.targetId, { text: "hi\n", selector: "#input", submit: true })) as any;
    assert.equal(typed.typedChars, 3);
    await companion.pressKey(tab1.targetId, "Enter", ["Control", "Shift"]);

    const keyDownWithMods = srv.commands.find(
      (c) =>
        c.method === "input.performActions" &&
        c.params.actions?.[0]?.type === "key" &&
        c.params.actions[0].actions?.some((a: any) => a.type === "keyDown" && a.value === "\uE009"),
    );
    assert.ok(keyDownWithMods, "modifier keys must be dispatched via BiDi Unicode key codes");

    // screenshot_tab (PNG viewport + WebP fullPage with quality 0..1 scaling)
    const shotPng = await companion.screenshot(tab1.targetId, { format: "png", fullPage: false });
    assert.equal(shotPng.mimeType, "image/png");
    assert.ok(shotPng.base64.length > 20);
    const shotWebp = await companion.screenshot(tab1.targetId, { format: "webp", fullPage: true, quality: 80 });
    assert.equal(shotWebp.mimeType, "image/webp");
    const lastShotCmd = [...srv.commands].reverse().find((c) => c.method === "browsingContext.captureScreenshot");
    assert.deepEqual(lastShotCmd?.params, {
      context: tab1.targetId,
      origin: "document",
      format: { type: "image/webp", quality: 0.8 },
    });

    // Privacy stand-off auto-engages when BiDi emits navigationStarted to a sensitive auth URL
    srv.contexts.get(tab1.targetId)!.url = "https://accounts.google.com/login";
    srv.emitEvent("browsingContext.navigationStarted", {
      context: tab1.targetId,
      url: "https://accounts.google.com/login",
    });
    await new Promise((r) => setTimeout(r, 40));
    await assert.rejects(
      companion.screenshot(tab1.targetId, {}),
      (e: unknown) => e instanceof PrivacyStandOffError,
    );

    // Navigate away & emit load -> privacy stand-off releases automatically
    srv.contexts.get(tab1.targetId)!.url = "https://example.com/after-login";
    srv.emitEvent("browsingContext.navigationStarted", {
      context: tab1.targetId,
      url: "https://example.com/after-login",
    });
    await new Promise((r) => setTimeout(r, 40));
    const afterShot = await companion.screenshot(tab1.targetId, {});
    assert.equal(afterShot.mimeType, "image/png");

    // focus_tab, navigate_tab & close_tab
    await companion.focusTab(winBg.targetId);
    assert.equal(srv.activeContext, winBg.targetId);
    await companion.navigateTab(winBg.targetId, "https://example.com/navigated");
    assert.equal(srv.contexts.get(winBg.targetId)?.url, "https://example.com/navigated");
    await companion.closeTab(winBg.targetId);
    assert.equal(srv.contexts.has(winBg.targetId), false);

    // stop() sends BiDi browser.close
    const stopped = (await companion.stop()) as any;
    assert.equal(stopped.stopped, true);
    assert.equal(srv.browserClosed, true);
  } finally {
    await srv.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("BidiProtocolAdapter reconnects to existing sessionId if session.new reports active session", async () => {
  const srv = await startMockBidiServer({ activeSessionAlready: "existing-sess-42" });
  try {
    const adapter = await BidiProtocolAdapter.connect(srv.port, { sessionId: "existing-sess-42" });
    assert.equal(adapter.sessionId, "existing-sess-42");
    const { targetInfos } = await adapter.send("Target.getTargets");
    assert.ok(Array.isArray(targetInfos));
    adapter.close();
    await new Promise((r) => setTimeout(r, 30));
    assert.equal(srv.sessionEnded, true, "disconnect should send best-effort session.end");
  } finally {
    await srv.close();
  }
});


test("Firefox lock inspection parses Linux lock symlink PID and clears only stale locks", () => {
  const dir = tmp();
  assert.equal(inspectFirefoxProfileLock(dir).locked, false);
  fs.symlinkSync(`127.0.0.1:+${process.pid}`, path.join(dir, "lock"));
  fs.writeFileSync(path.join(dir, ".parentlock"), "");
  assert.equal(readFirefoxLockPid(dir), process.pid);
  const live = inspectFirefoxProfileLock(dir);
  assert.equal(live.locked, true);
  assert.equal(live.alive, true);
  assert.equal(clearStaleFirefoxProfileLock(dir), false);
  assert.equal(fs.lstatSync(path.join(dir, "lock")).isSymbolicLink(), true);

  fs.rmSync(path.join(dir, "lock"));
  fs.symlinkSync("127.0.0.1:+999999", path.join(dir, "lock"));
  const stale = inspectFirefoxProfileLock(dir);
  assert.equal(stale.alive, false);
  assert.equal(clearStaleFirefoxProfileLock(dir), true);
  assert.throws(() => fs.lstatSync(path.join(dir, "lock")));
  assert.equal(fs.existsSync(path.join(dir, ".parentlock")), false);
  fs.rmSync(dir, { recursive: true, force: true });
});

test("Firefox dedicated profile avoids hidden home dirs and isolated env never points at personal profiles", () => {
  const home = os.homedir();
  const hidden = path.join(home, ".local", "share", "browser-companion-mcp", "profile", "browsers", "firefox");
  const safe = snapSafeFirefoxProfileDir(hidden, "/usr/bin/firefox", home);
  assert.equal(safe, path.join(home, "browser-companion-mcp", "firefox-profile"));
  assert.equal(safe.includes(`${path.sep}.mozilla`), false);
  const visible = path.join(home, "browser-companion-mcp", "firefox-profile");
  assert.equal(snapSafeFirefoxProfileDir(visible, "/usr/bin/firefox", home), visible);
  // 0.4.2: a /tmp profile gets its own snap-safe folder, not the shared one.
  const tmpSafe = snapSafeFirefoxProfileDir("/tmp/bcm-ff", "/usr/bin/firefox", home);
  assert.notEqual(tmpSafe, visible);
  assert.equal(path.dirname(tmpSafe), path.join(home, "browser-companion-mcp", "firefox-profiles"));
  assert.equal(tmpSafe.includes(path.sep + "."), false);

  const dir = tmp();
  const env = firefoxIsolatedEnv(dir, { HOME: home, SNAP_NAME: "firefox", PATH: "/usr/bin" });
  assert.equal(env.HOME, path.join(dir, "companion-home"));
  assert.notEqual(env.HOME, home);
  assert.equal(env.MOZ_NO_REMOTE, "1");
  assert.equal(env.SNAP_NAME, undefined);
  assert.equal(firefoxProfileWasUsed(dir), false);
  fs.writeFileSync(path.join(dir, "user.js"), "// managed");
  assert.equal(firefoxProfileWasUsed(dir), false, "our own user.js is not proof Firefox opened the profile");
  fs.writeFileSync(path.join(dir, "compatibility.ini"), "[Compatibility]\n");
  assert.equal(firefoxProfileWasUsed(dir), true);
  fs.rmSync(dir, { recursive: true, force: true });
});

test("concurrent Firefox launches are serialized and never overlap on one profile", {
  // The fake Firefox is an extension-less POSIX shell script, which Windows cannot spawn (AG-INC-041).
  skip: process.platform === "win32" && "fake Firefox is a POSIX shell script",
}, async () => {
  const dir = tmp();
  const binDir = tmp();
  const bin = path.join(binDir, "firefox");
  const spawnLog = path.join(binDir, "spawns.log");
  const script = [
    "#!/bin/sh",
    `echo "start $(date +%s%N)" >> "${spawnLog}"`,
    'prev=""',
    'for a in "$@"; do if [ "$prev" = "-profile" ]; then touch "$a/compatibility.ini"; fi; prev="$a"; done',
    "sleep 0.35",
    `echo "end $(date +%s%N)" >> "${spawnLog}"`,
    "exit 0",
    "",
  ].join("\n");
  fs.writeFileSync(bin, script, { mode: 0o755 });
  const { BrowserManager } = await import("../src/browser.js");
  const mgr = new BrowserManager(loadConfig({ profileDir: dir, port: 0, browser: bin }));
  try {
    const results = await Promise.allSettled([mgr.launch({ browserBin: bin }), mgr.launch({ browserBin: bin })]);
    const lines = fs.existsSync(spawnLog) ? fs.readFileSync(spawnLog, "utf8").trim().split(/\n/).filter(Boolean) : [];
    assert.ok(lines.some((l) => l.startsWith("start")), "fake Firefox was spawned");
    for (let i = 1; i < lines.length; i++) {
      if (lines[i].startsWith("start")) assert.ok(lines[i - 1].startsWith("end"), `overlapping Firefox spawns: ${lines.join(", ")}`);
    }
    assert.ok(results.every((r) => r.status === "rejected"), "fake Firefox never opens BiDi, so both calls fail cleanly");
  } finally {
    await mgr.stop().catch(() => undefined);
    fs.rmSync(dir, { recursive: true, force: true });
    fs.rmSync(binDir, { recursive: true, force: true });
    remove_snap_safe_firefox_profiles([dir]);
  }
});

test("0.4.2: different /tmp Firefox profiles map to different snap-safe folders, and the same one is stable", () => {
  const home = os.homedir();
  const shared = path.join(home, "browser-companion-mcp", "firefox-profile");
  const a1 = snapSafeFirefoxProfileDir("/tmp/bcm-bounds-aaaaaa", "/usr/bin/firefox", home);
  const a2 = snapSafeFirefoxProfileDir("/tmp/bcm-bounds-aaaaaa", "/usr/bin/firefox", home);
  const b = snapSafeFirefoxProfileDir("/tmp/bcm-bounds-bbbbbb", "/usr/bin/firefox", home);
  const v = snapSafeFirefoxProfileDir("/var/tmp/bcm-bounds-cccccc", "/usr/bin/firefox", home);
  assert.equal(a1, a2, "same profile maps to the same folder");
  assert.notEqual(a1, b, "different /tmp profiles must not share one folder");
  assert.notEqual(a1, v);
  for (const d of [a1, b, v]) {
    assert.notEqual(d, shared);
    assert.equal(path.dirname(d), path.join(home, "browser-companion-mcp", "firefox-profiles"));
  }
  // Hidden default profile still uses the shared folder.
  assert.equal(snapSafeFirefoxProfileDir(path.join(home, ".local", "share", "browser-companion-mcp", "profile"), "/usr/bin/firefox", home), shared);
});

test("0.4.2: Firefox profile held by a Firefox this companion cannot control: profile slot -001 is started and the holder is left alone", { skip: !process.env.BCM_TEST_FIREFOX && !fs.existsSync("/workspace/bcsb-firefox-verify/ff/firefox/firefox") && "Firefox not installed" }, async () => {
  const ff = process.env.BCM_TEST_FIREFOX ?? "/workspace/bcsb-firefox-verify/ff/firefox/firefox";
  const shared = path.join(os.homedir(), "browser-companion-mcp", "firefox-profile");
  fs.mkdirSync(shared, { recursive: true });
  // Test setup only: each SIGTERM kill of a holder counts as a crash in this profile. Once
  // toolkit.startup.recent_crashes reaches 3, Firefox restarts itself into safe mode on startup,
  // so the process the test starts exits and a restarted Firefox holds the profile instead.
  const prefs_path = path.join(shared, "prefs.js");
  if (fs.existsSync(prefs_path)) {
    const prefs = fs.readFileSync(prefs_path, "utf8");
    fs.writeFileSync(prefs_path, prefs.replace(/^user_pref\("toolkit\.startup\.recent_crashes".*\n?/m, ""));
  }
  const holder = spawn(ff, ["--no-remote", "-profile", shared, "-headless", "about:blank"], { stdio: "ignore", detached: true });
  // The holder is whichever Firefox holds the shared profile lock, even if Firefox restarted itself.
  const lock_pid = (): number | undefined => {
    try {
      const m = /\+(\d+)$/.exec(fs.readlinkSync(path.join(shared, "lock")));
      return m ? Number(m[1]) : undefined;
    } catch { return undefined; }
  };
  const pid_alive = (pid: number | undefined) => { if (!pid) return false; try { process.kill(pid, 0); return true; } catch { return false; } };
  const holder_alive = () => pid_alive(lock_pid()) || (() => { try { process.kill(holder.pid!, 0); return true; } catch { return false; } })();
  await new Promise((r) => setTimeout(r, 6000));
  const { BrowserManager } = await import("../src/browser.js");
  const mgr = new BrowserManager(loadConfig({ browser: ff, headless: true }, {}));
  try {
    assert.equal(holder_alive(), true, "holder Firefox is running");
    const h = await mgr.launch({ browserBin: ff, headless: true });
    assert.equal(h.reused, false);
    assert.notEqual(path.resolve(mgr.profileDir), path.resolve(shared), "companion must not use the held profile");
    // 0.4.3 (BCM-CR-013): the held profile falls back to the numbered slot <profile>-001 instead of a random session folder.
    assert.equal(path.resolve(mgr.profileDir), path.resolve(shared + "-001"));
    assert.equal(holder_alive(), true, "holder Firefox is left running");
    await mgr.stop();
  } finally {
    try { await mgr.stop(); } catch { /* ignore */ }
    const held_by = lock_pid();
    if (held_by && held_by !== holder.pid) { try { process.kill(held_by, "SIGTERM"); } catch { /* gone */ } }
    try { process.kill(-holder.pid!, "SIGTERM"); } catch { try { holder.kill("SIGTERM"); } catch { /* gone */ } }
    await new Promise((r) => setTimeout(r, 1500));
  }
});

// 0.4.2: another companion's stop_browser must not end a Firefox on the shared companion profile that it did not launch,
// unless it was started with --control-unopened-windows.
async function stop_from_other_companion(extra_args: string[]): Promise<void> {
  const { Client } = await import("@modelcontextprotocol/sdk/client/index.js");
  const { StdioClientTransport } = await import("@modelcontextprotocol/sdk/client/stdio.js");
  const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
  const profile_dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-other-stop-"));
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [path.join(root, "bin", "browser-companion-mcp"), "--browser", "/usr/bin/google-chrome", ...extra_args],
    env: { ...process.env, BROWSER_COMPANION_PROFILE_DIR: profile_dir, BROWSER_COMPANION_PORT: "0" } as Record<string, string>,
    stderr: "pipe",
  });
  const client = new Client({ name: "bcm-other-stop-test", version: "0.0.0" });
  await client.connect(transport);
  try {
    await client.callTool({ name: "stop_browser", arguments: {} });
  } finally {
    await client.close().catch(() => undefined);
    fs.rmSync(profile_dir, { recursive: true, force: true });
  }
}

for (const opt_in of [false, true]) {
  test(`0.4.2: stop_browser from another companion ${opt_in ? "with --control-unopened-windows ends" : "leaves alone"} a shared profile Firefox it did not launch`, { skip: !process.env.BCM_TEST_FIREFOX && !fs.existsSync("/workspace/bcsb-firefox-verify/ff/firefox/firefox") && "Firefox not installed" }, async () => {
    const ff = process.env.BCM_TEST_FIREFOX ?? "/workspace/bcsb-firefox-verify/ff/firefox/firefox";
    const shared = path.join(os.homedir(), "browser-companion-mcp", "firefox-profile");
    fs.mkdirSync(shared, { recursive: true });
    const prefs_path = path.join(shared, "prefs.js");
    if (fs.existsSync(prefs_path)) {
      fs.writeFileSync(prefs_path, fs.readFileSync(prefs_path, "utf8").replace(/^user_pref\("toolkit\.startup\.recent_crashes".*\n?/m, ""));
    }
    fs.rmSync(path.join(shared, "browser-companion-instance.json"), { force: true });
    const holder = spawn(ff, ["--no-remote", "-profile", shared, "-headless", "about:blank"], { stdio: "ignore", detached: true });
    const lock_pid = (): number | undefined => {
      try {
        const m = /\+(\d+)$/.exec(fs.readlinkSync(path.join(shared, "lock")));
        return m ? Number(m[1]) : undefined;
      } catch { return undefined; }
    };
    const pid_alive = (pid: number | undefined) => { if (!pid) return false; try { process.kill(pid, 0); return true; } catch { return false; } };
    try {
      await new Promise((r) => setTimeout(r, 6000));
      assert.equal(pid_alive(lock_pid()) || pid_alive(holder.pid), true, "holder Firefox is running");
      await stop_from_other_companion(opt_in ? ["--control-unopened-windows"] : []);
      await new Promise((r) => setTimeout(r, 2000));
      const still_alive = pid_alive(lock_pid()) && pid_alive(holder.pid);
      // AG-INC-019 (0.5.0): shared ~/browser-companion-mcp/firefox-profile fallback is dropped, so another
      // companion never stops a shared-profile Firefox it did not launch (even with --control-unopened-windows).
      assert.equal(still_alive, true, "holder Firefox is left running by another companion's stop_browser");
    } finally {
      const held_by = lock_pid();
      if (held_by) { try { process.kill(held_by, "SIGTERM"); } catch { /* gone */ } }
      try { process.kill(-holder.pid!, "SIGTERM"); } catch { try { holder.kill("SIGTERM"); } catch { /* gone */ } }
      await new Promise((r) => setTimeout(r, 1500));
    }
  });
}
