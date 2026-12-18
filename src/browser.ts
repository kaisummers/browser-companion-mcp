import { spawn, execFileSync } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { CompanionConfig, LOOPBACK, MARKER_FILE, assertDedicatedProfileDir, normalizeLoopbackHost } from "./config.js";
import { type BrowserProtocol, CdpClient, type ProtocolClient } from "./cdp.js";
import { BidiProtocolAdapter, probeBidi } from "./bidi.js";
import { findBrowserBinary, isFirefoxBinary, probeCdp } from "./discovery.js";

export interface InstanceMarker {
  pid: number;
  port: number;
  profileDir: string;
  browserBin: string;
  headless: boolean;
  startedAt: string;
  /** Protocol spoken by this browser instance ("cdp" for Chromium-family, "bidi" for Firefox). */
  protocol?: BrowserProtocol;
  /** Optional WebDriver BiDi sessionId recorded for reconnection if a prior session remains open. */
  bidiSessionId?: string;
  /** Initial empty about:blank targetId(s) created on fresh launch so the first open_tab can clean them up. */
  starterTargetIds?: string[];
}

export interface BrowserHandle {
  client: ProtocolClient;
  protocol: BrowserProtocol;
  port: number;
  pid?: number;
  attached: boolean;
  browser: string;
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

function pidAlive(pid: number): boolean {
  try { process.kill(pid, 0); return true; } catch (e) { return (e as NodeJS.ErrnoException).code === "EPERM"; }
}

function groupAlive(pgid: number): boolean {
  try { process.kill(-pgid, 0); return true; } catch (e) { return (e as NodeJS.ErrnoException).code === "EPERM"; }
}

/** Command line of a pid (Linux /proc, macOS ps). Empty if unknown. */
function cmdlineOf(pid: number): string {
  try {
    if (process.platform === "linux") return fs.readFileSync(`/proc/${pid}/cmdline`, "utf8").split("\0").join(" ");
    if (process.platform === "darwin") return execFileSync("ps", ["-o", "command=", "-p", String(pid)], { encoding: "utf8" });
  } catch {}
  return "";
}

function portFree(port: number): Promise<boolean> {
  return new Promise((resolve) => {
    const srv = net.createServer();
    srv.once("error", () => resolve(false));
    srv.listen({ host: LOOPBACK, port, exclusive: true }, () => srv.close(() => resolve(true)));
  });
}

async function freeLoopbackPort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.once("error", reject);
    srv.listen({ host: LOOPBACK, port: 0, exclusive: true }, () => {
      const addr = srv.address() as net.AddressInfo;
      srv.close(() => resolve(addr.port));
    });
  });
}

export function bundledExtensionDir(): string | undefined {
  const dir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "extension");
  return fs.existsSync(path.join(dir, "manifest.json")) ? dir : undefined;
}

/**
 * Reset crash/session-restore state inside the companion profile so a fresh launch never
 * resurrects old windows or shows a "Restore pages?" crash bubble.
 * Skipped when --restore-session / BROWSER_COMPANION_RESTORE_SESSION=1 is explicitly enabled.
 */
export function clearStaleSessionState(profileDir: string): void {
  // Firefox sessionstore cleanup (lives at top level of the Firefox profile directory)
  for (const name of ["sessionstore.jsonlz4", "sessionstore-backups", "sessionCheckpoints.json"]) {
    try {
      fs.rmSync(path.join(profileDir, name), { recursive: true, force: true });
    } catch {}
  }

  const defDir = path.join(profileDir, "Default");
  if (!fs.existsSync(defDir)) return;

  const prefsPath = path.join(defDir, "Preferences");
  if (fs.existsSync(prefsPath)) {
    try {
      const raw = fs.readFileSync(prefsPath, "utf8");
      const prefs = JSON.parse(raw) as Record<string, any>;
      if (prefs && typeof prefs === "object") {
        if (!prefs.profile || typeof prefs.profile !== "object") prefs.profile = {};
        prefs.profile.exit_type = "Normal";
        prefs.profile.exited_cleanly = true;
        if (!prefs.session || typeof prefs.session !== "object") prefs.session = {};
        prefs.session.restore_on_startup = 5;
        const tmp = `${prefsPath}.${process.pid}.tmp`;
        fs.writeFileSync(tmp, JSON.stringify(prefs), { mode: 0o600 });
        fs.renameSync(tmp, prefsPath);
      }
    } catch {
      // Never fail launch if Preferences cannot be parsed
    }
  }

  for (const name of [
    "Sessions",
    "Sessions_Encrypted",
    "Session Storage",
    "Current Session",
    "Current Tabs",
    "Last Session",
    "Last Tabs",
  ]) {
    try {
      fs.rmSync(path.join(defDir, name), { recursive: true, force: true });
    } catch {}
  }
}


/**
 * Write minimal Firefox companion preferences to user.js inside the dedicated profile so
 * first-run welcome screens, telemetry, default-browser nags, and crash-restore bubbles stay quiet.
 */
export function writeFirefoxUserPrefs(profileDir: string, restoreSession: boolean): void {
  const lines = [
    "// Managed by browser-companion-mcp",
    'user_pref("browser.shell.checkDefaultBrowser", false);',
    'user_pref("browser.startup.homepage_override.mstone", "ignore");',
    `user_pref("browser.startup.page", ${restoreSession ? 3 : 0});`,
    'user_pref("browser.aboutwelcome.enabled", false);',
    'user_pref("trailhead.firstrun.didSeeAboutWelcome", true);',
    'user_pref("datareporting.policy.firstRunURL", "");',
    'user_pref("datareporting.healthreport.uploadEnabled", false);',
    'user_pref("toolkit.telemetry.enabled", false);',
    'user_pref("toolkit.telemetry.reportingpolicy.firstRun", false);',
    'user_pref("browser.newtabpage.enabled", false);',
    `user_pref("browser.sessionstore.resume_from_crash", ${restoreSession ? "true" : "false"});`,
    'user_pref("browser.sessionstore.max_resumed_crashes", 0);',
    'user_pref("app.update.auto", false);',
    'user_pref("app.update.enabled", false);',
    'user_pref("dom.disable_open_during_load", false);',
  ];
  const userJsPath = path.join(profileDir, "user.js");
  const tmp = `${userJsPath}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, lines.join("\n") + "\n", { mode: 0o600 });
  fs.renameSync(tmp, userJsPath);
}

/** Build isolated Firefox CLI arguments for native WebDriver BiDi on loopback. */
export function buildFirefoxLaunchArgs(opts: {
  profileDir: string;
  port: number;
  headless: boolean;
  restoreSession: boolean;
  extraArgs?: string[];
}): string[] {
  const args = [
    "-no-remote",
    "-profile",
    opts.profileDir,
    "--remote-debugging-port",
    String(opts.port),
    ...(opts.extraArgs ?? []),
  ];
  if (opts.headless) args.push("-headless");
  if (!opts.restoreSession) args.push("about:blank");
  return args;
}

export class BrowserManager {
  readonly profileDir: string;
  private handle?: BrowserHandle;

  constructor(readonly config: CompanionConfig) {
    normalizeLoopbackHost(process.env.BROWSER_COMPANION_HOST);
    this.profileDir = assertDedicatedProfileDir(config.profileDir);
  }

  private markerPath(): string {
    return path.join(this.profileDir, MARKER_FILE);
  }

  readMarker(): InstanceMarker | undefined {
    try {
      const m = JSON.parse(fs.readFileSync(this.markerPath(), "utf8")) as InstanceMarker;
      return typeof m.pid === "number" && typeof m.port === "number" ? m : undefined;
    } catch {
      return undefined;
    }
  }

  private writeMarker(m: InstanceMarker): void {
    const tmp = `${this.markerPath()}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(m, null, 2), { mode: 0o600 });
    fs.renameSync(tmp, this.markerPath());
  }

  /** Return and clear any starter empty about:blank targetIds recorded at fresh launch. */
  getStarterTargetIds(): string[] {
    return this.readMarker()?.starterTargetIds ?? [];
  }

  clearStarterTargetIds(idsToRemove: string[]): void {
    const m = this.readMarker();
    if (!m || !m.starterTargetIds?.length) return;
    const rem = new Set(idsToRemove);
    m.starterTargetIds = m.starterTargetIds.filter((id) => !rem.has(id));
    try { this.writeMarker(m); } catch {}
  }

  /**
   * Verify that the CDP endpoint on `port` belongs to OUR dedicated profile, never a user's personal
   * browser that happens to expose debugging. Uses the marker written at launch, confirmed via the
   * process command line where the OS exposes it.
   */
  private async verifyCompanion(port: number): Promise<InstanceMarker | undefined> {
    const m = this.readMarker();
    if (!m || m.port !== port || path.resolve(m.profileDir) !== this.profileDir) return undefined;
    if (!pidAlive(m.pid) && !groupAlive(m.pid)) return undefined;
    const cmd = cmdlineOf(m.pid);
    const protocol: BrowserProtocol = m.protocol ?? (isFirefoxBinary(m.browserBin) ? "bidi" : "cdp");
    if (protocol === "bidi") {
      if (cmd && !cmd.includes(this.profileDir)) return undefined;
      if (!(await probeBidi(port))) return undefined;
      return { ...m, protocol: "bidi" };
    }
    if (cmd && !cmd.includes(`--user-data-dir=${this.profileDir}`)) return undefined;
    if (!(await probeCdp(port))) return undefined;
    return { ...m, protocol: "cdp" };
  }

  /** Find a running companion instance (marker port, then configured port). */
  async findRunning(): Promise<InstanceMarker | undefined> {
    const m = this.readMarker();
    if (m) {
      const ok = await this.verifyCompanion(m.port);
      if (ok) return ok;
    }
    if (this.config.port !== 0 && (!m || m.port !== this.config.port)) {
      return this.verifyCompanion(this.config.port);
    }
    return undefined;
  }

  /** Connect to the running companion, if any. */
  async connect(): Promise<BrowserHandle> {
    if (this.handle && !this.handle.client.isClosed) {
      const running = await this.findRunning();
      if (running) return this.handle;
      this.handle = undefined;
    }
    const running = await this.findRunning();
    if (!running) throw new Error("Companion browser is not running. Call launch_browser first (or start it with browser-companion-launch).");
    return this.attach(running);
  }

  private async attach(m: InstanceMarker, launchedNow = false): Promise<BrowserHandle> {
    const protocol: BrowserProtocol = m.protocol ?? (isFirefoxBinary(m.browserBin) ? "bidi" : "cdp");
    if (protocol === "bidi") {
      const adapter = await BidiProtocolAdapter.connect(m.port, { sessionId: m.bidiSessionId, timeoutMs: 5000 });
      await adapter.send("Target.setDiscoverTargets", { discover: true }).catch(() => undefined);
      if (adapter.sessionId && adapter.sessionId !== m.bidiSessionId) {
        try { this.writeMarker({ ...m, protocol: "bidi", bidiSessionId: adapter.sessionId }); } catch {}
      }
      this.handle = {
        client: adapter,
        protocol: "bidi",
        port: m.port,
        pid: m.pid,
        attached: !launchedNow,
        browser: adapter.browser,
      };
      return this.handle;
    }
    const v = await probeCdp(m.port, 3000);
    if (!v) throw new Error(`Companion browser on port ${m.port} is not responding`);
    const client = await CdpClient.connect(v.webSocketDebuggerUrl);
    await client.send("Target.setDiscoverTargets", { discover: true }).catch(() => undefined);
    this.handle = { client, protocol: "cdp", port: m.port, pid: m.pid, attached: !launchedNow, browser: v.Browser };
    return this.handle;
  }

  /** Launch the dedicated browser, or reuse an already-running companion instance. */
  async launch(opts: { headless?: boolean; browserBin?: string; restoreSession?: boolean } = {}): Promise<BrowserHandle & { reused: boolean }> {
    const running = await this.findRunning();
    if (running) {
      const h = this.handle && !this.handle.client.isClosed && this.handle.port === running.port ? this.handle : await this.attach(running);
      return { ...h, reused: true };
    }
    const bin = findBrowserBinary(opts.browserBin ?? this.config.browserBin);
    const headless = opts.headless ?? this.config.headless;
    const restoreSession = opts.restoreSession ?? this.config.restoreSession;
    fs.mkdirSync(this.profileDir, { recursive: true, mode: 0o700 });

    if (!restoreSession) {
      clearStaleSessionState(this.profileDir);
    }

    let port = this.config.port;
    if (port === 0) port = await freeLoopbackPort();
    else if (!(await portFree(port))) {
      if (this.config.port === 9222) port = await freeLoopbackPort();
      else throw new Error(`Port ${port} on 127.0.0.1 is already in use by another process`);
    }

    const isFirefox = isFirefoxBinary(bin.path);
    const protocol: BrowserProtocol = isFirefox ? "bidi" : "cdp";
    let args: string[];
    if (isFirefox) {
      writeFirefoxUserPrefs(this.profileDir, restoreSession);
      args = buildFirefoxLaunchArgs({
        profileDir: this.profileDir,
        port,
        headless,
        restoreSession,
        extraArgs: this.config.extraArgs,
      });
    } else {
      args = [
        `--user-data-dir=${this.profileDir}`,
        `--remote-debugging-address=${LOOPBACK}`,
        `--remote-debugging-port=${port}`,
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-sync",
        "--disable-background-networking",
        "--disable-component-update",
        "--hide-crash-restore-bubble",
        "--disable-session-crashed-bubble",
        ...this.config.extraArgs,
      ];
      if (restoreSession) {
        args.push("--restore-last-session");
      }
      if (this.config.tabGroups) {
        const extDir = bundledExtensionDir();
        if (extDir) {
          args.push("--load-extension=" + extDir, "--disable-extensions-except=" + extDir);
        }
      }
      if (headless) args.push("--headless=new");
      if (!restoreSession) args.push("about:blank");
    }

    const logFd = fs.openSync(path.join(this.profileDir, "browser-companion-browser.log"), "a", 0o600);
    const child = spawn(bin.path, args, { detached: true, stdio: ["ignore", logFd, logFd] });
    fs.closeSync(logFd);
    child.unref();
    if (!child.pid) throw new Error("Failed to spawn browser");
    const marker: InstanceMarker = {
      pid: child.pid,
      port,
      profileDir: this.profileDir,
      browserBin: bin.path,
      protocol,
      headless,
      startedAt: new Date().toISOString(),
    };
    this.writeMarker(marker);

    const deadline = Date.now() + 20_000;
    while (Date.now() < deadline) {
      if (!pidAlive(child.pid) && !groupAlive(child.pid)) {
        throw new Error(`Browser exited during startup. See ${path.join(this.profileDir, "browser-companion-browser.log")}`);
      }
      const ready = protocol === "bidi" ? Boolean(await probeBidi(port, 1000)) : Boolean(await probeCdp(port, 1000));
      if (ready) {
        const h = await this.attach(marker, true);
        // Record initial empty starter targetId(s) so open_tab can clean up the stray blank window.
        if (!restoreSession) {
          try {
            const { targetInfos } = await h.client.send<{ targetInfos: { targetId: string; type: string; url: string }[] }>("Target.getTargets");
            const starters = targetInfos
              .filter((t) => t.type === "page" && (!t.url || t.url === "about:blank" || t.url === "about:home" || t.url === "about:newtab" || t.url === "chrome://newtab/" || t.url === "brave://newtab/"))
              .map((t) => t.targetId);
            if (starters.length) {
              const latest = this.readMarker() ?? marker;
              latest.starterTargetIds = starters;
              this.writeMarker(latest);
            }
          } catch {}
        }
        return { ...h, reused: false };
      }
      await sleep(150);
    }
    try { process.kill(-child.pid, "SIGTERM"); } catch {}
    throw new Error(`Timed out waiting for the browser ${protocol === "bidi" ? "WebDriver BiDi" : "CDP"} endpoint on 127.0.0.1`);
  }

  /** Gracefully close the companion browser (only if verified to be ours) without forcing crash state. */
  async stop(): Promise<{ stopped: boolean; pid?: number; message: string }> {
    const running = await this.findRunning();
    if (!running) {
      this.disconnect();
      return { stopped: false, message: "Companion browser is not running." };
    }
    let client = this.handle && !this.handle.client.isClosed ? this.handle.client : undefined;
    if (!client) {
      try { client = (await this.attach(running)).client; } catch { client = undefined; }
    }
    if (client) {
      await client.send("Browser.close", {}, undefined, 5000).catch(() => undefined);
    }
    // Wait for BOTH the launcher pid and its process group to exit cleanly so Preferences flushes exit_type="Normal".
    let exited = await this.waitGroupExit(running.pid, 8000);
    if (!exited) {
      try { process.kill(-running.pid, "SIGTERM"); } catch {}
      try { process.kill(running.pid, "SIGTERM"); } catch {}
      exited = await this.waitGroupExit(running.pid, 4000);
    }
    if (!exited) {
      try { process.kill(-running.pid, "SIGKILL"); } catch {}
      try { process.kill(running.pid, "SIGKILL"); } catch {}
      exited = await this.waitGroupExit(running.pid, 2000);
    }
    this.disconnect();
    try { fs.rmSync(this.markerPath(), { force: true }); } catch {}
    const gone = !pidAlive(running.pid) && !groupAlive(running.pid);
    return { stopped: gone, pid: running.pid, message: gone ? "Companion browser stopped." : "Companion browser did not exit." };
  }

  private async waitGroupExit(pid: number, ms: number): Promise<boolean> {
    const end = Date.now() + ms;
    while (Date.now() < end) {
      if (!pidAlive(pid) && !groupAlive(pid)) return true;
      await sleep(100);
    }
    return !pidAlive(pid) && !groupAlive(pid);
  }

  disconnect(): void {
    this.handle?.client.close();
    this.handle = undefined;
  }

  async status(): Promise<Record<string, unknown>> {
    const running = await this.findRunning();
    let detected: string | undefined;
    let detectError: string | undefined;
    try { detected = findBrowserBinary(this.config.browserBin).path; } catch (e) { detectError = (e as Error).message; }
    return {
      running: !!running,
      cdpHost: LOOPBACK,
      port: running?.port ?? this.config.port,
      pid: running?.pid,
      protocol: running ? (running.protocol ?? (isFirefoxBinary(running.browserBin) ? "bidi" : "cdp")) : (detected ? (isFirefoxBinary(detected) ? "bidi" : "cdp") : undefined),
      browser: running
        ? ((running.protocol === "bidi" || isFirefoxBinary(running.browserBin))
            ? (this.handle?.browser ?? "Firefox")
            : (await probeCdp(running.port))?.Browser)
        : undefined,
      browserBinary: detected,
      browserBinaryError: detectError,
      profileDir: this.profileDir,
      headless: running?.headless,
      allowUnsafeUrls: this.config.allowUnsafeUrls,
      label: this.config.label,
      groupColor: this.config.groupColor,
      tabGroups: this.config.tabGroups,
      restoreSession: this.config.restoreSession,
    };
  }
}
