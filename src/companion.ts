import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  BROWSER_KEYS,
  type BrowserKey,
  CompanionConfig,
  DEFAULT_LABEL,
  MARKER_FILE,
  normalizeBrowserKey,
  resolveAllowedBrowsers,
  secondaryProfileDir,
} from "./config.js";
import { BrowserManager, BrowserHandle, clearStaleFirefoxProfileLock, readFirefoxLockPid } from "./browser.js";
import {
  BrowserConnectionError,
  OwnedBrowserStore,
  buildConnectionErrorPayload,
  classifyConnectionError,
  ownedBrowsersStatePath,
  terminateVerifiedOwnedProcess,
  verifyPidMatchesCompanionProfile,
  type ConnectionErrorPayload,
  type OwnedBrowserRecord,
} from "./owned-state.js";
import {
  type InstalledBrowserInfo,
  browserKeyFromBinary,
  detectInstalledBrowsers,
  resolvePrimaryBrowserKey,
} from "./discovery.js";
import { OwnershipStore, OwnedTab } from "./ownership.js";
import { validateUrl } from "./urls.js";
import {
  applyCompanionPrefix,
  formatGroupTitle,
  privacyPadlockStartScript,
  privacyPadlockStopScript,
  stripCompanionPrefix,
  titlePrefixGuardScript,
  workingIndicatorStartScript,
  workingIndicatorStopScript,
} from "./labels.js";
import { ensureBotCursorScript } from "./cursor.js";
import { DEFAULT_AGENT_LABEL, agentCallStore, pickAgentLabel, resolveAgentBrand } from "./agent-brand.js";
import { ensureActiveBorderScript } from "./border.js";
import {
  isLinuxWayland,
  raiseBrowserWindowOs,
  type OsRaiseOptions,
  type OsRaiseResult,
} from "./window-focus.js";
import {
  detectSensitiveUrl,
  PRIVACY_BOOLEAN_CHECK_SCRIPT,
  PrivacyReason,
  PrivacyStandOffError,
  PrivacyState,
} from "./privacy.js";

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

const STARTER_URLS = new Set(["", "about:blank", "about:home", "about:newtab", "chrome://newtab/", "brave://newtab/"]);

export interface CompanionOptions {
  /** Injectable browser detector (tests). */
  detectBrowsers?: () => InstalledBrowserInfo[];
  /** Injectable primary BrowserManager (tests). */
  primaryManager?: BrowserManager;
  /** Injectable secondary BrowserManager factory (tests). */
  createSecondaryManager?: (key: BrowserKey, binPath: string, profileDir: string) => BrowserManager;
  /** Injectable primary browser key override (tests). */
  primaryBrowserKey?: BrowserKey;
  /** Injectable OS platform override (tests). */
  platform?: NodeJS.Platform;
  /** Injectable environment override (tests). */
  env?: NodeJS.ProcessEnv;
  /** Injectable OS-level window raise helper (tests). */
  raiseWindowOs?: (opts: OsRaiseOptions) => Promise<OsRaiseResult>;
  /** Injectable owned-browser PID state store (tests). */
  ownedBrowsers?: OwnedBrowserStore;
  /** Injectable companion-owned PID termination helper (tests). */
  terminateOwnedProcess?: typeof terminateVerifiedOwnedProcess;
}

/** High-level operations exposed as MCP tools. Every tab operation enforces ownership and privacy stand-off. */
export class Companion {
  readonly browser: BrowserManager;
  readonly ownership: OwnershipStore;
  readonly ownedBrowsers: OwnedBrowserStore;
  private readonly terminateOwnedProcessFn: typeof terminateVerifiedOwnedProcess;
  private readonly detectBrowsersFn: () => InstalledBrowserInfo[];
  private readonly createSecondaryManagerFn?: (key: BrowserKey, binPath: string, profileDir: string) => BrowserManager;
  private readonly platform: NodeJS.Platform;
  private readonly env: NodeJS.ProcessEnv;
  private readonly raiseWindowOsFn: (opts: OsRaiseOptions) => Promise<OsRaiseResult>;
  private primaryKeyCache?: BrowserKey;
  private secondaryManagers = new Map<BrowserKey, BrowserManager>();
  private launchingBrowsers = new Map<BrowserKey, Promise<{ manager: BrowserManager; handle: BrowserHandle; browserKey: BrowserKey }>>();
  private sessions = new Map<string, string>();
  private sessionToTarget = new Map<string, string>();
  private extWorkerSessions = new Map<BrowserKey, { targetId: string; sessionId: string }>();
  private workingTabs = new Set<string>();
  private privacyLocks = new Map<string, PrivacyState>();
  private privacyCheckedUrl = new Map<string, string>();
  private hookedClients = new WeakSet<object>();
  /** Per-tab cursor label override set via open_tab agentName (raw value). */
  private tabAgentNames = new Map<string, string>();
  /** Every companion label ever applied to a tab title in this process (so brand changes never stack prefixes). */
  private appliedTitleLabels = new Set<string>();

  constructor(readonly config: CompanionConfig, opts: CompanionOptions = {}) {
    this.browser = opts.primaryManager ?? new BrowserManager(config);
    fs.mkdirSync(this.browser.profileDir, { recursive: true, mode: 0o700 });
    this.ownership = new OwnershipStore(this.browser.profileDir);
    this.ownedBrowsers = opts.ownedBrowsers ?? new OwnedBrowserStore(ownedBrowsersStatePath(this.browser.profileDir));
    this.terminateOwnedProcessFn = opts.terminateOwnedProcess ?? terminateVerifiedOwnedProcess;
    this.detectBrowsersFn = opts.detectBrowsers ?? (() => detectInstalledBrowsers(this.config.browserBin));
    this.createSecondaryManagerFn = opts.createSecondaryManager;
    this.primaryKeyCache = opts.primaryBrowserKey;
    this.platform = opts.platform ?? process.platform;
    this.env = opts.env ?? process.env;
    this.raiseWindowOsFn = opts.raiseWindowOs ?? raiseBrowserWindowOs;
  }

  private tryPrimaryBrowserKey(): BrowserKey | undefined {
    if (this.primaryKeyCache) return this.primaryKeyCache;
    const marker = this.browser.readMarker();
    if (marker?.browserBin) {
      this.primaryKeyCache = browserKeyFromBinary(marker.browserBin);
      return this.primaryKeyCache;
    }
    const resolved = resolvePrimaryBrowserKey(this.config.browserBin);
    if (resolved) {
      this.primaryKeyCache = resolved;
      return resolved;
    }
    const firstInstalled = this.detectBrowsersFn().find((b) => b.installed);
    if (firstInstalled) {
      this.primaryKeyCache = firstInstalled.browser;
      return firstInstalled.browser;
    }
    return undefined;
  }

  private getAllowedBrowsers(): BrowserKey[] {
    const installed = this.detectBrowsersFn();
    const hasCustom = installed.some((b) => b.browser === "custom" && b.installed);
    return resolveAllowedBrowsers(this.config.allowedBrowsers, this.tryPrimaryBrowserKey(), hasCustom);
  }

  /** Re-discover any secondary companion browser instances already running under <profileDir>/browsers/*. */
  private discoverExistingSecondaryManagers(): void {
    const browsersRoot = path.join(this.browser.profileDir, "browsers");
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(browsersRoot, { withFileTypes: true });
    } catch {
      return;
    }
    const primaryKey = this.tryPrimaryBrowserKey();
    for (const ent of entries) {
      if (!ent.isDirectory()) continue;
      let key: BrowserKey;
      try {
        key = normalizeBrowserKey(ent.name);
      } catch {
        continue;
      }
      if (key === primaryKey || this.secondaryManagers.has(key)) continue;
      let dir = secondaryProfileDir(this.browser.profileDir, key);
      let binPath: string | undefined;
      const readBin = (d: string): string | undefined => {
        try {
          const m = JSON.parse(fs.readFileSync(path.join(d, MARKER_FILE), "utf8")) as { browserBin?: string };
          return m.browserBin;
        } catch {
          return undefined;
        }
      };
      if (fs.existsSync(path.join(dir, MARKER_FILE))) {
        binPath = readBin(dir);
      } else if (key === "firefox") {
        const snapDir = path.join(os.homedir(), "browser-companion-mcp", "firefox-profile");
        if (!fs.existsSync(path.join(snapDir, MARKER_FILE))) continue;
        dir = snapDir;
        binPath = readBin(snapDir);
      } else {
        continue;
      }
      const mgr = this.createSecondaryManagerFn
        ? this.createSecondaryManagerFn(key, binPath ?? "", dir)
        : new BrowserManager({ ...this.config, browserBin: binPath, profileDir: dir, port: 0 });
      this.secondaryManagers.set(key, mgr);
    }
  }

  private getOrCreateSecondaryManager(key: BrowserKey, binPath: string): BrowserManager {
    const existing = this.secondaryManagers.get(key);
    if (existing) return existing;
    const dir = secondaryProfileDir(this.browser.profileDir, key);
    const mgr = this.createSecondaryManagerFn
      ? this.createSecondaryManagerFn(key, binPath, dir)
      : new BrowserManager({ ...this.config, browserBin: binPath, profileDir: dir, port: 0 });
    this.secondaryManagers.set(key, mgr);
    return mgr;
  }

  private getManagerForKey(key: BrowserKey | undefined): BrowserManager | undefined {
    const primaryKey = this.tryPrimaryBrowserKey();
    if (!key || key === primaryKey) return this.browser;
    this.discoverExistingSecondaryManagers();
    return this.secondaryManagers.get(key);
  }

  private async getRunningInstances(): Promise<Array<{ browserKey: BrowserKey; manager: BrowserManager; handle: BrowserHandle }>> {
    this.discoverExistingSecondaryManagers();
    const out: Array<{ browserKey: BrowserKey; manager: BrowserManager; handle: BrowserHandle }> = [];
    const primaryKey = this.tryPrimaryBrowserKey() ?? "custom";
    try {
      const h = await this.browser.connect();
      this.ensureClientEventHooks(h, primaryKey);
      out.push({ browserKey: primaryKey, manager: this.browser, handle: h });
    } catch { /* primary not running */ }
    for (const [key, mgr] of this.secondaryManagers.entries()) {
      if (key === primaryKey) continue;
      try {
        const h = await mgr.connect();
        this.ensureClientEventHooks(h, key);
        out.push({ browserKey: key, manager: mgr, handle: h });
      } catch { /* secondary not running */ }
    }
    return out;
  }

  /** Disconnect CDP sockets for primary and all secondary browser instances without killing detached browsers. */
  disconnectAll(): void {
    this.browser.disconnect();
    for (const mgr of this.secondaryManagers.values()) {
      mgr.disconnect();
    }
  }

  // ---------- lifecycle ----------

  async status(): Promise<Record<string, unknown>> {
    const s = await this.browser.status();
    const instances = await this.getRunningInstances();
    const live = new Set<string>();
    for (const inst of instances) {
      try {
        for (const t of await this.liveTargets(inst.handle)) {
          if (t.type === "page") live.add(t.targetId);
        }
      } catch { /* ignore */ }
    }
    const owned = this.ownership.list();
    const lockedCount = [...this.privacyLocks.entries()].filter(([id, st]) => st.locked && live.has(id)).length;
    const anyRunning = Boolean(s.running) || instances.length > 0;
    return {
      ...s,
      primaryBrowser: this.tryPrimaryBrowserKey() ?? null,
      allowedBrowsers: this.getAllowedBrowsers(),
      runningBrowsers: instances.map((i) => i.browserKey),
      ownedTabs: owned.filter((t) => live.has(t.targetId)).length,
      staleOwnedTabs: anyRunning ? owned.filter((t) => !live.has(t.targetId)).length : 0,
      privacyLockedTabs: lockedCount,
      totalPageTabs: live.size,
      ownershipStateFile: this.ownership.file,
    };
  }

  async listBrowsers(): Promise<Record<string, unknown>> {
    this.discoverExistingSecondaryManagers();
    const installed = this.detectBrowsersFn();
    const primaryKey = this.tryPrimaryBrowserKey() ?? null;
    const allowedBrowsers = this.getAllowedBrowsers();
    const allowedSet = new Set<BrowserKey>(allowedBrowsers);
    const owned = this.ownership.list();

    const browsers: Array<{
      browser: BrowserKey;
      protocol: "cdp" | "bidi";
      installed: boolean;
      executablePath: string | null;
      allowed: boolean;
      primary: boolean;
      running: boolean;
      cdpPort: number | null;
      tabCount: number;
    }> = [];

    for (const entry of installed) {
      const isPrimary = entry.browser === primaryKey;
      const mgr = isPrimary ? this.browser : this.secondaryManagers.get(entry.browser);
      const marker = mgr ? await mgr.findRunning() : undefined;
      const running = Boolean(marker);
      let tabCount = 0;
      if (running && mgr) {
        const ownedForBrowser = owned.filter((t) => (t.browser ?? primaryKey) === entry.browser);
        try {
          const h = await mgr.connect();
          const liveIds = new Set((await this.liveTargets(h)).filter((t) => t.type === "page").map((t) => t.targetId));
          tabCount = ownedForBrowser.filter((t) => liveIds.has(t.targetId)).length;
        } catch {
          tabCount = ownedForBrowser.length;
        }
      }
      browsers.push({
        browser: entry.browser,
        protocol: entry.browser === "firefox" ? "bidi" : "cdp",
        installed: entry.installed,
        executablePath: entry.executablePath,
        allowed: allowedSet.has(entry.browser),
        primary: isPrimary,
        running,
        cdpPort: marker?.port ?? null,
        tabCount,
      });
    }

    return {
      primaryBrowser: primaryKey,
      allowedBrowsers,
      browsers,
    };
  }

  async launch(opts: { headless?: boolean; browser?: string; restoreSession?: boolean } = {}): Promise<Record<string, unknown>> {
    const requested = opts.browser?.trim().toLowerCase();
    const knownKey = requested && (BROWSER_KEYS as readonly string[]).includes(requested) ? (requested as BrowserKey) : undefined;
    const primaryBefore = this.tryPrimaryBrowserKey();
    if (knownKey && knownKey !== primaryBefore) {
      const { manager, handle } = await this.ensureBrowserForOpenTab(knownKey);
      const marker = manager.readMarker();
      const pid = handle.pid ?? marker?.pid;
      const protocol = handle.protocol ?? marker?.protocol ?? (knownKey === "firefox" ? "bidi" : "cdp");
      if (typeof pid === "number" && pid > 0) {
        this.ownedBrowsers.record({
          browser: knownKey,
          pid,
          profileDir: manager.profileDir,
          port: handle.port,
          protocol,
          startedAt: marker?.startedAt ?? new Date().toISOString(),
        });
      }
      return {
        launched: !handle.attached,
        reused: handle.attached,
        port: handle.port,
        pid: handle.pid ?? marker?.pid,
        browser: handle.browser,
        browserKey: knownKey,
        protocol: handle.protocol ?? marker?.protocol ?? (knownKey === "firefox" ? "bidi" : "cdp"),
        cdpHost: "127.0.0.1",
        profileDir: manager.profileDir,
      };
    }
    const h = await this.browser.launch({ headless: opts.headless, browserBin: knownKey ? undefined : opts.browser, restoreSession: opts.restoreSession });
    const marker = this.browser.readMarker();
    if (marker?.browserBin) {
      this.primaryKeyCache = browserKeyFromBinary(marker.browserBin);
    }
    const primaryKey = this.tryPrimaryBrowserKey() ?? "custom";
    this.ensureClientEventHooks(h, primaryKey);
    const primaryPid = h.pid ?? marker?.pid;
    if (typeof primaryPid === "number" && primaryPid > 0) {
      this.ownedBrowsers.record({
        browser: primaryKey,
        pid: primaryPid,
        profileDir: this.browser.profileDir,
        port: h.port,
        protocol: h.protocol ?? h.client.protocol ?? "cdp",
        startedAt: marker?.startedAt ?? new Date().toISOString(),
      });
    }
    return {
      launched: !h.reused,
      reused: h.reused,
      port: h.port,
      pid: h.pid,
      browser: h.browser,
      browserKey: primaryKey,
      protocol: h.protocol ?? h.client.protocol ?? "cdp",
      cdpHost: "127.0.0.1",
      profileDir: this.browser.profileDir,
    };
  }

  private lookupVerifiedOwnedRecord(key: BrowserKey): OwnedBrowserRecord | null {
    const stored = this.ownedBrowsers.getVerified(key);
    if (stored) return stored;
    // Fallback 1: check dedicated companion marker file (for browsers started before owned-browsers.json existed)
    const mgr = this.getManagerForKey(key);
    const marker = mgr?.readMarker();
    if (
      mgr &&
      marker &&
      typeof marker.pid === "number" &&
      marker.pid > 0 &&
      verifyPidMatchesCompanionProfile(marker.pid, mgr.profileDir)
    ) {
      return {
        browser: key,
        pid: marker.pid,
        profileDir: mgr.profileDir,
        port: marker.port,
        protocol: marker.protocol ?? (key === "firefox" ? "bidi" : "cdp"),
        startedAt: marker.startedAt,
      };
    }
    // Fallback 2 (Firefox): inspect dedicated companion Firefox profile lock symlink (e.g. 10.0.3.1:+<pid>)
    // and apply the exact same verifyPidMatchesCompanionProfile guard so personal Firefox is never matched.
    if (key === "firefox") {
      const candidates = [
        ...(mgr ? [mgr.profileDir] : []),
        secondaryProfileDir(this.browser.profileDir, "firefox"),
        path.join(os.homedir(), "browser-companion-mcp", "firefox-profile"),
      ];
      const seen = new Set<string>();
      for (const dir of candidates) {
        const resolved = path.resolve(dir);
        if (seen.has(resolved)) continue;
        seen.add(resolved);
        const lockPid = readFirefoxLockPid(resolved);
        if (lockPid && verifyPidMatchesCompanionProfile(lockPid, resolved)) {
          let port = marker?.port ?? 0;
          try {
            const m = JSON.parse(fs.readFileSync(path.join(resolved, MARKER_FILE), "utf8")) as { port?: number };
            if (typeof m.port === "number" && m.port > 0) port = m.port;
          } catch { /* ignore */ }
          return {
            browser: "firefox",
            pid: lockPid,
            profileDir: resolved,
            port,
            protocol: "bidi",
            startedAt: marker?.startedAt ?? new Date().toISOString(),
          };
        }
      }
    }
    return null;
  }

  private syncOwnedTargetsToState(key: BrowserKey, primaryKey: BrowserKey): void {
    const existing = this.ownedBrowsers.getRaw(key);
    if (!existing) return;
    const ownedIds = this.ownership
      .list()
      .filter((t) => (t.browser ?? primaryKey) === key)
      .map((t) => t.targetId);
    this.ownedBrowsers.record({ ...existing, ownedTargets: ownedIds });
  }

  /**
   * Check whether a connected browser handle contains any non-companion (personal) tabs.
   * If so, we MUST NEVER terminate the browser process — only close companion-owned tabs!
   */
  private async hasPersonalTabs(h: BrowserHandle): Promise<boolean> {
    try {
      const targets = await this.liveTargets(h);
      return targets.some(
        (t) => t.type === "page" && !this.ownership.isOwned(t.targetId) && !STARTER_URLS.has((t.url ?? "").trim()),
      );
    } catch {
      return false;
    }
  }

  /** Close only companion-owned tabs on an attached browser, leaving personal tabs 100% untouched. */
  private async cleanupAttachedOwnedTabs(
    h: BrowserHandle,
    key: BrowserKey,
    primaryKey: BrowserKey,
  ): Promise<{ browser: BrowserKey; stopped: boolean; closedTabs: number; method: string; message: string }> {
    const ownedForBrowser = this.ownership.list().filter((t) => (t.browser ?? primaryKey) === key);
    let closedTabs = 0;
    for (const tab of ownedForBrowser) {
      try {
        await h.client.send("Target.closeTarget", { targetId: tab.targetId });
        closedTabs += 1;
      } catch {
        // tab may already be closed
      }
      this.ownership.remove([tab.targetId]);
    }
    this.clearTabRuntimeState(key, primaryKey);
    this.syncOwnedTargetsToState(key, primaryKey);
    return {
      browser: key,
      stopped: true,
      closedTabs,
      method: "attached-cleanup",
      message: `Closed ${closedTabs} companion-owned tab(s) in attached ${key}; personal tabs left untouched.`,
    };
  }

  private clearTabRuntimeState(key: BrowserKey, primaryKey: BrowserKey): void {
    for (const t of this.ownership.list()) {
      if ((t.browser ?? primaryKey) !== key) continue;
      this.sessions.delete(t.targetId);
      this.privacyLocks.delete(t.targetId);
      this.privacyCheckedUrl.delete(t.targetId);
      this.workingTabs.delete(t.targetId);
    }
  }

  private async recoverStaleOwnedBrowser(
    key: BrowserKey,
    force: boolean,
  ): Promise<{ browser: BrowserKey; stopped: boolean; pid?: number; method?: string; processRecoveryEnabled?: boolean; message: string } | null> {
    const rec = this.lookupVerifiedOwnedRecord(key);
    if (!rec) return null;
    if (!this.config.processRecoveryEnabled) {
      return {
        browser: key,
        stopped: false,
        pid: rec.pid,
        processRecoveryEnabled: false,
        message: `Process recovery is disabled (--no-process-recovery / BCM_PROCESS_RECOVERY=0); refusing to terminate stale companion ${key} process (PID ${rec.pid}).`,
      };
    }
    const term = await this.terminateOwnedProcessFn(rec, {
      force,
      onConfirmedDead: () => {
        if (rec.protocol === "bidi") clearStaleFirefoxProfileLock(rec.profileDir);
        try { fs.rmSync(path.join(rec.profileDir, MARKER_FILE), { force: true }); } catch { /* ignore */ }
      },
    });
    if (term.stopped) {
      this.ownedBrowsers.remove(key);
    }
    return {
      browser: key,
      stopped: term.stopped,
      pid: rec.pid,
      method: "owned-state-recovery",
      message: term.message,
    };
  }

  /**
   * Convert any CDP/BiDi connection failure into the structured ConnectionErrorPayload
   * (with verified companion-only ownedPid and 1-retry-then-stand-down recoveryAction).
   * Returns null for non-connection errors so they remain ordinary error strings.
   */
  formatToolError(err: unknown, context?: { browser?: string; targetId?: string }): ConnectionErrorPayload | null {
    if (err instanceof BrowserConnectionError && err.payload) {
      return err.payload;
    }
    const code = classifyConnectionError(err);
    if (!code) return null;

    const rawMessage = err instanceof Error ? err.message : String(err);
    const primaryKey = this.tryPrimaryBrowserKey() ?? "custom";
    let browserKey: BrowserKey = primaryKey;
    const rawBrowser =
      (err instanceof BrowserConnectionError ? err.browser : undefined) ??
      context?.browser ??
      (context?.targetId ? this.ownership.get(context.targetId)?.browser : undefined) ??
      (code === "STALE_BIDI_SESSION" ? "firefox" : undefined);
    if (rawBrowser) {
      try {
        browserKey = normalizeBrowserKey(rawBrowser);
      } catch {
        browserKey = code === "STALE_BIDI_SESSION" ? "firefox" : primaryKey;
      }
    }

    const verified = this.lookupVerifiedOwnedRecord(browserKey);
    const mgr = this.getManagerForKey(browserKey);
    const marker = mgr?.readMarker();
    const portFromMsgMatch = rawMessage.match(/(?:port\s+|127\.0\.0\.1:)(\d{2,5})/i);
    const portFromMsg = portFromMsgMatch ? Number(portFromMsgMatch[1]) : null;
    const port: number | null =
      (err instanceof BrowserConnectionError && err.port !== null ? err.port : null) ??
      (portFromMsg && Number.isInteger(portFromMsg) ? portFromMsg : null) ??
      verified?.port ??
      marker?.port ??
      null;

    return buildConnectionErrorPayload({
      code,
      message: rawMessage,
      browser: browserKey,
      port,
      ownedPid: verified?.pid ?? null,
      processRecoveryEnabled: this.config.processRecoveryEnabled,
    });
  }

  private async stopSingleManager(
    key: BrowserKey,
    mgr: BrowserManager | undefined,
    primaryKey: BrowserKey,
    force: boolean,
  ): Promise<{ browser: BrowserKey; stopped: boolean; pid?: number; closedTabs?: number; method?: string; processRecoveryEnabled?: boolean; message: string }> {
    // Safety first: if connected and the browser has personal/unowned tabs (e.g. attached primary Brave),
    // NEVER terminate the browser process — close only companion-owned tabs!
    if (mgr) {
      try {
        const h = await mgr.connect();
        if (h.attached && (await this.hasPersonalTabs(h))) {
          return await this.cleanupAttachedOwnedTabs(h, key, primaryKey);
        }
      } catch {
        // not connectable -> proceed to normal stop / stale-PID recovery
      }
    }

    if (force && !this.config.processRecoveryEnabled) {
      const rec = this.lookupVerifiedOwnedRecord(key);
      if (!mgr || rec) {
        return {
          browser: key,
          stopped: false,
          ...(rec ? { pid: rec.pid } : {}),
          processRecoveryEnabled: false,
          message: `Process recovery is disabled (--no-process-recovery / BCM_PROCESS_RECOVERY=0); refusing forced termination for ${key}.`,
        };
      }
    }

    const r = mgr ? await mgr.stop() : { stopped: false, message: "Companion browser is not running." };
    if (r.stopped) {
      // Remove owned tabs & state only when confirmed stopped
      for (const t of this.ownership.list()) {
        if ((t.browser ?? primaryKey) === key) this.ownership.remove([t.targetId]);
      }
      this.ownedBrowsers.remove(key);
      this.clearTabRuntimeState(key, primaryKey);
      return { browser: key, ...r, method: "managed" };
    }

    if (force || this.config.processRecoveryEnabled) {
      const recovered = await this.recoverStaleOwnedBrowser(key, force);
      if (recovered) {
        if (recovered.stopped) {
          for (const t of this.ownership.list()) {
            if ((t.browser ?? primaryKey) === key) this.ownership.remove([t.targetId]);
          }
          this.clearTabRuntimeState(key, primaryKey);
        }
        return recovered;
      }
    }

    this.clearTabRuntimeState(key, primaryKey);
    return { browser: key, ...r };
  }

  async stop(opts: { browser?: string; force?: boolean } = {}): Promise<Record<string, unknown>> {
    this.discoverExistingSecondaryManagers();
    const primaryKey = this.tryPrimaryBrowserKey() ?? "custom";
    const force = Boolean(opts.force);

    if (opts.browser) {
      const key = normalizeBrowserKey(opts.browser);
      const mgr = key === primaryKey ? this.browser : this.secondaryManagers.get(key);
      return await this.stopSingleManager(key, mgr, primaryKey, force);
    }

    const primaryRes = await this.stopSingleManager(primaryKey, this.browser, primaryKey, force);
    const instances: Array<{ browser: BrowserKey; stopped: boolean; pid?: number; closedTabs?: number; method?: string; message: string }> = [
      primaryRes,
    ];
    for (const [key, mgr] of this.secondaryManagers.entries()) {
      if (key === primaryKey) continue;
      instances.push(await this.stopSingleManager(key, mgr, primaryKey, force));
    }

    // Also recover any remaining verified stale companion browsers from persisted state or Firefox lock symlink
    if (this.config.processRecoveryEnabled) {
      const candidateKeys = new Set<BrowserKey>(this.ownedBrowsers.listVerified().map((r) => r.browser));
      candidateKeys.add("firefox");
      for (const key of candidateKeys) {
        if (instances.some((i) => i.browser === key && i.stopped)) continue;
        const recovered = await this.recoverStaleOwnedBrowser(key, force);
        if (recovered) instances.push(recovered);
      }
    }

    this.sessions.clear();
    this.sessionToTarget.clear();
    this.extWorkerSessions.clear();
    this.workingTabs.clear();
    this.privacyLocks.clear();
    this.privacyCheckedUrl.clear();
    this.launchingBrowsers.clear();

    const stoppedAny = instances.some((i) => i.stopped);
    const failed = instances.filter((i) => !i.stopped && !i.message.includes("not running"));
    if (instances.length === 1) {
      return { ...primaryRes, instances };
    }
    return {
      stopped: failed.length === 0 && stoppedAny,
      pid: primaryRes.pid,
      message:
        failed.length > 0
          ? "Some companion browsers did not exit: " + failed.map((f) => f.browser).join(", ") + "."
          : stoppedAny
            ? "Stopped " + instances.filter((i) => i.stopped).length + " companion browser instance(s)."
            : "Companion browser is not running.",
      instances,
    };
  }
  private async conn(): Promise<BrowserHandle> {
    const h = await this.browser.connect();
    this.ensureClientEventHooks(h, this.tryPrimaryBrowserKey() ?? "custom");
    return h;
  }

  private ensureClientEventHooks(h: BrowserHandle, browserKey: BrowserKey): void {
    if (this.hookedClients.has(h.client)) return;
    this.hookedClients.add(h.client);
    // Clear any stale cached sessions belonging to an earlier ProtocolClient for this browser.
    const prefix = browserKey + ":";
    for (const [k, tid] of Array.from(this.sessionToTarget.entries())) {
      if (k.startsWith(prefix)) {
        this.sessionToTarget.delete(k);
        this.sessions.delete(tid);
      }
    }
    this.extWorkerSessions.delete(browserKey);
    h.client.onEvent((method, params, sessionId) => {
      if (method === "Target.targetInfoChanged" && params?.targetInfo?.type === "page") {
        const tid = params.targetInfo.targetId as string | undefined;
        if (tid && this.ownership.isOwned(tid)) {
          const url = typeof params.targetInfo.url === "string" ? params.targetInfo.url : undefined;
          const prev = this.privacyLocks.get(tid);
          const urlReason = detectSensitiveUrl(url);
          if (urlReason && (!prev?.locked || prev.reason !== urlReason || prev.lockedUrl !== url)) {
            this.session(h, browserKey, tid).then((sid) => this.engagePrivacyLock(h, tid, sid, urlReason, url)).catch(() => undefined);
          } else if (prev?.locked && url && url !== prev.lockedUrl && !urlReason) {
            this.session(h, browserKey, tid).then((sid) => this.reconcilePrivacy(h, tid, sid, { forceDomCheck: true })).catch(() => undefined);
          }
        }
      } else if (
        (method === "Page.frameNavigated" && !params?.frame?.parentId) ||
        method === "Page.domContentEventFired" ||
        method === "Page.loadEventFired"
      ) {
        const tid = sessionId ? this.sessionToTarget.get(browserKey + ":" + sessionId) : undefined;
        if (tid && sessionId && this.ownership.isOwned(tid)) {
          this.reconcilePrivacy(h, tid, sessionId, { forceDomCheck: true }).catch(() => undefined);
        }
      } else if (method === "Target.detachedFromTarget" && typeof params?.sessionId === "string") {
        const detachedSid = params.sessionId as string;
        const tid = this.sessionToTarget.get(browserKey + ":" + detachedSid);
        this.sessionToTarget.delete(browserKey + ":" + detachedSid);
        if (tid && this.sessions.get(tid) === detachedSid) this.sessions.delete(tid);
      } else if (method === "Target.targetDestroyed" && typeof params?.targetId === "string") {
        const tid = params.targetId as string;
        const sid = this.sessions.get(tid);
        if (sid) this.sessionToTarget.delete(browserKey + ":" + sid);
        this.sessions.delete(tid);
        this.workingTabs.delete(tid);
        this.privacyLocks.delete(tid);
        this.privacyCheckedUrl.delete(tid);
      }
    });
  }

  // ---------- tabs & visual indicators ----------

  /**
   * Firefox BiDi browsingContext.getTree carries no title, so read document.title for tabs that are
   * not privacy-locked. Locked tabs are never scripted and keep an empty title.
   */
  private async fillMissingTitle(
    h: BrowserHandle,
    browserKey: BrowserKey,
    info: { targetId: string; title: string; url: string } | undefined,
    privacyLocked: boolean,
  ): Promise<string> {
    if (!info) return "";
    if (info.title || privacyLocked || (h.protocol ?? h.client.protocol) !== "bidi") return info.title ?? "";
    try {
      const sid = await this.session(h, browserKey, info.targetId);
      const t = await this.evaluate<string>(h, sid, 'document.title || ""');
      return typeof t === "string" ? t : "";
    } catch {
      return "";
    }
  }

  private async liveTargets(h: BrowserHandle) {
    const { targetInfos } = await h.client.send<{ targetInfos: { targetId: string; type: string; title: string; url: string }[] }>("Target.getTargets");
    return targetInfos;
  }

  private async getTargetUrl(h: BrowserHandle, targetId: string): Promise<string | undefined> {
    try {
      const r = await h.client.send<{ targetInfo?: { url?: string } }>("Target.getTargetInfo", { targetId });
      if (r.targetInfo?.url) return r.targetInfo.url;
    } catch { /* fallback below */ }
    const found = (await this.liveTargets(h)).find((t) => t.targetId === targetId);
    return found?.url;
  }

  /**
   * Run a non-fatal visual-overlay script with single-retry recovery for stale/detached CDP sessions
   * or transient navigation context swaps (e.g. chrome.windows.create -> cross-origin commit).
   */
  private async evaluateOverlay<T>(
    h: BrowserHandle,
    sessionId: string,
    expression: string,
    ctx?: { browserKey: BrowserKey; targetId: string },
  ): Promise<T | undefined> {
    try {
      return await this.evaluate<T>(h, sessionId, expression);
    } catch (err) {
      if (!ctx) return undefined;
      const msg = err instanceof Error ? err.message : String(err);
      const sessionLost = /session.*not found|target closed|detached|invalid session/i.test(msg);
      if (sessionLost) {
        const oldSid = this.sessions.get(ctx.targetId);
        if (oldSid) this.sessionToTarget.delete(ctx.browserKey + ":" + oldSid);
        this.sessions.delete(ctx.targetId);
      } else {
        await sleep(50);
      }
      try {
        const freshSid = sessionLost ? await this.session(h, ctx.browserKey, ctx.targetId) : sessionId;
        return await this.evaluate<T>(h, freshSid, expression);
      } catch {
        return undefined;
      }
    }
  }

  /** Apply or clear the active-working indicator on an owned tab's document.title and install title guard. Never throws. */
  private async setTabTitle(
    h: BrowserHandle,
    sessionId: string,
    tag: string | undefined,
    working: boolean,
    ctx?: { browserKey: BrowserKey; targetId: string },
  ): Promise<string | undefined> {
    const titleLabel = this.tabLabel(ctx?.targetId);
    this.appliedTitleLabels.add(titleLabel);
    const guarded = await this.evaluateOverlay<string>(
      h,
      sessionId,
      titlePrefixGuardScript({ label: titleLabel, tag, working, previousLabels: this.previousTitleLabels(titleLabel) }),
      ctx,
    );
    if (typeof guarded === "string" && guarded.length > 0) return guarded;
    try {
      const cur = await this.evaluate<string>(h, sessionId, 'document.title || ""');
      const next = applyCompanionPrefix(cur, { label: titleLabel, tag, working, previousLabels: this.previousTitleLabels(titleLabel) });
      await this.evaluate(h, sessionId, 'document.title = ' + JSON.stringify(next));
      return next;
    } catch {
      return undefined;
    }
  }

  /** Start or stop the animated flipping hourglass favicon + title indicator on an owned tab. Never throws. */
  private async setWorkingIndicator(h: BrowserHandle, sessionId: string, tag: string | undefined, active: boolean, targetId?: string): Promise<void> {
    try {
      const label = this.tabLabel(targetId);
      this.appliedTitleLabels.add(label);
      const prev = this.previousTitleLabels(label);
      const script = active ? workingIndicatorStartScript(label, tag, prev) : workingIndicatorStopScript(label, tag, prev);
      await this.evaluate(h, sessionId, script);
    } catch { /* ignore */ }
  }

  /** Pulse the active-action fading viewport border (fades in smoothly, fades out after graceMs). Never throws. */
  private async borderPulse(
    h: BrowserHandle,
    sessionId: string,
    graceMs = 450,
    ctx?: { browserKey: BrowserKey; targetId: string },
  ): Promise<void> {
    const ms = Math.max(50, Math.round(graceMs));
    const script = `(() => { (${ensureActiveBorderScript(this.config.groupColor)}); return Boolean(window.__bcmBorder && (window.__bcmBorder.pulse(${ms}), true)); })()`;
    await this.evaluateOverlay(h, sessionId, script, ctx);
  }

  /** Hold the active-action viewport border visible (e.g. during set_tab_working or drag) or fade it out immediately. */
  private async borderHold(
    h: BrowserHandle,
    sessionId: string,
    active: boolean,
    ctx?: { browserKey: BrowserKey; targetId: string },
  ): Promise<void> {
    const script = `(() => { (${ensureActiveBorderScript(this.config.groupColor)}); return Boolean(window.__bcmBorder && (window.__bcmBorder.hold(${active ? "true" : "false"}), true)); })()`;
    await this.evaluateOverlay(h, sessionId, script, ctx);
  }

  /** Immediately fade out the active-action viewport border. */
  private async borderHideNow(
    h: BrowserHandle,
    sessionId: string,
    ctx?: { browserKey: BrowserKey; targetId: string },
  ): Promise<void> {
    await this.evaluateOverlay(h, sessionId, "window.__bcmBorder && window.__bcmBorder.hideNow()", ctx);
  }

  // ---------- privacy stand-off ----------

  private async engagePrivacyLock(h: BrowserHandle, targetId: string, sessionId: string, reason: PrivacyReason, url?: string): Promise<PrivacyState> {
    const state: PrivacyState = {
      locked: true,
      reason,
      lockedUrl: url,
      lockedAt: new Date().toISOString(),
    };
    this.privacyLocks.set(targetId, state);
    this.workingTabs.delete(targetId);
    const tag = this.ownership.get(targetId)?.tag;
    try {
      await this.evaluate(h, sessionId, privacyPadlockStartScript(this.titleLabelFor(targetId), tag, this.previousTitleLabels(this.titleLabelFor(targetId))));
    } catch { /* page may be mid-navigation */ }
    return state;
  }

  private async releasePrivacyLock(h: BrowserHandle, targetId: string, sessionId: string): Promise<PrivacyState> {
    this.privacyLocks.delete(targetId);
    const tag = this.ownership.get(targetId)?.tag;
    try {
      await this.evaluate(h, sessionId, privacyPadlockStopScript(this.titleLabelFor(targetId), tag, this.previousTitleLabels(this.titleLabelFor(targetId))));
    } catch { /* ignore */ }
    return { locked: false };
  }

  /**
   * Check whether an owned tab is on a sensitive screen (URL metadata first, then strictly boolean-only DOM check).
   * When already locked on the same URL, stays locked with ZERO Runtime.evaluate calls on the page.
   */
  private async reconcilePrivacy(
    h: BrowserHandle,
    targetId: string,
    sessionId: string,
    opts: { forceDomCheck?: boolean } = {},
  ): Promise<PrivacyState> {
    const url = await this.getTargetUrl(h, targetId);
    const urlReason = detectSensitiveUrl(url);
    const existing = this.privacyLocks.get(targetId);

    if (urlReason) {
      if (!existing?.locked || existing.reason !== urlReason || existing.lockedUrl !== url) {
        return this.engagePrivacyLock(h, targetId, sessionId, urlReason, url);
      }
      return existing;
    }

    // While locked on the exact same URL, stay locked without executing ANY script in the page.
    if (existing?.locked && existing.lockedUrl === url && !opts.forceDomCheck) {
      return existing;
    }

    // Strictly boolean-only DOM/frame check (never reads .value, innerText, innerHTML, or screenshots).
    let domReason: PrivacyReason | null = null;
    try {
      const res = await this.evaluate<{ reason?: PrivacyReason | null }>(h, sessionId, PRIVACY_BOOLEAN_CHECK_SCRIPT);
      domReason = res?.reason ?? null;
    } catch {
      // If page is mid-transition and was already locked, fail closed (stay locked).
      if (existing?.locked) return existing;
    }

    if (domReason) {
      if (url) this.privacyCheckedUrl.set(targetId, url);
      if (!existing?.locked || existing.reason !== domReason || existing.lockedUrl !== url) {
        return this.engagePrivacyLock(h, targetId, sessionId, domReason, url);
      }
      return existing;
    }

    if (url) this.privacyCheckedUrl.set(targetId, url);
    if (existing?.locked) {
      return this.releasePrivacyLock(h, targetId, sessionId);
    }
    return { locked: false };
  }

  /** Enforce both tab ownership and privacy stand-off before any content-reading or input tool runs. */
  private async requireInteractiveOwned(
    targetId: string | undefined,
    action: string,
  ): Promise<{ h: BrowserHandle; targetId: string; sessionId: string; browserKey: BrowserKey }> {
    const ctx = await this.requireOwned(targetId, action);
    const p = await this.reconcilePrivacy(ctx.h, ctx.targetId, ctx.sessionId);
    if (p.locked) {
      throw new PrivacyStandOffError(ctx.targetId, p.reason ?? "auth-url", action);
    }
    return ctx;
  }

  /** Wait for the user to finish signing in / passing Turnstile and navigate away from a sensitive page. */
  async waitForPrivacyRelease(
    targetId?: string,
    opts: { timeoutMs?: number; pollMs?: number } = {},
  ): Promise<Record<string, unknown>> {
    const { h, targetId: id, sessionId, browserKey } = await this.requireOwned(targetId, "wait for privacy release on");
    const timeoutMs = Math.max(1000, Math.min(opts.timeoutMs ?? 240_000, 600_000));
    const pollMs = Math.max(100, Math.min(opts.pollMs ?? 500, 5000));
    const started = Date.now();

    let state = await this.reconcilePrivacy(h, id, sessionId);
    if (!state.locked) {
      const info = (await this.liveTargets(h)).find((t) => t.targetId === id);
      return {
        targetId: id,
        released: true,
        wasLocked: false,
        url: info?.url,
        title: stripCompanionPrefix(info?.title ?? "", this.stripLabels(this.tabLabel(id))),
        waitedMs: 0,
      };
    }

    const deadline = started + timeoutMs;
    while (Date.now() < deadline) {
      await sleep(pollMs);
      const curUrl = await this.getTargetUrl(h, id);
      // Poll ONLY safe URL metadata while URL has not changed or is still a sensitive URL.
      if (curUrl === state.lockedUrl || detectSensitiveUrl(curUrl)) {
        continue;
      }
      // URL changed to a non-sensitive URL — wait briefly for load, then run boolean-only DOM verification.
      await this.waitForLoad(h, browserKey, id, 5000, curUrl).catch(() => undefined);
      state = await this.reconcilePrivacy(h, id, sessionId, { forceDomCheck: true });
      if (!state.locked) {
        const info = (await this.liveTargets(h)).find((t) => t.targetId === id);
        if (info?.url) this.ownership.update(id, { url: info.url });
        return {
          targetId: id,
          released: true,
          wasLocked: true,
          url: info?.url ?? curUrl,
          title: stripCompanionPrefix(info?.title ?? "", this.stripLabels(this.tabLabel(id))),
          waitedMs: Date.now() - started,
        };
      }
    }

    return {
      targetId: id,
      released: false,
      timedOut: true,
      privacyLocked: true,
      privacyReason: state.reason,
      waitedMs: Date.now() - started,
    };
  }

  /** Explicitly start/stop a persistent animated working session on an owned tab (no flicker across rapid actions). */
  async setTabWorking(targetId: string | undefined, active: boolean): Promise<Record<string, unknown>> {
    if (active) {
      const { h, targetId: id, sessionId } = await this.requireInteractiveOwned(targetId, "mark as working");
      const tag = this.ownership.get(id)?.tag;
      this.workingTabs.add(id);
      await this.setWorkingIndicator(h, sessionId, tag, true, id);
      await this.borderHold(h, sessionId, true);
      return { targetId: id, working: true };
    }
    const { h, targetId: id, sessionId } = await this.requireOwned(targetId, "clear working state on");
    this.workingTabs.delete(id);
    const locked = this.privacyLocks.get(id)?.locked;
    if (!locked) {
      const tag = this.ownership.get(id)?.tag;
      await this.setWorkingIndicator(h, sessionId, tag, false, id);
      await this.borderHold(h, sessionId, false);
    } else {
      await this.borderHideNow(h, sessionId);
    }
    return { targetId: id, working: false, privacyLocked: Boolean(locked) };
  }

  /** Wrap an active operation with the animated hourglass working indicator unless already persistently working. */
  private async withWorkingTitle<T>(h: BrowserHandle, targetId: string, sessionId: string, fn: () => Promise<T>): Promise<T> {
    const tag = this.ownership.get(targetId)?.tag;
    const persistent = this.workingTabs.has(targetId);
    if (!persistent) await this.setWorkingIndicator(h, sessionId, tag, true, targetId);
    try {
      return await fn();
    } finally {
      if (!persistent && !this.privacyLocks.get(targetId)?.locked) {
        await this.setWorkingIndicator(h, sessionId, tag, false, targetId);
      }
    }
  }

  // ---------- visible bot mouse cursor ----------

  /**
   * Cursor badge label for the current call:
   * per-call agentName > per-tab agentName (open_tab) > launch_browser session agentName >
   * X-Agent-Name header > MCP clientInfo.name > --agent-name / BCM_AGENT_NAME > custom --label > "Agent".
   */
  cursorLabel(targetId?: string): string {
    const call = agentCallStore.getStore();
    const tabName = targetId ? this.tabAgentNames.get(targetId) : undefined;
    return pickAgentLabel({
      paramName: call?.paramName ?? tabName ?? call?.sessionParamName,
      headerName: call?.headerName,
      clientInfoName: call?.clientInfoName,
      configName: this.config.agentName,
      fallback: this.config.label !== DEFAULT_LABEL ? this.config.label : DEFAULT_AGENT_LABEL,
    });
  }

  /**
   * Tab title / Tab Group label: an explicitly configured --label / BROWSER_COMPANION_LABEL always wins;
   * otherwise the resolved calling-agent brand (falling back to "Agent").
   */
  tabLabel(targetId?: string): string {
    if (this.config.labelExplicit) return this.config.label;
    return this.cursorLabel(targetId);
  }

  /** Labels whose leading title prefix must be stripped: the current one, the configured one, and any applied earlier. */
  private stripLabels(current: string): string[] {
    return [...new Set([current, this.config.label, ...this.appliedTitleLabels])];
  }

  private titleLabelFor(targetId: string): string {
    const label = this.tabLabel(targetId);
    this.appliedTitleLabels.add(label);
    return label;
  }

  private previousTitleLabels(current: string): string[] {
    return this.stripLabels(current).filter((l) => l !== current);
  }

  /** Remember a per-tab cursor label override (open_tab agentName). Ignored if it resolves to nothing. */
  setTabAgentName(targetId: string, raw: string | undefined): void {
    if (raw !== undefined && resolveAgentBrand(raw)) this.tabAgentNames.set(targetId, raw);
  }

  private async cursorMove(
    h: BrowserHandle,
    sessionId: string,
    x: number,
    y: number,
    autoFade = true,
    ctx?: { browserKey: BrowserKey; targetId: string },
  ): Promise<void> {
    const script = `(() => { (${ensureBotCursorScript(this.cursorLabel(ctx?.targetId))}); return Boolean(window.__bcmCursor && (window.__bcmCursor.move(${x}, ${y}, ${autoFade ? "true" : "false"}), true)); })()`;
    await this.evaluateOverlay(h, sessionId, script, ctx);
  }

  private async cursorPress(
    h: BrowserHandle,
    sessionId: string,
    x: number,
    y: number,
    down: boolean,
    ctx?: { browserKey: BrowserKey; targetId: string },
  ): Promise<void> {
    const script = `(() => { (${ensureBotCursorScript(this.cursorLabel(ctx?.targetId))}); return Boolean(window.__bcmCursor && (window.__bcmCursor.press(${x}, ${y}, ${down ? "true" : "false"}), true)); })()`;
    await this.evaluateOverlay(h, sessionId, script, ctx);
  }

  private async cursorHide(
    h: BrowserHandle,
    sessionId: string,
    ctx?: { browserKey: BrowserKey; targetId: string },
  ): Promise<void> {
    await this.evaluateOverlay(h, sessionId, "window.__bcmCursor && window.__bcmCursor.hide()", ctx);
  }

  async hideCursor(targetId?: string): Promise<Record<string, unknown>> {
    const { h, targetId: id, sessionId } = await this.requireOwned(targetId, "hide cursor in");
    await this.cursorHide(h, sessionId);
    return { targetId: id, cursorHidden: true };
  }

  // ---------- bundled MV3 Tab Groups extension ----------

  private async extensionWorkerSession(h: BrowserHandle, browserKey: BrowserKey): Promise<string | undefined> {
    if (!this.config.tabGroups || h.protocol === "bidi" || h.client.protocol === "bidi") return undefined;
    const cached = this.extWorkerSessions.get(browserKey);
    if (cached) {
      const live = await this.liveTargets(h);
      if (live.some((t) => t.targetId === cached.targetId)) {
        return cached.sessionId;
      }
      this.extWorkerSessions.delete(browserKey);
    }
    const deadline = Date.now() + 2000;
    while (Date.now() < deadline) {
      const live = await this.liveTargets(h);
      const sw = live.find((t) => t.type === "service_worker" && t.url.startsWith("chrome-extension://") && t.url.endsWith("/background.js"));
      if (sw) {
        try {
          const { sessionId } = await h.client.send<{ sessionId: string }>("Target.attachToTarget", { targetId: sw.targetId, flatten: true });
          const ok = await this.evaluate<boolean>(h, sessionId, 'typeof globalThis.__browserCompanion === "object"');
          if (ok) {
            this.extWorkerSessions.set(browserKey, { targetId: sw.targetId, sessionId });
            return sessionId;
          }
        } catch { /* retry briefly */ }
      }
      await sleep(100);
    }
    return undefined;
  }

  private async assignTabGroup(
    h: BrowserHandle,
    browserKey: BrowserKey,
    opts: { tabId?: number; url: string; title?: string; tag?: string; targetId?: string },
  ): Promise<{ grouped: boolean; tabId?: number; windowId?: number; groupId?: number; title?: string; color?: string; reason?: string }> {
    if (!this.config.tabGroups) return { grouped: false, reason: "disabled" };
    if (h.protocol === "bidi" || h.client.protocol === "bidi") return { grouped: false, reason: "unsupported-browser" };
    const swSession = await this.extensionWorkerSession(h, browserKey);
    if (!swSession) return { grouped: false, reason: "extension-not-loaded" };
    const payload = {
      tabId: opts.tabId,
      url: opts.url,
      title: opts.title,
      groupTitle: formatGroupTitle(this.tabLabel(opts.targetId), opts.tag),
      color: this.config.groupColor,
    };
    try {
      return await this.evaluate(
        h,
        swSession,
        "globalThis.__browserCompanion.assignTabToGroup(" + JSON.stringify(payload) + ")",
      );
    } catch {
      this.extWorkerSessions.delete(browserKey);
      return { grouped: false, reason: "extension-error" };
    }
  }

  /** Close any unclaimed initial starter about:blank target created by fresh browser launch. */
  private async cleanupStarterWindows(mgr: BrowserManager, h: BrowserHandle, excludeTargetId: string): Promise<string[]> {
    const starterIds = mgr.getStarterTargetIds();
    if (!starterIds.length) return [];
    const live = await this.liveTargets(h);
    const closed: string[] = [];
    const toForget: string[] = [];
    for (const sid of starterIds) {
      if (sid === excludeTargetId) { toForget.push(sid); continue; }
      if (this.ownership.isOwned(sid)) { toForget.push(sid); continue; }
      const info = live.find((t) => t.targetId === sid && t.type === "page");
      if (!info) { toForget.push(sid); continue; }
      if (STARTER_URLS.has(info.url || "")) {
        try {
          await h.client.send("Target.closeTarget", { targetId: sid });
          closed.push(sid);
        } catch { /* ignore */ }
      }
      toForget.push(sid);
    }
    if (toForget.length) mgr.clearStarterTargetIds(toForget);
    return closed;
  }

  /**
   * Resolve the browser instance to open a tab in.
   * When requestedBrowser is omitted, connects to the already-running primary browser.
   * When specified, validates allowlist + installation and launches on demand with an in-flight lock.
   */
  private async ensureBrowserForOpenTab(
    requestedBrowser?: string,
  ): Promise<{ manager: BrowserManager; handle: BrowserHandle; browserKey: BrowserKey }> {
    if (!requestedBrowser) {
      const h = await this.conn();
      const browserKey = this.tryPrimaryBrowserKey() ?? "custom";
      return { manager: this.browser, handle: h, browserKey };
    }

    const key = normalizeBrowserKey(requestedBrowser);
    const allowed = this.getAllowedBrowsers();
    if (!allowed.includes(key)) {
      throw new Error(
        'Browser "' + key + '" is not allowed. Allowed browsers: ' + (allowed.join(", ") || "none") +
        ". Opt in with --allowed-browsers " + key + " (or --allowed-browsers all / BCM_ALLOWED_BROWSERS).",
      );
    }

    const inflight = this.launchingBrowsers.get(key);
    if (inflight) return inflight;

    const task = (async (): Promise<{ manager: BrowserManager; handle: BrowserHandle; browserKey: BrowserKey }> => {
      const primaryKey = this.tryPrimaryBrowserKey();
      if (key === primaryKey) {
        const h = await this.browser.launch();
        const marker = this.browser.readMarker();
        if (marker?.browserBin) this.primaryKeyCache = browserKeyFromBinary(marker.browserBin);
        this.ensureClientEventHooks(h, key);
        return { manager: this.browser, handle: h, browserKey: key };
      }
      const info = this.detectBrowsersFn().find((b) => b.browser === key);
      if (!info?.installed || !info.executablePath) {
        throw new Error('Browser "' + key + '" is not installed on this machine. Run list_browsers to see installed browsers.');
      }
      const mgr = this.getOrCreateSecondaryManager(key, info.executablePath);
      const h = await mgr.launch();
      this.ensureClientEventHooks(h, key);
      return { manager: mgr, handle: h, browserKey: key };
    })();

    this.launchingBrowsers.set(key, task);
    try {
      return await task;
    } finally {
      this.launchingBrowsers.delete(key);
    }
  }

  async openTab(opts: {
    url?: string;
    tag?: string;
    focus?: boolean;
    newWindow?: boolean;
    focusMode?: "foreground" | "background";
    browser?: string;
  }): Promise<Record<string, unknown>> {
    const url = opts.url === undefined || opts.url === "" ? "about:blank" : validateUrl(opts.url, this.config.allowUnsafeUrls);
    const { manager, handle: h, browserKey } = await this.ensureBrowserForOpenTab(opts.browser);
    const focusMode: "foreground" | "background" = opts.focusMode ?? (opts.focus ? "foreground" : "background");
    const wantForeground = focusMode === "foreground";
    let targetId: string | undefined;
    let extWindowId: number | undefined;
    let extTabId: number | undefined;
    let cdpWindowId: number | string | undefined;
    let beforeIdsForWindow = new Set<string>();

    if (opts.newWindow) {
      beforeIdsForWindow = new Set((await this.liveTargets(h)).filter((t) => t.type === "page").map((t) => t.targetId));
      const swSession = await this.extensionWorkerSession(h, browserKey);
      if (swSession) {
        try {
          const created = await this.evaluate<{ windowId?: number; tabId?: number }>(
            h, swSession, "globalThis.__browserCompanion.createWindow(" + JSON.stringify({ url, focused: wantForeground }) + ")"
          );
          extWindowId = created?.windowId;
          extTabId = created?.tabId;
          const deadline = Date.now() + 5000;
          while (Date.now() < deadline && !targetId) {
            const pages = (await this.liveTargets(h)).filter((t) => t.type === "page" && !beforeIdsForWindow.has(t.targetId));
            if (pages.length) {
              const exact = pages.find((p) => p.url === url || p.url.startsWith(url));
              targetId = (exact ?? pages[pages.length - 1]).targetId;
              break;
            }
            await sleep(50);
          }
        } catch { /* fall back to CDP Target.createTarget */ }
      }
      if (!targetId) {
        const r = await h.client.send<{ targetId: string }>("Target.createTarget", { url, newWindow: true, background: !wantForeground });
        targetId = r.targetId;
        if (!wantForeground) {
          cdpWindowId = await this.minimizeTargetWindow(h, targetId, beforeIdsForWindow);
        }
      } else if (!wantForeground) {
        // Extension-created background window: apply the same Wayland-safe minimize.
        cdpWindowId = await this.minimizeTargetWindow(h, targetId, beforeIdsForWindow);
      }
    } else {
      const r = await h.client.send<{ targetId: string }>("Target.createTarget", { url, background: !wantForeground });
      targetId = r.targetId;
    }

    const tab: OwnedTab = { targetId, tag: opts.tag, url, openedAt: new Date().toISOString(), browser: browserKey };
    this.ownership.add(tab);
    this.syncOwnedTargetsToState(browserKey, this.tryPrimaryBrowserKey() ?? "custom");

    // Clean up any initial empty starter about:blank window now that our real tab/window exists.
    await this.cleanupStarterWindows(manager, h, targetId);

    await this.waitForLoad(h, browserKey, targetId, 15_000, url).catch(() => undefined);
    if (opts.newWindow && !wantForeground && cdpWindowId !== undefined) {
      await this.reminimizeBackgroundWindow(h, targetId, cdpWindowId, beforeIdsForWindow).catch(() => undefined);
    }
    const sessionId = await this.session(h, browserKey, targetId);
    if (wantForeground) {
      await h.client.send("Target.activateTarget", { targetId }).catch(() => undefined);
      await h.client.send("Page.bringToFront", {}, sessionId).catch(() => undefined);
    }

    // Check privacy stand-off immediately after load before returning.
    const privacy = await this.reconcilePrivacy(h, targetId, sessionId, { forceDomCheck: true });
    let labeledTitle: string | undefined;
    if (!privacy.locked) {
      labeledTitle = await this.setTabTitle(h, sessionId, opts.tag, false, { browserKey, targetId });
    }
    const info = (await this.liveTargets(h)).find((t) => t.targetId === targetId);
    const finalUrl = info?.url ?? url;
    if (info) this.ownership.update(targetId, { url: finalUrl });
    const tabGroup = await this.assignTabGroup(h, browserKey, { tabId: extTabId, url: finalUrl, title: labeledTitle ?? info?.title, tag: opts.tag, targetId });
    const cleanTitle = stripCompanionPrefix(labeledTitle ?? info?.title ?? "", this.stripLabels(this.tabLabel(targetId)));
    return {
      targetId,
      browser: browserKey,
      tag: opts.tag,
      url: finalUrl,
      title: cleanTitle,
      labeledTitle: labeledTitle ?? info?.title ?? "",
      newWindow: Boolean(opts.newWindow),
      focusMode,
      windowId: extWindowId ?? cdpWindowId ?? tabGroup.windowId,
      tabGroup,
      privacyLocked: privacy.locked,
      ...(privacy.reason ? { privacyReason: privacy.reason } : {}),
    };
  }

  async listOwnedTabs(opts: { browser?: string } = {}): Promise<Record<string, unknown>> {
    const filterKey = opts.browser ? normalizeBrowserKey(opts.browser) : undefined;
    const instances = await this.getRunningInstances();
    if (instances.length === 0) {
      throw new Error("Companion browser is not running. Call launch_browser first (or start it with browser-companion-launch).");
    }

    const primaryKey = this.tryPrimaryBrowserKey() ?? "custom";
    const instanceMap = new Map(instances.map((i) => [i.browserKey, i]));
    const liveByBrowser = new Map<BrowserKey, Map<string, { targetId: string; type: string; title: string; url: string }>>();
    for (const inst of instances) {
      const targets = await this.liveTargets(inst.handle);
      liveByBrowser.set(inst.browserKey, new Map(targets.filter((t) => t.type === "page").map((t) => [t.targetId, t])));
    }

    const owned = this.ownership.list();
    const tabs: Record<string, unknown>[] = [];
    const stale: string[] = [];

    for (const o of owned) {
      const tabBrowser: BrowserKey = o.browser ?? primaryKey;
      if (filterKey && tabBrowser !== filterKey) continue;
      const inst = instanceMap.get(tabBrowser);
      if (!inst) {
        continue;
      }
      const h = inst.handle;
      const live = liveByBrowser.get(tabBrowser)!;
      const info = live.get(o.targetId);
      if (info) {
        let lock = this.privacyLocks.get(o.targetId);
        const urlReason = detectSensitiveUrl(info.url);
        if (urlReason && (!lock?.locked || lock.lockedUrl !== info.url)) {
          try {
            const sid = await this.session(h, tabBrowser, o.targetId);
            lock = await this.engagePrivacyLock(h, o.targetId, sid, urlReason, info.url);
          } catch { /* metadata fallback below */ }
        } else if (!lock?.locked && info.url && info.url !== "about:blank" && this.privacyCheckedUrl.get(o.targetId) !== info.url) {
          try {
            const sid = await this.session(h, tabBrowser, o.targetId);
            lock = await this.reconcilePrivacy(h, o.targetId, sid);
          } catch { /* ignore */ }
        } else if (lock?.locked && info.url && lock.lockedUrl !== info.url && !urlReason) {
          try {
            const sid = await this.session(h, tabBrowser, o.targetId);
            lock = await this.reconcilePrivacy(h, o.targetId, sid, { forceDomCheck: true });
          } catch { /* ignore */ }
        }
        const refreshedInfo = (await this.liveTargets(h)).find((t) => t.targetId === o.targetId) ?? info;
        const privacyLocked = Boolean(lock?.locked || urlReason);
        refreshedInfo.title = await this.fillMissingTitle(h, tabBrowser, refreshedInfo, privacyLocked);
        const privacyReason = lock?.reason ?? urlReason;
        tabs.push({
          targetId: o.targetId,
          browser: tabBrowser,
          tag: o.tag,
          url: info.url,
          title: stripCompanionPrefix(refreshedInfo.title, this.stripLabels(this.tabLabel(o.targetId))),
          labeledTitle: refreshedInfo.title,
          openedAt: o.openedAt,
          privacyLocked,
          ...(privacyReason ? { privacyReason } : {}),
        });
      } else {
        stale.push(o.targetId);
      }
    }

    if (stale.length) {
      this.ownership.remove(stale);
      for (const s of stale) {
        const sid = this.sessions.get(s);
        if (sid) {
          for (const key of instanceMap.keys()) this.sessionToTarget.delete(key + ":" + sid);
        }
        this.sessions.delete(s);
        this.workingTabs.delete(s);
        this.privacyLocks.delete(s);
        this.privacyCheckedUrl.delete(s);
      }
    }
    return { tabs, count: tabs.length };
  }

  private async requireOwned(
    targetId: string | undefined,
    action: string,
  ): Promise<{ h: BrowserHandle; targetId: string; sessionId: string; browserKey: BrowserKey }> {
    const primaryKey = this.tryPrimaryBrowserKey() ?? "custom";
    if (targetId) {
      const owned = this.ownership.assertOwned(targetId, action);
      const tabBrowser: BrowserKey = owned.browser ?? primaryKey;
      const mgr = this.getManagerForKey(tabBrowser);
      if (!mgr) {
        throw new Error("Companion browser (" + tabBrowser + ") is not running. Call launch_browser or open_tab first.");
      }
      const h = await mgr.connect();
      this.ensureClientEventHooks(h, tabBrowser);
      const live = new Set((await this.liveTargets(h)).filter((t) => t.type === "page").map((t) => t.targetId));
      if (!live.has(targetId)) {
        this.ownership.remove([targetId]);
        const sid = this.sessions.get(targetId);
        if (sid) this.sessionToTarget.delete(tabBrowser + ":" + sid);
        this.sessions.delete(targetId);
        this.privacyLocks.delete(targetId);
        throw new Error("Owned tab " + targetId + " is no longer open.");
      }
      return { h, targetId, sessionId: await this.session(h, tabBrowser, targetId), browserKey: tabBrowser };
    }

    const instances = await this.getRunningInstances();
    if (instances.length === 0) {
      throw new Error("Companion browser is not running. Call launch_browser first (or start it with browser-companion-launch).");
    }
    const owned = this.ownership.list();
    const liveMatches: Array<{ targetId: string; browserKey: BrowserKey; handle: BrowserHandle }> = [];
    for (const inst of instances) {
      const liveIds = new Set((await this.liveTargets(inst.handle)).filter((t) => t.type === "page").map((t) => t.targetId));
      for (const o of owned) {
        if ((o.browser ?? primaryKey) === inst.browserKey && liveIds.has(o.targetId)) {
          liveMatches.push({ targetId: o.targetId, browserKey: inst.browserKey, handle: inst.handle });
        }
      }
    }
    if (liveMatches.length === 0) throw new Error("No owned tabs are open. Call open_tab first.");
    if (liveMatches.length > 1) throw new Error("Multiple owned tabs are open; pass targetId (see list_owned_tabs).");
    const only = liveMatches[0];
    return {
      h: only.handle,
      targetId: only.targetId,
      sessionId: await this.session(only.handle, only.browserKey, only.targetId),
      browserKey: only.browserKey,
    };
  }

  private async session(h: BrowserHandle, browserKey: BrowserKey, targetId: string): Promise<string> {
    const existing = this.sessions.get(targetId);
    if (existing) return existing;
    const { sessionId } = await h.client.send<{ sessionId: string }>("Target.attachToTarget", { targetId, flatten: true });
    await h.client.send("Page.enable", {}, sessionId).catch(() => undefined);
    this.sessions.set(targetId, sessionId);
    this.sessionToTarget.set(browserKey + ":" + sessionId, targetId);
    return sessionId;
  }

  /**
   * Minimize a newly created background window (CDP or BiDi) so compositors like GNOME Wayland do not raise
   * raw Target.createTarget({ newWindow: true, background: true }) windows over foreground apps.
   */
  private async windowIdOf(h: BrowserHandle, targetId: string): Promise<number | string | undefined> {
    const win = await h.client.send<{ windowId?: number | string }>("Browser.getWindowForTarget", { targetId });
    if (typeof win?.windowId === "number" || (typeof win?.windowId === "string" && win.windowId.length > 0)) return win.windowId;
    return undefined;
  }

  /** Current windowState of a window; falls back to Browser.getWindowForTarget when Browser.getWindowBounds is unsupported (e.g. BiDi adapter). */
  private async windowStateOf(h: BrowserHandle, windowId: number | string, targetId: string): Promise<string | undefined> {
    try {
      const r = await h.client.send<{ bounds?: { windowState?: string } }>("Browser.getWindowBounds", { windowId });
      if (r?.bounds?.windowState) return r.bounds.windowState;
    } catch { /* fall through */ }
    try {
      const r = await h.client.send<{ bounds?: { windowState?: string } }>("Browser.getWindowForTarget", { targetId });
      return r?.bounds?.windowState;
    } catch {
      return undefined;
    }
  }

  /**
   * SAFETY GUARD (attached browsers such as Kai's primary Brave): the window of a newly created
   * newWindow target must be brand new and hold no pre-existing tab. If any other live page target
   * shares the window, it is NOT ours to minimize (it may hold the user's personal tabs).
   */
  private async isExclusiveNewWindow(h: BrowserHandle, targetId: string, windowId: number | string, beforeIds: Set<string>): Promise<boolean> {
    let targets: Array<{ targetId: string; type: string }>;
    try {
      targets = await this.liveTargets(h);
    } catch {
      return false;
    }
    for (const t of targets) {
      if (t.type !== "page" || t.targetId === targetId) continue;
      let other: number | string | undefined;
      try { other = await this.windowIdOf(h, t.targetId); } catch { continue; }
      if (other === undefined || String(other) !== String(windowId)) continue;
      // Shared window: refuse if the other tab existed before, or is not companion-owned.
      if (beforeIds.has(t.targetId) || !this.ownership.isOwned(t.targetId)) return false;
    }
    return true;
  }

  /**
   * Minimize a newly created background window (CDP or BiDi) so compositors like GNOME Wayland do not raise
   * raw Target.createTarget({ newWindow: true, background: true }) windows over foreground apps.
   * Verifies the result and retries (Wayland map race: an early set_minimized can be ignored before the
   * xdg_toplevel is mapped). Never minimizes a window that also holds pre-existing/personal tabs.
   */
  private async minimizeTargetWindow(
    h: BrowserHandle,
    targetId: string,
    beforeIds: Set<string> = new Set(),
    attempts = 3,
  ): Promise<number | string | undefined> {
    let windowId: number | string | undefined;
    try {
      windowId = await this.windowIdOf(h, targetId);
    } catch { /* unsupported on older/mock servers */ }
    if (windowId === undefined) return undefined;
    if (!(await this.isExclusiveNewWindow(h, targetId, windowId, beforeIds))) return undefined;

    for (let i = 0; i < attempts; i++) {
      await h.client.send("Browser.setWindowBounds", { windowId, bounds: { windowState: "minimized" } }).catch(() => undefined);
      await sleep(160);
      const state = await this.windowStateOf(h, windowId, targetId);
      if (state === undefined || state === "minimized") break; // unknown state: don't loop blindly
    }
    return windowId;
  }

  /** After load, re-minimize a background newWindow if it popped back to normal (only if still exclusive to companion tabs). */
  private async reminimizeBackgroundWindow(h: BrowserHandle, targetId: string, windowId: number | string, beforeIds: Set<string>): Promise<void> {
    const state = await this.windowStateOf(h, windowId, targetId);
    if (state === undefined || state === "minimized") return;
    await this.minimizeTargetWindow(h, targetId, beforeIds, 2);
  }

  /** Restore a minimized window (CDP or BiDi) back to normal state before focusing its tab. */
  private async restoreWindowIfMinimized(h: BrowserHandle, targetId: string): Promise<boolean> {
    try {
      const win = await h.client.send<{ windowId?: number | string; bounds?: { windowState?: string } }>("Browser.getWindowForTarget", { targetId });
      if (
        (typeof win?.windowId === "number" || (typeof win?.windowId === "string" && win.windowId.length > 0)) &&
        win.bounds?.windowState === "minimized"
      ) {
        await h.client.send("Browser.setWindowBounds", { windowId: win.windowId, bounds: { windowState: "normal" } });
        return true;
      }
    } catch { /* ignore if unsupported */ }
    return false;
  }

  /**
   * Minimize ONLY windows of a companion browser where every page tab in the window is companion-owned.
   * Never touches windows containing personal/unowned tabs.
   */
  private async minimizeOwnedWindows(h: BrowserHandle): Promise<number> {
    let targets: Array<{ targetId: string; type: string; url: string }>;
    try {
      targets = await this.liveTargets(h);
    } catch {
      return 0;
    }
    const windowTabs = new Map<string, { windowId: number | string; state: string; hasPersonal: boolean }>();
    for (const t of targets) {
      if (t.type !== "page") continue;
      try {
        const win = await h.client.send<{ windowId?: number | string; bounds?: { windowState?: string } }>(
          "Browser.getWindowForTarget",
          { targetId: t.targetId },
        );
        if (win?.windowId === undefined || win.windowId === null || win.windowId === "") continue;
        const key = String(win.windowId);
        const entry = windowTabs.get(key) ?? {
          windowId: win.windowId,
          state: win.bounds?.windowState ?? "normal",
          hasPersonal: false,
        };
        if (!this.ownership.isOwned(t.targetId) && !STARTER_URLS.has((t.url ?? "").trim())) {
          entry.hasPersonal = true;
        }
        windowTabs.set(key, entry);
      } catch {
        // ignore unsupported targets/windows
      }
    }
    let minimized = 0;
    for (const entry of windowTabs.values()) {
      if (entry.hasPersonal || entry.state === "minimized") continue;
      try {
        await h.client.send("Browser.setWindowBounds", {
          windowId: entry.windowId,
          bounds: { windowState: "minimized" },
        });
        minimized += 1;
      } catch {
        // ignore
      }
    }
    return minimized;
  }
  private async waitForLoad(h: BrowserHandle, browserKey: BrowserKey, targetId: string, timeoutMs: number, expectedUrl?: string): Promise<void> {
    let sessionId = await this.session(h, browserKey, targetId);
    const expectNavigation = !!expectedUrl && expectedUrl !== "about:blank";
    const end = Date.now() + timeoutMs;
    while (Date.now() < end) {
      try {
        const r = await h.client.send<{ result: { value?: { ready: string; href: string } } }>(
          "Runtime.evaluate", { expression: "({ ready: document.readyState, href: location.href })", returnByValue: true }, sessionId);
        const v = r.result.value;
        const href = v?.href ?? "";
        const isPlaceholder =
          !href ||
          href === "about:blank" ||
          href === "about:newtab" ||
          href.startsWith("chrome://newtab") ||
          href.startsWith("brave://newtab") ||
          href.startsWith("edge://newtab");
        if (v && v.ready === "complete" && (!expectNavigation || !isPlaceholder)) return;
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        if (/session.*not found|detached|invalid session/i.test(msg)) {
          const oldSid = this.sessions.get(targetId);
          if (oldSid) this.sessionToTarget.delete(browserKey + ":" + oldSid);
          this.sessions.delete(targetId);
          sessionId = await this.session(h, browserKey, targetId);
        }
      }
      await sleep(100);
    }
  }

  async focusTab(targetId?: string): Promise<Record<string, unknown>> {
    const { h, targetId: id, sessionId, browserKey } = await this.requireOwned(targetId, "focus");
    const protocol = h.protocol ?? h.client.protocol;
    const onWayland = isLinuxWayland(this.platform, this.env);

    // 1. Restore ONLY the window containing targetId if it was minimized (CDP & BiDi).
    //    NOTE: On native Linux Wayland, xdg-shell has set_minimized and NO unset_minimized request —
    //    so we never minimize other companion browsers' active windows on Wayland (which would trap
    //    them minimized) and we track whether this target window started minimized.
    const wasMinimized = await this.restoreWindowIfMinimized(h, id);

    // 2. Protocol-level activation (deduplicated on BiDi so browsingContext.activate runs once).
    await h.client.send("Target.activateTarget", { targetId: id });
    let extFocused = false;
    let extReparented = false;
    let infoUrl = this.ownership.get(id)?.url ?? "";
    let infoTitle = "";
    if (protocol !== "bidi") {
      await h.client.send("Page.bringToFront", {}, sessionId).catch(() => undefined);
      const swSession = await this.extensionWorkerSession(h, browserKey).catch(() => undefined);
      if (swSession) {
        const info = (await this.liveTargets(h).catch(() => [])).find((t) => t.targetId === id);
        if (info?.url) infoUrl = info.url;
        if (info?.title) infoTitle = info.title;
        const r = await this.evaluate<{ focused?: boolean; reparented?: boolean }>(
          h,
          swSession,
          "globalThis.__browserCompanion.focusTab(" +
            JSON.stringify({ url: infoUrl, title: infoTitle, reparentWindow: onWayland }) +
            ")",
        ).catch(() => undefined);
        extFocused = Boolean(r?.focused);
        extReparented = Boolean(r?.reparented);
      }
    }

    // 3. Best-effort OS-level window raise (macOS osascript, Windows PowerShell, Linux X11 wmctrl/xdotool,
    //    Linux GNOME Wayland Option A D-Bus helper + Option B desktop notification fallback).
    //    Privacy guard: NEVER leak a privacy-locked tab's title to D-Bus or notifications!
    const isLocked = Boolean(this.privacyLocks.get(id)?.locked);
    if (!isLocked && !infoTitle) {
      const info = (await this.liveTargets(h).catch(() => [])).find((t) => t.targetId === id);
      if (info?.title) {
        infoTitle = info.title;
      } else if (protocol === "bidi") {
        const dt = await this.evaluate<string>(h, sessionId, "document.title").catch(() => "");
        if (typeof dt === "string" && dt.trim()) infoTitle = dt.trim();
      }
    }
    const osRaise = await this.raiseWindowOsFn({
      pid: h.pid,
      browserKey,
      title: isLocked ? "" : infoTitle || undefined,
      privacyLocked: isLocked,
      skipNotify: extReparented,
      platform: this.platform,
      env: this.env,
    }).catch((): OsRaiseResult => ({ attempted: false, raised: false, method: "protocol" }));

    if (extReparented || osRaise.raised) {
      await sleep(50);
    }

    // 4. Honest visibility/focus inspection (never script privacy-locked tabs!).
    let visibilityState: "visible" | "hidden" | "unknown" = "unknown";
    let hasFocus: boolean | null = null;
    if (!isLocked) {
      try {
        const st = await this.evaluate<{ visibilityState?: string; hasFocus?: boolean }>(
          h,
          sessionId,
          "({ visibilityState: document.visibilityState, hasFocus: document.hasFocus() })",
        );
        if (st?.visibilityState === "visible" || st?.visibilityState === "hidden") {
          visibilityState = st.visibilityState;
        }
        if (typeof st?.hasFocus === "boolean") {
          hasFocus = st.hasFocus;
        }
      } catch {
        // leave unknown/null if target does not support evaluation
      }
    }

    const runningCount = onWayland ? (await this.getRunningInstances().catch(() => [])).length : 1;
    const raiseMethod = osRaise.raised
      ? osRaise.method
      : extReparented
        ? "extension-reparent"
        : extFocused
          ? "extension"
          : "protocol";

    let windowRaised: boolean;
    let caveat: string | undefined;
    if (osRaise.raised || extReparented) {
      windowRaised = visibilityState !== "hidden";
    } else if (onWayland && wasMinimized) {
      windowRaised = false;
      caveat = "Wayland xdg-shell has no unset_minimized; a minimized window cannot be unminimized programmatically without the companion extension or user click.";
    } else if (onWayland && runningCount > 1) {
      windowRaised = false;
      caveat = "GNOME Wayland xdg-activation prevents background native-Wayland apps from stealing OS focus without an activation token.";
    } else {
      windowRaised = visibilityState === "visible" && hasFocus === true;
    }

    return {
      targetId: id,
      focused: true,
      visibilityState,
      hasFocus,
      windowRaised,
      raiseMethod,
      ...(typeof osRaise.notified === "boolean" ? { notified: osRaise.notified } : {}),
      ...(caveat ? { caveat } : {}),
    };
  }
  async navigateTab(targetId: string | undefined, url: string): Promise<Record<string, unknown>> {
    const safe = validateUrl(url, this.config.allowUnsafeUrls);
    const { h, targetId: id, sessionId, browserKey } = await this.requireOwned(targetId, "navigate");
    const targetIsSensitive = Boolean(detectSensitiveUrl(safe));
    const wasLocked = Boolean(this.privacyLocks.get(id)?.locked);

    const doNav = async () => {
      const r = await h.client.send<{ errorText?: string }>("Page.navigate", { url: safe }, sessionId);
      if (r.errorText) throw new Error("Navigation failed: " + r.errorText);
      await this.waitForLoad(h, browserKey, id, 20_000, safe).catch(() => undefined);
    };

    if (!wasLocked && !targetIsSensitive) {
      await this.withWorkingTitle(h, id, sessionId, doNav);
    } else {
      await doNav();
    }

    const privacy = await this.reconcilePrivacy(h, id, sessionId, { forceDomCheck: true });
    if (!privacy.locked) {
      const tag = this.ownership.get(id)?.tag;
      await this.setTabTitle(h, sessionId, tag, this.workingTabs.has(id), { browserKey, targetId: id });
    }
    const info = (await this.liveTargets(h)).find((t) => t.targetId === id);
    this.ownership.update(id, { url: info?.url ?? safe });
    const rawTitle = info ? await this.fillMissingTitle(h, browserKey, info, privacy.locked) : "";
    return {
      targetId: id,
      url: info?.url ?? safe,
      title: stripCompanionPrefix(rawTitle, this.stripLabels(this.tabLabel(id))),
      labeledTitle: rawTitle,
      privacyLocked: privacy.locked,
      ...(privacy.reason ? { privacyReason: privacy.reason } : {}),
    };
  }

  private async closeIds(ids: string[]): Promise<string[]> {
    if (ids.length === 0) return [];
    const primaryKey = this.tryPrimaryBrowserKey() ?? "custom";
    const byBrowser = new Map<BrowserKey, string[]>();
    for (const id of ids) {
      const owned = this.ownership.assertOwned(id, "close");
      const key: BrowserKey = owned.browser ?? primaryKey;
      const list = byBrowser.get(key) ?? [];
      list.push(id);
      byBrowser.set(key, list);
    }
    const closed: string[] = [];
    for (const [key, groupIds] of byBrowser.entries()) {
      const mgr = this.getManagerForKey(key);
      if (!mgr) throw new Error("Companion browser (" + key + ") is not running.");
      const h = await mgr.connect();
      this.ensureClientEventHooks(h, key);
      for (const id of groupIds) {
        this.ownership.assertOwned(id, "close");
        try {
          await h.client.send("Target.closeTarget", { targetId: id });
          closed.push(id);
        } catch { /* already gone */ }
        const sid = this.sessions.get(id);
        if (sid) this.sessionToTarget.delete(key + ":" + sid);
        this.sessions.delete(id);
        this.workingTabs.delete(id);
        this.privacyLocks.delete(id);
        this.privacyCheckedUrl.delete(id);
      }
    }
    this.ownership.remove(ids);
    return closed;
  }

  async closeTab(targetId: string): Promise<Record<string, unknown>> {
    if (!targetId) throw new Error("targetId is required");
    this.ownership.assertOwned(targetId, "close");
    const closed = await this.closeIds([targetId]);
    return { closed, count: closed.length };
  }

  async closeTabsByTag(tag: string): Promise<Record<string, unknown>> {
    const ids = this.ownership.byTag(tag).map((t) => t.targetId);
    const closed = await this.closeIds(ids);
    return { tag, closed, count: closed.length };
  }

  async closeAllOwnedTabs(): Promise<Record<string, unknown>> {
    const ids = this.ownership.list().map((t) => t.targetId);
    const closed = await this.closeIds(ids);
    return { closed, count: closed.length };
  }

  async allPageTargetIds(): Promise<string[]> {
    const instances = await this.getRunningInstances();
    if (instances.length === 0) {
      const h = await this.conn();
      return (await this.liveTargets(h)).filter((t) => t.type === "page").map((t) => t.targetId);
    }
    const ids: string[] = [];
    for (const inst of instances) {
      for (const t of await this.liveTargets(inst.handle)) {
        if (t.type === "page") ids.push(t.targetId);
      }
    }
    return ids;
  }

  // ---------- tab-scoped virtual input ----------

  private async evaluate<T>(h: BrowserHandle, sessionId: string, expression: string): Promise<T> {
    const r = await h.client.send<{ result: { value?: T }; exceptionDetails?: { text?: string; exception?: { description?: string } } }>(
      "Runtime.evaluate", { expression, returnByValue: true, awaitPromise: true }, sessionId);
    if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description ?? r.exceptionDetails.text ?? "Page script error");
    return r.result.value as T;
  }

  private async resolveSelector(h: BrowserHandle, sessionId: string, selector: string): Promise<{ x: number; y: number }> {
    const box = await this.evaluate<{ x: number; y: number } | null>(h, sessionId, `(() => {
      const el = document.querySelector(${JSON.stringify(selector)});
      if (!el) return null;
      el.scrollIntoView({ block: "center", inline: "center", behavior: "instant" });
      const r = el.getBoundingClientRect();
      if (r.width === 0 && r.height === 0) return null;
      return { x: r.left + r.width / 2, y: r.top + r.height / 2 };
    })()`);
    if (!box) throw new Error(`Element not found or has zero size: ${selector}`);
    return box;
  }

  private async point(h: BrowserHandle, sessionId: string, p: { x?: number; y?: number; selector?: string }): Promise<{ x: number; y: number }> {
    if (p.selector) return this.resolveSelector(h, sessionId, p.selector);
    if (typeof p.x === "number" && typeof p.y === "number" && p.x >= 0 && p.y >= 0) return { x: p.x, y: p.y };
    throw new Error("Provide either selector or non-negative x and y coordinates");
  }

  async moveMouse(targetId: string | undefined, p: { x?: number; y?: number; selector?: string }): Promise<Record<string, unknown>> {
    const { h, targetId: id, sessionId, browserKey } = await this.requireInteractiveOwned(targetId, "move mouse in");
    const ctx = { browserKey, targetId: id };
    await this.borderPulse(h, sessionId, 450, ctx);
    const activeSid = this.sessions.get(id) ?? sessionId;
    const pt = await this.point(h, activeSid, p);
    await this.cursorMove(h, activeSid, pt.x, pt.y, true, ctx);
    const finalSid = this.sessions.get(id) ?? activeSid;
    await h.client.send("Input.dispatchMouseEvent", { type: "mouseMoved", x: pt.x, y: pt.y }, finalSid);
    return { targetId: id, ...pt };
  }

  async click(targetId: string | undefined, p: { x?: number; y?: number; selector?: string; button?: "left" | "right" | "middle"; clickCount?: number }): Promise<Record<string, unknown>> {
    const { h, targetId: id, sessionId, browserKey } = await this.requireInteractiveOwned(targetId, "click in");
    const ctx = { browserKey, targetId: id };
    return this.withWorkingTitle(h, id, sessionId, async () => {
      await this.borderPulse(h, sessionId, 450, ctx);
      const activeSid = this.sessions.get(id) ?? sessionId;
      const pt = await this.point(h, activeSid, p);
      const button = p.button ?? "left";
      const clickCount = p.clickCount ?? 1;
      await this.cursorMove(h, activeSid, pt.x, pt.y, false, ctx);
      const finalSid = this.sessions.get(id) ?? activeSid;
      await h.client.send("Input.dispatchMouseEvent", { type: "mouseMoved", x: pt.x, y: pt.y }, finalSid);
      await this.cursorPress(h, finalSid, pt.x, pt.y, true, ctx);
      await h.client.send("Input.dispatchMouseEvent", { type: "mousePressed", x: pt.x, y: pt.y, button, clickCount }, finalSid);
      await sleep(70);
      await h.client.send("Input.dispatchMouseEvent", { type: "mouseReleased", x: pt.x, y: pt.y, button, clickCount }, finalSid);
      await this.cursorPress(h, finalSid, pt.x, pt.y, false, ctx);
      return { targetId: id, ...pt, button, clickCount };
    });
  }

  async drag(
    targetId: string | undefined,
    p: { fromX: number; fromY: number; toX: number; toY: number; steps?: number; durationMs?: number; mode?: "mouse" | "touch" },
  ): Promise<Record<string, unknown>> {
    const { h, targetId: id, sessionId, browserKey } = await this.requireInteractiveOwned(targetId, "drag in");
    const ctx = { browserKey, targetId: id };
    return this.withWorkingTitle(h, id, sessionId, async () => {
      const steps = Math.max(2, Math.min(p.steps ?? 14, 60));
      const durationMs = Math.max(40, Math.min(p.durationMs ?? 280, 3000));
      const mode = p.mode ?? "mouse";
      const stepDelay = Math.max(8, Math.round(durationMs / steps));
      await this.borderHold(h, sessionId, true);
      try {
        await this.cursorMove(h, sessionId, p.fromX, p.fromY, false, ctx);
        if (mode === "touch") {
          await this.cursorPress(h, sessionId, p.fromX, p.fromY, true, ctx);
          await h.client.send("Input.dispatchTouchEvent", {
            type: "touchStart",
            touchPoints: [{ x: Math.round(p.fromX), y: Math.round(p.fromY), radiusX: 4, radiusY: 4, force: 1, id: 1 }],
          }, sessionId);
          for (let i = 1; i <= steps; i++) {
            const x = p.fromX + ((p.toX - p.fromX) * i) / steps;
            const y = p.fromY + ((p.toY - p.fromY) * i) / steps;
            await this.cursorMove(h, sessionId, x, y, false, ctx);
            await h.client.send("Input.dispatchTouchEvent", {
              type: "touchMove",
              touchPoints: [{ x: Math.round(x), y: Math.round(y), radiusX: 4, radiusY: 4, force: 1, id: 1 }],
            }, sessionId);
            await sleep(stepDelay);
          }
          await h.client.send("Input.dispatchTouchEvent", { type: "touchEnd", touchPoints: [] }, sessionId);
          await this.cursorPress(h, sessionId, p.toX, p.toY, false, ctx);
        } else {
          await h.client.send("Input.dispatchMouseEvent", { type: "mouseMoved", x: p.fromX, y: p.fromY }, sessionId);
          await this.cursorPress(h, sessionId, p.fromX, p.fromY, true, ctx);
          await h.client.send("Input.dispatchMouseEvent", { type: "mousePressed", x: p.fromX, y: p.fromY, button: "left", buttons: 1, clickCount: 1 }, sessionId);
          for (let i = 1; i <= steps; i++) {
            const x = p.fromX + ((p.toX - p.fromX) * i) / steps;
            const y = p.fromY + ((p.toY - p.fromY) * i) / steps;
            await this.cursorMove(h, sessionId, x, y, false, ctx);
            await h.client.send("Input.dispatchMouseEvent", { type: "mouseMoved", x, y, button: "left", buttons: 1 }, sessionId);
            await sleep(stepDelay);
          }
          await h.client.send("Input.dispatchMouseEvent", { type: "mouseReleased", x: p.toX, y: p.toY, button: "left", buttons: 0, clickCount: 1 }, sessionId);
          await this.cursorPress(h, sessionId, p.toX, p.toY, false, ctx);
        }
        return { targetId: id, fromX: p.fromX, fromY: p.fromY, toX: p.toX, toY: p.toY, steps, durationMs, mode };
      } finally {
        if (!this.workingTabs.has(id) && !this.privacyLocks.get(id)?.locked) {
          await this.borderHold(h, sessionId, false);
          await this.borderPulse(h, sessionId, 450);
        }
      }
    });
  }

  async scroll(targetId: string | undefined, p: { deltaX?: number; deltaY?: number; x?: number; y?: number; selector?: string }): Promise<Record<string, unknown>> {
    const { h, targetId: id, sessionId } = await this.requireInteractiveOwned(targetId, "scroll");
    return this.withWorkingTitle(h, id, sessionId, async () => {
      await this.borderPulse(h, sessionId, 450);
      let pt = { x: p.x ?? 400, y: p.y ?? 300 };
      if (p.selector) pt = await this.resolveSelector(h, sessionId, p.selector);
      else if (p.x === undefined && p.y === undefined) {
        const vp = await this.evaluate<{ w: number; h: number }>(h, sessionId, "({ w: innerWidth, h: innerHeight })");
        pt = { x: Math.round(vp.w / 2), y: Math.round(vp.h / 2) };
      }
      const deltaX = p.deltaX ?? 0;
      const deltaY = p.deltaY ?? 600;
      await h.client.send("Input.dispatchMouseEvent", { type: "mouseWheel", x: pt.x, y: pt.y, deltaX, deltaY }, sessionId);
      await sleep(150);
      let scroll = await this.evaluate<{ x: number; y: number }>(h, sessionId, "({ x: scrollX, y: scrollY })");
      let method = "wheel";
      // Firefox ignores wheel actions on background (hidden) tabs, so fall back to a scripted scroll there.
      if ((h.protocol ?? h.client.protocol) === "bidi" && (deltaX !== 0 || deltaY !== 0)) {
        const before = scroll;
        const hidden = await this.evaluate<boolean>(h, sessionId, "document.visibilityState !== 'visible'").catch(() => false);
        if (hidden) {
          scroll = await this.evaluate<{ x: number; y: number }>(
            h, sessionId,
            `(() => { window.scrollBy({ left: ${deltaX}, top: ${deltaY}, behavior: "instant" }); return { x: scrollX, y: scrollY }; })()`,
          );
          method = "script";
        }
      }
      return { targetId: id, at: pt, deltaX, deltaY, scroll, method };
    });
  }

  async typeText(targetId: string | undefined, p: { text: string; selector?: string; clear?: boolean; submit?: boolean }): Promise<Record<string, unknown>> {
    const { h, targetId: id, sessionId } = await this.requireInteractiveOwned(targetId, "type text into");
    return this.withWorkingTitle(h, id, sessionId, async () => {
      await this.borderPulse(h, sessionId, 450);
      if (p.selector) {
        const pt = await this.point(h, sessionId, { selector: p.selector });
        await h.client.send("Input.dispatchMouseEvent", { type: "mouseMoved", x: pt.x, y: pt.y }, sessionId);
        await h.client.send("Input.dispatchMouseEvent", { type: "mousePressed", x: pt.x, y: pt.y, button: "left", clickCount: 1 }, sessionId);
        await h.client.send("Input.dispatchMouseEvent", { type: "mouseReleased", x: pt.x, y: pt.y, button: "left", clickCount: 1 }, sessionId);
        await sleep(30);
      }
      await this.cursorHide(h, sessionId);
      if (p.clear) {
        await this.evaluate(h, sessionId, '(() => { const a = document.activeElement; if (a && typeof a.select === "function") a.select(); })()');
        await this.pressKeyOn(h, sessionId, "Delete");
      }
      for (const ch of Array.from(p.text)) {
        if (ch === "\n") { await this.pressKeyOn(h, sessionId, "Enter"); continue; }
        if (ch === "\t") { await this.pressKeyOn(h, sessionId, "Tab"); continue; }
        const vk = /[a-zA-Z0-9]/.test(ch) ? ch.toUpperCase().charCodeAt(0) : 0;
        await h.client.send("Input.dispatchKeyEvent", { type: "keyDown", text: ch, unmodifiedText: ch, key: ch, windowsVirtualKeyCode: vk }, sessionId);
        await h.client.send("Input.dispatchKeyEvent", { type: "keyUp", key: ch, windowsVirtualKeyCode: vk }, sessionId);
      }
      if (p.submit) await this.pressKeyOn(h, sessionId, "Enter");
      await this.borderPulse(h, sessionId, 450);
      return { targetId: id, typedChars: Array.from(p.text).length, submitted: !!p.submit };
    });
  }

  async pressKey(targetId: string | undefined, key: string, modifiers: string[] = []): Promise<Record<string, unknown>> {
    const { h, targetId: id, sessionId } = await this.requireInteractiveOwned(targetId, "send key to");
    return this.withWorkingTitle(h, id, sessionId, async () => {
      await this.borderPulse(h, sessionId, 450);
      await this.cursorHide(h, sessionId);
      await this.pressKeyOn(h, sessionId, key, modifiers);
      return { targetId: id, key, modifiers };
    });
  }

  private async pressKeyOn(h: BrowserHandle, sessionId: string, key: string, modifiers: string[] = []): Promise<void> {
    const modMask = modifiers.reduce((m, k) => m | ({ Alt: 1, Control: 2, Ctrl: 2, Meta: 4, Shift: 8 }[k] ?? 0), 0);
    const special: Record<string, { code: string; vk: number; text?: string }> = {
      Enter: { code: "Enter", vk: 13, text: "\r" }, Tab: { code: "Tab", vk: 9 }, Escape: { code: "Escape", vk: 27 },
      Backspace: { code: "Backspace", vk: 8 }, Delete: { code: "Delete", vk: 46 }, Space: { code: "Space", vk: 32, text: " " },
      ArrowUp: { code: "ArrowUp", vk: 38 }, ArrowDown: { code: "ArrowDown", vk: 40 },
      ArrowLeft: { code: "ArrowLeft", vk: 37 }, ArrowRight: { code: "ArrowRight", vk: 39 },
      Home: { code: "Home", vk: 36 }, End: { code: "End", vk: 35 }, PageUp: { code: "PageUp", vk: 33 }, PageDown: { code: "PageDown", vk: 34 },
    };
    const s = special[key];
    const k = key === "Space" ? " " : key;
    const vk = s?.vk ?? (key.length === 1 ? key.toUpperCase().charCodeAt(0) : 0);
    const text = s ? s.text : (key.length === 1 && modMask === 0 ? key : undefined);
    await h.client.send("Input.dispatchKeyEvent", { type: "keyDown", key: k, code: s?.code, windowsVirtualKeyCode: vk, modifiers: modMask, ...(text ? { text, unmodifiedText: text } : {}) }, sessionId);
    await h.client.send("Input.dispatchKeyEvent", { type: "keyUp", key: k, code: s?.code, windowsVirtualKeyCode: vk, modifiers: modMask }, sessionId);
  }

  // ---------- DOM-first extraction & vision fallback ----------

  async evaluatePage(targetId: string | undefined, expression: string): Promise<Record<string, unknown>> {
    const { h, targetId: id, sessionId } = await this.requireInteractiveOwned(targetId, "evaluate script in");
    return this.withWorkingTitle(h, id, sessionId, async () => {
      const value = await this.evaluate<unknown>(h, sessionId, expression);
      return { targetId: id, value };
    });
  }

  async extractPage(targetId: string | undefined, opts: { maxTextChars?: number; maxElements?: number } = {}): Promise<Record<string, unknown>> {
    const { h, targetId: id, sessionId } = await this.requireInteractiveOwned(targetId, "extract content from");
    return this.withWorkingTitle(h, id, sessionId, async () => {
      const maxText = Math.max(200, Math.min(opts.maxTextChars ?? 6000, 50_000));
      const maxEls = Math.max(10, Math.min(opts.maxElements ?? 100, 500));
      const data = await this.evaluate<Record<string, unknown>>(h, sessionId, extractScript(maxText, maxEls));
      if (typeof data.title === "string") data.title = stripCompanionPrefix(data.title, this.stripLabels(this.tabLabel(id)));
      return { targetId: id, ...data };
    });
  }

  async screenshot(targetId: string | undefined, opts: { format?: "png" | "webp"; fullPage?: boolean; savePath?: string; quality?: number }): Promise<{ meta: Record<string, unknown>; base64: string; mimeType: string }> {
    const { h, targetId: id, sessionId } = await this.requireInteractiveOwned(targetId, "screenshot");
    return this.withWorkingTitle(h, id, sessionId, async () => {
      const format = opts.format ?? "png";
      const params: Record<string, unknown> = { format, captureBeyondViewport: !!opts.fullPage };
      if (format === "webp" && opts.quality !== undefined) params.quality = opts.quality;
      let data: string;
      let minimizedWinId: number | undefined;
      if ((h.protocol ?? h.client.protocol) !== "bidi") {
        try {
          const win = await h.client.send<{ windowId?: number; bounds?: { windowState?: string } }>("Browser.getWindowForTarget", { targetId: id });
          if (typeof win?.windowId === "number" && win.bounds?.windowState === "minimized") {
            minimizedWinId = win.windowId;
          }
        } catch { /* ignore */ }
      }
      if (minimizedWinId !== undefined) {
        try {
          ({ data } = await h.client.send<{ data: string }>("Page.captureScreenshot", params, sessionId, 1500));
        } catch {
          // Freshly minimized windows may not have produced a first compositor frame yet; restore briefly, capture, and re-minimize.
          await h.client.send("Browser.setWindowBounds", { windowId: minimizedWinId, bounds: { windowState: "normal" } }).catch(() => undefined);
          try {
            ({ data } = await h.client.send<{ data: string }>("Page.captureScreenshot", params, sessionId));
          } finally {
            await h.client.send("Browser.setWindowBounds", { windowId: minimizedWinId, bounds: { windowState: "minimized" } }).catch(() => undefined);
          }
        }
      } else {
        ({ data } = await h.client.send<{ data: string }>("Page.captureScreenshot", params, sessionId));
      }
      let savedTo: string | undefined;
      if (opts.savePath) {
        savedTo = path.resolve(opts.savePath);
        fs.mkdirSync(path.dirname(savedTo), { recursive: true });
        fs.writeFileSync(savedTo, Buffer.from(data, "base64"));
      }
      return {
        meta: { targetId: id, format, fullPage: !!opts.fullPage, bytes: Buffer.byteLength(data, "base64"), ...(savedTo ? { savedTo } : {}) },
        base64: data,
        mimeType: format === "webp" ? "image/webp" : "image/png",
      };
    });
  }
}

function extractScript(maxText: number, maxEls: number): string {
  return `(() => {
  const MAX_TEXT = ${maxText}, MAX_ELS = ${maxEls};
  const visible = (el) => {
    const s = getComputedStyle(el);
    if (s.display === "none" || s.visibility === "hidden" || s.opacity === "0") return false;
    const r = el.getBoundingClientRect();
    return r.width > 0 && r.height > 0;
  };
  const cssEscape = (s) => (window.CSS && CSS.escape) ? CSS.escape(s) : s.replace(/[^a-zA-Z0-9_-]/g, (c) => "\\\\" + c);
  const selectorFor = (el) => {
    if (el.id && document.querySelectorAll("#" + cssEscape(el.id)).length === 1) return "#" + cssEscape(el.id);
    const parts = [];
    let node = el;
    while (node && node.nodeType === 1 && node !== document.documentElement) {
      let part = node.tagName.toLowerCase();
      if (node.id && document.querySelectorAll("#" + cssEscape(node.id)).length === 1) { parts.unshift("#" + cssEscape(node.id)); break; }
      const parent = node.parentElement;
      if (parent) {
        const same = Array.from(parent.children).filter((c) => c.tagName === node.tagName);
        if (same.length > 1) part += ":nth-of-type(" + (same.indexOf(node) + 1) + ")";
      }
      parts.unshift(part);
      node = parent;
    }
    return parts.join(" > ");
  };
  const box = (el) => { const r = el.getBoundingClientRect(); return { x: Math.round(r.x), y: Math.round(r.y), width: Math.round(r.width), height: Math.round(r.height), inViewport: r.bottom > 0 && r.right > 0 && r.top < innerHeight && r.left < innerWidth }; };
  const label = (el) => (el.getAttribute("aria-label") || (el.innerText || "").trim() || (el.type !== "password" && el.value) || el.getAttribute("title") || el.getAttribute("placeholder") || "").toString().trim().replace(/\\s+/g, " ").slice(0, 160);
  const headings = Array.from(document.querySelectorAll("h1,h2,h3,h4,h5,h6")).filter(visible).slice(0, MAX_ELS)
    .map((h) => ({ level: Number(h.tagName[1]), text: (h.innerText || "").trim().replace(/\\s+/g, " ").slice(0, 200) }));
  const links = Array.from(document.querySelectorAll("a[href]")).filter(visible).slice(0, MAX_ELS)
    .map((a) => ({ text: label(a), href: a.href, selector: selectorFor(a), box: box(a) }));
  const fields = Array.from(document.querySelectorAll("input, textarea, select")).filter((e) => e.type !== "hidden" && visible(e)).slice(0, MAX_ELS)
    .map((e) => {
      const lab = e.labels && e.labels[0] ? e.labels[0].innerText.trim() : (e.getAttribute("aria-label") || "");
      const o = { tag: e.tagName.toLowerCase(), type: e.type || undefined, name: e.name || undefined, id: e.id || undefined, label: lab.slice(0, 120),
        placeholder: e.getAttribute("placeholder") || undefined, required: !!e.required, disabled: !!e.disabled, selector: selectorFor(e), box: box(e) };
      if (e.type !== "password") o.value = String(e.value ?? "").slice(0, 200); else o.value = e.value ? "[password set]" : "";
      if (e.tagName === "SELECT") o.options = Array.from(e.options).slice(0, 50).map((op) => ({ value: op.value, text: op.text, selected: op.selected }));
      if (e.type === "checkbox" || e.type === "radio") o.checked = !!e.checked;
      return o;
    });
  const interactiveSel = "a[href], button, input:not([type=hidden]), select, textarea, summary, [role=button], [role=link], [role=tab], [role=menuitem], [role=checkbox], [onclick], [tabindex]:not([tabindex='-1']), [contenteditable=true]";
  const interactive = Array.from(document.querySelectorAll(interactiveSel)).filter(visible).slice(0, MAX_ELS)
    .map((e) => ({ tag: e.tagName.toLowerCase(), role: e.getAttribute("role") || undefined, type: e.getAttribute("type") || undefined, text: label(e),
      disabled: !!e.disabled, selector: selectorFor(e), box: box(e) }));
  const rawText = (document.body ? document.body.innerText : "").replace(/\\n{3,}/g, "\\n\\n").trim();
  return {
    url: location.href, title: document.title, lang: document.documentElement.lang || undefined,
    viewport: { width: innerWidth, height: innerHeight, scrollX, scrollY, pageHeight: document.documentElement.scrollHeight },
    text: rawText.slice(0, MAX_TEXT), textTruncated: rawText.length > MAX_TEXT, textLength: rawText.length,
    headings, links, formFields: fields, interactive,
  };
})()`;
}
