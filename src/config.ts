import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { DEFAULT_MAX_PROFILE_SLOTS, parse_max_profile_slots } from "./profile-slots.js";
import { type SiteRules, create_site_rules, parse_site_rule_list } from "./site_rules.js";
import { validate_upload_dir_config } from "./upload_guard.js";

export const DEFAULT_PORT = 9222;
export const MIN_AUTH_TOKEN_LENGTH = 32;
export const LOOPBACK = "127.0.0.1";
/** Marker file written inside the dedicated profile dir by whoever launched the companion browser. */
export const MARKER_FILE = "browser-companion-instance.json";
/** Ownership state, kept inside the dedicated profile dir so it survives MCP server restarts. */
export const STATE_FILE = "browser-companion-owned-tabs.json";
export const DEFAULT_LABEL = "Agent";
export const TAB_GROUP_COLORS = ["grey", "blue", "red", "yellow", "green", "pink", "purple", "cyan", "orange"] as const;
export type TabGroupColor = (typeof TAB_GROUP_COLORS)[number];
export const DEFAULT_GROUP_COLOR: TabGroupColor = "blue";
export const BROWSER_FAMILIES = ["brave", "chrome", "chromium", "edge", "firefox"] as const;
export type BrowserFamily = (typeof BROWSER_FAMILIES)[number];
export const BROWSER_KEYS = ["brave", "chrome", "chromium", "edge", "firefox", "custom"] as const;
export type BrowserEngine = "chromium" | "firefox";
export type BrowserKey = (typeof BROWSER_KEYS)[number];
export type AllowedBrowsersSpec = "primary" | "all" | BrowserKey[];

export interface CompanionConfig {
  browserBin?: string;
  profileDir: string;
  port: number;
  headless: boolean;
  allowUnsafeUrls: boolean;
  /** Label shown in owned tab titles and native Chromium Tab Groups (default "Agent"). */
  label: string;
  /** Color for native Chromium Tab Groups (default "blue"). */
  groupColor: TabGroupColor;
  /** Load the minimal bundled MV3 helper extension for native colored Tab Groups (default true). */
  tabGroups: boolean;
  /** Opt-in: restore previous browser session instead of starting fresh (default false). */
  restoreSession: boolean;
  /** Extra Chromium flags (e.g. --no-sandbox in restricted containers). Never allowed to override security-relevant flags. */
  extraArgs: string[];
  /** Opt-in multi-browser allowlist: "primary" (default, single-browser isolation), "all", or explicit browser keys. */
  allowedBrowsers: AllowedBrowsersSpec;
  /** Allow terminating stale verified companion-owned browser processes on force stop / recovery (default true). */
  processRecoveryEnabled: boolean;
  /** Opt-in (0.4.2): allow stop and stale recovery to act on a Firefox on a companion profile that this companion did not launch (default false). */
  control_unopened_windows: boolean;
  /** Optional calling-agent brand override for the cursor label (CLI --agent-name / env BCM_AGENT_NAME). */
  agentName?: string;
  /** AG-CR-119: optional local PNG shown as the icon of the configured in-house agent (--agent-icon / env BCM_AGENT_ICON). */
  agent_icon?: string;
  /** AG-CR-119: optional expected SHA-256 of the --agent-icon file (env BCM_AGENT_ICON_SHA256); a mismatch falls back to the monogram. */
  agent_icon_sha256?: string;
  /**
   * Opt-in (AG-REQ-004): allow open_tab to add a tab to a window that is already open (default false).
   * Off by default: every open_tab that does not name an owned window opens a new browser window.
   */
  tack?: boolean;
  /** Named companion instance (AG-CR-057): gives this companion its own profile folder and an automatic port. */
  instance?: string;
  /** True when --label / BROWSER_COMPANION_LABEL was explicitly provided (then tab titles keep that label instead of the agent brand). */
  labelExplicit?: boolean;
  /** BCM-CR-013: numbered fallback profile slots <profile>-001.. when the profile is held (default 5, 0 = off). */
  max_profile_slots: number;
  /** AG-INC-024 (0.5.0): explicit opt-in TCP CDP port (--cdp-port / BCM_CDP_PORT). When omitted, Chromium-family uses --remote-debugging-pipe. */
  cdpPort?: number;
  /** AG-CR-185: opt-in Windows zero-port named-pipe holder (--windows-pipe-holder / BCM_WINDOWS_PIPE_HOLDER). Default off. */
  windows_pipe_holder?: boolean;
  /** AG-PRB-008 (0.5.0): optional explicit companion ID override (auto-persisted UUID v4 per profile dir when omitted). */
  companionId?: string;
  /** AG-CR-110: startup-fixed, immutable per-site allow and deny lists. */
  readonly site_rules?: SiteRules;
  /** AG-CR-140: single directory upload_file may read from. */
  upload_dir?: string;
  /** AG-CR-140: true when upload_dir is the OS default rather than --upload-dir / BCM_UPLOAD_DIR. */
  upload_dir_is_default?: boolean;
}

export interface CliOverrides {
  browser?: string;
  profileDir?: string;
  port?: number;
  headless?: boolean;
  allowUnsafeUrls?: boolean;
  label?: string;
  groupColor?: TabGroupColor;
  tabGroups?: boolean;
  restoreSession?: boolean;
  allowedBrowsers?: AllowedBrowsersSpec;
  processRecoveryEnabled?: boolean;
  control_unopened_windows?: boolean;
  agentName?: string;
  agent_icon?: string;
  agent_icon_sha256?: string;
  tack?: boolean;
  instance?: string;
  max_profile_slots?: number;
  cdpPort?: number;
  windows_pipe_holder?: boolean;
  companionId?: string;
  allow_sites?: string[];
  deny_sites?: string[];
  upload_dir?: string;
}

export function defaultProfileDir(env: NodeJS.ProcessEnv = process.env, platform: NodeJS.Platform = process.platform): string {
  const legacy_base = env.XDG_DATA_HOME && path.isAbsolute(env.XDG_DATA_HOME) ? env.XDG_DATA_HOME : path.join(os.homedir(), ".local", "share");
  const legacy = path.join(legacy_base, "browser-companion-mcp", "profile");
  // AG-CR-109: OS-native data roots on Windows (%LOCALAPPDATA%) and macOS (~/Library/Application Support).
  // An existing legacy ~/.local/share profile keeps being used so upgrades never orphan a profile.
  let preferred: string | undefined;
  if (platform === "win32") {
    const local = env.LOCALAPPDATA && path.win32.isAbsolute(env.LOCALAPPDATA) ? env.LOCALAPPDATA : path.win32.join(os.homedir(), "AppData", "Local");
    preferred = path.win32.join(local, "browser-companion-mcp", "profile");
  } else if (platform === "darwin") {
    preferred = path.posix.join(os.homedir(), "Library", "Application Support", "browser-companion-mcp", "profile");
  }
  if (!preferred || preferred === legacy) return legacy;
  if (platform === process.platform && !fs.existsSync(preferred) && fs.existsSync(legacy)) return legacy;
  return preferred;
}

function truthy(v: string | undefined): boolean {
  return v !== undefined && /^(1|true|yes|on)$/i.test(v.trim());
}

function falsy(v: string | undefined): boolean {
  return v !== undefined && /^(0|false|no|off)$/i.test(v.trim());
}

export function validateLabel(raw: string): string {
  const s = raw.trim();
  if (!s) throw new Error("Label must be a non-empty string");
  if (s.length > 60) throw new Error("Label must be 60 characters or fewer");
  if (/[\r\n\]]/.test(s)) throw new Error("Label must not contain newlines or ']'");
  return s;
}

export function validateGroupColor(raw: string): TabGroupColor {
  const c = raw.trim().toLowerCase();
  if ((TAB_GROUP_COLORS as readonly string[]).includes(c)) return c as TabGroupColor;
  throw new Error('Invalid group color "' + raw + '". Must be one of: ' + TAB_GROUP_COLORS.join(", "));
}

export function normalizeBrowserKey(raw: string): BrowserKey {
  const k = raw.trim().toLowerCase();
  if ((BROWSER_KEYS as readonly string[]).includes(k)) return k as BrowserKey;
  throw new Error(`Unknown browser "${raw}". Supported browsers: ${BROWSER_KEYS.join(", ")}.`);
}

export function parseAllowedBrowsers(raw: string | undefined, opts: { allowEmpty?: boolean } = {}): AllowedBrowsersSpec {
  if (raw === undefined) return "primary";
  const trimmed = raw.trim();
  if (!trimmed) {
    if (opts.allowEmpty) return "primary";
    throw new Error(`Invalid --allowed-browsers value: specify a comma-separated list (${BROWSER_KEYS.join(", ")}) or "all".`);
  }
  const tokens = trimmed.split(",").map((s) => s.trim().toLowerCase()).filter(Boolean);
  if (tokens.length === 0) {
    if (opts.allowEmpty) return "primary";
    throw new Error(`Invalid --allowed-browsers value: specify a comma-separated list (${BROWSER_KEYS.join(", ")}) or "all".`);
  }
  if (tokens.includes("all")) return "all";
  const seen = new Set<BrowserKey>();
  for (const tok of tokens) {
    if (!(BROWSER_KEYS as readonly string[]).includes(tok)) {
      throw new Error(`Invalid browser "${tok}" in --allowed-browsers. Supported values: ${BROWSER_KEYS.join(", ")}, or all.`);
    }
    seen.add(tok as BrowserKey);
  }
  return BROWSER_KEYS.filter((k) => seen.has(k));
}

export function resolveAllowedBrowsers(
  spec: AllowedBrowsersSpec,
  primaryBrowser: BrowserKey | undefined,
  hasCustomBinary = false,
): BrowserKey[] {
  if (spec === "all") {
    return hasCustomBinary || primaryBrowser === "custom" ? [...BROWSER_FAMILIES, "custom"] : [...BROWSER_FAMILIES];
  }
  if (spec === "primary") {
    return primaryBrowser ? [primaryBrowser] : [];
  }
  const set = new Set<BrowserKey>(spec);
  if (primaryBrowser) set.add(primaryBrowser);
  return BROWSER_KEYS.filter((k) => set.has(k));
}

export interface TransportOverrides {
  http?: boolean;
  httpPort?: number;
  httpHost?: string;
  authToken?: string;
  requireAuth?: boolean;
  allowedOrigins?: string[];
  relay?: string;
  relayToken?: string;
  e2ee?: boolean;
  e2eePeerPubKey?: string;
  e2ee_require_v2?: boolean;
  relayTakeover?: boolean;
  httpMaxSessions?: number;
  httpSessionTtlMs?: number;
}

export interface TransportConfig {
  mode: "stdio" | "http" | "relay";
  httpHost: string;
  httpPort: number;
  authToken?: string;
  requireAuth: boolean;
  allowedOrigins: string[];
  relayUrl?: string;
  relayToken?: string;
  e2ee: boolean;
  e2eePeerPubKey?: string;
  /** Require e2ee_v2 on --relay and reject legacy e2ee_v1 from the first frame (--e2ee-require-v2 / BCM_E2EE_REQUIRE_V2). */
  e2ee_require_v2: boolean;
  /** Explicit, logged takeover of a relay companion slot that another companion holds (AG-CR-057). */
  relayTakeover?: boolean;
  httpMaxSessions: number;
  httpSessionTtlMs: number;
}

/** Validate an instance name: 1-32 letters, digits, dot, dash or underscore, starting with a letter or digit. */
export function validateInstanceName(raw: string): string {
  const v = raw.trim();
  if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$/.test(v)) {
    throw new Error('Invalid instance name "' + raw + '". Use 1-32 letters, digits, dot, dash or underscore, starting with a letter or digit.');
  }
  return v;
}

/** Dedicated profile folder for a named instance: <data>/browser-companion-mcp/instances/<name>/profile. */
export function instanceProfileDir(instance: string, env: NodeJS.ProcessEnv = process.env): string {
  return path.join(path.dirname(defaultProfileDir(env)), "instances", instance, "profile");
}

export function parseArgs(argv: string[]): CliOverrides & TransportOverrides & { help?: boolean; json?: boolean; stop?: boolean; status?: boolean } {
  const out: CliOverrides & TransportOverrides & { help?: boolean; json?: boolean; stop?: boolean; status?: boolean } = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const eq = a.indexOf("=");
    const [flag, inline] = a.startsWith("--") && eq > 0 ? [a.slice(0, eq), a.slice(eq + 1)] : [a, undefined];
    const val = () => {
      const v = inline ?? argv[++i];
      if (v === undefined) throw new Error(`Missing value for ${flag}`);
      return v;
    };
    switch (flag) {
      case "--browser": out.browser = val(); break;
      case "--allowed-browsers": out.allowedBrowsers = parseAllowedBrowsers(val(), { allowEmpty: false }); break;
      case "--profile-dir": out.profileDir = val(); break;
      case "--upload-dir": out.upload_dir = val(); break;
      case "--port": {
        const p = Number(val());
        if (!Number.isInteger(p) || p < 0 || p > 65535) throw new Error("--port must be an integer 0-65535 (0 = auto)");
        out.port = p;
        break;
      }
      case "--cdp-port": {
        const p = Number(val());
        if (!Number.isInteger(p) || p < 0 || p > 65535) throw new Error("--cdp-port must be an integer 0-65535 (0 = auto)");
        out.cdpPort = p;
        break;
      }
      case "--windows-pipe-holder": out.windows_pipe_holder = true; break;
      case "--headless": out.headless = true; break;
      case "--headed": out.headless = false; break;
      case "--allow-unsafe-urls": out.allowUnsafeUrls = true; break;
      case "--allow-sites":
      case "--allow-site": {
        const parsed = parse_site_rule_list(val(), flag, { allow_empty: false });
        out.allow_sites = [...(out.allow_sites ?? []), ...parsed];
        break;
      }
      case "--deny-sites":
      case "--deny-site":
      case "--block-sites":
      case "--block-site": {
        const parsed = parse_site_rule_list(val(), flag, { allow_empty: false });
        out.deny_sites = [...(out.deny_sites ?? []), ...parsed];
        break;
      }
      case "--label": out.label = validateLabel(val()); break;
      case "--agent-name": out.agentName = val(); break;
      case "--agent-icon": out.agent_icon = val(); break;
      case "--agent-icon-sha256": out.agent_icon_sha256 = val(); break;
      case "--group-color": out.groupColor = validateGroupColor(val()); break;
      case "--no-tab-groups": out.tabGroups = false; break;
      case "--tab-groups": out.tabGroups = true; break;
      case "--tack": out.tack = true; break;
      case "--instance": out.instance = validateInstanceName(val()); break;
      case "--max-profile-slots": out.max_profile_slots = parse_max_profile_slots(val()); break;
      case "--restore-session": out.restoreSession = true; break;
      case "--no-restore-session": out.restoreSession = false; break;
      case "--process-recovery": out.processRecoveryEnabled = true; break;
      case "--no-process-recovery": out.processRecoveryEnabled = false; break;
      case "--control-unopened-windows": out.control_unopened_windows = true; break;
      case "--http": out.http = true; break;
      case "--http-port": {
        const p = Number(val());
        if (!Number.isInteger(p) || p < 0 || p > 65535) throw new Error("--http-port must be an integer 0-65535 (0 = auto)");
        out.httpPort = p;
        break;
      }
      case "--http-host":
      case "--host": out.httpHost = val(); break;
      case "--auth-token":
      case "--token": out.authToken = val(); break;
      case "--require-auth": out.requireAuth = true; break;
      case "--allowed-origins":
        out.allowedOrigins = val().split(",").map((s) => s.trim()).filter(Boolean);
        break;
      case "--http-max-sessions": {
        const n = Number(val());
        if (!Number.isInteger(n) || n < 1 || n > 10000) throw new Error("--http-max-sessions must be an integer 1-10000");
        out.httpMaxSessions = n;
        break;
      }
      case "--http-session-ttl-ms": {
        const n = Number(val());
        if (!Number.isInteger(n) || n < 1000) throw new Error("--http-session-ttl-ms must be an integer >= 1000");
        out.httpSessionTtlMs = n;
        break;
      }
      case "--relay": out.relay = val(); break;
      case "--relay-token": out.relayToken = val(); break;
      case "--e2ee": out.e2ee = true; break;
      case "--e2ee-require-v2": out.e2ee_require_v2 = true; break;
      case "--relay-takeover": out.relayTakeover = true; break;
      case "--e2ee-peer-pubkey":
        out.e2ee = true;
        out.e2eePeerPubKey = val();
        break;
      case "--json": out.json = true; break;
      case "--stop": out.stop = true; break;
      case "--status": out.status = true; break;
      case "-h": case "--help": out.help = true; break;
      default: throw new Error(`Unknown argument: ${a}`);
    }
  }
  return out;
}

export function loadConfig(overrides: CliOverrides = {}, env: NodeJS.ProcessEnv = process.env): CompanionConfig {
  const instanceRaw = overrides.instance ?? env.BCM_INSTANCE ?? env.BROWSER_COMPANION_INSTANCE;
  const instance = instanceRaw !== undefined && instanceRaw.trim() !== "" ? validateInstanceName(instanceRaw) : undefined;
  // A named instance gets an automatic free port unless a port is given, so two instances never share a port.
  const portRaw = overrides.port ?? (env.BROWSER_COMPANION_PORT !== undefined ? Number(env.BROWSER_COMPANION_PORT) : instance ? 0 : DEFAULT_PORT);
  if (!Number.isInteger(portRaw) || portRaw < 0 || portRaw > 65535) throw new Error("CDP port must be an integer 0-65535 (0 = auto)");
  const extra = (env.BROWSER_COMPANION_EXTRA_ARGS ?? "").split(/\s+/).filter(Boolean);
  for (const a of extra) {
    if (/^(-profile$|--(remote-debugging|user-data-dir|remote-allow-origins|profile(=|$)))/.test(a)) {
      throw new Error(`BROWSER_COMPANION_EXTRA_ARGS may not override ${a}`);
    }
  }
  const label = validateLabel(overrides.label ?? env.BROWSER_COMPANION_LABEL ?? DEFAULT_LABEL);
  const groupColor = validateGroupColor(overrides.groupColor ?? env.BROWSER_COMPANION_GROUP_COLOR ?? DEFAULT_GROUP_COLOR);
  const tabGroups = overrides.tabGroups ?? (env.BROWSER_COMPANION_TAB_GROUPS !== undefined ? !falsy(env.BROWSER_COMPANION_TAB_GROUPS) : true);
  const restoreSession = overrides.restoreSession ?? truthy(env.BROWSER_COMPANION_RESTORE_SESSION);
  const allowedBrowsers =
    overrides.allowedBrowsers ??
    parseAllowedBrowsers(env.BCM_ALLOWED_BROWSERS ?? env.BROWSER_COMPANION_ALLOWED_BROWSERS, { allowEmpty: true });
  // Finding 6: empty or comma-only env values fail startup instead of silently disabling site rules.
  const env_allow: string[] = [];
  if (env.BCM_ALLOW_SITES !== undefined) {
    env_allow.push(...parse_site_rule_list(env.BCM_ALLOW_SITES, "BCM_ALLOW_SITES", { allow_empty: false }));
  } else if (env.BROWSER_COMPANION_ALLOW_SITES !== undefined) {
    env_allow.push(...parse_site_rule_list(env.BROWSER_COMPANION_ALLOW_SITES, "BROWSER_COMPANION_ALLOW_SITES", { allow_empty: false }));
  }
  const env_deny: string[] = [];
  for (const [env_name, env_val] of [
    ["BCM_DENY_SITES", env.BCM_DENY_SITES],
    ["BROWSER_COMPANION_DENY_SITES", env.BROWSER_COMPANION_DENY_SITES],
    ["BCM_BLOCK_SITES", env.BCM_BLOCK_SITES],
  ] as const) {
    if (env_val !== undefined) {
      env_deny.push(...parse_site_rule_list(env_val, env_name, { allow_empty: false }));
    }
  }
  const site_rules = create_site_rules({
    allow: overrides.allow_sites ?? env_allow,
    // L1: deny lists are unioned, so a CLI flag never silently drops an env deny list (or vice versa).
    deny: [...(overrides.deny_sites ?? []), ...env_deny],
  });
  return {
    browserBin: overrides.browser ?? env.BROWSER_COMPANION_BIN ?? undefined,
    profileDir: path.resolve(overrides.profileDir ?? env.BROWSER_COMPANION_PROFILE_DIR ?? (instance ? instanceProfileDir(instance, env) : defaultProfileDir(env))),
    instance,
    port: portRaw,
    cdpPort: (() => {
      const raw = overrides.cdpPort ?? (env.BCM_CDP_PORT !== undefined && env.BCM_CDP_PORT.trim() !== "" ? Number(env.BCM_CDP_PORT) : undefined);
      if (raw !== undefined && (!Number.isInteger(raw) || raw < 0 || raw > 65535)) {
        throw new Error("BCM_CDP_PORT must be an integer 0-65535 (0 = auto)");
      }
      return raw;
    })(),
    windows_pipe_holder: overrides.windows_pipe_holder ?? truthy(env.BCM_WINDOWS_PIPE_HOLDER),
    companionId: overrides.companionId,
    headless: overrides.headless ?? truthy(env.BROWSER_COMPANION_HEADLESS),
    allowUnsafeUrls: overrides.allowUnsafeUrls ?? truthy(env.BROWSER_COMPANION_ALLOW_UNSAFE_URLS),
    site_rules,
    label,
    labelExplicit: (overrides.label ?? env.BROWSER_COMPANION_LABEL) !== undefined,
    agentName: (overrides.agentName ?? env.BCM_AGENT_NAME)?.trim() || undefined,
    agent_icon: (overrides.agent_icon ?? env.BCM_AGENT_ICON)?.trim() || undefined,
    agent_icon_sha256: (overrides.agent_icon_sha256 ?? env.BCM_AGENT_ICON_SHA256)?.trim() || undefined,
    groupColor,
    tabGroups,
    restoreSession,
    extraArgs: extra,
    allowedBrowsers,
    tack: overrides.tack ?? truthy(env.BCM_TACK ?? env.BROWSER_COMPANION_TACK),
    max_profile_slots:
      overrides.max_profile_slots ??
      (env.BCM_MAX_PROFILE_SLOTS !== undefined && env.BCM_MAX_PROFILE_SLOTS.trim() !== ""
        ? parse_max_profile_slots(env.BCM_MAX_PROFILE_SLOTS, "BCM_MAX_PROFILE_SLOTS")
        : DEFAULT_MAX_PROFILE_SLOTS),
    control_unopened_windows:
      overrides.control_unopened_windows ?? truthy(env.BCM_CONTROL_UNOPENED_WINDOWS ?? env.BROWSER_COMPANION_CONTROL_UNOPENED_WINDOWS),
    ...(() => {
      const raw_upload = overrides.upload_dir ?? (env.BCM_UPLOAD_DIR !== undefined && env.BCM_UPLOAD_DIR !== "" ? env.BCM_UPLOAD_DIR : undefined);
      const checked = validate_upload_dir_config(raw_upload, { env, create_default: false });
      return { upload_dir: checked.upload_dir, upload_dir_is_default: checked.upload_dir_is_default };
    })(),
    processRecoveryEnabled:
      overrides.processRecoveryEnabled ??
      (falsy(env.BCM_PROCESS_RECOVERY ?? env.BROWSER_COMPANION_PROCESS_RECOVERY)
        ? false
        : truthy(env.BCM_PROCESS_RECOVERY ?? env.BROWSER_COMPANION_PROCESS_RECOVERY)
          ? true
          : true),
  };
}

/** Well-known default (personal) profile locations that must never be used as the companion profile. */
export function personalProfileRoots(env: NodeJS.ProcessEnv = process.env, platform: NodeJS.Platform = process.platform): string[] {
  const home = os.homedir();
  const roots: string[] = [];
  if (platform === "darwin") {
    const base = path.join(home, "Library", "Application Support");
    roots.push(path.join(base, "Google", "Chrome"), path.join(base, "Google", "Chrome Beta"), path.join(base, "Chromium"),
      path.join(base, "BraveSoftware"), path.join(base, "Microsoft Edge"), path.join(base, "Firefox"),
      path.join(base, "Vivaldi"), path.join(base, "com.operasoftware.Opera"));
  } else if (platform === "win32") {
    const local = env.LOCALAPPDATA ?? path.join(home, "AppData", "Local");
    const roaming = env.APPDATA ?? path.join(home, "AppData", "Roaming");
    roots.push(path.join(local, "Google", "Chrome", "User Data"), path.join(local, "Chromium", "User Data"),
      path.join(local, "BraveSoftware"), path.join(local, "Microsoft", "Edge", "User Data"),
      path.join(roaming, "Mozilla", "Firefox"), path.join(local, "Mozilla", "Firefox"),
      path.join(local, "Vivaldi", "User Data"), path.join(roaming, "Opera Software"));
  } else {
    const cfg = env.XDG_CONFIG_HOME && path.isAbsolute(env.XDG_CONFIG_HOME) ? env.XDG_CONFIG_HOME : path.join(home, ".config");
    roots.push(path.join(cfg, "google-chrome"), path.join(cfg, "google-chrome-beta"), path.join(cfg, "chromium"),
      path.join(cfg, "BraveSoftware"), path.join(cfg, "microsoft-edge"), path.join(home, "snap", "chromium", "common", "chromium"),
      path.join(home, ".mozilla", "firefox"), path.join(home, "snap", "firefox", "common", ".mozilla", "firefox"),
      path.join(cfg, "vivaldi"), path.join(cfg, "opera"), path.join(home, "snap", "vivaldi", "common", "vivaldi"),
      path.join(home, "snap", "opera", "common", ".config", "opera"));
  }
  return roots;
}

function realish(p: string): string {
  try { return fs.realpathSync.native(p); } catch { return path.resolve(p); }
}

function isInside(child: string, parent: string): boolean {
  const rel = path.relative(parent, child);
  return rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel));
}

/**
 * Refuse profile dirs that are (or contain, or live inside) a personal browser profile.
 * Returns the resolved profile dir.
 */
export function assertDedicatedProfileDir(dir: string, env: NodeJS.ProcessEnv = process.env, platform: NodeJS.Platform = process.platform): string {
  const resolved = realish(dir);
  if (resolved === path.parse(resolved).root || resolved === realish(os.homedir())) {
    throw new Error(`Refusing to use ${resolved} as the companion profile directory`);
  }
  for (const root of personalProfileRoots(env, platform)) {
    const r = realish(root);
    if (isInside(resolved, r) || isInside(r, resolved)) {
      throw new Error(`Refusing to use ${resolved}: it overlaps a personal browser profile (${r}). Use a dedicated directory.`);
    }
  }
  return resolved;
}

/**
 * Derive an isolated companion profile directory for a secondary browser instance.
 * Enforces the exact same personal-profile overlap and root/home guards as the primary profile.
 */
export function secondaryProfileDir(
  primaryProfileDir: string,
  browserKey: BrowserKey,
  env: NodeJS.ProcessEnv = process.env,
  platform: NodeJS.Platform = process.platform,
): string {
  const safePrimary = assertDedicatedProfileDir(primaryProfileDir, env, platform);
  const safeKey = normalizeBrowserKey(browserKey);
  const dir = path.join(safePrimary, "browsers", safeKey);
  return assertDedicatedProfileDir(dir, env, platform);
}

/** Enforce loopback-only CDP. Only 127.0.0.1, ::1 and localhost are accepted; everything is normalised to 127.0.0.1. */
export function normalizeLoopbackHost(host: string | undefined): string {
  if (host === undefined || host.trim() === "") return LOOPBACK;
  const h = host.trim().toLowerCase().replace(/^\[|\]$/g, "");
  if (h === "127.0.0.1" || h === "::1" || h === "localhost") return LOOPBACK;
  throw new Error(`Refusing non-loopback CDP host "${host}". The companion browser is only reachable on 127.0.0.1.`);
}

export function assertLoopbackWsUrl(wsUrl: string): URL {
  let u: URL;
  try { u = new URL(wsUrl); } catch { throw new Error("Invalid CDP WebSocket URL"); }
  if (u.protocol !== "ws:") throw new Error(`Refusing CDP WebSocket URL with protocol ${u.protocol}`);
  normalizeLoopbackHostStrict(u.hostname);
  return u;
}

function normalizeLoopbackHostStrict(host: string): void {
  const h = host.toLowerCase().replace(/^\[|\]$/g, "");
  if (h !== "127.0.0.1" && h !== "::1" && h !== "localhost") {
    throw new Error(`Refusing CDP endpoint on non-loopback host "${host}"`);
  }
}

export function loadTransportConfig(
  overrides: TransportOverrides = {},
  env: NodeJS.ProcessEnv = process.env,
): TransportConfig {
  const relayUrl = overrides.relay ?? env.BCM_RELAY_URL ?? env.BROWSER_COMPANION_RELAY_URL ?? undefined;
  const httpMode = overrides.http ?? truthy(env.BCM_HTTP ?? env.BROWSER_COMPANION_HTTP);
  if (httpMode && relayUrl) {
    throw new Error("Cannot use --http and --relay together; choose one transport mode.");
  }
  const mode: TransportConfig["mode"] = relayUrl ? "relay" : httpMode ? "http" : "stdio";

  const parsed_http_port =
    overrides.httpPort ??
    (env.BCM_HTTP_PORT !== undefined
      ? Number(env.BCM_HTTP_PORT)
      : env.BROWSER_COMPANION_HTTP_PORT !== undefined
        ? Number(env.BROWSER_COMPANION_HTTP_PORT)
        : 3847);
  const http_port_valid =
    Number.isInteger(parsed_http_port) && parsed_http_port >= 0 && parsed_http_port <= 65535;
  // AG-INC-033: an invalid HTTP port is rejected only in HTTP mode, matching the HTTP session settings.
  // stdio and relay ignore a leftover BCM_HTTP_PORT such as "notaport" and keep the default port.
  let httpPortRaw = 3847;
  if (mode === "http") {
    if (!http_port_valid) {
      throw new Error("HTTP port must be an integer 0-65535 (0 = auto)");
    }
    httpPortRaw = parsed_http_port;
  } else if (http_port_valid) {
    httpPortRaw = parsed_http_port;
  }

  const httpHost = (overrides.httpHost ?? env.BCM_HTTP_HOST ?? env.BROWSER_COMPANION_HTTP_HOST ?? LOOPBACK).trim() || LOOPBACK;
  const authTokenRaw = overrides.authToken ?? env.BCM_AUTH_TOKEN ?? env.BROWSER_COMPANION_AUTH_TOKEN ?? undefined;
  const authToken = authTokenRaw?.trim() || undefined;
  // AG-INC-033: validate HTTP-only settings ONLY when mode === "http".
  // Do not impose a minimum length on relay tokens so existing --relay --token setups keep working.
  if (mode === "http" && authToken !== undefined && authToken.length < MIN_AUTH_TOKEN_LENGTH) {
    throw new Error(`Auth token must be at least ${MIN_AUTH_TOKEN_LENGTH} characters long (got ${authToken.length}).`);
  }
  const requireAuth = overrides.requireAuth ?? truthy(env.BCM_REQUIRE_AUTH);
  const allowedOrigins =
    overrides.allowedOrigins ??
    (env.BCM_ALLOWED_ORIGINS ?? "").split(",").map((s) => s.trim()).filter(Boolean);

  const relayToken =
    overrides.relayToken ??
    overrides.authToken ??
    env.BCM_RELAY_TOKEN ??
    env.BROWSER_COMPANION_RELAY_TOKEN ??
    undefined;
  const e2eePeerPubKey = overrides.e2eePeerPubKey ?? env.BCM_E2EE_PEER_PUBKEY ?? undefined;
  // AG-CR-243: relay mode always uses E2EE with a pinned client key. Local stdio/http keep the previous flag meaning.
  if (mode === "relay" && falsy(env.BCM_E2EE)) {
    throw new Error(
      "Relay mode always uses end-to-end encryption with a pinned client key, and BCM_E2EE=" +
        String(env.BCM_E2EE).trim() +
        " tries to turn it off. Unset BCM_E2EE (or set BCM_E2EE=1) and pass --e2ee-peer-pubkey <base64url> or BCM_E2EE_PEER_PUBKEY with the MCP client's 32-byte X25519 public key, then start again.",
    );
  }
  const e2ee = mode === "relay"
    ? true
    : Boolean(overrides.e2ee ?? (truthy(env.BCM_E2EE) || e2eePeerPubKey));
  const relayTakeover = overrides.relayTakeover ?? truthy(env.BCM_RELAY_TAKEOVER);
  const e2ee_require_v2 =
    overrides.e2ee_require_v2 ?? /^(1|true|yes)$/i.test((env.BCM_E2EE_REQUIRE_V2 ?? "").trim());
  const parsedHttpMaxSessions =
    overrides.httpMaxSessions ??
    (env.BCM_HTTP_MAX_SESSIONS !== undefined && env.BCM_HTTP_MAX_SESSIONS.trim() !== ""
      ? Number(env.BCM_HTTP_MAX_SESSIONS)
      : 32);
  let httpMaxSessions = 32;
  if (mode === "http") {
    if (!Number.isInteger(parsedHttpMaxSessions) || parsedHttpMaxSessions < 1 || parsedHttpMaxSessions > 10000) {
      throw new Error("BCM_HTTP_MAX_SESSIONS must be an integer 1-10000");
    }
    httpMaxSessions = parsedHttpMaxSessions;
  } else if (Number.isInteger(parsedHttpMaxSessions) && parsedHttpMaxSessions >= 1 && parsedHttpMaxSessions <= 10000) {
    httpMaxSessions = parsedHttpMaxSessions;
  }
  const parsedHttpSessionTtlMs =
    overrides.httpSessionTtlMs ??
    (env.BCM_HTTP_SESSION_TTL_MS !== undefined && env.BCM_HTTP_SESSION_TTL_MS.trim() !== ""
      ? Number(env.BCM_HTTP_SESSION_TTL_MS)
      : 30 * 60 * 1000);
  let httpSessionTtlMs = 30 * 60 * 1000;
  if (mode === "http") {
    if (!Number.isInteger(parsedHttpSessionTtlMs) || parsedHttpSessionTtlMs < 1000) {
      throw new Error("BCM_HTTP_SESSION_TTL_MS must be an integer >= 1000");
    }
    httpSessionTtlMs = parsedHttpSessionTtlMs;
  } else if (Number.isInteger(parsedHttpSessionTtlMs) && parsedHttpSessionTtlMs >= 1000) {
    httpSessionTtlMs = parsedHttpSessionTtlMs;
  }

  return {
    mode,
    httpHost,
    httpPort: httpPortRaw,
    authToken,
    requireAuth: true, // AG-INC-023: HTTP mode always requires Bearer auth (including loopback)
    allowedOrigins,
    relayUrl,
    relayToken,
    e2ee,
    e2eePeerPubKey,
    e2ee_require_v2,
    relayTakeover,
    httpMaxSessions,
    httpSessionTtlMs,
  };
}
