import fs from "node:fs";
import os from "node:os";
import path from "node:path";

export const DEFAULT_PORT = 9222;
export const LOOPBACK = "127.0.0.1";
/** Marker file written inside the dedicated profile dir by whoever launched the companion browser. */
export const MARKER_FILE = "browser-companion-instance.json";
/** Ownership state, kept inside the dedicated profile dir so it survives MCP server restarts. */
export const STATE_FILE = "browser-companion-owned-tabs.json";
export const DEFAULT_LABEL = "Agent";
export const TAB_GROUP_COLORS = ["grey", "blue", "red", "yellow", "green", "pink", "purple", "cyan", "orange"] as const;
export type TabGroupColor = (typeof TAB_GROUP_COLORS)[number];
export const DEFAULT_GROUP_COLOR: TabGroupColor = "blue";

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
}

export function defaultProfileDir(env: NodeJS.ProcessEnv = process.env): string {
  const xdg = env.XDG_DATA_HOME && path.isAbsolute(env.XDG_DATA_HOME) ? env.XDG_DATA_HOME : path.join(os.homedir(), ".local", "share");
  return path.join(xdg, "browser-companion-mcp", "profile");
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
      case "--profile-dir": out.profileDir = val(); break;
      case "--port": {
        const p = Number(val());
        if (!Number.isInteger(p) || p < 0 || p > 65535) throw new Error("--port must be an integer 0-65535 (0 = auto)");
        out.port = p;
        break;
      }
      case "--headless": out.headless = true; break;
      case "--headed": out.headless = false; break;
      case "--allow-unsafe-urls": out.allowUnsafeUrls = true; break;
      case "--label": out.label = validateLabel(val()); break;
      case "--group-color": out.groupColor = validateGroupColor(val()); break;
      case "--no-tab-groups": out.tabGroups = false; break;
      case "--tab-groups": out.tabGroups = true; break;
      case "--restore-session": out.restoreSession = true; break;
      case "--no-restore-session": out.restoreSession = false; break;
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
      case "--relay": out.relay = val(); break;
      case "--relay-token": out.relayToken = val(); break;
      case "--e2ee": out.e2ee = true; break;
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
  const portRaw = overrides.port ?? (env.BROWSER_COMPANION_PORT !== undefined ? Number(env.BROWSER_COMPANION_PORT) : DEFAULT_PORT);
  if (!Number.isInteger(portRaw) || portRaw < 0 || portRaw > 65535) throw new Error("CDP port must be an integer 0-65535 (0 = auto)");
  const extra = (env.BROWSER_COMPANION_EXTRA_ARGS ?? "").split(/\s+/).filter(Boolean);
  for (const a of extra) {
    if (/^--(remote-debugging|user-data-dir|remote-allow-origins)/.test(a)) {
      throw new Error(`BROWSER_COMPANION_EXTRA_ARGS may not override ${a}`);
    }
  }
  const label = validateLabel(overrides.label ?? env.BROWSER_COMPANION_LABEL ?? DEFAULT_LABEL);
  const groupColor = validateGroupColor(overrides.groupColor ?? env.BROWSER_COMPANION_GROUP_COLOR ?? DEFAULT_GROUP_COLOR);
  const tabGroups = overrides.tabGroups ?? (env.BROWSER_COMPANION_TAB_GROUPS !== undefined ? !falsy(env.BROWSER_COMPANION_TAB_GROUPS) : true);
  const restoreSession = overrides.restoreSession ?? truthy(env.BROWSER_COMPANION_RESTORE_SESSION);
  return {
    browserBin: overrides.browser ?? env.BROWSER_COMPANION_BIN ?? undefined,
    profileDir: path.resolve(overrides.profileDir ?? env.BROWSER_COMPANION_PROFILE_DIR ?? defaultProfileDir(env)),
    port: portRaw,
    headless: overrides.headless ?? truthy(env.BROWSER_COMPANION_HEADLESS),
    allowUnsafeUrls: overrides.allowUnsafeUrls ?? truthy(env.BROWSER_COMPANION_ALLOW_UNSAFE_URLS),
    label,
    groupColor,
    tabGroups,
    restoreSession,
    extraArgs: extra,
  };
}

/** Well-known default (personal) profile locations that must never be used as the companion profile. */
export function personalProfileRoots(env: NodeJS.ProcessEnv = process.env, platform: NodeJS.Platform = process.platform): string[] {
  const home = os.homedir();
  const roots: string[] = [];
  if (platform === "darwin") {
    const base = path.join(home, "Library", "Application Support");
    roots.push(path.join(base, "Google", "Chrome"), path.join(base, "Google", "Chrome Beta"), path.join(base, "Chromium"),
      path.join(base, "BraveSoftware"), path.join(base, "Microsoft Edge"));
  } else if (platform === "win32") {
    const local = env.LOCALAPPDATA ?? path.join(home, "AppData", "Local");
    roots.push(path.join(local, "Google", "Chrome", "User Data"), path.join(local, "Chromium", "User Data"),
      path.join(local, "BraveSoftware"), path.join(local, "Microsoft", "Edge", "User Data"));
  } else {
    const cfg = env.XDG_CONFIG_HOME && path.isAbsolute(env.XDG_CONFIG_HOME) ? env.XDG_CONFIG_HOME : path.join(home, ".config");
    roots.push(path.join(cfg, "google-chrome"), path.join(cfg, "google-chrome-beta"), path.join(cfg, "chromium"),
      path.join(cfg, "BraveSoftware"), path.join(cfg, "microsoft-edge"), path.join(home, "snap", "chromium", "common", "chromium"));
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

  const httpPortRaw =
    overrides.httpPort ??
    (env.BCM_HTTP_PORT !== undefined
      ? Number(env.BCM_HTTP_PORT)
      : env.BROWSER_COMPANION_HTTP_PORT !== undefined
        ? Number(env.BROWSER_COMPANION_HTTP_PORT)
        : 3847);
  if (!Number.isInteger(httpPortRaw) || httpPortRaw < 0 || httpPortRaw > 65535) {
    throw new Error("HTTP port must be an integer 0-65535 (0 = auto)");
  }

  const httpHost = (overrides.httpHost ?? env.BCM_HTTP_HOST ?? env.BROWSER_COMPANION_HTTP_HOST ?? LOOPBACK).trim() || LOOPBACK;
  const authToken = overrides.authToken ?? env.BCM_AUTH_TOKEN ?? env.BROWSER_COMPANION_AUTH_TOKEN ?? undefined;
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
  const e2ee = Boolean(overrides.e2ee ?? (truthy(env.BCM_E2EE) || e2eePeerPubKey));

  return {
    mode,
    httpHost,
    httpPort: httpPortRaw,
    authToken,
    requireAuth,
    allowedOrigins,
    relayUrl,
    relayToken,
    e2ee,
    e2eePeerPubKey,
  };
}
