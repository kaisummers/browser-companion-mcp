import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { BROWSER_FAMILIES, type BrowserFamily, type BrowserKey, LOOPBACK } from "./config.js";
import { find_on_path, is_safe_browser_path } from "./platform_parity.js";
import { browser_spawn_path, capture_browser_launch_identity, check_browser_before_spawn, check_browser_symlink_chain, type BrowserLaunchIdentity } from "./browser_launch_identity.js";
export { BROWSER_FAMILIES, type BrowserFamily, type BrowserKey };

export interface BrowserBinary {
  path: string;
  name: string;
}

const LINUX_NAMES = [
  "brave-browser", "brave-browser-stable", "brave", "google-chrome", "google-chrome-stable", "google-chrome-beta",
  "chromium", "chromium-browser", "microsoft-edge", "microsoft-edge-stable",
  "firefox", "firefox-esr", "firefox-developer-edition", "firefox-nightly",
];
const LINUX_PATHS = [
  "/usr/bin/brave-browser", "/usr/bin/brave", "/opt/brave.com/brave/brave-browser", "/snap/bin/brave",
  "/usr/bin/google-chrome", "/usr/bin/google-chrome-stable", "/opt/google/chrome/chrome",
  "/usr/bin/chromium", "/usr/bin/chromium-browser", "/snap/bin/chromium",
  "/usr/bin/microsoft-edge", "/usr/bin/microsoft-edge-stable", "/opt/microsoft/msedge/msedge",
  "/usr/bin/firefox", "/usr/bin/firefox-esr", "/snap/bin/firefox", "/usr/local/bin/firefox", "/opt/firefox/firefox",
];

function macPaths(): string[] {
  const apps = ["/Applications", path.posix.join(os.homedir(), "Applications")];
  const rel = [
    "Brave Browser.app/Contents/MacOS/Brave Browser",
    "Google Chrome.app/Contents/MacOS/Google Chrome",
    "Chromium.app/Contents/MacOS/Chromium",
    "Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
    "Firefox.app/Contents/MacOS/firefox",
    "Firefox Developer Edition.app/Contents/MacOS/firefox",
    "Firefox Nightly.app/Contents/MacOS/firefox",
    "Vivaldi.app/Contents/MacOS/Vivaldi",
    "Opera.app/Contents/MacOS/Opera",
  ];
  return apps.flatMap((a) => rel.map((r) => path.posix.join(a, r)));
}

function winPaths(env: NodeJS.ProcessEnv): string[] {
  // Only absolute install roots are trusted, so a relative or empty env value cannot point discovery at the cwd.
  const roots = [env.PROGRAMFILES, env["PROGRAMFILES(X86)"], env.LOCALAPPDATA]
    .filter((x): x is string => !!x && path.win32.isAbsolute(x) && !x.includes(".."));
  const rel = [
    "BraveSoftware\\Brave-Browser\\Application\\brave.exe",
    "Google\\Chrome\\Application\\chrome.exe",
    "Chromium\\Application\\chrome.exe",
    "Microsoft\\Edge\\Application\\msedge.exe",
    "Mozilla Firefox\\firefox.exe",
    "Firefox Developer Edition\\firefox.exe",
    "Firefox Nightly\\firefox.exe",
    "Vivaldi\\Application\\vivaldi.exe",
  ];
  // Opera installs per user under %LOCALAPPDATA%\\Programs\\Opera.
  const opera = roots.map((r) => path.win32.join(r, "Opera\\opera.exe"));
  const local = env.LOCALAPPDATA && roots.includes(env.LOCALAPPDATA) ? [path.win32.join(env.LOCALAPPDATA, "Programs\\Opera\\opera.exe")] : [];
  return [...roots.flatMap((r) => rel.map((x) => path.win32.join(r, x))), ...opera, ...local];
}

/** Path rules of the platform being inspected, so simulated Linux/macOS paths stay POSIX on a Windows host. */
function path_for_platform(platform: NodeJS.Platform): path.PlatformPath {
  return platform === "win32" ? path.win32 : path.posix;
}

function isExecutable(p: string): boolean {
  try {
    const st = fs.statSync(p);
    if (!st.isFile()) return false;
    fs.accessSync(p, fs.constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

/** Look up a Linux binary name on PATH. Linux PATH entries are separated by ":" and joined with "/". */
function which(name: string, env: NodeJS.ProcessEnv, platform: NodeJS.Platform = process.platform): string | undefined {
  if (platform !== "linux") return find_on_path(name, env, platform, isExecutable);
  for (const dir of (env.PATH ?? "").split(":").filter(Boolean)) {
    const p = path.posix.join(dir, name);
    if (isExecutable(p)) return p;
  }
  return undefined;
}

/** Candidate binaries in preference order (Brave, Chrome, Chromium, Edge). */
export function candidateBinaries(env: NodeJS.ProcessEnv = process.env, platform: NodeJS.Platform = process.platform): string[] {
  if (platform === "darwin") return macPaths();
  if (platform === "win32") return winPaths(env);
  return [...LINUX_NAMES.map((n) => which(n, env)).filter((x): x is string => !!x), ...LINUX_PATHS];
}


// ---------------------------------------------------------------------------
// OS system-default browser detection
// ---------------------------------------------------------------------------

// BrowserFamily & BrowserKey are imported and re-exported from ./config.js above.

/** Map a Linux .desktop file id (e.g. "google-chrome.desktop") to a Chromium family, or undefined for non-Chromium. */
export function familyFromDesktopId(id: string): BrowserFamily | undefined {
  const d = id.trim().toLowerCase().replace(/\.desktop$/, "");
  if (!d) return undefined;
  if (/(^|[._-])brave/.test(d)) return "brave";
  if (/(^|[._-])microsoft-edge|(^|[._-])msedge|(^|\.)edgemac$/.test(d)) return "edge";
  if (/(^|[._-])google-chrome/.test(d)) return "chrome";
  if (/(^|[._-])chromium/.test(d)) return "chromium";
  if (/(^|[._-])firefox/.test(d)) return "firefox";
  return undefined;
}

/** Map a macOS LaunchServices bundle id to a Chromium family, or undefined for non-Chromium (e.g. Safari). */
export function familyFromBundleId(id: string): BrowserFamily | undefined {
  const b = id.trim().toLowerCase();
  if (b === "com.brave.browser" || b.startsWith("com.brave.browser.")) return "brave";
  if (b === "com.microsoft.edgemac" || b.startsWith("com.microsoft.edgemac.")) return "edge";
  if (b === "com.google.chrome" || b.startsWith("com.google.chrome.")) return "chrome";
  if (b === "org.chromium.chromium") return "chromium";
  if (b === "org.mozilla.firefox" || b.startsWith("org.mozilla.firefox") || b === "org.mozilla.nightly") return "firefox";
  return undefined;
}

/** Map a Windows UserChoice ProgId to a Chromium family, or undefined for non-Chromium (e.g. FirefoxURL). */
export function familyFromProgId(id: string): BrowserFamily | undefined {
  const p = id.trim().toLowerCase();
  if (p.startsWith("brave")) return "brave";
  if (p.startsWith("msedge")) return "edge";
  if (p.startsWith("chromehtml")) return "chrome";
  if (p.startsWith("chromium")) return "chromium";
  if (p.startsWith("firefox")) return "firefox";
  return undefined;
}

/** Known executable basenames per family; used to validate binaries referenced by .desktop Exec lines. */
const FAMILY_BINARIES: Record<BrowserFamily, RegExp> = {
  brave: /^(brave(-browser)?(-stable|-beta|-nightly|-dev)?|brave browser)(\.exe)?$/i,
  chrome: /^(google-chrome(-stable|-beta|-unstable|-dev)?|google chrome|chrome(\.exe)?)$/i,
  chromium: /^(chromium(-browser)?|chromium)(\.exe)?$/i,
  edge: /^(microsoft-edge(-stable|-beta|-dev)?|microsoft edge|msedge)(\.exe)?$/i,
  firefox: /^(firefox(-esr|-bin|-beta|-nightly|-developer-edition|-devedition)?|firefox-esr)(\.exe)?$/i,
};

export function isFirefoxBinary(binPath: string): boolean {
  return familyOfBinary(binPath) === "firefox";
}

export function familyOfBinary(binPath: string): BrowserFamily | undefined {
  // Windows Chromium installs ship "chrome.exe" inside a Chromium directory.
  if (/[\\/]chromium[\\/]/i.test(binPath)) return "chromium";
  const base = binPath.split(/[\\/]/).pop() ?? "";
  for (const fam of Object.keys(FAMILY_BINARIES) as BrowserFamily[]) {
    if (FAMILY_BINARIES[fam].test(base)) return fam;
  }
  return undefined;
}

function runQuiet(cmd: string, args: string[], timeoutMs = 2000): string | undefined {
  try {
    return execFileSync(cmd, args, { encoding: "utf8", timeout: timeoutMs, stdio: ["ignore", "pipe", "ignore"] });
  } catch {
    return undefined;
  }
}

function desktopSearchDirs(env: NodeJS.ProcessEnv): string[] {
  const home = os.homedir();
  const dataHome = env.XDG_DATA_HOME && path.isAbsolute(env.XDG_DATA_HOME) ? env.XDG_DATA_HOME : path.join(home, ".local", "share");
  const dataDirs = (env.XDG_DATA_DIRS || "/usr/local/share:/usr/share").split(":").filter((d) => path.isAbsolute(d));
  return [dataHome, path.join(home, ".local", "share", "flatpak", "exports", "share"), ...dataDirs, "/var/lib/flatpak/exports/share", "/var/lib/snapd/desktop"];
}

/** Find a .desktop file by id in the standard application directories. */
export function findDesktopFile(id: string, env: NodeJS.ProcessEnv = process.env): string | undefined {
  if (!/^[A-Za-z0-9._-]+\.desktop$/.test(id)) return undefined;
  for (const dir of desktopSearchDirs(env)) {
    const p = path.join(dir, "applications", id);
    try { if (fs.statSync(p).isFile()) return p; } catch { /* next */ }
  }
  return undefined;
}

/** Extract the executable from a .desktop file's [Desktop Entry] Exec= line (handles quotes and env wrappers). */
export function execFromDesktopFile(contents: string): string | undefined {
  let inEntry = false;
  for (const raw of contents.split(/\r?\n/)) {
    const line = raw.trim();
    if (line.startsWith("[")) { inEntry = line === "[Desktop Entry]"; continue; }
    if (!inEntry || !line.startsWith("Exec=")) continue;
    const value = line.slice(5).trim();
    const tokens = value.match(/"(?:[^"\\\\]|\\\\.)*"|\S+/g) ?? [];
    for (let t of tokens) {
      t = t.replace(/^"|"$/g, "");
      if (t === "env" || /^[A-Za-z_][A-Za-z0-9_]*=/.test(t)) continue;
      return t;
    }
  }
  return undefined;
}

/** Detect the OS default browser identifier: Linux desktop id, macOS bundle id, or Windows ProgId. */
export function detectSystemDefaultBrowserId(env: NodeJS.ProcessEnv = process.env, platform: NodeJS.Platform = process.platform): string | undefined {
  if (platform === "darwin") {
    const out = runQuiet("defaults", ["read", "com.apple.LaunchServices/com.apple.launchservices.secure", "LSHandlers"]);
    if (!out) return undefined;
    // Parse plist-ish blocks; prefer the handler for the https scheme.
    const blocks = out.split(/\},?\s*\{/);
    const pick = (scheme: string) => {
      for (const b of blocks) {
        if (new RegExp(`LSHandlerURLScheme\\s*=\\s*"?${scheme}"?\\s*;`).test(b)) {
          const m = b.match(/LSHandlerRole(?:All|Viewer)\s*=\s*"?([A-Za-z0-9._-]+)"?\s*;/);
          if (m) return m[1];
        }
      }
      return undefined;
    };
    return pick("https") ?? pick("http");
  }
  if (platform === "win32") {
    const out = runQuiet("reg", ["query", "HKCU\\Software\\Microsoft\\Windows\\Shell\\Associations\\UrlAssociations\\https\\UserChoice", "/v", "ProgId"]);
    const m = out?.match(/ProgId\s+REG_SZ\s+(\S+)/i);
    return m?.[1];
  }
  const out = runQuiet("xdg-settings", ["get", "default-web-browser"]);
  const id = out?.trim().split(/\r?\n/)[0]?.trim();
  return id || undefined;
}

function familyCandidates(family: BrowserFamily, env: NodeJS.ProcessEnv, platform: NodeJS.Platform): string[] {
  return candidateBinaries(env, platform).filter((c) => familyOfBinary(c) === family);
}

export interface ResolveOptions {
  env?: NodeJS.ProcessEnv;
  platform?: NodeJS.Platform;
  /** Injectable detector returning the OS default browser identifier (tests). */
  detectDefault?: () => string | undefined;
  /** Injectable executable check (tests). */
  isExecutable?: (p: string) => boolean;
  /** Injectable desktop-file lookup for Linux (tests). */
  findDesktop?: (id: string) => string | undefined;
  readFile?: (p: string) => string;
}

export interface BrowserBinaryResolved extends BrowserBinary {
  source: "explicit" | "system-default" | "fallback";
}

/** Binary for the OS system-default browser, if it is an installed Chromium-family browser. A Firefox default is ignored so Chromium is preferred. */
export function systemDefaultChromiumBinary(opts: ResolveOptions = {}): string | undefined {
  const env = opts.env ?? process.env;
  const platform = opts.platform ?? process.platform;
  const raw_exec = opts.isExecutable ?? isExecutable;
  const exec = (p: string) => (platform === "linux" || is_safe_browser_path(p, platform)) && raw_exec(p);
  let id: string | undefined;
  try { id = (opts.detectDefault ?? (() => detectSystemDefaultBrowserId(env, platform)))(); } catch { id = undefined; }
  if (!id) return undefined;

  let family: BrowserFamily | undefined;
  if (platform === "darwin") family = familyFromBundleId(id);
  else if (platform === "win32") family = familyFromProgId(id);
  else family = familyFromDesktopId(id);

  // Linux: unknown desktop id -> inspect the .desktop Exec line, accepting only known Chromium binaries.
  if (!family && platform !== "darwin" && platform !== "win32") {
    const file = (opts.findDesktop ?? ((d: string) => findDesktopFile(d, env)))(id);
    if (file) {
      try {
        const exe = execFromDesktopFile((opts.readFile ?? ((p: string) => fs.readFileSync(p, "utf8")))(file));
        if (exe) {
          const fam = familyOfBinary(exe);
          if (fam) {
            if (exe.includes("/") && exec(exe)) return exe;
            family = fam;
          }
        }
      } catch { /* ignore */ }
    }
  }
  if (!family) return undefined;
  // A Firefox OS default is not a Chromium default. On a fresh install with no explicit
  // browser, prefer the first installed Chromium browser and only fall back to Firefox
  // when no Chromium-family browser is installed (or the user named Firefox explicitly).
  if (family === "firefox") return undefined;
  return familyCandidates(family, env, platform).find((c) => exec(c));
}

/**
 * Resolve the browser binary:
 *   1. explicit --browser / BROWSER_COMPANION_BIN
 *   2. OS system-default browser, if it is an installed Chromium-family browser
 *   3. fallback order: Brave -> Google Chrome -> Chromium -> Microsoft Edge
 */
export function resolveBrowserBinary(explicit?: string, opts: ResolveOptions = {}): BrowserBinaryResolved {
  const env = opts.env ?? process.env;
  const platform = opts.platform ?? process.platform;
  const raw_exec = opts.isExecutable ?? isExecutable;
  const exec = (p: string) => (platform === "linux" || is_safe_browser_path(p, platform)) && raw_exec(p);
  const find = (name: string) => which(name, env, platform);
  if (explicit) {
    const p = explicit.includes("/") || explicit.includes("\\") ? path_for_platform(platform).resolve(explicit) : find(explicit) ?? explicit;
    if (!exec(p)) throw new Error(`Browser binary not found or not executable: ${explicit}`);
    return { path: p, name: path.basename(p), source: "explicit" };
  }
  const def = systemDefaultChromiumBinary({ ...opts, env, platform });
  if (def) return { path: def, name: path.basename(def), source: "system-default" };
  const seen = new Set<string>();
  for (const c of candidateBinaries(env, platform)) {
    if (seen.has(c)) continue;
    seen.add(c);
    if (exec(c)) return { path: c, name: path.basename(c), source: "fallback" };
  }
  throw new Error("No supported browser found (looked for Brave, Google Chrome, Chromium, Microsoft Edge, Firefox). Set --browser <path> or BROWSER_COMPANION_BIN.");
}
/** Resolve the browser binary: explicit path > OS system default (Chromium-family) > Brave, Chrome, Chromium, Edge. */
export function findBrowserBinary(explicit?: string, env: NodeJS.ProcessEnv = process.env, platform: NodeJS.Platform = process.platform): BrowserBinary {
  const { path: p, name } = resolveBrowserBinary(explicit, { env, platform });
  return { path: p, name };
}

/** Authorize an explicit MCP browser name or path without executing anything. */
export function authorize_browser_path(
  requested: string,
  configured: string | undefined,
  allowed: BrowserKey[],
  detected: InstalledBrowserInfo[] = [],
  on_authorized?: (identity: BrowserLaunchIdentity) => void,
): string {
  const refuse = (reason: string): never => {
    throw new Error(
      reason + ". Allowed browsers: " + (allowed.join(", ") || "none") +
      (configured && allowed.includes(browserKeyFromBinary(configured)) ? "; configured browser: " + JSON.stringify(configured) : "") +
      ". Use an allowed browser key or the path of an installed allowed browser. For a browser installed elsewhere, the operator must start Browser Companion with that binary passed to --browser <path> or BROWSER_COMPANION_BIN, and the browser family must be allowed.",
    );
  };
  const canonical = (p: string): string | undefined => {
    try {
      return fs.realpathSync.native(findBrowserBinary(p).path);
    } catch {
      return undefined;
    }
  };

  const label = JSON.stringify(String(requested).slice(0, 200));
  if (typeof requested !== "string" || !requested.trim() || requested.includes(String.fromCharCode(0))) {
    return refuse("Browser " + label + " is not permitted");
  }
  const target = canonical(requested);
  if (!target) return refuse("Browser " + label + " is not permitted");
  let initial_identity: fs.BigIntStats;
  try {
    initial_identity = fs.statSync(target, { bigint: true });
  } catch {
    return refuse("Browser " + label + " is not permitted");
  }

  let trusted_path: string | undefined;
  let key: BrowserKey | undefined;
  if (configured && canonical(configured) === target) {
    trusted_path = findBrowserBinary(configured).path;
    // Classify by the full canonical path so directory rules (for example <dir>/chromium/chrome) still apply;
    // the configured symlink's own name never decides the family.
    key = browserKeyFromBinary(target);
  } else {
    const candidates: InstalledBrowserInfo[] = [
      ...detected,
      ...candidateBinaries().map((p): InstalledBrowserInfo => ({ browser: browserKeyFromBinary(p), installed: true, executablePath: p })),
    ];
    for (const candidate of candidates) {
      if (!candidate.installed || !candidate.executablePath || candidate.browser === "custom") continue;
      if (canonical(candidate.executablePath) !== target) continue;
      trusted_path = findBrowserBinary(candidate.executablePath).path;
      key = candidate.browser;
      break;
    }
  }
  if (!trusted_path || !key) return refuse("Browser " + label + " is not permitted");
  if (!allowed.includes(key)) {
    return refuse('Browser "' + key + '" is not allowed');
  }
  const source_paths: string[] = [];
  for (const supplied of [requested, trusted_path, configured]) {
    if (!supplied) continue;
    try { source_paths.push(findBrowserBinary(supplied).path); } catch { /* unresolved names are not a path chain */ }
  }
  for (const source of source_paths) check_browser_symlink_chain(source);
  const identity = capture_browser_launch_identity(target, source_paths.length > 0 ? source_paths : [target]);
  if (identity.path !== target || identity.dev !== String(initial_identity.dev) || identity.ino !== String(initial_identity.ino)) {
    return refuse("Browser " + label + " changed during authorization and is not permitted");
  }
  check_browser_before_spawn(identity, browser_spawn_path(identity));
  on_authorized?.(identity);
  return target;
}

export function browserKeyFromBinary(binPath: string): BrowserKey {
  return familyOfBinary(binPath) ?? "custom";
}

export interface InstalledBrowserInfo {
  browser: BrowserKey;
  installed: boolean;
  executablePath: string | null;
}

/**
 * Detect installed Chromium-family browsers (brave, chrome, chromium, edge) plus an optional
 * custom --browser binary if it does not match a standard family.
 */
export function detectInstalledBrowsers(explicit?: string, opts: ResolveOptions = {}): InstalledBrowserInfo[] {
  const env = opts.env ?? process.env;
  const platform = opts.platform ?? process.platform;
  const raw_exec = opts.isExecutable ?? isExecutable;
  const exec = (p: string) => (platform === "linux" || is_safe_browser_path(p, platform)) && raw_exec(p);
  const find = (name: string) => which(name, env, platform);

  let explicitPath: string | undefined;
  let explicitFamily: BrowserFamily | undefined;
  if (explicit) {
    const candidate = explicit.includes("/") || explicit.includes("\\") ? path_for_platform(platform).resolve(explicit) : find(explicit) ?? explicit;
    if (exec(candidate)) {
      explicitPath = candidate;
      explicitFamily = familyOfBinary(candidate);
    }
  }

  const out: InstalledBrowserInfo[] = [];
  for (const fam of BROWSER_FAMILIES) {
    if (explicitPath && explicitFamily === fam) {
      out.push({ browser: fam, installed: true, executablePath: explicitPath });
      continue;
    }
    const found = familyCandidates(fam, env, platform).find((c) => exec(c));
    out.push({ browser: fam, installed: Boolean(found), executablePath: found ?? null });
  }

  if (explicitPath && !explicitFamily) {
    out.push({ browser: "custom", installed: true, executablePath: explicitPath });
  }

  return out;
}

/** Resolve the executable binary for a specific canonical browser key, or undefined if not installed. */
export function findBrowserBinaryForKey(key: BrowserKey, explicit?: string, opts: ResolveOptions = {}): BrowserBinary | undefined {
  const entry = detectInstalledBrowsers(explicit, opts).find((b) => b.browser === key);
  if (!entry?.installed || !entry.executablePath) return undefined;
  return { path: entry.executablePath, name: path.basename(entry.executablePath) };
}

/** Resolve the canonical browser key for the primary startup browser, or undefined if none installed. */
export function resolvePrimaryBrowserKey(explicit?: string, opts: ResolveOptions = {}): BrowserKey | undefined {
  try {
    const resolved = resolveBrowserBinary(explicit, opts);
    return browserKeyFromBinary(resolved.path);
  } catch {
    return undefined;
  }
}

export interface VersionInfo {
  Browser: string;
  webSocketDebuggerUrl: string;
  [k: string]: unknown;
}

/** Query the CDP HTTP endpoint on loopback. Returns undefined if nothing is listening. */
export async function probeCdp(port: number, timeoutMs = 1500): Promise<VersionInfo | undefined> {
  try {
    const res = await fetch(`http://${LOOPBACK}:${port}/json/version`, { signal: AbortSignal.timeout(timeoutMs) });
    if (!res.ok) return undefined;
    const j = (await res.json()) as VersionInfo;
    return typeof j.webSocketDebuggerUrl === "string" ? j : undefined;
  } catch {
    return undefined;
  }
}

export interface TargetInfo {
  id: string;
  type: string;
  title: string;
  url: string;
}

export async function listTargetsHttp(port: number): Promise<TargetInfo[]> {
  const res = await fetch(`http://${LOOPBACK}:${port}/json/list`, { signal: AbortSignal.timeout(3000) });
  if (!res.ok) throw new Error(`CDP /json/list returned HTTP ${res.status}`);
  return (await res.json()) as TargetInfo[];
}
