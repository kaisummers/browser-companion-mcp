import { execFile } from "node:child_process";
import type { BrowserKey } from "./config.js";

export type ExecFileFn = (
  file: string,
  args: string[],
  options?: { timeout?: number },
) => Promise<{ stdout: string; stderr: string }>;

export interface OsRaiseOptions {
  pid?: number;
  browserKey?: BrowserKey;
  title?: string;
  privacyLocked?: boolean;
  skipNotify?: boolean;
  platform?: NodeJS.Platform;
  env?: NodeJS.ProcessEnv;
  exec?: ExecFileFn;
}

export interface OsRaiseResult {
  attempted: boolean;
  raised: boolean;
  method: string;
  notified?: boolean;
  detail?: string;
}

const MAC_APP_NAMES: Partial<Record<BrowserKey, string>> = {
  brave: "Brave Browser",
  chrome: "Google Chrome",
  chromium: "Chromium",
  edge: "Microsoft Edge",
  firefox: "Firefox",
};

const DISPLAY_NAMES: Partial<Record<BrowserKey, string>> = {
  brave: "Brave",
  chrome: "Chrome",
  chromium: "Chromium",
  edge: "Edge",
  firefox: "Firefox",
  custom: "Browser",
};

const WIN_PROCESS_NAMES: Partial<Record<BrowserKey, string[]>> = {
  brave: ["brave"],
  chrome: ["chrome"],
  chromium: ["chrome", "chromium"],
  edge: ["msedge"],
  firefox: ["firefox"],
};

export function defaultExecFile(
  file: string,
  args: string[],
  options?: { timeout?: number },
): Promise<{ stdout: string; stderr: string }> {
  return new Promise((resolve, reject) => {
    execFile(
      file,
      args,
      { timeout: options?.timeout ?? 3000, windowsHide: true },
      (err, stdout, stderr) => {
        if (err) {
          reject(err);
          return;
        }
        resolve({ stdout: String(stdout ?? ""), stderr: String(stderr ?? "") });
      },
    );
  });
}

/** True when running on Linux under a Wayland compositor session. */
export function isLinuxWayland(
  platform: NodeJS.Platform = process.platform,
  env: NodeJS.ProcessEnv = process.env,
): boolean {
  if (platform !== "linux") return false;
  const sessionType = (env.XDG_SESSION_TYPE ?? "").trim().toLowerCase();
  return sessionType === "wayland" || Boolean((env.WAYLAND_DISPLAY ?? "").trim());
}

/** Format an arbitrary string as a safe GVariant single-quoted literal for gdbus argv (no shell). */
function gvariantString(s: string): string {
  const clean = s.replace(/[\r\n\0]+/g, " ").slice(0, 200);
  return "'" + clean.replace(/\\/g, "\\\\").replace(/'/g, "\\'") + "'";
}

async function notifyWaylandAttention(opts: OsRaiseOptions, exec: ExecFileFn): Promise<boolean> {
  const browserLabel = (opts.browserKey && DISPLAY_NAMES[opts.browserKey]) || "Browser";
  const summary = `Priority task ready in ${browserLabel}`;
  const body = opts.privacyLocked
    ? "Protected browser tab"
    : (opts.title ?? "").trim() || `${browserLabel} companion tab is ready`;
  try {
    await exec(
      GDBUS_BIN,
      [
        "call",
        "--session",
        "--dest",
        "org.freedesktop.Notifications",
        "--object-path",
        "/org/freedesktop/Notifications",
        "--method",
        "org.freedesktop.Notifications.Notify",
        "Browser Companion",
        "0",
        "web-browser",
        summary,
        body,
        "[]",
        "{'urgency': <byte 2>}",
        "6000",
      ],
      { timeout: 2000 },
    );
    return true;
  } catch {
    return false;
  }
}

const GDBUS_BIN = "/usr/bin/gdbus";
const WAYLAND_ACTIVATE_ATTEMPTS = 4;
const WAYLAND_ACTIVATE_RETRY_MS = 150;

const delay_ms = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

type ActivateOutcome = "raised" | "not_matched" | "helper_unavailable";

async function call_activate_window(exec: ExecFileFn, pid: number, hint: string): Promise<ActivateOutcome> {
  try {
    const { stdout } = await exec(
      GDBUS_BIN,
      [
        "call",
        "--session",
        "--dest",
        "org.gnome.Shell",
        "--object-path",
        "/org/gnome/Shell/Extensions/BrowserCompanionFocus",
        "--method",
        "org.gnome.Shell.Extensions.BrowserCompanionFocus.ActivateWindow",
        String(pid),
        gvariantString(hint),
      ],
      { timeout: 2000 },
    );
    return /^\(\s*true\b/i.test(stdout.trim()) ? "raised" : "not_matched";
  } catch {
    // GNOME helper extension not installed or not loaded in this session
    return "helper_unavailable";
  }
}

async function raiseLinuxWayland(opts: OsRaiseOptions, exec: ExecFileFn): Promise<OsRaiseResult> {
  const pid = typeof opts.pid === "number" && opts.pid > 0 ? Math.floor(opts.pid) : 0;
  const titleHint = opts.privacyLocked ? "" : (opts.title ?? "").trim();
  // AG-INC-047: the browser name is not private, so it is safe to send for privacy-locked tabs and lets
  // GNOME helper v5+ match the browser by WM_CLASS when the PID is unknown or matches no window.
  const browser_hint = (opts.browserKey && DISPLAY_NAMES[opts.browserKey]) || "";

  // Option A: Scoped GNOME Shell Focus Helper D-Bus extension (no Shell.Eval)
  let helper_available = true;
  for (let attempt = 0; attempt < WAYLAND_ACTIVATE_ATTEMPTS && helper_available; attempt++) {
    if (attempt > 0) await delay_ms(WAYLAND_ACTIVATE_RETRY_MS);
    // With no PID the helper can only match by browser WM_CLASS, so the hint must name the browser.
    const primary_hint = pid === 0 && browser_hint ? (titleHint ? browser_hint + " " + titleHint : browser_hint) : titleHint || browser_hint;
    const first = await call_activate_window(exec, pid, primary_hint);
    if (first === "raised") return { attempted: true, raised: true, method: "gnome-shell-dbus" };
    if (first === "helper_unavailable") {
      helper_available = false;
      break;
    }
    if (browser_hint && (pid !== 0 || primary_hint !== browser_hint)) {
      const fallback = await call_activate_window(exec, 0, browser_hint);
      if (fallback === "raised") return { attempted: true, raised: true, method: "gnome-shell-dbus" };
      if (fallback === "helper_unavailable") {
        helper_available = false;
        break;
      }
    }
  }

  // Option B: Immediate native desktop notification fallback (works with zero logoff)
  if (!opts.skipNotify) {
    const notified = await notifyWaylandAttention(opts, exec);
    return { attempted: true, raised: false, method: "protocol", notified };
  }
  return { attempted: true, raised: false, method: "protocol" };
}

async function raiseMacOs(opts: OsRaiseOptions, exec: ExecFileFn): Promise<OsRaiseResult> {
  if (typeof opts.pid === "number" && opts.pid > 0) {
    try {
      await exec("osascript", [
        "-e",
        `tell application "System Events" to set frontmost of first process whose unix id is ${Math.floor(opts.pid)} to true`,
      ]);
      return { attempted: true, raised: true, method: "osascript-pid" };
    } catch {
      // fall back to app name
    }
  }
  const appName = opts.browserKey ? MAC_APP_NAMES[opts.browserKey] : undefined;
  if (appName) {
    try {
      await exec("osascript", ["-e", `tell application "${appName}" to activate`]);
      return { attempted: true, raised: true, method: "osascript-app" };
    } catch (err) {
      return { attempted: true, raised: false, method: "osascript", detail: (err as Error).message };
    }
  }
  return { attempted: false, raised: false, method: "protocol" };
}

async function raiseWindows(opts: OsRaiseOptions, exec: ExecFileFn): Promise<OsRaiseResult> {
  const pid = typeof opts.pid === "number" && opts.pid > 0 ? Math.floor(opts.pid) : 0;
  const names = (opts.browserKey ? WIN_PROCESS_NAMES[opts.browserKey] : undefined) ?? [];
  if (!pid && names.length === 0) {
    return { attempted: false, raised: false, method: "protocol" };
  }
  const namesLiteral = names.map((n) => `'${n.replace(/'/g, "''")}'`).join(",");
  const psScript = [
    "$sig = '",
    "[DllImport(\"user32.dll\")] public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);",
    "[DllImport(\"user32.dll\")] public static extern bool SetForegroundWindow(IntPtr hWnd);",
    "[DllImport(\"user32.dll\")] public static extern bool BringWindowToTop(IntPtr hWnd);",
    "[DllImport(\"user32.dll\")] public static extern IntPtr GetForegroundWindow();",
    "[DllImport(\"user32.dll\")] public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);",
    "[DllImport(\"user32.dll\")] public static extern bool AttachThreadInput(uint idAttach, uint idAttachTo, bool fAttach);",
    "[DllImport(\"kernel32.dll\")] public static extern uint GetCurrentThreadId();",
    "';",
    "Add-Type -MemberDefinition $sig -Name WinFocus -Namespace BCM -ErrorAction SilentlyContinue | Out-Null;",
    "$h = [IntPtr]::Zero;",
    pid > 0 ? `$p = Get-Process -Id ${pid} -ErrorAction SilentlyContinue; if ($p -and $p.MainWindowHandle -ne 0) { $h = $p.MainWindowHandle }` : "",
    names.length > 0 ? `if ($h -eq [IntPtr]::Zero) { $p2 = Get-Process -Name @(${namesLiteral}) -ErrorAction SilentlyContinue | Where-Object { $_.MainWindowHandle -ne 0 } | Select-Object -First 1; if ($p2) { $h = $p2.MainWindowHandle } }` : "",
    "if ($h -eq [IntPtr]::Zero) { exit 2 }",
    "$fg = [BCM.WinFocus]::GetForegroundWindow();",
    "$tmp = [uint32]0; $fgTid = [BCM.WinFocus]::GetWindowThreadProcessId($fg, [ref]$tmp); $curTid = [BCM.WinFocus]::GetCurrentThreadId();",
    "if ($fgTid -ne 0 -and $fgTid -ne $curTid) { [BCM.WinFocus]::AttachThreadInput($curTid, $fgTid, $true) | Out-Null }",
    "[BCM.WinFocus]::ShowWindow($h, 9) | Out-Null;",
    "[BCM.WinFocus]::BringWindowToTop($h) | Out-Null;",
    "$ok = [BCM.WinFocus]::SetForegroundWindow($h);",
    "if ($fgTid -ne 0 -and $fgTid -ne $curTid) { [BCM.WinFocus]::AttachThreadInput($curTid, $fgTid, $false) | Out-Null }",
    "if ($ok) { exit 0 } else { exit 1 }",
  ].filter(Boolean).join(" ");

  try {
    await exec("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", psScript], { timeout: 5000 });
    return { attempted: true, raised: true, method: "powershell-setforegroundwindow" };
  } catch (err) {
    return { attempted: true, raised: false, method: "powershell-setforegroundwindow", detail: (err as Error).message };
  }
}

async function raiseLinuxX11(opts: OsRaiseOptions, exec: ExecFileFn): Promise<OsRaiseResult> {
  const pid = typeof opts.pid === "number" && opts.pid > 0 ? Math.floor(opts.pid) : 0;
  const titleNeedle = opts.privacyLocked ? "" : (opts.title ?? "").trim().toLowerCase();

  try {
    const { stdout } = await exec("wmctrl", ["-lp"]);
    const lines = stdout.split(/\r?\n/).filter(Boolean);
    let winId: string | undefined;
    if (pid > 0) {
      for (const line of lines) {
        const parts = line.trim().split(/\s+/);
        if (parts.length >= 3 && Number(parts[2]) === pid) {
          winId = parts[0];
          break;
        }
      }
    }
    if (!winId && titleNeedle) {
      for (const line of lines) {
        if (line.toLowerCase().includes(titleNeedle)) {
          winId = line.trim().split(/\s+/)[0];
          break;
        }
      }
    }
    if (winId) {
      await exec("wmctrl", ["-i", "-a", winId]);
      return { attempted: true, raised: true, method: "wmctrl" };
    }
  } catch {
    // wmctrl not installed or no X11 windows
  }

  if (pid > 0) {
    try {
      const { stdout } = await exec("xdotool", ["search", "--onlyvisible", "--pid", String(pid)]);
      const ids = stdout.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
      const wid = ids[ids.length - 1];
      if (wid) {
        await exec("xdotool", ["windowactivate", wid]);
        return { attempted: true, raised: true, method: "xdotool" };
      }
    } catch {
      // xdotool not installed or no matching X11 window
    }
  }

  return { attempted: false, raised: false, method: "protocol" };
}

/**
 * Best-effort OS-level window raise across macOS, Windows, Linux X11/XWayland,
 * and Linux GNOME Wayland (Option A: scoped GNOME Shell D-Bus helper; Option B: desktop notification fallback).
 * Never throws.
 */
export async function raiseBrowserWindowOs(opts: OsRaiseOptions): Promise<OsRaiseResult> {
  const platform = opts.platform ?? process.platform;
  const env = opts.env ?? process.env;
  const exec = opts.exec ?? defaultExecFile;
  if (platform === "darwin") return raiseMacOs(opts, exec);
  if (platform === "win32") return raiseWindows(opts, exec);
  if (platform === "linux") {
    if (isLinuxWayland(platform, env)) return raiseLinuxWayland(opts, exec);
    return raiseLinuxX11(opts, exec);
  }
  return { attempted: false, raised: false, method: "protocol" };
}

/**
 * Ask the GNOME helper (v2+) to open this browser's next windows behind the user's work, without
 * minimising them. `ms` = 0 cancels. Returns false when the helper is missing or too old. Never throws.
 */
export async function keepNewWindowsBehindOs(
  pid: number | undefined,
  ms: number,
  opts: { platform?: NodeJS.Platform; env?: NodeJS.ProcessEnv; exec?: ExecFileFn } = {},
): Promise<boolean> {
  if (!pid || pid <= 1 || !isLinuxWayland(opts.platform ?? process.platform, opts.env ?? process.env)) return false;
  const exec = opts.exec ?? defaultExecFile;
  try {
    const { stdout } = await exec(GDBUS_BIN, [
      "call", "--session", "--dest", "org.gnome.Shell",
      "--object-path", "/org/gnome/Shell/Extensions/BrowserCompanionFocus",
      "--method", "org.gnome.Shell.Extensions.BrowserCompanionFocus.KeepBehind",
      String(Math.floor(pid)), String(Math.floor(ms)),
    ], { timeout: 2000 });
    return /^\(\s*true\b/i.test(stdout.trim());
  } catch {
    return false;
  }
}

export type StackDepth = "top" | "bottom" | number;

export interface OsStackOptions {
  pid?: number;
  title?: string;
  depth: StackDepth;
  privacy_locked?: boolean;
  platform?: NodeJS.Platform;
  env?: NodeJS.ProcessEnv;
  exec?: ExecFileFn;
}

export interface OsStackResult {
  supported: boolean;
  applied: boolean;
  method: string;
  stack_position: number | null;
  stack_total: number | null;
  pinned_bottom: boolean;
  matched_title?: string;
  reason?: string;
}

/**
 * Query the running GNOME Shell Focus Helper version via Ping().
 * Returns 0 when the helper is missing or not on Linux Wayland. Never throws.
 */
export async function get_gnome_helper_version_os(
  opts: { platform?: NodeJS.Platform; env?: NodeJS.ProcessEnv; exec?: ExecFileFn } = {},
): Promise<number> {
  if (!isLinuxWayland(opts.platform ?? process.platform, opts.env ?? process.env)) return 0;
  const exec = opts.exec ?? defaultExecFile;
  try {
    const { stdout } = await exec(
      GDBUS_BIN,
      [
        "call",
        "--session",
        "--dest",
        "org.gnome.Shell",
        "--object-path",
        "/org/gnome/Shell/Extensions/BrowserCompanionFocus",
        "--method",
        "org.gnome.Shell.Extensions.BrowserCompanionFocus.Ping",
      ],
      { timeout: 2000 },
    );
    return Number(/\d+/.exec(stdout)?.[0] ?? 0);
  } catch {
    return 0;
  }
}

/** Parse GVariant tuple output from SetWindowStack: (applied, position, total, matchedTitle). */
export function parse_set_window_stack_reply(
  stdout: string,
): { applied: boolean; position: number; total: number; matched_title: string } | null {
  const trimmed = stdout.trim();
  const match = /^\(\s*(true|false)\s*,\s*(?:int32\s+)?(-?\d+)\s*,\s*(?:int32\s+)?(-?\d+)\s*,\s*(?:'((?:\\'|[^'])*)'|"((?:\\"|[^"])*)")\s*\)$/i.exec(
    trimmed,
  );
  if (!match) return null;
  const applied = match[1].toLowerCase() === "true";
  const position = Number(match[2]);
  const total = Number(match[3]);
  const raw_title = match[4] ?? match[5] ?? "";
  const matched_title = raw_title.replace(/\\'/g, "'").replace(/\\"/g, '"').replace(/\\\\/g, "\\");
  return { applied, position, total, matched_title };
}

/**
 * Ask the GNOME Shell Focus Helper (v3+) to place a browser window at a specific stack depth.
 * Depth: "top" or 0 = front, "bottom" = last in stack (pinned to bottom), or a 0-based integer.
 * Never throws.
 */
export async function set_window_stack_os(opts: OsStackOptions): Promise<OsStackResult> {
  const platform = opts.platform ?? process.platform;
  const env = opts.env ?? process.env;
  const exec = opts.exec ?? defaultExecFile;

  const is_valid_depth =
    opts.depth === "top" ||
    opts.depth === "bottom" ||
    (typeof opts.depth === "number" && Number.isInteger(opts.depth) && opts.depth >= 0);
  if (!is_valid_depth) {
    return {
      supported: false,
      applied: false,
      method: "invalid",
      stack_position: null,
      stack_total: null,
      pinned_bottom: false,
      reason: "invalid_depth",
    };
  }

  if (!isLinuxWayland(platform, env)) {
    return {
      supported: false,
      applied: false,
      method: "unsupported",
      stack_position: null,
      stack_total: null,
      pinned_bottom: false,
      reason: "not_gnome_wayland",
    };
  }

  const pid = typeof opts.pid === "number" && opts.pid > 1 ? Math.floor(opts.pid) : 0;
  if (!pid) {
    return {
      supported: false,
      applied: false,
      method: "unsupported",
      stack_position: null,
      stack_total: null,
      pinned_bottom: false,
      reason: "missing_pid",
    };
  }

  const title_hint = opts.privacy_locked ? "" : (opts.title ?? "").trim();
  const depth_arg = typeof opts.depth === "number" ? String(opts.depth) : opts.depth;

  try {
    const { stdout } = await exec(
      GDBUS_BIN,
      [
        "call",
        "--session",
        "--dest",
        "org.gnome.Shell",
        "--object-path",
        "/org/gnome/Shell/Extensions/BrowserCompanionFocus",
        "--method",
        "org.gnome.Shell.Extensions.BrowserCompanionFocus.SetWindowStack",
        String(pid),
        gvariantString(title_hint),
        gvariantString(depth_arg),
      ],
      { timeout: 2000 },
    );
    const parsed = parse_set_window_stack_reply(stdout);
    if (!parsed) {
      return {
        supported: false,
        applied: false,
        method: "gnome-shell-dbus",
        stack_position: null,
        stack_total: null,
        pinned_bottom: false,
        reason: "unexpected_helper_reply",
      };
    }
    if (!parsed.applied) {
      return {
        supported: true,
        applied: false,
        method: "gnome-shell-dbus",
        stack_position: null,
        stack_total: parsed.total,
        pinned_bottom: false,
        reason: "window_not_found",
      };
    }
    return {
      supported: true,
      applied: true,
      method: "gnome-shell-dbus",
      stack_position: parsed.position,
      stack_total: parsed.total,
      pinned_bottom: opts.depth === "bottom",
      matched_title: parsed.matched_title,
    };
  } catch {
    return {
      supported: false,
      applied: false,
      method: "gnome-shell-dbus",
      stack_position: null,
      stack_total: null,
      pinned_bottom: false,
      reason: "os_helper_unavailable",
    };
  }
}
