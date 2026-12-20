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
      "gdbus",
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

async function raiseLinuxWayland(opts: OsRaiseOptions, exec: ExecFileFn): Promise<OsRaiseResult> {
  const pid = typeof opts.pid === "number" && opts.pid > 0 ? Math.floor(opts.pid) : 0;
  const titleHint = opts.privacyLocked ? "" : (opts.title ?? "").trim();

  // Option A: Scoped GNOME Shell Focus Helper D-Bus extension (no Shell.Eval)
  try {
    const { stdout } = await exec(
      "gdbus",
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
        gvariantString(titleHint),
      ],
      { timeout: 2000 },
    );
    if (/^\(\s*true\b/i.test(stdout.trim())) {
      return { attempted: true, raised: true, method: "gnome-shell-dbus" };
    }
  } catch {
    // GNOME helper extension not installed or not loaded in this session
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
    const { stdout } = await exec("gdbus", [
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
