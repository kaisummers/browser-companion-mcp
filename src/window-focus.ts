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
  platform?: NodeJS.Platform;
  env?: NodeJS.ProcessEnv;
  exec?: ExecFileFn;
}

export interface OsRaiseResult {
  attempted: boolean;
  raised: boolean;
  method: string;
  detail?: string;
}

const MAC_APP_NAMES: Partial<Record<BrowserKey, string>> = {
  brave: "Brave Browser",
  chrome: "Google Chrome",
  chromium: "Chromium",
  edge: "Microsoft Edge",
  firefox: "Firefox",
};

const WIN_PROCESS_NAMES: Partial<Record<BrowserKey, string[]>> = {
  brave: ["brave"],
  chrome: ["chrome"],
  chromium: ["chrome", "chromium"],
  edge: ["msedge"],
  firefox: ["firefox"],
};

function defaultExecFile(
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
  const titleNeedle = (opts.title ?? "").trim().toLowerCase();

  // Try wmctrl first (matches X11 and XWayland windows by PID or title)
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

  // Fallback to xdotool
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
 * Best-effort OS-level window raise across macOS, Windows, and Linux X11/XWayland.
 * Never throws; on native Linux Wayland where X11 tools cannot see Wayland surfaces,
 * returns { attempted: false, raised: false, method: "protocol" } cleanly.
 */
export async function raiseBrowserWindowOs(opts: OsRaiseOptions): Promise<OsRaiseResult> {
  const platform = opts.platform ?? process.platform;
  const exec = opts.exec ?? defaultExecFile;
  if (platform === "darwin") return raiseMacOs(opts, exec);
  if (platform === "win32") return raiseWindows(opts, exec);
  if (platform === "linux") return raiseLinuxX11(opts, exec);
  return { attempted: false, raised: false, method: "protocol" };
}
