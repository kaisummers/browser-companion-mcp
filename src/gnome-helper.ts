import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { defaultExecFile, get_gnome_helper_version_os, isLinuxWayland, type ExecFileFn } from "./window-focus.js";

export const GNOME_HELPER_UUID = "browser-companion-focus@ksdm";
export const GNOME_HELPER_OBJECT_PATH = "/org/gnome/Shell/Extensions/BrowserCompanionFocus";
export const GNOME_HELPER_INTERFACE = "org.gnome.Shell.Extensions.BrowserCompanionFocus";

export function bundledGnomeExtensionDir(): string {
  return path.resolve(
    path.dirname(fileURLToPath(import.meta.url)),
    "..",
    "..",
    "gnome-extension",
    GNOME_HELPER_UUID,
  );
}

export function targetGnomeExtensionDir(env: NodeJS.ProcessEnv = process.env): string {
  const dataHome =
    env.XDG_DATA_HOME && path.isAbsolute(env.XDG_DATA_HOME)
      ? env.XDG_DATA_HOME
      : path.join(env.HOME || os.homedir(), ".local", "share");
  return path.join(dataHome, "gnome-shell", "extensions", GNOME_HELPER_UUID);
}

function parseGsettingsStringList(raw: string): string[] {
  const out: string[] = [];
  const re = /'([^']+)'/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(raw)) !== null) {
    out.push(m[1]);
  }
  return out;
}

function formatGsettingsStringList(items: string[]): string {
  if (items.length === 0) return "[]";
  return "[" + items.map((s) => "'" + s.replace(/'/g, "\'") + "'").join(", ") + "]";
}

export interface GnomeHelperInstallResult {
  installed: boolean;
  targetDir: string;
  activeInCurrentSession: boolean;
  message: string;
}

export async function installGnomeHelper(opts: {
  env?: NodeJS.ProcessEnv;
  exec?: ExecFileFn;
  sourceDir?: string;
} = {}): Promise<GnomeHelperInstallResult> {
  const env = opts.env ?? process.env;
  const exec = opts.exec ?? defaultExecFile;
  const sourceDir = opts.sourceDir ?? bundledGnomeExtensionDir();
  const targetDir = targetGnomeExtensionDir(env);

  for (const file of ["metadata.json", "extension.js"]) {
    const src = path.join(sourceDir, file);
    if (!fs.existsSync(src)) {
      throw new Error(`Bundled GNOME helper file missing: ${src}`);
    }
  }

  fs.mkdirSync(targetDir, { recursive: true, mode: 0o755 });
  for (const file of ["metadata.json", "extension.js"]) {
    fs.copyFileSync(path.join(sourceDir, file), path.join(targetDir, file));
  }

  // Best-effort enable via gnome-extensions
  await exec("gnome-extensions", ["enable", GNOME_HELPER_UUID], { timeout: 3000 }).catch(() => undefined);

  // Best-effort add to gsettings org.gnome.shell enabled-extensions so GNOME loads it automatically on next login
  try {
    const { stdout } = await exec("gsettings", ["get", "org.gnome.shell", "enabled-extensions"], { timeout: 3000 });
    const list = parseGsettingsStringList(stdout);
    if (!list.includes(GNOME_HELPER_UUID)) {
      list.push(GNOME_HELPER_UUID);
      await exec(
        "gsettings",
        ["set", "org.gnome.shell", "enabled-extensions", formatGsettingsStringList(list)],
        { timeout: 3000 },
      );
    }
  } catch {
    // gsettings unavailable or not in a GNOME session
  }

  // Probe whether the helper is already active in the current GNOME Shell session
  // (an upgraded helper only takes over at the next login, so compare versions).
  const bundledVersion = Number(JSON.parse(fs.readFileSync(path.join(sourceDir, "metadata.json"), "utf8")).version) || 1;
  let runningVersion = 0;
  try {
    const { stdout } = await exec(
      "gdbus",
      [
        "call",
        "--session",
        "--dest",
        "org.gnome.Shell",
        "--object-path",
        GNOME_HELPER_OBJECT_PATH,
        "--method",
        `${GNOME_HELPER_INTERFACE}.Ping`,
      ],
      { timeout: 2000 },
    );
    runningVersion = Number(/\d+/.exec(stdout)?.[0] ?? 0);
  } catch {
    // not running in this session
  }
  const activeInCurrentSession = runningVersion >= bundledVersion;

  const lines = [
    `Installed GNOME Wayland Focus Helper (${GNOME_HELPER_UUID}) to:`,
    `  ${targetDir}`,
    "",
  ];
  if (activeInCurrentSession) {
    lines.push("Status: Active in your current GNOME Shell session — cross-browser priority window raising is live now.");
  } else if (runningVersion > 0) {
    lines.push(
      "Updated. The previous version keeps working until you next log out and back in, which switches to the new one.",
    );
  } else {
    lines.push(
      "Next step (one-time): Please log out of your desktop session and log back in to activate the helper.",
      "Why: GNOME Shell on Wayland only scans newly installed local extensions when a Wayland session starts.",
      "No reboot or computer restart is required.",
      "In the meantime, native desktop notifications work immediately with zero logoff.",
    );
  }

  return {
    installed: true,
    targetDir,
    activeInCurrentSession,
    message: lines.join("\n") + "\n",
  };
}

export interface GnomeHelperUninstallResult {
  uninstalled: boolean;
  targetDir: string;
  message: string;
}

export async function uninstallGnomeHelper(opts: {
  env?: NodeJS.ProcessEnv;
  exec?: ExecFileFn;
} = {}): Promise<GnomeHelperUninstallResult> {
  const env = opts.env ?? process.env;
  const exec = opts.exec ?? defaultExecFile;
  const targetDir = targetGnomeExtensionDir(env);

  await exec("gnome-extensions", ["disable", GNOME_HELPER_UUID], { timeout: 3000 }).catch(() => undefined);

  try {
    const { stdout } = await exec("gsettings", ["get", "org.gnome.shell", "enabled-extensions"], { timeout: 3000 });
    const list = parseGsettingsStringList(stdout);
    const filtered = list.filter((u) => u !== GNOME_HELPER_UUID);
    if (filtered.length !== list.length) {
      await exec(
        "gsettings",
        ["set", "org.gnome.shell", "enabled-extensions", formatGsettingsStringList(filtered)],
        { timeout: 3000 },
      );
    }
  } catch {
    // ignore if gsettings unavailable
  }

  fs.rmSync(targetDir, { recursive: true, force: true });

  return {
    uninstalled: true,
    targetDir,
    message: `Uninstalled GNOME Wayland Focus Helper (${GNOME_HELPER_UUID}) from ${targetDir}.\n`,
  };
}

export interface GnomeHelperVersionStatus {
  applicable: boolean;
  bundled_version: number;
  installed_version: number;
  up_to_date: boolean;
  upgrade_warning?: string;
}

/** AG-CR-201: Read the bundled GNOME Focus Helper version from gnome-extension/.../metadata.json (currently v7). */
export function bundled_gnome_helper_version(): number {
  try {
    const raw = fs.readFileSync(path.join(bundledGnomeExtensionDir(), "metadata.json"), "utf8");
    const parsed = JSON.parse(raw) as { version?: unknown };
    if (typeof parsed.version === "number" && Number.isInteger(parsed.version) && parsed.version > 0) {
      return parsed.version;
    }
  } catch { /* fallback below */ }
  return 6;
}

/**
 * AG-CR-201: Probe the running GNOME Shell Focus Helper via Ping() and compare against bundled metadata.json version.
 * Returns a clear upgrade warning with install-gnome-helper + Wayland logout/login note when outdated or missing.
 */
export async function check_gnome_helper_status(opts: {
  platform?: NodeJS.Platform;
  env?: NodeJS.ProcessEnv;
  get_version?: (o: { platform?: NodeJS.Platform; env?: NodeJS.ProcessEnv }) => Promise<number>;
} = {}): Promise<GnomeHelperVersionStatus> {
  const platform = opts.platform ?? process.platform;
  const env = opts.env ?? process.env;
  const bundled_version = bundled_gnome_helper_version();

  if (!isLinuxWayland(platform, env)) {
    return {
      applicable: false,
      bundled_version,
      installed_version: 0,
      up_to_date: true,
    };
  }

  const probe = opts.get_version ?? get_gnome_helper_version_os;
  const installed_version = await probe({ platform, env }).catch(() => 0);

  if (installed_version >= bundled_version) {
    return {
      applicable: true,
      bundled_version,
      installed_version,
      up_to_date: true,
    };
  }

  const upgrade_warning =
    installed_version > 0
      ? "GNOME Shell Focus Helper v" + installed_version + " is outdated (bundled: v" + bundled_version + "); background browser windows may steal focus. Upgrade with `browser-companion-mcp install-gnome-helper`, then log out and back in to GNOME Wayland."
      : "GNOME Shell Focus Helper v" + bundled_version + " is not active in this Wayland session. Install it with `browser-companion-mcp install-gnome-helper`, then log out and back in to GNOME Wayland.";

  return {
    applicable: true,
    bundled_version,
    installed_version,
    up_to_date: false,
    upgrade_warning,
  };
}
