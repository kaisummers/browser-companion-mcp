import fs from "node:fs";
import os from "node:os";
import path from "node:path";

/**
 * AG-CR-140: confine upload_file to one allowlisted directory.
 * Paths are canonicalised with realpath before any file is handed to the browser.
 * Traversal, symlink escapes, and non-regular files are refused.
 */

export interface UploadDirConfig {
  upload_dir: string;
  upload_dir_is_default: boolean;
}

export interface UploadDirOptions {
  env?: NodeJS.ProcessEnv;
  platform?: NodeJS.Platform;
  homedir?: string;
  /** Create the default directory when it is missing (default true). */
  create_default?: boolean;
}

const APP_DIR = "browser-companion-mcp";
const UPLOADS_DIR = "uploads";

function usable_data_home(value: string | undefined): boolean {
  if (!value) return false;
  if (value.includes("\0")) return false;
  if (value.startsWith("\\\\") || value.startsWith("//")) return false;
  return true;
}

export function resolve_default_upload_dir(
  env: NodeJS.ProcessEnv = process.env,
  platform: NodeJS.Platform = process.platform,
  homedir: string = os.homedir(),
): string {
  if (platform === "win32") {
    const local = usable_data_home(env.LOCALAPPDATA) && path.win32.isAbsolute(env.LOCALAPPDATA!)
      ? env.LOCALAPPDATA!
      : path.win32.join(homedir, "AppData", "Local");
    return path.win32.join(local, APP_DIR, UPLOADS_DIR);
  }
  if (platform === "darwin") {
    return path.posix.join(homedir, "Library", "Application Support", APP_DIR, UPLOADS_DIR);
  }
  const xdg = usable_data_home(env.XDG_DATA_HOME) && path.isAbsolute(env.XDG_DATA_HOME!)
    ? env.XDG_DATA_HOME!
    : path.join(homedir, ".local", "share");
  return path.join(xdg, APP_DIR, UPLOADS_DIR);
}

function is_inside_root(real_root: string, candidate: string): boolean {
  const rel = path.relative(real_root, candidate);
  return rel !== "" && rel !== ".." && !rel.startsWith(".." + path.sep) && !path.isAbsolute(rel);
}


function is_filesystem_root(resolved: string, platform: NodeJS.Platform): boolean {
  const parsed = platform === "win32" ? path.win32.parse(resolved) : path.parse(resolved);
  if (resolved === parsed.root) return true;
  if (platform === "win32" && /^[a-zA-Z]:[\\/]?$/.test(resolved)) return true;
  return false;
}

function refuse_dir(detail: string): never {
  throw new Error("Invalid upload directory: " + detail);
}

function ensure_default_upload_dir(dir: string): void {
  let lst: fs.Stats | undefined;
  try {
    lst = fs.lstatSync(dir);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
      refuse_dir("cannot inspect the default upload directory (" + dir + ")");
    }
  }
  if (!lst) {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    try {
      lst = fs.lstatSync(dir);
    } catch {
      refuse_dir("could not create the default upload directory (" + dir + ")");
    }
  }
  if (lst.isSymbolicLink()) {
    let real: string;
    try {
      real = fs.realpathSync(dir);
    } catch {
      refuse_dir("default upload directory is a broken symbolic link (" + dir + ")");
    }
    const parent = path.dirname(dir);
    let parent_real: string;
    try {
      parent_real = fs.realpathSync(parent);
    } catch {
      refuse_dir("default upload directory is a symbolic link that escapes elsewhere (" + dir + ")");
    }
    if (!is_inside_root(parent_real, real)) {
      refuse_dir("default upload directory is a symbolic link that escapes elsewhere (" + dir + ")");
    }
    if (!fs.statSync(real).isDirectory()) {
      refuse_dir("default upload directory is not a directory (" + dir + ")");
    }
    return;
  }
  if (!lst.isDirectory()) {
    refuse_dir("default upload directory is not a directory (" + dir + ")");
  }
}

/**
 * Validate --upload-dir / BCM_UPLOAD_DIR at startup.
 * Omitted: use and create the OS default (mode 0700), refusing a symlink that escapes its parent.
 * Explicit: reject empty, null bytes, UNC, and filesystem roots. If the path exists it must be a directory.
 * A missing explicit directory is accepted here and refused later when upload_file runs.
 */
export function validate_upload_dir_config(
  raw_dir: string | undefined,
  options: UploadDirOptions = {},
): UploadDirConfig {
  const env = options.env ?? process.env;
  const platform = options.platform ?? process.platform;
  const homedir = options.homedir ?? os.homedir();
  const create_default = options.create_default ?? true;

  if (raw_dir === undefined) {
    const upload_dir = resolve_default_upload_dir(env, platform, homedir);
    if (create_default) ensure_default_upload_dir(upload_dir);
    return { upload_dir, upload_dir_is_default: true };
  }

  if (typeof raw_dir !== "string" || raw_dir.trim() === "") {
    refuse_dir("path is empty");
  }
  if (raw_dir.includes("\0")) {
    refuse_dir("path contains a null byte");
  }
  const trimmed = raw_dir.trim();
  if (trimmed.startsWith("\\\\") || trimmed.startsWith("//")) {
    refuse_dir("UNC paths are not allowed");
  }
  const resolved = platform === "win32" ? path.win32.resolve(trimmed) : path.resolve(trimmed);
  if (is_filesystem_root(resolved, platform) || trimmed === "/" || /^[a-zA-Z]:[\\/]?$/.test(trimmed)) {
    refuse_dir("filesystem root is not allowed (" + resolved + ")");
  }

  let lst: fs.Stats | undefined;
  try {
    lst = fs.lstatSync(resolved);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
      refuse_dir("cannot inspect " + resolved);
    }
  }
  if (lst) {
    let st: fs.Stats;
    try {
      st = fs.statSync(resolved);
    } catch {
      refuse_dir("path is not a directory (" + resolved + ")");
    }
    if (!st.isDirectory()) {
      refuse_dir("path is not a directory (" + resolved + ")");
    }
    let real_dir: string;
    try {
      real_dir = fs.realpathSync(resolved);
    } catch {
      refuse_dir("path could not be resolved (" + resolved + ")");
    }
    if (is_filesystem_root(real_dir, platform) || real_dir.startsWith("\\\\") || real_dir.startsWith("//")) {
      refuse_dir("filesystem root is not allowed (" + real_dir + ")");
    }
  }
  return { upload_dir: resolved, upload_dir_is_default: false };
}

export function active_upload_dir_path(upload_dir: string): string {
  try {
    return fs.realpathSync(upload_dir);
  } catch {
    return path.resolve(upload_dir);
  }
}

function refuse_upload(reason: string, upload_dir: string): never {
  const active = active_upload_dir_path(upload_dir);
  throw new Error(
    "upload_file refused: " + reason + ". Place files inside the allowed upload directory (" + active + ") and retry.",
  );
}

function lexically_inside(root: string, candidate: string): boolean {
  return is_inside_root(path.resolve(root), candidate);
}

/**
 * Validate upload_file paths against one allowlisted directory.
 * Returns canonical real paths only. Relative paths resolve against the upload directory, never process.cwd().
 */
export function validate_upload_file_paths(file_paths: string | string[], upload_dir: string): string[] {
  const list = Array.isArray(file_paths) ? file_paths : [file_paths];
  if (list.length === 0) {
    refuse_upload("no file path was given", upload_dir);
  }

  let root_real: string;
  try {
    root_real = fs.realpathSync(upload_dir);
    if (!fs.statSync(root_real).isDirectory()) {
      refuse_upload("allowed upload directory is missing or not a directory", upload_dir);
    }
    if (is_filesystem_root(root_real, process.platform) || root_real.startsWith("\\\\") || root_real.startsWith("//")) {
      refuse_upload("allowed upload directory is the filesystem root", upload_dir);
    }
  } catch (err) {
    if (err instanceof Error && err.message.startsWith("upload_file refused:")) throw err;
    refuse_upload("allowed upload directory is missing or not a directory", upload_dir);
  }

  const configured_root = path.resolve(upload_dir);
  const canonical: string[] = [];

  for (const raw of list) {
    if (typeof raw !== "string" || raw.trim() === "" || raw.includes("\0")) {
      refuse_upload("path is invalid", upload_dir);
    }
    const candidate = path.isAbsolute(raw) ? path.resolve(raw) : path.resolve(root_real, raw);
    const inside_configured = lexically_inside(configured_root, candidate);
    const inside_real = lexically_inside(root_real, candidate);
    if (!inside_configured && !inside_real) {
      refuse_upload("path is outside the allowed upload directory", upload_dir);
    }

    let target_real: string;
    try {
      target_real = fs.realpathSync(candidate);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code === "ENOENT") {
        refuse_upload("file not found in allowed upload directory", upload_dir);
      }
      refuse_upload("path could not be resolved", upload_dir);
    }

    if (!is_inside_root(root_real, target_real)) {
      refuse_upload("path is outside the allowed upload directory", upload_dir);
    }

    let lst: fs.Stats;
    let st: fs.Stats;
    try {
      lst = fs.lstatSync(target_real);
      st = fs.statSync(target_real);
    } catch {
      refuse_upload("file not found in allowed upload directory", upload_dir);
    }
    if (!lst.isFile() || !st.isFile()) {
      refuse_upload("path is not a regular file", upload_dir);
    }
    canonical.push(target_real);
  }
  return canonical;
}

export function upload_file_tool_description(upload_dir: string): string {
  const active = active_upload_dir_path(upload_dir);
  return (
    "Set files on a file input in an owned tab. Only regular files inside the allowed upload directory (" +
    active +
    ") are accepted. Relative paths are resolved against that directory. Copy or place files there before calling upload_file."
  );
}
