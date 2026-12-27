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

const STAGING_MAX_AGE_MS = 15 * 60 * 1000;
const staged_dirs = new Set<string>();

export function upload_staging_root(): string {
  return path.join(os.tmpdir(), "browser-companion-mcp-upload-staging");
}

function current_uid(): number | undefined {
  return typeof process.getuid === "function" ? process.getuid() : undefined;
}

function assert_owner_only_dir(dir: string, label: string): void {
  let lst: fs.Stats;
  try {
    lst = fs.lstatSync(dir);
  } catch {
    throw new Error(label + " is missing");
  }
  if (lst.isSymbolicLink() || !lst.isDirectory()) {
    throw new Error(label + " is not a real directory");
  }
  const uid = current_uid();
  if (uid !== undefined && lst.uid !== uid) {
    throw new Error(label + " is not owned by the current user");
  }
  if ((lst.mode & 0o777) !== 0o700) {
    throw new Error(label + " is not owner-only (0700)");
  }
}

function ensure_staging_root(): string {
  const root = upload_staging_root();
  try {
    fs.lstatSync(root);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
    fs.mkdirSync(root, { recursive: true, mode: 0o700 });
    fs.chmodSync(root, 0o700);
  }
  assert_owner_only_dir(root, "upload staging directory");
  return root;
}

function prune_stale_staging(root: string): void {
  const cutoff = Date.now() - STAGING_MAX_AGE_MS;
  let names: string[] = [];
  try {
    names = fs.readdirSync(root);
  } catch {
    return;
  }
  for (const name of names) {
    const child = path.join(root, name);
    let lst: fs.Stats;
    try {
      lst = fs.lstatSync(child);
    } catch {
      continue;
    }
    if (!lst.isDirectory() || lst.isSymbolicLink()) continue;
    if (lst.mtimeMs < cutoff) {
      fs.rmSync(child, { recursive: true, force: true });
      staged_dirs.delete(child);
    }
  }
}

/** Remove staging copies created by this process. Called from Companion.stop() and tests. */
export function cleanup_upload_staging(): void {
  for (const dir of [...staged_dirs]) {
    fs.rmSync(dir, { recursive: true, force: true });
    staged_dirs.delete(dir);
  }
}

function open_upload_leaf(leaf: string, upload_dir: string): number {
  const nofollow = fs.constants.O_NOFOLLOW;
  if (typeof nofollow !== "number" || nofollow === 0) {
    refuse_upload("symbolic-link-safe open is not available on this platform", upload_dir);
  }
  const flags = fs.constants.O_RDONLY | nofollow | (fs.constants.O_NONBLOCK ?? 0);
  try {
    return fs.openSync(leaf, flags);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "ENOENT") refuse_upload("file not found in allowed upload directory", upload_dir);
    if (code === "ELOOP") refuse_upload("symbolic links are not allowed", upload_dir);
    refuse_upload("path could not be opened safely", upload_dir);
  }
}

function stage_open_file(fd: number, basename: string, upload_dir: string): string {
  const staging_root = ensure_staging_root();
  prune_stale_staging(staging_root);
  const staged_dir = fs.mkdtempSync(path.join(staging_root, "upload-"));
  fs.chmodSync(staged_dir, 0o700);
  assert_owner_only_dir(staged_dir, "upload staging copy directory");
  const staged_path = path.join(staged_dir, basename);
  let out_fd: number | undefined;
  try {
    out_fd = fs.openSync(staged_path, fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_WRONLY, 0o600);
    const buf = Buffer.alloc(64 * 1024);
    for (;;) {
      const n = fs.readSync(fd, buf, 0, buf.length, null);
      if (n === 0) break;
      let written = 0;
      while (written < n) {
        written += fs.writeSync(out_fd, buf, written, n - written);
      }
    }
    fs.fchmodSync(out_fd, 0o600);
  } catch (err) {
    fs.rmSync(staged_dir, { recursive: true, force: true });
    if (err instanceof Error && err.message.startsWith("upload_file refused:")) throw err;
    refuse_upload("could not stage the upload file", upload_dir);
  } finally {
    if (out_fd !== undefined) fs.closeSync(out_fd);
  }
  staged_dirs.add(staged_dir);
  return staged_path;
}

/**
 * Validate upload_file paths against one allowlisted directory and stage owner-only copies.
 * Only flat files directly inside the upload directory are accepted.
 * The leaf is opened with O_NOFOLLOW and checked with fstat on the open descriptor.
 * Returns staged copy paths only. Relative paths resolve against the upload directory, never process.cwd().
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
  const staged: string[] = [];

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

    const parent = path.dirname(candidate);
    if (parent !== root_real && parent !== configured_root) {
      refuse_upload("path is in a subdirectory; place the file directly inside " + root_real, upload_dir);
    }
    const basename = path.basename(candidate);
    if (!basename || basename === "." || basename === "..") {
      refuse_upload("path is invalid", upload_dir);
    }

    const leaf = path.join(root_real, basename);
    const fd = open_upload_leaf(leaf, upload_dir);
    try {
      const st = fs.fstatSync(fd);
      if (!st.isFile()) {
        refuse_upload("path is not a regular file", upload_dir);
      }
      staged.push(stage_open_file(fd, basename, upload_dir));
    } finally {
      fs.closeSync(fd);
    }
  }
  return staged;
}

export function upload_file_tool_description(upload_dir: string): string {
  const active = active_upload_dir_path(upload_dir);
  return (
    "Set files on a file input in an owned tab. Only regular files placed directly inside the allowed upload directory (" +
    active +
    ") are accepted. Files in subdirectories and symbolic links are refused. Relative paths are resolved against that directory. Copy or place files there before calling upload_file."
  );
}
