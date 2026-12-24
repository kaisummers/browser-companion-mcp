import fs from "node:fs";
import path from "node:path";

/**
 * AG-INC-025 (0.5.0): confine screenshot_tab savePath strictly inside one dedicated companion
 * screenshots directory, blocking path traversal, out-of-root absolute paths, and symlink escapes.
 */

export function default_screenshot_dir(profile_dir: string, env: NodeJS.ProcessEnv = process.env): string {
  const override = env.BCM_SCREENSHOT_DIR?.trim();
  if (override) return path.resolve(override);
  return path.join(path.resolve(profile_dir), "screenshots");
}

function is_inside_root(real_root: string, candidate: string): boolean {
  const rel = path.relative(real_root, candidate);
  return rel !== "" && !rel.startsWith("..") && !path.isAbsolute(rel);
}

/**
 * Resolve `save_path` safely inside `allowed_root`, creating `allowed_root` (0o700) if needed.
 * Throws a clear Error if `save_path` attempts to escape `allowed_root` directly or via symlinks.
 */
export function resolve_safe_screenshot_path(save_path: string, allowed_root: string): string {
  const raw = String(save_path ?? "").trim();
  if (!raw || raw.includes("\0")) {
    throw new Error("Invalid screenshot savePath: must be a non-empty file path.");
  }

  fs.mkdirSync(allowed_root, { recursive: true, mode: 0o700 });
  const real_root = fs.realpathSync(allowed_root);

  const refuse = (detail?: string): never => {
    throw new Error(
      `Refusing to save screenshot outside the companion screenshots folder (${real_root})` +
      (detail ? `: ${detail}` : "") +
      `. Pass a relative filename (e.g. "page.png") or a path inside ${real_root}.`,
    );
  };

  const candidate = path.isAbsolute(raw) ? path.resolve(raw) : path.resolve(real_root, raw);
  if (!is_inside_root(real_root, candidate)) {
    refuse("path escapes screenshots directory");
  }

  // If the destination itself already exists, refuse symlinks and directories.
  try {
    const st = fs.lstatSync(candidate);
    if (st.isSymbolicLink()) refuse("destination is a symbolic link");
    if (st.isDirectory()) refuse("destination is a directory");
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
  }

  // Walk up to the nearest existing ancestor and verify its realpath stays inside real_root.
  let cur = candidate;
  while (!fs.existsSync(cur)) {
    const parent = path.dirname(cur);
    if (parent === cur) refuse("no existing ancestor");
    cur = parent;
  }

  // Check every existing path component from real_root down to cur for symlinks escaping real_root.
  const real_existing = fs.realpathSync(cur);
  if (real_existing !== real_root && !is_inside_root(real_root, real_existing)) {
    refuse("ancestor symbolic link points outside screenshots directory");
  }

  const tail = path.relative(cur, candidate);
  const final_path = tail ? path.join(real_existing, tail) : real_existing;
  if (!is_inside_root(real_root, final_path)) {
    refuse("resolved path escapes screenshots directory");
  }
  return final_path;
}
