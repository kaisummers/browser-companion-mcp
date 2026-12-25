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

/**
 * Canonical form of `p`: realpath of its deepest existing ancestor, with the missing tail appended.
 * Resolves symlinked parents (macOS /var -> /private/var) even when the leaf does not exist yet.
 * A symlink at the leaf itself is resolved too; callers check leaf symlinks separately with lstat.
 */
function canonical_with_missing_tail(p: string): string {
  let cur = path.resolve(p);
  const tail: string[] = [];
  for (;;) {
    try {
      const real = fs.realpathSync.native(cur);
      return tail.length ? path.join(real, ...tail) : real;
    } catch {
      const parent = path.dirname(cur);
      if (parent === cur) return path.resolve(p);
      tail.unshift(path.basename(cur));
      cur = parent;
    }
  }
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
  // Windows 8.3 short names (RUNNER~1) expand only with realpathSync.native, same as the candidate path.
  const real_root = fs.realpathSync.native(allowed_root);

  const refuse = (detail?: string): never => {
    throw new Error(
      `Refusing to save screenshot outside the companion screenshots folder (${real_root})` +
      (detail ? `: ${detail}` : "") +
      `. Pass a relative filename (e.g. "page.png") or a path inside ${real_root}.`,
    );
  };

  // AG-INC-040: compare canonical paths. On macOS the temp dir /var/... is a symlink to /private/var/...,
  // so an absolute savePath written as /var/... names the same folder as the realpath'd root.
  const requested = path.isAbsolute(raw) ? path.resolve(raw) : path.resolve(real_root, raw);
  const candidate = canonical_with_missing_tail(requested);
  if (!is_inside_root(real_root, candidate)) {
    refuse("path escapes screenshots directory");
  }

  // If the destination itself already exists, refuse symlinks and directories.
  try {
    // lstat the path as requested, so a symlink leaf is still seen as a symlink (canonical form follows it).
    const st = fs.lstatSync(requested);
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
  const real_existing = fs.realpathSync.native(cur);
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
