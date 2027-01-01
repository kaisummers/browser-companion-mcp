import crypto from "node:crypto";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

interface FileIdentity {
  path: string;
  dev: string;
  ino: string;
}

interface AcceptedProcess extends FileIdentity {
  script_path?: string;
  script_index?: number;
}

export interface BrowserLaunchIdentity extends FileIdentity {
  script_sha256?: string;
  accepted: AcceptedProcess[];
  /**
   * Firefox's ELF `firefox` launcher re-executes the sibling `firefox-bin`, which could be swapped after the
   * launcher was verified. On Linux the verified `firefox-bin` is recorded here and executed directly instead.
   */
  direct_exec?: FileIdentity;
  /**
   * Random value placed in the launched process environment. Descendants inherit it, so after a mismatch kill
   * the tree kill can also find double-fork descendants that were reparented away from the launched process.
   */
  launch_token?: string;
  /** Environment that the skipped Chrome, Brave or Chromium launcher script would have set. */
  wrapper_env?: Record<string, string>;
  /** Paths as supplied before realpath, so a user-controlled symlink in the chain is still visible. */
  source_paths?: string[];
}

export const BROWSER_IDENTITY_ERROR = "Browser launch refused: executable identity changed or could not be verified";

const BROWSER_REFUSAL_HINT =
  " The operator can choose the browser with --browser <path> or BROWSER_COMPANION_BIN.";

function identity_error(p: string): Error {
  return new Error(BROWSER_IDENTITY_ERROR + " (" + p + ")." + BROWSER_REFUSAL_HINT);
}

function find_command(name: string): string | undefined {
  if (name.includes("/")) return path.isAbsolute(name) ? name : undefined;
  for (const dir of (process.env.PATH ?? "").split(path.delimiter)) {
    if (!path.isAbsolute(dir)) continue;
    const candidate = path.join(dir, name);
    try {
      if (fs.statSync(candidate).isFile()) {
        fs.accessSync(candidate, fs.constants.X_OK);
        return candidate;
      }
    } catch { /* try next PATH entry */ }
  }
  return undefined;
}

function read_binary(p: string, require_read = false): { identity: FileIdentity; content: Buffer } {
  const real = fs.realpathSync.native(p);
  const st = fs.statSync(real, { bigint: true });
  if (!st.isFile()) throw identity_error(p);
  const identity = { path: real, dev: String(st.dev), ino: String(st.ino) };
  if (process.platform !== "linux" && !require_read) return { identity, content: Buffer.alloc(0) };
  let fd: number;
  try {
    fd = fs.openSync(real, fs.constants.O_RDONLY | (fs.constants.O_NONBLOCK ?? 0));
  } catch (err) {
    if (require_read) throw err;
    throw identity_error(p);
  }
  try {
    const opened = fs.fstatSync(fd, { bigint: true });
    if (!opened.isFile() || String(opened.dev) !== identity.dev || String(opened.ino) !== identity.ino) {
      throw identity_error(p);
    }
    const header = Buffer.alloc(256);
    const n = fs.readSync(fd, header, 0, header.length, 0);
    if (n >= 2 && header[0] === 35 && header[1] === 33) {
      if (opened.size > 1024n * 1024n) throw identity_error(p);
      const content = Buffer.alloc(Number(opened.size));
      let offset = 0;
      while (offset < content.length) {
        const read = fs.readSync(fd, content, offset, content.length - offset, offset);
        if (read === 0) break;
        offset += read;
      }
      return { identity, content: content.subarray(0, offset) };
    }
    return { identity, content: header.subarray(0, n) };
  } finally {
    fs.closeSync(fd);
  }
}

function shebang(content: Buffer): { interpreter: string; arg?: string } | undefined {
  if (content[0] !== 35 || content[1] !== 33) return undefined;
  const line = content.subarray(0, 256).toString("utf8").split("\n")[0]!.slice(2).trim();
  const match = /^(\S+)(?:[ \t]+(.*))?$/.exec(line);
  if (!match || !path.isAbsolute(match[1]!)) throw new Error(BROWSER_IDENTITY_ERROR + " (invalid interpreter).");
  return { interpreter: match[1]!, ...(match[2] ? { arg: match[2].trim() } : {}) };
}

function is_executable(p: string): boolean {
  try {
    if (!fs.statSync(p).isFile()) return false;
    fs.accessSync(p, fs.constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

/** Statically resolve wrapper targets; never execute script content during this inspection. */
function wrapper_targets(script: string, content: string): string[] {
  const dir = path.dirname(script);
  const vars = new Map<string, string>([
    ["0", script],
    ["BASH_SOURCE", script],
    ["BASH_SOURCE[0]", script],
  ]);

  const unquote = (s: string): string => s.replace(/["']/g, "").trim();

  const evaluate = (expression: string): string | undefined => {
    let s = unquote(expression).replace(/\s+2>\/dev\/null/g, "");
    let m = /^dirname\s+(?:--\s+)?(.+)$/.exec(s);
    if (m) return path.isAbsolute(m[1]!) ? path.dirname(m[1]!) : undefined;
    m = /^(?:readlink\s+-[a-z]+\s+|realpath\s+)(?:--\s+)?(.+)$/.exec(s);
    if (m) {
      try { return fs.realpathSync.native(m[1]!); } catch { return undefined; }
    }
    m = /^cd\s+(?:--\s+)?(.+?)\s*(?:&&|;)\s*pwd(?:\s+-[LP])?$/.exec(s);
    if (m) return path.isAbsolute(m[1]!) ? path.resolve(m[1]!) : undefined;
    s = s.trim();
    return undefined;
  };

  const expand = (input: string): string | undefined => {
    let s = input;
    for (let i = 0; i < 12; i++) {
      const before = s;
      s = s.replace(/\$\{(BASH_SOURCE\[0\]|[A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*|0)/g,
        (whole, braced: string | undefined, plain: string | undefined) => vars.get(braced ?? plain ?? "") ?? whole);
      s = s.replace(/\$\(([^()]*)\)|\x60([^\x60]*)\x60/g, (whole, a: string | undefined, b: string | undefined) =>
        evaluate(a ?? b ?? "") ?? whole);
      if (s === before) break;
    }
    // dirname -- "$0/.." style expressions may leave a redundant trailing slash.
    s = unquote(s);
    if (!s || /[$\x60*?<>|;&()]/.test(s)) return undefined;
    return s;
  };

  const targets = new Set<string>();
  const add = (token: string | undefined): void => {
    if (!token) return;
    const value = expand(token);
    if (!value) return;
    let candidate: string | undefined;
    if (path.isAbsolute(value)) candidate = value;
    else if (value.includes("/")) candidate = path.resolve(dir, value);
    else candidate = find_command(value);
    if (candidate && is_executable(candidate)) targets.add(candidate);
  };

  for (const raw of content.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith("#")) continue;

    const assignment = /^(?:export\s+|readonly\s+)?([A-Za-z_][A-Za-z0-9_]*)=(.*)$/.exec(line);
    if (assignment) {
      const [, name, rhs] = assignment;
      // A prefix assignment before a command is handled below as an exec line.
      if (!/\s+exec\s+/.test(rhs!)) {
        const value = expand(rhs!.replace(/;\s*$/, ""));
        if (value !== undefined) vars.set(name!, value);
        else vars.delete(name!);
        continue;
      }
    }

    const exec_pattern = /(?:^|[\s;&|])exec\s+(.+)/g;
    let had_exec = false;
    for (let match = exec_pattern.exec(line); match; match = exec_pattern.exec(line)) {
      had_exec = true;
      const tokens = match[1]!.match(/(?:"[^"]*"|'[^']*'|[^\s"'])+/g) ?? [];
      let i = 0;
      while (i < tokens.length) {
        const t = tokens[i]!;
        if (t === "-a") { i += 2; continue; }
        if (t === "-c" || t === "-l") { i++; continue; }
        if (t === "--") { i++; break; }
        break;
      }
      add(tokens[i]);
    }
    if (!had_exec) {
      // Some wrappers invoke the browser as their final command, which the shell may turn into exec.
      const first = /^(?:"[^"]*"|'[^']*'|[^\s"'])+/.exec(line.replace(/;$/, ""))?.[0];
      if (first && (first.startsWith("/") || first.startsWith("./") || first.includes("$"))) add(first);
    }
  }
  return [...targets];
}

export const ALLOW_WRITABLE_BROWSER_ENV = "BROWSER_COMPANION_ALLOW_WRITABLE_BROWSER";
export const LAUNCH_TOKEN_ENV = "BCM_BROWSER_LAUNCH_TOKEN";
export const PROFILE_TAINT_FILE = "browser-companion-profile-tainted";
const POST_SPAWN_MARK = "after the browser process started";

/** Fixed for beta.1: writable browsers are not supported; the opt-in exists only for tests. */
export const WRITABLE_BROWSER_OPT_IN_TEST_ONLY = true;
export const WRITABLE_BROWSER_UNSUPPORTED =
  "Writable browsers are not supported in beta.1. --allow-writable-browser and BROWSER_COMPANION_ALLOW_WRITABLE_BROWSER are not available. " +
  "Use a system-installed browser, or --browser with a system-owned binary.";

let writable_opt_in_for_tests = false;

/** Test-only: lets a test exercise the writable-browser opt-in. Not connected to the CLI, environment, MCP config or tools. */
export function enable_writable_browser_opt_in_for_tests(): void {
  writable_opt_in_for_tests = true;
}

function writable_opt_in_available(): boolean {
  return !WRITABLE_BROWSER_OPT_IN_TEST_ONLY || writable_opt_in_for_tests;
}

export function reject_unsupported_writable_browser_opt_in(requested: boolean, env?: NodeJS.ProcessEnv): void {
  if (writable_opt_in_available()) return;
  const from_env = env?.[ALLOW_WRITABLE_BROWSER_ENV];
  if (requested || (from_env !== undefined && from_env !== "")) throw new Error(WRITABLE_BROWSER_UNSUPPORTED);
}

let writable_warning_logged = false;

function writable_browser_allowed(): boolean {
  reject_unsupported_writable_browser_opt_in(false, process.env);
  const allowed = process.env[ALLOW_WRITABLE_BROWSER_ENV] === "1";
  if (allowed && !writable_warning_logged) {
    writable_warning_logged = true;
    process.stderr.write(
      "Warning: test-only writable-browser opt-in is set; browser binaries that this user can modify, or that sit in directories this user can modify, may be launched.\n",
    );
  }
  return allowed;
}

function current_user_can_write(p: string): boolean {
  try {
    fs.accessSync(p, fs.constants.W_OK);
    return true;
  } catch { /* not writable through access(2) */ }
  // Owner/mode fallback: the owner can chmod a file or directory it owns and then replace its contents.
  const uid = process.getuid?.();
  if (uid === undefined) return false;
  if (uid === 0) return true;
  try {
    const st = fs.statSync(p);
    if (st.uid === uid) return true;
    const groups = new Set<number>([process.getgid?.() ?? -1, ...(process.getgroups?.() ?? [])]);
    return groups.has(st.gid) && (st.mode & 0o020) !== 0;
  } catch {
    return true;
  }
}

/** Refuse a file whose realpath, or any parent directory up to /, this user can modify. */

/**
 * Test-only stub for suites that launch fake browser scripts for features other than launch security.
 * It is off unless a test calls stub_launch_identity_gate_for_tests(). Nothing reads it from the CLI,
 * environment, MCP config or tool inputs.
 */
let launch_identity_gate_stubbed = false;
export function stub_launch_identity_gate_for_tests(): void {
  launch_identity_gate_stubbed = true;
}

export function check_browser_path_not_writable(p: string): void {
  if (launch_identity_gate_stubbed) return;
  // Linux only. macOS: off until tested on a Mac, because apps in /Applications are usually owned by the user.
  // Windows: off until tested; POSIX access checks there do not reflect Windows ACLs.
  if (process.platform !== "linux") return;
  // The opt-in allows a writable real ELF binary. It does not skip the symlink-chain check below,
  // and wrapper scripts are refused separately even when the opt-in is set.
  const opted_in = writable_browser_allowed();
  let current: string;
  try {
    current = fs.realpathSync.native(p);
  } catch {
    throw identity_error(p);
  }
  if (!opted_in) {
    for (;;) {
      if (current_user_can_write(current)) {
        throw new Error(
          BROWSER_IDENTITY_ERROR + " (" + p + "): " + current +
          " can be modified by this user. Writable browsers are not supported in beta.1. Use a system-installed browser, or --browser with a system-owned binary." + BROWSER_REFUSAL_HINT,
        );
      }
      const parent = path.dirname(current);
      if (parent === current) break;
      current = parent;
    }
  }
  check_browser_symlink_chain(p);
}

const WRAPPER_REFUSAL =
  " wrapper scripts are refused for this launch. Use a system-installed browser, or point --browser at the real ELF binary of a system-owned install.";

/** True when this user can replace the directory entry named by `entry` inside `dir`. */
function directory_entry_user_controlled(dir: string, entry: fs.Stats): boolean {
  if (!current_user_can_write(dir)) return false;
  try {
    const dst = fs.statSync(dir);
    const uid = process.getuid?.();
    // Sticky directory: only the owner of the entry, the owner of the directory, or root can replace it.
    if ((dst.mode & 0o1000) !== 0 && uid !== undefined && uid !== 0 && entry.uid !== uid && dst.uid !== uid) return false;
  } catch {
    return true;
  }
  return true;
}

/**
 * Refuse a symlink anywhere in the path chain when this user can replace that symlink:
 * the folder containing the link is writable by this user (L4). Root-owned links such as
 * /usr/bin/google-chrome are left alone. Checked on the path as given, before realpath.
 */
export function check_browser_symlink_chain(p: string): void {
  if (launch_identity_gate_stubbed) return;
  if (process.platform !== "linux") return;
  const seen = new Set<string>();
  const walk = (input: string, depth: number): void => {
    if (depth > 40) throw identity_error(p);
    const abs = path.resolve(input);
    const parts = abs.split(path.sep).filter(Boolean);
    let prefix = "/";
    for (const part of parts) {
      const next = path.join(prefix, part);
      let st: fs.Stats;
      try { st = fs.lstatSync(next); } catch { return; }
      if (st.isSymbolicLink() && !seen.has(next)) {
        seen.add(next);
        if (directory_entry_user_controlled(prefix, st)) {
          throw new Error(
            BROWSER_IDENTITY_ERROR + " (" + p + "): " + next +
            " is a symlink this user can replace. Point --browser at the real ELF binary." + BROWSER_REFUSAL_HINT,
          );
        }
        const target = fs.readlinkSync(next);
        walk(path.resolve(prefix, target), depth + 1);
      }
      prefix = next;
    }
  };
  walk(p, 0);
}

function started_file_is_elf(identity: BrowserLaunchIdentity): boolean {
  const started = identity.direct_exec?.path ?? identity.path;
  let fd: number | undefined;
  try {
    fd = fs.openSync(started, fs.constants.O_RDONLY | (fs.constants.O_NONBLOCK ?? 0));
    const magic = Buffer.alloc(4);
    const n = fs.readSync(fd, magic, 0, 4, 0);
    return n === 4 && magic.equals(Buffer.from([0x7f, 0x45, 0x4c, 0x46]));
  } catch {
    return false;
  } finally {
    if (fd !== undefined) fs.closeSync(fd);
  }
}

/** With the opt-in, only a real ELF binary may start, and only through the checked fd. Wrappers are refused. */
function refuse_wrapper_when_opted_in(identity: BrowserLaunchIdentity): void {
  if (launch_identity_gate_stubbed) return;
  if (process.platform !== "linux") return;
  if (!writable_browser_allowed()) return;
  if (identity.script_sha256 || !started_file_is_elf(identity)) {
    throw new Error(BROWSER_IDENTITY_ERROR + " (" + identity.path + "):" + WRAPPER_REFUSAL);
  }
}

function check_identity_paths_not_writable(identity: BrowserLaunchIdentity): void {
  const paths = new Set<string>([identity.path]);
  if (identity.direct_exec) paths.add(identity.direct_exec.path);
  for (const candidate of identity.accepted) {
    paths.add(candidate.path);
    if (candidate.script_path) paths.add(candidate.script_path);
  }
  for (const p of paths) check_browser_path_not_writable(p);
}

/** Environment for a launch, carrying a fresh token used to find reparented descendants after a mismatch kill. */
export function browser_launch_env(identity: BrowserLaunchIdentity, base: NodeJS.ProcessEnv): NodeJS.ProcessEnv {
  identity.launch_token = crypto.randomBytes(16).toString("hex");
  return { ...base, ...(identity.wrapper_env ?? {}), [LAUNCH_TOKEN_ENV]: identity.launch_token };
}

function is_temp_profile(profile_dir: string): boolean {
  const resolved = path.resolve(profile_dir);
  const roots = [os.tmpdir(), "/tmp", "/var/tmp"].map((r) => {
    try { return fs.realpathSync.native(r); } catch { return path.resolve(r); }
  });
  let real = resolved;
  try { real = fs.realpathSync.native(resolved); } catch { /* profile may already be gone */ }
  return roots.some((root) => resolved.startsWith(root + path.sep) || real.startsWith(root + path.sep));
}

function profile_tainted_error(profile_dir: string): Error {
  return new Error(
    "Browser profile " + profile_dir + " is tainted: an earlier launch was stopped because the started process was not the authorized browser, " +
    "so the profile may have been exposed. It will not be reused. The operator must check it and remove the profile directory, or remove " +
    path.join(profile_dir, PROFILE_TAINT_FILE) + ", before launching again.",
  );
}

export function check_profile_not_tainted(profile_dir: string): void {
  if (fs.existsSync(path.join(profile_dir, PROFILE_TAINT_FILE))) throw profile_tainted_error(profile_dir);
}

/** After a mismatch kill: delete a temp profile; mark a persistent profile tainted and fail with a warning. */
export function taint_profile_after_mismatch(profile_dir: string, err: unknown): never {
  const message = err instanceof Error ? err.message : String(err);
  if (is_temp_profile(profile_dir)) {
    fs.rmSync(profile_dir, { recursive: true, force: true });
    throw new Error(message + " The temporary profile " + profile_dir + " may have been exposed and was deleted.");
  }
  try {
    fs.mkdirSync(profile_dir, { recursive: true, mode: 0o700 });
    fs.writeFileSync(path.join(profile_dir, PROFILE_TAINT_FILE), new Date().toISOString() + "\n", { mode: 0o600 });
  } catch { /* the warning below still fails the launch */ }
  throw new Error(
    message + " Warning: the profile " + profile_dir + " may have been exposed and is now tainted; it will not be reused. " +
    "The operator must check it and remove the profile directory, or remove " + path.join(profile_dir, PROFILE_TAINT_FILE) + ", before launching again.",
  );
}

export function is_post_spawn_identity_error(err: unknown): boolean {
  return is_browser_identity_error(err) && (err instanceof Error ? err.message : String(err)).includes(POST_SPAWN_MARK);
}

/** Known launcher scripts and the browser binary they execute. The script itself is never run. */
function known_chromium_launcher(root: { identity: FileIdentity; content: Buffer }): { target: FileIdentity; env: Record<string, string> } | undefined {
  const wrapper = root.identity.path;
  const dir = path.dirname(wrapper);
  const base = path.basename(wrapper);
  let candidates: string[] = [];
  let version_extra = "stable";
  const chrome = /^google-chrome(?:-(stable|beta|unstable|dev))?$/.exec(base);
  const brave = /^brave(?:-browser)?(?:-(stable|beta|nightly))?$/.exec(base);
  const chromium = /^(chromium|chromium-browser|chromium-launcher)$/.exec(base);
  if (chrome) {
    candidates = [path.join(dir, "chrome")];
    version_extra = chrome[1] ?? (path.basename(dir) === "chrome-beta" ? "beta" : path.basename(dir) === "chrome-unstable" ? "unstable" : "stable");
  } else if (brave) {
    candidates = [path.join(dir, "brave"), path.join(dir, "brave-browser")];
    version_extra = brave[1] ?? (path.basename(dir) === "brave-beta" ? "beta" : path.basename(dir) === "brave-nightly" ? "nightly" : "stable");
  } else if (chromium) {
    candidates = [
      path.join(dir, "chromium"),
      path.join(dir, "chrome"),
      path.join(dir, "chromium-browser"),
    ];
    if (wrapper === "/usr/bin/chromium" || wrapper === "/usr/bin/chromium-browser") {
      candidates.push("/usr/lib/chromium/chromium", "/usr/lib64/chromium-browser/chromium-browser", "/usr/lib/chromium-browser/chromium-browser");
    }
  }
  for (const candidate of candidates) {
    if (candidate === wrapper || !is_executable(candidate)) continue;
    const target = read_binary(candidate);
    if (!target.content.subarray(0, 4).equals(Buffer.from([0x7f, 0x45, 0x4c, 0x46]))) continue;
    check_browser_symlink_chain(candidate);
    return { target: target.identity, env: { CHROME_WRAPPER: wrapper, CHROME_VERSION_EXTRA: version_extra } };
  }
  return undefined;
}

export function capture_browser_launch_identity(p: string, source_paths: string[] = [p]): BrowserLaunchIdentity {
  try {
    const root = read_binary(p);
    const accepted: AcceptedProcess[] = [];
    const visited = new Set<string>();

    const add_interpreter = (
      binary: { identity: FileIdentity; content: Buffer },
      script: string,
      depth: number,
    ): void => {
      const sb = shebang(binary.content);
      if (!sb) return;
      const interpreter = read_binary(sb.interpreter);
      const interpreter_name = path.basename(sb.interpreter);
      if (interpreter_name === "env") {
        if (!sb.arg) throw identity_error(script);
        let command_args = [sb.arg];
        const split = /^(?:-S|--split-string)(?:=|\s+)(.+)$/.exec(sb.arg);
        if (split) command_args = split[1]!.trim().split(/\s+/);
        const command = command_args[0]!;
        if (command.startsWith("-") || command.includes("=")) throw identity_error(script);
        const resolved = find_command(command);
        if (!resolved) throw identity_error(script);
        accepted.push({ ...interpreter.identity, script_path: script, script_index: 2 });
        const target = read_binary(resolved);
        add_interpreter_target(target, script, 1 + command_args.length - 1, depth);
        return;
      }
      add_interpreter_target(interpreter, script, sb.arg ? 2 : 1, depth);
    };

    const add_interpreter_target = (
      interpreter: { identity: FileIdentity; content: Buffer },
      script: string,
      script_index: number,
      depth: number,
    ): void => {
      accepted.push({ ...interpreter.identity, script_path: script, script_index });
      if (depth >= 5) return;
      const nested = shebang(interpreter.content);
      if (!nested) return;

      // The interpreter itself is a wrapper script. Allow its recorded interpreter and static targets,
      // while still requiring the browser script path somewhere in the argument list.
      const nested_exe = nested.interpreter;
      let nested_commands = [nested_exe];
      if (path.basename(nested_exe) === "env" && nested.arg) {
        const resolved = find_command(nested.arg);
        if (resolved) nested_commands = [nested_exe, resolved];
      }
      for (const command of nested_commands) {
        const parsed = read_binary(command);
        accepted.push({ ...parsed.identity, script_path: script });
      }
      if (["sh", "bash", "dash"].includes(path.basename(nested_exe)) ||
          (path.basename(nested_exe) === "env" && ["sh", "bash", "dash"].includes(nested.arg ?? ""))) {
        for (const target of wrapper_targets(interpreter.identity.path, interpreter.content.toString("utf8"))) {
          const parsed = read_binary(target);
          accepted.push({ ...parsed.identity, script_path: script });
        }
      }
    };

    const collect = (p: string, depth: number): void => {
      if (depth > 5) return;
      const binary = p === root.identity.path ? root : read_binary(p);
      if (visited.has(binary.identity.path)) return;
      visited.add(binary.identity.path);
      accepted.push({ ...binary.identity });
      const sb = shebang(binary.content);
      if (sb) {
        add_interpreter(binary, binary.identity.path, depth);
        let shell_name = path.basename(sb.interpreter);
        if (shell_name === "env" && sb.arg) {
          shell_name = path.basename(sb.arg.replace(/^(?:-S|--split-string)(?:=|\s+)/, "").trim().split(/\s+/)[0]!);
        }
        if (["sh", "bash", "dash", "zsh", "ksh"].includes(shell_name)) {
          for (const target of wrapper_targets(binary.identity.path, binary.content.toString("utf8"))) collect(target, depth + 1);
        }
        return;
      }
      // Firefox's small ELF launcher re-executes the adjacent firefox-bin.
      const base = path.basename(binary.identity.path);
      if (
        binary.content.subarray(0, 4).equals(Buffer.from([0x7f, 0x45, 0x4c, 0x46])) &&
        /^firefox(?:-esr|-beta|-nightly|-developer-edition|-devedition)?$/i.test(base) &&
        is_executable(binary.identity.path + "-bin")
      ) {
        collect(binary.identity.path + "-bin", depth + 1);
      }
    };

    if (process.platform === "linux") collect(root.identity.path, 0);
    let direct_exec: FileIdentity | undefined;
    if (
      process.platform === "linux" &&
      root.content.subarray(0, 4).equals(Buffer.from([0x7f, 0x45, 0x4c, 0x46])) &&
      /^firefox(?:-esr|-beta|-nightly|-developer-edition|-devedition)?$/i.test(path.basename(root.identity.path)) &&
      is_executable(root.identity.path + "-bin")
    ) {
      direct_exec = read_binary(root.identity.path + "-bin").identity;
    }
    const known_launcher = process.platform === "linux" && shebang(root.content) ? known_chromium_launcher(root) : undefined;
    if (known_launcher) direct_exec = known_launcher.target;
    const identity_result: BrowserLaunchIdentity = {
      ...root.identity,
      ...(known_launcher ? { wrapper_env: known_launcher.env } : {}),
      ...(process.platform === "linux" && !known_launcher && shebang(root.content)
        ? { script_sha256: crypto.createHash("sha256").update(root.content).digest("hex") }
        : {}),
      // With direct exec the launcher never runs, so only firefox-bin itself is an accepted process image.
      accepted: direct_exec ? [{ ...direct_exec }] : accepted,
      ...(direct_exec ? { direct_exec } : {}),
    };
    if (source_paths.length > 0) identity_result.source_paths = [...new Set(source_paths)];
    check_identity_paths_not_writable(identity_result);
    refuse_wrapper_when_opted_in(identity_result);
    for (const source of identity_result.source_paths ?? []) check_browser_symlink_chain(source);
    return identity_result;
  } catch (err) {
    if (err instanceof Error && (err.message.startsWith(BROWSER_IDENTITY_ERROR) || err.message === WRITABLE_BROWSER_UNSUPPORTED)) throw err;
    throw identity_error(p);
  }
}

/** Path to execute: the verified firefox-bin when the authorized binary is Firefox's launcher, else the authorized realpath. */
export function browser_spawn_path(identity: BrowserLaunchIdentity): string {
  return identity.direct_exec?.path ?? identity.path;
}

export function check_browser_before_spawn(identity: BrowserLaunchIdentity, spawn_path: string): void {
  try {
    const expected = identity.direct_exec ?? identity;
    const real = fs.realpathSync.native(spawn_path);
    const st = fs.statSync(real, { bigint: true });
    if (
      !st.isFile() ||
      spawn_path !== expected.path ||
      real !== expected.path ||
      String(st.dev) !== expected.dev ||
      String(st.ino) !== expected.ino
    ) throw identity_error(identity.path);
    if (identity.script_sha256) {
      const current = read_binary(real);
      if (
        current.identity.dev !== identity.dev ||
        current.identity.ino !== identity.ino ||
        crypto.createHash("sha256").update(current.content).digest("hex") !== identity.script_sha256
      ) throw identity_error(identity.path);
    }
  } catch {
    throw identity_error(identity.path);
  }
  check_identity_paths_not_writable(identity);
  refuse_wrapper_when_opted_in(identity);
  for (const source of identity.source_paths ?? []) check_browser_symlink_chain(source);
}

function process_start_time(pid: number): string | undefined {
  try {
    const stat = fs.readFileSync("/proc/" + pid + "/stat", "utf8");
    return stat.slice(stat.lastIndexOf(")") + 2).split(" ")[19];
  } catch {
    return undefined;
  }
}

function child_pids(pid: number): number[] {
  const children: number[] = [];
  let tasks: string[] = [];
  try { tasks = fs.readdirSync("/proc/" + pid + "/task"); } catch { return children; }
  for (const task of tasks) {
    try {
      for (const part of fs.readFileSync("/proc/" + pid + "/task/" + task + "/children", "utf8").trim().split(/\s+/)) {
        const child = Number(part);
        if (Number.isInteger(child) && child > 1) children.push(child);
      }
    } catch { /* thread exited */ }
  }
  return children;
}

/** Collect pid and every descendant, including children that called setsid, keyed by start time against PID reuse. */
function collect_process_tree(root: number, tree: Map<number, string | undefined>): void {
  const stack = [root];
  while (stack.length > 0) {
    const pid = stack.pop()!;
    if (tree.has(pid)) continue;
    const start = process_start_time(pid);
    if (start === undefined) continue;
    tree.set(pid, start);
    stack.push(...child_pids(pid));
  }
}

function signal_process_tree(tree: Map<number, string | undefined>, signal: NodeJS.Signals): void {
  for (const [pid, start] of tree) {
    if (process_start_time(pid) !== start) continue;
    try { process.kill(pid, signal); } catch { /* already exited */ }
  }
}

/**
 * Kill a launched browser and its whole descendant tree. Descendants are recorded through
 * /proc/<pid>/task/<tid>/children before anything is killed, then frozen with SIGSTOP and rescanned so a
 * grandchild that called setsid (and so left the process group) cannot escape or fork further.
 */
function token_pids(token: string): number[] {
  const needle = Buffer.from(LAUNCH_TOKEN_ENV + "=" + token);
  const found: number[] = [];
  let names: string[] = [];
  try { names = fs.readdirSync("/proc"); } catch { return found; }
  for (const name of names) {
    if (!/^\d+$/.test(name) || Number(name) === process.pid) continue;
    try {
      if (fs.readFileSync("/proc/" + name + "/environ").includes(needle)) found.push(Number(name));
    } catch { /* exited or not ours */ }
  }
  return found;
}

let systemd_user_available: boolean | undefined;

/** True when a systemd user manager is reachable. Without one, mismatch kills use the process tree and launch token only. */
export function browser_systemd_scope_available(): boolean {
  if (process.platform !== "linux") return false;
  if (systemd_user_available === undefined) {
    const uid = process.getuid?.();
    const bus = process.env.DBUS_SESSION_BUS_ADDRESS;
    const runtime = process.env.XDG_RUNTIME_DIR ?? (uid !== undefined ? "/run/user/" + uid : "");
    const has_bus = bus ? (bus.startsWith("unix:path=") ? fs.existsSync(bus.slice("unix:path=".length).split(",")[0]!) : true) : (runtime !== "" && fs.existsSync(path.join(runtime, "bus")));
    systemd_user_available = false;
    if (has_bus) {
      const probe = spawnSync("systemctl", ["--user", "show", "--property=Version", "--value"], { stdio: "ignore", timeout: 2000 });
      systemd_user_available = probe.status === 0;
    }
  }
  return systemd_user_available;
}

function browser_scope_name(token: string): string | undefined {
  return /^[0-9a-f]{32}$/.test(token) ? "bcm-browser-" + token + ".scope" : undefined;
}

const systemd_scopes = new Set<string>();
const attached_scope_attempts = new Set<string>();

/** Move the started browser into its own transient user scope, if a systemd user manager exists. */
export function attach_browser_systemd_scope(pid: number, identity: BrowserLaunchIdentity): boolean {
  const token = identity.launch_token;
  const name = token ? browser_scope_name(token) : undefined;
  if (!name || !Number.isInteger(pid) || pid <= 1 || !browser_systemd_scope_available()) return false;
  if (systemd_scopes.has(name)) return true;
  // Freeze the current tree briefly so fewer descendants start outside the scope.
  const frozen = new Map<number, string | undefined>();
  collect_process_tree(pid, frozen);
  for (const found of token_pids(token!)) {
    if (!frozen.has(found)) frozen.set(found, process_start_time(found));
  }
  const previously_stopped = new Set<number>();
  for (const found of frozen.keys()) {
    try {
      const stat = fs.readFileSync("/proc/" + found + "/stat", "utf8");
      const state = stat.slice(stat.lastIndexOf(")") + 2).split(" ")[0];
      if (state === "T" || state === "t") previously_stopped.add(found);
    } catch { /* exited */ }
  }
  try {
    signal_process_tree(frozen, "SIGSTOP");
    for (const known of [...frozen.keys()]) {
      for (const child of child_pids(known)) {
        if (!frozen.has(child)) {
          collect_process_tree(child, frozen);
          const added = new Map<number, string | undefined>();
          collect_process_tree(child, added);
          signal_process_tree(added, "SIGSTOP");
        }
      }
    }
    const pids = [...frozen.keys()].filter((found) => found !== process.pid && !is_ended(found));
    if (pids.length === 0) return false;
    const result = spawnSync("busctl", [
    "--user", "--timeout=3", "call", "org.freedesktop.systemd1", "/org/freedesktop/systemd1",
    "org.freedesktop.systemd1.Manager", "StartTransientUnit", "ssa(sv)a(sa(sv))",
    name, "fail", "2",
    "PIDs", "au", String(pids.length), ...pids.map(String),
    "CollectMode", "s", "inactive-or-failed",
    "0",
  ], { stdio: "ignore", timeout: 4000 });
    if (result.status !== 0) return false;
    // StartTransientUnit queues a job; wait briefly for the cgroup to be created.
    for (let i = 0; i < 40; i++) {
      const actual = process_scope_cgroup(pid, name);
      if (actual) {
        scope_locations.set(name, actual);
        systemd_scopes.add(name);
        return true;
      }
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 10);
    }
    if (fs.existsSync("/sys/fs/cgroup")) {
      const fallback = scope_cgroup(token!);
      if (fallback) {
        systemd_scopes.add(name);
        return true;
      }
    }
    return false;
  } finally {
    const resume = new Map([...frozen].filter(([found]) => !previously_stopped.has(found)));
    signal_process_tree(resume, "SIGCONT");
  }
}

function is_ended(pid: number): boolean {
  try {
    const stat = fs.readFileSync("/proc/" + pid + "/stat", "utf8");
    const state = stat.slice(stat.lastIndexOf(")") + 2).split(" ")[0];
    return state === "Z" || state === "X";
  } catch {
    return true;
  }
}

const scope_locations = new Map<string, string>();

function process_scope_cgroup(pid: number, name: string): string | undefined {
  try {
    for (const line of fs.readFileSync("/proc/" + pid + "/cgroup", "utf8").split("\n")) {
      if (!line.startsWith("0::")) continue;
      const group = line.slice(3);
      const parts = group.split("/");
      const index = parts.indexOf(name);
      if (index >= 0) return "/sys/fs/cgroup" + parts.slice(0, index + 1).join("/");
    }
  } catch { /* exited */ }
  return undefined;
}

function scope_cgroup(token: string): { name: string; dir: string } | undefined {
  const name = browser_scope_name(token);
  const uid = process.getuid?.();
  if (!name || uid === undefined) return undefined;
  const known = scope_locations.get(name);
  if (known && fs.existsSync(known)) return { name, dir: known };
  const roots = [
    "/sys/fs/cgroup/user.slice/user-" + uid + ".slice/user@" + uid + ".service/app.slice/" + name,
  ];
  for (const dir of roots) if (fs.existsSync(dir)) return { name, dir };
  return undefined;
}

function scope_pids(dir: string): number[] {
  const found: number[] = [];
  const read = (d: string, depth: number): void => {
    try {
      for (const line of fs.readFileSync(path.join(d, "cgroup.procs"), "utf8").trim().split(/\s+/)) {
        const n = Number(line);
        if (Number.isInteger(n) && n > 1 && n !== process.pid) found.push(n);
      }
    } catch { /* scope ended */ }
    if (depth >= 4) return;
    try {
      for (const entry of fs.readdirSync(d, { withFileTypes: true })) {
        if (entry.isDirectory()) read(path.join(d, entry.name), depth + 1);
      }
    } catch { /* scope ended */ }
  };
  read(dir, 0);
  return found;
}

export function kill_browser_process_tree(pid: number, launch_token?: string): void {
  if (!Number.isInteger(pid) || pid <= 1) return;
  if (process.platform === "linux") {
    const tree = new Map<number, string | undefined>();
    collect_process_tree(pid, tree);
    // A double-fork descendant whose intermediate parent already exited is reparented, so it is found by the launch token.
    const add_token_pids = (): void => {
      if (!launch_token) return;
      for (const found of token_pids(launch_token)) {
        if (!tree.has(found)) tree.set(found, process_start_time(found));
      }
      const scope = scope_cgroup(launch_token);
      if (scope) {
        for (const found of scope_pids(scope.dir)) {
          if (!tree.has(found)) tree.set(found, process_start_time(found));
        }
      }
    };
    add_token_pids();
    for (let round = 0; round < 10; round++) {
      signal_process_tree(tree, "SIGSTOP");
      const before = tree.size;
      for (const known of [...tree.keys()]) collect_process_tree(known, tree);
      add_token_pids();
      if (tree.size === before) break;
    }
    const scope = launch_token ? scope_cgroup(launch_token) : undefined;
    if (scope) {
      spawnSync("systemctl", ["--user", "kill", "--signal=SIGKILL", scope.name], { stdio: "ignore", timeout: 4000 });
      try { fs.writeFileSync(path.join(scope.dir, "cgroup.kill"), "1"); } catch { /* recorded PIDs are killed below */ }
    }
    signal_process_tree(tree, "SIGKILL");
    if (launch_token) {
      const name = browser_scope_name(launch_token);
      if (name) systemd_scopes.delete(name);
    }
  }
  try { process.kill(-pid, "SIGKILL"); } catch { /* already exited */ }
  try { process.kill(pid, "SIGKILL"); } catch { /* already exited */ }
}

/**
 * Post-spawn identity check. Linux only: it reads /proc/<pid>/exe. On Windows and macOS this is a no-op,
 * and only the pre-spawn realpath and device/inode check applies.
 */
export interface CheckedBrowserStart {
  command: string;
  /** Set only when the browser is started from the open file. Pass it to the child at position child_fd, then close it. */
  fd?: number;
}

/**
 * On Linux, start the very file that was checked (client team approach). The check and the start both use one open
 * file, executed through /proc/self/fd/<child_fd>, so swapping the name or a link in between changes nothing.
 * This needs no native helper. Wrapper scripts, macOS and Windows still start by name.
 * The file's contents can still be changed in place by someone who may write to it; the writable refusal covers that.
 */
export function open_checked_browser(identity: BrowserLaunchIdentity, spawn_path: string, child_fd: number): CheckedBrowserStart {
  check_browser_before_spawn(identity, spawn_path);
  if (process.platform !== "linux" || identity.script_sha256) return { command: spawn_path };
  const expected = identity.direct_exec ?? identity;
  let fd: number | undefined;
  try {
    fd = fs.openSync(spawn_path, fs.constants.O_RDONLY | fs.constants.O_NONBLOCK | fs.constants.O_NOFOLLOW);
    const st = fs.fstatSync(fd, { bigint: true });
    const magic = Buffer.alloc(4);
    fs.readSync(fd, magic, 0, 4, 0);
    if (!st.isFile() || String(st.dev) !== expected.dev || String(st.ino) !== expected.ino ||
        !magic.equals(Buffer.from([0x7f, 0x45, 0x4c, 0x46]))) throw identity_error(identity.path);
    return { command: "/proc/self/fd/" + child_fd, fd };
  } catch {
    if (fd !== undefined) fs.closeSync(fd);
    throw identity_error(identity.path);
  }
}

export function verify_spawned_browser(pid: number, identity: BrowserLaunchIdentity): void {
  if (process.platform !== "linux") return;
  if (identity.launch_token && browser_systemd_scope_available()) {
    const name = browser_scope_name(identity.launch_token);
    if (name && !systemd_scopes.has(name)) {
      let alive = false;
      try {
        const stat = fs.readFileSync("/proc/" + pid + "/stat", "utf8");
        const state = stat.slice(stat.lastIndexOf(")") + 2).split(" ")[0];
        alive = state !== "Z" && state !== "X";
      } catch { /* exited */ }
      if (alive) {
        const existing = scope_cgroup(identity.launch_token!);
        if (existing) systemd_scopes.add(name);
        else if (!attached_scope_attempts.has(name)) {
          attached_scope_attempts.add(name);
          if (!attach_browser_systemd_scope(pid, identity)) {
            process.stderr.write("Warning: could not place the browser in a systemd scope; a mismatch kill will use the process tree and launch token only.\n");
          }
        }
      }
    }
  }
  // A wrapper can replace its own image between reading exe and reading cmdline; retry a short, bounded number of times.
  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      const actual = fs.statSync("/proc/" + pid + "/exe", { bigint: true });
      const dev = String(actual.dev);
      const ino = String(actual.ino);
      const candidates = identity.accepted.filter((candidate) => candidate.dev === dev && candidate.ino === ino);
      if (candidates.some((candidate) => candidate.script_path === undefined)) return;
      if (candidates.length > 0) {
        const argv = fs.readFileSync("/proc/" + pid + "/cmdline", "utf8").split("\0");
        if (candidates.some((candidate) =>
          candidate.script_index !== undefined
            ? argv[candidate.script_index] === candidate.script_path
            : argv.slice(1).includes(candidate.script_path!),
        )) return;
      }
    } catch {
      // Missing or unreadable /proc data fails closed below.
    }
  }
  kill_browser_process_tree(pid, identity.launch_token);
  throw new Error(BROWSER_IDENTITY_ERROR + " (" + identity.path + ") " + POST_SPAWN_MARK + ".");
}

export function is_browser_identity_error(err: unknown): boolean {
  return (err instanceof Error ? err.message : String(err)).includes(BROWSER_IDENTITY_ERROR);
}
