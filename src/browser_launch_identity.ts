import crypto from "node:crypto";
import fs from "node:fs";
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
}

export const BROWSER_IDENTITY_ERROR = "Browser launch refused: executable identity changed or could not be verified";

function identity_error(p: string): Error {
  return new Error(BROWSER_IDENTITY_ERROR + " (" + p + ").");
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

export function capture_browser_launch_identity(p: string): BrowserLaunchIdentity {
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
    return {
      ...root.identity,
      ...(process.platform === "linux" && shebang(root.content)
        ? { script_sha256: crypto.createHash("sha256").update(root.content).digest("hex") }
        : {}),
      accepted,
    };
  } catch (err) {
    if (err instanceof Error && err.message.startsWith(BROWSER_IDENTITY_ERROR)) throw err;
    throw identity_error(p);
  }
}

export function check_browser_before_spawn(identity: BrowserLaunchIdentity, spawn_path: string): void {
  try {
    const real = fs.realpathSync.native(spawn_path);
    const st = fs.statSync(real, { bigint: true });
    if (
      !st.isFile() ||
      spawn_path !== identity.path ||
      real !== identity.path ||
      String(st.dev) !== identity.dev ||
      String(st.ino) !== identity.ino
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
}

export function verify_spawned_browser(pid: number, identity: BrowserLaunchIdentity): void {
  if (process.platform !== "linux") return;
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
  try { process.kill(-pid, "SIGKILL"); } catch { /* already exited */ }
  try { process.kill(pid, "SIGKILL"); } catch { /* already exited */ }
  throw identity_error(identity.path);
}

export function is_browser_identity_error(err: unknown): boolean {
  return (err instanceof Error ? err.message : String(err)).includes(BROWSER_IDENTITY_ERROR);
}
