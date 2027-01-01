/**
 * AG-CR-033 foundation: relay API key in the operating system's secure storage.
 * Not wired into start-up yet; the "connect" command and the start-up lookup come later.
 *
 * - Linux: Secret Service through secret-tool (GNOME Keyring or KWallet). The key is passed on
 *   secret-tool's standard input, never as a command-line argument or environment variable.
 * - Each companion instance has its own key slot (attribute instance=<name>, default "default").
 * - Availability is probed with attributes that cannot match a stored relay key, so the probe
 *   does not read the real key.
 * - Before calling secret-tool, read-only Secret Service D-Bus calls check whether the keyring is locked without unlocking it.
 * - Every external command uses an absolute path and has a time limit.
 * - If no secure storage is available, saving is refused. There is no plain-file fallback.
 * - The key is never included in errors or status text.
 */
import { randomBytes } from "node:crypto";
import { spawn } from "node:child_process";
import { accessSync, constants, statSync } from "node:fs";

export const KEY_SERVICE = "browser-companion-mcp";
export const KEY_ACCOUNT = "relay-api-key";
export const DEFAULT_INSTANCE = "default";
export const MAX_KEY_LENGTH = 4096;

const INSTANCE_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;

export const COMMAND_TIMEOUT_MS = 4000;
const SECRET_TOOL_PATHS = ["/usr/bin/secret-tool", "/usr/local/bin/secret-tool"];
const BUSCTL_PATHS = ["/usr/bin/busctl", "/bin/busctl"];
const DBUS_SEND_PATHS = ["/usr/bin/dbus-send", "/bin/dbus-send"];
const SECRET_OBJECT_PATH = /^\/org\/freedesktop\/secrets(?:\/[A-Za-z0-9_]+)+$/;

export interface run_result { code: number | null; stdout: string; stderr: string; missing: boolean; timed_out?: boolean }
export type runner = (cmd: string, args: string[], stdin?: string) => Promise<run_result>;

export type storage_state = "secret-service" | "locked" | null;

export interface key_store_options {
  platform?: NodeJS.Platform;
  run?: runner;
  instance?: string;
  /** Override the executable-file check, for tests with a fake runner. */
  is_executable?: (executable_path: string) => boolean;
}

function executable_file(executable_path: string): boolean {
  try {
    if (!statSync(executable_path).isFile()) return false;
    accessSync(executable_path, constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

/** Resolve a command from a fixed list of absolute paths. Never search PATH. */
function resolve_command(paths: string[], opts: key_store_options): string | null {
  const check = opts.is_executable ?? executable_file;
  return paths.find((candidate) => check(candidate)) ?? null;
}

export function run_command_with_timeout(cmd: string, args: string[], stdin?: string, timeout_ms = COMMAND_TIMEOUT_MS): Promise<run_result> {
  return new Promise((resolve) => {
    let settled = false;
    const child = spawn(cmd, args, { stdio: ["pipe", "pipe", "pipe"], shell: false });
    let stdout = "", stderr = "";
    const finish = (result: run_result): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(result);
    };
    const timer = setTimeout(() => {
      child.kill("SIGKILL");
      child.stdin.destroy();
      child.stdout.destroy();
      child.stderr.destroy();
      // Discard any partial output, which may contain a secret.
      stdout = "";
      stderr = "";
      finish({ code: null, stdout: "", stderr: "", missing: false, timed_out: true });
    }, timeout_ms);
    child.stdout.on("data", (d) => { if (!settled) stdout += d; });
    child.stderr.on("data", (d) => { if (!settled) stderr += d; });
    child.on("error", (e: NodeJS.ErrnoException) => finish({ code: null, stdout, stderr, missing: e.code === "ENOENT" }));
    child.on("close", (code) => finish({ code, stdout, stderr, missing: false }));
    child.stdin.on("error", () => undefined);
    child.stdin.end(stdin ?? "");
  });
}

export const run_command: runner = (cmd, args, stdin) => run_command_with_timeout(cmd, args, stdin);

export class SecureStorageUnavailable extends Error {}

/** Remember a locked keyring for this process so later calls do not open the unlock prompt again. */
let locked_seen = false;

export function reset_locked_keyring_memory_for_tests(): void {
  locked_seen = false;
}

export function normalise_instance(instance: string | undefined): string {
  const name = instance === undefined || instance === "" ? DEFAULT_INSTANCE : instance;
  if (!INSTANCE_PATTERN.test(name)) {
    throw new Error("The companion instance name is not valid.");
  }
  return name;
}

export function key_attrs(instance?: string): string[] {
  return ["service", KEY_SERVICE, "account", KEY_ACCOUNT, "instance", normalise_instance(instance)];
}

function check_key(key: string): void {
  if (!key) throw new Error("The relay API key is empty.");
  if (/\s/.test(key)) throw new Error("The relay API key contains whitespace.");
  if (key.length > MAX_KEY_LENGTH) throw new Error("The relay API key is longer than 4096 characters.");
}

function looks_locked(result: run_result): boolean {
  const text = (result.stderr + "\n" + result.stdout).toLowerCase();
  return text.includes("locked") || text.includes("unlock");
}

/** Attributes that cannot match a stored relay key, so the probe never reads the real key. */
function probe_attrs(): string[] {
  return ["service", KEY_SERVICE, "account", "relay-api-key-availability-probe", "probe", randomBytes(16).toString("hex")];
}

interface dbus_client {
  command: string;
  busctl: boolean;
}

function resolve_dbus(opts: key_store_options): dbus_client | null {
  const busctl = resolve_command(BUSCTL_PATHS, opts);
  if (busctl) return { command: busctl, busctl: true };
  const dbus_send = resolve_command(DBUS_SEND_PATHS, opts);
  if (dbus_send) return { command: dbus_send, busctl: false };
  return null;
}

/** Read-only Secret Service calls. None of these requests an unlock or returns a secret. */
async function read_only_dbus(client: dbus_client, run: runner, method: "alias" | "locked" | "search", value: string[] = []): Promise<string | null> {
  const destination = "org.freedesktop.secrets";
  const root = "/org/freedesktop/secrets";
  let object_path = root;
  let iface = "org.freedesktop.Secret.Service";
  let name = "";
  let bus_args: string[] = [];
  let send_args: string[] = [];
  if (method === "alias") {
    name = "ReadAlias";
    bus_args = ["s", "default"];
    send_args = ["string:default"];
  } else if (method === "locked") {
    object_path = value[0];
    iface = "org.freedesktop.DBus.Properties";
    name = "Get";
    bus_args = ["ss", "org.freedesktop.Secret.Collection", "Locked"];
    send_args = ["string:org.freedesktop.Secret.Collection", "string:Locked"];
  } else {
    name = "SearchItems";
    bus_args = ["a{ss}", String(value.length / 2), ...value];
    send_args = ["dict:string:string:" + value.join(",")];
  }
  const args = client.busctl
    ? ["--user", "--no-pager", "call", destination, object_path, iface, name, ...bus_args]
    : ["--session", "--print-reply", "--dest=" + destination, object_path, iface + "." + name, ...send_args];
  const result = await run(client.command, args);
  return result.code === 0 && !result.timed_out && !result.missing ? result.stdout.trim() : null;
}

async function check_default_collection(opts: key_store_options): Promise<storage_state> {
  const client = resolve_dbus(opts);
  if (!client) return null;
  const run = opts.run ?? run_command;
  const alias = await read_only_dbus(client, run, "alias");
  if (alias === null) return null;
  const alias_match = client.busctl
    ? /^o "([^"]+)"$/.exec(alias)
    : /^method return[^\n]*\n\s*object path "([^"]+)"$/.exec(alias);
  if (!alias_match || !SECRET_OBJECT_PATH.test(alias_match[1])) return null;
  const locked = await read_only_dbus(client, run, "locked", [alias_match[1]]);
  if (locked === null) return null;
  const locked_match = client.busctl
    ? /^v b (true|false)$/.exec(locked)
    : /^method return[^\n]*\n\s*variant\s+boolean (true|false)$/.exec(locked);
  if (!locked_match) return null;
  if (locked_match[1] === "true") {
    locked_seen = true;
    return "locked";
  }
  return "secret-service";
}

function parse_search_output(output: string, busctl: boolean): [string[], string[]] | null {
  if (busctl) {
    if (!output.startsWith("aoao ")) return null;
    const parts = output.slice(5).trim().split(/\s+/);
    let index = 0;
    const read_array = (): string[] | null => {
      const count_text = parts[index++];
      if (count_text === undefined || !/^\d+$/.test(count_text)) return null;
      const items: string[] = [];
      for (let i = 0; i < Number(count_text); i++) {
        const item = parts[index++];
        if (item === undefined || !/^"[^"]+"$/.test(item)) return null;
        items.push(item.slice(1, -1));
      }
      return items;
    };
    const first = read_array();
    const second = read_array();
    return first && second && index === parts.length ? [first, second] : null;
  }
  const lines = output.split("\n").map((line) => line.trim());
  if (!lines.shift()?.startsWith("method return")) return null;
  const arrays: string[][] = [];
  let current: string[] | null = null;
  for (const line of lines) {
    if (!line) continue;
    if (!current && line === "array [") {
      current = [];
    } else if (current && line === "]") {
      arrays.push(current);
      current = null;
    } else if (current) {
      const item = /^object path "([^"]+)"$/.exec(line);
      if (!item) return null;
      current.push(item[1]);
    } else {
      return null;
    }
  }
  return !current && arrays.length === 2 ? [arrays[0], arrays[1]] : null;
}

/** SearchItems separates unlocked and locked matches without unlocking either. */
async function check_item_lock(opts: key_store_options, instance?: string, attrs?: string[]): Promise<storage_state> {
  const client = resolve_dbus(opts);
  if (!client) return null;
  const output = await read_only_dbus(client, opts.run ?? run_command, "search", attrs ?? key_attrs(instance));
  if (output === null) return null;
  const parsed = parse_search_output(output, client.busctl);
  if (!parsed) return null;
  const [unlocked, locked] = parsed;
  if (![...unlocked, ...locked].every((item) => SECRET_OBJECT_PATH.test(item))) return null;
  if (locked.length > 0) {
    locked_seen = true;
    return "locked";
  }
  return "secret-service";
}

/** Which secure storage backend this platform can use, locked, or null when none is available. */
export async function detect_secure_storage(opts: key_store_options = {}): Promise<storage_state> {
  const platform = opts.platform ?? process.platform;
  const run = opts.run ?? run_command;
  if (platform !== "linux") return null; // macOS Keychain and Windows Credential Manager are not built yet.
  if (locked_seen) return "locked";
  const secret_tool = resolve_command(SECRET_TOOL_PATHS, opts);
  if (!secret_tool) return null;
  const probe_version = await run(secret_tool, ["--version"]);
  if (probe_version.missing || probe_version.timed_out) return null;
  const state = await check_default_collection(opts);
  if (state !== "secret-service") return state;
  // A locked or missing session bus means the keyring cannot be reached.
  const lookup = await run(secret_tool, ["lookup", ...probe_attrs()]);
  if (lookup.timed_out || lookup.missing) return null;
  if (looks_locked(lookup)) {
    locked_seen = true;
    return "locked";
  }
  // Not found exits 1 with no message; a missing session bus also fails, with a message.
  if (lookup.code === 0) return "secret-service";
  if (lookup.code === 1 && !lookup.stderr.trim()) return "secret-service";
  return null;
}

/** K1/K2-safe Secret Service check for any attribute set: checks collection + item lock without unlocking, resolves fixed secret-tool path. */
export async function prepare_storage_for_attrs(
  opts: key_store_options,
  attrs: string[],
): Promise<{ state: storage_state; secret_tool: string | null }> {
  let state = await detect_secure_storage(opts);
  if (state === "secret-service") state = await check_item_lock(opts, opts.instance, attrs);
  const secret_tool = state === "secret-service" ? resolve_command(SECRET_TOOL_PATHS, opts) : null;
  if (state === "secret-service" && !secret_tool) state = null;
  return { state, secret_tool };
}

async function prepare_storage(opts: key_store_options, instance: string): Promise<{ state: storage_state; secret_tool: string | null }> {
  return prepare_storage_for_attrs(opts, key_attrs(instance));
}

function unavailable_message(state: storage_state): string {
  if (state === "locked") {
    return "The keyring is locked, so the relay API key was not saved. Nothing was written to a file.";
  }
  return "No supported secure storage is available, so the relay API key was not saved. Nothing was written to a file.";
}

export async function save_relay_key(key: string, opts: key_store_options = {}): Promise<void> {
  const trimmed = key.trim();
  check_key(trimmed);
  const instance = normalise_instance(opts.instance);
  const run = opts.run ?? run_command;
  const { state, secret_tool } = await prepare_storage(opts, instance);
  if (state !== "secret-service" || !secret_tool) throw new SecureStorageUnavailable(unavailable_message(state));
  const res = await run(secret_tool, ["store", "--label", "Browser Companion relay API key", ...key_attrs(instance)], trimmed);
  if (res.timed_out) throw new Error("Saving the relay API key to secure storage timed out.");
  if (looks_locked(res)) {
    locked_seen = true;
    throw new SecureStorageUnavailable(unavailable_message("locked"));
  }
  if (res.code !== 0) throw new Error("Saving the relay API key to secure storage failed.");
}

export async function load_relay_key(opts: key_store_options = {}): Promise<string | undefined> {
  const instance = normalise_instance(opts.instance);
  const run = opts.run ?? run_command;
  const { state, secret_tool } = await prepare_storage(opts, instance);
  if (state !== "secret-service" || !secret_tool) return undefined;
  const res = await run(secret_tool, ["lookup", ...key_attrs(instance)]);
  if (res.timed_out) return undefined;
  if (looks_locked(res)) {
    locked_seen = true;
    return undefined;
  }
  const key = res.stdout.replace(/\r?\n$/, "");
  return res.code === 0 && key ? key : undefined;
}

export async function delete_relay_key(opts: key_store_options = {}): Promise<boolean> {
  const instance = normalise_instance(opts.instance);
  const run = opts.run ?? run_command;
  const { state, secret_tool } = await prepare_storage(opts, instance);
  if (state !== "secret-service" || !secret_tool) return false;
  const res = await run(secret_tool, ["clear", ...key_attrs(instance)]);
  if (looks_locked(res)) {
    locked_seen = true;
    return false;
  }
  return res.code === 0;
}

/** Status text that never reveals the key, not even partly. Names the instance it describes. */
export async function relay_key_status(opts: key_store_options = {}): Promise<string> {
  const instance = normalise_instance(opts.instance);
  const state = await detect_secure_storage(opts);
  if (state === "locked") return `instance ${instance}: keyring locked`;
  if (state !== "secret-service") return `instance ${instance}: secure storage unavailable`;
  return (await load_relay_key(opts)) ? `instance ${instance}: key saved` : `instance ${instance}: no key saved`;
}

/**
 * Reads a key without showing it. From a terminal it turns echo off; when standard input is not a
 * terminal (unattended use) it reads one line from standard input. Never takes the key as an argument.
 */
export async function read_secret_hidden(prompt_text: string, input: NodeJS.ReadStream = process.stdin, output: NodeJS.WriteStream = process.stderr): Promise<string> {
  if (!input.isTTY) {
    let data = "";
    for await (const chunk of input) { data += chunk; if (data.includes("\n")) break; }
    return data.split(/\r?\n/)[0].trim();
  }
  output.write(prompt_text);
  return new Promise((resolve, reject) => {
    let buf = "";
    const was_raw = input.isRaw;
    input.setRawMode(true);
    input.resume();
    const done = (err?: Error) => {
      input.setRawMode(Boolean(was_raw));
      input.pause();
      input.off("data", on_data);
      output.write("\n");
      if (err) reject(err); else resolve(buf.trim());
    };
    const on_data = (d: Buffer) => {
      for (const ch of d.toString("utf8")) {
        if (ch === "\r" || ch === "\n") return done();
        if (ch === "\u0003") return done(new Error("Cancelled."));
        if (ch === "\u007f" || ch === "\b") buf = buf.slice(0, -1);
        else buf += ch;
      }
    };
    input.on("data", on_data);
  });
}
