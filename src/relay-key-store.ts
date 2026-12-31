/**
 * AG-CR-033 foundation: relay API key in the operating system's secure storage.
 * Not wired into start-up yet; the "connect" command and the start-up lookup come later.
 *
 * - Linux: Secret Service through secret-tool (GNOME Keyring or KWallet). The key is passed on
 *   secret-tool's standard input, never as a command-line argument or environment variable.
 * - Each companion instance has its own key slot (attribute instance=<name>, default "default").
 * - Availability is probed with attributes that cannot match a stored relay key, so the probe
 *   does not read the real key.
 * - If no secure storage is available, saving is refused. There is no plain-file fallback.
 * - The key is never included in errors or status text.
 */
import { randomBytes } from "node:crypto";
import { spawn } from "node:child_process";

export const KEY_SERVICE = "browser-companion-mcp";
export const KEY_ACCOUNT = "relay-api-key";
export const DEFAULT_INSTANCE = "default";
export const MAX_KEY_LENGTH = 4096;

const INSTANCE_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;

export interface run_result { code: number | null; stdout: string; stderr: string; missing: boolean }
export type runner = (cmd: string, args: string[], stdin?: string) => Promise<run_result>;

export type storage_state = "secret-service" | "locked" | null;

export interface key_store_options {
  platform?: NodeJS.Platform;
  run?: runner;
  instance?: string;
}

export const run_command: runner = (cmd, args, stdin) =>
  new Promise((resolve) => {
    const child = spawn(cmd, args, { stdio: ["pipe", "pipe", "pipe"] });
    let stdout = "", stderr = "";
    child.stdout.on("data", (d) => { stdout += d; });
    child.stderr.on("data", (d) => { stderr += d; });
    child.on("error", (e: NodeJS.ErrnoException) => resolve({ code: null, stdout, stderr, missing: e.code === "ENOENT" }));
    child.on("close", (code) => resolve({ code, stdout, stderr, missing: false }));
    child.stdin.on("error", () => undefined);
    child.stdin.end(stdin ?? "");
  });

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

/** Which secure storage backend this platform can use, locked, or null when none is available. */
export async function detect_secure_storage(opts: key_store_options = {}): Promise<storage_state> {
  const platform = opts.platform ?? process.platform;
  const run = opts.run ?? run_command;
  if (platform !== "linux") return null; // macOS Keychain and Windows Credential Manager are not built yet.
  if (locked_seen) return "locked";
  const probe_version = await run("secret-tool", ["--version"]);
  if (probe_version.missing) return null;
  // A locked or missing session bus means the keyring cannot be reached.
  const lookup = await run("secret-tool", ["lookup", ...probe_attrs()]);
  if (looks_locked(lookup)) {
    locked_seen = true;
    return "locked";
  }
  // Not found exits 1 with no message; a missing session bus also fails, with a message.
  if (lookup.code === 0) return "secret-service";
  if (lookup.code === 1 && !lookup.stderr.trim()) return "secret-service";
  return null;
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
  const state = await detect_secure_storage(opts);
  if (state !== "secret-service") throw new SecureStorageUnavailable(unavailable_message(state));
  const res = await run("secret-tool", ["store", "--label", "Browser Companion relay API key", ...key_attrs(instance)], trimmed);
  if (looks_locked(res)) {
    locked_seen = true;
    throw new SecureStorageUnavailable(unavailable_message("locked"));
  }
  if (res.code !== 0) throw new Error("Saving the relay API key to secure storage failed.");
}

export async function load_relay_key(opts: key_store_options = {}): Promise<string | undefined> {
  const instance = normalise_instance(opts.instance);
  const run = opts.run ?? run_command;
  if ((await detect_secure_storage(opts)) !== "secret-service") return undefined;
  const res = await run("secret-tool", ["lookup", ...key_attrs(instance)]);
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
  if ((await detect_secure_storage(opts)) !== "secret-service") return false;
  const res = await run("secret-tool", ["clear", ...key_attrs(instance)]);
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
