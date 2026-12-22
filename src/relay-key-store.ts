/**
 * AG-CR-033 foundation: relay API key in the operating system's secure storage.
 * Not wired into start-up yet; the "connect" command and the start-up lookup come later.
 *
 * - Linux: Secret Service through secret-tool (GNOME Keyring or KWallet). The key is passed on
 *   secret-tool's standard input, never as a command-line argument or environment variable.
 * - If no secure storage is available, saving is refused. There is no plain-file fallback.
 * - The key is never included in errors or status text.
 */
import { spawn } from "node:child_process";

export const KEY_ATTRS = ["service", "browser-companion-mcp", "account", "relay-api-key"] as const;

export interface RunResult { code: number | null; stdout: string; stderr: string; missing: boolean }
export type Runner = (cmd: string, args: string[], stdin?: string) => Promise<RunResult>;

export const runCommand: Runner = (cmd, args, stdin) =>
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

function checkKey(key: string): void {
  if (!key || /\s/.test(key) || key.length > 4096) throw new Error("The relay API key is empty or contains whitespace.");
}

/** Which secure storage backend this platform can use, or null when none is available. */
export async function detectSecureStorage(platform: NodeJS.Platform = process.platform, run: Runner = runCommand): Promise<"secret-service" | null> {
  if (platform !== "linux") return null; // macOS Keychain and Windows Credential Manager are not built yet.
  const probe = await run("secret-tool", ["--version"]);
  if (probe.missing) return null;
  // A locked or missing session bus means the keyring cannot be reached.
  const lookup = await run("secret-tool", ["lookup", ...KEY_ATTRS]);
  // Not found exits 1 with no message; a missing or locked session bus also fails, with a message.
  if (lookup.code !== 0 && !(lookup.code === 1 && !lookup.stderr.trim())) return null;
  return "secret-service";
}

export async function saveRelayKey(key: string, opts: { platform?: NodeJS.Platform; run?: Runner } = {}): Promise<void> {
  checkKey(key.trim());
  const run = opts.run ?? runCommand;
  if ((await detectSecureStorage(opts.platform, run)) !== "secret-service") {
    throw new SecureStorageUnavailable("No supported secure storage is available, so the relay API key was not saved. Nothing was written to a file.");
  }
  const res = await run("secret-tool", ["store", "--label", "Browser Companion relay API key", ...KEY_ATTRS], key.trim());
  if (res.code !== 0) throw new Error("Saving the relay API key to secure storage failed.");
}

export async function loadRelayKey(opts: { platform?: NodeJS.Platform; run?: Runner } = {}): Promise<string | undefined> {
  const run = opts.run ?? runCommand;
  if ((await detectSecureStorage(opts.platform, run)) !== "secret-service") return undefined;
  const res = await run("secret-tool", ["lookup", ...KEY_ATTRS]);
  const key = res.stdout.replace(/\r?\n$/, "");
  return res.code === 0 && key ? key : undefined;
}

export async function deleteRelayKey(opts: { platform?: NodeJS.Platform; run?: Runner } = {}): Promise<boolean> {
  const run = opts.run ?? runCommand;
  if ((await detectSecureStorage(opts.platform, run)) !== "secret-service") return false;
  const res = await run("secret-tool", ["clear", ...KEY_ATTRS]);
  return res.code === 0;
}

/** Status text that never reveals the key, not even partly. */
export async function relayKeyStatus(opts: { platform?: NodeJS.Platform; run?: Runner } = {}): Promise<string> {
  if ((await detectSecureStorage(opts.platform, opts.run)) !== "secret-service") return "secure storage unavailable";
  return (await loadRelayKey(opts)) ? "key saved" : "no key saved";
}

/**
 * Reads a key without showing it. From a terminal it turns echo off; when standard input is not a
 * terminal (unattended use) it reads one line from standard input. Never takes the key as an argument.
 */
export async function readSecretHidden(promptText: string, input: NodeJS.ReadStream = process.stdin, output: NodeJS.WriteStream = process.stderr): Promise<string> {
  if (!input.isTTY) {
    let data = "";
    for await (const chunk of input) { data += chunk; if (data.includes("\n")) break; }
    return data.split(/\r?\n/)[0].trim();
  }
  output.write(promptText);
  return new Promise((resolve, reject) => {
    let buf = "";
    const wasRaw = input.isRaw;
    input.setRawMode(true);
    input.resume();
    const done = (err?: Error) => {
      input.setRawMode(Boolean(wasRaw));
      input.pause();
      input.off("data", onData);
      output.write("\n");
      if (err) reject(err); else resolve(buf.trim());
    };
    const onData = (d: Buffer) => {
      for (const ch of d.toString("utf8")) {
        if (ch === "\r" || ch === "\n") return done();
        if (ch === "\u0003") return done(new Error("Cancelled."));
        if (ch === "\u007f" || ch === "\b") buf = buf.slice(0, -1);
        else buf += ch;
      }
    };
    input.on("data", onData);
  });
}
