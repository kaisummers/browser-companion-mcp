/**
 * AG-CR-131: Chromium Native Messaging host, manifest installer, and authenticated local IPC
 * for the opt-in Browser Companion User Session Bridge extension.
 *
 * H3 security guarantees:
 * - Zero open TCP ports: Chromium launches this host over stdin/stdout with 4-byte UInt32LE
 *   length-prefixed JSON framing and verifies extension identity via pinned allowed_origins.
 * - Deterministic extension ID derivation from MV3 manifest "key" (Chromium SHA-256 a-p algorithm).
 * - Strict 0700 directory / 0600 file permissions on manifests and Unix sockets; rejects
 *   world-writable host binaries on POSIX.
 * - Authenticated host<->MCP local IPC over 0600 Unix domain socket (POSIX) or Windows named pipe
 *   with a per-session 256-bit CSPRNG token verified in constant time.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import type { Readable, Writable } from "node:stream";
import {
  constant_time_equal,
  type ApprovedTabDescriptor,
  type UserBrowserSessionManager,
  type UserSessionBridgeAdapter,
  type UserSessionScope,
} from "./user_browser_session.js";

export const NATIVE_HOST_NAME = "com.kaisummers.browser_companion_mcp";
export const MAX_NATIVE_MESSAGE_BYTES = 1024 * 1024; // Chrome native messaging 1 MiB host limit
export const CHROME_EXTENSION_ID_RE = /^[a-p]{32}$/;

export type NativeHostBrowser = "chrome" | "brave" | "edge" | "chromium";

export interface NativeHostManifest {
  name: string;
  description: string;
  path: string;
  type: "stdio";
  allowed_origins: string[];
}

export interface NativeIncomingMessage {
  type: string;
  id?: string;
  request_id?: string;
  confirmation_code?: string;
  tab_ids?: number[];
  tabs?: ApprovedTabDescriptor[];
  tab_id?: number;
  removed_tab_id?: number;
  added_tab_id?: number;
  user_clicked_accept?: boolean;
  grant_id?: string;
  ok?: boolean;
  result?: unknown;
  error?: string;
  url?: string;
}

/**
 * H3: Derive Chromium's deterministic 32-character extension ID (alphabet a-p)
 * from the base64 DER public key in manifest.json's "key" field.
 */
export function derive_chromium_extension_id_from_key(base64_public_key: string): string {
  const clean = base64_public_key.replace(/\s+/g, "");
  if (!clean) {
    throw new Error("manifest key must be a non-empty base64 string");
  }
  const der = Buffer.from(clean, "base64");
  if (der.length < 32) {
    throw new Error("manifest key DER payload is too short");
  }
  const hash = crypto.createHash("sha256").update(der).digest();
  let out = "";
  for (let i = 0; i < 16; i++) {
    const byte = hash[i];
    out += String.fromCharCode(97 + (byte >> 4));
    out += String.fromCharCode(97 + (byte & 0x0f));
  }
  return out;
}

/** Encode a JSON payload into Chromium Native Messaging format: 4-byte UInt32LE length + UTF-8 JSON. */
export function encode_native_message(payload: unknown): Buffer {
  const json_bytes = Buffer.from(JSON.stringify(payload), "utf8");
  if (json_bytes.length > MAX_NATIVE_MESSAGE_BYTES) {
    throw new Error(`Native message exceeds ${MAX_NATIVE_MESSAGE_BYTES} byte limit (${json_bytes.length} bytes)`);
  }
  const header = Buffer.alloc(4);
  header.writeUInt32LE(json_bytes.length, 0);
  return Buffer.concat([header, json_bytes]);
}

/** Incremental frame reader for Chromium Native Messaging 4-byte UInt32LE length-prefixed JSON streams. */
export class NativeMessageFrameReader {
  private buffer: Buffer<ArrayBufferLike> = Buffer.alloc(0);

  push(chunk: Buffer): unknown[] {
    this.buffer = this.buffer.length === 0 ? chunk : Buffer.concat([this.buffer, chunk]);
    const messages: unknown[] = [];

    while (this.buffer.length >= 4) {
      const frame_length = this.buffer.readUInt32LE(0);
      if (frame_length === 0 || frame_length > MAX_NATIVE_MESSAGE_BYTES) {
        this.buffer = Buffer.alloc(0);
        throw new Error(`Invalid native message frame length: ${frame_length}`);
      }
      if (this.buffer.length < 4 + frame_length) {
        break;
      }
      const body = this.buffer.subarray(4, 4 + frame_length).toString("utf8");
      this.buffer = this.buffer.subarray(4 + frame_length);
      messages.push(JSON.parse(body));
    }

    return messages;
  }
}

/** Build a Chromium Native Messaging host manifest with OS-verified pinned allowed_origins. */
export function build_native_host_manifest(input: {
  host_path: string;
  extension_ids: string[];
}): NativeHostManifest {
  const host_path = input.host_path.trim();
  if (!host_path) {
    throw new Error("host_path is required for Native Messaging manifest.");
  }
  if (!Array.isArray(input.extension_ids) || input.extension_ids.length === 0) {
    throw new Error("At least one 32-character Chromium extension ID is required.");
  }
  const allowed_origins: string[] = [];
  for (const raw_id of input.extension_ids) {
    const clean_id = raw_id.trim();
    if (!CHROME_EXTENSION_ID_RE.test(clean_id)) {
      throw new Error(`Invalid Chromium extension ID "${raw_id}" (expected 32 characters a-p).`);
    }
    const origin = `chrome-extension://${clean_id}/`;
    if (!allowed_origins.includes(origin)) {
      allowed_origins.push(origin);
    }
  }
  return {
    name: NATIVE_HOST_NAME,
    description: "Browser Companion MCP opt-in user-browser session bridge (local Native Messaging host)",
    path: host_path,
    type: "stdio",
    allowed_origins,
  };
}

/** Return standard per-user Native Messaging manifest paths for supported Chromium-family browsers. */
export function get_native_host_manifest_paths(
  platform: NodeJS.Platform = process.platform,
  browsers: NativeHostBrowser[] = ["chrome", "brave", "edge", "chromium"],
  home_dir: string = os.homedir(),
): Array<{ browser: NativeHostBrowser; manifest_path: string; registry_key?: string }> {
  const filename = `${NATIVE_HOST_NAME}.json`;
  const results: Array<{ browser: NativeHostBrowser; manifest_path: string; registry_key?: string }> = [];

  for (const browser of browsers) {
    if (platform === "linux") {
      const config_root = process.env.XDG_CONFIG_HOME || path.join(home_dir, ".config");
      const dir_map: Record<NativeHostBrowser, string> = {
        chrome: path.join(config_root, "google-chrome", "NativeMessagingHosts"),
        brave: path.join(config_root, "BraveSoftware", "Brave-Browser", "NativeMessagingHosts"),
        edge: path.join(config_root, "microsoft-edge", "NativeMessagingHosts"),
        chromium: path.join(config_root, "chromium", "NativeMessagingHosts"),
      };
      results.push({ browser, manifest_path: path.join(dir_map[browser], filename) });
    } else if (platform === "darwin") {
      const app_support = path.join(home_dir, "Library", "Application Support");
      const dir_map: Record<NativeHostBrowser, string> = {
        chrome: path.join(app_support, "Google", "Chrome", "NativeMessagingHosts"),
        brave: path.join(app_support, "BraveSoftware", "Brave-Browser", "NativeMessagingHosts"),
        edge: path.join(app_support, "Microsoft Edge", "NativeMessagingHosts"),
        chromium: path.join(app_support, "Chromium", "NativeMessagingHosts"),
      };
      results.push({ browser, manifest_path: path.join(dir_map[browser], filename) });
    } else if (platform === "win32") {
      const local_app_data = process.env.LOCALAPPDATA || path.join(home_dir, "AppData", "Local");
      const manifest_path = path.join(local_app_data, "browser-companion-mcp", filename);
      const reg_map: Record<NativeHostBrowser, string> = {
        chrome: `HKCU\\Software\\Google\\Chrome\\NativeMessagingHosts\\${NATIVE_HOST_NAME}`,
        brave: `HKCU\\Software\\BraveSoftware\\Brave-Browser\\NativeMessagingHosts\\${NATIVE_HOST_NAME}`,
        edge: `HKCU\\Software\\Microsoft\\Edge\\NativeMessagingHosts\\${NATIVE_HOST_NAME}`,
        chromium: `HKCU\\Software\\Chromium\\NativeMessagingHosts\\${NATIVE_HOST_NAME}`,
      };
      results.push({ browser, manifest_path, registry_key: reg_map[browser] });
    }
  }

  return results;
}

/**
 * H3: Write the Native Messaging host manifest with strict 0700 dir / 0600 file permissions.
 * Refuses world-writable host binaries on POSIX if the path exists locally.
 */
export function install_native_host_manifest(input: {
  host_path: string;
  extension_ids: string[];
  browsers?: NativeHostBrowser[];
  platform?: NodeJS.Platform;
  home_dir?: string;
}): { written: string[]; manifest: NativeHostManifest; windows_registry_hints: string[] } {
  const effective_platform = input.platform ?? process.platform;
  if (effective_platform !== "win32" && fs.existsSync(input.host_path)) {
    const stat = fs.statSync(input.host_path);
    if ((stat.mode & 0o002) !== 0) {
      throw new Error(`Refusing world-writable Native Messaging host binary: ${input.host_path}`);
    }
  }

  const manifest = build_native_host_manifest({
    host_path: input.host_path,
    extension_ids: input.extension_ids,
  });
  const targets = get_native_host_manifest_paths(effective_platform, input.browsers, input.home_dir);
  const written: string[] = [];
  const windows_registry_hints: string[] = [];
  const content = JSON.stringify(manifest, null, 2) + "\n";

  for (const target of targets) {
    const dir = path.dirname(target.manifest_path);
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    if (effective_platform !== "win32") {
      try { fs.chmodSync(dir, 0o700); } catch { /* ignore if non-owned parent */ }
    }
    fs.writeFileSync(target.manifest_path, content, { encoding: "utf8", mode: 0o600 });
    if (effective_platform !== "win32") {
      fs.chmodSync(target.manifest_path, 0o600);
    }
    if (!written.includes(target.manifest_path)) {
      written.push(target.manifest_path);
    }
    if (target.registry_key) {
      windows_registry_hints.push(`reg add "${target.registry_key}" /ve /t REG_SZ /d "${target.manifest_path}" /f`);
    }
  }

  return { written, manifest, windows_registry_hints };
}

/**
 * H3: Authenticated local IPC endpoint between Native Messaging host and MCP server.
 * Uses 0700 dir + 0600 Unix domain socket on POSIX (or Windows named pipe on win32)
 * with a per-session 256-bit CSPRNG token stored in a 0600 token file and verified in constant time.
 */
export function resolve_native_ipc_endpoint(runtime_dir: string, session_id: string, platform: NodeJS.Platform = process.platform): string {
  const safe_id = session_id.replace(/[^a-zA-Z0-9_-]/g, "").slice(0, 32) || "default";
  if (platform === "win32") {
    return `\\\\.\\pipe\\browser-companion-mcp-ubs-${safe_id}`;
  }
  return path.join(runtime_dir, `ubs-${safe_id}.sock`);
}

export class NativeIpcServer {
  private readonly socket_path: string;
  private readonly token_path: string;
  private readonly token: string;
  private server: net.Server | null = null;

  constructor(private readonly runtime_dir: string, session_id: string) {
    fs.mkdirSync(runtime_dir, { recursive: true, mode: 0o700 });
    if (process.platform !== "win32") {
      fs.chmodSync(runtime_dir, 0o700);
    }
    this.socket_path = resolve_native_ipc_endpoint(runtime_dir, session_id);
    this.token = crypto.randomBytes(32).toString("hex"); // 256-bit CSPRNG token
    this.token_path = path.join(runtime_dir, `ubs-${session_id.replace(/[^a-zA-Z0-9_-]/g, "").slice(0, 32) || "default"}.token`);
    fs.writeFileSync(this.token_path, this.token + "\n", { encoding: "utf8", mode: 0o600 });
    if (process.platform !== "win32") {
      fs.chmodSync(this.token_path, 0o600);
    }
  }

  get_endpoint(): { socket_path: string; token_path: string } {
    return { socket_path: this.socket_path, token_path: this.token_path };
  }

  async start(on_message: (msg: Record<string, unknown>) => Promise<Record<string, unknown>> | Record<string, unknown>): Promise<void> {
    if (process.platform !== "win32" && fs.existsSync(this.socket_path)) {
      fs.unlinkSync(this.socket_path);
    }
    const server = net.createServer((socket) => {
      let authenticated = false;
      let buf = "";
      socket.on("data", (chunk) => {
        buf += chunk.toString("utf8");
        let idx: number;
        while ((idx = buf.indexOf("\n")) !== -1) {
          const line = buf.slice(0, idx).trim();
          buf = buf.slice(idx + 1);
          if (!line) continue;
          let parsed: Record<string, unknown>;
          try {
            parsed = JSON.parse(line) as Record<string, unknown>;
          } catch {
            socket.end(JSON.stringify({ ok: false, error: "invalid_json" }) + "\n");
            return;
          }
          if (!authenticated) {
            const candidate = typeof parsed.token === "string" ? parsed.token : "";
            if (parsed.type !== "auth" || !constant_time_equal(candidate, this.token)) {
              socket.end(JSON.stringify({ ok: false, error: "unauthorized_ipc_token" }) + "\n");
              return;
            }
            authenticated = true;
            socket.write(JSON.stringify({ ok: true, type: "auth_ok" }) + "\n");
            continue;
          }
          void Promise.resolve(on_message(parsed))
            .then((reply) => socket.write(JSON.stringify(reply) + "\n"))
            .catch((err: Error) => socket.write(JSON.stringify({ ok: false, error: err.message }) + "\n"));
        }
      });
    });

    await new Promise<void>((resolve, reject) => {
      server.once("error", reject);
      server.listen(this.socket_path, () => resolve());
    });
    if (process.platform !== "win32") {
      fs.chmodSync(this.socket_path, 0o600);
    }
    this.server = server;
  }

  async stop(): Promise<void> {
    if (this.server) {
      const srv = this.server;
      this.server = null;
      await new Promise<void>((resolve) => srv.close(() => resolve()));
    }
    try { if (process.platform !== "win32" && fs.existsSync(this.socket_path)) fs.unlinkSync(this.socket_path); } catch { /* ignore */ }
    try { if (fs.existsSync(this.token_path)) fs.unlinkSync(this.token_path); } catch { /* ignore */ }
  }
}

interface PendingRpc {
  resolve: (value: unknown) => void;
  reject: (err: Error) => void;
  timer: ReturnType<typeof setTimeout>;
}

/**
 * Bidirectional Native Messaging host implementing UserSessionBridgeAdapter over stdin/stdout.
 * Zero open TCP ports; extension identity is enforced by Chromium via allowed_origins.
 */
export class NativeMessagingHost implements UserSessionBridgeAdapter {
  readonly transport = "native_messaging" as const;
  private readonly input: Readable;
  private readonly output: Writable;
  private readonly manager: UserBrowserSessionManager;
  private readonly frame_reader = new NativeMessageFrameReader();
  private readonly pending_rpc = new Map<string, PendingRpc>();
  private next_rpc_id = 1;
  private closed = false;

  constructor(options: {
    input: Readable;
    output: Writable;
    manager: UserBrowserSessionManager;
  }) {
    this.input = options.input;
    this.output = options.output;
    this.manager = options.manager;
  }

  start(): void {
    this.manager.set_bridge(this);
    this.input.on("data", (chunk: Buffer) => {
      try {
        const frames = this.frame_reader.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
        for (const frame of frames) {
          void this.handle_incoming(frame as NativeIncomingMessage);
        }
      } catch (err) {
        this.send_message({ type: "error", error: (err as Error).message });
      }
    });
    this.input.on("end", () => {
      void this.close();
    });
  }

  async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    for (const [id, pending] of this.pending_rpc.entries()) {
      clearTimeout(pending.timer);
      pending.reject(new Error("Native Messaging host closed"));
      this.pending_rpc.delete(id);
    }
    await this.manager.end_user_browser_session();
    if (this.manager.get_bridge() === this) {
      this.manager.set_bridge(null);
    }
  }

  send_message(payload: Record<string, unknown>): void {
    if (this.closed) return;
    this.output.write(encode_native_message(payload));
  }

  notify_join_request(payload: {
    request_id: string;
    nonce: string;
    agent_id: string;
    reason?: string;
    scope: UserSessionScope;
    ttl_seconds: number;
    confirmation_code: string;
    challenge_expires_at: string;
  }): void {
    this.send_message({ type: "join_request", ...payload });
  }

  send_cdp_command(tab_id: number, method: string, params?: Record<string, unknown>): Promise<unknown> {
    return this.call_extension("cdp_command", { tab_id, method, params: params ?? {} });
  }

  async get_tab_url(tab_id: number): Promise<string | undefined> {
    const res = (await this.call_extension("get_tab_url", { tab_id })) as { url?: string } | undefined;
    return typeof res?.url === "string" ? res.url : undefined;
  }

  detach_tab(tab_id: number): void {
    this.send_message({ type: "detach_tab", tab_id });
  }

  private call_extension(type: string, payload: Record<string, unknown>, timeout_ms = 15_000): Promise<unknown> {
    if (this.closed) {
      return Promise.reject(new Error("Native Messaging host is closed"));
    }
    const id = String(this.next_rpc_id++);
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending_rpc.delete(id);
        reject(new Error(`Native Messaging RPC "${type}" timed out after ${timeout_ms}ms`));
      }, timeout_ms);
      this.pending_rpc.set(id, { resolve, reject, timer });
      this.send_message({ type, id, ...payload });
    });
  }

  private async handle_incoming(msg: NativeIncomingMessage): Promise<void> {
    if (!msg || typeof msg !== "object" || typeof msg.type !== "string") return;

    if (msg.type === "ping") {
      this.send_message({ type: "pong", status: this.manager.get_status() });
      return;
    }

    if (msg.type === "rpc_response" && typeof msg.id === "string") {
      const pending = this.pending_rpc.get(msg.id);
      if (!pending) return;
      clearTimeout(pending.timer);
      this.pending_rpc.delete(msg.id);
      if (msg.ok) {
        pending.resolve(msg.result);
      } else {
        pending.reject(new Error(msg.error ?? "extension_rpc_error"));
      }
      return;
    }

    if (msg.type === "approve_session") {
      const res = this.manager.approve_challenge_from_extension({
        request_id: String(msg.request_id ?? ""),
        confirmation_code: String(msg.confirmation_code ?? ""),
        tab_ids: Array.isArray(msg.tab_ids) ? msg.tab_ids : undefined,
        tabs: Array.isArray(msg.tabs) ? msg.tabs : undefined,
        user_clicked_accept: msg.user_clicked_accept === true,
      });
      this.send_message({ type: "approve_session_result", ...res });
      return;
    }

    if (msg.type === "deny_session" && typeof msg.request_id === "string") {
      const denied = this.manager.deny_challenge_from_extension(msg.request_id);
      this.send_message({ type: "deny_session_result", ok: true, denied });
      return;
    }

    if (msg.type === "revoke_session") {
      const res = await this.manager.end_user_browser_session(
        typeof msg.grant_id === "string" ? msg.grant_id : undefined,
      );
      this.send_message({ type: "revoke_session_result", ...res });
      return;
    }

    if (msg.type === "tab_replaced" && typeof msg.removed_tab_id === "number") {
      const affected = this.manager.handle_tab_replaced(msg.removed_tab_id, Number(msg.added_tab_id ?? 0));
      this.send_message({ type: "tab_revoked_ack", tab_id: msg.removed_tab_id, affected_grants: affected });
      return;
    }

    if (msg.type === "tab_navigated" && typeof msg.tab_id === "number" && typeof msg.url === "string") {
      const res = this.manager.handle_tab_navigation(msg.tab_id, msg.url);
      this.send_message({ type: "tab_navigated_ack", tab_id: msg.tab_id, ...res });
      return;
    }

    if ((msg.type === "debugger_detached" || msg.type === "tab_removed") && typeof msg.tab_id === "number") {
      const affected = this.manager.handle_tab_revoked(msg.tab_id);
      this.send_message({ type: "tab_revoked_ack", tab_id: msg.tab_id, affected_grants: affected });
    }
  }
}
