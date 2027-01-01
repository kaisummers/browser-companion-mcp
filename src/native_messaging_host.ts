/**
 * AG-CR-131: Chromium Native Messaging host, manifest installer, and authenticated local IPC
 * for the opt-in Browser Companion User Session Bridge extension.
 *
 * H3 security guarantees:
 * - Zero open TCP ports: Chromium launches this host over stdin/stdout with 4-byte UInt32LE
 *   length-prefixed JSON framing and verifies extension identity via pinned allowed_origins.
 * - Deterministic extension ID derivation from MV3 manifest "key" (Chromium SHA-256 a-p algorithm).
 * - Strict 0700 directory / 0600 file permissions on manifests and Unix sockets; rejects
 *   group- or world-writable host binaries on POSIX.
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
  is_opaque_tab_handle,
  type ApprovedTabDescriptor,
  type UserBrowserSessionManager,
  type UserSessionBridgeAdapter,
  type UserSessionScope,
} from "./user_browser_session.js";

export const NATIVE_HOST_NAME = "com.kaisummers.browser_companion_mcp";
export const MAX_NATIVE_MESSAGE_BYTES = 1024 * 1024; // Chrome native messaging 1 MiB host limit
export const MAX_IPC_LINE_BYTES = 1024 * 1024; // Low: cap newline-delimited IPC line/frame size at 1 MiB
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
  extension_version?: string;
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
 * BCM-UBS-3 / AG-CR-204: Resolve the owner-only writable (0755) wrapper path for Native Messaging manifests.
 */
export function get_native_host_wrapper_path(
  platform: NodeJS.Platform = process.platform,
  home_dir: string = os.homedir(),
): string {
  if (platform === "win32") {
    const local_app_data = process.env.LOCALAPPDATA || path.join(home_dir, "AppData", "Local");
    return path.join(local_app_data, "browser-companion-mcp", "native-host", "bcm-native-host.cmd");
  }
  const data_root = process.env.XDG_DATA_HOME || path.join(home_dir, ".local", "share");
  return path.join(data_root, "browser-companion-mcp", "native-host", "bcm-native-host");
}

function shell_single_quote(value: string): string {
  return "'" + value.replace(/'/g, "'\\''") + "'";
}

/**
 * Finding 7 (BCM-UBS-3): Verify that (uid, gid) is a private single-user group on POSIX.
 * Fails closed (returns false) if /etc/group or /etc/passwd cannot be read or if any other user
 * belongs to gid (either as primary gid in /etc/passwd or as a member in /etc/group).
 * Reads only the local /etc/passwd and /etc/group files (not NSS/LDAP/SSSD) and fails closed if they are unavailable.
 */
export function is_user_private_group(
  uid: number,
  gid: number,
  options?: { etc_group?: string; etc_passwd?: string; username?: string },
): boolean {
  try {
    const passwd_raw = options?.etc_passwd ?? fs.readFileSync("/etc/passwd", "utf8");
    const group_raw = options?.etc_group ?? fs.readFileSync("/etc/group", "utf8");
    let username = options?.username;
    const primary_gid_users: string[] = [];

    for (const raw_line of passwd_raw.split(/\r?\n/)) {
      const line = raw_line.trim();
      if (!line || line.startsWith("#")) continue;
      const parts = line.split(":");
      if (parts.length < 4) continue;
      const uname = parts[0];
      const u_uid = Number(parts[2]);
      const u_gid = Number(parts[3]);
      if (Number.isInteger(u_uid) && u_uid === uid && !username) {
        username = uname;
      }
      if (Number.isInteger(u_gid) && u_gid === gid) {
        primary_gid_users.push(uname);
      }
    }
    if (!username) return false;
    if (primary_gid_users.some((u) => u !== username)) return false;

    let group_entry: { name: string; members: string[] } | null = null;
    for (const raw_line of group_raw.split(/\r?\n/)) {
      const line = raw_line.trim();
      if (!line || line.startsWith("#")) continue;
      const parts = line.split(":");
      if (parts.length < 4) continue;
      const g_gid = Number(parts[2]);
      if (Number.isInteger(g_gid) && g_gid === gid) {
        const members = parts[3]
          .split(",")
          .map((m) => m.trim())
          .filter((m) => m.length > 0);
        group_entry = { name: parts[0], members };
        break;
      }
    }
    if (!group_entry) return false;
    if (group_entry.members.some((m) => m !== username)) return false;
    return gid === uid || group_entry.name === username;
  } catch {
    return false;
  }
}

/**
 * BCM-UBS-3: Validate the real host target and its parent directories safely on POSIX.
 * Always refuses world-writable targets, non-sticky group/world-writable parent directories,
 * and group-writable targets unless owned by the current user's private single-user group.
 */
export function validate_native_host_target_permissions(
  host_path: string,
  platform: NodeJS.Platform = process.platform,
  options?: {
    allow_group_writable_target?: boolean;
    is_private_group_fn?: (uid: number, gid: number) => boolean;
  },
): string {
  if (platform === "win32") return path.resolve(host_path);
  let real_path: string;
  try {
    real_path = fs.realpathSync(host_path);
  } catch {
    throw new Error(
      `Native Messaging host target does not exist or has a broken symlink: ${host_path}. Reinstall browser-companion-mcp and re-run install-native-host.`,
    );
  }

  const stat = fs.statSync(real_path);
  if (!stat.isFile()) {
    throw new Error(`Native Messaging host target is not a regular file: ${real_path}`);
  }

  const uid = typeof process.getuid === "function" ? process.getuid() : undefined;
  const gid = typeof process.getgid === "function" ? process.getgid() : undefined;
  if ((stat.mode & 0o002) !== 0) {
    throw new Error(
      `Refusing world-writable Native Messaging host binary: ${real_path}. Fix with: chmod 755 ${shell_single_quote(real_path)}`,
    );
  }

  if ((stat.mode & 0o020) !== 0) {
    if (!options?.allow_group_writable_target) {
      throw new Error(
        `Refusing group- or world-writable Native Messaging host binary: ${host_path}. Fix with: chmod 755 ${shell_single_quote(real_path)}`,
      );
    }
    const check_private = options.is_private_group_fn ?? is_user_private_group;
    const is_own_private_group =
      uid !== undefined &&
      gid !== undefined &&
      stat.uid === uid &&
      stat.gid === gid &&
      check_private(stat.uid, stat.gid);
    if (!is_own_private_group) {
      throw new Error(
        `Refusing group-writable Native Messaging host binary outside a private user group (uid ${stat.uid}, gid ${stat.gid}): ${real_path}. Fix with: chmod 755 ${shell_single_quote(real_path)}`,
      );
    }
  } else if (options?.allow_group_writable_target && uid !== undefined && stat.uid !== uid && stat.uid !== 0) {
    throw new Error(
      `Refusing Native Messaging host binary owned by another user (uid ${stat.uid}): ${real_path}. Reinstall under your user account or root.`,
    );
  }

  // Walk parent directories: refuse non-sticky world-writable and non-sticky group-writable directories unconditionally.
  let dir = path.dirname(real_path);
  const visited = new Set<string>();
  while (!visited.has(dir)) {
    visited.add(dir);
    try {
      const dir_stat = fs.statSync(dir);
      const is_world_writable = (dir_stat.mode & 0o002) !== 0;
      const is_group_writable = (dir_stat.mode & 0o020) !== 0;
      const is_sticky = (dir_stat.mode & 0o1000) !== 0;
      if (is_world_writable && !is_sticky) {
        throw new Error(
          `Refusing Native Messaging host inside world-writable directory: ${dir}. Fix with: chmod o-w ${shell_single_quote(dir)}`,
        );
      }
      if (is_group_writable && !(is_sticky && dir_stat.uid === 0)) {
        throw new Error(
          `Refusing Native Messaging host inside group-writable directory: ${dir}. Fix with: chmod g-w ${shell_single_quote(dir)}`,
        );
      }
    } catch (err) {
      if ((err as Error).message.startsWith("Refusing ")) throw err;
      break;
    }
    const parent = path.dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }

  return real_path;
}

/** Reject any symlink along dir and its existing parent chain up to stop_at (inclusive of dir). */
function assert_no_symlinks_in_dir_chain(target_dir: string, stop_at: string): void {
  const resolved_stop = path.resolve(stop_at);
  let cur = path.resolve(target_dir);
  const seen = new Set<string>();
  while (!seen.has(cur)) {
    seen.add(cur);
    try {
      const st = fs.lstatSync(cur);
      if (st.isSymbolicLink()) {
        throw new Error(`Refusing symlink in Native Messaging host wrapper directory path: ${cur}`);
      }
      if (!st.isDirectory()) {
        throw new Error(`Refusing non-directory in Native Messaging host wrapper path: ${cur}`);
      }
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
    }
    if (cur === resolved_stop) break;
    const parent = path.dirname(cur);
    if (parent === cur) break;
    cur = parent;
  }
}

/**
 * BCM-UBS-3: Write an owner-only writable (0755) wrapper script inside a 0700 directory
 * without following symlinks (O_NOFOLLOW + fstat + fchmod).
 */
export function write_native_host_wrapper(input: {
  target_path: string;
  platform?: NodeJS.Platform;
  home_dir?: string;
  node_path?: string;
}): string {
  const effective_platform = input.platform ?? process.platform;
  const home_dir = input.home_dir ?? os.homedir();
  const wrapper_path = get_native_host_wrapper_path(effective_platform, home_dir);
  const wrapper_dir = path.dirname(wrapper_path);
  const node_bin = input.node_path ?? process.execPath;

  if (effective_platform !== "win32") {
    // Reject symlinked or non-regular target path before writing wrapper.
    const tstat = fs.lstatSync(input.target_path);
    if (tstat.isSymbolicLink() || !tstat.isFile()) {
      throw new Error(`Refusing symlinked or non-regular Native Messaging host target: ${input.target_path}`);
    }
    // lstat wrapper_dir and all its parent directories up to home_dir to reject any symlinks.
    assert_no_symlinks_in_dir_chain(wrapper_dir, home_dir);
    fs.mkdirSync(wrapper_dir, { recursive: true, mode: 0o700 });
    assert_no_symlinks_in_dir_chain(wrapper_dir, home_dir);
    const uid = typeof process.getuid === "function" ? process.getuid() : undefined;
    const dstat = fs.lstatSync(wrapper_dir);
    if (dstat.isSymbolicLink() || !dstat.isDirectory()) {
      throw new Error(`Refusing unsafe Native Messaging host wrapper directory: ${wrapper_dir}`);
    }
    if (uid !== undefined && dstat.uid !== uid) {
      throw new Error(`Refusing Native Messaging host wrapper directory owned by another user: ${wrapper_dir}`);
    }
    fs.chmodSync(wrapper_dir, 0o700);

    // Refuse pre-existing symlink at wrapper_path explicitly (never follow or silently unlink).
    try {
      const existing = fs.lstatSync(wrapper_path);
      if (existing.isSymbolicLink()) {
        throw new Error(`Refusing symlink at Native Messaging host wrapper path: ${wrapper_path}`);
      }
      if (!existing.isFile()) {
        throw new Error(`Refusing non-regular file at Native Messaging host wrapper path: ${wrapper_path}`);
      }
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
    }

    const script = `#!/bin/sh\nexec ${shell_single_quote(node_bin)} ${shell_single_quote(input.target_path)} "$@"\n`;
    const flags =
      fs.constants.O_WRONLY |
      fs.constants.O_CREAT |
      fs.constants.O_TRUNC |
      (fs.constants.O_NOFOLLOW ?? 0);
    const fd = fs.openSync(wrapper_path, flags, 0o755);
    try {
      const fstat = fs.fstatSync(fd);
      if (!fstat.isFile() || fstat.nlink !== 1 || (uid !== undefined && fstat.uid !== uid)) {
        throw new Error(`Refusing unsafe Native Messaging host wrapper file descriptor: ${wrapper_path}`);
      }
      fs.writeFileSync(fd, script, "utf8");
      fs.fchmodSync(fd, 0o755);
      const after = fs.fstatSync(fd);
      if ((after.mode & 0o022) !== 0) {
        throw new Error(
          `Failed to secure Native Messaging host wrapper permissions: ${wrapper_path}. Fix with: chmod 755 ${shell_single_quote(wrapper_path)}`,
        );
      }
    } finally {
      fs.closeSync(fd);
    }
  } else {
    fs.mkdirSync(wrapper_dir, { recursive: true, mode: 0o700 });
    const script = `@echo off\r\n"${node_bin}" "${input.target_path}" %*\r\n`;
    fs.writeFileSync(wrapper_path, script, { encoding: "utf8" });
  }
  return wrapper_path;
}

/**
 * H3 + BCM-UBS-3: Write the Native Messaging host manifest with strict 0700 dir / 0600 file permissions.
 * When write_wrapper is true (default for CLI install-native-host), writes a 0755 owner-only wrapper
 * pointing at the validated entrypoint so standard umask-002 npm installs (0775) under a private user group succeed securely.
 */
export function install_native_host_manifest(input: {
  host_path: string;
  extension_ids: string[];
  browsers?: NativeHostBrowser[];
  platform?: NodeJS.Platform;
  home_dir?: string;
  write_wrapper?: boolean;
  node_path?: string;
  is_private_group_fn?: (uid: number, gid: number) => boolean;
}): { written: string[]; manifest: NativeHostManifest; wrapper_path?: string; windows_registry_hints: string[] } {
  const effective_platform = input.platform ?? process.platform;
  let manifest_host_path = input.host_path;
  let wrapper_path: string | undefined;

  if (input.write_wrapper) {
    const real_target = validate_native_host_target_permissions(input.host_path, effective_platform, {
      allow_group_writable_target: true,
      is_private_group_fn: input.is_private_group_fn,
    });
    wrapper_path = write_native_host_wrapper({
      target_path: real_target,
      platform: effective_platform,
      home_dir: input.home_dir,
      node_path: input.node_path,
    });
    manifest_host_path = wrapper_path;
  } else if (effective_platform !== "win32" && fs.existsSync(input.host_path)) {
    validate_native_host_target_permissions(input.host_path, effective_platform, {
      allow_group_writable_target: false,
      is_private_group_fn: input.is_private_group_fn,
    });
  }

  const manifest = build_native_host_manifest({
    host_path: manifest_host_path,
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

  return { written, manifest, ...(wrapper_path ? { wrapper_path } : {}), windows_registry_hints };
}

function is_own_native_host_manifest_path(manifest_host_path: string, expected_wrapper_path: string): boolean {
  const normalized = path.resolve(manifest_host_path);
  const expected_wrapper = path.resolve(expected_wrapper_path);
  if (normalized === expected_wrapper) return true;
  const base = path.basename(normalized);
  const lower = normalized.toLowerCase();
  if (base === "bcm-native-host" || base === "bcm-native-host.cmd" || base === "browser-companion-mcp") {
    return lower.includes("browser-companion-mcp");
  }
  if (base === "index.js" && lower.includes("browser-companion-mcp")) {
    return true;
  }
  return false;
}

function read_and_validate_own_manifest(manifest_path: string, expected_wrapper_path: string, platform: NodeJS.Platform): "own" | "missing" | "foreign" {
  let fd: number;
  try {
    const flags = fs.constants.O_RDONLY | (platform !== "win32" ? (fs.constants.O_NOFOLLOW ?? 0) : 0);
    fd = fs.openSync(manifest_path, flags);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "ENOENT") return "missing";
    return "foreign";
  }
  try {
    const st = fs.fstatSync(fd);
    if (!st.isFile() || st.size > 65_536) return "foreign";
    const raw = fs.readFileSync(fd, "utf8");
    const parsed = JSON.parse(raw) as { name?: unknown; path?: unknown };
    if (parsed?.name !== NATIVE_HOST_NAME) return "foreign";
    if (typeof parsed.path !== "string" || !parsed.path.trim()) return "foreign";
    return is_own_native_host_manifest_path(parsed.path, expected_wrapper_path) ? "own" : "foreign";
  } catch {
    return "foreign";
  } finally {
    fs.closeSync(fd);
  }
}

/**
 * AG-CR-204 / BCM-UBS-3: Uninstall Native Messaging host manifests for selected browser(s)
 * after validating each manifest belongs to this host, and remove the wrapper once none remain.
 */
export function uninstall_native_host_manifest(input: {
  browsers?: NativeHostBrowser[];
  platform?: NodeJS.Platform;
  home_dir?: string;
} = {}): {
  removed: string[];
  not_found: string[];
  skipped_foreign: string[];
  wrapper_removed: string | null;
  windows_registry_hints: string[];
} {
  const effective_platform = input.platform ?? process.platform;
  const home_dir = input.home_dir ?? os.homedir();
  const wrapper_path = get_native_host_wrapper_path(effective_platform, home_dir);
  const targets = get_native_host_manifest_paths(effective_platform, input.browsers, home_dir);
  const removed: string[] = [];
  const not_found: string[] = [];
  const skipped_foreign: string[] = [];
  const windows_registry_hints: string[] = [];

  for (const target of targets) {
    const kind = read_and_validate_own_manifest(target.manifest_path, wrapper_path, effective_platform);
    if (kind === "own") {
      fs.unlinkSync(target.manifest_path);
      if (!removed.includes(target.manifest_path)) removed.push(target.manifest_path);
    } else if (kind === "missing") {
      if (!not_found.includes(target.manifest_path)) not_found.push(target.manifest_path);
    } else {
      if (!skipped_foreign.includes(target.manifest_path)) skipped_foreign.push(target.manifest_path);
    }
    if (target.registry_key) {
      windows_registry_hints.push(`reg delete "${target.registry_key}" /f`);
    }
  }

  // Remove wrapper only if no manifests remain for any supported browser and wrapper is a regular file (not symlink).
  const all_targets = get_native_host_manifest_paths(effective_platform, ["chrome", "brave", "edge", "chromium"], home_dir);
  const any_remaining = all_targets.some((t) => fs.existsSync(t.manifest_path));
  let wrapper_removed: string | null = null;
  if (!any_remaining) {
    try {
      const wst = fs.lstatSync(wrapper_path);
      if (!wst.isSymbolicLink() && wst.isFile()) {
        fs.unlinkSync(wrapper_path);
        wrapper_removed = wrapper_path;
      }
    } catch { /* ignore if missing */ }
  }

  return { removed, not_found, skipped_foreign, wrapper_removed, windows_registry_hints };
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

export interface NativeIpcAuthContext {
  companion_id: string;
}

export const COMPANION_SECRET_RE = /^[0-9a-f]{64}$/;

/**
 * Derive an unforgeable IPC companion_id from an in-memory 256-bit companion_secret.
 * Eliminates restart lockout, pre-claim squatting, and claimed-ID probing oracles.
 */
export function derive_companion_id(companion_secret: string): string {
  return "cmp_" + crypto.createHash("sha256").update(`bcm-ipc-companion-v1:${companion_secret}`).digest("hex").slice(0, 32);
}

export class NativeIpcServer {
  private readonly socket_path: string;
  private readonly token_path: string;
  private readonly token: string;
  private server: net.Server | null = null;
  private readonly sockets = new Set<net.Socket>();
  /** AG-INC-049: Bind each companion_id to its 256-bit in-memory secret on first connect. */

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

  async start(
    on_message: (msg: Record<string, unknown>, auth_ctx: NativeIpcAuthContext) => Promise<Record<string, unknown>> | Record<string, unknown>,
  ): Promise<void> {
    if (process.platform !== "win32" && fs.existsSync(this.socket_path)) {
      fs.unlinkSync(this.socket_path);
    }
    const server = net.createServer((socket) => {
      this.sockets.add(socket);
      socket.on("close", () => this.sockets.delete(socket));
      // Close rejected connections promptly even if the peer keeps its write side open.
      const reject_and_close = (error: string) => {
        // Half-close after flushing the error so the peer can read it; stop() destroys any socket left open.
        socket.end(JSON.stringify({ ok: false, error }) + "\n");
      };
      let authenticated = false;
      let auth_ctx: NativeIpcAuthContext = { companion_id: "" };
      let buf: Buffer = Buffer.alloc(0);
      // Low: best-effort peer check. Node has no native getsockopt(SO_PEERCRED) binding, so the peer UID
      // cannot be read portably; instead require the 0700 runtime dir and 0600 socket to be owned by our UID.
      if (!local_ipc_permissions_ok(this.runtime_dir, this.socket_path)) {
        reject_and_close("ipc_permissions_insecure");
        return;
      }
      socket.on("data", (chunk) => {
        const incoming = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        // Low: enforce the 1 MiB per-line cap BEFORE buffering, so a sender cannot exhaust memory
        // with an unterminated line. Bytes up to and including the first newline complete a line.
        const first_newline = incoming.indexOf(0x0a);
        const pending_line_bytes = first_newline === -1 ? incoming.length : first_newline;
        if (buf.length + pending_line_bytes > MAX_IPC_LINE_BYTES) {
          reject_and_close("ipc_message_too_large");
          return;
        }
        buf = buf.length === 0 ? incoming : Buffer.concat([buf, incoming]);
        let idx: number;
        while ((idx = buf.indexOf(0x0a)) !== -1) {
          const line = buf.subarray(0, idx).toString("utf8").trim();
          buf = buf.subarray(idx + 1);
          // Reject if the remaining unterminated tail of this chunk exceeds the cap.
          if (buf.length > MAX_IPC_LINE_BYTES && buf.indexOf(0x0a) === -1) {
            reject_and_close("ipc_message_too_large");
            return;
          }
          if (Buffer.byteLength(line, "utf8") > MAX_IPC_LINE_BYTES) {
            reject_and_close("ipc_message_too_large");
            return;
          }
          if (!line) continue;
          let parsed: Record<string, unknown>;
          try {
            parsed = JSON.parse(line) as Record<string, unknown>;
          } catch {
            reject_and_close("invalid_json");
            return;
          }
          if (!authenticated) {
            const candidate = typeof parsed.token === "string" ? parsed.token : "";
            if (parsed.type !== "auth" || !constant_time_equal(candidate, this.token)) {
              reject_and_close("unauthorized_ipc_token");
              return;
            }
            // AG-INC-049 (Findings 1-3): Stateless cryptographic companion identity derived from 256-bit
            // in-memory companion_secret. Uniform failure error with zero state mutation prevents restart
            // lockout, pre-claim squatting, and claimed-ID probing oracles.
            const csecret = typeof parsed.companion_secret === "string" ? parsed.companion_secret.trim() : "";
            if (!COMPANION_SECRET_RE.test(csecret)) {
              reject_and_close("companion_auth_failed");
              return;
            }
            const expected_id = derive_companion_id(csecret);
            if (parsed.companion_id !== undefined) {
              const cid = typeof parsed.companion_id === "string" ? parsed.companion_id.trim() : "";
              if (!cid || !constant_time_equal(cid, expected_id)) {
                reject_and_close("companion_auth_failed");
                return;
              }
            }
            auth_ctx = { companion_id: expected_id };
            authenticated = true;
            socket.write(JSON.stringify({ ok: true, type: "auth_ok" }) + "\n");
            continue;
          }
          void Promise.resolve(on_message(parsed, auth_ctx))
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
      for (const socket of this.sockets) socket.destroy();
      this.sockets.clear();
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
  /** H5: true only after the published deny-sites policy loaded and validated cleanly. */
  private policy_loaded = false;
  /** AG-CR-204: Track connected extension version vs native host version for mismatch reporting. */
  private extension_version: string | null = null;
  private readonly host_version: string;

  constructor(options: {
    input: Readable;
    output: Writable;
    manager: UserBrowserSessionManager;
    host_version?: string;
  }) {
    this.input = options.input;
    this.output = options.output;
    this.manager = options.manager;
    this.host_version = options.host_version ?? "0.5.0";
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

  /** H1: Ask the extension to run a named, fixed operation (never an agent expression). */
  run_named_operation(tab_id: number, operation: string): Promise<unknown> {
    return this.call_extension("named_operation", { tab_id, operation });
  }

  /** H5: Record whether the published deny-sites policy loaded cleanly. A failed reload resets it to false. */
  set_policy_loaded(loaded: boolean): void {
    this.policy_loaded = loaded === true;
  }

  is_policy_loaded(): boolean {
    return this.policy_loaded;
  }

  /**
   * H5: Push configured deny-sites to the extension SW. Marks the policy loaded.
   * The extension only treats deny-sites as configured when policy_loaded === true.
   */
  configure_deny_sites(deny_sites: ReadonlyArray<string>, allow_sites: ReadonlyArray<string> = []): void {
    this.policy_loaded = true;
    this.send_message({ type: "configure", deny_sites: [...deny_sites], allow_sites: [...allow_sites], policy_loaded: true, host_version: this.host_version });
  }

  /** H5: Tell the extension the policy is unavailable so it resets to fail-closed (unconfigured). */
  notify_policy_unavailable(): void {
    this.policy_loaded = false;
    this.send_message({ type: "configure", deny_sites: [], policy_loaded: false, host_version: this.host_version });
  }

  /**
   * H5: Handle one authenticated MCP -> native-host IPC request. Every user-tab action is routed through
   * UserBrowserSessionManager.execute_on_granted_tab / run_named_read_on_granted_tab.
   */
  async handle_mcp_ipc_request(
    msg: Record<string, unknown>,
    auth_ctx?: NativeIpcAuthContext,
  ): Promise<Record<string, unknown>> {
    const op = typeof msg.op === "string" ? msg.op : "";
    const verified_companion_id = auth_ctx?.companion_id || undefined;
    const caller_agent_id = typeof msg.agent_id === "string" ? msg.agent_id : undefined;
    try {
      if (op === "request_user_browser_session") {
        const result = await this.manager.request_user_browser_session({
          reason: typeof msg.reason === "string" ? msg.reason : undefined,
          scope: msg.scope === "selected_tabs" ? "selected_tabs" : "active_tab",
          ttl_seconds: typeof msg.ttl_seconds === "number" ? msg.ttl_seconds : undefined,
          browser: msg.browser === "firefox" ? "firefox" : "chromium",
          agent_id: caller_agent_id,
          companion_id: verified_companion_id,
        });
        return { ok: true, result };
      }
      if (op === "wait_for_approval") {
        const request_id = typeof msg.request_id === "string" ? msg.request_id : "";
        const timeout_ms = typeof msg.timeout_ms === "number" ? msg.timeout_ms : 90_000;
        const result = await this.manager.wait_for_approval(
          request_id,
          { companion_id: verified_companion_id, agent_id: caller_agent_id },
          timeout_ms,
        );
        return { ok: true, result };
      }
      if (op === "end_user_browser_session") {
        const result = await this.manager.end_user_browser_session(
          typeof msg.grant_id === "string" ? msg.grant_id : undefined,
          verified_companion_id ? { companion_id: verified_companion_id, agent_id: caller_agent_id } : undefined,
        );
        return { ok: true, result };
      }
      if (op === "get_status") {
        // AG-INC-049 + BCM-UBS-2 + AG-CR-204: Scope status strictly to calling companion, omit raw tab IDs,
        // and include extension-vs-native-host version match status.
        const status = this.manager.get_status(
          verified_companion_id ? { companion_id: verified_companion_id } : undefined,
          { include_raw_tab_ids: false },
        );
        const version_match = this.extension_version === null ? null : this.extension_version === this.host_version;
        const version_warning =
          version_match === false
            ? `User Session Bridge extension v${this.extension_version} does not match native host v${this.host_version}. Reload the updated extension build.`
            : undefined;
        return {
          ok: true,
          result: {
            ...status,
            host_version: this.host_version,
            extension_version: this.extension_version,
            version_match,
            ...(version_warning ? { version_warning } : {}),
          },
          deny_sites: this.manager.get_deny_sites(),
        };
      }
      if (op === "user_tab_action") {
        // AG-INC-049: Require opaque tab_handle (utab_...) and verify owning companion_id + agent_id.
        const tab_handle = typeof msg.tab_handle === "string" ? msg.tab_handle : "";
        if (!is_opaque_tab_handle(tab_handle)) {
          return {
            ok: false,
            error: "opaque_tab_handle_required",
            message: "Refusing user_tab_action: an opaque tab_handle (utab_...) from your approved grant is required; raw numeric tab_id is not accepted.",
          };
        }
        const caller = {
          companion_id: verified_companion_id,
          agent_id: caller_agent_id,
          grant_id: typeof msg.grant_id === "string" ? msg.grant_id : undefined,
        };
        if (typeof msg.operation === "string") {
          const extra = msg.extra_args && typeof msg.extra_args === "object" ? (msg.extra_args as Record<string, unknown>) : undefined;
          const result = await this.manager.run_named_read_on_granted_handle(tab_handle, msg.operation, extra, caller);
          return { ok: true, result };
        }
        const method = typeof msg.method === "string" ? msg.method : "";
        const params = msg.params && typeof msg.params === "object" ? (msg.params as Record<string, unknown>) : undefined;
        const result = await this.manager.execute_on_granted_handle(tab_handle, `mcp:${method}`, method, params, caller);
        return { ok: true, result };
      }
      return { ok: false, error: "unknown_ipc_op" };
    } catch (err) {
      const e = err as Error & { code?: string; reason?: string };
      return { ok: false, error: e.code ?? e.message, message: e.message, privacy_reason: e.reason };
    }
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

    if (msg.type === "host_hello") {
      if (typeof msg.extension_version === "string" && msg.extension_version.trim()) {
        this.extension_version = msg.extension_version.trim();
      }
      // H5: never configure the extension from an unloaded policy; an empty list would fail open.
      if (this.policy_loaded) this.configure_deny_sites(this.manager.get_deny_sites(), this.manager.get_allow_sites());
      else this.notify_policy_unavailable();
      return;
    }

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
      const res = await this.manager.approve_challenge_from_extension({
        request_id: String(msg.request_id ?? ""),
        confirmation_code: String(msg.confirmation_code ?? ""),
        tab_ids: Array.isArray(msg.tab_ids) ? msg.tab_ids : undefined,
        tabs: Array.isArray(msg.tabs) ? msg.tabs : undefined,
        user_clicked_accept: msg.user_clicked_accept === true,
      });
      // Low: include the host-approved grant expiry so the extension never derives it from the popup TTL.
      const approved_expires_at = res.ok === true && res.grant ? res.grant.expires_at : undefined;
      this.send_message({
        type: "approve_session_result",
        request_id: String(msg.request_id ?? ""),
        ...res,
        ...(approved_expires_at ? { expires_at: approved_expires_at } : {}),
      });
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

/**
 * Low: SO_PEERCRED UID check substitute. Node exposes no getsockopt binding for SO_PEERCRED, so this is a
 * best-effort check that the IPC runtime dir is 0700 and the socket 0600 and both are owned by the current
 * UID. Combined with the per-session 256-bit token this keeps other local users out. Windows named pipes
 * rely on the default per-user pipe ACL.
 */
export function local_ipc_permissions_ok(runtime_dir: string, socket_path: string): boolean {
  if (process.platform === "win32") return true;
  const uid = typeof process.getuid === "function" ? process.getuid() : undefined;
  try {
    const dir_stat = fs.statSync(runtime_dir);
    if ((dir_stat.mode & 0o077) !== 0) return false;
    if (uid !== undefined && dir_stat.uid !== uid) return false;
    if (fs.existsSync(socket_path)) {
      const sock_stat = fs.statSync(socket_path);
      if ((sock_stat.mode & 0o077) !== 0) return false;
      if (uid !== undefined && sock_stat.uid !== uid) return false;
    }
    return true;
  } catch {
    return false;
  }
}

/** Shared runtime dir for the MCP server <-> --native-host IPC (override with BCM_USER_SESSION_IPC_DIR). */
export function default_user_session_ipc_dir(env: NodeJS.ProcessEnv = process.env): string {
  if (env.BCM_USER_SESSION_IPC_DIR) return path.resolve(env.BCM_USER_SESSION_IPC_DIR);
  return path.join(os.homedir(), ".local", "share", "browser-companion-mcp", "user-session-ipc");
}

export function user_session_ipc_id(env: NodeJS.ProcessEnv = process.env): string {
  return (env.BCM_INSTANCE || "default").replace(/[^a-zA-Z0-9_-]/g, "").slice(0, 32) || "default";
}

const DENY_SITES_FILE_PREFIX = "ubs-";

/** H5: MCP server publishes its configured deny-sites (0600 file) so the --native-host process can load them. */
export function write_deny_sites_for_native_host(runtime_dir: string, session_id: string, deny_sites: ReadonlyArray<string>, allow_sites: ReadonlyArray<string> = []): string {
  fs.mkdirSync(runtime_dir, { recursive: true, mode: 0o700 });
  if (process.platform !== "win32") fs.chmodSync(runtime_dir, 0o700);
  const safe_id = session_id.replace(/[^a-zA-Z0-9_-]/g, "").slice(0, 32) || "default";
  const file = path.join(runtime_dir, `${DENY_SITES_FILE_PREFIX}${safe_id}.deny-sites.json`);
  const payload: Record<string, unknown> = { deny_sites: [...deny_sites] };
  if (allow_sites.length > 0) payload.allow_sites = [...allow_sites];
  fs.writeFileSync(file, JSON.stringify(payload) + "\n", { encoding: "utf8", mode: 0o600 });
  if (process.platform !== "win32") fs.chmodSync(file, 0o600);
  return file;
}

export function read_site_rules_for_native_host(runtime_dir: string, session_id: string): { deny_sites: string[]; allow_sites: string[] } | null {
  const safe_id = session_id.replace(/[^a-zA-Z0-9_-]/g, "").slice(0, 32) || "default";
  const file = path.join(runtime_dir, `${DENY_SITES_FILE_PREFIX}${safe_id}.deny-sites.json`);
  try {
    const parsed = JSON.parse(fs.readFileSync(file, "utf8")) as { deny_sites?: unknown; allow_sites?: unknown };
    if (!Array.isArray(parsed.deny_sites)) return null;
    return {
      deny_sites: parsed.deny_sites.map(String),
      allow_sites: Array.isArray(parsed.allow_sites) ? parsed.allow_sites.map(String) : [],
    };
  } catch {
    return null;
  }
}

/**
 * Low: fail closed. Returns null when the published deny-sites file is missing, unreadable, or malformed,
 * so the native host leaves the extension unconfigured (which refuses all user-tab commands) instead of
 * silently treating the policy as an empty deny list.
 */
export function read_deny_sites_for_native_host(runtime_dir: string, session_id: string): string[] | null {
  const safe_id = session_id.replace(/[^a-zA-Z0-9_-]/g, "").slice(0, 32) || "default";
  const file = path.join(runtime_dir, `${DENY_SITES_FILE_PREFIX}${safe_id}.deny-sites.json`);
  try {
    const parsed = JSON.parse(fs.readFileSync(file, "utf8")) as { deny_sites?: unknown };
    return Array.isArray(parsed.deny_sites) ? parsed.deny_sites.map(String) : null;
  } catch {
    return null;
  }
}

export interface NativeIpcClientOptions {
  runtime_dir: string;
  session_id: string;
  companion_id?: string;
  companion_secret?: string;
  timeout_ms?: number;
}

/**
 * H5 + AG-INC-049: MCP-side client for the authenticated NativeIpcServer hosted by the --native-host process.
 * Reads the 256-bit host token from the 0600 token file and authenticates with a per-companion identity and
 * in-memory 256-bit CSPRNG companion_secret so no other companion can impersonate this client's grants.
 */
export class NativeIpcClient {
  private readonly socket_path: string;
  private readonly token_path: string;
  private readonly timeout_ms: number;
  readonly companion_id: string;
  private readonly companion_secret: string;

  constructor(options: NativeIpcClientOptions) {
    this.socket_path = resolve_native_ipc_endpoint(options.runtime_dir, options.session_id);
    const safe_id = options.session_id.replace(/[^a-zA-Z0-9_-]/g, "").slice(0, 32) || "default";
    this.token_path = path.join(options.runtime_dir, `ubs-${safe_id}.token`);
    this.timeout_ms = options.timeout_ms ?? 20_000;
    this.companion_secret = options.companion_secret?.trim() || crypto.randomBytes(32).toString("hex");
    this.companion_id = options.companion_id?.trim() || derive_companion_id(this.companion_secret);
  }

  request(message: Record<string, unknown>, timeout_override_ms?: number): Promise<Record<string, unknown>> {
    return new Promise((resolve, reject) => {
      let token: string;
      try {
        token = fs.readFileSync(this.token_path, "utf8").trim();
      } catch {
        reject(new Error("native_host_unavailable"));
        return;
      }
      const socket = net.createConnection(this.socket_path);
      let buf = "";
      let authenticated = false;
      let settled = false;
      const finish = (err: Error | null, value?: Record<string, unknown>) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        socket.destroy();
        if (err) reject(err);
        else resolve(value ?? {});
      };
      const effective_timeout = timeout_override_ms ?? this.timeout_ms;
      const timer = setTimeout(() => finish(new Error("native_host_ipc_timeout")), effective_timeout);
      socket.on("connect", () => {
        socket.write(
          JSON.stringify({
            type: "auth",
            token,
            companion_id: this.companion_id,
            companion_secret: this.companion_secret,
          }) + "\n",
        );
      });
      socket.on("data", (chunk) => {
        buf += chunk.toString("utf8");
        if (Buffer.byteLength(buf, "utf8") > MAX_IPC_LINE_BYTES * 2) {
          finish(new Error("ipc_message_too_large"));
          return;
        }
        let idx: number;
        while ((idx = buf.indexOf("\n")) !== -1) {
          const line = buf.slice(0, idx).trim();
          buf = buf.slice(idx + 1);
          if (!line) continue;
          let parsed: Record<string, unknown>;
          try {
            parsed = JSON.parse(line) as Record<string, unknown>;
          } catch {
            finish(new Error("invalid_ipc_json"));
            return;
          }
          if (!authenticated) {
            if (parsed.ok !== true || parsed.type !== "auth_ok") {
              finish(new Error(String(parsed.error ?? "unauthorized_ipc_token")));
              return;
            }
            authenticated = true;
            socket.write(JSON.stringify(message) + "\n");
            continue;
          }
          finish(null, parsed);
          return;
        }
      });
      socket.on("error", () => finish(new Error("native_host_unavailable")));
      socket.on("close", () => finish(new Error("native_host_ipc_closed")));
    });
  }
}

export type NativeHostLaunch = "native_host" | "rejected_extension" | "not_native_host";

/**
 * Detect Chromium native-host launches. Chrome/Brave/Edge start the host with
 * `chrome-extension://<id>/` as the first argument (Windows may add `--parent-window=<handle>`),
 * while manual runs use `--native-host`. Only the pinned extension origin is accepted.
 */
export function detect_native_host_launch(args: ReadonlyArray<string>, pinned_extension_id: string | null): NativeHostLaunch {
  const first = args[0];
  if (first === "--native-host") return "native_host";
  if (typeof first !== "string" || !first.startsWith("chrome-extension://")) return "not_native_host";
  const match = /^chrome-extension:\/\/([a-p]{32})\/?$/.exec(first);
  if (!match || !pinned_extension_id || match[1] !== pinned_extension_id) return "rejected_extension";
  const rest = args.slice(1);
  if (rest.some((arg) => !/^--parent-window=\d+$/.test(arg))) return "rejected_extension";
  return "native_host";
}
