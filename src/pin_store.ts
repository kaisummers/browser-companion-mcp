/**
 * AG-CR-243: owner-only per-instance pin store and bridge client X25519 key store.
 *
 * - Pin file: <instance_data_dir>/bridge-companion-pin.json (mode 0600, dir 0700).
 *   Stores ONLY public pin material (fingerprint + optional public key), never a companion private key.
 * - Client key file: <instance_data_dir>/bridge-client-key.json (mode 0600, dir 0700).
 *   Holds the bridge's X25519 keypair so its public key can be pinned on the companion's --e2ee-peer-pubkey.
 * - Fail-closed rules:
 *   - Symlinked dir/file -> refused.
 *   - Group/other permissions (mode & 0o077 !== 0) or wrong owner on POSIX -> refused.
 *   - Corrupt JSON or invalid fields -> refused.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { generateKeyPair, type E2eeKeyPair } from "./e2ee.js";
import {
  decode_ed25519_public_key_raw,
  ed25519_public_key_fingerprint_hex,
  format_fingerprint_grouped,
  instance_data_dir,
  validate_identity_instance,
} from "./identity_key_store.js";

export const PIN_FILE_NAME = "bridge-companion-pin.json";
export const BRIDGE_CLIENT_KEY_FILE = "bridge-client-key.json";
export const PAIRING_CODE_PREFIX = "bcm-pin-v1:";

/** ASN.1 SPKI prefix for a 32-byte raw X25519 public key. */
const X25519_SPKI_PREFIX = Buffer.from("302a300506032b656e032100", "hex");

export interface PinStoreOptions {
  instance?: string;
  data_dir?: string;
  env?: NodeJS.ProcessEnv;
}

export interface ParsedPin {
  raw: string;
  fingerprint_hex: string;
  fingerprint_grouped: string;
  pub_key_b64?: string;
}

export interface SavedPinRecord {
  version: 1;
  instance: string;
  fingerprint_hex: string;
  fingerprint_grouped: string;
  pub_key_b64?: string;
  pinned_at: string;
  source: "cli_pin" | "tofu_confirmed" | "replaced_pin";
}

interface StoredBridgeClientKey {
  version: 1;
  alg: "x25519";
  instance: string;
  created_at: string;
  pub_key_b64: string;
  priv_pkcs8_b64: string;
}

/**
 * Parse a companion pin from --pin:
 * - Optional "bcm-pin-v1:" pairing code prefix
 * - 43-char base64url Ed25519 public key (32 bytes), OR
 * - 64-hex SHA-256 fingerprint (optional "sha256:" prefix, spaces or colons allowed)
 */
export function parse_pin_input(raw: string): ParsedPin {
  if (typeof raw !== "string") {
    throw new Error("Pin value must be a non-empty string.");
  }
  let trimmed = raw.trim();
  if (!trimmed) {
    throw new Error("Pin value must not be empty.");
  }
  if (/[\r\n\0]/.test(trimmed)) {
    throw new Error("Pin value must not contain control characters.");
  }
  if (trimmed.startsWith(PAIRING_CODE_PREFIX)) {
    trimmed = trimmed.slice(PAIRING_CODE_PREFIX.length).trim();
  }
  if (trimmed.toLowerCase().startsWith("sha256:")) {
    trimmed = trimmed.slice("sha256:".length).trim();
  } else if (trimmed.toLowerCase().startsWith("sha256 ")) {
    trimmed = trimmed.slice("sha256 ".length).trim();
  }

  // Try hex fingerprint (64 hex chars with optional spaces or colons).
  if (/^[0-9a-fA-F :]+$/.test(trimmed)) {
    const hex = trimmed.replace(/[ :]+/g, "").toLowerCase();
    if (hex.length === 64) {
      return {
        raw,
        fingerprint_hex: hex,
        fingerprint_grouped: format_fingerprint_grouped(hex),
      };
    }
  }

  // Try 43-char base64url 32-byte Ed25519 public key.
  if (/^[A-Za-z0-9_-]{43}$/.test(trimmed)) {
    decode_ed25519_public_key_raw(trimmed);
    const fingerprint_hex = ed25519_public_key_fingerprint_hex(trimmed);
    return {
      raw,
      fingerprint_hex,
      fingerprint_grouped: format_fingerprint_grouped(fingerprint_hex),
      pub_key_b64: trimmed,
    };
  }

  throw new Error(
    "Invalid --pin format. Pass the companion's 43-char base64url Ed25519 identity public key, its 64-hex SHA-256 fingerprint (spaces or colons allowed), or a bcm-pin-v1: pairing code.",
  );
}

export function pin_matches_identity(
  pin: { fingerprint_hex: string; pub_key_b64?: string },
  identity_pub_key_b64: string,
  identity_fingerprint_hex: string,
): boolean {
  const expected_fp = Buffer.from(pin.fingerprint_hex.toLowerCase(), "hex");
  const actual_fp = Buffer.from(identity_fingerprint_hex.toLowerCase(), "hex");
  if (expected_fp.length !== 32 || actual_fp.length !== 32) return false;
  if (!crypto.timingSafeEqual(expected_fp, actual_fp)) return false;

  if (pin.pub_key_b64) {
    const expected_pub = decode_ed25519_public_key_raw(pin.pub_key_b64);
    const actual_pub = decode_ed25519_public_key_raw(identity_pub_key_b64);
    if (!crypto.timingSafeEqual(expected_pub, actual_pub)) return false;
  }
  return true;
}

function assert_owner_only(target_path: string, kind: "directory" | "file"): void {
  const st = fs.lstatSync(target_path);
  if (st.isSymbolicLink()) {
    throw new Error(`Refusing to use symlinked ${kind}: ${target_path}`);
  }
  if (kind === "directory" && !st.isDirectory()) {
    throw new Error(`Expected directory at ${target_path}`);
  }
  if (kind === "file" && !st.isFile()) {
    throw new Error(`Expected regular file at ${target_path}`);
  }
  if (process.platform !== "win32") {
    const uid = typeof process.getuid === "function" ? process.getuid() : undefined;
    if (uid !== undefined && st.uid !== uid) {
      throw new Error(`Refusing to use ${kind} not owned by current user: ${target_path}`);
    }
    const mode = st.mode & 0o777;
    if ((mode & 0o077) !== 0) {
      throw new Error(
        `Refusing to load ${kind} with group or other permissions (mode ${mode.toString(8).padStart(3, "0")}): ${target_path}. Expected ${kind === "directory" ? "0700" : "0600"}.`,
      );
    }
  }
}

function atomic_write_owner_only(file_path: string, payload: string): void {
  const dir_path = path.dirname(file_path);
  if (fs.existsSync(dir_path)) {
    assert_owner_only(dir_path, "directory");
  } else {
    fs.mkdirSync(dir_path, { recursive: true, mode: 0o700 });
    if (process.platform !== "win32") {
      fs.chmodSync(dir_path, 0o700);
    }
  }
  try {
    const lst = fs.lstatSync(file_path);
    if (lst.isSymbolicLink()) {
      throw new Error(`Refusing to overwrite symlinked file: ${file_path}`);
    }
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
  }

  const tmp = `${file_path}.tmp.${process.pid}.${crypto.randomBytes(6).toString("hex")}`;
  const fd = fs.openSync(tmp, "wx", 0o600);
  try {
    fs.writeSync(fd, payload, undefined, "utf8");
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  if (process.platform !== "win32") {
    fs.chmodSync(tmp, 0o600);
  }
  fs.renameSync(tmp, file_path);
}

export function pin_file_path(opts: PinStoreOptions = {}): string {
  const instance = validate_identity_instance(opts.instance);
  return path.join(instance_data_dir(instance, opts.env, opts.data_dir), PIN_FILE_NAME);
}

export function load_saved_pin(opts: PinStoreOptions = {}): SavedPinRecord | null {
  const instance = validate_identity_instance(opts.instance);
  const file_path = pin_file_path(opts);
  try {
    const lst = fs.lstatSync(file_path);
    if (lst.isSymbolicLink()) {
      throw new Error(`Refusing to load symlinked pin file: ${file_path}`);
    }
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return null;
    throw err;
  }

  assert_owner_only(path.dirname(file_path), "directory");
  assert_owner_only(file_path, "file");

  let parsed: unknown;
  try {
    parsed = JSON.parse(fs.readFileSync(file_path, "utf8"));
  } catch {
    throw new Error(`Bridge pin file ${file_path} is corrupt (invalid JSON).`);
  }
  if (!parsed || typeof parsed !== "object") {
    throw new Error(`Bridge pin file ${file_path} is corrupt (expected JSON object).`);
  }
  const obj = parsed as Record<string, unknown>;
  if (obj.version !== 1 || typeof obj.fingerprint_hex !== "string" || !/^[0-9a-f]{64}$/.test(obj.fingerprint_hex)) {
    throw new Error(`Bridge pin file ${file_path} has an invalid schema or fingerprint.`);
  }
  if (typeof obj.instance === "string" && obj.instance !== instance) {
    throw new Error(`Bridge pin file ${file_path} belongs to instance "${obj.instance}", not "${instance}".`);
  }
  let pub_key_b64: string | undefined;
  if (obj.pub_key_b64 !== undefined) {
    if (typeof obj.pub_key_b64 !== "string") {
      throw new Error(`Bridge pin file ${file_path} has an invalid pub_key_b64.`);
    }
    const derived_fp = ed25519_public_key_fingerprint_hex(obj.pub_key_b64);
    if (derived_fp !== obj.fingerprint_hex) {
      throw new Error(`Bridge pin file ${file_path} is inconsistent (pub_key_b64 does not match fingerprint_hex).`);
    }
    pub_key_b64 = obj.pub_key_b64;
  }

  return {
    version: 1,
    instance,
    fingerprint_hex: obj.fingerprint_hex,
    fingerprint_grouped: format_fingerprint_grouped(obj.fingerprint_hex),
    pub_key_b64,
    pinned_at: typeof obj.pinned_at === "string" ? obj.pinned_at : "",
    source:
      obj.source === "tofu_confirmed" || obj.source === "replaced_pin"
        ? obj.source
        : "cli_pin",
  };
}

export function save_pin(record: SavedPinRecord, opts: PinStoreOptions = {}): string {
  const instance = validate_identity_instance(opts.instance);
  if (record.instance !== instance) {
    throw new Error(`Pin record instance "${record.instance}" does not match "${instance}".`);
  }
  if (!/^[0-9a-f]{64}$/.test(record.fingerprint_hex)) {
    throw new Error("Cannot save invalid pin fingerprint.");
  }
  const file_path = pin_file_path(opts);
  const clean: SavedPinRecord = {
    version: 1,
    instance,
    fingerprint_hex: record.fingerprint_hex,
    fingerprint_grouped: format_fingerprint_grouped(record.fingerprint_hex),
    ...(record.pub_key_b64 ? { pub_key_b64: record.pub_key_b64 } : {}),
    pinned_at: record.pinned_at,
    source: record.source,
  };
  atomic_write_owner_only(file_path, JSON.stringify(clean, null, 2) + "\n");
  return file_path;
}

/**
 * Load or create the bridge's per-instance X25519 client keypair (mode 0600, dir 0700).
 * Keeping this stable per instance lets the operator pin it once on the companion's --e2ee-peer-pubkey.
 */
export function load_or_create_bridge_client_key(opts: PinStoreOptions = {}): E2eeKeyPair {
  const instance = validate_identity_instance(opts.instance);
  const file_path = path.join(instance_data_dir(instance, opts.env, opts.data_dir), BRIDGE_CLIENT_KEY_FILE);
  let exists = true;
  try {
    const lst = fs.lstatSync(file_path);
    if (lst.isSymbolicLink()) {
      throw new Error(`Refusing to load symlinked bridge client key file: ${file_path}`);
    }
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") exists = false;
    else throw err;
  }

  if (exists) {
    assert_owner_only(path.dirname(file_path), "directory");
    assert_owner_only(file_path, "file");
    let parsed: unknown;
    try {
      parsed = JSON.parse(fs.readFileSync(file_path, "utf8"));
    } catch {
      throw new Error(`Bridge client key file ${file_path} is corrupt (invalid JSON).`);
    }
    if (!parsed || typeof parsed !== "object") {
      throw new Error(`Bridge client key file ${file_path} is corrupt.`);
    }
    const obj = parsed as Record<string, unknown>;
    if (obj.version !== 1 || obj.alg !== "x25519" || typeof obj.priv_pkcs8_b64 !== "string" || typeof obj.pub_key_b64 !== "string") {
      throw new Error(`Bridge client key file ${file_path} has invalid key material.`);
    }
    try {
      const privateKey = crypto.createPrivateKey({
        key: Buffer.from(obj.priv_pkcs8_b64.trim(), "base64url"),
        format: "der",
        type: "pkcs8",
      });
      if (privateKey.asymmetricKeyType !== "x25519") throw new Error("not x25519");
      const publicKey = crypto.createPublicKey(privateKey);
      const spki = publicKey.export({ format: "der", type: "spki" });
      const derived_b64 = spki.subarray(X25519_SPKI_PREFIX.length).toString("base64url");
      if (derived_b64 !== obj.pub_key_b64.trim()) {
        throw new Error("pubkey mismatch");
      }
      return { publicKey, privateKey, publicKeyBase64Url: derived_b64 };
    } catch {
      throw new Error(`Bridge client key file ${file_path} is unreadable or inconsistent.`);
    }
  }

  const pair = generateKeyPair();
  const stored: StoredBridgeClientKey = {
    version: 1,
    alg: "x25519",
    instance,
    created_at: new Date().toISOString(),
    pub_key_b64: pair.publicKeyBase64Url,
    priv_pkcs8_b64: pair.privateKey.export({ format: "der", type: "pkcs8" }).toString("base64url"),
  };
  atomic_write_owner_only(file_path, JSON.stringify(stored, null, 2) + "\n");
  return pair;
}
