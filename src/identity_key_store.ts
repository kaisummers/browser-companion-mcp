/**
 * AG-CR-243: lasting per-instance companion Ed25519 identity key.
 *
 * - Per-session ephemeral X25519 keys continue to do the ECDH key agreement and encryption.
 * - This identity key only authenticates the companion by signing its ephemeral X25519 public key
 *   in the e2ee_kx_v2 key_exchange frame, so a client bridge that pins the identity fingerprint
 *   can verify every session across companion restarts.
 * - Storage order: OS keyring (reusing AG-CR-033 secret-service detection) when available;
 *   otherwise an owner-only file (mode 0600 inside a mode 0700 directory), one per instance.
 * - Fail-closed rules:
 *   - Locked keyring -> refuse to start (never silently generate a second key in a file).
 *   - Corrupt, unreadable, symlinked, or non-owner-only key file -> refuse to start.
 *   - Rotation requires explicit confirm=true (rotate-identity --confirm). Never rotates silently.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { defaultProfileDir } from "./config.js";
import { e2ee_public_key_fingerprint } from "./e2ee.js";
import {
  DEFAULT_INSTANCE,
  KEY_SERVICE,
  prepare_storage_for_attrs,
  run_command,
  type key_store_options,
  type run_result,
  type runner,
} from "./relay-key-store.js";

export const IDENTITY_KEY_ACCOUNT = "companion-identity-key";
export const IDENTITY_KEY_FILE = "companion-identity-key.json";
export const IDENTITY_KEYRING_MARKER_FILE = "companion-identity-key.keyring";
export const E2EE_KX_V2 = "e2ee_kx_v2" as const;
export const IDENTITY_KX_DOMAIN = "bcm-companion-id-v2";
export const KX_V2_SALT_DOMAIN = "bcm-e2ee-kx-v2-salt";

/** Aligned with the native messaging host: 1-32 letters, digits, dash or underscore, no dots. */
const IDENTITY_INSTANCE_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$/;

/** ASN.1 SPKI prefix for a 32-byte raw Ed25519 public key. */
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

export interface Ed25519IdentityKeyPair {
  public_key: crypto.KeyObject;
  private_key: crypto.KeyObject;
  /** 32-byte raw Ed25519 public key encoded as base64url (no padding). */
  public_key_b64: string;
  /** Lowercase 64-char hex SHA-256 of the raw 32-byte Ed25519 public key. */
  fingerprint_hex: string;
  /** Grouped 4-char lowercase hex SHA-256 fingerprint for local display. */
  fingerprint_grouped: string;
  instance: string;
  created_at: string;
  storage: "keyring" | "file";
}

export interface IdentityKeyStoreOptions extends key_store_options {
  /** Override the per-instance data directory (used by tests or custom deployments). */
  data_dir?: string;
  /** Environment variables used to resolve the default data directory. */
  env?: NodeJS.ProcessEnv;
  /** Skip OS keyring lookup and use only the owner-only file backend (used by isolated tests). */
  disable_keyring?: boolean;
}

interface StoredIdentityRecord {
  version: 1;
  alg: "ed25519";
  instance: string;
  created_at: string;
  pub_key_b64: string;
  priv_pkcs8_b64: string;
}

export function validate_identity_instance(instance: string | undefined): string {
  const name = instance === undefined || instance === "" ? DEFAULT_INSTANCE : instance.trim();
  if (!IDENTITY_INSTANCE_RE.test(name)) {
    throw new Error(
      `Invalid instance name "${String(instance ?? "")}". Use 1-32 letters, digits, dash or underscore (no dots), starting with a letter or digit.`,
    );
  }
  return name;
}

export function instance_data_dir(
  instance?: string,
  env: NodeJS.ProcessEnv = process.env,
  data_dir_override?: string,
): string {
  const name = validate_identity_instance(instance);
  if (data_dir_override) {
    return path.resolve(data_dir_override);
  }
  const base_data_dir = path.dirname(defaultProfileDir(env));
  return path.join(base_data_dir, "instances", name);
}

export function identity_key_attrs(instance?: string): string[] {
  return ["service", KEY_SERVICE, "account", IDENTITY_KEY_ACCOUNT, "instance", validate_identity_instance(instance)];
}

export function format_fingerprint_grouped(hex: string): string {
  const clean = hex.toLowerCase();
  const groups: string[] = [];
  for (let i = 0; i < clean.length; i += 4) groups.push(clean.slice(i, i + 4));
  return groups.join(" ");
}

export function ed25519_public_key_fingerprint_hex(pub_key_b64: string): string {
  const raw = decode_ed25519_public_key_raw(pub_key_b64);
  return crypto.createHash("sha256").update(raw).digest("hex");
}

function assert_nonzero(buf: Buffer, label: string): void {
  let acc = 0;
  for (let i = 0; i < buf.length; i++) acc |= buf[i];
  if (acc === 0) throw new Error(`Rejected all-zero ${label}`);
}

export function decode_ed25519_public_key_raw(pub_key_b64: string): Buffer {
  const trimmed = pub_key_b64.trim();
  if (!/^[A-Za-z0-9_-]{43}$/.test(trimmed)) {
    throw new Error("Invalid Ed25519 public key encoding (expected 43-char base64url)");
  }
  const raw = Buffer.from(trimmed, "base64url");
  if (raw.length !== 32) {
    throw new Error(`Invalid Ed25519 public key length: expected 32 bytes, got ${raw.length}`);
  }
  assert_nonzero(raw, "Ed25519 public key");
  return raw;
}

export function import_ed25519_public_key(pub_key_b64: string): { public_key: crypto.KeyObject; raw: Buffer } {
  const raw = decode_ed25519_public_key_raw(pub_key_b64);
  const der = Buffer.concat([ED25519_SPKI_PREFIX, raw]);
  const public_key = crypto.createPublicKey({ key: der, format: "der", type: "spki" });
  return { public_key, raw };
}

function export_ed25519_public_key_b64(public_key: crypto.KeyObject): string {
  const spki = public_key.export({ format: "der", type: "spki" });
  if (
    spki.length !== ED25519_SPKI_PREFIX.length + 32 ||
    !spki.subarray(0, ED25519_SPKI_PREFIX.length).equals(ED25519_SPKI_PREFIX)
  ) {
    throw new Error("Unexpected Ed25519 SPKI DER encoding");
  }
  return spki.subarray(ED25519_SPKI_PREFIX.length).toString("base64url");
}

function generate_ed25519_record(instance: string): { record: StoredIdentityRecord; keypair: Omit<Ed25519IdentityKeyPair, "storage"> } {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const pub_key_b64 = export_ed25519_public_key_b64(publicKey);
  const priv_pkcs8_b64 = privateKey.export({ format: "der", type: "pkcs8" }).toString("base64url");
  const created_at = new Date().toISOString();
  const fingerprint_hex = ed25519_public_key_fingerprint_hex(pub_key_b64);
  const fingerprint_grouped = format_fingerprint_grouped(fingerprint_hex);
  const record: StoredIdentityRecord = {
    version: 1,
    alg: "ed25519",
    instance,
    created_at,
    pub_key_b64,
    priv_pkcs8_b64,
  };
  return {
    record,
    keypair: {
      public_key: publicKey,
      private_key: privateKey,
      public_key_b64: pub_key_b64,
      fingerprint_hex,
      fingerprint_grouped,
      instance,
      created_at,
    },
  };
}

function parse_and_validate_record(
  raw_json: string,
  expected_instance: string,
  storage: "keyring" | "file",
  source_label: string,
): Ed25519IdentityKeyPair {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw_json);
  } catch {
    throw new Error(`Companion identity key in ${source_label} is corrupt (invalid JSON). Refusing to generate a replacement silently; fix it or run "browser-companion-mcp rotate-identity --confirm".`);
  }
  if (!parsed || typeof parsed !== "object") {
    throw new Error(`Companion identity key in ${source_label} is corrupt (expected JSON object).`);
  }
  const obj = parsed as Record<string, unknown>;
  if (obj.version !== 1 || obj.alg !== "ed25519") {
    throw new Error(`Companion identity key in ${source_label} has unsupported version or algorithm.`);
  }
  if (typeof obj.pub_key_b64 !== "string" || typeof obj.priv_pkcs8_b64 !== "string") {
    throw new Error(`Companion identity key in ${source_label} is missing key material.`);
  }
  if (typeof obj.instance === "string" && obj.instance !== expected_instance) {
    throw new Error(`Companion identity key in ${source_label} belongs to instance "${obj.instance}", not "${expected_instance}".`);
  }

  let private_key: crypto.KeyObject;
  let derived_public_key: crypto.KeyObject;
  let derived_pub_b64: string;
  try {
    const der = Buffer.from(obj.priv_pkcs8_b64.trim(), "base64url");
    private_key = crypto.createPrivateKey({ key: der, format: "der", type: "pkcs8" });
    if (private_key.asymmetricKeyType !== "ed25519") {
      throw new Error("not ed25519");
    }
    derived_public_key = crypto.createPublicKey(private_key);
    derived_pub_b64 = export_ed25519_public_key_b64(derived_public_key);
  } catch {
    throw new Error(`Companion identity key in ${source_label} has an unreadable Ed25519 private key. Refusing to generate a replacement silently; run "browser-companion-mcp rotate-identity --confirm" to replace it explicitly.`);
  }

  // Ensure stored public key matches the private key (fail closed on tampering/corruption).
  const stored_pub_raw = decode_ed25519_public_key_raw(obj.pub_key_b64);
  const derived_pub_raw = decode_ed25519_public_key_raw(derived_pub_b64);
  if (!crypto.timingSafeEqual(stored_pub_raw, derived_pub_raw)) {
    throw new Error(`Companion identity key in ${source_label} is inconsistent (public key does not match private key).`);
  }

  const fingerprint_hex = ed25519_public_key_fingerprint_hex(derived_pub_b64);
  return {
    public_key: derived_public_key,
    private_key,
    public_key_b64: derived_pub_b64,
    fingerprint_hex,
    fingerprint_grouped: format_fingerprint_grouped(fingerprint_hex),
    instance: expected_instance,
    created_at: typeof obj.created_at === "string" ? obj.created_at : "",
    storage,
  };
}

function looks_locked(result: run_result): boolean {
  if (result.code === 0) return false;
  const text = result.stderr.toLowerCase();
  return text.includes("locked") || text.includes("unlock");
}

function assert_owner_only_path(file_path: string, kind: "directory" | "file"): void {
  const st = fs.lstatSync(file_path);
  if (st.isSymbolicLink()) {
    throw new Error(`Refusing to use symlinked ${kind}: ${file_path}`);
  }
  if (kind === "directory" && !st.isDirectory()) {
    throw new Error(`Expected directory at ${file_path}`);
  }
  if (kind === "file" && !st.isFile()) {
    throw new Error(`Expected regular file at ${file_path}`);
  }
  if (process.platform !== "win32") {
    const uid = typeof process.getuid === "function" ? process.getuid() : undefined;
    if (uid !== undefined && st.uid !== uid) {
      throw new Error(`Refusing to use ${kind} not owned by current user: ${file_path}`);
    }
    const mode = st.mode & 0o777;
    if ((mode & 0o077) !== 0) {
      throw new Error(
        `Refusing to use ${kind} with group or other permissions (mode ${mode.toString(8).padStart(3, "0")}): ${file_path}. Fix permissions to ${kind === "directory" ? "0700" : "0600"}.`,
      );
    }
  }
}

function read_identity_file(file_path: string, instance: string): Ed25519IdentityKeyPair | null {
  const dir_path = path.dirname(file_path);
  if (!fs.existsSync(file_path)) {
    // Check lstat too in case it's a dangling symlink.
    try {
      const lst = fs.lstatSync(file_path);
      if (lst.isSymbolicLink()) {
        throw new Error(`Refusing to use symlinked file: ${file_path}`);
      }
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") return null;
      throw err;
    }
    return null;
  }
  assert_owner_only_path(dir_path, "directory");
  assert_owner_only_path(file_path, "file");
  let raw: string;
  try {
    raw = fs.readFileSync(file_path, "utf8");
  } catch (err) {
    throw new Error(`Could not read companion identity key file ${file_path}: ${(err as Error).message}`);
  }
  return parse_and_validate_record(raw, instance, "file", file_path);
}

function write_identity_file(file_path: string, record: StoredIdentityRecord): void {
  const dir_path = path.dirname(file_path);
  if (fs.existsSync(dir_path)) {
    assert_owner_only_path(dir_path, "directory");
  } else {
    fs.mkdirSync(dir_path, { recursive: true, mode: 0o700 });
    if (process.platform !== "win32") {
      fs.chmodSync(dir_path, 0o700);
    }
  }
  // Refuse replacing a symlink at target path.
  try {
    const lst = fs.lstatSync(file_path);
    if (lst.isSymbolicLink()) {
      throw new Error(`Refusing to overwrite symlinked file: ${file_path}`);
    }
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
  }

  const tmp = `${file_path}.tmp.${process.pid}.${crypto.randomBytes(6).toString("hex")}`;
  const payload = JSON.stringify(record, null, 2) + "\n";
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


function keyring_marker_path(dir_path: string): string {
  return path.join(dir_path, IDENTITY_KEYRING_MARKER_FILE);
}

function has_keyring_marker(dir_path: string): boolean {
  const mp = keyring_marker_path(dir_path);
  try {
    const lst = fs.lstatSync(mp);
    if (lst.isSymbolicLink()) {
      throw new Error(`Refusing to use symlinked keyring marker file: ${mp}`);
    }
    return lst.isFile();
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return false;
    throw err;
  }
}

function write_keyring_marker(dir_path: string, instance: string, fingerprint_hex: string): void {
  const mp = keyring_marker_path(dir_path);
  if (fs.existsSync(dir_path)) {
    assert_owner_only_path(dir_path, "directory");
  } else {
    fs.mkdirSync(dir_path, { recursive: true, mode: 0o700 });
    if (process.platform !== "win32") fs.chmodSync(dir_path, 0o700);
  }
  try {
    const lst = fs.lstatSync(mp);
    if (lst.isSymbolicLink()) throw new Error(`Refusing to overwrite symlinked file: ${mp}`);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
  }
  const tmp = `${mp}.tmp.${process.pid}.${crypto.randomBytes(6).toString("hex")}`;
  const payload = JSON.stringify({ version: 1, instance, storage: "keyring", fingerprint_hex }, null, 2) + "\n";
  const fd = fs.openSync(tmp, "wx", 0o600);
  try {
    fs.writeSync(fd, payload, undefined, "utf8");
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  if (process.platform !== "win32") fs.chmodSync(tmp, 0o600);
  fs.renameSync(tmp, mp);
}

function remove_keyring_marker(dir_path: string): void {
  const mp = keyring_marker_path(dir_path);
  try {
    const lst = fs.lstatSync(mp);
    if (!lst.isSymbolicLink() && lst.isFile()) fs.unlinkSync(mp);
  } catch {
    // Ignore ENOENT.
  }
}

async function read_identity_keyring(secret_tool: string, instance: string, run: runner): Promise<Ed25519IdentityKeyPair | null> {
  const res = await run(secret_tool, ["lookup", ...identity_key_attrs(instance)]);
  if (res.timed_out) {
    throw new Error("Reading the companion identity key from OS keyring timed out.");
  }
  if (looks_locked(res)) {
    throw new Error("The OS keyring is locked. Unlock it before starting the companion so the existing identity key is not replaced.");
  }
  if (res.code !== 0) {
    if (res.code === 1 && !res.stderr.trim()) return null;
    throw new Error("Reading the companion identity key from OS keyring failed.");
  }
  const raw = res.stdout.replace(/\r?\n$/, "");
  if (!raw) return null;
  return parse_and_validate_record(raw, instance, "keyring", "OS keyring");
}

async function write_identity_keyring(secret_tool: string, instance: string, record: StoredIdentityRecord, run: runner): Promise<void> {
  const res = await run(
    secret_tool,
    ["store", "--label", `Browser Companion identity key (${instance})`, ...identity_key_attrs(instance)],
    JSON.stringify(record),
  );
  if (res.timed_out) {
    throw new Error("Saving the companion identity key to OS keyring timed out.");
  }
  if (looks_locked(res)) {
    throw new Error("The OS keyring is locked. Unlock it before saving the companion identity key.");
  }
  if (res.code !== 0) {
    throw new Error("Saving the companion identity key to OS keyring failed.");
  }
}

async function delete_identity_keyring(secret_tool: string, instance: string, run: runner): Promise<void> {
  await run(secret_tool, ["clear", ...identity_key_attrs(instance)]);
}

/**
 * Load the lasting Ed25519 identity key for an instance, or create it on first run.
 * Fails closed on locked keyring, corrupt key material, symlinks, or non-owner-only permissions.
 */
export async function load_or_create_identity_key(opts: IdentityKeyStoreOptions = {}): Promise<Ed25519IdentityKeyPair> {
  const instance = validate_identity_instance(opts.instance);
  const run = opts.run ?? run_command;
  const dir_path = instance_data_dir(instance, opts.env, opts.data_dir);
  const file_path = path.join(dir_path, IDENTITY_KEY_FILE);

  const prepared = opts.disable_keyring
    ? { state: null, secret_tool: null }
    : await prepare_storage_for_attrs(
        { platform: opts.platform, run, instance, is_executable: opts.is_executable },
        identity_key_attrs(instance),
      );

  if (prepared.state === "locked") {
    throw new Error(
      "The OS keyring is locked. Unlock it before starting the companion so the existing identity key is not replaced.",
    );
  }

  if (prepared.state === "secret-service" && prepared.secret_tool) {
    const from_keyring = await read_identity_keyring(prepared.secret_tool, instance, run);
    if (from_keyring) {
      // Also for a key made before this note existed, so that a missing keyring never leads to a second identity.
      if (!has_keyring_marker(dir_path)) write_keyring_marker(dir_path, instance, from_keyring.fingerprint_hex);
      return from_keyring;
    }

    // Do not silently create a second identity if a file-backed key already exists for this instance.
    const from_file = read_identity_file(file_path, instance);
    if (from_file) return from_file;

    const { record, keypair } = generate_ed25519_record(instance);
    await write_identity_keyring(prepared.secret_tool, instance, record, run);
    write_keyring_marker(dir_path, instance, keypair.fingerprint_hex);
    return { ...keypair, storage: "keyring" };
  }

  if (!opts.disable_keyring && has_keyring_marker(dir_path)) {
    throw new Error(
      `Companion identity key for instance "${instance}" is stored in the OS keyring, which is currently unavailable. Refusing to create a second identity key in a file.`,
    );
  }

  const from_file = read_identity_file(file_path, instance);
  if (from_file) return from_file;

  const { record, keypair } = generate_ed25519_record(instance);
  write_identity_file(file_path, record);
  return { ...keypair, storage: "file" };
}

/**
 * Explicitly rotate the companion identity key for an instance.
 * Refuses without confirm=true. Replaces the stored key and returns the new keypair.
 */
export async function rotate_identity_key(
  opts: IdentityKeyStoreOptions & { confirm?: boolean },
): Promise<{ previous_fingerprint_grouped: string | null; identity: Ed25519IdentityKeyPair }> {
  if (opts.confirm !== true) {
    throw new Error(
      'Refusing to rotate the companion identity key without --confirm. Rotating invalidates every pinned client bridge until each bridge confirms the new fingerprint out of band.',
    );
  }

  const instance = validate_identity_instance(opts.instance);
  const run = opts.run ?? run_command;
  const dir_path = instance_data_dir(instance, opts.env, opts.data_dir);
  const file_path = path.join(dir_path, IDENTITY_KEY_FILE);

  const prepared = opts.disable_keyring
    ? { state: null, secret_tool: null }
    : await prepare_storage_for_attrs(
        { platform: opts.platform, run, instance, is_executable: opts.is_executable },
        identity_key_attrs(instance),
      );

  if (prepared.state === "locked") {
    throw new Error("The OS keyring is locked. Unlock it before rotating the companion identity key.");
  }
  if (prepared.state !== "secret-service" && has_keyring_marker(dir_path)) {
    // The old key would still be in the keyring, and would come back into use with it.
    throw new Error(
      `Companion identity key for instance "${instance}" is stored in the OS keyring, which is currently unavailable. Refusing to rotate, because the old key could come back into use. Make the keyring available and try again.`,
    );
  }

  let previous_fingerprint_grouped: string | null = null;
  if (prepared.state === "secret-service" && prepared.secret_tool) {
    try {
      const existing = await read_identity_keyring(prepared.secret_tool, instance, run);
      if (existing) previous_fingerprint_grouped = existing.fingerprint_grouped;
    } catch {
      // Explicit --confirm rotation is allowed to replace a corrupt key.
    }
  }
  if (!previous_fingerprint_grouped) {
    try {
      const existing = read_identity_file(file_path, instance);
      if (existing) previous_fingerprint_grouped = existing.fingerprint_grouped;
    } catch {
      // Explicit --confirm rotation is allowed to replace a corrupt key.
    }
  }

  const { record, keypair } = generate_ed25519_record(instance);

  if (prepared.state === "secret-service" && prepared.secret_tool) {
    await write_identity_keyring(prepared.secret_tool, instance, record, run);
    write_keyring_marker(dir_path, instance, keypair.fingerprint_hex);
    // Remove any stale file copy so only one active identity key exists.
    try {
      const lst = fs.lstatSync(file_path);
      if (!lst.isSymbolicLink() && lst.isFile()) {
        fs.unlinkSync(file_path);
      }
    } catch {
      // Ignore ENOENT.
    }
    return { previous_fingerprint_grouped, identity: { ...keypair, storage: "keyring" } };
  }

  write_identity_file(file_path, record);
  remove_keyring_marker(dir_path);
  if (!opts.disable_keyring && prepared.secret_tool) {
    try { await delete_identity_keyring(prepared.secret_tool, instance, run); } catch { /* ignore */ }
  }
  return { previous_fingerprint_grouped, identity: { ...keypair, storage: "file" } };
}

/** Validate and decode a 32-byte base64url handshake nonce (43 chars, non-zero). */
export function decode_kx_nonce_raw(nonce_b64: string, label = "handshake nonce"): Buffer {
  const trimmed = nonce_b64.trim();
  if (!/^[A-Za-z0-9_-]{43}$/.test(trimmed)) {
    throw new Error(`Invalid ${label} encoding (expected 43-char base64url)`);
  }
  const raw = Buffer.from(trimmed, "base64url");
  if (raw.length !== 32) {
    throw new Error(`Invalid ${label} length: expected 32 bytes, got ${raw.length}`);
  }
  assert_nonzero(raw, label);
  return raw;
}

/** Generate a fresh 32-byte CSPRNG handshake nonce encoded as base64url. */
export function generate_kx_nonce(): string {
  return crypto.randomBytes(32).toString("base64url");
}

function length_prefix_parts(parts: Buffer[]): Buffer {
  const chunks: Buffer[] = [];
  for (const part of parts) {
    const len = Buffer.alloc(4);
    len.writeUInt32BE(part.length, 0);
    chunks.push(len, part);
  }
  return Buffer.concat(chunks);
}

/**
 * Derive a 32-byte per-connection HKDF salt from both peers' fresh random nonces.
 * Mixing both nonces guarantees fresh session keys on every bridge connection (closing B1/B2).
 */
export function derive_kx_v2_salt(client_nonce_b64: string, companion_nonce_b64: string): Buffer {
  const domain = Buffer.from(KX_V2_SALT_DOMAIN, "utf8");
  const client_raw = decode_kx_nonce_raw(client_nonce_b64, "clientNonce");
  const companion_raw = decode_kx_nonce_raw(companion_nonce_b64, "companionNonce");
  return crypto
    .createHash("sha256")
    .update(length_prefix_parts([domain, client_raw, companion_raw]))
    .digest();
}

export interface KxV2TranscriptInput {
  kx_v: string;
  e2ee_version: string;
  identity_pub_key_b64: string;
  ephemeral_pub_key_b64: string;
  client_pub_key_b64: string;
  client_nonce_b64: string;
  companion_nonce_b64: string;
}

/**
 * Canonical length-prefixed transcript for e2ee_kx_v2 companion identity signatures (B1/B2/B4).
 * Binds domain tag, handshake version, negotiated E2EE version, lasting Ed25519 identity pubkey,
 * companion ephemeral X25519 pubkey, bridge X25519 pubkey, clientNonce, and companionNonce.
 */
export function build_kx_v2_transcript(input: KxV2TranscriptInput): Buffer {
  const domain = Buffer.from(IDENTITY_KX_DOMAIN, "utf8");
  const version = Buffer.from(input.kx_v, "utf8");
  const e2ee_ver = Buffer.from(input.e2ee_version, "utf8");
  const identity_raw = decode_ed25519_public_key_raw(input.identity_pub_key_b64);
  const ephemeral_raw = Buffer.from(input.ephemeral_pub_key_b64.trim(), "base64url");
  if (ephemeral_raw.length !== 32) {
    throw new Error(`Invalid ephemeral X25519 public key length: expected 32 bytes, got ${ephemeral_raw.length}`);
  }
  assert_nonzero(ephemeral_raw, "ephemeral X25519 public key");
  const client_raw = Buffer.from(input.client_pub_key_b64.trim(), "base64url");
  if (client_raw.length !== 32) {
    throw new Error(`Invalid client X25519 public key length: expected 32 bytes, got ${client_raw.length}`);
  }
  assert_nonzero(client_raw, "client X25519 public key");
  const client_nonce_raw = decode_kx_nonce_raw(input.client_nonce_b64, "clientNonce");
  const companion_nonce_raw = decode_kx_nonce_raw(input.companion_nonce_b64, "companionNonce");

  return length_prefix_parts([
    domain,
    version,
    e2ee_ver,
    identity_raw,
    ephemeral_raw,
    client_raw,
    client_nonce_raw,
    companion_nonce_raw,
  ]);
}

export interface SignKeyExchangeBinding {
  e2ee_version?: string;
  client_pub_key_b64?: string;
  client_nonce_b64?: string;
  companion_nonce_b64?: string;
}

/**
 * Sign the companion's ephemeral X25519 public key with its lasting Ed25519 identity key.
 * When full handshake binding (client_pub_key_b64, client_nonce_b64, companion_nonce_b64, e2ee_version)
 * is supplied, signs the full B1/B2/B4 transcript and returns clientNonce + companionNonce.
 */
export function sign_ephemeral_key_exchange(
  identity: Ed25519IdentityKeyPair,
  ephemeral_pub_key_b64: string,
  binding?: SignKeyExchangeBinding,
): {
  kx_v: typeof E2EE_KX_V2;
  identityPubKey: string;
  identitySig: string;
  clientNonce?: string;
  companionNonce?: string;
} {
  if (binding?.client_pub_key_b64 && binding?.client_nonce_b64 && binding?.companion_nonce_b64) {
    const e2ee_version = binding.e2ee_version ?? "e2ee_v2";
    const transcript = build_kx_v2_transcript({
      kx_v: E2EE_KX_V2,
      e2ee_version,
      identity_pub_key_b64: identity.public_key_b64,
      ephemeral_pub_key_b64,
      client_pub_key_b64: binding.client_pub_key_b64,
      client_nonce_b64: binding.client_nonce_b64,
      companion_nonce_b64: binding.companion_nonce_b64,
    });
    const sig = crypto.sign(null, transcript, identity.private_key);
    return {
      kx_v: E2EE_KX_V2,
      identityPubKey: identity.public_key_b64,
      identitySig: sig.toString("base64url"),
      clientNonce: binding.client_nonce_b64,
      companionNonce: binding.companion_nonce_b64,
    };
  }
  // Unsolicited ready-frame announcement (no client nonce yet); bridge requires full bound handshake.
  const domain = Buffer.from("bcm-companion-id-v1", "utf8");
  const version = Buffer.from(E2EE_KX_V2, "utf8");
  const identity_raw = decode_ed25519_public_key_raw(identity.public_key_b64);
  const ephemeral_raw = Buffer.from(ephemeral_pub_key_b64.trim(), "base64url");
  if (ephemeral_raw.length !== 32) {
    throw new Error(`Invalid ephemeral X25519 public key length: expected 32 bytes, got ${ephemeral_raw.length}`);
  }
  assert_nonzero(ephemeral_raw, "ephemeral X25519 public key");
  const sig = crypto.sign(null, length_prefix_parts([domain, version, identity_raw, ephemeral_raw]), identity.private_key);
  return {
    kx_v: E2EE_KX_V2,
    identityPubKey: identity.public_key_b64,
    identitySig: sig.toString("base64url"),
  };
}

/**
 * Verify a companion's e2ee_kx_v2 key_exchange frame signature over the full B1/B2/B4 transcript:
 * requires kx_v === "e2ee_kx_v2", e2ee_version === "e2ee_v2", matching clientNonce, valid companionNonce,
 * bound bridge client_pub_key_b64, and valid Ed25519 signature. Fails closed on any invalid input.
 */
export function verify_ephemeral_key_exchange(input: {
  kx_v: unknown;
  e2ee_version: unknown;
  identity_pub_key_b64: unknown;
  identity_sig_b64: unknown;
  ephemeral_pub_key_b64: unknown;
  client_pub_key_b64: unknown;
  expected_client_nonce_b64: string;
  client_nonce_b64: unknown;
  companion_nonce_b64: unknown;
}): {
  identity_pub_key_b64: string;
  fingerprint_hex: string;
  fingerprint_grouped: string;
  combined_salt: Buffer;
} {
  if (input.kx_v !== E2EE_KX_V2) {
    throw new Error(
      `Unsupported or missing companion key-exchange version (expected ${E2EE_KX_V2}). The companion may be outdated or the relay may have stripped identity binding.`,
    );
  }
  if (input.e2ee_version !== "e2ee_v2") {
    throw new Error(
      `Refusing downgraded or unsupported E2EE version "${String(input.e2ee_version ?? "")}" (bridge requires e2ee_v2).`,
    );
  }
  if (typeof input.identity_pub_key_b64 !== "string" || !input.identity_pub_key_b64.trim()) {
    throw new Error("Companion key_exchange frame is missing identityPubKey.");
  }
  if (typeof input.identity_sig_b64 !== "string" || !input.identity_sig_b64.trim()) {
    throw new Error("Companion key_exchange frame is missing identitySig.");
  }
  if (typeof input.ephemeral_pub_key_b64 !== "string" || !input.ephemeral_pub_key_b64.trim()) {
    throw new Error("Companion key_exchange frame is missing ephemeral pubKey.");
  }
  if (typeof input.client_pub_key_b64 !== "string" || !input.client_pub_key_b64.trim()) {
    throw new Error("Bridge client X25519 public key is missing.");
  }
  if (typeof input.client_nonce_b64 !== "string" || !input.client_nonce_b64.trim()) {
    throw new Error("Companion key_exchange frame is missing clientNonce.");
  }
  if (typeof input.companion_nonce_b64 !== "string" || !input.companion_nonce_b64.trim()) {
    throw new Error("Companion key_exchange frame is missing companionNonce.");
  }

  const expected_nonce_raw = decode_kx_nonce_raw(input.expected_client_nonce_b64, "expected clientNonce");
  const actual_nonce_raw = decode_kx_nonce_raw(input.client_nonce_b64, "clientNonce");
  if (!crypto.timingSafeEqual(expected_nonce_raw, actual_nonce_raw)) {
    throw new Error("Companion key_exchange clientNonce does not match this bridge connection (possible replay).");
  }

  const { public_key } = import_ed25519_public_key(input.identity_pub_key_b64);
  const sig_trimmed = input.identity_sig_b64.trim();
  if (!/^[A-Za-z0-9_-]{86}$/.test(sig_trimmed)) {
    throw new Error("Companion key_exchange identitySig has invalid encoding.");
  }
  const sig_buf = Buffer.from(sig_trimmed, "base64url");
  if (sig_buf.length !== 64) {
    throw new Error("Companion key_exchange identitySig must be 64 bytes.");
  }

  const transcript = build_kx_v2_transcript({
    kx_v: E2EE_KX_V2,
    e2ee_version: "e2ee_v2",
    identity_pub_key_b64: input.identity_pub_key_b64.trim(),
    ephemeral_pub_key_b64: input.ephemeral_pub_key_b64.trim(),
    client_pub_key_b64: input.client_pub_key_b64.trim(),
    client_nonce_b64: input.client_nonce_b64.trim(),
    companion_nonce_b64: input.companion_nonce_b64.trim(),
  });

  const ok = crypto.verify(null, transcript, public_key, sig_buf);
  if (!ok) {
    throw new Error(
      "Companion identity signature verification failed. The handshake transcript (keys, nonces, or version) was tampered with.",
    );
  }

  const identity_pub_key_b64 = input.identity_pub_key_b64.trim();
  const fingerprint_hex = ed25519_public_key_fingerprint_hex(identity_pub_key_b64);
  const fingerprint_grouped = e2ee_public_key_fingerprint(identity_pub_key_b64);
  const combined_salt = derive_kx_v2_salt(input.client_nonce_b64.trim(), input.companion_nonce_b64.trim());
  return { identity_pub_key_b64, fingerprint_hex, fingerprint_grouped, combined_salt };
}
