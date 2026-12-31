import crypto from "node:crypto";

export const E2EE_VERSION = "e2ee_v1" as const;
export const E2EE_V2_VERSION = "e2ee_v2" as const;
export type E2eeVersion = typeof E2EE_VERSION | typeof E2EE_V2_VERSION;
export type E2eeRole = "companion" | "client";
export type E2eeDirection = "c2s" | "s2c";

const HKDF_INFO = Buffer.from("mcp-relay-e2ee-v1", "utf8");
const HKDF_INFO_V2_C2S = Buffer.from("mcp-relay-e2ee-v2|client_to_companion", "utf8");
const HKDF_INFO_V2_S2C = Buffer.from("mcp-relay-e2ee-v2|companion_to_client", "utf8");
const DEFAULT_SALT = Buffer.alloc(32);
/** ASN.1 SPKI prefix for a 32-byte raw X25519 public key. */
const X25519_SPKI_PREFIX = Buffer.from("302a300506032b656e032100", "hex");

/** Maximum messages per key before failing closed (security-standard §9 point 15). */
export const MAX_NONCE_COUNTER = 0x1_0000_0000n;
/** Out-of-order sliding window size; any counter at or below (highest - window) is permanently rejected. */
export const REPLAY_WINDOW_SIZE = 10_000n;

export interface E2eeKeyPair {
  publicKey: crypto.KeyObject;
  privateKey: crypto.KeyObject;
  /** 32-byte raw X25519 public key encoded as base64url (no padding). */
  publicKeyBase64Url: string;
}

export interface E2eeEnvelope {
  v: E2eeVersion;
  /** 12-byte (96-bit) nonce encoded as base64url (4-byte random prefix + 8-byte monotonic counter). */
  nonce: string;
  /** AES-256-GCM ciphertext encoded as base64url. */
  ciphertext: string;
  /** 16-byte GCM authentication tag encoded as base64url. */
  tag: string;
  /** Optional sender 32-byte raw X25519 public key (base64url). */
  senderPubKey?: string;
}

export interface E2eeSessionOptions {
  keyPair?: E2eeKeyPair;
  pinnedPeerPubKey?: string;
  salt?: Buffer | Uint8Array | string;
  /** Protocol role required for e2ee_v2 directional key derivation ("companion" or "client"). */
  role?: E2eeRole;
  /** Default envelope version used by encrypt(). Defaults to "e2ee_v1" unless role is provided with "e2ee_v2". */
  version?: E2eeVersion;
  /** Allow decrypting legacy e2ee_v1 envelopes on an e2ee_v2 session during coordinated rollout (default: true). */
  allow_v1_fallback?: boolean;
}

interface ReplayWindowState {
  expected_prefix?: string;
  highest_counter: bigint;
  seen_in_window: Set<bigint>;
}

export function isE2eeEnvelope(value: unknown): value is E2eeEnvelope {
  if (!value || typeof value !== "object") return false;
  const v = value as Record<string, unknown>;
  return (
    (v.v === E2EE_VERSION || v.v === E2EE_V2_VERSION) &&
    typeof v.nonce === "string" &&
    typeof v.ciphertext === "string" &&
    typeof v.tag === "string" &&
    (v.senderPubKey === undefined || typeof v.senderPubKey === "string")
  );
}

export function is_e2ee_v2_envelope(value: unknown): value is E2eeEnvelope {
  return isE2eeEnvelope(value) && value.v === E2EE_V2_VERSION;
}

/**
 * Build a structured, delimiter-safe AAD string for e2ee_v2 binding version,
 * direction, message type, and correlation id. Rejects the delimiter ("|") and
 * control characters in msg_type and correlation_id.
 */
export function build_e2ee_v2_aad(direction: E2eeDirection, msg_type: string, correlation_id: string): string {
  if (direction !== "c2s" && direction !== "s2c") {
    throw new Error(`Invalid e2ee_v2 AAD direction: ${String(direction)}`);
  }
  const forbidden = /[|\r\n\0]/;
  if (!msg_type || forbidden.test(msg_type)) {
    throw new Error("Invalid e2ee_v2 AAD msg_type: must be non-empty and free of '|' or control characters");
  }
  if (!correlation_id || forbidden.test(correlation_id)) {
    throw new Error("Invalid e2ee_v2 AAD correlation_id: must be non-empty and free of '|' or control characters");
  }
  return `${E2EE_V2_VERSION}|${direction}|${msg_type}|${correlation_id}`;
}

function assert_nonzero_bytes(buf: Buffer, label: string): void {
  let acc = 0;
  for (let i = 0; i < buf.length; i++) {
    acc |= buf[i];
  }
  if (acc === 0) {
    throw new Error(`Rejected low-order or all-zero X25519 ${label}`);
  }
}

function compute_x25519_shared_secret(
  private_key: crypto.KeyObject,
  peer_public_key: crypto.KeyObject,
): Buffer {
  let shared_secret: Buffer;
  try {
    shared_secret = crypto.diffieHellman({ privateKey: private_key, publicKey: peer_public_key });
  } catch {
    throw new Error("Rejected low-order or invalid X25519 peer public key");
  }
  assert_nonzero_bytes(shared_secret, "shared secret");
  return shared_secret;
}

function parse_salt(salt?: Buffer | Uint8Array | string): Buffer | undefined {
  if (salt === undefined) return undefined;
  return typeof salt === "string" ? Buffer.from(salt, "base64url") : Buffer.from(salt);
}

/** Generate an ephemeral X25519 key pair using Node's native crypto. */
export function generateKeyPair(): E2eeKeyPair {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("x25519");
  const spki = publicKey.export({ format: "der", type: "spki" });
  if (spki.length !== X25519_SPKI_PREFIX.length + 32 || !spki.subarray(0, X25519_SPKI_PREFIX.length).equals(X25519_SPKI_PREFIX)) {
    throw new Error("Unexpected X25519 SPKI DER encoding");
  }
  const rawPub = spki.subarray(X25519_SPKI_PREFIX.length);
  return {
    publicKey,
    privateKey,
    publicKeyBase64Url: rawPub.toString("base64url"),
  };
}

/** SHA-256 fingerprint of a 32-byte X25519 public key, as grouped hex. For local display only. */
export function e2ee_public_key_fingerprint(public_key_b64url: string): string {
  const raw = Buffer.from(public_key_b64url.trim(), "base64url");
  if (raw.length !== 32) {
    throw new Error("E2EE public key fingerprint needs a 32-byte X25519 public key");
  }
  const hex = crypto.createHash("sha256").update(raw).digest("hex");
  return (hex.match(/.{4}/g) ?? []).join(" ");
}

/** Import a 32-byte raw X25519 peer public key from base64url, rejecting all-zero keys. */
export function importPeerPublicKey(base64url: string): crypto.KeyObject {
  const trimmed = base64url.trim();
  const raw = Buffer.from(trimmed, "base64url");
  if (raw.length !== 32) {
    throw new Error(`Invalid X25519 public key length: expected 32 bytes, got ${raw.length}`);
  }
  assert_nonzero_bytes(raw, "peer public key");
  const der = Buffer.concat([X25519_SPKI_PREFIX, raw]);
  return crypto.createPublicKey({ key: der, format: "der", type: "spki" });
}

/** Derive a 32-byte legacy e2ee_v1 AES-256-GCM session key via X25519 ECDH + HKDF-SHA256. */
export function deriveSessionKey(
  privateKey: crypto.KeyObject,
  peerPublicKey: crypto.KeyObject,
  salt?: Buffer | Uint8Array | string,
): Buffer {
  const sharedSecret = compute_x25519_shared_secret(privateKey, peerPublicKey);
  const saltBuf = parse_salt(salt) ?? DEFAULT_SALT;
  const derived = crypto.hkdfSync("sha256", sharedSecret, saltBuf, HKDF_INFO, 32);
  return Buffer.from(derived);
}

/**
 * Derive separate 32-byte AES-256-GCM send and receive keys for e2ee_v2.
 * Salt binds both public keys in canonical order (companion || client) plus any
 * optional handshake salt; HKDF info domain-separates each direction so reflected
 * ciphertexts cannot be decrypted by their own sender.
 */
export function derive_directional_keys(options: {
  private_key: crypto.KeyObject;
  local_pub_b64: string;
  peer_public_key: crypto.KeyObject;
  peer_pub_b64: string;
  role: E2eeRole;
  salt?: Buffer | Uint8Array | string;
}): { send_key: Buffer; recv_key: Buffer } {
  const shared_secret = compute_x25519_shared_secret(options.private_key, options.peer_public_key);

  const local_raw = Buffer.from(options.local_pub_b64.trim(), "base64url");
  const peer_raw = Buffer.from(options.peer_pub_b64.trim(), "base64url");
  if (local_raw.length !== 32 || peer_raw.length !== 32) {
    throw new Error("Invalid X25519 public key length for directional key derivation");
  }
  const companion_raw = options.role === "companion" ? local_raw : peer_raw;
  const client_raw = options.role === "client" ? local_raw : peer_raw;
  const extra_salt = parse_salt(options.salt);
  const bound_salt = extra_salt
    ? Buffer.concat([companion_raw, client_raw, extra_salt])
    : Buffer.concat([companion_raw, client_raw]);

  const c2s_key = Buffer.from(crypto.hkdfSync("sha256", shared_secret, bound_salt, HKDF_INFO_V2_C2S, 32));
  const s2c_key = Buffer.from(crypto.hkdfSync("sha256", shared_secret, bound_salt, HKDF_INFO_V2_S2C, 32));

  return options.role === "companion"
    ? { send_key: s2c_key, recv_key: c2s_key }
    : { send_key: c2s_key, recv_key: s2c_key };
}

/**
 * Stateful E2EE session supporting e2ee_v2 (directional X25519+HKDF-SHA256 keys,
 * pubkey-bound salt, mandatory structured AAD, bounded monotonic nonces, and
 * non-forgetting sliding-window replay floor) with optional e2ee_v1 compatibility.
 */
export class E2eeSession {
  readonly localKeyPair: E2eeKeyPair;
  readonly pinnedPeerPubKey?: string;
  readonly role?: E2eeRole;
  readonly version: E2eeVersion;
  readonly allow_v1_fallback: boolean;

  private peerPubKeyB64?: string;
  private sessionKey?: Buffer;
  private sessionKeyId?: string;
  private v2_send_key?: Buffer;
  private v2_recv_key?: Buffer;
  private v2_recv_key_id?: string;
  private readonly noncePrefix: Buffer;
  private sendCounter = 1n;
  private readonly replay_windows = new Map<string, ReplayWindowState>();
  // Session ratchet: set once any e2ee_v2 envelope authenticates; never cleared (not by re-key).
  private seen_v2_pinned = false;

  constructor(options: E2eeSessionOptions = {}) {
    this.localKeyPair = options.keyPair ?? generateKeyPair();
    this.noncePrefix = crypto.randomBytes(4);
    this.role = options.role;
    this.version = options.version ?? E2EE_VERSION;
    this.allow_v1_fallback = options.allow_v1_fallback ?? true;
    if (this.version === E2EE_V2_VERSION && !this.role) {
      throw new Error("e2ee_v2 requires an explicit role ('companion' or 'client') for directional keys");
    }
    if (options.pinnedPeerPubKey) {
      importPeerPublicKey(options.pinnedPeerPubKey);
      this.pinnedPeerPubKey = options.pinnedPeerPubKey.trim();
      this.setPeerPublicKey(this.pinnedPeerPubKey, options.salt);
    }
  }

  get publicKeyBase64Url(): string {
    return this.localKeyPair.publicKeyBase64Url;
  }

  get peerPublicKeyBase64Url(): string | undefined {
    return this.peerPubKeyB64;
  }

  get isReady(): boolean {
    return this.sessionKey !== undefined || this.v2_send_key !== undefined;
  }

  /** True once this session has authenticated an e2ee_v2 envelope; e2ee_v1 is then refused for the session lifetime. */
  get seen_v2(): boolean {
    return this.seen_v2_pinned;
  }

  /** Complete X25519 key agreement with a peer's 32-byte base64url public key. */
  setPeerPublicKey(peerPubKeyBase64Url: string, salt?: Buffer | Uint8Array | string): void {
    const normalized = peerPubKeyBase64Url.trim();
    if (this.pinnedPeerPubKey && this.pinnedPeerPubKey !== normalized) {
      throw new Error("Peer X25519 public key does not match pinned --e2ee-peer-pubkey");
    }
    const peerKey = importPeerPublicKey(normalized);
    // Replay windows are keyed by derived receive-key id and never cleared, so
    // repeating or changing key exchange cannot make an earlier message acceptable again.
    this.sessionKey = deriveSessionKey(this.localKeyPair.privateKey, peerKey, salt);
    this.sessionKeyId = crypto.createHash("sha256").update(this.sessionKey).digest("base64url");
    if (this.role) {
      const dir_keys = derive_directional_keys({
        private_key: this.localKeyPair.privateKey,
        local_pub_b64: this.localKeyPair.publicKeyBase64Url,
        peer_public_key: peerKey,
        peer_pub_b64: normalized,
        role: this.role,
        salt,
      });
      this.v2_send_key = dir_keys.send_key;
      this.v2_recv_key = dir_keys.recv_key;
      this.v2_recv_key_id = crypto.createHash("sha256").update(dir_keys.recv_key).digest("base64url");
    }
    this.peerPubKeyB64 = normalized;
  }

  /** Encrypt a UTF-8 string or JSON-serializable payload into an E2EE envelope. */
  encrypt(payload: string | unknown, aad?: string, version_override?: E2eeVersion): E2eeEnvelope {
    const active_version = version_override ?? this.version;
    if (active_version === E2EE_VERSION && this.seen_v2_pinned) {
      throw new Error("Session is pinned to e2ee_v2; refusing to send a legacy e2ee_v1 envelope");
    }
    const key = active_version === E2EE_V2_VERSION ? this.v2_send_key : this.sessionKey;
    if (!key) {
      throw new Error("E2EE session key not established (peer key exchange incomplete)");
    }
    if (active_version === E2EE_V2_VERSION && (typeof aad !== "string" || aad.length === 0)) {
      throw new Error("e2ee_v2 requires non-empty AAD on encrypt");
    }
    if (this.sendCounter > MAX_NONCE_COUNTER) {
      throw new Error("E2EE send nonce counter exhausted; rekey required");
    }
    const plaintext = typeof payload === "string" ? payload : JSON.stringify(payload);
    const nonce = Buffer.allocUnsafe(12);
    this.noncePrefix.copy(nonce, 0);
    nonce.writeBigUInt64BE(this.sendCounter++, 4);

    const cipher = crypto.createCipheriv("aes-256-gcm", key, nonce, { authTagLength: 16 });
    if (aad !== undefined) {
      cipher.setAAD(Buffer.from(aad, "utf8"));
    }
    const ciphertext = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
    const tag = cipher.getAuthTag();

    return {
      v: active_version,
      nonce: nonce.toString("base64url"),
      ciphertext: ciphertext.toString("base64url"),
      tag: tag.toString("base64url"),
    };
  }

  /** Decrypt and authenticate an E2EE envelope, rejecting replays, stale counters, and tampered frames. */
  decrypt(envelope: E2eeEnvelope, aad?: string): string {
    if (!isE2eeEnvelope(envelope)) {
      throw new Error("Invalid E2EE envelope");
    }
    const env_version = envelope.v;
    if (env_version === E2EE_VERSION && this.version === E2EE_V2_VERSION && !this.allow_v1_fallback) {
      throw new Error("Legacy e2ee_v1 envelopes are disabled on this e2ee_v2-only session");
    }
    // Downgrade protection: once e2ee_v2 has authenticated on this session, never accept e2ee_v1 again.
    if (env_version === E2EE_VERSION && this.seen_v2_pinned) {
      throw new Error("Session is pinned to e2ee_v2; legacy e2ee_v1 envelope rejected (downgrade refused)");
    }
    if (env_version === E2EE_V2_VERSION && (typeof aad !== "string" || aad.length === 0)) {
      throw new Error("e2ee_v2 requires non-empty AAD on decrypt");
    }

    const key = env_version === E2EE_V2_VERSION ? this.v2_recv_key : this.sessionKey;
    const key_id = env_version === E2EE_V2_VERSION ? this.v2_recv_key_id : this.sessionKeyId;
    if (!key || !key_id) {
      throw new Error("E2EE session key not established (peer key exchange incomplete)");
    }

    const nonce = Buffer.from(envelope.nonce, "base64url");
    if (nonce.length !== 12) {
      throw new Error(`Invalid ${env_version} nonce length: expected 12 bytes, got ${nonce.length}`);
    }
    const tag = Buffer.from(envelope.tag, "base64url");
    if (tag.length !== 16) {
      throw new Error(`Invalid ${env_version} auth tag length: expected 16 bytes, got ${tag.length}`);
    }

    const prefix_hex = nonce.subarray(0, 4).toString("hex");
    const counter = nonce.readBigUInt64BE(4);
    if (counter < 1n || counter > MAX_NONCE_COUNTER) {
      throw new Error(`Invalid ${env_version} nonce counter: out of bounds`);
    }

    const window_key = env_version === E2EE_V2_VERSION ? `v2:${key_id}` : `v1:${key_id}:${prefix_hex}`;
    const existing_win = this.replay_windows.get(window_key);
    if (existing_win) {
      if (env_version === E2EE_V2_VERSION && existing_win.expected_prefix !== prefix_hex) {
        throw new Error("Mismatched e2ee_v2 nonce prefix rejected");
      }
      const floor = existing_win.highest_counter > REPLAY_WINDOW_SIZE
        ? existing_win.highest_counter - REPLAY_WINDOW_SIZE
        : 0n;
      if (counter <= floor) {
        throw new Error(`Replayed or stale ${env_version} nonce rejected`);
      }
      if (existing_win.seen_in_window.has(counter)) {
        throw new Error(`Replayed ${env_version} nonce rejected`);
      }
    }

    const ciphertext = Buffer.from(envelope.ciphertext, "base64url");
    const decipher = crypto.createDecipheriv("aes-256-gcm", key, nonce, { authTagLength: 16 });
    decipher.setAuthTag(tag);
    if (aad !== undefined) {
      decipher.setAAD(Buffer.from(aad, "utf8"));
    }
    const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString("utf8");

    // Advance replay state only after AEAD authentication succeeds.
    if (env_version === E2EE_V2_VERSION) this.seen_v2_pinned = true;
    if (!existing_win) {
      this.replay_windows.set(window_key, {
        expected_prefix: env_version === E2EE_V2_VERSION ? prefix_hex : undefined,
        highest_counter: counter,
        seen_in_window: new Set([counter]),
      });
    } else {
      existing_win.seen_in_window.add(counter);
      if (counter > existing_win.highest_counter) {
        existing_win.highest_counter = counter;
        const new_floor = existing_win.highest_counter > REPLAY_WINDOW_SIZE
          ? existing_win.highest_counter - REPLAY_WINDOW_SIZE
          : 0n;
        if (existing_win.seen_in_window.size > Number(REPLAY_WINDOW_SIZE)) {
          for (const seen_counter of existing_win.seen_in_window) {
            if (seen_counter <= new_floor) {
              existing_win.seen_in_window.delete(seen_counter);
            }
            if (existing_win.seen_in_window.size <= Number(REPLAY_WINDOW_SIZE)) break;
          }
        }
      }
    }
    return plaintext;
  }
}
