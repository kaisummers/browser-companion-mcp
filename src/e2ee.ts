import crypto from "node:crypto";

export const E2EE_VERSION = "e2ee_v1" as const;
const HKDF_INFO = Buffer.from("mcp-relay-e2ee-v1", "utf8");
const DEFAULT_SALT = Buffer.alloc(32);
/** ASN.1 SPKI prefix for a 32-byte raw X25519 public key. */
const X25519_SPKI_PREFIX = Buffer.from("302a300506032b656e032100", "hex");
const MAX_SEEN_NONCES = 10_000;

export interface E2eeKeyPair {
  publicKey: crypto.KeyObject;
  privateKey: crypto.KeyObject;
  /** 32-byte raw X25519 public key encoded as base64url (no padding). */
  publicKeyBase64Url: string;
}

export interface E2eeEnvelope {
  v: typeof E2EE_VERSION;
  /** 12-byte (96-bit) nonce encoded as base64url (4-byte random prefix + 8-byte monotonic counter). */
  nonce: string;
  /** AES-256-GCM ciphertext encoded as base64url. */
  ciphertext: string;
  /** 16-byte GCM authentication tag encoded as base64url. */
  tag: string;
  /** Optional sender 32-byte raw X25519 public key (base64url). */
  senderPubKey?: string;
}

export function isE2eeEnvelope(value: unknown): value is E2eeEnvelope {
  if (!value || typeof value !== "object") return false;
  const v = value as Record<string, unknown>;
  return (
    v.v === E2EE_VERSION &&
    typeof v.nonce === "string" &&
    typeof v.ciphertext === "string" &&
    typeof v.tag === "string" &&
    (v.senderPubKey === undefined || typeof v.senderPubKey === "string")
  );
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

/** Import a 32-byte raw X25519 peer public key from base64url. */
export function importPeerPublicKey(base64url: string): crypto.KeyObject {
  const trimmed = base64url.trim();
  const raw = Buffer.from(trimmed, "base64url");
  if (raw.length !== 32) {
    throw new Error(`Invalid X25519 public key length: expected 32 bytes, got ${raw.length}`);
  }
  const der = Buffer.concat([X25519_SPKI_PREFIX, raw]);
  return crypto.createPublicKey({ key: der, format: "der", type: "spki" });
}

/** Derive a 32-byte AES-256-GCM session key via X25519 ECDH + HKDF-SHA256. */
export function deriveSessionKey(
  privateKey: crypto.KeyObject,
  peerPublicKey: crypto.KeyObject,
  salt?: Buffer | Uint8Array | string,
): Buffer {
  const sharedSecret = crypto.diffieHellman({ privateKey, publicKey: peerPublicKey });
  const saltBuf =
    salt === undefined
      ? DEFAULT_SALT
      : typeof salt === "string"
        ? Buffer.from(salt, "base64url")
        : Buffer.from(salt);
  const derived = crypto.hkdfSync("sha256", sharedSecret, saltBuf, HKDF_INFO, 32);
  return Buffer.from(derived);
}

/**
 * Stateful e2ee_v1 session handling X25519 key agreement, monotonic 96-bit nonces,
 * replay rejection, and AES-256-GCM authenticated encryption/decryption.
 */
export class E2eeSession {
  readonly localKeyPair: E2eeKeyPair;
  readonly pinnedPeerPubKey?: string;
  private peerPubKeyB64?: string;
  private sessionKey?: Buffer;
  private readonly noncePrefix: Buffer;
  private sendCounter = 1n;
  private sessionKeyId?: string;
  private readonly seenNonces = new Set<string>();

  constructor(options: { keyPair?: E2eeKeyPair; pinnedPeerPubKey?: string; salt?: Buffer | Uint8Array | string } = {}) {
    this.localKeyPair = options.keyPair ?? generateKeyPair();
    this.noncePrefix = crypto.randomBytes(4);
    if (options.pinnedPeerPubKey) {
      // Validate format immediately even before peer handshake arrives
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
    return this.sessionKey !== undefined;
  }

  /** Complete X25519 key agreement with a peer's 32-byte base64url public key. */
  setPeerPublicKey(peerPubKeyBase64Url: string, salt?: Buffer | Uint8Array | string): void {
    const normalized = peerPubKeyBase64Url.trim();
    if (this.pinnedPeerPubKey && this.pinnedPeerPubKey !== normalized) {
      throw new Error("Peer X25519 public key does not match pinned --e2ee-peer-pubkey");
    }
    const peerKey = importPeerPublicKey(normalized);
    // Used-message ids are bound to the derived session key and the list is never cleared,
    // so repeating or changing the key exchange cannot make an earlier message acceptable again.
    this.sessionKey = deriveSessionKey(this.localKeyPair.privateKey, peerKey, salt);
    this.peerPubKeyB64 = normalized;
    this.sessionKeyId = crypto.createHash("sha256").update(this.sessionKey).digest("base64url");
  }

  /** Encrypt a UTF-8 string or JSON-serializable payload into an e2ee_v1 envelope. */
  encrypt(payload: string | unknown, aad?: string): E2eeEnvelope {
    if (!this.sessionKey) {
      throw new Error("E2EE session key not established (peer key exchange incomplete)");
    }
    const plaintext = typeof payload === "string" ? payload : JSON.stringify(payload);
    const nonce = Buffer.allocUnsafe(12);
    this.noncePrefix.copy(nonce, 0);
    nonce.writeBigUInt64BE(this.sendCounter++, 4);

    const cipher = crypto.createCipheriv("aes-256-gcm", this.sessionKey, nonce);
    if (aad !== undefined) {
      cipher.setAAD(Buffer.from(aad, "utf8"));
    }
    const ciphertext = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
    const tag = cipher.getAuthTag();

    return {
      v: E2EE_VERSION,
      nonce: nonce.toString("base64url"),
      ciphertext: ciphertext.toString("base64url"),
      tag: tag.toString("base64url"),
    };
  }

  /** Decrypt and authenticate an e2ee_v1 envelope, rejecting replays and tampered frames. */
  decrypt(envelope: E2eeEnvelope, aad?: string): string {
    if (!this.sessionKey) {
      throw new Error("E2EE session key not established (peer key exchange incomplete)");
    }
    if (!isE2eeEnvelope(envelope)) {
      throw new Error("Invalid e2ee_v1 envelope");
    }
    const nonce = Buffer.from(envelope.nonce, "base64url");
    if (nonce.length !== 12) {
      throw new Error(`Invalid e2ee_v1 nonce length: expected 12 bytes, got ${nonce.length}`);
    }
    const tag = Buffer.from(envelope.tag, "base64url");
    if (tag.length !== 16) {
      throw new Error(`Invalid e2ee_v1 auth tag length: expected 16 bytes, got ${tag.length}`);
    }
    const seenId = `${this.sessionKeyId}:${envelope.nonce}`;
    if (this.seenNonces.has(seenId)) {
      throw new Error("Replayed e2ee_v1 nonce rejected");
    }

    const ciphertext = Buffer.from(envelope.ciphertext, "base64url");
    const decipher = crypto.createDecipheriv("aes-256-gcm", this.sessionKey, nonce);
    decipher.setAuthTag(tag);
    if (aad !== undefined) {
      decipher.setAAD(Buffer.from(aad, "utf8"));
    }
    const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString("utf8");

    if (this.seenNonces.size >= MAX_SEEN_NONCES) {
      const oldest = this.seenNonces.values().next().value;
      if (oldest !== undefined) this.seenNonces.delete(oldest);
    }
    this.seenNonces.add(seenId);
    return plaintext;
  }
}
