import { test } from "node:test";
import assert from "node:assert/strict";
import {
  E2EE_VERSION,
  E2eeSession,
  deriveSessionKey,
  generateKeyPair,
  importPeerPublicKey,
  isE2eeEnvelope,
} from "../src/e2ee.js";

test("X25519 keygen produces 32-byte raw public keys in base64url", () => {
  const kp = generateKeyPair();
  const raw = Buffer.from(kp.publicKeyBase64Url, "base64url");
  assert.equal(raw.length, 32);
  const imported = importPeerPublicKey(kp.publicKeyBase64Url);
  assert.equal(imported.asymmetricKeyType, "x25519");
});

test("importPeerPublicKey rejects invalid lengths", () => {
  assert.throws(() => importPeerPublicKey("abcd"), /expected 32 bytes/);
});

test("HKDF-SHA256 session key derivation is symmetric between peers", () => {
  const alice = generateKeyPair();
  const bob = generateKeyPair();
  const k1 = deriveSessionKey(alice.privateKey, bob.publicKey);
  const k2 = deriveSessionKey(bob.privateKey, alice.publicKey);
  assert.equal(k1.length, 32);
  assert.ok(k1.equals(k2));

  const kSalted1 = deriveSessionKey(alice.privateKey, bob.publicKey, "session-salt-1");
  const kSalted2 = deriveSessionKey(bob.privateKey, alice.publicKey, "session-salt-1");
  assert.ok(kSalted1.equals(kSalted2));
  assert.ok(!kSalted1.equals(k1));
});

test("E2eeSession encrypt/decrypt round-trip with AAD and tamper/wrong-key/replay rejection", () => {
  const alice = new E2eeSession();
  const bob = new E2eeSession();
  alice.setPeerPublicKey(bob.publicKeyBase64Url);
  bob.setPeerPublicKey(alice.publicKeyBase64Url);

  const payload = { jsonrpc: "2.0", id: 1, method: "tools/list", params: {} };
  const env = alice.encrypt(payload, "req-1");
  assert.equal(env.v, E2EE_VERSION);
  assert.ok(isE2eeEnvelope(env));
  // Ciphertext must not contain plaintext tool method
  assert.ok(!env.ciphertext.includes("tools/list"));

  const decrypted = bob.decrypt(env, "req-1");
  assert.deepEqual(JSON.parse(decrypted), payload);

  // Replay rejection
  assert.throws(() => bob.decrypt(env, "req-1"), /Replayed e2ee_v1 nonce/);

  // Tampered ciphertext rejected
  const env2 = alice.encrypt("secret message", "req-2");
  const ctBuf = Buffer.from(env2.ciphertext, "base64url");
  ctBuf[0] ^= 0xff;
  assert.throws(() => bob.decrypt({ ...env2, ciphertext: ctBuf.toString("base64url") }, "req-2"));

  // Tampered tag rejected
  const tagBuf = Buffer.from(env2.tag, "base64url");
  tagBuf[0] ^= 0x01;
  assert.throws(() => bob.decrypt({ ...env2, tag: tagBuf.toString("base64url") }, "req-2"));

  // Wrong AAD rejected
  assert.throws(() => bob.decrypt(env2, "req-WRONG"));

  // Wrong peer key rejected
  const eve = new E2eeSession();
  eve.setPeerPublicKey(alice.publicKeyBase64Url);
  assert.throws(() => eve.decrypt(env2, "req-2"));
});

test("E2eeSession pinned peer pubkey rejects mismatched peer key", () => {
  const peer = generateKeyPair();
  const attacker = generateKeyPair();
  const session = new E2eeSession({ pinnedPeerPubKey: peer.publicKeyBase64Url });
  assert.equal(session.isReady, true);
  assert.throws(() => session.setPeerPublicKey(attacker.publicKeyBase64Url), /does not match pinned/);
});
