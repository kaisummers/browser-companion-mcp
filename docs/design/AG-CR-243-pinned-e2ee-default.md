# AG-CR-243: pinned relay E2EE, always on

Status: approved by Kai on 31 Dec 2026 at 17:30 (UK time), with one change from the earlier proposal: relay E2EE with a pinned peer key is **always on straight away**. There is no sunset period and no off switch.

This note records the companion-side behaviour built on `fix/ag-cr-243-relay-e2ee-pin` (MR !37) and the lasting companion identity key + local stdio client bridge approved by Kai on 31 Dec 2026 at 18:07 (UK time) and built on `feat/ag-cr-243-identity-key-bridge`.

## 1. Decision, 31 Dec 2026

Kai approved AG-CR-243 and replaced the sunset and off-switch proposal with always-on relay encryption:

- In relay mode, E2EE with a pinned peer key is mandatory.
- There is no off switch. `--no-e2ee` is not a flag, and `BCM_E2EE=0` does not turn encryption off.
- There is no sunset period.
- Relay startup fails closed, with a clear error, if the `--e2ee-peer-pubkey` / `BCM_E2EE_PEER_PUBKEY` pin is missing.
- E2EE is implied by `--relay`. `--relay` without `--e2ee`, but with a pin, works. Without a pin it fails.
- A value that tries to disable encryption, such as `BCM_E2EE=0`, is refused at startup. It is not ignored.
- Local stdio and local HTTP stay as they were.
- AG-INC-006 (relay key substitution and replay) is folded into MR !37.

## 2. Companion behaviour

- `src/config.ts`: in relay mode `e2ee` is always true. A falsy `BCM_E2EE` (`0`, `false`, `no`, `off`) throws before the relay is used.
- `src/relay.ts`: `startRelayClient` always creates an E2EE session. It refuses `e2ee: false`, and it refuses a missing or blank `e2eePeerPubKey`.
- `--e2ee-peer-pubkey` is the **MCP client's** 32-byte X25519 public key. A later peer key that does not match that pin is rejected (`setPeerPublicKey`).
- `--no-e2ee` remains an unknown argument and stops startup. It has no effect.
- Local mode: `--e2ee` and `BCM_E2EE` keep their previous meaning. Local stdio and HTTP do not use relay encryption. This change does not add a "not needed in local mode" message.
- Each companion instance has a lasting Ed25519 identity key (stored in the OS keyring via the AG-CR-033 secret-service backend when available, otherwise an owner-only `0600` file inside a `0700` directory). Per-session ephemeral X25519 keys still perform ECDH key agreement and encryption. In `e2ee_kx_v2` `key_exchange` frames, the bridge sends a fresh 32-byte `clientNonce` per connection, the companion generates a fresh 32-byte `companionNonce`, both derive a per-connection HKDF salt `SHA-256("bcm-e2ee-kx-v2-salt" || len || clientNonce || len || companionNonce)`, and the companion signs the full canonical transcript `(domain, kx_v, e2ee_version, identityPubKey, ephemeralPubKey, clientPubKey, clientNonce, companionNonce)` with its lasting Ed25519 identity key (`kx_v`, `clientNonce`, `companionNonce`, `identityPubKey`, `identitySig`). The bridge strictly requires `e2ee_v2` (no `e2ee_v1` downgrade), fails closed cleanly on post-verify socket drops, uses streaming UTF-8 decoding on stdin, pauses the handshake timeout during human TOFU confirmation, writes a `.keyring` marker so an unavailable keyring never silently creates a second file identity, and sanitizes untrusted relay error frames before logging. At relay startup the companion writes its lasting identity public key and grouped SHA-256 fingerprint to local stderr only. Rotation happens only via `browser-companion-mcp rotate-identity --confirm`.

"Pinned" for relay confidentiality means both pins: the companion pins the client key, and the client pins the companion key. Turning encryption on without the client-side pin is not enough.

## 3. Client-side pin of the companion key

The client is the remote MCP caller. The client repository is **pending**. The a.genticly.com side has no client that connects to a Browser Companion through the relay. The relay status field `companionPubKey` must never be used as the pin.

Out-of-band sources, preferred order:

1. A pairing code or fingerprint shown by the companion on the local machine, typed or scanned by the person who controls the client.
2. A QR code that carries the companion public key and a short fingerprint, shown locally, never fetched from the relay.
3. Trust on first use only with an explicit confirm of the fingerprint. Silent trust on first use is not acceptable, because the first key may already be the relay's.

Mismatch: if the companion key offered by the relay differs from the pinned key, the client fails closed. It does not send the request, does not fall back to plaintext, and does not replace the pin automatically.

Rotation: the companion shows a new fingerprint locally. The client keeps the old pin until the person confirms the new fingerprint out of band. A key change announced only by the relay is rejected.

UX: show the fingerprint in grouped hex, say where it was read from, and require an explicit confirm. A mismatch says that the companion key changed and that the relay may have substituted it. Do not print private keys.

## 4. Client bridge in this repository (approved 31 Dec 18:07, built)

Approved by Kai on 31 Dec 2026 at 18:07 (UK time) alongside the lasting per-instance companion Ed25519 identity key, and implemented in `src/identity_key_store.ts`, `src/pin_store.ts`, `src/bridge.ts`, `src/relay.ts`, and `src/index.ts`.

There is no relay client in this repository today. `E2eeSession` already supports `role: "client"`, including e2ee_v2 directional keys. That client role is used by tests. It can be reused by a bridge; it does not itself pin the companion key or speak MCP over stdio to an AI client.

Proposed shape, a stdio MCP bridge that the AI runs locally:

```
browser-companion-mcp bridge --relay <wss-url> --pin <fingerprint-or-pubkey> [--instance <name>]
```

- The AI talks MCP to the bridge on stdio.
- The bridge connects outwards to the relay, performs the key exchange, and forwards MCP only inside E2EE envelopes.
- `--pin` is the companion public key or its SHA-256 fingerprint, taken from the companion's local startup line, a local pairing code, or a locally shown QR code.
- If `--pin` is omitted, the bridge may offer explicit trust on first use: it prints the fingerprint locally and waits for a confirm. It does not continue on silence.
- A mismatch fails closed.
- Rotation requires a fresh out-of-band confirm. The bridge does not accept a new companion key because the relay announced it.
- The bridge never reads relay status `companionPubKey`, and never treats a key or fingerprint received through the relay as the pin.

Pin storage (proposed): an owner-only file, mode `0600`, one file per instance, under the companion data directory for that instance. The file stores the pinned companion public key and fingerprint, not a private key from the companion. A world-readable or group-readable file is refused.

Threat model for the bridge:

| Threat | Bridge behaviour |
|---|---|
| Relay substitutes the companion key | Compare the key exchange with the local pin; mismatch fails closed |
| Relay status advertises `companionPubKey` | Ignore it as a trust source |
| Silent first use pins the relay's key | Require an explicit confirm |
| Relay announces a rotated key | Keep the old pin until a fresh out-of-band confirm |
| Pin file readable by other users | Refuse to load it |
| Plaintext relay session | Refuse; do not fall back |

Tests to add if the bridge is approved:

- Bridge completes key exchange only when the companion key matches `--pin`.
- Mismatch fails closed and sends no MCP request.
- `companionPubKey` in a relay status frame is ignored.
- Trust on first use without confirm does not store a pin.
- Rotation without a fresh confirm is refused.
- Pin file with group or other permissions is refused.
- Per-instance files do not share pins.

Open questions:

- (P) Flag name: `--pin` versus `--e2ee-companion-pubkey`. Safe default: `--pin`, accepting either the public key or the grouped fingerprint.
- (P) Pin file location. Safe default: owner-only file under the instance data directory.
- (P) Whether trust on first use is offered at all. Safe default: only with an explicit local confirm.
- (P) Client repository if the bridge is not shipped here. Safe default: keep the proposal in this repository until Kai decides.
- **Resolved (approved 31 Dec 18:07):** Persistent per-instance Ed25519 identity key stored in OS keyring or `0600`/`0700` file, signing per-session ephemeral X25519 keys (`e2ee_kx_v2`), rotated only via `rotate-identity --confirm`.
- (P) Bridge client X25519 key persistence: stored per instance in an owner-only `0600` file (`bridge-client-key.json`) and printable via `bridge --print-client-pubkey` so the companion's `--e2ee-peer-pubkey` pin stays valid across bridge restarts.
- (P) Pairing code prefix `bcm-pin-v1:` accepted by `--pin` alongside raw 43-char base64url Ed25519 pubkey and 64-hex SHA-256 fingerprint (with optional `sha256:` prefix, spaces, or colons).
- (P) Explicit rotation replace flag on bridge: `--pin <new> --replace-pin` (verifies live `e2ee_kx_v2` handshake against `<new>` before overwriting the saved pin).

## 5. Replay

Used-message state is kept across a repeated key exchange, for e2ee_v1 and e2ee_v2. Regression tests cover a replayed frame within a session and an earlier encrypted message after the key exchange is repeated. No replay gap was found, so the replay code was not changed.

## 6. AG-INC-006

In this project's ITSM, AG-INC-006 is the relay key-substitution and replay incident. It is folded into MR !37. The privacy stand-off is a separate control.

## 7. Upgrade

Relay callers that previously started `--relay` without a pin must pass `--e2ee-peer-pubkey` or `BCM_E2EE_PEER_PUBKEY` with the MCP client's public key. Remove `BCM_E2EE=0` if it is set. `--e2ee` may stay, but it is no longer required.

Use `browser-companion-mcp bridge --relay <wss-url> --pin <fingerprint-or-pubkey>` as the only supported relay client. With both pins verified out of band, MCP payloads are end-to-end encrypted; outer transport metadata (connection timing, frame sizes, correlation IDs) remains visible to the relay.

## 8. Error replies after decryption (C1)

Errors after decrypting a relay request return only the fixed code `invalid_request` or `internal_error`. A request that fails authentication or decryption returns `E2EE_DECRYPT_FAILED`. These error frames never include exception messages or plaintext. When possible, the error frame also carries an encrypted `e2ee` envelope (same AAD as `mcp_response`, containing `{"code": ..., "detail": ...}`). If encryption fails, only the fixed code is sent.

Local stderr records only which processing stage failed. Exception messages are not logged, because a JSON parse error can echo part of the decrypted message.

## 9. End of support for legacy e2ee_v1 (C3)

Legacy `e2ee_v1` is deprecated. (P) Support ends on **31 March 2027**. Until then it remains accepted for compatibility, unless `--e2ee-require-v2` is set or the session has already authenticated `e2ee_v2`. Move clients to `e2ee_v2`; a later release will remove `e2ee_v1`. The first authenticated legacy request for each relay client writes a deprecation warning to local stderr only. This date is a placeholder pending confirmation. It does not allow unencrypted relay traffic: relay encryption remains mandatory.

## 10. Recheck of B7, B10, B11 and B12

The companion keeps a session epoch. A greeting that changes the session keys increases it. Each encrypted request remembers the epoch it arrived under. If the epoch has changed by the time the answer, acknowledgement or error would be sent, that reply is dropped. This stops a slow answer for an earlier bridge from being sealed for a later bridge that reused the same request number.

A repeated plain greeting with the same client key and the same salt does not start a new epoch, so a legacy client that repeats its greeting keeps in-flight answers. Every greeting that carries a `clientNonce` starts a new epoch, because the companion then makes a new `companionNonce` and new keys.

Once a client public key has greeted with a `clientNonce`, the companion refuses a later greeting from that key that has none. The relay's `salt` is then not used. This is remembered only while the companion process runs. After a restart the companion ephemeral key is new, so an earlier salt does not restore earlier keys.

When an identity key is found in the OS keyring, the owner-only keyring marker is written if it is missing. Rotation refuses when the marker is present and the keyring cannot be reached.

## 11. Unknown outcome when an answer is dropped

Dropping an answer that crosses a reconnect means the caller may see no result even though the companion already ran the request. For an action that changes a page, no answer does not mean the action did not run.

The bridge tracks each request id it has sent and not yet received an authenticated answer for. If the bridge then fails closed, including when the relay connection drops after verification, it writes one JSON-RPC error per outstanding id to stdout before exit:

```json
{"jsonrpc":"2.0","id":2,"error":{"code":-32004,"message":"The outcome is unknown: the connection ended before the answer arrived, and the action may have run. Check the page state before retrying.","data":{"code":"outcome_unknown"}}}
```

The caller should check the page state before retrying. Requests that were only queued before verification were never sent and are not reported this way. An answered request is removed from the outstanding set, so a later drop does not report it again.
