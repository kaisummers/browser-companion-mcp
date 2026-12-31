# AG-CR-243: pinned relay E2EE, always on

Status: approved by Kai on 31 Dec 2026 at 17:30 (UK time), with one change from the earlier proposal: relay E2EE with a pinned peer key is **always on straight away**. There is no sunset period and no off switch.

This note records the companion-side behaviour built on `fix/ag-cr-243-relay-e2ee-pin` (MR !37), and proposes a client bridge that is not built yet.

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
- The companion key is generated for each process. At relay startup the companion writes its public key and SHA-256 fingerprint to local stderr. That line is not a relay frame and is not a trust source if copied from the relay.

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

## 4. Proposed client bridge in this repository

Proposal only. Kai has not approved building this bridge. Do not treat this section as implemented.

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
- (P) Persistent companion identity key, so the fingerprint survives a restart. Safe default: document that the current companion key is per process, and do not add persistence in this change.

## 5. Replay

Used-message state is kept across a repeated key exchange, for e2ee_v1 and e2ee_v2. Regression tests cover a replayed frame within a session and an earlier encrypted message after the key exchange is repeated. No replay gap was found, so the replay code was not changed.

## 6. AG-INC-006

In this project's ITSM, AG-INC-006 is the relay key-substitution and replay incident. It is folded into MR !37. The privacy stand-off is a separate control.

## 7. Upgrade

Relay callers that previously started `--relay` without a pin must pass `--e2ee-peer-pubkey` or `BCM_E2EE_PEER_PUBKEY` with the MCP client's public key. Remove `BCM_E2EE=0` if it is set. `--e2ee` may stay, but it is no longer required.

Until the pinned client bridge exists, a client that does not pin the companion key is unsupported and unsafe for relay confidentiality.

## 8. Error replies after decryption (C1)

Errors after decrypting a relay request return only the fixed code `invalid_request` or `internal_error`. A request that fails authentication or decryption returns `E2EE_DECRYPT_FAILED`. These error frames never include exception messages or plaintext. When possible, the error frame also carries an encrypted `e2ee` envelope (same AAD as `mcp_response`, containing `{"code": ..., "detail": ...}`). If encryption fails, only the fixed code is sent.

Local stderr records only which processing stage failed. Exception messages are not logged, because a JSON parse error can echo part of the decrypted message.

## 9. End of support for legacy e2ee_v1 (C3)

Legacy `e2ee_v1` is deprecated. (P) Support ends on **31 March 2027**. Until then it remains accepted for compatibility, unless `--e2ee-require-v2` is set or the session has already authenticated `e2ee_v2`. Move clients to `e2ee_v2`; a later release will remove `e2ee_v1`. The first authenticated legacy request for each relay client writes a deprecation warning to local stderr only. This date is a placeholder pending confirmation. It does not allow unencrypted relay traffic: relay encryption remains mandatory.
