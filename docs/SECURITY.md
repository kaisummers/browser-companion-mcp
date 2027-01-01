# Browser Companion MCP — Security & Key-Exchange Specification (AI-Optimised)

> **Human HTML edition:** `docs/security.html`
> **Truthfulness notice:** Clearly distinguishes the **live runtime (`e2ee_v1`)** from the **locked RippleWeave family target key-exchange & hardening specification** (staging-gated, tracked in `AG-CR-169`).

---

## 1. Live Runtime Security & `e2ee_v1` Relay

What the <!-- bcm:generated:version -->0.6.0-beta.1<!-- /bcm:generated --> local companion enforces today:

- **Loopback-only browser control:** Chromium-family browsers (Brave, Chrome, Chromium, Edge) default to zero-port `--remote-debugging-pipe` (inherited stdio fds 3/4). Firefox WebDriver BiDi and opt-in `--cdp-port` bind strictly to `127.0.0.1`.
- **Isolated profile & strict tab ownership:** Dedicated profile directory (never the user's personal profile). Only tabs opened via `open_tab` can be read, driven, or closed.
- **Automatic privacy stand-off:** Pauses agent access on login, 2FA, passkey, OAuth, and payment pages until the user finishes (privacy stand-off; not `AG-INC-006`, which is relay key substitution when the peer key is not pinned).
- **Single allowlisted upload directory:** `upload_file` accepts files only inside one configured upload directory and rejects filesystem root resolution (`AG-CR-140`).
- **Outbound `wss://` relay + `e2ee_v1`:**
  - Cleartext `ws://` is refused off loopback.
  - Relay auth token is read from `BCM_RELAY_TOKEN` (never CLI arguments).
  - Relay mode always runs X25519 ECDH + HKDF-SHA256 (`info = "mcp-relay-e2ee-v1"`, 32-byte zero salt) + AES-256-GCM with replay protection. `--e2ee` is optional because `--relay` implies encryption.
  - `--relay` without `--e2ee-peer-pubkey` / `BCM_E2EE_PEER_PUBKEY` is refused, so a relay cannot MITM the key exchange toward the companion. `BCM_E2EE=0` is refused at startup. There is no off switch.
  - `--e2ee-peer-pubkey` pins the **client's** key on the companion. It does not pin the companion's key on the client. At relay startup the companion prints its public key and SHA-256 fingerprint on local stderr only.
  - The only supported way to use relay mode is a pinned client bridge that pins the companion's public key from a local pairing code, fingerprint or QR, or from explicit trust on first use with a confirm. Use `browser-companion-mcp bridge --relay <wss-url> --pin <fingerprint-or-pubkey>` (requires `e2ee_v2` with no `e2ee_v1` downgrade; sends a fresh 32-byte `clientNonce` per connection, mixes `clientNonce` + companion's `companionNonce` into HKDF salt, and verifies the companion's `e2ee_kx_v2` Ed25519 signature over `(kx_v, e2ee_version, identityPubKey, ephemeralPubKey, clientPubKey, clientNonce, companionNonce)`; stores pin in an owner-only `0600` file per instance; fails closed on mismatch, bad permissions, plaintext, or post-verify relay disconnect; strips control characters from relay error logs). The companion's lasting Ed25519 identity key is stored in the OS keyring or an owner-only `0600` file and rotates only with `rotate-identity --confirm`. Clients that do not pin the companion key are unsupported and unsafe. With both pins verified out of band, MCP payloads are end-to-end encrypted; outer relay metadata (connection timing, frame sizes, correlation IDs) remains visible to the relay. Never use the relay status field `companionPubKey` as the pin.
  - **Relay error replies:** Errors after decrypting a relay request return only the fixed code `invalid_request` or `internal_error`. A request that fails authentication or decryption returns `E2EE_DECRYPT_FAILED`. These error frames never include exception messages or plaintext. When possible, the error frame also carries an encrypted `e2ee` envelope (same AAD as `mcp_response`, containing `{"code": ..., "detail": ...}`). If encryption fails, only the fixed code is sent.
  - **Legacy format:** Legacy `e2ee_v1` is deprecated. (P) Support ends on **31 March 2027**. Until then it remains accepted for compatibility, unless `--e2ee-require-v2` is set or the session has already authenticated `e2ee_v2`. Move clients to `e2ee_v2`; a later release will remove `e2ee_v1`. The first authenticated legacy request for each relay client writes a deprecation warning to local stderr only.

---

## 2. Locked RippleWeave Family Target Key-Exchange Protocol (Suite Integration)

Pre-release / staging-gated target architecture for suite-level notifications, key distribution, and `e2ee_v2` hardening (`AG-CR-169`):

1. **Per-App and Per-User Notify Keypairs — RFC 9180 HPKE Base (P-256):**
   - Suite: `DHKEM(P-256, HKDF-SHA256)`, `HKDF-SHA256`, `AES-256-GCM` (HPKE Base mode).
   - Notify keypairs are **per-app and per-user**, not per-app only, so key compromise or rotation for one user or module does not expose another.
   - Validate curve points (on-curve, non-identity) and pin exact shared-secret byte encoding across WebCrypto and native clients.
   - **Emitter authenticity (Rule 15):** automated emitters prove sender authenticity with a **sender signature or HPKE Auth**. Base mode alone is not treated as sender authentication.
   - **Nonce cap (Rule 15):** each key enforces a **`2^32` cap on random 96-bit GCM nonces**. The sender fails closed and rotates the key before the count reaches `2^32`.
2. **Pinned Canonical / Length-Prefixed AAD (Rule 14):**
   - Every HPKE seal and AEAD payload binds pinned canonical AAD built from **explicit uint32 length-prefixed fields** in fixed order: `purpose`, `org_id`, `device_id`, `version`.
   - AAD is **not** delimiter concatenation (`purpose|org_id|device_id|version` is not used), so field boundaries cannot collide.
3. **Opaque 128-Bit `wake_id` Push Wakes:**
   - Push notifications carry ONLY a 128-bit random opaque `wake_id`.
   - The `wake_id` is **single-use** and **consumed atomically on resolution** (transactional `DELETE ... RETURNING`). A second resolution of the same `wake_id` fails closed.
   - Zero plaintext content, zero sensitive user/org metadata, and zero gated feature IDs in push payloads.
   - `device_install_id` and `hosted_app_ids` are **separate identifiers** and are never conflated: device installation identity is not a hosted module ID.
   - Client fetches the encrypted payload over an authenticated, DPoP-scoped (`app_id` + audience `aud`), `X-Org-Id`-bound channel with `Vary: X-Org-Id` and `Cache-Control: private, no-store`.
4. **Hash-Chained Key Transparency Log & Pinning:**
   - Agent and companion public keys are published to a hash-chained transparency log and verified alongside client-side key pinning, proof-of-possession on upload, and authorising-device endorsement signatures to defeat server-MITM key swaps.
5. **Real-Time Socket Revocation & CSWSH Defence:**
   - Strict `Origin` allowlist on WebSocket upgrade (omitted `Origin` allowed only for native DPoP-issued tickets consumed atomically).
   - Sockets tagged by verified `user:<id>`, `device:<id>`, `session:<id>`; actively closed (`4001`) on revocation; max connection TTL 12–24 h.

6. **Shared Host Runtime:** Any shared host runtime loads **first-party modules only**. CI enforces a **dependency and import allowlist**. Untrusted parsers run in a **capped isolate or process** with memory, CPU, and time caps.
7. **Module Icons and Hand-Off (Rule 21):** Module icons are sanitised **outlined-path SVG**, capped at **32 KB**. Banned: `<text>`, `<script>`, `<foreignObject>`, `<image>`, external `href`, `@import`, and inline `on*=` event handlers. Descriptors carry an `icon_sha256` integrity digest. `web_fallback` is a canonical-origin path that full-matches `\A/(?!/)(?:[a-zA-Z0-9_-]+/)*[a-zA-Z0-9_-]+\z` (never a bare `$`). It rejects bare `/`, `..`, `//`, query strings (`?`), and fragments (`#`). Native hand-off uses a client-compiled map — never server-supplied URI schemes or intents.

---

## 3. Security Net v1.1 & Engineering Process Alignment

- **Mandatory 24-Point Pre-Review Self-Check (`security-standard` Section 9 / Security Net v1.1):** Run by the authoring SME before every `Web Security SME Bot` pre-staging review (covering auth/DPoP/CSRF, RBAC/IDOR & RFC 9457 errors, WS/SSE/push hygiene, E2EE key authenticity & AAD, fail-closed environment/lifecycle gates, strict schemas & path-only deep-link regexes, strict CSP & safe DOM, and native secure storage where applicable).
- **Pre-Release Visibility Gates:** Unreleased features remain hidden across REST routes, OpenAPI enums, WS/SSE fan-out, push wakes, and CI release bundles.
- **Staging-Only Target:** Feature branches target `staging` only. Merges to `main`, git tags, and `npm publish` require explicit operator approval.
- **Strict CSP & Safe DOM:** Served HTML docs use external same-origin CSS/JS (`style-src 'self'; script-src 'self'`), zero inline styles/scripts/event handlers, and safe DOM APIs (`textContent`, `replaceChildren`, `setAttribute`; no dynamic `innerHTML`).

---

## 4. Project Tracking References

- `AG-INC-006`: Relay key substitution when the peer key is not pinned, and replay after a repeated key exchange. This id was previously cited here for the privacy stand-off; that citation was wrong.
- `AG-CR-140`: Single allowlisted upload directory boundary for `upload_file`.
- `AG-CR-169`: `e2ee_v1` → `e2ee_v2` cryptographic hardening roadmap.
- `AG-CR-170`: Strict MCP tool input schemas (`additionalProperties: false`).
- `AG-CR-171`: Externalise inline CSS/JS in legacy docs pages for strict CSP parity.

- **Answers stay with the session that asked (B10):** the companion records the greeting under which each encrypted request arrived. If a later greeting changes the session keys before the answer is ready, the answer or error is dropped and noted only in the companion's local log. A restarted bridge can reuse request numbers, so an old answer must not be sealed with the new session's keys.
- **No return to a greeting without `clientNonce` (B11):** after a client public key has sent a `clientNonce`, a greeting from that key without one is refused, and the relay's own `salt` is not used for it. Both nonces travel in the open, so a dishonest relay could otherwise rebuild an earlier salt.
- **Keyring marker and rotation (B7, B12):** finding an existing identity key in the OS keyring writes the owner-only `companion-identity-key.keyring` marker if it is missing. `rotate-identity --confirm` refuses while that marker is present and the keyring is unavailable, because the old key would still be in the keyring and could come back.
- **Unknown outcome:** when the relay connection drops after verification, the bridge fails closed and, for every request it had sent and not yet answered, writes a JSON-RPC error to stdout: code `-32004`, `data.code` `outcome_unknown`, message "The outcome is unknown: the connection ended before the answer arrived, and the action may have run. Check the page state before retrying." Callers must check page state before retrying an action that changes a page. No answer does not mean the action did not run.
