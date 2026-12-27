# Browser Companion MCP — Security & Key-Exchange Specification (AI-Optimised)

> **Human HTML edition:** `docs/security.html`  
> **Truthfulness notice:** Clearly distinguishes the **live `v0.5.0` runtime (`e2ee_v1`)** from the **locked RippleWeave family target key-exchange & hardening specification** (staging-gated, tracked in `AG-CR-169`).

---

## 1. Live Runtime Security & `e2ee_v1` Relay (`v0.5.0`)

What the `v0.5.0` local companion enforces today:

- **Loopback-only browser control:** Chromium-family browsers (Brave, Chrome, Chromium, Edge) default to zero-port `--remote-debugging-pipe` (inherited stdio fds 3/4). Firefox WebDriver BiDi and opt-in `--cdp-port` bind strictly to `127.0.0.1`.
- **Isolated profile & strict tab ownership:** Dedicated profile directory (never the user's personal profile). Only tabs opened via `open_tab` can be read, driven, or closed.
- **Automatic privacy stand-off:** Pauses agent access on login, 2FA, passkey, OAuth, and payment pages until the user finishes (`AG-INC-006` hardening heritage).
- **Single allowlisted upload directory:** `upload_file` accepts files only inside one configured upload directory and rejects filesystem root resolution (`AG-CR-140`).
- **Outbound `wss://` relay + `e2ee_v1`:**
  - Cleartext `ws://` is refused off loopback.
  - Relay auth token is read from `BCM_RELAY_TOKEN` (never CLI arguments).
  - `--e2ee --e2ee-peer-pubkey <key>` runs X25519 ECDH + HKDF-SHA256 (`info = "mcp-relay-e2ee-v1"`, 32-byte zero salt) + AES-256-GCM with 12-byte random nonces and replay-nonce tracking (`MAX_SEEN_NONCES = 10_000`).
  - `--e2ee` without a pinned peer public key is refused so a relay cannot MITM the key exchange.

---

## 2. Locked RippleWeave Family Target Key-Exchange Protocol (Suite Integration)

Pre-release / staging-gated target architecture for suite-level notifications, key distribution, and `e2ee_v2` hardening (`AG-CR-169`):

1. **Per-App Notify Keypairs — RFC 9180 HPKE Base (P-256):**
   - Suite: `DHKEM(P-256, HKDF-SHA256)`, `HKDF-SHA256`, `AES-256-GCM` (HPKE Base mode).
   - Scoped per module (`app_id = "browser_companion_mcp"`) so key compromise or rotation in one module never affects another.
   - Validate curve points (on-curve, non-identity) and pin exact shared-secret byte encoding across WebCrypto and native clients.
2. **Pinned Canonical AAD:**
   - Every HPKE seal and AEAD payload binds canonical Associated Data: `purpose|org_id|device_id|version`.
   - The pipe delimiter (`|`) is strictly banned by schema regex in all ID fields (`^[A-Za-z0-9_-]{1,64}$`).
3. **Opaque 128-Bit `wake_id` Push Wakes:**
   - Push notifications carry ONLY a 128-bit random opaque `wake_id`.
   - Zero plaintext content, zero sensitive user/org metadata, and zero gated feature IDs in push payloads.
   - Client fetches the encrypted payload over an authenticated, DPoP-scoped (`app_id`), `X-Org-Id`-bound channel with `Vary: X-Org-Id` and `Cache-Control: private, no-store`.
4. **Hash-Chained Key Transparency Log & Pinning:**
   - Agent and companion public keys are published to a hash-chained transparency log and verified alongside client-side key pinning, proof-of-possession on upload, and authorising-device endorsement signatures to defeat server-MITM key swaps.
5. **Real-Time Socket Revocation & CSWSH Defence:**
   - Strict `Origin` allowlist on WebSocket upgrade (omitted `Origin` allowed only for native DPoP-issued tickets consumed atomically).
   - Sockets tagged by verified `user:<id>`, `device:<id>`, `session:<id>`; actively closed (`4001`) on revocation; max connection TTL 12–24 h.

---

## 3. Security Net v1.1 & Engineering Process Alignment

- **Mandatory 24-Point Pre-Review Self-Check (`security-standard` Section 9 / Security Net v1.1):** Run by the authoring SME before every `Web Security SME Bot` pre-staging review (covering auth/DPoP/CSRF, RBAC/IDOR & RFC 9457 errors, WS/SSE/push hygiene, E2EE key authenticity & AAD, fail-closed environment/lifecycle gates, strict schemas & path-only deep-link regexes, strict CSP & safe DOM, and native secure storage where applicable).
- **Pre-Release Visibility Gates:** Unreleased features remain hidden across REST routes, OpenAPI enums, WS/SSE fan-out, push wakes, and CI release bundles.
- **Staging-Only Target:** Feature branches target `staging` only. Merges to `main`, git tags, and `npm publish` require explicit owner approval.
- **Strict CSP & Safe DOM:** Served HTML docs use external same-origin CSS/JS (`style-src 'self'; script-src 'self'`), zero inline styles/scripts/event handlers, and safe DOM APIs (`textContent`, `replaceChildren`, `setAttribute`; no dynamic `innerHTML`).

---

## 4. Project Tracking References

- `AG-INC-006`: Privacy stand-off and browser isolation hardening heritage.
- `AG-CR-140`: Single allowlisted upload directory boundary for `upload_file`.
- `AG-CR-169`: `e2ee_v1` → `e2ee_v2` cryptographic hardening roadmap.
- `AG-CR-170`: Strict MCP tool input schemas (`additionalProperties: false`).
- `AG-CR-171`: Externalise inline CSS/JS in legacy docs pages for strict CSP parity.
