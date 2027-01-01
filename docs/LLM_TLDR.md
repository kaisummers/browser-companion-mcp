# Browser Companion MCP — LLM TL;DR

**Product:** Browser Companion MCP (`browser-companion-mcp`, `by rippleweave.com`, technical relay & apps hub at `a.genticly.com`).
**Current Version:** <!-- bcm:generated:version -->0.6.0-beta.1<!-- /bcm:generated -->.
**Purpose:** Gives AI assistants safe, isolated control over a dedicated local browser window (Brave, Chrome, Chromium, Edge via zero-port CDP pipe by default; Firefox via loopback WebDriver BiDi) with strict tab ownership, automatic privacy stand-off on auth/payment pages, and background window stacking.

---

## Live Runtime vs Locked Family Target

### Live Today

<!-- bcm:generated:support-table -->
| Browser | Engine | Linux | macOS | Windows |
| --- | --- | --- | --- | --- |
| Google Chrome | Chromium (CDP) | Auto-detected; source: build | Auto-detected; source: build | Auto-detected; source: build |
| Brave | Chromium (CDP) | Auto-detected; source: build | Auto-detected; source: build | Auto-detected; source: build |
| Microsoft Edge | Chromium (CDP) | Auto-detected; source: build | Auto-detected; source: build | Auto-detected; source: build |
| Chromium | Chromium (CDP) | Auto-detected; source: build | Auto-detected; source: build | Auto-detected; source: build |
| Firefox (standard, ESR, Developer Edition, Nightly) | WebDriver BiDi | Explicit selection; source: build | Explicit selection; source: build | Explicit selection; source: build |
| Vivaldi | Chromium (CDP) | Untested (custom --browser path); source: not_tested | Listed as a custom candidate, untested; source: build | Listed as a custom candidate, untested; source: build |
| Opera | Chromium (CDP) | Untested (custom --browser path); source: not_tested | Listed as a custom candidate, untested; source: build | Listed as a custom candidate, untested; source: build |
| Safari | WebKit | Not supported; source: build | Not supported; source: build | Not supported; source: build |

Each cell is the support status, then where that status comes from: `build` means it was derived from the detection code, `human_tested` means a person tested it on the given date, and `not_tested` means it was not derived and has not been tested.
<!-- /bcm:generated -->

- **<!-- bcm:generated:tool-count -->41<!-- /bcm:generated --> MCP tools** over `stdio`, loopback HTTP/SSE (`127.0.0.1`), or outbound `wss://` relay (`ws://` refused off loopback; token via `BCM_RELAY_TOKEN`).
- **Isolation:** Dedicated profile dir, strict tab ownership (`open_tab` only), tab-scoped virtual input, allowlisted single upload directory (`AG-CR-140`), automatic privacy lock on login/2FA/payment surfaces (privacy stand-off; `AG-INC-006` is relay key substitution, not this lock).
- **Relay E2EE (`e2ee_v1`):** always on in relay mode. `--relay` requires `--e2ee-peer-pubkey <key>`; `--e2ee` is optional. Missing pin or `BCM_E2EE=0` is refused. Use `browser-companion-mcp bridge --relay <wss-url> --pin <fingerprint-or-pubkey>` (local stdio MCP bridge; verifies `e2ee_kx_v2` Ed25519 identity signature over the companion's ephemeral X25519 key; stores pin in `0600` file per instance; ignores relay `companionPubKey`). Companion lasting Ed25519 identity key lives in OS keyring or `0600` file and rotates only via `rotate-identity --confirm`. Clients without the pin are unsupported and unsafe. X25519 ECDH + HKDF-SHA256 (`info = "mcp-relay-e2ee-v1"`, 32-byte zero salt) + AES-256-GCM (12-byte random nonce, replay window `10,000`).

### Locked RippleWeave Family Target (Pre-Release / Staging-Gated)
- **Family & Module Model (Option B + `rippleweave_app_base`):**
  - Canonical Protrusion B `by rippleweave.com` badge (`right: -16px`, `top: calc(100% - 3px)`, `9.5px`, `1.5px 6px`, lettering `z-index: 2` over badge `z-index: 1`).
  - Closed-enum `required_capabilities` (unknown values fail closed).
  - Canonical-origin path-only `web_fallback` full-matches `\A/(?!/)(?:[a-zA-Z0-9_-]+/)*[a-zA-Z0-9_-]+\z` (Rule 21 `\A`/`\z`, never a bare `$`). Rejects bare `/`, `..`, `//`, query strings (`?`), and fragments (`#`).
  - Client-compiled native hand-off map for desktop/browser companion routing — **never** server-supplied URI schemes or intents.
  - Outlined-path SVG icons sanitised with a **32 KB** cap (ban `<text>`, `<script>`, `<foreignObject>`, `<image>`, external `href`, `@import`, inline `on*=`) plus an `icon_sha256` digest.
  - Shared host runtime: **first-party modules only**, CI **dependency and import allowlist**, and untrusted parsers in a **capped isolate/process** (memory/CPU/time caps).
- **API Scoping & Headers:**
  - Server-enforced per-module DPoP-bound tokens (RFC 9449 + RFC 8693 `app_id` claim + audience `aud`).
  - Mandatory `X-Org-Id` request header; mandatory `Vary: X-Org-Id` and `Cache-Control: private, no-store` response headers.
  - `X-RW-Client` + `min_client_version` negotiation (fail-closed on outdated clients).
  - Strict JSON schemas (`additionalProperties: false`, bounded fields, fail-closed unknown enums) and uniform RFC 9457 Problem Details errors.
- **Key Exchange & Hardening (`AG-CR-169` roadmap):**
  - **Per-app and per-user** notify keypairs using **RFC 9180 HPKE Base (P-256)** + pinned canonical / length-prefixed AAD (explicit uint32 length-prefixed `purpose`, `org_id`, `device_id`, `version`; not delimiter concatenation).
  - Emitter authenticity requires a **sender signature or HPKE Auth**; each key has a **`2^32` cap on random 96-bit GCM nonces** and fails closed / rotates before `2^32` (Rule 15).
  - Opaque 128-bit `wake_id` push wakes are **single-use** and **consumed atomically on resolution** (transactional `DELETE ... RETURNING`), with zero-plaintext payloads, zero sensitive metadata, and zero gated feature IDs.
  - `device_install_id` and `hosted_app_ids` are separate identifiers and are never conflated.
  - Agent & companion public keys in a hash-chained **key transparency log** + client-side pinning + proof-of-possession.

---

## Engineering & Security Process Guardrails
- **Security Net v1.1:** Run the mandatory **24-point Pre-Review Self-Check** (`security-standard` Section 9) before every `Web Security SME Bot` pre-staging review.
- **Branching & Releases:** Target `staging` ONLY. Never merge to `main`, tag, or `npm publish` without explicit operator approval.
- **CSP & Docs:** Separate Getting Started (`docs/index.html`) from API Reference (`docs/api.html` / `docs/API.md`) and Security (`docs/security.html` / `docs/SECURITY.md`). New HTML docs use external same-origin `docs/docs.css` and `docs/docs.js` (`style-src 'self'; script-src 'self'`).

---

## Canonical Documentation Map
- Getting Started (Human HTML): `docs/index.html`
- API Reference: `docs/API.md` (AI) · `docs/api.html` (Human)
- Security & Key Exchange: `docs/SECURITY.md` (AI) · `docs/security.html` (Human)
- Integration & Recovery: `docs/INTEGRATION.md`
- User Help & GNOME Helper: `docs/HELP.md`
- Brand & Locked v20 Logo: `docs/BRAND.md` · `docs/brand.html`
