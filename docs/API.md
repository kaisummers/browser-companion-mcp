# Browser Companion MCP — API Reference (AI-Optimised)

> **Human HTML edition:** `docs/api.html` (kept separate from Getting Started `docs/index.html`).  
> **Family identity:** Browser Companion MCP (`by rippleweave.com`; technical relay & apps hub at `a.genticly.com`).  
> **Truthfulness & pre-release notice:** This reference clearly separates the **live `v0.5.0` MCP runtime** from the **locked RippleWeave family target API specification** (Option B + `rippleweave_app_base`), which is pre-release gated for staging integration.

---

## 1. Live Runtime vs Locked Target Summary

| Surface | Live Today (`v0.5.0`) | Locked Family Target (Staging-Gated) |
| --- | --- | --- |
| Transports | `stdio`, loopback HTTP/SSE (`127.0.0.1`), outbound `wss://` relay | Same local companion transports + Option B client-compiled native hand-off |
| Auth & scoping | `BCM_RELAY_TOKEN` env var on outbound relay; loopback-only local CDP/BiDi | Server-enforced per-module DPoP (RFC 9449 + RFC 8693 `app_id`), mandatory `X-Org-Id`, `X-RW-Client` + `min_client_version` |
| Schemas | Zod MCP tool schemas (`AG-CR-170` tracks strict `additionalProperties: false`) | Strict `additionalProperties: false`, bounded lengths/items, fail-closed unknown enums |
| Error format | MCP tool errors / JSON-RPC errors | Uniform RFC 9457 Problem Details (`application/problem+json`) |

---

## 2. Live MCP Tool Surface (`v0.5.0`, 36 Tools)

All tools operate inside an isolated browser profile with strict tab ownership (only tabs opened via `open_tab` can be read, driven, or closed).

- **Browser & Lifecycle (4):** `browser_status`, `list_browsers`, `launch_browser`, `stop_browser`
- **Tab & Window Orchestration (9):** `open_tab`, `list_owned_tabs`, `set_window_bounds`, `set_window_stack`, `focus_tab`, `navigate_tab`, `close_tab`, `close_tabs_by_tag`, `close_all_owned_tabs`
- **Interaction & Extraction (12):** `click`, `drag`, `move_mouse`, `scroll`, `type_text`, `press_key`, `fill_form`, `evaluate_page`, `extract_page`, `screenshot_tab`, `wait_for`, `hide_cursor`
- **Privacy, Handover & Files (7):** `wait_for_privacy_release`, `set_handover`, `wait_for_user`, `set_tab_working`, `upload_file` (single allowlisted dir, `AG-CR-140`), `get_downloads`, `handle_dialog`
- **Diagnostics & Recording (4):** `get_console_logs`, `get_network_logs`, `set_viewport`, `recording`

---

## 3. Locked Family Module Model (Option B + `rippleweave_app_base`)

Under the locked `rippleweave.com` / `a.genticly.com` suite architecture, Browser Companion MCP integrates as a typed module in `rippleweave_app_base`:

1. **Closed-enum `required_capabilities`:** Only registered enum values are accepted; unknown enum values **fail closed** (rejected, never ignored or downgraded).
2. **Canonical-origin path-only `web_fallback`:** Must match `^/(?!/)(?:[a-zA-Z0-9_-]+/)*[a-zA-Z0-9_-]+$`. Full URLs, protocol-relative `//host` paths, and `..` traversal segments are forbidden.
3. **Client-compiled native hand-off map:** Native desktop/browser companion routing uses a static map compiled into the client binary. Servers **never** supply URI schemes, custom protocol links, or OS intents.

### Example Option B Module Descriptor (Target)

```json
{
  "module_id": "browser_companion_mcp",
  "display_name": "Browser Companion MCP",
  "brand_badge": "by rippleweave.com",
  "min_client_version": "0.6.0",
  "required_capabilities": [
    "local_browser_companion",
    "e2ee_relay_v2"
  ],
  "web_fallback": "/apps/browser-companion/status",
  "native_handoff_key": "bcm_local_daemon"
}
```

---

## 4. API Scoping & Transport Headers (Locked Target)

- **`Authorization: DPoP <token>` + `DPoP: <proof>`:** Server-enforced per-module DPoP-bound access token (RFC 9449) with RFC 8693 `app_id` claim scoped to `browser_companion_mcp`. Validates `jti` replay cache (or `DPoP-Nonce` on state changes), canonical `htm`/`htu`, `ath`, `cnf.jkt`, and `iat` skew (`±60s`).
- **`X-Org-Id` (mandatory request header):** Enforced on every tenant-scoped endpoint. Responses MUST include `Vary: X-Org-Id` and `Cache-Control: private, no-store`. Ownership is derived from authenticated token/session bindings — never from untrusted client-supplied `device_id`, `token_id`, or `account_id`.
- **`X-RW-Client` + `min_client_version`:** Client sends structured identifier + semver (e.g. `bcm-cli/0.6.0`); server fails closed if below `min_client_version`.
- **Fail-closed unknown enums:** All request/response enums reject unknown values.

---

## 5. Strict JSON Schema & RFC 9457 Error Contract

All HTTP request schemas require `additionalProperties: false`, explicit `minLength`/`maxLength`/`maxItems`, regex patterns banning `|` in AAD-bound IDs and banning `//` or `..` in paths, and public-only JWK schemas (forbidding private `d`).

### Strict Capability Request Schema

```json
{
  "type": "object",
  "additionalProperties": false,
  "required": ["app_id", "required_capabilities", "web_fallback"],
  "properties": {
    "app_id": { "const": "browser_companion_mcp" },
    "required_capabilities": {
      "type": "array",
      "minItems": 1,
      "maxItems": 8,
      "uniqueItems": true,
      "items": {
        "type": "string",
        "enum": ["local_browser_companion", "e2ee_relay_v2", "bidi_firefox", "cdp_pipe"]
      }
    },
    "web_fallback": {
      "type": "string",
      "minLength": 2,
      "maxLength": 128,
      "pattern": "^/(?!/)(?:[a-zA-Z0-9_-]+/)*[a-zA-Z0-9_-]+$"
    }
  }
}
```

### Uniform RFC 9457 Problem Details (`application/problem+json`)

- Invalid vs unauthorised tenant IDs return identical generic `403` responses.
- Gated / pre-release / hidden resources return `404` (never `403`).
- Never expose stack traces, SQL errors, or internal hostnames in `detail`.

```json
{
  "type": "https://a.genticly.com/problems/forbidden",
  "title": "Forbidden",
  "status": 403,
  "detail": "Access denied for the requested organisation or module scope.",
  "instance": "/api/v1/modules/browser_companion_mcp/sessions"
}
```
