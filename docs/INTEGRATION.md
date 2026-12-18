# Integration Guide

This guide covers connecting `browser-companion-mcp` to an MCP host, installing and launching it in a single approval step, and driving browser tasks gracefully on behalf of a user.

## 1. Quick Single-Command Setup

### Option A: Zero-install via `npx`
```bash
npx -y browser-companion-mcp
```

### Option B: Single-approval local install + companion launch
When integrating with a local assistant or harness that asks the user to approve shell commands, bundle installation and startup into **one chained command** so the user approves once:

```bash
APP="$HOME/.local/share/browser-companion-mcp/app" && \
mkdir -p "$APP" && \
npm --prefix "$APP" install --omit=dev browser-companion-mcp && \
"$APP/node_modules/.bin/browser-companion-launch" --label "Agent" --group-color blue
```

If deploying from a release tarball, unpack flat into `$APP`, install production dependencies inside `$APP`, and launch in one compound command:

```bash
APP="$HOME/.local/share/browser-companion-mcp/app" && \
"$APP/bin/browser-companion-launch" --stop 2>/dev/null || true; \
rm -rf "$APP" && mkdir -p "$APP" && \
tar -xzf browser-companion-mcp.tar.gz -C "$APP" && \
(cd "$APP" && npm ci --omit=dev) && \
"$APP/bin/browser-companion-launch" --label "Agent" --group-color blue
```

## 2. MCP Client Configuration

### Cursor (`.cursor/mcp.json` or `~/.cursor/mcp.json`)
```json
{
  "mcpServers": {
    "browser-companion": {
      "command": "npx",
      "args": ["-y", "browser-companion-mcp"],
      "env": {
        "BROWSER_COMPANION_LABEL": "Agent",
        "BROWSER_COMPANION_GROUP_COLOR": "blue"
      }
    }
  }
}
```

### Claude Desktop (`claude_desktop_config.json`)
```json
{
  "mcpServers": {
    "browser-companion": {
      "command": "npx",
      "args": ["-y", "browser-companion-mcp"],
      "env": {
        "BROWSER_COMPANION_LABEL": "Claude",
        "BROWSER_COMPANION_GROUP_COLOR": "orange"
      }
    }
  }
}
```

### Generic stdio MCP Client (local binary)
```json
{
  "command": "node",
  "args": [
    "/path/to/browser-companion-mcp/bin/browser-companion-mcp",
    "--label", "Assistant",
    "--group-color", "cyan"
  ]
}
```

### Configuration Reference
| CLI Flag | Environment Variable | Default | Purpose |
| --- | --- | --- | --- |
| `--label <name>` | `BROWSER_COMPANION_LABEL` | `Agent` | Prefix for owned tab titles, Tab Group names, and the visible cursor pill badge |
| `--group-color <color>` | `BROWSER_COMPANION_GROUP_COLOR` | `blue` | Tab Group color and active viewport border accent (`grey`, `blue`, `red`, `yellow`, `green`, `pink`, `purple`, `cyan`, `orange`) |
| `--no-tab-groups` | `BROWSER_COMPANION_TAB_GROUPS=0` | enabled | Disable the bundled MV3 Tab Groups helper extension |
| `--browser <path>` | `BROWSER_COMPANION_BIN` | OS default | Override automatic OS default Chromium-family browser detection |
| `--port <n>` | `BROWSER_COMPANION_PORT` | `9222` | Loopback CDP port (`127.0.0.1` only; `0` = ephemeral free port) |
| `--profile-dir <path>` | `BROWSER_COMPANION_PROFILE_DIR` | `~/.local/share/browser-companion-mcp/profile` | Dedicated isolated browser profile directory |
| `--restore-session` | `BROWSER_COMPANION_RESTORE_SESSION=1` | `false` | Opt-in: restore the previous companion browser session instead of starting fresh |

## 3. Graceful Task Focus & User Handoff

Use these patterns whenever an agent brings a browser task to the user's attention or works alongside them:

### Foreground vs. Background Windows & Tabs
- **Background work (`focusMode: "background"`):** Open helper tabs or secondary windows in the background so you never steal window focus while the user is reading or typing elsewhere.
- **Foreground handoff (`focusMode: "foreground"`):** Use `focusMode: "foreground"` (optionally with `newWindow: true`) when the user explicitly asked to watch an interaction, review a page, or complete a sign-in step.
- **Zero stray windows:** Fresh launches automatically clean up Chromium's initial empty `about:blank` starter window as soon as the first `open_tab` call runs.

### Signaling Active Work Clearly
1. **Group related tabs with `tag`:** Pass `tag: "checkout-review"` (or a task slug) to `open_tab`. Tabs are automatically placed into a native colored Chromium Tab Group (`[Label · tag]`) and can be cleaned up together via `close_tabs_by_tag`.
2. **Enable persistent working state for multi-step flows:** Call `set_tab_working({ targetId, active: true })` at the start of a multi-step sequence and `active: false` when done. This keeps the animated flipping hourglass (`⏳`/`⌛`) and the fading active viewport border smoothly lit across steps without flickering.
3. **Move visibly, not telepathically:** When demonstrating UI navigation to a user, use `move_mouse` / `click` / `drag` so the non-blocking colored Bot Cursor and active viewport border show exactly where the assistant is pointing. The cursor automatically hides when typing (`type_text` / `press_key`) or after 1.5s of idle time.

### Handing Off Sensitive Screens (Privacy Stand-Off)
When an owned tab lands on a login screen, password field, MFA/OTP prompt, Cloudflare Access gate, or Turnstile/CAPTCHA challenge:
1. The server **automatically** engages privacy stand-off (`privacyLocked: true`):
   - The active viewport border fades out immediately and the bot cursor hides.
   - The hourglass stops and is replaced by a **padlock** (`🔒` in the tab title and an SVG padlock favicon).
   - Every content-reading and input tool (`extract_page`, `screenshot_tab`, `evaluate_page`, `click`, `drag`, `move_mouse`, `scroll`, `type_text`, `press_key`) is **hard-blocked at the server layer**.
2. Do **not** retry blocked read/input tools while locked. Instead, tell the user the tab is locked for their privacy and call:
   ```json
   {
     "name": "wait_for_privacy_release",
     "arguments": { "targetId": "<targetId>", "timeoutMs": 240000 }
   }
   ```
3. `wait_for_privacy_release` polls only safe URL metadata while the user types their credentials or completes MFA. The moment the user navigates away to a non-sensitive page, the padlock clears automatically, `wait_for_privacy_release` resolves with `{ "released": true }`, and normal automation resumes cleanly.

## 4. Remote & Self-Hosted Transports (`--http` and `--relay`)

In addition to local `stdio`, `browser-companion-mcp` supports direct self-hosted Streamable HTTP and vendor-neutral outbound WebSocket relays. In every mode, the local padlock privacy stand-off (`src/privacy.ts`) stays enforced inside your local companion process before any response leaves your machine.

### Option A: Zero-Relay Self-Hosting (`--http` + Cloudflare Tunnel or Tailscale Funnel)
Run the Streamable HTTP server bound to loopback with Bearer authentication:

```bash
export BCM_AUTH_TOKEN="$(openssl rand -base64 32)"
browser-companion-mcp --http --http-port 3847
```

Then expose `http://127.0.0.1:3847` privately through your own tunnel:

- **Cloudflare Tunnel:**
  ```bash
  cloudflared tunnel --url http://127.0.0.1:3847
  ```
- **Tailscale Funnel:**
  ```bash
  tailscale funnel 3847
  ```

Point your remote MCP client at `https://<your-tunnel-host>/mcp` with `Authorization: Bearer $BCM_AUTH_TOKEN`. Health checks are available at `GET /healthz`.

### Option B: Outbound WebSocket Relay (`--relay <url>`)
Connect outbound to any compatible `mcp-relay-v1` WebSocket relay (self-hosted or managed, such as `wss://a.genticly.com/bot-companion-mcp/connect`):

```bash
browser-companion-mcp \
  --relay wss://your-relay.example/connect \
  --relay-token "$BCM_RELAY_TOKEN" \
  --e2ee
```

#### Open Relay Wire Contract (`mcp-relay-v1`)
- **Upgrade headers:** `Sec-WebSocket-Protocol: mcp-relay-v1`, `Authorization: Bearer <token>`.
- **Control frames:**
  - Relay → Companion: `{ "type": "ready", "sessionId": "...", "e2eeSupported": true }`
  - Heartbeat: `{ "type": "ping", "ts": 1700000000000 }` ↔ `{ "type": "pong", "ts": 1700000000000 }`
  - Optional E2EE key exchange (pass-through): `{ "type": "key_exchange", "pubKey": "<base64url-32-byte-x25519>", "salt": "<optional-base64url>" }`
- **MCP frames:**
  - Plaintext-over-TLS: `{ "type": "mcp_request", "id": "<corr-id>", "payload": <JSON-RPC> }` → `{ "type": "mcp_response", "id": "<corr-id>", "payload": <JSON-RPC> }` (or `{ "type": "mcp_ack", "id": "<corr-id>" }` for notifications).
  - `e2ee_v1` encrypted: `{ "type": "mcp_request", "id": "<corr-id>", "e2ee": { "v": "e2ee_v1", "nonce": "<b64url-12B>", "ciphertext": "<b64url>", "tag": "<b64url-16B>" } }` → `{ "type": "mcp_response", "id": "<corr-id>", "e2ee": { ... } }`, with HKDF-SHA256 info `"mcp-relay-e2ee-v1"` and AES-256-GCM AAD bound to `String(id)`.
- **Permanent close codes (stop reconnecting):** `4001` (Key Revoked / Unauthorized), `4003` (Forbidden), `4004` (Invalid Endpoint), `1008` (Policy Violation).
