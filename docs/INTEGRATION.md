# Integration Guide

Brand: the locked Browser Companion MCP logo is Variant 2 · Guided Cursor, signed `by rippleweave.com`. Specification: [BRAND.md](BRAND.md); human-readable guide: [brand.html](brand.html).

`browser-companion-mcp` drives dedicated local Chromium-family browsers (Brave, Google Chrome, Chromium, Microsoft Edge) over the Chrome DevTools Protocol (CDP) and Firefox over native WebDriver BiDi (no `geckodriver`, no extra npm dependencies), always on loopback with an isolated companion profile.

This guide covers connecting `browser-companion-mcp` to an MCP host (for example Cursor, Claude Desktop, or Grok Bot), installing and launching it in a single approval step, and driving browser tasks gracefully on behalf of a user.

## Multi-tab workflow (Chromium)

To put several tabs in **one** bot-owned window on a Chromium-family browser (Brave, Chrome, Chromium, Edge):

1. Launch with the Tab Groups helper enabled. It is on by default; pass `--tab-groups` to override `BROWSER_COMPANION_TAB_GROUPS=0`. Do not use `--no-tab-groups` if you need multiple tabs in one window and want them shown in the same tab group.
2. Open the first tab with `open_tab` and keep its returned `targetId`.
3. Open each later tab with `open_tab` using `newWindow: false`, `windowTargetId: "<first tab's targetId>"`, and the same `tag` as the first tab.
4. Check each later result: `windowCreated` is `false`, `confirmedWindowId` matches the first tab's `confirmedWindowId`, and `tabGroup.groupId` matches the first tab's `tabGroup.groupId` (`tabGroup.grouped` is `true`).
5. **Using the same `tag` alone does not mean the tabs share a window.** A `tag` only labels the tab group and selects tabs for `close_tabs_by_tag`. Without `windowTargetId`, `open_tab` opens a new window, and `newWindow: false` on its own is treated the same way (unless `--tack` is set). `windowTargetId` must name a tab in a window that the calling agent opened.

## Find by description and region zoom (AG-CR-075)

- `find_element` (`targetId`, `description`, optional `maxResults`) matches a plain description such as "the Sign up button" against `extract_page` data locally and returns ranked `matches` with selectors that `click`, `type_text`, `fill_form` and `wait_for` accept. `matched: false` means nothing matched. Field values are never returned. Refused while the privacy lock is on. Works on Chromium and Firefox.
- `screenshot_tab` accepts an optional `region` (`x`, `y`, `width`, `height` in CSS pixels) and `scale` (default 2, up to 4) for a close-up. Chromium renders the clip at that scale. Firefox clips with WebDriver BiDi and the PNG is scaled inside the companion, so a scaled Firefox close-up is PNG only. Same privacy lock rules as full screenshots.
- GIF/MP4 export of recordings is deferred to Wave 2 (`PH-AG-CR-075-GIF-MP4`).

## 0.5.0-rc.2 (release candidate)

`0.5.0-rc.2` is a **release candidate**. Install it from npm with the **`beta`** tag:

```bash
npx -y browser-companion-mcp@beta
```

The bare command `npx -y browser-companion-mcp` installs whatever npm tags as `latest`, which stays on `0.2.0`. **Ubuntu, macOS, and Windows** all pass 6/6 in GitHub Actions CI. The pre-release checks passed 110/110 on Windows and macOS, and Linux desktop verification covers Brave, Chrome, and Firefox.

### Upgrading from 0.4.x

- A browser record or marker written by 0.4.x has no `companionId`, so 0.5.0 treats it as **not mine**. It is never adopted or attached to. This strict rule is what keeps one companion from controlling another companion's browser.
- If a browser started by 0.4.x is still open on the profile after the upgrade, `browser_status` reports it as `legacyBrowser`, and `launch_browser` and `open_tab` stop with a clear message instead of opening a second browser. The message names both choices:
  - `stop_browser({ legacy: true })` closes only that old browser, and only when it is verified: the process is alive, its command line has the exact profile argument, and its start time matches the record's `startedAt` within a small tolerance. If anything cannot be read or is unclear, the stop is refused. It never attaches to the old browser.
  - `useNewSlot: true` on `launch_browser` or `open_tab` leaves the old browser alone and opens a fresh browser on the next free profile slot.
- If the old browser cannot be verified, or the profile is held by anything else, the normal numbered slot fallback is used.

### Windows: local debugging port (known gap)

On Windows the Unix-socket holder is not available, so Chromium-family browsers launch in port mode on `127.0.0.1` (as in 0.4.3). That local debugging port can be reached by other programs running as the same user. This is a known gap on Windows.

**Windows and macOS parity (AG-CR-109).** On Windows, Chromium-family browsers launch with `--remote-debugging-port=0` on `127.0.0.1` unless a port is pinned with `--cdp-port` / `BCM_CDP_PORT` or a non-default port. The chosen port is read from `DevToolsActivePort` in the companion profile, which must be exactly two lines: a port from 1 to 65535 and a `/devtools/browser/<id>` path. `--remote-debugging-pipe` is never used on Windows, and `browser_status` explains the transport in `transportDiagnostic`. Windows stops the browser tree with `taskkill /T` (System32, argument list, no shell, numeric PID only). Browser discovery on Windows checks `%PROGRAMFILES%`, `%PROGRAMFILES(X86)%` and `%LOCALAPPDATA%`, and on macOS `/Applications` and `~/Applications`, for Chrome, Brave, Edge, Chromium, Firefox, Vivaldi and Opera, and accepts only absolute executable paths. The default profile is `%LOCALAPPDATA%\browser-companion-mcp\profile` on Windows and `~/Library/Application Support/browser-companion-mcp/profile` on macOS; an existing `~/.local/share` profile keeps being used. macOS window focus passes the PID or a fixed app name to `osascript` as an argument, never inside the script text. The Windows loopback port is still reachable by other programs running as the same user (known gap above).

## 1. Quick Single-Command Setup

### Option A: Zero-install via `npx`
```bash
npx -y browser-companion-mcp@beta
```

### Option B: Single-approval local install + companion launch
When integrating with a local assistant or harness that asks the user to approve shell commands, bundle installation and startup into **one chained command** so the user approves once:

```bash
APP="$HOME/.local/share/browser-companion-mcp/app" && \
mkdir -p "$APP" && \
npm --prefix "$APP" install --omit=dev browser-companion-mcp@beta && \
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
      "args": ["-y", "browser-companion-mcp@beta"],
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
      "args": ["-y", "browser-companion-mcp@beta"],
      "env": {
        "BROWSER_COMPANION_LABEL": "Claude",
        "BROWSER_COMPANION_GROUP_COLOR": "orange"
      }
    }
  }
}
```

### Grok Bot (remote, via E2EE relay)
Grok Bot is a first-class supported client. Because it runs remotely, it reaches the local companion over the outbound WebSocket relay with end-to-end encryption (`--relay <url> --e2ee --e2ee-peer-pubkey <client-pubkey>`; see [Option B: Outbound WebSocket Relay](#option-b-outbound-websocket-relay---relay-url)) rather than a local stdio config. Its calling-agent brand is detected automatically, so the bot cursor badge shows `Grok` without any `--label` setting.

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
| `--agent-icon <png>` | `BCM_AGENT_ICON` | none (monogram) | Local PNG icon for the configured agent on the cursor badge and hand-over banner (max 256 KiB, max 512 x 512) |
| `--agent-icon-sha256 <hex>` | `BCM_AGENT_ICON_SHA256` | none | Require the `--agent-icon` file to match this SHA-256 |
| `--group-color <color>` | `BROWSER_COMPANION_GROUP_COLOR` | `blue` | Tab Group color and active viewport border accent (`grey`, `blue`, `red`, `yellow`, `green`, `pink`, `purple`, `cyan`, `orange`) |
| `--no-tab-groups` | `BROWSER_COMPANION_TAB_GROUPS=0` | enabled | Disable the bundled MV3 Tab Groups helper extension (Chromium-family only; skipped on Firefox) |
| `--tab-groups` | – | enabled | Explicitly enable the bundled MV3 Tab Groups helper extension (overrides `BROWSER_COMPANION_TAB_GROUPS=0`) |
| `--browser <path>` | `BROWSER_COMPANION_BIN` | OS default | Override automatic browser detection (Chromium-family, or Firefox) |
| `--allowed-browsers <csv\|all>` | `BCM_ALLOWED_BROWSERS` (`BROWSER_COMPANION_ALLOWED_BROWSERS`) | Primary only | Opt-in multi-browser allowlist (`brave,chrome,chromium,edge,firefox,custom` or `all`) |
- `BCM_ALLOW_SITES` / `--allow-sites` and `BCM_DENY_SITES` / `--deny-sites`: startup-fixed per-site allow/deny rules using one shared parser across companion and user-browser sessions (supports domains, `*.domain` wildcards with Public Suffix List checks, and `http(s)://` origins; deny covers subdomains and overrides allow; empty/invalid values fail startup; immutable via MCP). Active rules are exposed in `browser_status` under `site_rules`; blocked tool calls return `site_rule_blocked: true` with `isError: true`, redacted `blocked_url`, and render a plain **"Blocked by your site rules"** page on an opaque `data:` origin after `BlockedByClient`. Disallowed subframe documents are blocked before loading and listed in `pageStatus.site_rule_subframes`; frame reads refuse them. Deny rules also block subresources (including `ws:`/`wss:` and workers), while allow rules scope document navigations only (operator guardrail, not a full network egress boundary). `--deny-sites` is unioned with `BCM_DENY_SITES` and `BROWSER_COMPANION_DENY_SITES`. IPv4-mapped IPv6 literals canonicalize to IPv4. Popups (including opener-less and Firefox popups) and workers are intercepted before reaching denied hosts; `evaluate_page`, `press_key`, `type_text`, and `fill_form` report `site_rule_blocked: true` when they trigger a blocked navigation.
| `--port <n>` | `BROWSER_COMPANION_PORT` | `9222` | Loopback debug port for Firefox WebDriver BiDi (`127.0.0.1` only; `0` = ephemeral free port) |
| `--cdp-port <n>` | `BCM_CDP_PORT` | unset (pipe) | Opt-in TCP CDP port for Chromium-family (`0` = auto). Default is `--remote-debugging-pipe` (no TCP port) |
| `--process-recovery` / `--no-process-recovery` | `BCM_PROCESS_RECOVERY` (`BROWSER_COMPANION_PROCESS_RECOVERY`) | on (`true`) | Allow or refuse terminating verified stale companion-owned browser PIDs (see [section 5](#5-stale-browser-connection-failure--safe-recovery-contract)) |
| `--headless` | `BROWSER_COMPANION_HEADLESS=1` | headed | Launch the companion browser headless (`--headless=new`) |
| `--headed` | – | headed | Explicitly launch a visible window (overrides `--headless` / `BROWSER_COMPANION_HEADLESS=1`) |
| `--profile-dir <path>` | `BROWSER_COMPANION_PROFILE_DIR` | `~/.local/share/browser-companion-mcp/profile` | Dedicated isolated browser profile directory |
| `--max-profile-slots <n>` | `BCM_MAX_PROFILE_SLOTS` | `5` | Numbered fallback profile slots `<profile>-001`.. when the profile is held by a running browser or companion (`0` disables, range `0`-`99`) |
| `--instance <name>` | `BCM_INSTANCE` | none | Named instance with its own profile folder and automatic port |
| `--tack` | `BCM_TACK=1` | off | Allow `open_tab` to add a tab to a window that is already open |
| `--control-unopened-windows` | `BCM_CONTROL_UNOPENED_WINDOWS=1` | off | Allow stop to act on a Firefox on a companion profile this companion did not launch |
| `--restore-session` | `BROWSER_COMPANION_RESTORE_SESSION=1` | `false` | Opt-in: restore the previous companion browser session instead of starting fresh |
| `--no-restore-session` | – | `false` | Explicitly start fresh (overrides `--restore-session` / `BROWSER_COMPANION_RESTORE_SESSION=1`) |

**Precedence:** when both the positive and negative form are given (`--headless`/`--headed`, `--tab-groups`/`--no-tab-groups`, `--restore-session`/`--no-restore-session`), the last one on the command line wins. Any CLI flag overrides its environment variable.

#### Transport flags & environment variables

| CLI Flag | Environment Variable | Default | Purpose |
| --- | --- | --- | --- |
| `--http` | `BCM_HTTP=1` (alias `BROWSER_COMPANION_HTTP`) | off (stdio) | Serve MCP Streamable HTTP directly (`POST/GET/DELETE /mcp`, `GET /healthz`) |
| `--http-port <n>` | `BCM_HTTP_PORT` (alias `BROWSER_COMPANION_HTTP_PORT`) | `3847` | HTTP listen port (`0` = ephemeral free port) |
| `--http-host <host>` / `--host <host>` | `BCM_HTTP_HOST` (alias `BROWSER_COMPANION_HTTP_HOST`) | `127.0.0.1` | HTTP bind host; non-loopback binds always require Bearer auth |
| `--auth-token <tok>` / `--token <tok>` | `BCM_AUTH_TOKEN` (alias `BROWSER_COMPANION_AUTH_TOKEN`) | none | Bearer token for `--http` (the CLI `--auth-token`/`--token` value is also used as the relay token when no `--relay-token` is given). Prefer the env var (see [Secret Hygiene](#secret-hygiene)) |
| `--require-auth` | `BCM_REQUIRE_AUTH=1` | off on loopback | Require `Authorization: Bearer <token>` on `/mcp` even on loopback; a random 32-byte token is generated and printed to stderr if none is configured |
| `--allowed-origins <csv>` | `BCM_ALLOWED_ORIGINS` | loopback origins only | Extra browser `Origin` values allowed to call `/mcp`; requests with any other `Origin` get `403` (requests without `Origin`, i.e. non-browser clients, are allowed) |
| `--relay <wss-url>` | `BCM_RELAY_URL` (alias `BROWSER_COMPANION_RELAY_URL`) | none | Connect outbound to a vendor-neutral `mcp-relay-v1` WebSocket relay (`ws://` only on loopback); cannot be combined with `--http` |
| `--relay-token <tok>` | `BCM_RELAY_TOKEN` (alias `BROWSER_COMPANION_RELAY_TOKEN`) | none | Sent as `Authorization: Bearer <token>` on the relay upgrade. Prefer the env var (see [Secret Hygiene](#secret-hygiene)) |
| `--e2ee` | `BCM_E2EE=1` | optional on `--relay` | Encryption is always on in relay mode. `BCM_E2EE=0` is refused |
| `--e2ee-peer-pubkey <b64url>` | `BCM_E2EE_PEER_PUBKEY` | none (required on `--relay`) | Pin the client's 32-byte X25519 public key (base64url); implies `--e2ee`, and any `key_exchange` carrying a different key is rejected. Required because the key exchange passes through the relay |
| `--relay-takeover` | `BCM_RELAY_TAKEOVER=1` | off | Take over a relay companion slot another companion holds (logged) |

## Profile slots: automatic fallback when a profile is in use (0.5.0)

If the dedicated companion profile a browser would open is **already held by a running browser or another live companion**, the companion now starts in the next free numbered profile slot beside it instead of failing: `<profile>-001`, `<profile>-002`, and so on, up to `--max-profile-slots` (default **5**). This works the same for Brave, Chrome, Chromium, Edge and Firefox.

- **Idle folders are reused.** A profile folder left behind by a closed session is not "in use", so the companion keeps using it and your saved companion profile is not abandoned just because the folder exists.
- **What counts as held:** another live companion server lock, another live companion's slot claim, a Chromium `SingletonLock` or Firefox `lock` whose PID is alive, a live process whose command line names exactly that profile, or a live companion browser marker. Locks left by processes that have exited are stale and ignored.
- **No racing:** the companion writes its own small claim file (`browser-companion-slot-claim.json`) in the slot before the browser creates its own lock, so two companions starting at the same moment do not pick the same slot.
- **Firefox (including Snap Firefox):** the shared `~/browser-companion-mcp/firefox-profile` falls back to `~/browser-companion-mcp/firefox-profile-001`, `-002`, and so on. A relay companion and a local companion can therefore each run Firefox side by side. This replaces the 0.4.2 random `firefox-sessions` folder.
- **Second companion server on the same profile:** it moves to the next free numbered slot instead of being refused. Use `--max-profile-slots 0` to keep the strict single-profile refusal.
- **Launch still fails on a lock:** if the browser itself reports the profile is locked, the next slot is tried.
- **All slots held:** the launch fails with a clear error listing the slots in use and how to raise `--max-profile-slots`.
- **Reporting:** `browser_status` returns `profileDir` (the profile actually used), `profileSlot` (0 = base), `profileSlotBase` and `maxProfileSlots`. A fallback is also logged to stderr.
- Every slot is still checked against the personal-profile guards, so a fallback slot is never a personal browser profile.

```bash
# Default: up to 5 numbered fallback slots
BCM_AUTH_TOKEN="$(openssl rand -base64 32)" browser-companion-mcp --http --http-port 38471

# Allow up to 10 fallback slots
browser-companion-mcp --max-profile-slots 10

# Strict: never fall back, fail if the profile is held
BCM_MAX_PROFILE_SLOTS=0 browser-companion-mcp
```

## 3. Graceful Task Focus & User Handoff

Use these patterns whenever an agent brings a browser task to the user's attention or works alongside them:

### Foreground vs. Background Windows & Tabs
- **Background work (`focusMode: "background"`, default):** New background windows are placed at the bottom of the desktop window stack and kept there when GNOME Shell Focus Helper v3+ is active (`window_placement: "bottom_of_stack"`, `background_fallback: false`), without being minimised. When the helper is unavailable or on other platforms, they fall back to minimising (`window_placement: "minimized_fallback"`, `background_fallback: true`, `background_fallback_reason`).
- **Explicit stack depth (`set_window_stack`):** Move an exclusively companion-owned window to `"top"` (or `0`), `"bottom"` (pinned to the bottom of the stack), or any 0-based numeric depth from the top (`1` = behind the frontmost window, etc.). Enforces the same ownership rules as `set_window_bounds` and never leaks privacy-locked tab titles to D-Bus.
- **Foreground handoff (`focusMode: "foreground"`):** Use `focusMode: "foreground"` (optionally with `newWindow: true`) when the user explicitly asked to watch an interaction, review a page, or complete a sign-in step. On GNOME Wayland, a foreground `open_tab` (new window, or a new tab in an existing window) also calls the GNOME Shell Focus Helper `ActivateWindow`, because GNOME refuses the browser's own activation request and only shows "Window is ready" (AG-INC-047). The result reports `window_raised` and `raise_method`. Background opens never call `ActivateWindow`.
- **Zero stray windows:** Fresh launches automatically clean up the browser's initial empty `about:blank` starter window as soon as the first `open_tab` call runs.

#### Agent icon on the cursor badge and hand-over banner (AG-CR-119)

The bot cursor badge and the hand-over banner (agent working / your turn) show a small round icon for the agent that is driving the tab, so you can tell agents apart when several are working.

- By default the icon is a **monogram**: the agent's initials in a circle, in a colour derived from its name. `Grok` shows `G`, `My Bot` shows `MB`.
- Provider logos are **not** bundled yet. Which marks may be used depends on each provider's brand guidelines, and that decision is still open.
- For an in-house agent you can supply your own icon: `--agent-icon /path/to/icon.png` (or `BCM_AGENT_ICON`). It must be a local PNG file, at most 256 KiB and at most 512 x 512 pixels. Optionally, `--agent-icon-sha256 <hex>` (or `BCM_AGENT_ICON_SHA256`) requires the file to match that SHA-256.
- The custom icon is used only for the agent named by `--agent-name` / `BCM_AGENT_NAME`, or for the fallback label (`Agent`, or your `--label`) when no agent name is configured. Other agents keep their own monograms.
- If the file is missing, not a PNG, too large, damaged, a URL, or does not match the hash, the companion ignores it, writes one line to stderr, and uses the monogram.
- The icon is painted on a canvas inside a closed shadow root of the companion's own overlay. It is never loaded from a URL or placed in the page as an image, so the page makes no request for it. Nothing is fetched over the network.
- Tab titles and Tab Group names are unchanged. The optional agent icon on the tab favicon is not included yet, because a favicon link sits in the page and the page could read it.
- `browser_status` reports `agent_icon` (`default`, `custom_icon`: `none`, `loaded` or `rejected`, and the SHA-256 of a loaded icon). It never reports the file path.

### Signaling Active Work Clearly
1. **Group related tabs with `tag`:** Pass `tag: "checkout-review"` (or a task slug) to `open_tab`. On Chromium-family browsers, tabs are automatically placed into a native colored Tab Group (`Label · tag`) when the bundled extension is available; Firefox tabs carry the same label and tag as a title prefix and can be cleaned up together via `close_tabs_by_tag`. A shared `tag` does not put tabs in the same window; see [Multi-tab workflow (Chromium)](#multi-tab-workflow-chromium).
2. **Enable persistent working state for multi-step flows:** Call `set_tab_working({ targetId, active: true })` at the start of a multi-step sequence and `active: false` when done. This keeps the animated flipping hourglass (`⏳`/`⌛`) and the fading active viewport border smoothly lit across steps without flickering.
3. **Move visibly, not telepathically:** When demonstrating UI navigation to a user, use `move_mouse` / `click` / `drag` so the non-blocking colored Bot Cursor and active viewport border show exactly where the assistant is pointing. The cursor automatically hides when typing (`type_text` / `press_key`) or after 1.5s of idle time.

### Handing Off Sensitive Screens (Privacy Stand-Off)
When an owned tab lands on a login screen, password field, MFA/OTP prompt, Cloudflare Access gate, or Turnstile/CAPTCHA challenge:
1. The server **automatically** engages privacy stand-off (`privacyLocked: true`):
   - The active viewport border fades out immediately and the bot cursor hides.
   - The hourglass stops. The locked page keeps its own title and favicon: BCM does not add a padlock title or favicon, and removes any earlier BCM label.
   - Every content-reading and input tool (`extract_page`, `screenshot_tab`, `evaluate_page`, `click`, `drag`, `move_mouse`, `scroll`, `type_text`, `press_key`) is **hard-blocked at the server layer**.
2. Do **not** retry blocked read/input tools while locked. Instead, tell the user the tab is locked for their privacy and call:
   ```json
   {
     "name": "wait_for_privacy_release",
     "arguments": { "targetId": "<targetId>", "timeoutMs": 240000 }
   }
   ```
3. `wait_for_privacy_release` polls only safe URL metadata while the user types their credentials or completes MFA. The moment the user navigates away to a non-sensitive page, the privacy lock clears automatically, `wait_for_privacy_release` resolves with `{ "released": true }`, and normal automation resumes cleanly.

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
This is the recommended path for remote agents such as **Grok Bot**, which can drive the companion with `--e2ee --e2ee-peer-pubkey <client-pubkey>`. That pins the client's key on the companion. MCP payloads are end-to-end encrypted only when both peers verify each other's pin out of band (outer transport metadata such as timing, frame sizes, and correlation IDs remains visible to the relay). Without the client-side pin, a relay could substitute the companion key. The only supported way to use relay mode is the local stdio MCP bridge: `browser-companion-mcp bridge --relay <wss-url> --pin <fingerprint-or-pubkey> [--instance <name>]` (run with `--print-client-pubkey` first to pass the bridge's X25519 key to the companion's `--e2ee-peer-pubkey`; rotate the companion's lasting Ed25519 identity key only with `rotate-identity --confirm` and update the bridge with `--pin <new> --replace-pin`). Clients that do not pin the companion key are unsupported and unsafe. Never use the relay status field `companionPubKey` as the pin.
Connect outbound to any compatible `mcp-relay-v1` WebSocket relay (self-hosted, such as `wss://relay.example.com/connect`, or managed, such as `wss://a.genticly.com/api/v1/ksdm/browser-companion-mcp`):

```bash
# Token comes from the BCM_RELAY_TOKEN environment variable (see Secret Hygiene below)
browser-companion-mcp \
  --relay wss://your-relay.example/connect \
  --e2ee --e2ee-peer-pubkey <client-pubkey>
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

### Secret Hygiene

Anything passed as a CLI argument (`--relay-token <tok>`, `--auth-token <tok>`, `--token <tok>`) is visible to other local
users and processes through `ps`, and may be recorded in shell history or launcher logs. Prefer environment variables:

- `BCM_RELAY_TOKEN` for the `--relay` Bearer token.
- `BCM_AUTH_TOKEN` for the `--http` Bearer token.

Load them from your OS keyring at launch instead of writing them into scripts or config files:

```bash
# Linux (Secret Service / GNOME Keyring via libsecret): store once with
#   secret-tool store --label="browser-companion-mcp relay" service browser-companion-mcp account relay
export BCM_RELAY_TOKEN="$(secret-tool lookup service browser-companion-mcp account relay)"
browser-companion-mcp --relay wss://relay.example.com/connect --e2ee --e2ee-peer-pubkey <client-pubkey>

# macOS (Keychain): store once with
#   security add-generic-password -s browser-companion-mcp -a relay -w
export BCM_RELAY_TOKEN="$(security find-generic-password -s browser-companion-mcp -a relay -w)"
browser-companion-mcp --relay wss://relay.example.com/connect --e2ee --e2ee-peer-pubkey <client-pubkey>
```

```powershell
# Windows (Credential Manager): store once with
#   cmdkey /generic:browser-companion-mcp/relay /user:relay /pass
$cred = Get-StoredCredential -Target "browser-companion-mcp/relay"   # from the community "CredentialManager" PowerShell module
$env:BCM_RELAY_TOKEN = $cred.GetNetworkCredential().Password
browser-companion-mcp --relay wss://relay.example.com/connect --e2ee --e2ee-peer-pubkey <client-pubkey>
Remove-Item Env:BCM_RELAY_TOKEN
```

For MCP client configs, avoid putting tokens in `args`; use the `env` block only when the config file is private to your
user, or launch through a small wrapper that reads the keyring and exports the variable. If `--http` generates a token
itself (`--require-auth` or a non-loopback bind without a configured token), the generated token is printed once to
stderr, so treat that log output as sensitive. Rotate a token (revoke it at the relay/gateway and store a new one) if it
may have been exposed.

## Opt-in user-browser session mode (AG-CR-131)

Isolated companion profiles and owned-tabs-only remain the secure default: at rest, no tab in your personal browser is visible, listed, or controllable.

When you explicitly want an AI to join a tab in your running Chromium-family browser (Chrome, Brave, Edge, Chromium) **without restarting** `browser-companion-mcp`:

1. Load the opt-in MV3 extension from `extension/user-session-bridge/` and register the local Native Messaging host (zero open TCP ports, OS-verified extension ID):
   `browser-companion-mcp install-native-host --extension-id <32-char-extension-id>`
2. Ask the AI to join your session. It calls `request_user_browser_session`, which issues a single-use challenge and a **6-digit visual confirmation code** (90s TTL, 3-failure lockout).
3. In the extension popup, check the requested site origin (shown in punycode-safe ASCII form), **type the 6-digit code the AI showed you** into the code field (the popup never fills it in for you), keep **"This tab only"** (default, 15m TTL) or select specific tab(s), and click **Accept AI into browser session** (or **Deny**). The request is bound to the tab and origin that were active when it arrived, and an expired request (90s) is refused.
4. **Hard guardrails:** Every granted tab is **origin-locked** (navigating to another origin or internal scheme like `chrome://` or `file://` immediately auto-revokes and detaches `chrome.debugger`), restricted to a static deny-by-default CDP allowlist (no cookies/storage/Target/Browser/WebAuthn/Fetch/file-input/Runtime.enable), protected by the **privacy lock** on login/MFA/payment/CAPTCHA pages, and instantly revocable via `end_user_browser_session`, the popup **Revoke / Disconnect** button, closing the tab, or dismissing Chrome's debugger infobar.
   - **No raw JavaScript on your tabs:** arbitrary `Runtime.evaluate` is hard-denied on granted user tabs. The AI can only use named, fixed read operations through `user_browser_tab_action`: `read_page_summary`, `read_visible_text`, and `read_safe_elements`. These run fixed extension-side scripts that never read cookies, `localStorage`, `sessionStorage`, or form-field values, and they reject any expression or execution-context argument.
   - **Checked inside the extension before every command:** the extension service worker enforces the privacy lock and `--deny-sites` itself, and fails closed (it refuses commands until the native host has sent the configured deny list). It checks both the current URL and any pending navigation (`pendingUrl`), re-checks the origin right after each command and discards the result and revokes the grant if the origin changed, refuses all `DOM.*` commands (which could expose hidden input values), and refuses screenshots and frame-tree reads while the page contains a cross-origin subframe.
   - **Survives extension sleep:** grants are reloaded from `chrome.storage.session` whenever an alarm, tab/debugger event, or message arrives; expired grants and grants whose debugger is gone are detached and the cleaned state is saved.
   - **Local link:** the MCP server reaches the extension through the Native Messaging host over an authenticated `0600` local socket with a per-session 256-bit token; IPC lines are capped at 1 MiB, and group- or world-writable host binaries are refused.
5. **Firefox:** returns `"not supported yet"` — Firefox does not allow an extension to attach a debugger to an existing personal tab without restarting Firefox; use the isolated companion Firefox window instead.

## Privacy and security in local mode and relay mode

The same local protections apply in every transport, because they run inside the companion process on your machine before any data is returned.

**Always (every mode)**
- **Dedicated companion profiles only.** The companion launches its own isolated profile (`--user-data-dir`, or `-profile` for Firefox). It never attaches to, reads, or drives your personal browser, cookies, history, saved logins or personal profile; personal profile paths are refused. Since 0.4.3, when that dedicated profile is held by another running browser or companion, it moves to a numbered slot (`-001` ...), which is also a dedicated companion profile.
- **Windows local debugging port (known gap).** On Windows the Unix-socket holder is not available, so Chromium-family browsers use port mode on `127.0.0.1`. Other programs running as the same user can reach that local debugging port. This remains a known gap on Windows in `0.5.0-rc.2`.
- **Attach only to its own browser.** A marker in the companion profile, the live PID and the process command line are checked before attaching, so a personal browser with debugging enabled is never attached to.
- **Strict tab ownership.** Only tabs the companion opened through `open_tab` can be read, driven or closed. Window tools such as `set_window_stack` act only on exclusively companion-owned windows.
- **Privacy stand-off.** On password, MFA/OTP, CAPTCHA/Turnstile, Cloudflare Access and sign-in screens the tab is locked and content reads, screenshots and input are refused until you finish.
- **Loopback-only browser control.** CDP and WebDriver BiDi listen on `127.0.0.1` only.
- **Uploads are scoped.** `upload_file` only reads regular files inside one allowed upload directory (`--upload-dir` / `BCM_UPLOAD_DIR`, or the OS default `browser-companion-mcp/uploads` directory). Paths are canonicalised before the browser sees them. Traversal, escaping symlinks, and non-regular files are refused, and the error names the active upload directory.
- **Browser allowlist.** By default only the primary browser is allowed; `--allowed-browsers` / `BCM_ALLOWED_BROWSERS` opts in more.
- **No secrets in logs.** Tokens are read from environment variables, never logged.

**Local mode (`stdio` and `--http`)**
- `stdio` is only reachable by the local MCP client that started the companion.
- Both Chromium-family browsers (`--remote-debugging-pipe`, zero TCP ports) and Firefox (exclusive single-session WebDriver BiDi) launch via a detached per-browser holder at `$XDG_RUNTIME_DIR/browser-companion-mcp/<companionId>/<browserKey>/{cdp|bidi}.sock` (`0700`/`0600` Unix socket + 32-byte token) on Linux and macOS so browsers stay open across companion restarts (Windows named-pipe holder is not in 0.5.0).
- `--http` always requires `Authorization: Bearer <token>` (even on loopback), caps sessions (`--http-max-sessions`), and expires idle sessions (`--http-session-ttl-ms`).
- Each profile folder persists a unique `companionId` (while the server instance lock and profile-slot claim PIDs keep two companions started on the same folder apart) + OS process start time for strict ownership, and confines `screenshot_tab` `savePath` to `<profile>/screenshots` (or `BCM_SCREENSHOT_DIR`). Browser requests from other `Origin` values get `403`.
- `--instance <name>` gives each bot its own profile folder and port, and numbered profile slots keep companions apart when a profile is held.

**Relay mode (`--relay`)**
- The companion connects outbound over `wss://`; cleartext `ws://` is refused off loopback.
- Relay mode always encrypts MCP payloads and requires `--e2ee-peer-pubkey <client-pubkey>` (`BCM_E2EE_PEER_PUBKEY`). `--e2ee` is optional. A missing pin is refused. The only supported way to use relay mode is a pinned client bridge that pins the companion's public key from a local pairing code, fingerprint or QR, or from explicit trust on first use with a confirm. Use `browser-companion-mcp bridge --relay <wss-url> --pin <fingerprint-or-pubkey>` (which verifies the companion's `e2ee_kx_v2` Ed25519 identity signature and saves the pin in an owner-only `0600` file). Clients that do not pin the companion key are unsupported and unsafe: a relay could substitute the companion key and decrypt the client's requests. Never use the relay status field `companionPubKey` as the pin.
- Relay tokens come from `BCM_RELAY_TOKEN`, not the command line.

## Cross-Browser QA Workflow (Multi-Browser Mode)

When testing an application across multiple browsers (Brave, Chrome, Edge, Chromium via CDP, and Firefox via native WebDriver BiDi) from a single
companion daemon or single `--relay --e2ee --e2ee-peer-pubkey <client-pubkey>` session:

1. Start the companion with `--allowed-browsers brave,chrome,firefox` (or `--allowed-browsers all` / `BCM_ALLOWED_BROWSERS=all`). Without this flag, only the primary startup browser is permitted.
2. Call `list_browsers` to discover which browsers are installed, allowed, and currently running.
3. Call `open_tab({ url: "https://app.example.com", browser: "chrome", tag: "qa-chrome" })` and `open_tab({ url: "https://app.example.com", browser: "brave", tag: "qa-brave" })`. Each secondary browser launches on demand with its own isolated profile directory (`<profileDir>/browsers/<name>`) and its own loopback `127.0.0.1` debug port (CDP, or WebDriver BiDi for Firefox).
4. Use `list_owned_tabs` (optionally filtered by `browser`) to inspect tabs across all running instances — every entry carries a `browser` field, and all tab-scoped tools (`extract_page`, `click`, `screenshot_tab`, `wait_for_privacy_release`, `close_tab`, etc.) automatically route to the browser instance owning that `targetId`.
5. Call `stop_browser` when finished to cleanly close all spawned browser instances (primary and secondary) with zero orphan processes. Pass `browser` to stop only one browser. On an attached browser that holds the user's personal tabs, `stop_browser` closes only companion-owned tabs and leaves the browser and personal tabs open.

### Per-Tab Network Mocking & Blocking (`AG-CR-116`)

Use `add_network_mock`, `list_network_mocks`, and `clear_network_mocks` when an automated test needs deterministic API responses or blocked assets without leaving the local machine:

- **Quick example (fulfill JSON):** `add_network_mock({ targetId, url_pattern: "/api/items", status: 200, content_type: "application/json", body: "{\"items\":[]}" })`
- **Quick example (block asset):** `add_network_mock({ targetId, url_pattern: "*/logo.png*", action: "block" })`
- **Cross-browser:** Uses CDP `Fetch` interception on Chromium-family browsers and WebDriver BiDi `network.addIntercept` / `network.provideResponse` / `network.failRequest` on Firefox.
- **Safety:** Owned tabs only; refuses tool calls and passes requests through untouched while the privacy lock is active or on sensitive auth/MFA/CAPTCHA URLs; enforces size/header/scheme limits (100 rules/tab, 1 MiB body, 64 headers, `http(s)` only); clears automatically when the tab closes or `clear_network_mocks` is called.

## 5. Stale-Browser Connection Failure & Safe Recovery Contract

When a companion daemon restarts while an older companion-launched browser process is still running (for example, a Firefox instance holding an open WebDriver BiDi session), any tool call that fails to reach CDP or WebDriver BiDi returns an MCP tool error (`isError: true`) with a structured JSON text payload:

```json
{
  "error": true,
  "code": "STALE_BIDI_SESSION",
  "message": "Failed to connect to WebDriver BiDi WebSocket on port 34971: ...",
  "browser": "firefox",
  "port": 34971,
  "ownedPid": 123456,
  "processRecoveryEnabled": true,
  "canStopOwnedBrowser": true,
  "maxRetries": 1,
  "recoveryAction": "Process recovery is enabled for this companion-owned browser (PID 123456). Call stop_browser({ browser: \"firefox\", force: true }) to terminate the stale companion process, then retry the failed tool call once (maxRetries: 1). If the second attempt also fails, report the failure to the user and stand down — do not retry in a loop."
}
```

### Error Codes
- `STALE_BIDI_SESSION` — WebDriver BiDi WebSocket/session connection failed (typically a stale Firefox session from before a daemon restart).
- `CDP_UNREACHABLE` — Chromium-family CDP HTTP/WebSocket endpoint did not respond or refused connection.
- `BROWSER_CONNECTION_FAILED` — Generic browser transport connection failure.

### 1-Retry-Then-Stand-Down Protocol (for Calling MCP Agents)
1. **If `canStopOwnedBrowser` is `true`** (`processRecoveryEnabled === true` and `ownedPid !== null`):
   - Call `stop_browser({ browser: "<browser>", force: true })` once to terminate the verified stale companion process.
   - Retry the failed tool call **at most once** (`maxRetries: 1`).
   - If the second attempt also fails, report the failure to the user and **stand down** — never retry in a loop.
2. **If `canStopOwnedBrowser` is `false`:**
   - Do **not** attempt to terminate any browser process.
   - Advise the user that `<browser>` on `<port>` is unreachable and **stand down** immediately.

### Personal-Browser Safety Guarantee & Opt-Out
- Companion-owned PIDs are persisted in `owned-browsers.json` (mode `0600`) alongside the companion profile directory.
- Before reporting `ownedPid` or ever signaling a PID, `browser-companion-mcp` verifies both that the PID is alive **and** that its live OS command line still contains the exact dedicated companion `profileDir`. Dead or reused PIDs are pruned automatically, and a user's personal browser is **never** matched or signaled.
- To disable automatic stale-process termination completely, pass `--no-process-recovery` or set `BCM_PROCESS_RECOVERY=0` (`processRecoveryEnabled: false`).

## 6. GNOME Wayland Cross-Browser Focus Helper

On Linux GNOME Wayland (GNOME Shell 45–51), `focus_tab` and foreground `open_tab` auto-detect the bundled scoped D-Bus helper (`org.gnome.Shell.Extensions.BrowserCompanionFocus.ActivateWindow`, no `Shell.Eval`). Helper v6 first matches the companion browser PID (or its process group). If the PID is unknown, the companion sends PID 0 with only the exact lowercase browser token (for example `brave`), and `ActivateWindow` may activate a window whose WM_CLASS exactly matches that browser, preferring the window that is asking for attention, unless matching windows belong to more than one process, in which case it refuses. A non-zero PID that matches no window never falls back to WM_CLASS and is not retried with PID 0. Page titles are never sent to `ActivateWindow`, replies never include window titles, it never matches by title, and `SetWindowStack` stays PID-only. The companion retries a missed activation briefly while a new window maps, and calls `/usr/bin/gdbus` directly.

- Install: `npx browser-companion-mcp@beta install-gnome-helper` (requires a one-time desktop log out and log back in because GNOME Shell on Wayland only scans newly installed local extensions at Wayland session start — **no reboot or computer restart is required**).
- Uninstall: `npx browser-companion-mcp@beta uninstall-gnome-helper`.
- Background windows & stack depth (helper v4): PID-only matching, click/focus unpins background windows, and `KeepBehind` disarms after 1 window. `open_tab` with `newWindow: true` and `focusMode: "background"` places the window at the bottom of the window stack and keeps it at the bottom across subsequent window restacks (without minimising it). `set_window_stack` uses `SetWindowStack(pid, titleHint, depth)` to place an owned window at any 0-based depth from the top, or pin it to `"bottom"`. Without helper v3 (or off GNOME Wayland), background windows and `depth: "bottom"` fall back to minimising and report `window_placement: "minimized_fallback"`.
- Immediate fallback: When the helper is absent or not yet active in the current session, `focus_tab` falls back to `org.freedesktop.Notifications.Notify` with zero logoff (`notified: true`). Privacy-locked tabs never leak their titles into D-Bus or notification bodies.

### Per-Tab Emulation (`set_emulation`)

Use `set_emulation` to test locale, geo, dark mode, reduced motion, or offline behaviour on a single owned tab without affecting other tabs:

```json
{
  "targetId": "<owned-tab-id>",
  "location": { "latitude": 51.5074, "longitude": -0.1278, "accuracy": 15 },
  "timezone": "Europe/London",
  "language": "en-GB",
  "color_scheme": "dark",
  "reduced_motion": "reduce",
  "offline": false
}
```

Pass `null` (or `"system"` for media features) to clear a single override, or `{ "reset": true }` to restore every setting on that tab.

| Setting | Chromium (CDP) | Firefox (WebDriver BiDi) |
| --- | --- | --- |
| `location` | Supported | Supported |
| `timezone` | Supported | Supported |
| `language` | Supported | Supported |
| `color_scheme` | Supported | Reported in `unsupported` |
| `reduced_motion` | Supported | Reported in `unsupported` |
| `offline` | Supported | Supported |

Firefox's BiDi WebSocket port still listens on 127.0.0.1, but it is useless to other local programs because the holder immediately claims and keeps Firefox's single allowed BiDi session, blocks session.end and session.new from clients, and terminates Firefox if that session ever ends.

---

## 5. RippleWeave Family Target Architecture & Security Net v1.1

> **Live vs Target distinction:** Section 4 above documents the **live `v0.5.0`** `mcp-relay-v1` / `e2ee_v1` wire protocol. The requirements below define the **locked RippleWeave / `a.genticly.com` family target architecture** for staging-gated suite integration (tracked in `AG-CR-169`, `AG-CR-170`, and `AG-CR-177`).

- **Option B + `rippleweave_app_base`:** Browser Companion MCP declares closed-enum `required_capabilities` (unknown values fail closed), a canonical-origin path-only `web_fallback` that full-matches `\A/(?!/)(?:[a-zA-Z0-9_-]+/)*[a-zA-Z0-9_-]+\z` (Rule 21 `\A`/`\z`, never a bare `$`; rejects bare `/`, `..`, `//`, query strings `?`, and fragments `#`), and a client-compiled native hand-off map — never server-supplied URI schemes or OS intents. Module icons are sanitised outlined-path SVG (32 KB cap; ban `<text>`, `<script>`, `<foreignObject>`, `<image>`, external `href`, `@import`, and inline `on*=`) with an `icon_sha256` digest.
- **Shared host runtime:** Any shared host runtime loads **first-party modules only**. CI enforces a **dependency and import allowlist**. Untrusted parsers run in a **capped isolate or process** with memory, CPU, and time caps.
- **API Scoping & Transport Headers:** Server-enforced per-module DPoP tokens (RFC 9449 + RFC 8693 `app_id` claim + audience `aud`), mandatory `X-Org-Id` request header with response `Vary: X-Org-Id` and `Cache-Control: private, no-store`, `X-RW-Client` + `min_client_version` negotiation, strict `additionalProperties: false` JSON schemas, and uniform RFC 9457 Problem Details errors.
- **Target Key Exchange & Push Wakes:** **Per-app and per-user** notify keypairs using **RFC 9180 HPKE Base (P-256)** + pinned canonical / length-prefixed AAD (explicit uint32 length-prefixed `purpose`, `org_id`, `device_id`, `version`; not delimiter concatenation). Emitter authenticity requires a **sender signature or HPKE Auth**, and each key enforces a **`2^32` cap on random 96-bit GCM nonces**, failing closed and rotating before `2^32`. Opaque 128-bit `wake_id` push wakes are **single-use**, **consumed atomically on resolution** (transactional `DELETE ... RETURNING`), and zero-plaintext (zero sensitive metadata, zero gated feature IDs). `device_install_id` and `hosted_app_ids` are separate identifiers. Agent/companion keys are published and verified in a hash-chained **key transparency log** with client-side pinning.
- **Security Net v1.1 Process Gate:** Every staging MR passes the mandatory **24-point Pre-Review Self-Check** (`security-standard` Section 9) followed by `Web Security SME Bot` review before staging merge. Feature branches target `staging` only; `main` merges and releases require explicit owner approval.

See `docs/API.md` (`docs/api.html`), `docs/SECURITY.md` (`docs/security.html`), and `docs/LLM_TLDR.md` for full schemas and protocol details.

If the relay connection drops while the bridge is waiting for an answer, the bridge exits and writes a JSON-RPC error for each request it had already sent and not yet answered: code `-32004`, `data.code` `outcome_unknown`. The message says the outcome is unknown, the action may have run, and the page state should be checked before retrying. No answer does not mean the action did not run.
