# browser-companion-mcp

Browser Companion MCP — locked logo: Variant 2 · Guided Cursor, signed `by rippleweave.com`. See [docs/BRAND.md](docs/BRAND.md) (AI-optimised) and [docs/brand.html](docs/brand.html) (human-readable).

A small, standalone [Model Context Protocol](https://modelcontextprotocol.io) server that gives AI assistants
(local desktop clients such as Cursor and Claude Desktop, and remote agents such as Grok Bot)
safe, structured control over a **dedicated local browser window**: Chromium-family browsers (Brave, Google Chrome,
Chromium, Microsoft Edge) through the Chrome DevTools Protocol (CDP), and **Firefox** (standard, ESR, Developer
Edition, Nightly) through native **WebDriver BiDi** — no `geckodriver` and no extra npm dependencies. Both
protocols are bound to **loopback only**.

- **Isolated profile** – always launches with its own dedicated profile (`--user-data-dir` for Chromium-family
  browsers, `-profile` for Firefox); never the user's personal profile.
- **Zero-port Chromium pipe control (`--remote-debugging-pipe`)** – Chromium-family browsers (Brave, Chrome, Chromium, Edge) talk CDP over private inherited stdio pipes (fds 3/4) by default, opening **no TCP port** on `127.0.0.1`. Firefox WebDriver BiDi (which lacks fd 3/4 pipes) and opt-in `--cdp-port` bind strictly to `127.0.0.1`.
- **Strict tab ownership** – the assistant can only read, drive, or close tabs it opened itself via `open_tab`.
  Ownership is persisted in the dedicated profile dir, so it survives MCP server restarts. Tabs can be tagged
  (e.g. `test-run-123`) and closed as a group.
- **Tab-scoped virtual input** – mouse and keyboard events are dispatched inside the owned tab only
  (CDP `Input.*` on Chromium-family browsers, BiDi `input.performActions` on Firefox). The OS pointer is never moved and events cannot leave the browser tab.
- **DOM-first extraction, vision fallback** – `extract_page` returns structured, low-token page content with
  CSS selectors and bounding boxes; `screenshot_tab` returns an image for complex or canvas-heavy pages.
- Minimal dependencies: `@modelcontextprotocol/sdk` + `zod`; CDP and WebDriver BiDi use Node's built-in `fetch` and `WebSocket`.

MIT licensed.

## Requirements

- Node.js 22 or newer (uses the global `WebSocket`).
- A supported browser: Brave, Google Chrome, Chromium, Microsoft Edge (CDP), or Firefox / Firefox ESR / Developer Edition / Nightly (native WebDriver BiDi).

## Install

<!-- bcm:generated:install -->
Install from npm with `npx`. This release is published under the `beta` tag:

```bash
npx -y browser-companion-mcp@beta
```

Optional, later: build from source.

```bash
git clone <repository-url> browser-companion-mcp
cd browser-companion-mcp
npm install
npm run build
```
<!-- /bcm:generated -->

### Upgrading: deny-sites rules

- Upgrade note: these --deny-sites rules were accepted before and now stop the companion at startup with exit status 1: a host followed by a path (`bank.test/login`), a host followed by a port (`bank.test:443`), a wildcard scheme (`*://bank.test/*`), and rules with a user-information prefix (`user@bank.test`, `https://user@bank.test/`), as well as hosts with empty labels. Replace them with a host (`bank.test`), a subdomain wildcard (`*.bank.test`), or an HTTP(S) URL without user information; the startup error names the rule and the reason. For a URL containing user information, remove the `user:pass@` part and keep the host: for example, change `https://user:x@bank.com/` to `https://bank.com/`.
- The previously accepted rule `*.` no longer blocks sites written with a trailing dot; use a host rule such as `bank.test`, which blocks both `bank.test` and `bank.test.`.
- Block a whole site, such as `bank.test`, rather than a single page such as `https://bank.test/admin`. Encoded paths (`%61dmin`), repeated slashes (`//admin`) and plain `http:` URLs can get past a single-page rule.

### Upgrading from 0.4.x

- A browser record or marker written by 0.4.x has no `companionId`, so this release treats it as **not mine**. It is never adopted or attached to. This strict rule is what keeps one companion from controlling another companion's browser.
- If a browser started by 0.4.x is still open on the profile after the upgrade, `browser_status` reports it as `legacyBrowser`, and `launch_browser` and `open_tab` stop with a clear message instead of opening a second browser. The message names both choices:
  - `stop_browser({ legacy: true })` closes only that old browser, and only when it is verified: the process is alive, its command line has the exact profile argument, and its start time matches the record's `startedAt` within a small tolerance. If anything cannot be read or is unclear, the stop is refused. It never attaches to the old browser.
  - `useNewSlot: true` on `launch_browser` or `open_tab` leaves the old browser alone and opens a fresh browser on the next free profile slot.
- If the old browser cannot be verified, or the profile is held by anything else, the normal numbered slot fallback is used.

### Windows: local debugging port (known gap)

On Windows the Unix-socket holder is not available, so Chromium-family browsers launch in port mode on `127.0.0.1` (as in earlier releases). That local debugging port can be reached by other programs running as the same user. This is a known gap on Windows.

**Windows and macOS parity.** On Windows, Chromium-family browsers launch with `--remote-debugging-port=0` on `127.0.0.1` unless a port is pinned with `--cdp-port` / `BCM_CDP_PORT` or a non-default port. The chosen port is read from `DevToolsActivePort` in the companion profile, which must be exactly two lines: a port from 1 to 65535 and a `/devtools/browser/<id>` path. `--remote-debugging-pipe` is never used on Windows, and `browser_status` explains the transport in `transportDiagnostic`. Windows stops the browser tree with `taskkill /T` (System32, argument list, no shell, numeric PID only). Browser discovery on Windows checks `%PROGRAMFILES%`, `%PROGRAMFILES(X86)%` and `%LOCALAPPDATA%`, and on macOS `/Applications` and `~/Applications`, for Chrome, Brave, Edge, Chromium, Firefox, Vivaldi and Opera, and accepts only absolute executable paths. The default profile is `%LOCALAPPDATA%\browser-companion-mcp\profile` on Windows and `~/Library/Application Support/browser-companion-mcp/profile` on macOS; an existing `~/.local/share` profile keeps being used. macOS window focus passes the PID or a fixed app name to `osascript` as an argument, never inside the script text. The Windows loopback port is still reachable by other programs running as the same user (known gap above).
When the optional Windows named-pipe holder is enabled, cdp.token is stored so only the current user and SYSTEM can read it. Other programs running as the same user can still read that token.


<!-- bcm:generated:getting-started -->
## Getting started

Each block below is one copy-paste command chain. Browser Companion MCP by rippleweave.com, version 0.6.0-beta.1.

**Install from npm**
```bash
npx -y browser-companion-mcp@beta
```

**Local mode over stdio (Cursor, Claude Desktop and other desktop clients)** — add this to the client's MCP config:
```json
{
  "mcpServers": {
    "browser-companion": {
      "command": "npx",
      "args": ["-y", "browser-companion-mcp@beta"]
    }
  }
}
```

**Firefox (WebDriver BiDi, explicit selection)**
Firefox is not picked automatically when it is the operating system's default browser. Select it explicitly:

```json
{
  "mcpServers": {
    "browser-companion": {
      "command": "npx",
      "args": ["-y", "browser-companion-mcp@beta", "--browser", "firefox", "--allowed-browsers", "firefox"]
    }
  }
}
```

**Local mode over HTTP (loopback, bearer token required, including on 127.0.0.1)**
```bash
export BCM_AUTH_TOKEN="$(openssl rand -base64 32)" && npx -y browser-companion-mcp@beta --http --http-port 3847
```
The client calls `http://127.0.0.1:3847/mcp` with `Authorization: Bearer $BCM_AUTH_TOKEN`.

**Relay mode with end-to-end encryption (remote clients)** — store the relay token in your keyring once, then:
```bash
export BCM_RELAY_TOKEN="$(secret-tool lookup service browser-companion-mcp account relay)" && npx -y browser-companion-mcp@beta --relay wss://your-relay.example/connect --e2ee --e2ee-peer-pubkey <client-pubkey>
```

**GNOME Shell helper v7 on GNOME Wayland (bottom-of-stack background windows, click-to-focus unpin, PID-only matching, `set_window_stack`)**
```bash
npx -y browser-companion-mcp@beta install-gnome-helper
```
Then log out of the desktop and log back in once (no reboot). GNOME Shell on Wayland loads new extensions when the session starts.

**See every option**
```bash
npx -y browser-companion-mcp@beta --help
```

**Optional: install from source**
```bash
git clone <repository-url> browser-companion-mcp && cd browser-companion-mcp && npm install && npm run build && npm test
```
<!-- /bcm:generated -->

## Browser support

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

## Multi-tab workflow (Chromium)

To put several tabs in **one** bot-owned window on a Chromium-family browser (Brave, Chrome, Chromium, Edge):

1. Launch with the Tab Groups helper enabled. It is on by default; pass `--tab-groups` to override `BROWSER_COMPANION_TAB_GROUPS=0`. Do not use `--no-tab-groups` if you need multiple tabs in one window and want them shown in the same tab group.
2. Open the first tab with `open_tab` and keep its returned `targetId`.
3. Open each later tab with `open_tab` using `newWindow: false`, `windowTargetId: "<first tab's targetId>"`, and the same `tag` as the first tab.
4. Check each later result: `windowCreated` is `false`, `confirmedWindowId` matches the first tab's `confirmedWindowId`, and `tabGroup.groupId` matches the first tab's `tabGroup.groupId` (`tabGroup.grouped` is `true`).
5. **Using the same `tag` alone does not mean the tabs share a window.** A `tag` only labels the tab group and selects tabs for `close_tabs_by_tag`. Without `windowTargetId`, `open_tab` opens a new window, and `newWindow: false` on its own is treated the same way (unless `--tack` is set). `windowTargetId` must name a tab in a window that the calling agent opened.

## MCP client configuration

```json
{
  "mcpServers": {
    "browser-companion": {
      "command": "node",
      "args": ["/absolute/path/to/browser-companion-mcp/bin/browser-companion-mcp"],
      "env": {
        "BROWSER_COMPANION_PORT": "9222"
      }
    }
  }
}
```

The assistant calls `launch_browser` (or a launcher starts the window beforehand, see below), then
`open_tab`, `extract_page`, `click`, `type_text`, and so on.

## Transport modes

`browser-companion-mcp` supports three transport modes. In **all** modes, the local padlock privacy stand-off (`src/privacy.ts`) runs inside your local companion process and hard-blocks sensitive screens (passwords, MFA/OTP, CAPTCHA, Cloudflare Access) before any data leaves your machine.

### 1. Local `stdio` (default)
Standard MCP over stdin/stdout for local desktop clients (Cursor, Claude Desktop, Grok Bot, etc.).

### 2. Direct self-hosted Streamable HTTP (`--http` — zero-relay option)
Expose an MCP Streamable HTTP endpoint (`/mcp` + `/healthz`) directly from your machine — ideal for local HTTP clients or privacy-maximalist remote access via your own **Cloudflare Tunnel** or **Tailscale Funnel** with zero third-party relay:

```bash
BCM_AUTH_TOKEN="$(openssl rand -base64 32)" browser-companion-mcp --http --http-port 3847
# Or with an explicit token:
BCM_AUTH_TOKEN="$(openssl rand -base64 32)" browser-companion-mcp --http --http-port 3847
```

- Binds to `127.0.0.1` by default (pass `--host` / `--http-host` to override; non-loopback binds automatically enforce Bearer auth and generate a random token if none is provided).
- Enforces constant-time Bearer token verification (`Authorization: Bearer <token>`) and rejects cross-origin browser requests (`Origin` check) to prevent CSRF / DNS rebinding against localhost.

### 3. Vendor-neutral WebSocket relay (`--relay <url>`)
Designed for remote and cloud-hosted MCP clients, including **Grok Bot**, which connects to a local companion browser through the relay with end-to-end encryption (`--relay` + `--e2ee --e2ee-peer-pubkey <client-pubkey>`).
Connect outbound over `wss://` to **any** compatible MCP WebSocket relay, either self-hosted or managed. No hosted relay address is provided at present:

```bash
# Plaintext-over-TLS 1.3 pass-through
# Token comes from the BCM_RELAY_TOKEN environment variable (never pass it as a CLI argument; see Secret hygiene)
browser-companion-mcp --relay wss://your-relay.example/connect

# End-to-end encryption (e2ee_v1: X25519 + HKDF-SHA256 + AES-256-GCM); the client public key must be pinned
browser-companion-mcp --relay wss://your-relay.example/connect --e2ee --e2ee-peer-pubkey <client-pubkey>
```

- Uses subprotocol `mcp-relay-v1` and `Authorization: Bearer <token>`.
- Refuses cleartext `ws://` on non-loopback hosts.
- Reconnects with exponential backoff and stops cleanly on permanent auth/revocation close codes (`4001`, `4003`, `4004`, `1008`).
- Relay mode always encrypts MCP payloads (`e2ee_v1` / `e2ee_v2`: X25519 ECDH + HKDF-SHA256 + AES-256-GCM with monotonic 96-bit nonces and replay protection) and refuses plaintext `mcp_request` frames. `--e2ee` is optional because `--relay` implies encryption. `--relay` requires `--e2ee-peer-pubkey <base64url>` (or `BCM_E2EE_PEER_PUBKEY`) holding the MCP client's public key; without it the companion stops at startup. `BCM_E2EE=0` is refused. There is no off switch. The pin matters because the key exchange passes through the relay: only a pinned client key lets the companion be sure it is talking to that client. Without a pin, encryption alone cannot rule out a relay that answers the key exchange itself. That companion-side pin does not pin the companion's key on the client. Relay confidentiality for the client's requests also needs the client to pin the companion's public key, obtained out of band. Without that client-side pin, a relay could substitute the companion key and read those requests. The only supported way to use relay mode is a pinned client bridge that pins the companion's public key from a local pairing code, fingerprint or QR, or from explicit trust on first use with a confirm. Use `browser-companion-mcp bridge --relay <wss-url> --pin <fingerprint-or-pubkey>` to connect with a pinned companion identity key (rotate the companion's lasting identity key only with `browser-companion-mcp rotate-identity --confirm`). Clients that do not pin the companion key are unsupported and unsafe. Never use the relay status field `companionPubKey` as the pin.
- The companion keeps its record of used messages across repeated key exchanges, so re-sending the client's key does not make an earlier encrypted message acceptable again. The record holds the last 10,000 messages of the running process.

## Configuration

| CLI flag | Environment variable | Default |
| --- | --- | --- |
| `--browser <path>` | `BROWSER_COMPANION_BIN` | auto-detect (see [Browser resolution](#browser-resolution)) |
| `--allowed-browsers <csv\|all>` | `BCM_ALLOWED_BROWSERS` (`BROWSER_COMPANION_ALLOWED_BROWSERS`) | primary startup browser only (strict single-browser isolation by default) |
| `--tools <groups\|standard>` | `BCM_TOOLS` (`BROWSER_COMPANION_TOOLS`) | `standard` (standard groups `core`, `forms`, `debug`, `display`; restricted groups only when named; see [Tool groups](#tool-groups-load-only-the-tools-you-need-ag-cr-111)) |
| `--profile-dir <path>` | `BROWSER_COMPANION_PROFILE_DIR` | `$XDG_DATA_HOME/browser-companion-mcp/profile` (default `~/.local/share/browser-companion-mcp/profile`) |
| `--port <n>` (`0` = auto) | `BROWSER_COMPANION_PORT` | `9222` (Firefox WebDriver BiDi port; falls back to a free loopback port if 9222 is taken) |
| `--cdp-port <n>` (`0` = auto) | `BCM_CDP_PORT` | unset — Chromium-family uses `--remote-debugging-pipe` (zero TCP port) by default; set to opt into TCP CDP |
| `--max-profile-slots <n>` | `BCM_MAX_PROFILE_SLOTS` | `5` (numbered fallback slots `<profile>-001`..`<profile>-<n>` when the profile is held; `0` disables fallback; range `0`-`99`) |
| `--instance <name>` | `BCM_INSTANCE` (`BROWSER_COMPANION_INSTANCE`) | none (named instance with its own profile folder and automatic port) |
| `--headless` | `BROWSER_COMPANION_HEADLESS=1` | headed |
| `--headed` | – | headed (explicitly forces a visible window, overriding `--headless` / `BROWSER_COMPANION_HEADLESS=1`) |
| `--allow-unsafe-urls` | `BROWSER_COMPANION_ALLOW_UNSAFE_URLS=1` | off (only `http://`/`https://`) |
| `--allow-writable-browser` (rejected) | `BROWSER_COMPANION_ALLOW_WRITABLE_BROWSER` (rejected) | Writable browsers are not supported in beta.1. The --allow-writable-browser flag and the BROWSER_COMPANION_ALLOW_WRITABLE_BROWSER environment variable are rejected with an error. Use a system-installed browser, or --browser with a system-owned binary. |
| `--label <name>` | `BROWSER_COMPANION_LABEL` | `Agent` (shown in owned tab titles and Tab Groups) |
| `--agent-name <name>` | `BCM_AGENT_NAME` | auto-detected calling-agent brand (cursor badge; tab titles/groups unless `--label` is explicit) |
| `--agent-icon <png>` | `BCM_AGENT_ICON` | none (monogram) | Local PNG icon for the configured agent on the cursor badge and hand-over banner (max 256 KiB, max 512 x 512) |
| `--agent-icon-sha256 <hex>` | `BCM_AGENT_ICON_SHA256` | none | Require the `--agent-icon` file to match this SHA-256 |
| `--group-color <color>` | `BROWSER_COMPANION_GROUP_COLOR` | `blue` (`grey`, `blue`, `red`, `yellow`, `green`, `pink`, `purple`, `cyan`, `orange`) |
| `--no-tab-groups` | `BROWSER_COMPANION_TAB_GROUPS=0` | enabled (loads the minimal bundled MV3 Tab Groups helper extension; Chromium-family only, skipped on Firefox) |
| `--tab-groups` | – | enabled (explicitly enables the Tab Groups helper, overriding `BROWSER_COMPANION_TAB_GROUPS=0`) |
| `--restore-session` | `BROWSER_COMPANION_RESTORE_SESSION=1` | off (fresh start; clears stale session-restore state) |
| `--no-restore-session` | – | off (explicitly starts fresh, overriding `--restore-session` / `BROWSER_COMPANION_RESTORE_SESSION=1`) |
| `--process-recovery` / `--no-process-recovery` | `BCM_PROCESS_RECOVERY` (`BROWSER_COMPANION_PROCESS_RECOVERY`) | on (`true`); `0`/`false` refuses terminating stale companion-owned browser PIDs (see [User Help](docs/HELP.md#stale-browser-connection-errors--process-recovery)) |
| – | `BROWSER_COMPANION_HOST` | must be `127.0.0.1`/`localhost`/`::1`; anything else is refused |
| – | `BROWSER_COMPANION_EXTRA_ARGS` | extra browser flags (cannot override debugging/profile flags), e.g. `--no-sandbox` in restricted containers |
| `--http` | `BCM_HTTP=1` | off (default `stdio`) |
| `--http-port <n>` (`0` = auto) | `BCM_HTTP_PORT` | `3847` |
| `--http-host <host>` / `--host <host>` | `BCM_HTTP_HOST` | `127.0.0.1` |
| `--auth-token <tok>` / `--token <tok>` | `BCM_AUTH_TOKEN` | **required** for `--http` (including on `127.0.0.1`; server refuses to start without one) |
| `--require-auth` | `BCM_REQUIRE_AUTH=1` | deprecated no-op (Bearer auth is always required in `--http` mode) |
| `--http-max-sessions <n>` | `BCM_HTTP_MAX_SESSIONS` | `32` (returns HTTP `429` when active + recovered sessions hit the cap) |
| `--http-session-ttl-ms <ms>` | `BCM_HTTP_SESSION_TTL_MS` | `1800000` (30 minutes; idle HTTP sessions are automatically expired and closed) |
| `--allowed-origins <csv>` | `BCM_ALLOWED_ORIGINS` | loopback origins only |
| `--relay <wss-url>` | `BCM_RELAY_URL` | none (outbound `wss://` relay; `ws://` loopback-only) |
| `--relay-token <tok>` | `BCM_RELAY_TOKEN` | none (falls back to `--token`) |
| `--e2ee` | `BCM_E2EE=1` | optional on `--relay`, where encryption is always on; local mode keeps the previous meaning. `BCM_E2EE=0` is refused in relay mode |
| `--e2ee-peer-pubkey <b64url>` | `BCM_E2EE_PEER_PUBKEY` | none (pins the client's 32-byte X25519 pubkey; required on `--relay`) |
| `--e2ee-require-v2` | `BCM_E2EE_REQUIRE_V2=1` (`true`/`yes`) | off (P): require `e2ee_v2` on `--relay` and reject legacy `e2ee_v1` from the first frame. Even when off, a session that authenticates `e2ee_v2` is pinned to `e2ee_v2` and refuses later `e2ee_v1` frames, including after re-key |
| `--relay-takeover` | `BCM_RELAY_TAKEOVER=1` | off (a companion waits while another companion holds the relay slot) |
| `--control-unopened-windows` | `BCM_CONTROL_UNOPENED_WINDOWS=1` | off (stop and stale recovery do not act on a Firefox on a companion profile this companion did not launch) |
| `--tack` | `BCM_TACK=1` (`BROWSER_COMPANION_TACK`) | off (`open_tab` opens a new window unless it names an owned window) |
| `--upload-dir <path>` | `BCM_UPLOAD_DIR` | OS default upload directory (see below). `upload_file` reads only from this one directory. |
| `-h`, `--help` | – | show every option |

## Secret hygiene (relay & HTTP tokens)

Command-line arguments are visible to other local users and processes via `ps` (and are often kept in shell history).
**Do not pass `--relay-token`, `--auth-token`, or `--token` on the command line in normal use.** Supply tokens through the
environment instead: `BCM_RELAY_TOKEN` for `--relay`, and `BCM_AUTH_TOKEN` for `--http` Bearer auth. Load them at launch
from your OS keyring so the secret never appears in arguments, scripts, or MCP client config files:

```bash
# Linux (Secret Service / GNOME Keyring via libsecret)
BCM_RELAY_TOKEN="$(secret-tool lookup service browser-companion-mcp account relay)" \
  browser-companion-mcp --relay wss://relay.example.com/connect --e2ee --e2ee-peer-pubkey <client-pubkey>

# macOS (Keychain)
BCM_AUTH_TOKEN="$(security find-generic-password -s browser-companion-mcp -a http -w)" \
  browser-companion-mcp --http --require-auth
```

```powershell
# Windows (Credential Manager): read a stored generic credential and pass it via the environment only
$cred = Get-StoredCredential -Target "browser-companion-mcp/relay"   # from the community "CredentialManager" PowerShell module
$env:BCM_RELAY_TOKEN = $cred.GetNetworkCredential().Password
browser-companion-mcp --relay wss://relay.example.com/connect --e2ee --e2ee-peer-pubkey <client-pubkey>
Remove-Item Env:BCM_RELAY_TOKEN
```

In MCP client config, put the token in the `env` block only if the config file is private to your user; otherwise have the
client launch a small wrapper script that reads the keyring and exports `BCM_RELAY_TOKEN` / `BCM_AUTH_TOKEN`.
If `--http` has to generate a token itself (`--require-auth` or a non-loopback bind with no token set), it prints the
generated token once to stderr, so treat that log output as sensitive.

## Browser resolution

When no browser is given explicitly, the companion picks one in this order:

1. **Explicit choice:** `--browser <path>` or `BROWSER_COMPANION_BIN`.
2. **OS system-default browser**, if it is an installed Chromium-family browser:
   - **Linux:** `xdg-settings get default-web-browser` (short timeout; skipped if unavailable). The `.desktop` id is mapped
     (e.g. `brave-browser.desktop`, `google-chrome.desktop`, `chromium.desktop`, `microsoft-edge.desktop`); unknown ids fall back to
     the desktop file's `Exec=` line, accepted only if it names a known Chromium-family binary.
   - **macOS:** the LaunchServices default handler for `https` (`com.brave.Browser`, `com.google.Chrome`, `org.chromium.Chromium`, `com.microsoft.edgemac`).
   - **Windows:** the `https` `UserChoice` `ProgId` (`BraveHTML`, `ChromeHTML`, `ChromiumHTM`, `MSEdgeHTM`).
   - A non-Chromium default (e.g. Firefox or Safari) is ignored.
3. **Fallback order:** Brave → Google Chrome → Chromium → Microsoft Edge.

The dedicated isolated profile is always used regardless of which browser is chosen, so the companion never opens the user's personal profile.

## Owned tab labeling & native Tab Groups

Companion-owned tabs are visually marked in two layers so you can always tell them apart from tabs you open yourself:

1. **Tab title prefixes (always on, via CDP or WebDriver BiDi):** Owned tabs prefix `document.title` with `[<label>] ` (or `[<label> · <tag>] ` when tagged),
   temporarily showing `[<label> · working] ` (or `[<label> · <tag> · working] `) while an action is running and restoring the idle prefix even on error.
   `extract_page` strips the companion prefix so page extraction sees the real page title.
2. **Native colored Chromium Tab Groups (minimal bundled MV3 extension):** By default, the companion loads `extension/`, a tiny unpacked MV3 extension
   requesting only `["tabs", "tabGroups"]` (zero `host_permissions`, zero content scripts, zero network access). Newly opened owned tabs are placed
   into a colored Tab Group named `<label>` (or `<label> · <tag>`), reusing an existing group of the same name in the window. If the extension is
   disabled (`--no-tab-groups` / `BROWSER_COMPANION_TAB_GROUPS=0`) or unavailable (e.g. headless mode or a browser that blocks `--load-extension`),
   the server degrades silently to Layer 1 title prefixes.

## Tools

The server exposes <!-- bcm:generated:tool-count -->46<!-- /bcm:generated --> MCP tools:

| Tool | Purpose |
| --- | --- |
| `browser_status` | Running state, loopback port, pid, binary, profile dir, owned/total tab counts |
| `list_browsers` | Installed supported browsers with protocol (`cdp` or `bidi`), allowlist status, running state, loopback debug port and owned tab counts |
| `launch_browser` | Launch or reuse the requested companion browser (optional `browser` key or binary path, `headless`, `restoreSession`); rejects unsupported browsers and never reuses a different browser. A binary path must be an installed browser allowed by `--allowed-browsers`, or the exact binary the operator configured with `--browser` or `BROWSER_COMPANION_BIN`; other executables are refused. To use a browser outside the detected or known install locations, the operator must start Browser Companion with `--browser <path>` or set `BROWSER_COMPANION_BIN`, and that browser's family must still be allowed. The companion launches the canonical path. On Linux it checks the started process before sending CDP or BiDi commands: a native binary must be the authorized file (Firefox may switch to its recorded `firefox-bin`); a wrapper script must run under its recorded interpreter with the authorized script path, or switch to an executable that the wrapper statically invokes and that was recorded at authorization. The wrapper check cannot distinguish another script run by the same interpreter if it replaced the authorized file itself after the pre-spawn check. On Linux, a native browser binary (including Firefox's firefox-bin, which is executed directly instead of through the firefox launcher) is started through the open file descriptor that was checked (/proc/self/fd/N), so swapping the name in between changes nothing. Known launcher scripts for Google Chrome, Brave and Chromium are skipped: Browser Companion starts the native browser binary next to the script (or the known distribution Chromium binary) through its checked file descriptor, and sets CHROME_WRAPPER and CHROME_VERSION_EXTRA. Other wrapper scripts start by name and only when they are system-owned. A mismatch kill stops the browser and the descendants it can still find in the process tree, including connected children that called setsid, as well as reparented descendants that still carry the per-launch environment token. When a systemd user manager is available, the browser is also placed in a transient user scope, and a mismatch kill stops that scope, which also covers descendants in that scope that cleared the token. Without a systemd user manager, or if creating the scope fails, a detached descendant that cleared the token can survive. Descendants that left before the scope was attached, or that moved to another cgroup, may also survive. On Linux, a launch is refused when the browser file, a wrapper's interpreter, the Firefox firefox-bin, or any parent directory up to / can be modified by the running user. Writable browsers are not supported in beta.1. The --allow-writable-browser flag and the BROWSER_COMPANION_ALLOW_WRITABLE_BROWSER environment variable are rejected with an error. Use a system-installed browser, or --browser with a system-owned binary.  This refusal is off on macOS until it has been tested there, and is not applied on Windows. A refused path tells the operator to use a system-installed browser or --browser with a system-owned binary. After a mismatch kill, a temporary profile (under the OS temp directory) is deleted; a persistent profile is marked tainted and later launches refuse it with a warning that it may have been exposed, until the operator checks it and removes the profile or its browser-companion-profile-tainted marker. A symlink is also refused when this user can replace it, that is when the folder containing the symlink can be modified by this user. The post-spawn identity check is repeated once when CDP or BiDi first answers, or when that wait times out. The post-spawn identity check is Linux-only (it reads /proc/<pid>/exe); on Windows and macOS it is a no-op and only the pre-spawn realpath and device/inode check applies. |
| `stop_browser` | Gracefully close companion browsers (only if verified to use the companion profile); no orphans. Optional `browser` stops one browser; optional `force: true` also terminates a verified stale companion-owned PID left over from a previous daemon (Snap Firefox via its systemd user scope when direct signals are denied). On an attached browser that holds personal tabs, only companion-owned tabs are closed |
| `open_tab` | Open a tab (`url`, optional `browser`, `tag`, `focus`, `newWindow`, `focusMode`) and record ownership; launches allowed secondary browsers on demand. Default `focusMode: "background"` places new windows at the bottom of the window stack (kept at bottom with GNOME helper v3+, or minimised fallback) and reports `window_placement` / `background_fallback` |
| `list_owned_tabs` | List owned tabs across all running browser instances (with `targetId`, `browser`, `tag`, URL, title; optional `browser` filter) |
| `set_window_stack` | Place an owned window at a specific desktop stack depth (`"top"` or `0` = front, `"bottom"` = last in stack and pinned to bottom, or a 0-based integer from top). Same ownership rules as `set_window_bounds`. Falls back to minimising for `"bottom"` when GNOME helper v3+ is unavailable |
| `focus_tab` | Bring an owned tab to the foreground. Returns `focused`, `visibilityState`, `hasFocus`, `windowRaised`, `raiseMethod`, and optionally `notified` / `caveat` so callers can tell whether the OS window actually came to the front |
| `navigate_tab` | Navigate an owned tab |
| `close_tab` | Close an owned tab (errors for unowned tabs) |
| `close_tabs_by_tag` | Close all owned tabs with a given tag |
| `close_all_owned_tabs` | Close all owned tabs; user tabs untouched |
| `wait_for_privacy_release` | Wait (metadata-only polling) until the user finishes a privacy-locked screen (login, password, MFA/OTP, CAPTCHA) and navigates away; optional `timeoutMs` (1000–600000, default 240000) and `pollMs` (100–5000, default 500) |
| `click` | Click by `selector` or viewport `x`,`y` (`button`, `clickCount`) |
| `drag` | Smooth press → move → release drag/swipe from `(fromX, fromY)` to `(toX, toY)` with the colored bot cursor |
| `hide_cursor` | Immediately hide the in-page colored bot cursor overlay |
| `set_tab_working` | Start/stop the animated flipping hourglass favicon & title indicator on an owned tab |
| `move_mouse` | Hover by `selector` or `x`,`y` |
| `scroll` | Mouse-wheel scroll (`deltaX`, `deltaY`) |
| `type_text` | Type text (`selector` to focus first, `clear`, `submit`) |
| `press_key` | Press a key with optional `modifiers` |
| `evaluate_page` | Evaluate a JS expression inside an owned tab and return its JSON result (refuses unowned tabs) |
| `extract_page` | Structured DOM extraction: url, title, text, headings, links, form fields, interactive elements (selectors + boxes) |
| `screenshot_tab` | PNG/WebP screenshot (viewport or `fullPage`), returned as MCP image content; optional `savePath` (confined to `<profile>/screenshots` or `BCM_SCREENSHOT_DIR`); optional `region` and `scale` for a close-up |

| `wait_for` | Wait for a `selector` state (`visible`, `enabled`, `hidden`, `gone`), `text`, `urlContains`, `urlChanged` or `settled`, with `timeoutMs`; reports met/unmet conditions |
| `set_handover` | Advisory on-page banner: `working`, `your_turn` (+ `message`) or `clear` |
| `wait_for_user` | Wait until the URL changes (or contains `urlContains`) after handing over |
| `fill_form` | Fill fields (`selector`/ref or `label`; `value`/`checked`) without submitting; per-field `set` / `rejected` / `not found` with read-back |
| `get_console_logs` | Console messages and page errors of an owned tab (`level`, `contains`, `limit`, `clear`) |
| `add_network_mock` | Answer matching `http(s)` requests on an owned tab with local test data (`url_pattern`, `method`, `action` `"fulfill"`/`"block"`, `status`, `headers`, `content_type`, `body`, `body_base64`, `delay_ms`, `error_reason`). Scoped to the owned tab, honours the privacy lock, and clears on tab close |
| `list_network_mocks` | List active network mock/block rules and hit counts for an owned tab |
| `clear_network_mocks` | Remove one network mock rule by `rule_id`, or clear all rules for an owned tab and disable interception |
| `get_network_logs` | Network requests of an owned tab: method, URL, status, duration (`urlContains`, `method`, status range, `failedOnly`, `limit`, `clear`) |
| `handle_dialog` | Report the open JavaScript dialog, or `accept` / `dismiss` it (optional `promptText`) |
| `upload_file` | Set files on a file input; only regular files inside the allowed upload directory (`--upload-dir` / `BCM_UPLOAD_DIR`, or the OS default) |
| `get_downloads` | Downloads of an owned tab in `<profile>/companion-downloads` with state and path |
| `set_viewport` | Phone-size viewport emulation (`preset` or `width`/`height`, `deviceScaleFactor`, `mobile`, `touch`, `orientation`, `reset`) |
| `set_emulation` | Per-tab emulation overrides: `location`, `timezone`, `language`, `color_scheme`, `reduced_motion`, `offline`, or `reset: true` (Firefox reports unsupported media settings cleanly) |
| `recording` | Optional local recording of an owned tab as PNG frames (`start`, `stop`, `status`) |
| `find_element` | Find elements in an owned tab by a plain description; ranked selectors, says when nothing matches, never returns field values |
| `record_script` | Record owned-tab actions as a plain, readable JSON run script (`start`, `stop`, `status`, `save`, `list`); password fields and privacy-locked inputs are never saved and are kept as `"person enters this"`. Confined to `<profile>/scripts` (or `BCM_SCRIPT_DIR`). |
| `replay_script` | Replay a saved JSON run script on an owned tab without the AI. Stops cleanly at the first step that no longer matches, hits a `"person enters this"` step, or hits a privacy-locked page, reporting the exact step. |

Element references: `extract_page` also returns `frames` and `shadowHosts`. Controls inside open shadow roots use `shadow=<host> >> <selector>`, same-site frames `frame=<iframe> >> <selector>`, and cross-site frames `xframe=<frameId> >> <selector>`. These refs work with `click`, `type_text`, `scroll`, `wait_for` and `fill_form`.

`click`, `type_text`, `press_key` and `navigate_tab` return a `pageStatus` object. `navigate_tab` and `close_tab` accept `force: true` to proceed past the unsaved-edits warning.

All tab tools accept `targetId`; it may be omitted when exactly one owned tab is open.

### Tool groups: load only the tools you need

Start the server with `--tools` to load only some tool groups, which leaves more of the AI's context free. The default is `standard`, which loads the standard groups `core`, `forms`, `debug` and `display`. `all` is the old name for `standard` and behaves exactly the same.

`--tools` saves context. It is not a privacy control: `core` can still click, type, extract page content and take screenshots.

The restricted groups `network_mock` and `user_browser` are not loaded by `standard`. Name them explicitly, for example `--tools standard,network_mock` or `--tools core,user_browser`. `end_user_browser_session` is always loaded, so a granted personal-browser session can always be ended.

```bash
browser-companion-mcp --tools core,forms
BCM_TOOLS=core,debug browser-companion-mcp
```

| Group | Tools | Tools loaded | Approx. tokens |
| --- | --- | --- | --- |
| `core` | `browser_status`, `list_browsers`, `launch_browser`, `stop_browser`, `open_tab`, `list_owned_tabs`, `focus_tab`, `navigate_tab`, `close_tab`, `close_tabs_by_tag`, `close_all_owned_tabs`, `wait_for_privacy_release`, `click`, `drag`, `move_mouse`, `scroll`, `type_text`, `press_key`, `extract_page`, `find_element`, `screenshot_tab`, `wait_for` | <!-- bcm:generated:tool-group-core-count -->22<!-- /bcm:generated --> | <!-- bcm:generated:tool-group-core-tokens -->5131<!-- /bcm:generated --> |
| `forms` | `fill_form`, `upload_file`, `get_downloads`, `handle_dialog` (plus `save_pdf` when that change is merged) | <!-- bcm:generated:tool-group-forms-count -->4<!-- /bcm:generated --> | <!-- bcm:generated:tool-group-forms-tokens -->801<!-- /bcm:generated --> |
| `debug` | `evaluate_page`, `get_console_logs`, `get_network_logs` (plus `performance_trace`, `audit_page`, `set_throttling`, `record_script` and `replay_script` when those changes are merged) | <!-- bcm:generated:tool-group-debug-count -->5<!-- /bcm:generated --> | <!-- bcm:generated:tool-group-debug-tokens -->1210<!-- /bcm:generated --> |
| `display` | `set_window_bounds`, `set_window_stack`, `hide_cursor`, `set_tab_working`, `set_handover`, `wait_for_user`, `set_viewport`, `set_emulation`, `recording` | <!-- bcm:generated:tool-group-display-count -->9<!-- /bcm:generated --> | <!-- bcm:generated:tool-group-display-tokens -->2083<!-- /bcm:generated --> |
| `network_mock` (restricted) | `add_network_mock`, `list_network_mocks`, `clear_network_mocks` | <!-- bcm:generated:tool-group-network-mock-count -->3<!-- /bcm:generated --> | <!-- bcm:generated:tool-group-network-mock-tokens -->850<!-- /bcm:generated --> |
| `user_browser` (restricted) | `request_user_browser_session`, `user_browser_tab_action`, `end_user_browser_session` | <!-- bcm:generated:tool-group-user-browser-count -->3<!-- /bcm:generated --> | <!-- bcm:generated:tool-group-user-browser-tokens -->630<!-- /bcm:generated --> |
| `standard` (default; old name `all`) | standard groups, plus `end_user_browser_session` | <!-- bcm:generated:tool-group-standard-count -->41<!-- /bcm:generated --> | <!-- bcm:generated:tool-group-standard-tokens -->9335<!-- /bcm:generated --> |
| every group | all registered tools, `--tools standard,network_mock,user_browser` | <!-- bcm:generated:tool-group-every-count -->46<!-- /bcm:generated --> | <!-- bcm:generated:tool-group-every-tokens -->10702<!-- /bcm:generated --> |

Token counts are approximate: `Math.ceil(JSON.stringify(tools).length / 4)` over the real `tools/list` definitions of each group, generated from the release manifest. Groups can be combined with commas, for example `--tools core,forms,debug`.

- `--tools` overrides `BCM_TOOLS`, which overrides `BROWSER_COMPANION_TOOLS`.
- An unknown group name or an empty list stops startup with an error that lists the valid groups: `core`, `forms`, `debug`, `display`, `network_mock`, `user_browser`, `standard` (or its old name `all`).
- The choice is fixed at startup. No MCP tool can turn a group back on.
- `tools/list` shows only the loaded tools. Calling a tool outside the loaded groups fails closed with `isError: true` and the message `tool '<name>' is disabled by --tools configuration`.
- `browser_status` reports the active groups and the loaded tool count under `tool_groups`.

## Companion launcher

`browser-companion-launch` starts the dedicated companion browser over loopback CDP or WebDriver BiDi (or reuses it if already running),
prints the endpoint and exits, leaving the browser running detached.

```bash
browser-companion-launch            # start or reuse, headed
browser-companion-launch --json     # machine-readable output
browser-companion-launch --status
browser-companion-launch --stop
```

A desktop assistant launcher can offer a `--with-external-browser` option:

```bash
#!/usr/bin/env bash
# example-assistant-launcher --with-external-browser
for arg in "$@"; do
  if [ "$arg" = "--with-external-browser" ]; then
    browser-companion-launch >/dev/null 2>&1 || true
  fi
done
exec my-assistant-app "$@"
```

The MCP server later attaches to that already-running companion instance (same profile dir), so the
assistant and the launcher share one dedicated window.


## Multi-browser mode (opt-in)

By default, `browser-companion-mcp` enforces strict single-browser isolation: only the primary startup browser is
allowed. To run cross-browser workflows (such as opening an app under test and a testing checklist in Chrome, Brave,
Edge, Chromium, or Firefox from a single daemon and single `e2ee_v1` relay connection), opt in with `--allowed-browsers` or
`BCM_ALLOWED_BROWSERS` (`BROWSER_COMPANION_ALLOWED_BROWSERS`):

```bash
# Allow specific browsers (primary is always included)
browser-companion-mcp --allowed-browsers brave,chrome,firefox

# Or allow all installed supported browsers
BCM_ALLOWED_BROWSERS=all browser-companion-mcp --relay wss://relay.example.com/connect --e2ee --e2ee-peer-pubkey <client-pubkey>
```

- **Discovery:** Call `list_browsers` to inspect installed browsers (`brave`, `chrome`, `chromium`, `edge`, `firefox`, plus `custom` when `--browser` points to a non-standard binary), their protocol (`cdp` or `bidi`), which ones are allowed, which ones are running, their loopback debug ports, and owned tab counts.
- **On-demand launch with isolated profiles:** Pass `browser: "chrome"` (or `"brave"`, `"chromium"`, `"edge"`, `"firefox"`, `"custom"`) to `open_tab` or `launch_browser`. Secondary browsers launch on demand with their own isolated companion profile directory (`<profileDir>/browsers/<name>`, verified against all personal-profile overlap guards) and their own ephemeral loopback `127.0.0.1` debug port (CDP, or WebDriver BiDi for Firefox). When a Firefox profile path would sit under a hidden directory (such as `~/.local/share`) or under `/tmp` or `/var/tmp`, Firefox uses `~/browser-companion-mcp/firefox-profile` instead, because Snap Firefox cannot open hidden directories and has a private `/tmp`. Concurrent `open_tab` calls for the same browser share a single in-flight launch lock.
- **Choosing a browser:** `launch_browser` reuses a running browser only if it is the same browser you requested, or if you omit `browser`. It rejects unsupported browsers, such as Safari, and lists the supported ones: `brave`, `chrome`, `chromium`, `edge`, `firefox` and `custom`. Paths to existing custom Chromium-family browsers are also accepted. To open a different allowed browser alongside the current one, use its browser name; a binary path for a different browser returns an error and leaves the running browser open.
- **Full parity across instances:** Tab ownership, `list_owned_tabs` (includes `browser` on every tab entry plus an optional `browser` filter), title-prefix labeling, padlock privacy stand-off (`wait_for_privacy_release`), and `stop_browser` clean shutdown all work identically across every running browser instance. Native colored Tab Groups are Chromium-family only; Firefox tabs are marked by the title prefix.


## Stale-browser connection errors & process recovery

If the companion daemon restarts while an older companion-launched browser is still running, a tool call that cannot reach CDP or WebDriver BiDi returns an MCP tool error (`isError: true`) whose text is a structured JSON payload. The payload includes `code` (`STALE_BIDI_SESSION`, `CDP_UNREACHABLE`, or `BROWSER_CONNECTION_FAILED`), `browser`, `port`, `ownedPid` (the verified companion-owned PID, or `null`), `processRecoveryEnabled`, `canStopOwnedBrowser`, `maxRetries: 1`, and `recoveryAction`.

Calling agents follow a 1-retry-then-stand-down protocol: when `canStopOwnedBrowser` is `true`, call `stop_browser({ browser, force: true })` once and retry the failed tool call at most once; if that retry fails, or if `canStopOwnedBrowser` is `false`, report the failure and stand down. Only browsers the companion launched with its own isolated profile are recorded (`owned-browsers.json`, mode `0600`), and the live process command line is re-checked against that profile before any PID is signaled. Disable forced stale-process recovery with `--no-process-recovery` or `BCM_PROCESS_RECOVERY=0`. See the [User Help](docs/HELP.md#stale-browser-connection-errors--process-recovery) and the [Integration Guide](docs/INTEGRATION.md#5-stale-browser-connection-failure--safe-recovery-contract).

## GNOME Wayland Priority Window Focus Helper (Linux)

On Ubuntu / GNOME Wayland (GNOME Shell 45–51), Wayland's `xdg-activation` security model blocks background native-Wayland browsers from raising their windows above another app without compositor cooperation. `browser-companion-mcp` ships with two complementary mechanisms:

1. **Option A — Scoped GNOME Shell Focus Helper (true cross-browser OS window raising):**
   Install the bundled minimal GNOME Shell extension (v6 — exports only `Ping()`, `ActivateWindow(pid, browserToken)`, `KeepBehind(pid, milliseconds)`, and `SetWindowStack(pid, titleHint, depth)` on the session bus — **no `Shell.Eval`**):
   ```bash
   npx browser-companion-mcp@beta install-gnome-helper
   ```
   - **One-time desktop log out & log back in required:** GNOME Shell on Wayland only scans newly installed local extensions when a Wayland session starts.
   - **No reboot or computer restart is required.**
   - Remove anytime with:
     ```bash
     npx browser-companion-mcp@beta uninstall-gnome-helper
     ```
   - **Foreground opens:** on GNOME Wayland, `open_tab` with `focusMode: "foreground"` (or `focus: true`) calls `ActivateWindow` after the tab loads, for a new window and for a new tab in an existing window, and reports `window_raised`. Background opens never activate a window. If the browser PID is unknown, the companion sends PID 0 with only the exact lowercase browser token (never a page title), and helper v6 matches that browser by exact WM_CLASS, refusing if matching windows belong to more than one process. A known PID that matches no window is never retried with PID 0. The helper never returns window titles. After installing helper v6, log out and back in so GNOME Shell loads it.
2. **Option B — Native Desktop Notifications (immediate fallback, zero logoff):**
   If the GNOME helper is not installed or not yet loaded, `focus_tab` automatically sends an urgent `org.freedesktop.Notifications` desktop notification ("Priority task ready in Brave/Chrome/Firefox") immediately with zero logoff. Privacy-locked tabs never leak their titles into D-Bus or notification bodies.

## Profile slots: automatic fallback when a profile is in use

If the dedicated companion profile a browser would open is **already held by a running browser or another live companion**, the companion now starts in the next free numbered profile slot beside it instead of failing: `<profile>-001`, `<profile>-002`, and so on, up to `--max-profile-slots` (default **5**). This works the same for Brave, Chrome, Chromium, Edge and Firefox.

- **Idle folders are reused.** A profile folder left behind by a closed session is not "in use", so the companion keeps using it and your saved companion profile is not abandoned just because the folder exists.
- **What counts as held:** another live companion server lock, another live companion's slot claim, a Chromium `SingletonLock` or Firefox `lock` whose PID is alive, a live process whose command line names exactly that profile, or a live companion browser marker. Locks left by processes that have exited are stale and ignored.
- **No racing:** the companion writes its own small claim file (`browser-companion-slot-claim.json`) in the slot before the browser creates its own lock, so two companions starting at the same moment do not pick the same slot.
- **Firefox (including Snap Firefox):** the shared `~/browser-companion-mcp/firefox-profile` falls back to `~/browser-companion-mcp/firefox-profile-001`, `-002`, and so on. A relay companion and a local companion can therefore each run Firefox side by side. This replaces the earlier random `firefox-sessions` folder.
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

## Opt-in user-browser session mode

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

## Security model

- **Profile isolation.** The browser always runs with a dedicated profile (`--user-data-dir`, or `-profile` for Firefox). Paths that are, contain,
  or live inside well-known personal browser profiles (Linux `~/.config/google-chrome`, `~/.config/chromium`,
  `~/.config/BraveSoftware`, `~/.config/microsoft-edge`; macOS and Windows equivalents), the home directory
  and filesystem roots are refused.
- **Private pipe / loopback only.** Chromium-family browsers default to `--remote-debugging-pipe` (inherited stdio fds 3/4 — no TCP port at all). Firefox WebDriver BiDi and opt-in `--cdp-port` listen on `127.0.0.1` only. The server refuses to start if
  `BROWSER_COMPANION_HOST` names a non-loopback host and refuses CDP WebSocket URLs that are not loopback.
- **Windows local debugging port (known gap).** On Windows the Unix-socket holder is not available, so Chromium-family browsers use port mode on `127.0.0.1`. Other programs running as the same user can reach that local debugging port. This remains a known gap on Windows.
- **Attach only to our own instance.** Whoever launches the companion writes a marker
  (`browser-companion-instance.json`: pid, port, profile) in the profile dir. Before attaching, the server
  checks the marker, that the pid is alive, and (on Linux/macOS) that the process command line uses the
  companion profile. A personal browser with debugging enabled on the same port is never attached to.
- **Tab ownership.** Only tabs created by `open_tab` are controllable. Every read, navigation, input,
  screenshot, focus and close call checks ownership first; unowned tabs produce an error. Ownership lives in
  `browser-companion-owned-tabs.json` inside the dedicated profile dir. A corrupt state file fails closed.
- **URL policy.** Only `http://` and `https://` are allowed; `file:`, `chrome:`, `javascript:`, `data:` etc.
  require explicit `--allow-unsafe-urls`. URLs with embedded credentials are always rejected.
- **Input confinement.** Input uses CDP `Input.dispatchMouseEvent` / `Input.dispatchKeyEvent` (Chromium-family)
  or BiDi `input.performActions` (Firefox) on the owned tab, so it stays within that tab's viewport.
- **Sensitive-page privacy stand-off (hard server-side lockout).** Whenever an owned tab is on a sensitive
  screen — Cloudflare Access (`*.cloudflareaccess.com`, `/cdn-cgi/access`), Turnstile/CAPTCHA challenges,
  OAuth/SSO/login/MFA URLs, or pages containing `input[type="password"]`, `autocomplete="one-time-code"`, or
  MFA/passcode fields (checked via strictly boolean-only DOM signals that never read `.value`, `innerText`,
  `innerHTML`, or screenshots) — the MCP server locks the tab (`privacyLocked: true`). While locked, all
  content-reading and input tools (`extract_page`, `screenshot_tab`, `evaluate_page`, `click`, `drag`,
  `move_mouse`, `scroll`, `type_text`, `press_key`) are hard-refused at the server layer. The active viewport
  border fades out and the bot cursor hides. The locked or verification page is left as the site rendered it:
  BCM does not add a padlock title prefix or favicon, and any earlier BCM title/favicon label is removed. Use `wait_for_privacy_release` (metadata-only polling) to
  resume automatically once the user navigates away.
- **Active-action fading viewport border.** Whenever the assistant is actively interacting with an owned tab
  (mouse move, click, drag, typing, key press, or `set_tab_working`), a non-blocking (`pointer-events: none`)
  accent border fades in around that tab's viewport and fades out smoothly when idle or on privacy stand-off.
  Owned tabs track their active border independently.
- **Clean shutdown & opt-in session restore.** `browser-companion-launch --stop` closes the browser gracefully
  via CDP `Browser.close` (or BiDi `browser.close` for Firefox) so the browser exits cleanly. By default, fresh launches clear stale
  session-restore files and clean up the initial empty `about:blank` starter window when `open_tab` runs.
  Pass `--restore-session` (or `BROWSER_COMPANION_RESTORE_SESSION=1`) to explicitly restore the previous session.
- **Not a sandbox for untrusted sites.** Pages run with the browser's normal privileges inside the isolated
  profile. Treat the companion profile as a separate browsing identity; sign in only to accounts you intend
  the assistant to use.

## Privacy and security in local mode and relay mode

The same local protections apply in every transport, because they run inside the companion process on your machine before any data is returned.

**Always (every mode)**
- **Dedicated companion profiles only.** The companion launches its own isolated profile (`--user-data-dir`, or `-profile` for Firefox). It never attaches to, reads, or drives your personal browser, cookies, history, saved logins or personal profile; personal profile paths are refused. In earlier releases, when that dedicated profile is held by another running browser or companion, it moves to a numbered slot (`-001` ...), which is also a dedicated companion profile.
- **Attach only to its own browser.** A marker in the companion profile, the live PID and the process command line are checked before attaching, so a personal browser with debugging enabled is never attached to.
- **Strict tab ownership.** Only tabs the companion opened through `open_tab` can be read, driven or closed. Window tools such as `set_window_stack` act only on exclusively companion-owned windows.
- **Privacy stand-off.** On password, MFA/OTP, CAPTCHA/Turnstile, Cloudflare Access and sign-in screens the tab is locked and content reads, screenshots and input are refused until you finish.
- **Password boxes that disguise themselves.** The companion locks a page when it sees a password box, including when you press "show password". If a page turns its own password box into ordinary text the moment it is made, the companion can miss it. A screenshot, a script the assistant runs on the page, or the page's own console messages could then show the assistant what is in it. Reading the page normally still hides it. If the page itself copies what you type into visible text, reading the page will show that copy. We are working on this. Until then, don't let an assistant use a page you don't trust with your passwords.
  In Firefox, the companion doesn't yet watch the page in the background, so a screenshot or a script the assistant runs may show the password just after it's shown as text, before the page locks. Reading the page still hides the value.
- **Known issue with large pages.** Pages with more than about 50,000 DOM nodes are locked, including large ordinary pages.
- **Loopback-only browser control.** CDP and WebDriver BiDi listen on `127.0.0.1` only.
- **Uploads are scoped.** `upload_file` only reads regular files inside one allowed upload directory, set with `--upload-dir` or `BCM_UPLOAD_DIR`. When neither is set, the default is `$XDG_DATA_HOME/browser-companion-mcp/uploads` on Linux (`~/.local/share/browser-companion-mcp/uploads` when `XDG_DATA_HOME` is unset), `~/Library/Application Support/browser-companion-mcp/uploads` on macOS, and `%LOCALAPPDATA%\browser-companion-mcp\uploads` on Windows. The default directory is created with mode `0700` if it is missing. Paths are canonicalised with `realpath`; traversal, symlinks that escape the directory, and non-regular files are refused. Every rejection, the startup log, and the `upload_file` tool description name the active upload directory.
- **Browser allowlist.** By default only the primary browser is allowed; `--allowed-browsers` / `BCM_ALLOWED_BROWSERS` opts in more.
- **No secrets in logs.** Tokens are read from environment variables, never logged.

**Local mode (`stdio` and `--http`)**
- `stdio` is only reachable by the local MCP client that started the companion.
- `--http` binds to `127.0.0.1` by default and **always requires** `Authorization: Bearer <token>` (`BCM_AUTH_TOKEN`), caps concurrent sessions (`--http-max-sessions`), and expires idle sessions (`--http-session-ttl-ms`).
- Each profile folder persists a unique `companionId` (UUID v4) and verifies OS process start time on markers and owned-browser records, so one companion never stops or hijacks another companion's browser.
- `screenshot_tab` `savePath` is confined to `<profile>/screenshots` (or `BCM_SCREENSHOT_DIR`) and `record_script` / `replay_script` JSON files are confined to `<profile>/scripts` (or `BCM_SCRIPT_DIR`, mode `0600`) with `realpath` and symlink checks. Browser requests from other `Origin` values get `403`.
- `--instance <name>` gives each bot its own profile folder and port, and numbered profile slots keep companions apart when a profile is held.

**Relay mode (`--relay`)**
- The companion connects outbound over `wss://`; cleartext `ws://` is refused off loopback.
- Relay mode always encrypts MCP payloads and requires `--e2ee-peer-pubkey <client-pubkey>` (`BCM_E2EE_PEER_PUBKEY`). The pinned client public key stops a relay from answering the key exchange itself. A missing pin is refused. The only supported way to use relay mode is a pinned client bridge that pins the companion's public key from a local pairing code, fingerprint or QR, or from explicit trust on first use with a confirm. Use `browser-companion-mcp bridge --relay <wss-url> --pin <fingerprint-or-pubkey>` (which verifies the companion's `e2ee_kx_v2` Ed25519 identity signature and saves the pin in an owner-only `0600` file per instance). Clients that do not pin the companion key are unsupported and unsafe: a relay could substitute the companion key and decrypt the client's requests. With both pins verified out of band, MCP payloads stay end-to-end encrypted; outer transport metadata (connection timing, frame sizes, correlation IDs) remains visible to the relay. Never use the relay status field `companionPubKey` as the pin.
- Relay tokens come from `BCM_RELAY_TOKEN`, not the command line.

## Documentation

- [Integration Guide](docs/INTEGRATION.md) — single-approval setup, MCP client configs (Cursor, Claude Desktop, Grok Bot, stdio), and graceful task focus / privacy handoff patterns.
- [User Help & FAQ](docs/HELP.md) — visual indicators (border, hourglass, padlock, Tab Groups), privacy stand-off explained, port `9222` troubleshooting, and profile reset.
- [Brand & Logo](docs/BRAND.md) — locked Guided Cursor logo specification ([human-readable guide](docs/brand.html)).
- [Documentation home](docs/index.html) — human-readable docs with the locked logo lockup.

## Development

```bash
npm run typecheck
npm run build
npm test          # builds, then runs unit + live headless-browser integration tests (node:test)
```

The tests cover unit checks, Firefox WebDriver BiDi parity (against a local mock BiDi server), E2EE, and the
`stdio` / `--http` / `--relay` transports. `scripts/ci-cross-platform-test.mjs` additionally drives every
installed supported browser live through the MCP stdio interface.

## License

MIT — see [LICENSE](LICENSE).

## Calling-agent brand labels

The bot cursor badge shows the brand of the AI harness driving the companion. When `--label` / `BROWSER_COMPANION_LABEL` is **not** set explicitly, owned tab title prefixes (e.g. `[Claude]`) and Chromium Tab Group names use the same brand; an explicit `--label` always keeps the tab titles and groups unchanged.

Resolution order (first non-empty wins):

1. Optional `agentName` parameter on `open_tab` (kept for that tab) or `launch_browser` (session default).
2. `X-Agent-Name` request header in `--http` mode (or `agentName` / `headers["x-agent-name"]` metadata on a relay `mcp_request` frame, if the relay forwards it).
3. MCP `initialize` `clientInfo.name` (e.g. `claude-code` -> `Claude`, `cursor-vscode` -> `Cursor`, `grok-bot` -> `Grok`).
4. `--agent-name <name>` or `BCM_AGENT_NAME`.
5. `Agent`.

Known brands: Grok, Codex, Cursor, Claude, Windsurf, Copilot, ChatGPT, Gemini, Cline, Roo, OpenCode, Aider, Continue, Zed, Goose, Kiro. Other names are stripped of HTML/control characters, trimmed, and truncated to 16 characters.

### Agent icon on the cursor badge and hand-over banner

The bot cursor badge and the hand-over banner (agent working / your turn) show a small round icon for the agent that is driving the tab, so you can tell agents apart when several are working.

- By default the icon is a **monogram**: the agent's initials in a circle, in a colour derived from its name. `Grok` shows `G`, `My Bot` shows `MB`.
- Provider logos are **not** bundled yet. Which marks may be used depends on each provider's brand guidelines, and that decision is still open.
- For an in-house agent you can supply your own icon: `--agent-icon /path/to/icon.png` (or `BCM_AGENT_ICON`). It must be a local PNG file, at most 256 KiB and at most 512 x 512 pixels. Optionally, `--agent-icon-sha256 <hex>` (or `BCM_AGENT_ICON_SHA256`) requires the file to match that SHA-256.
- The custom icon is used only for the agent named by `--agent-name` / `BCM_AGENT_NAME`, or for the fallback label (`Agent`, or your `--label`) when no agent name is configured. Other agents keep their own monograms.
- If the file is missing, not a PNG, too large, damaged, a URL, or does not match the hash, the companion ignores it, writes one line to stderr, and uses the monogram.
- The icon is painted on a canvas inside a closed shadow root of the companion's own overlay. It is never loaded from a URL or placed in the page as an image, so the page makes no request for it. Nothing is fetched over the network.
- Tab titles and Tab Group names are unchanged. The optional agent icon on the tab favicon is not included yet, because a favicon link sits in the page and the page could read it.
- `browser_status` reports `agent_icon` (`default`, `custom_icon`: `none`, `loaded` or `rejected`, and the SHA-256 of a loaded icon). It never reports the file path.


Firefox's BiDi WebSocket port still listens on 127.0.0.1, but it is useless to other local programs because the holder immediately claims and keeps Firefox's single allowed BiDi session, blocks session.end and session.new from clients, and terminates Firefox if that session ever ends.

## Documentation & RippleWeave Family Architecture

Browser Companion MCP is part of the **rippleweave.com** family (`by rippleweave.com`), with **a.genticly.com** as the technical relay and apps hub.

- **Getting Started (HTML):** [`docs/index.html`](docs/index.html)
- **LLM TL;DR (Markdown):** [`docs/LLM_TLDR.md`](docs/LLM_TLDR.md) — concise summary of live runtime vs locked Option B + `rippleweave_app_base` target architecture
- **API Reference (Separate):** [`docs/API.md`](docs/API.md) · [`docs/api.html`](docs/api.html) — <!-- bcm:generated:tool-count -->46<!-- /bcm:generated --> live MCP tools, Option B module descriptor, per-module DPoP (`app_id` + audience `aud`), mandatory `X-Org-Id`, `X-RW-Client` / `min_client_version`, strict JSON schemas, and RFC 9457 errors
- **Security & Key Exchange:** [`docs/SECURITY.md`](docs/SECURITY.md) · [`docs/security.html`](docs/security.html) — live `e2ee_v1` relay vs target RFC 9180 HPKE Base (P-256) + pinned canonical AAD, opaque 128-bit `wake_id`, hash-chained transparency log, and Security Net v1.1 24-point pre-review gates
- **Integration & Recovery:** [`docs/INTEGRATION.md`](docs/INTEGRATION.md)
- **User Help & GNOME Helper:** [`docs/HELP.md`](docs/HELP.md)
- **Brand & Locked Final v20 Logo:** [`docs/BRAND.md`](docs/BRAND.md) · [`docs/brand.html`](docs/brand.html)
