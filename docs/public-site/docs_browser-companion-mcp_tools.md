# Tools & feature reference

Site path: `/docs/browser-companion-mcp/tools`

A "tool" is one action an AI assistant can ask `browser-companion-mcp` to perform, such as opening a tab, clicking a button or reading a page. This page lists all 23 MCP tools exposed by `browser-companion-mcp` **v0.2.0** (the released npm `latest`), grouped by what they do, then explains the privacy stand-off, tab ownership, API keys and relay quotas. Tools added after v0.2.0 are listed separately as unreleased. You never call these tools by hand; your assistant does, but knowing what each one does helps you understand and trust what it is doing.

On this page: 23 MCP tools · Privacy stand-off · Tab ownership & Tab Groups · Multi-browser · API keys & secrets · Rate limits & errors · Not released yet

## All 23 MCP tools

Every tab tool accepts `targetId`; it may be omitted when exactly one owned tab is open.

### Lifecycle

| Tool | Key parameters | Description |
| --- | --- | --- |
| `browser_status` | – | Running state, loopback CDP port, binary, isolated profile directory, owned/total tab counts (read-only). |
| `list_browsers` | – | Installed Chromium-family browsers (Brave, Chrome, Chromium, Edge, plus a custom `--browser`), which are allowed by `--allowed-browsers`, which are running, their loopback CDP port, and owned tab counts. Added in v0.2.0. |
| `launch_browser` | `headless`, `browser`, `restoreSession` | Launch or reuse the dedicated companion browser with an isolated profile and CDP bound to 127.0.0.1. |
| `stop_browser` | – | Gracefully close the companion browser, only if verified to use the companion profile; no orphan processes. |

### Tabs

| Tool | Key parameters | Description |
| --- | --- | --- |
| `open_tab` | `url`, `tag`, `focus`, `newWindow`, `focusMode` (`foreground`/`background`), `browser` | Open a new tab (default `about:blank`) and record it as owned. Only http(s) URLs by default; `tag` groups tabs for `close_tabs_by_tag`. `browser` picks an allowed secondary browser, which starts on demand. |
| `list_owned_tabs` | `browser` (filter) | List owned tabs with `targetId`, browser, tag, URL and title. User-opened tabs are never listed. |
| `focus_tab` | `targetId` | Bring an owned tab to the foreground; refuses unowned tabs. |
| `navigate_tab` | `targetId`, `url` | Navigate an owned tab to an http(s) URL. |
| `close_tab` | `targetId` (required) | Close an owned tab; errors for any tab not opened via `open_tab`. |
| `close_tabs_by_tag` | `tag` | Close every owned tab opened with the given tag. |
| `close_all_owned_tabs` | – | Close every owned tab; never touches tabs the user opened. |

### Privacy

| Tool | Key parameters | Description |
| --- | --- | --- |
| `wait_for_privacy_release` | `targetId`, `timeoutMs` (1000–600000, default 240000), `pollMs` (100–5000, default 500) | Wait until the user finishes sign-in / Turnstile / MFA and navigates away from a privacy-locked tab. Polls only URL metadata and boolean sensitive-screen checks. |

### Input (tab-scoped CDP events; never moves the OS pointer)

| Tool | Key parameters | Description |
| --- | --- | --- |
| `click` | `targetId`, `selector` or `x`,`y`, `button` (left/right/middle), `clickCount` (1–3) | Click by CSS selector or viewport coordinates inside the owned tab. |
| `drag` | `targetId`, `fromX`, `fromY`, `toX`, `toY`, `steps` (2–60, default 16), `durationMs` (0–5000, default 400), `mode` (`mouse`/`touch`) | Smooth press → move → release drag or swipe with the visible colored bot cursor. |
| `hide_cursor` | `targetId` | Immediately hide the in-page bot cursor overlay. |
| `set_tab_working` | `targetId`, `active` | Start or stop the animated flipping hourglass favicon and title indicator (avoids flicker across action loops). |
| `move_mouse` | `targetId`, `selector` or `x`,`y` | Hover inside the owned tab. |
| `scroll` | `targetId`, `selector` or `x`,`y`, `deltaX`, `deltaY` | Mouse-wheel scroll; positive `deltaY` scrolls down (default 600 px down at viewport centre). |
| `type_text` | `targetId`, `text` (max 10,000 chars), `selector`, `clear`, `submit` | Type into the focused element, optionally clicking a selector first, clearing it, and pressing Enter. |
| `press_key` | `targetId`, `key`, `modifiers` (`ctrl`, `alt`, `shift`, `meta`) | Press a key such as Enter, Tab, Escape, ArrowDown or a single character. |

### Extraction

| Tool | Key parameters | Description |
| --- | --- | --- |
| `evaluate_page` | `targetId`, `expression` (max 50,000 chars) | Evaluate a JavaScript expression (may return a Promise) in an owned tab and return its JSON result. |
| `extract_page` | `targetId`, `maxTextChars` (default 6000), `maxElements` (default 100) | DOM-first structured extraction: URL, title, visible text, headings, links, form fields and interactive elements with selectors and bounding boxes. |
| `screenshot_tab` | `targetId`, `format` (png/webp), `fullPage`, `savePath`, `quality` (WebP) | Vision fallback: PNG/WebP screenshot returned as MCP image content, optionally saved to a file. |

## Local padlock privacy stand-off

**In plain English:** imagine the assistant is helping you with a task and the website asks you to sign in. Privacy stand-off is the companion politely stepping out of the room: it notices the login, verification or bot-check page, puts a padlock on that tab, and refuses to read or type anything there until you have finished and moved on. It all happens locally on your machine, and it only looks at clues such as the page address and whether a password box exists, never at what you type.

Implemented in `src/privacy.ts` and enforced by the local companion in all three transport modes, before any response leaves your machine. An owned tab is locked (`privacyLocked: true`) when any of these match:

| Reason | Trigger |
| --- | --- |
| `password-field` | The page contains an enabled `input[type="password"]`. |
| `mfa-otp` | An input with `autocomplete="one-time-code"`, or whose name, id or autocomplete matches otp, totp, mfa, 2fa, passcode, verification code, security code or auth code. |
| `turnstile` | Cloudflare Turnstile: host `challenges.cloudflare.com`, path `/cdn-cgi/challenge-platform`, or Turnstile widgets/iframes in the DOM. |
| `captcha` | hCaptcha or reCAPTCHA hosts (`hcaptcha.com`, `recaptcha.net`, `google.com/recaptcha`) or their widgets/iframes in the DOM. |
| `cloudflare-access` | Host `cloudflareaccess.com` / `*.cloudflareaccess.com`, or path `/cdn-cgi/access`. |
| `auth-url` | Known identity providers (`accounts.google.com`, `login.microsoftonline.com`, `login.live.com`, `appleid.apple.com`, `id.atlassian.com`, `*.auth0.com`, `*.okta.com`, `*.onelogin.com`), or a path segment such as login, signin, sso, oauth, authorize, auth, mfa, 2fa, otp, passcode, verify, verification, password, reset-password, forgot-password or challenge. |

Detection uses URL metadata and strictly boolean DOM presence checks; it never reads input values, page text, HTML or screenshots. There is no separate banking-site rule: a banking page is locked when it matches one of the triggers above (for example a password or OTP field, or a login path).

### While locked

- Content-reading and input tools are hard-refused at the server layer: `extract_page`, `screenshot_tab`, `evaluate_page`, `click`, `drag`, `move_mouse`, `scroll`, `type_text`, `press_key`, and `set_tab_working` with `active: true`. The error starts `Privacy stand-off active on tab <targetId> (reason: <reason>)`.
- The active viewport border fades out, the bot cursor hides, and the hourglass is replaced by a padlock (🔒 title prefix and SVG padlock favicon).
- The assistant should not retry blocked tools; it calls `wait_for_privacy_release`, which resolves once the user navigates away from the sensitive page.

## Tab ownership & Tab Groups

**In plain English:** the assistant gets its own browser and its own set of tabs, a bit like a guest room. It can rearrange its own room freely, but it cannot wander into yours: tabs you opened yourself are off limits.

- **Isolated profile.** The browser always runs with its own `--user-data-dir`; personal browser profile paths, the home directory and filesystem roots are refused.
- **Strict ownership.** Only tabs created by `open_tab` are controllable. Every read, navigation, input, screenshot, focus and close checks ownership first. Ownership is stored in `browser-companion-owned-tabs.json` in the profile dir and survives server restarts; a corrupt state file fails closed.
- **Reconnect only to our own instance.** A marker file (`browser-companion-instance.json`) records pid, port and profile; the server verifies it before reconnecting, so a personal browser with debugging enabled is never used.
- **Title prefixes (always on).** Owned tabs show `[<label>]` or `[<label> · <tag>]`, and `[<label> · working]` while an action runs.
- **Native Tab Groups.** The bundled MV3 helper places newly opened owned tabs into a colored Tab Group named `<label>` (or `<label> · <tag>`), reusing an existing group of the same name. If disabled or unavailable (for example headless), it falls back silently to title prefixes.
- **URL policy.** Only `http://` and `https://` unless `--allow-unsafe-urls`; URLs with embedded credentials are always rejected.
- **Where new tabs go in v0.2.0.** `open_tab` adds a tab to the companion browser's existing window unless `newWindow: true` is passed. The unreleased bot-owned window default and `--tack` are described under [Not released yet](#unreleased).

## Multi-browser (v0.2.0, opt-in)

By default only the primary startup browser is allowed. Start the server with `--allowed-browsers brave,chrome,edge` or `--allowed-browsers all` (or `BCM_ALLOWED_BROWSERS`) to let the assistant use more Chromium-family browsers from the same server, for example for cross-browser checks.

1. Call `list_browsers` to see which browsers are installed, allowed and running.
2. Pass `browser` (for example `"chrome"`, `"brave"`, `"edge"`, `"chromium"` or `"custom"`) to `open_tab`.
3. Each secondary browser starts on demand with its own isolated profile (`<profileDir>/browsers/<name>`) and its own loopback port.
4. Tab-scoped tools route to the browser that owns the `targetId`. `stop_browser` closes every companion browser it started.

## API keys, auth & secret hygiene

- **Issue once.** `/register` verifies Cloudflare Turnstile, stores the developer record, and shows the new key (`gen_live_...` on production) exactly once with a copy button. Only its SHA-256 hash is stored, scoped to `ksdm/browser-companion-mcp`.
- **Revoke instantly.** Paste the key into the revoke form at `/register#revoke` (POST `/revoke`, Turnstile-protected). Revoked keys are rejected by the gateway, and live companion WebSockets are closed with code `4001`.
- **Prefer environment variables.** Pass relay keys via `BCM_RELAY_TOKEN` and HTTP tokens via `BCM_AUTH_TOKEN`. `--relay-token` / `--auth-token` put secrets in the process argument list, where other local users and tools can read them (for example via `ps`).

### Load the key from your OS keyring at start

| OS | Store | Load into `BCM_RELAY_TOKEN` |
| --- | --- | --- |
| Linux (GNOME Keyring) | `secret-tool store --label="a.genticly relay" service a.genticly account relay` | `export BCM_RELAY_TOKEN="$(secret-tool lookup service a.genticly account relay)"` |
| macOS Keychain | `security add-generic-password -s a.genticly-relay -a relay -w` | `export BCM_RELAY_TOKEN="$(security find-generic-password -s a.genticly-relay -a relay -w)"` |
| Windows | Store the key in Windows Credential Manager (Credential Manager → Generic credential) | Read it into `$env:BCM_RELAY_TOKEN` with a credential helper before starting the companion |

```bash
export BCM_RELAY_TOKEN="$(secret-tool lookup service a.genticly account relay)"
npx -y browser-companion-mcp --relay wss://a.genticly.com/api/v1/ksdm/browser-companion-mcp --e2ee --e2ee-peer-pubkey <agent-x25519-pubkey-base64url>
```

## Rate limits & quotas (Free Beta defaults)

| Limit | Default | When exceeded |
| --- | --- | --- |
| MCP requests per day (UTC) | 1,000 per key | HTTP `429 RATE_LIMIT_DAILY` |
| MCP requests per minute (sliding 60 s) | 30 per key | HTTP `429 RATE_LIMIT_RPM` with `Retry-After` |
| Concurrent companion sessions | 1 per key | A newer companion connection replaces the old one, which is closed with `4003` |
| Max frame size | 2 MB | HTTP `413 FRAME_TOO_LARGE`; WebSocket close `1009` |
| Idle timeout | 15 minutes | Companion WebSocket closed with `1000` (Idle timeout) |
| Request timeout | 60 seconds | HTTP `504 COMPANION_TIMEOUT` |
| Key exchange timeout | 10 seconds | HTTP `504 KEY_EXCHANGE_TIMEOUT` |

## Gateway HTTP responses

| Status | Code | Meaning |
| --- | --- | --- |
| 400 | `INVALID_PATH`, `INVALID_SLUG`, `RESERVED_SLUG`, `INVALID_JSON`, `UNSUPPORTED_FRAME`, `UNSUPPORTED_SUBPROTOCOL` | Malformed path, body, frame, or wrong WebSocket subprotocol |
| 401 | `MISSING_API_KEY`, `INVALID_API_KEY` | No Bearer key, or unknown key |
| 403 | `KEY_REVOKED`, `APP_SCOPE_MISMATCH`, `APP_UNAVAILABLE`, `IP_BLOCKED` | Revoked key, key scoped to another owner/application, unavailable app, or blocked IP |
| 404 | `NOT_FOUND`, `UNSUPPORTED_API_VERSION` | Unknown route or API version |
| 405 | `METHOD_NOT_ALLOWED` | Use WebSocket upgrade (companion) or POST (agent client) |
| 409 | `DUPLICATE_CORRELATION_ID` | A request with this id is already in flight |
| 413 | `FRAME_TOO_LARGE` | Body over 2 MB |
| 429 | `RATE_LIMIT_RPM`, `RATE_LIMIT_DAILY` | Rate limit or daily quota exceeded |
| 502 | `INVALID_COMPANION_RESPONSE` | Companion response did not match request mode (E2EE vs plaintext) |
| 503 | `COMPANION_OFFLINE`, `GATEWAY_PAUSED` | No companion connected for this key, or gateway paused |
| 504 | `COMPANION_TIMEOUT`, `KEY_EXCHANGE_TIMEOUT` | Companion did not respond in time |

## Not released yet

### On `staging` (v0.3.0, unreleased)

**Firefox over WebDriver BiDi.** Firefox is driven over native WebDriver BiDi, with no `geckodriver`. Allow it with `--allowed-browsers firefox` (or `all`) and pass `browser: "firefox"`, or select it as the primary browser with `--browser` pointing at Firefox. A Firefox OS default is not picked automatically. Firefox has no Chromium Tab Groups, so its owned tabs are marked by the title prefix. When the Firefox profile would sit under a hidden directory (such as `~/.local/share`) or under `/tmp`, Firefox uses `~/browser-companion-mcp/firefox-profile` instead, because Snap Firefox cannot open hidden directories and has a private `/tmp`.

**GNOME Wayland focus helper (Linux).** On GNOME Wayland (GNOME Shell 45–51), a background window cannot raise itself. `browser-companion-mcp install-gnome-helper` installs the bundled GNOME Shell extension, which exports only `Ping()` and `ActivateWindow(pid, titleHint)` on the session bus (no `Shell.Eval`). Log out and back in once after installing. `uninstall-gnome-helper` removes it. Without the helper, `focus_tab` sends an urgent desktop notification instead. Privacy-locked tabs never put their titles in notifications.

**Calling-agent brand labels.** The bot cursor badge shows the brand of the AI app driving the companion. When `--label` / `BROWSER_COMPANION_LABEL` is not set explicitly, owned tab title prefixes (for example `[Claude]`) and Chromium Tab Group names use the same brand; an explicit `--label` keeps tab titles and groups unchanged. Resolution order, first non-empty wins:
1. `agentName` on `open_tab` (kept for that tab) or `launch_browser` (session default).
2. `X-Agent-Name` request header in `--http` mode (or `agentName` / `headers["x-agent-name"]` metadata on a relay `mcp_request` frame, if the relay forwards it).
3. MCP `initialize` `clientInfo.name` (for example `claude-code` → `Claude`, `cursor-vscode` → `Cursor`, `grok-bot` → `Grok`).
4. `--agent-name <name>` or `BCM_AGENT_NAME`.
5. `Agent`.

Known brands: Grok, Codex, Cursor, Claude, Windsurf, Copilot, ChatGPT, Gemini, Cline, Roo, OpenCode, Aider, Continue, Zed, Goose, Kiro. Other names are stripped of HTML/control characters, trimmed, and truncated to 16 characters.

**Stale-browser recovery.** `stop_browser` accepts `browser` (stop one browser) and `force: true` (also terminate a verified stale companion-owned process left by an earlier server). Disable forced recovery with `--no-process-recovery` or `BCM_PROCESS_RECOVERY=0`.

**11 more tools (34 in total):**

| Tool | Description |
| --- | --- |
| `wait_for` | Wait for a selector state, text, URL change or the page settling; reports met and unmet conditions on timeout. Page-content conditions are not checked while privacy-locked. |
| `set_handover` | Advisory on-page banner ("working" or "your turn"); never blocks clicks, clears on navigation, `stop_browser`, or if the agent disconnects. |
| `wait_for_user` | After a handover, wait until the URL changes, using URL metadata only. |
| `fill_form` | Fill fields by selector/ref or label without submitting; reads values back; never returns password or card values. |
| `get_console_logs` | Read-only console messages for an owned tab; nothing while privacy-locked; token-like text redacted. |
| `get_network_logs` | Read-only requests (method, URL, status, duration, failure); headers, cookies and bodies never captured; tokens in URLs redacted. |
| `handle_dialog` | Report or accept/dismiss a JavaScript dialog. |
| `upload_file` | Set files on a file input, only from `<profile>/companion-uploads` or folders in `BCM_UPLOAD_DIRS`. |
| `get_downloads` | List downloads of an owned tab, saved in `<profile>/companion-downloads`; never opened or run. |
| `set_viewport` | Emulate a viewport by preset (`iphone-se`, `iphone-14`, `pixel-7`, `ipad-mini`) or width/height; `reset` restores it. |
| `recording` | Optional PNG-frame recording to `<profile>/companion-recordings`; off by default, REC indicator, length limit, paused while privacy-locked. |

Frames and shadow DOM: `extract_page` also returns frame and shadow-host refs, and the privacy lock covers the whole tab when a frame or shadow root shows a sensitive field. Payment card fields are treated as sensitive (`payment-card`).

### On `feat/window-isolation-default` (unreleased)

`open_tab` gains `windowTargetId` and `tack`, opens a new bot-owned window by default, and reports `opened`, `status`, `windowConfirmed`, `windowCreated`, `confirmedWindowId`, `owner`, `isolation` and `tack`. `agentName` is also accepted. See [Transports: Not released yet](/docs/browser-companion-mcp/transports#unreleased).

Window sizing and maximise (planned `set_window_bounds`), per-bot companion instances and the leftover-window fix are part of v0.4.0, which is still being built, and are not documented here.
