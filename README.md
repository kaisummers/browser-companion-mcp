# browser-companion-mcp

A small, standalone [Model Context Protocol](https://modelcontextprotocol.io) server that gives AI assistants
safe, structured control over a **dedicated local Chromium-family browser window** (Brave, Google Chrome,
Chromium, Microsoft Edge) through the Chrome DevTools Protocol (CDP), bound to **loopback only**.

- **Isolated profile** – always launches with its own `--user-data-dir`; never the user's personal profile.
- **Loopback-only CDP** – `--remote-debugging-address=127.0.0.1`; non-loopback hosts are rejected.
- **Strict tab ownership** – the assistant can only read, drive, or close tabs it opened itself via `open_tab`.
  Ownership is persisted in the dedicated profile dir, so it survives MCP server restarts. Tabs can be tagged
  (e.g. `test-run-123`) and closed as a group.
- **Tab-scoped virtual input** – mouse and keyboard events are dispatched with CDP `Input.*` inside the owned
  tab only. The OS pointer is never moved and events cannot leave the browser tab.
- **DOM-first extraction, vision fallback** – `extract_page` returns structured, low-token page content with
  CSS selectors and bounding boxes; `screenshot_tab` returns an image for complex or canvas-heavy pages.
- Minimal dependencies: `@modelcontextprotocol/sdk` + `zod`; CDP uses Node's built-in `fetch` and `WebSocket`.

MIT licensed.

## Requirements

- Node.js 22 or newer (uses the global `WebSocket`).
- A Chromium-family browser: Brave, Google Chrome, Chromium or Microsoft Edge.

## Install

```bash
git clone <repository-url> browser-companion-mcp
cd browser-companion-mcp
npm install
npm run build
```

Or, once published to npm: `npm install -g browser-companion-mcp`.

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

## Configuration

| CLI flag | Environment variable | Default |
| --- | --- | --- |
| `--browser <path>` | `BROWSER_COMPANION_BIN` | auto-detect (see [Browser resolution](#browser-resolution)) |
| `--profile-dir <path>` | `BROWSER_COMPANION_PROFILE_DIR` | `$XDG_DATA_HOME/browser-companion-mcp/profile` (default `~/.local/share/browser-companion-mcp/profile`) |
| `--port <n>` (`0` = auto) | `BROWSER_COMPANION_PORT` | `9222` (falls back to a free loopback port if 9222 is taken by something else) |
| `--headless` | `BROWSER_COMPANION_HEADLESS=1` | headed |
| `--allow-unsafe-urls` | `BROWSER_COMPANION_ALLOW_UNSAFE_URLS=1` | off (only `http://`/`https://`) |
| `--label <name>` | `BROWSER_COMPANION_LABEL` | `Agent` (shown in owned tab titles and Tab Groups) |
| `--group-color <color>` | `BROWSER_COMPANION_GROUP_COLOR` | `blue` (`grey`, `blue`, `red`, `yellow`, `green`, `pink`, `purple`, `cyan`, `orange`) |
| `--no-tab-groups` | `BROWSER_COMPANION_TAB_GROUPS=0` | enabled (loads the minimal bundled MV3 Tab Groups helper extension) |
| – | `BROWSER_COMPANION_HOST` | must be `127.0.0.1`/`localhost`/`::1`; anything else is refused |
| – | `BROWSER_COMPANION_EXTRA_ARGS` | extra Chromium flags (cannot override debugging/profile flags), e.g. `--no-sandbox` in restricted containers |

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

1. **Tab title prefixes (always on, pure CDP):** Owned tabs prefix `document.title` with `[<label>] ` (or `[<label> · <tag>] ` when tagged),
   temporarily showing `[<label> · working] ` (or `[<label> · <tag> · working] `) while an action is running and restoring the idle prefix even on error.
   `extract_page` strips the companion prefix so page extraction sees the real page title.
2. **Native colored Chromium Tab Groups (minimal bundled MV3 extension):** By default, the companion loads `extension/`, a tiny unpacked MV3 extension
   requesting only `["tabs", "tabGroups"]` (zero `host_permissions`, zero content scripts, zero network access). Newly opened owned tabs are placed
   into a colored Tab Group named `<label>` (or `<label> · <tag>`), reusing an existing group of the same name in the window. If the extension is
   disabled (`--no-tab-groups` / `BROWSER_COMPANION_TAB_GROUPS=0`) or unavailable (e.g. headless mode or a browser that blocks `--load-extension`),
   the server degrades silently to Layer 1 title prefixes.
## Tools

| Tool | Purpose |
| --- | --- |
| `browser_status` | Running state, loopback port, pid, binary, profile dir, owned/total tab counts |
| `launch_browser` | Launch or reuse the dedicated companion browser |
| `stop_browser` | Gracefully close the companion browser (only if verified to use the companion profile); no orphans |
| `open_tab` | Open a tab (`url`, optional `tag`, optional `focus`) and record ownership |
| `list_owned_tabs` | List owned tabs with `targetId`, tag, URL, title |
| `focus_tab` | Bring an owned tab to the foreground |
| `navigate_tab` | Navigate an owned tab |
| `close_tab` | Close an owned tab (errors for unowned tabs) |
| `close_tabs_by_tag` | Close all owned tabs with a given tag |
| `close_all_owned_tabs` | Close all owned tabs; user tabs untouched |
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
| `screenshot_tab` | PNG/WebP screenshot (viewport or `fullPage`), returned as MCP image content; optional `savePath` |

All tab tools accept `targetId`; it may be omitted when exactly one owned tab is open.

## Companion launcher

`browser-companion-launch` starts the dedicated loopback-CDP browser (or reuses it if already running),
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

## Security model

- **Profile isolation.** The browser always runs with a dedicated `--user-data-dir`. Paths that are, contain,
  or live inside well-known personal browser profiles (Linux `~/.config/google-chrome`, `~/.config/chromium`,
  `~/.config/BraveSoftware`, `~/.config/microsoft-edge`; macOS and Windows equivalents), the home directory
  and filesystem roots are refused.
- **Loopback only.** CDP is bound with `--remote-debugging-address=127.0.0.1`. The server refuses to start if
  `BROWSER_COMPANION_HOST` names a non-loopback host and refuses CDP WebSocket URLs that are not loopback.
- **Attach only to our own instance.** Whoever launches the companion writes a marker
  (`browser-companion-instance.json`: pid, port, profile) in the profile dir. Before attaching, the server
  checks the marker, that the pid is alive, and (on Linux/macOS) that the process command line uses the
  companion profile. A personal browser with debugging enabled on the same port is never attached to.
- **Tab ownership.** Only tabs created by `open_tab` are controllable. Every read, navigation, input,
  screenshot, focus and close call checks ownership first; unowned tabs produce an error. Ownership lives in
  `browser-companion-owned-tabs.json` inside the dedicated profile dir. A corrupt state file fails closed.
- **URL policy.** Only `http://` and `https://` are allowed; `file:`, `chrome:`, `javascript:`, `data:` etc.
  require explicit `--allow-unsafe-urls`. URLs with embedded credentials are always rejected.
- **Input confinement.** Input uses CDP `Input.dispatchMouseEvent` / `Input.dispatchKeyEvent` on the owned
  tab's session, so it stays within that tab's viewport.
- **Sensitive-page privacy stand-off (hard server-side lockout).** Whenever an owned tab is on a sensitive
  screen — Cloudflare Access (`*.cloudflareaccess.com`, `/cdn-cgi/access`), Turnstile/CAPTCHA challenges,
  OAuth/SSO/login/MFA URLs, or pages containing `input[type="password"]`, `autocomplete="one-time-code"`, or
  MFA/passcode fields (checked via strictly boolean-only DOM signals that never read `.value`, `innerText`,
  `innerHTML`, or screenshots) — the MCP server locks the tab (`privacyLocked: true`). While locked, all
  content-reading and input tools (`extract_page`, `screenshot_tab`, `evaluate_page`, `click`, `drag`,
  `move_mouse`, `scroll`, `type_text`, `press_key`) are hard-refused at the server layer. The active viewport
  border fades out, the bot cursor hides, and the hourglass is replaced by a padlock (`🔒` title prefix +
  SVG padlock favicon) so the user can type safely. Use `wait_for_privacy_release` (metadata-only polling) to
  resume automatically once the user navigates away.
- **Active-action fading viewport border.** Whenever the assistant is actively interacting with an owned tab
  (mouse move, click, drag, typing, key press, or `set_tab_working`), a non-blocking (`pointer-events: none`)
  accent border fades in around that tab's viewport and fades out smoothly when idle or on privacy stand-off.
  Owned tabs track their active border independently.
- **Clean shutdown & opt-in session restore.** `browser-companion-launch --stop` closes the browser gracefully
  via CDP `Browser.close` so Chromium exits with `exit_type: "Normal"`. By default, fresh launches clear stale
  session-restore files and clean up the initial empty `about:blank` starter window when `open_tab` runs.
  Pass `--restore-session` (or `BROWSER_COMPANION_RESTORE_SESSION=1`) to explicitly restore the previous session.
- **Not a sandbox for untrusted sites.** Pages run with the browser's normal privileges inside the isolated
  profile. Treat the companion profile as a separate browsing identity; sign in only to accounts you intend
  the assistant to use.

## Documentation

- [Integration Guide](docs/INTEGRATION.md) — single-approval setup, MCP client configs (Cursor, Claude Desktop, stdio), and graceful task focus / privacy handoff patterns.
- [User Help & FAQ](docs/HELP.md) — visual indicators (border, hourglass, padlock, Tab Groups), privacy stand-off explained, port `9222` troubleshooting, and profile reset.

## Development

```bash
npm run typecheck
npm run build
npm test          # builds, then runs unit + live headless-browser integration tests (node:test)
```

The integration test starts a local HTTP server on `127.0.0.1`, drives a headless Chromium-family browser
through the MCP stdio interface, and checks clean shutdown.

## License

MIT — see [LICENSE](LICENSE).
