# Changelog

All notable changes to `browser-companion-mcp` are documented here.

## [Unreleased] - AG-INC-047

### Fixed
- **GNOME Wayland foreground opens (AG-INC-047):** `open_tab` with `focusMode: "foreground"` or `focus: true` now asks the GNOME Shell Focus Helper to activate the window on GNOME Wayland, both for a new window and for a new tab in an existing window. Before, only `focus_tab` did this, so a foreground open relied on the browser's own activation request, which GNOME refuses with the "Window is ready" notification and a shaking dock icon. The result reports `window_raised` and `raise_method`. Background opens never call `ActivateWindow`.
- **PID unknown (AG-INC-047):** GNOME Shell Focus Helper v6 lets `ActivateWindow` fall back to WM_CLASS only when the PID is 0 and the second argument is exactly one lowercase allowlisted browser token (`brave`, `chrome`, `chromium`, `edge`, `vivaldi`, `opera`, `firefox`), matched against an exact set of that browser's WM_CLASS values. Any other string, including a page title or a display name, is rejected without scanning windows. A non-zero PID matches only windows of that PID (or its process group) and never falls back to WM_CLASS; the companion no longer retries a missed PID with PID 0, so an unowned window is not raised. With PID 0, if the matching windows belong to more than one process, the helper refuses. The companion sends only the exact browser token (never a page title) to `ActivateWindow`, and sends no title to `SetWindowStack`. `ActivateWindow` returns `(activated, matched_by)` (`pid`, `token`, or empty) and `SetWindowStack` returns an empty matched-title field, so no window title is returned to session-bus callers. Title-only matching stays removed, and `SetWindowStack` stays PID-only. The companion retries a missed activation briefly while a new window maps. Re-run `install-gnome-helper` and log out and back in to load helper v6.
- GNOME helper calls now run `/usr/bin/gdbus` by absolute path.

### Security
- **AG-CR-131 HOLD fixes (MR !20):** The `--native-host` process tracks `policy_loaded` and, on `host_hello`, only sends `configure` with `policy_loaded: true` when the published deny-sites file loaded cleanly; otherwise it sends `policy_loaded: false`. The extension marks deny-sites configured only when `msg.policy_loaded === true`, and resets to unconfigured (user-tab commands blocked) otherwise, so a missing or unreadable deny-sites file can no longer fail open. The extension now uses the host-approved `expires_at` from `approve_session_result` instead of the popup `ttl_seconds`, and detaches and refuses if it is missing, invalid, or already past. `end_user_browser_session` falls back to the local manager only when the native host is unavailable; an `ok: false` reply, timeout, or unexpected close returns `ok: false`.

### Security
- **AG-CR-131 second security re-audit fixes (MR !20):** The extension now implements the fixed internal `privacy_check` operation used by the host before user-tab actions, while keeping its own fail-closed pre-command privacy gate. Chrome/Brave/Edge native-host launches (`chrome-extension://<pinned-id>/`, plus optional Windows `--parent-window=<handle>`) now enter native-host mode, and non-pinned extension origins are rejected. `DOM.getDocument`, `DOM.describeNode`, and `DOM.querySelector` are removed from the user-tab CDP allowlist because they can expose hidden input values; safe reads use the named fixed operations. A missing or unreadable published deny-sites file leaves the extension unconfigured so user-tab commands stay blocked. The 1 MiB IPC line cap is enforced before buffering. The extension attaches `chrome.debugger` only after the host confirms approval, and `get_tab_url` reports origin + path only.

### Security
- **AG-CR-131 security re-audit fixes (MR !20):** Arbitrary `Runtime.evaluate` is hard-denied on granted user tabs and replaced by named, fixed extension-side reads (`read_page_summary`, `read_visible_text`, `read_safe_elements`) exposed through the new `user_browser_tab_action` tool (H1). The MCP server now reaches the extension through the `--native-host` process over the authenticated local IPC, every user-tab action goes through the grant/origin/privacy/allowlist gate, and the extension service worker enforces the privacy lock and `--deny-sites` fail-closed before `chrome.debugger.sendCommand`; configured deny-sites are passed to both managers and the extension (H5). Grants are reloaded from `chrome.storage.session` on alarms, lifecycle events, and messages, and expired or missing-debugger grants are detached and cleaned (M3). Accept enforces challenge expiry, the challenge is bound to the requested tab and origin, the popup shows the punycode-safe origin and requires the user to type the 6-digit code, and wrong codes incur a ~600ms host delay alongside the 3-failure lockout (M1). `pendingUrl` is checked, the origin is re-checked after each command with results discarded on mismatch, all `DOM.*` commands are refused, and screenshots/frame-tree reads are refused with cross-origin subframes (H2). Also: group-writable native host binaries are refused, tab-ID-only approvals without a known origin fail closed, IPC lines are capped at 1 MiB, rejected IPC sockets are closed cleanly, and a best-effort owner/permission check stands in for `SO_PEERCRED` (Node has no `getsockopt` binding).

### Added
- **AG-CR-131 — Opt-in runtime user-browser session mode:** Keeps isolated companion profiles + owned-tabs-only as the secure default while adding `request_user_browser_session` and `end_user_browser_session` MCP tools, a Chromium Native Messaging host (`--native-host` / `install-native-host`), an opt-in MV3 bridge extension (`extension/user-session-bridge/`), and an optional ultra-strict `127.0.0.1` loopback fallback. Includes static deny-by-default CDP allowlist (H1), origin-locked per-tab grants with auto-revoke on cross-origin/internal-scheme navigation (H2), deterministic manifest key pinning and `0600`/`0700` authenticated local IPC (H3), strict Host/Origin/Sec-Fetch-Site/Bearer loopback checks (H4), full privacy-lock & `--deny-sites` enforcement on granted user tabs (H5), 90s challenge TTL with 3-failure lockout and 600ms consent-button delay (M1), zero popup inheritance with permanent revoke on `tabs.onRemoved`/`tabs.onReplaced`/`debugger.onDetach` (M2), and ephemeral `chrome.storage.session` + `chrome.alarms` fail-closed expiry (M3). Firefox returns a plain `"not supported yet"` response.

## [0.5.0-rc.2] - unreleased

### Added
- **AG-CR-119:** the bot cursor badge and the hand-over banner show the controlling agent's icon. Until provider brand guidelines are reviewed, the icon is a monogram (initials in a circle, colour derived from the agent name). An optional local PNG for an in-house agent can be given with `--agent-icon` / `BCM_AGENT_ICON`, optionally pinned with `--agent-icon-sha256` / `BCM_AGENT_ICON_SHA256` (PNG only, max 256 KiB, max 512 x 512). Invalid icons fall back to the monogram. The icon is drawn on a canvas in a closed shadow root, never loaded from a URL. `browser_status` reports `agent_icon`.

### Fixed
- `package.json` `repository.url` now points at `git+https://github.com/kaisummers/browser-companion-mcp.git`, so npm provenance matches the GitHub repository that publishes the package. `homepage` and `bugs` no longer point at the old GitLab namespace.

## [0.5.0-rc.1] - unreleased

### Release
- Release candidate `0.5.0-rc.1`, for npm's `beta` tag. Testers: `npx -y browser-companion-mcp@beta`. npm `latest` stays on `0.2.0`, so the bare `npx -y browser-companion-mcp` is unchanged.
- Ubuntu, macOS, and Windows all pass 6/6 in GitHub Actions CI. The pre-release checks passed 110/110 on Windows and macOS, and Linux desktop verification covers Brave, Chrome, and Firefox.

### Fixed (rc.4 ultrareview)
- **AG-INC-028:** the pipe holder no longer merges its own environment over the Firefox environment, so `SNAP_NAME` and `SNAP_INSTANCE_NAME` stay removed.
- **AG-INC-029:** a slow Firefox start no longer leaves Firefox running without its holder. The holder stops Firefox's process group if it is signalled during startup, skips the graceful wait when no control channel is open, caps each connection attempt at the remaining deadline, and reports the browser PID right after spawn so the parent can stop exactly that process.
- **AG-INC-031:** `open_tab` no longer blocks on slow sites or reports the browser unreachable. `Page.navigate` is bounded at 5 seconds and only that timeout is ignored; the requested URL stays in ownership until the page commits; navigation errors are reported as a warning; cleanup always runs; label and privacy rules are applied again when the slow page loads.
- **AG-INC-035:** on Windows, Chromium-family browsers no longer try the Unix-socket holder and fall back to port mode. `browser_status` reports the transport actually in use.
- **AG-INC-032:** every path that starts the primary browser now moves tab-ownership state to the chosen profile slot, and live owned tabs (including tabs in a secondary browser) are carried into the new slot's file. The `companionId` check on loaded entries is kept.
- **AG-INC-030:** a Firefox profile locked by another Firefox falls back to the next slot again. Only log output written by the current launch is considered, so an old "already running" line cannot cause a false fallback.
- **AG-INC-033:** the HTTP auth-token minimum length and HTTP session limits are checked only in HTTP mode, so stdio and relay start even when leftover HTTP settings are invalid. No minimum length was added for the relay token.
- **AG-INC-033:** an invalid `BCM_HTTP_PORT` (for example `notaport`) is checked only in HTTP mode, so stdio and relay still start.
- **AG-CR-105:** the pre-release checks script always works in a fresh `bcm-prerelease-*` folder and removes only that folder, so a caller-supplied `BCM_PRERELEASE_WORK_DIR` is left in place.
- **AG-INC-036:** process start times on macOS and Windows no longer depend on timezone or language. A start time that cannot be read keeps the record but never allows stopping or signalling the process.
- **AG-INC-037:** the process start-time check runs once when a browser is attached and is cached for that live connection, cleared on disconnect. Helper processes are started asynchronously, and a process is always re-verified before it is stopped.

### Upgrade from 0.4.x (AG-INC-034)
- Records without a `companionId` stay **not mine** and are never adopted.
- `browser_status` reports a verified 0.4.x browser still open on the profile as `legacyBrowser`. `launch_browser` and `open_tab` stop with a message naming `stop_browser({ legacy: true })` and `useNewSlot: true`, and do not fall back automatically.
- `stop_browser({ legacy: true })` stops only that verified old browser (alive, exact profile argument, start time consistent with `startedAt`) and never attaches to it. `useNewSlot: true` on `launch_browser` or `open_tab` opens a fresh browser on the next free slot. An unverifiable or non-legacy holder still uses the normal slot fallback.

### Security
- **Windows known gap:** on Windows, Chromium-family browsers use port mode, so a local debugging port on `127.0.0.1` is open and reachable by other programs running as the same user.

## [0.5.0] - unreleased

### Family Architecture & Security Docs Cascade (AG-CR-177)
- **Web Security HOLD H1–H5 tightened.** Shared host runtimes are documented as first-party modules only, with a CI dependency and import allowlist and untrusted parsers in a capped isolate or process. Per-module DPoP tokens document audience (`aud`) alongside RFC 8693 `app_id`. Notify keypairs are per-app and per-user, AAD is pinned canonical / uint32 length-prefixed rather than delimiter-concatenated, emitter authenticity requires a sender signature or HPKE Auth, and each key has a `2^32` random 96-bit GCM nonce cap. Opaque 128-bit `wake_id` values are single-use and consumed atomically; `device_install_id` and `hosted_app_ids` stay separate. Module icons are sanitised outlined-path SVG (32 KB cap) with `icon_sha256`, and `web_fallback` uses Rule 21 `\A`/`\z` full-match anchors.
- **Separate API Reference & Security docs (`docs/api.html`, `docs/API.md`, `docs/security.html`, `docs/SECURITY.md`):** Added dedicated human HTML and AI-optimised Markdown pages separated from Getting Started (`docs/index.html`), using external same-origin `docs/docs.css` and `docs/docs.js` for strict CSP (`style-src 'self'; script-src 'self'`) compliance.
- **Locked RippleWeave / `a.genticly.com` family target specification:** Documented Option B + `rippleweave_app_base` module descriptor (closed-enum `required_capabilities`, canonical-origin path-only `web_fallback`, client-compiled native hand-off map), per-module DPoP (`app_id`), mandatory `X-Org-Id` (`Vary: X-Org-Id`, `Cache-Control: private, no-store`), `X-RW-Client` + `min_client_version`, fail-closed unknown enums, RFC 9457 error shapes, RFC 9180 HPKE Base (P-256) + pinned canonical AAD, opaque 128-bit `wake_id` push wakes, hash-chained key transparency log, and Security Net v1.1 24-point pre-review gates — truthfully separated from live `v0.5.0` / `e2ee_v1` runtime behavior.
- **LLM TL;DR & cross-links:** Added `docs/LLM_TLDR.md` (Markdown) and updated `docs/index.html`, `docs/INTEGRATION.md`, `docs/HELP.md`, and `README.md` with clean navigation and documentation links.

### Brand (AG-CR-151)
- **Synced to RippleWeave family logos Final v20 (Card 4 — Browser Companion MCP).** The `by rippleweave.com` badge now uses the canonical Protrusion B placement (`right: -16px`, `top: calc(100% - 3px)`, `9.5px`, `1.5px 6px`) with the lettering in front (`z-index: 2` over `1`). The anchor uses `min-width: 86px`, and its bottom is tuned so the badge sits 1px below the typographic text baseline. The hero and brand lockups match the Card 4 optical [icon] name gap, and the lockups reserve room so the 16px protrusion never clips on desktop or 390px mobile. `docs/brand.html` adds the v20 spec table and a copy-ready lockup HTML + CSS snippet; `docs/BRAND.md` records the v20 values.
- **Locked logo integrated into the living docs.** The locked Browser Companion MCP logo, Variant 2 · Guided Cursor, with the tucked bottom-right `by rippleweave.com` badge, is now the header and hero lockup and the favicon of `docs/index.html`. Added the human-readable brand guide `docs/brand.html`, the AI-optimised specification `docs/BRAND.md`, and standalone assets `docs/brand/browser-companion-mcp-mark.svg` and `docs/brand/browser-companion-mcp-favicon.svg`. Pure SVG and CSS, with `prefers-reduced-motion` support. Runtime status indicators (bot cursor, hourglass and padlock tab favicons) are unchanged.
- Moved a stray Firefox BiDi holder note that rendered after the docs page script into the Privacy and Security section of `docs/index.html`.

### Security (AG-CR-140)
- **`upload_file` is confined to one allowlisted directory.** `--upload-dir <path>` (env `BCM_UPLOAD_DIR`) sets that directory. When unset, the OS default is used and created with mode `0700` if missing: Linux `$XDG_DATA_HOME/browser-companion-mcp/uploads` (or `~/.local/share/browser-companion-mcp/uploads`), macOS `~/Library/Application Support/browser-companion-mcp/uploads`, Windows `%LOCALAPPDATA%\browser-companion-mcp\uploads`. Paths are canonicalised with `realpath` before they are passed to Chromium or Firefox. Traversal, symlink escapes, and non-regular files are refused. The previous `<profile>/companion-uploads` folder and `BCM_UPLOAD_DIRS` no longer widen the allowlist. Every rejection, the startup log, and the MCP `upload_file` tool description name the active upload directory.

### 0.5.0-rc.3
- **Firefox BiDi holder owns the session:** client `session.end` and `session.new` are refused with a BiDi error and never forwarded. If the holder's BiDi session ends or its WebSocket to Firefox closes unexpectedly, the holder terminates Firefox and removes `bidi.sock` and `bidi.token`.
- **Default browser on a fresh install:** when no browser is named, an OS default of Firefox no longer wins over an installed Chromium browser. Preference is Brave, then Chrome, then Chromium, then Edge, then Firefox. An explicit Firefox choice is still honoured.
- **Docs:** Firefox's BiDi port still listens on `127.0.0.1`, but other local programs cannot use it while the holder keeps the single session.

### Security & Ownership Architecture (AG-PRB-008, AG-INC-019..025)
- **Unique Companion ID & OS Process Identity (`AG-PRB-008`):** Each profile folder persists a unique UUID v4 (`browser-companion-id.json`, mode `0600`) and records both `companionId` and OS process start time (`/proc/<pid>/stat` field 22 on Linux, `ps lstart` on macOS, `CreationDate.Ticks` on Windows) on browser markers, pipe-holder markers, owned-browser records, and profile slot claims. Missing or mismatched `companionId`, or a recycled PID whose start time differs, is treated as **not mine**. Two companion servers started on the same profile folder are kept apart by the server instance lock (`browser-companion-server.lock`) and numbered profile-slot claim PIDs.
- **Strict Firefox & Browser Shutdown Ownership (`AG-INC-019`):** Dropped the shared `~/browser-companion-mcp/firefox-profile` fallback during `stop_browser` and recovery. One companion can never stop or recover another companion's Firefox.
- **Detached Browser Control Holder for Both Chromium CDP & Firefox BiDi (`AG-INC-024`):** On Linux and macOS, **both** Chromium-family browsers (Brave, Chrome, Chromium, Edge) and Firefox now launch via a minimal detached holder process (`dist/src/pipe-holder.js`) keyed per browser under `$XDG_RUNTIME_DIR/browser-companion-mcp/<companionId>/<browserKey>/{cdp|bidi}.sock` (`0700` companion + browser directories, `0600` Unix socket + 32-byte random `0600` token verified in constant time, single client at a time, monotonic proxy JSON-RPC ID rewriting so delayed replies from a disconnected client can never reach a new client). Chromium holders own `--remote-debugging-pipe` (fds 3/4, **zero TCP ports**) and detach lingering CDP sessions on reconnect; Firefox holders immediately claim Firefox's single allowed WebDriver BiDi session on startup (killing Firefox and failing closed if another local program grabbed it first) and hold it exclusively even while no companion is attached, keeping browsers alive across companion restarts. Windows named-pipe holder is not in 0.5.0. `--cdp-port <n>` / `BCM_CDP_PORT` remains an explicit opt-in (warning that it opens a local control port reachable by other local programs). `browser_status` and `launch_browser` report `transport: "pipe" | "websocket"` and `companionId`.
- **Always-Authenticated HTTP Mode + Session Cap & Idle Expiry (`AG-INC-023`):** `--http` now **always requires** a Bearer auth token of at least 32 characters (`BCM_AUTH_TOKEN` / `--auth-token`), even on `127.0.0.1` / loopback, and refuses to start without one (`--require-auth` is kept as a deprecated no-op). Active HTTP sessions (including recovered sessions) are capped at `32` by default (`--http-max-sessions` / `BCM_HTTP_MAX_SESSIONS`, returning HTTP `429` when full) and idle sessions expire after 30 minutes (`--http-session-ttl-ms` / `BCM_HTTP_SESSION_TTL_MS`), skipping any session with an in-flight request and refreshing `last_active_at` on completion.
- **Confined `screenshot_tab` `savePath` (`AG-INC-025`):** `savePath` is strictly confined inside the companion's screenshots directory (`<chosenProfileDir>/screenshots`, overridable via `BCM_SCREENSHOT_DIR`). Path traversal (`..`), out-of-root absolute paths, and destination or ancestor symlinks pointing outside that folder are refused before writing.

### GNOME Shell Focus Helper v4 (AG-INC-020, AG-INC-021)
- **PID-only Window Matching (`AG-INC-020`):** Removed the title-only fallback in `_find_matching_window` for both `SetWindowStack` and `ActivateWindow`. If no window matches the requested browser `pid` (or process group), the helper refuses rather than touching another application's window by title.
- **User Focus Unpins Background Windows (`AG-INC-021`):** Clicking or focusing a pinned background window (after the initial 700 ms open-guard) immediately unpins it so it stays in focus where you put it. `restacked` enforcement is deferred on `GLib.idle_add` and skips the focused window so raise and focus never race. `KeepBehind` now disarms after catching the single companion-requested window so windows you open yourself afterwards are not pinned.

### Profile Slots (AG-INC-022)
- **Browser-only Process Check:** `live_processes_using_profile` now counts only real browser executables whose explicit profile argument (`--user-data-dir` or `-profile`/`--profile`) resolves to that exact folder — non-browser processes (`node`, test runners, shells) mentioning the path no longer mark a slot held.
- **State Files in Chosen Slot:** Tab-ownership (`browser-companion-owned-tabs.json`) and `owned-browsers.json` automatically follow the selected numbered profile slot (e.g. `<profile>-001`) instead of staying in slot 0.

### Bug Fixes (AG-INC-026, AG-INC-027)
- **Strict `press_key` Parsing, Combos, and `F1`–`F12` (`AG-INC-026`):** `press_key` now splits combined key forms (`"Shift+k"`, `"Ctrl+A"`, `"Control+Shift+Z"`, `"Alt+F4"`, `"Ctrl++"`, while keeping literal `"+"`), reports the actually applied canonical `modifiers` and `key` in its response, supports `F1`–`F12` and `Insert` across both Chromium CDP and Firefox BiDi, and rejects unknown key names or unknown modifiers (such as `"super"`) with a clear error listing accepted values instead of silently succeeding.
- **Early Page-Load Console Capture (`AG-INC-027`):** `open_tab` now creates new tabs on `about:blank`, registers `sessionToTarget` and enables Runtime/Network/BiDi observation capture BEFORE navigating to the requested URL, so console messages logged during initial page load appear reliably in `get_console_logs`.

### Carried Forward from 0.4.3 RC
## [0.4.3] - merged into 0.5.0

### Added
- `set_window_stack` MCP tool: place any exclusively companion-owned window at a specific desktop stack depth (`"top"` or `0` = front, `"bottom"` = last in stack and pinned to bottom, or a 0-based integer from the top). Enforces the same window ownership checks as `set_window_bounds` and suppresses privacy-locked tab titles on D-Bus.
- GNOME Shell Focus Helper v3 (`browser-companion-focus@ksdm`): adds persistent bottom-of-stack pinning via Mutter's `Meta.Display::restacked` signal and `sort_windows_by_stacking`, plus the `SetWindowStack(pid, titleHint, depth)` D-Bus method.
- `open_tab` placement reporting: returns `window_placement` (`"bottom_of_stack"`, `"minimized_fallback"`, `"foreground"`, or `"existing_window"`), `background_fallback`, and `background_fallback_reason` so callers and tests can verify how a background window was placed.
- Human-readable HTML documentation at `docs/index.html` alongside updated Markdown docs.
- `--max-profile-slots <n>` (env `BCM_MAX_PROFILE_SLOTS`, default `5`, `0` disables, range `0`-`99`): numbered profile-slot fallback. When the dedicated companion profile is held by a running browser or another live companion, the companion uses `<profile>-001`, `<profile>-002`, ... instead of failing. Applies to Brave, Chrome, Chromium, Edge and Firefox, including Snap Firefox (`~/browser-companion-mcp/firefox-profile-001`). Idle folders from closed sessions are reused. `browser_status` reports `profileDir`, `profileSlot`, `profileSlotBase` and `maxProfileSlots`.
- `--help` now lists every option and environment variable, including `--headed`, `--tack`, `--tab-groups`, `--restore-session`, `--no-restore-session`, `--process-recovery`, `--max-profile-slots` and `BCM_UPLOAD_DIRS`.
- Getting started steps for local mode, relay mode and the GNOME Shell helper v3, plus a privacy and security section covering local and relay mode, in the README, the Markdown guides and `docs/index.html`.

### Changed
- Background windows (`focusMode: "background"`, the default) now go to the bottom of the window stack and stay at the bottom as the last window in stacking order instead of being minimised, when GNOME Shell Focus Helper v3+ is active. Each new background window is placed at the bottom of the stack. When the OS stacking helper is missing, old, or not on GNOME Wayland, `open_tab` and `set_window_stack({ depth: "bottom" })` fall back to minimising and report the fallback.
- A second companion server that starts on a profile another live companion server holds now moves to the next free numbered profile slot instead of being refused. `--max-profile-slots 0` keeps the refusal.
- Firefox profile held by another Firefox: the companion now uses the next numbered slot (`firefox-profile-001`, ...) instead of a random folder under `~/browser-companion-mcp/firefox-sessions/`.
- Matching processes to a profile no longer treats the sibling slot `<profile>-001` as the same profile.

## [0.4.2] - unreleased

### Fixed
- Local HTTP sessions survive idle pauses: the local HTTP server (`--http`) now keeps an idle keep-alive connection open for 30 minutes instead of Node's default 5 seconds. Before, a caller that paused for more than 5 seconds, for example while it was busy with another task, could reuse the closed connection and its next call failed with a connection error, although the session was still valid.
- Lost sessions recover: when a request carries an `mcp-session-id` the server no longer knows (after a server restart, or after the session was closed), the server opens a new session and serves the call, returning the new session id in the `mcp-session-id` response header. An `initialize` sent with an old id starts a new session. A caller that keeps sending its old id stays on the same recovered session. The MCP specification allows a 404 "Session not found" here and expects the client to start a new session, but clients such as the TypeScript SDK client throw an error instead, which left the caller stuck. Bearer token and Origin checks run before recovery, unchanged: a missing or wrong token is still refused with 401, and a cross-origin request with 403. A DELETE for an unknown session still returns 404.
- Firefox profile clash in parallel runs: a Firefox profile under /tmp or /var/tmp now gets its own snap-safe folder under ~/browser-companion-mcp/firefox-profiles/, named from the profile path. Before, every such profile was mapped to the one shared ~/browser-companion-mcp/firefox-profile, so parallel test runs, or two companions with separate /tmp profiles, fought over one profile. Firefox then exited during startup, or its WebDriver BiDi connection closed, which made the Firefox set_window_bounds test (AG-REQ-005) fail in the parallel suite. Hidden profiles, including the default profile, still use the shared folder, so an existing Firefox profile is not moved.
- Firefox profile held by another Firefox: when the companion Firefox profile is held by a live Firefox that this companion cannot control or attach to, the companion now starts Firefox in a new session profile folder under ~/browser-companion-mcp/firefox-sessions/ instead of failing with "profile is still held by a live process". The Firefox holding the old profile is left untouched, and personal Firefox profiles are never used or moved. A Firefox this companion can attach to is still reused as before.
- Relay: confirmed that after a relay drop the companion reconnects with the same key and keeps its MCP server, so calls continue without a new `initialize` even though the relay gives a new relay session id. No relay change was needed.

## [0.4.1] - unreleased

### Fixed
- `press_key` with Shift alone now types the shifted character into the focused field: `shift+k` types `K`, shifted digits and punctuation type their US layout symbols (for example `shift+1` types `!`), and `Shift+Space` still types a space. Before, any held modifier dropped the typed text, so Shift reached the page but nothing was typed. With Ctrl, Alt or Meta held, alone or with Shift, no text is sent, so shortcuts such as `ctrl+a` still select all and type nothing. The case-insensitive modifier names and letter key codes from 0.4.0 (AG-INC-016) are unchanged.

## [0.4.0] - unreleased

### Added
- Each bot owns its own companion instance (AG-CR-057):
  - `--relay`: before connecting, the companion asks the relay over HTTP whether another companion already holds this key's slot. If one does, it waits with backoff and checks again instead of connecting and displacing it. `--relay-takeover` (env `BCM_RELAY_TAKEOVER=1`) connects anyway and logs every takeover. Best effort until the relay itself refuses a second connection.
  - A companion that is replaced on the relay reports that it was replaced and retries with backoff, reconnecting only once the relay has no companion. A close meaning "slot in use" is handled the same way.
  - `--instance <name>` (env `BCM_INSTANCE`) gives a companion its own profile folder (`<data>/browser-companion-mcp/instances/<name>/profile`) and an automatic free port.
  - One running companion server per profile folder: a second server that would use the same profile is refused while the first is alive, with a hint to use `--instance`. A lock left by a stopped server is replaced.
- Window sizing and maximise (AG-REQ-005): new `set_window_bounds` tool maximises, minimises, restores, sets the width and height (optionally left/top), or fullscreens (edge-to-edge) the window of an owned tab, on Chromium-family browsers (CDP) and Firefox (WebDriver BiDi). `open_tab` accepts optional `width`, `height` and `windowState`. A window that also holds a tab the companion does not own is refused. Default bot-owned window isolation and `--tack` are unchanged.
- Calling-agent brand labels: the visible bot cursor badge, and (unless `--label` / `BROWSER_COMPANION_LABEL` is set explicitly) the owned tab title prefix and Tab Group name, show the calling AI harness brand (e.g. `Grok`, `Cursor`, `Claude`, `Windsurf`, `Copilot`, `ChatGPT`, `Codex`, `Gemini`). Resolved per call in this order: optional `agentName` on `launch_browser` (session) / `open_tab` (tab), `X-Agent-Name` request header (HTTP, or relay-forwarded frame metadata), MCP `initialize` `clientInfo.name`, `--agent-name` / `BCM_AGENT_NAME`, then `Agent`. Unknown names are sanitised to plain text (max 16 chars); labels are rendered with `textContent` only.

### Fixed
- Relay `e2ee_v1`: `--e2ee` on `--relay` now requires the client's public key to be pinned with `--e2ee-peer-pubkey` (or `BCM_E2EE_PEER_PUBKEY`); without it the companion stops at startup with a message saying so. Existing setups that used `--e2ee` alone need the client key added.
- Relay `e2ee_v1`: the record of used messages is kept when the key exchange is repeated or changes, so an earlier encrypted message is not accepted again.
- Relay reconnect: the timers that wait before reconnecting, retrying after being replaced, or checking a busy relay slot are no longer unreferenced, so a companion with no browser open stays alive while it waits to reconnect instead of exiting. A deliberate shutdown still clears the timers and exits cleanly.
- `press_key` (AG-INC-016): modifier names are recognised regardless of case, so the lowercase names in its description (`ctrl`, `shift`, `alt`, `meta`) apply and the page sees the modifier flags. On Chromium, letter and digit keys now report their physical `code` (for example `KeyK`).
- Docs: README, HELP and INTEGRATION now say that `--e2ee` on `--relay` needs a pinned client key and describe what unpinned encryption does and does not protect.
- GNOME Wayland: new background windows open behind the user's windows instead of minimised, so they still show in the dock and overview, and keyboard focus stays put. This needs GNOME helper v2 (new `KeepBehind(pid, milliseconds)` method): re-run `install-gnome-helper`, then log out and back in. With helper v1 or no helper, background windows are still minimised.
- GNOME Wayland with helper v2: `focus_tab` no longer re-creates the Chromium window, which lifted the browser's other windows above the user's work.

### Added
- `wait_for`: wait for a selector (visible, enabled, hidden or gone), text (or text gone), a URL containing a string or changed URL, and/or the page settling, with a timeout. On timeout it reports which conditions were met or unmet. Page-content conditions are not checked while the privacy lock is on.
- `set_handover` / `wait_for_user`: advisory on-page banner ("agent working" or "your turn" with a short message) that never blocks clicks and clears on navigation, on `stop_browser`, and by itself if the agent disconnects. `wait_for_user` waits for the URL to change.
- `fill_form`: sets text fields, native dropdowns, checkboxes, radio buttons and common custom pickers by selector/ref or label, reads back each value, and reports `set`, `rejected` or `not found`. Never submits; password and card values are masked.
- Page status: `click`, `type_text`, `press_key` and `navigate_tab` return `pageStatus` (URL/title change, content change, loading, blank, crashed, visible error/success messages, unsaved edits, open dialog). `navigate_tab` and `close_tab` warn before leaving a tab with possible unsaved form edits unless `force: true`. While privacy-locked only safe metadata is returned.
- `get_console_logs` / `get_network_logs`: read-only console and network logs for owned tabs with filters and limits. Nothing is captured or returned while privacy-locked; tokens in URLs and token-like console text are redacted; headers, cookies and bodies are never captured.
- `handle_dialog`, `upload_file`, `get_downloads`: report and accept/dismiss JavaScript dialogs (a click that opens a dialog returns promptly with `pageStatus.dialogOpen`); upload files only from `<profile>/companion-uploads` or folders in `BCM_UPLOAD_DIRS`; downloads are saved to `<profile>/companion-downloads` and never opened or run.
- Frames and shadow DOM: `extract_page` also returns `frames` (same-site `frame=<sel>` refs, cross-site `xframe=<id>` refs) and `shadowHosts` (`shadow=<host>` refs). `click`, `type_text`, `scroll`, `wait_for` and `fill_form` accept these refs. The privacy lock covers the whole tab when a frame (including cross-site frames) or shadow root shows a sensitive field; payment card fields are treated as sensitive (`payment-card`).
- `set_viewport` (presets `iphone-se`, `iphone-14`, `pixel-7`, `ipad-mini`, or width/height, pixel density, mobile/touch, orientation, `reset`) and `recording` (start/stop/status; PNG frames under `<profile>/companion-recordings`, off by default, visible REC indicator, length limit, paused while privacy-locked).
- Firefox: dialogs are left open for `handle_dialog` instead of being auto-dismissed; downloads go to the companion download folder; console events are captured.

### Fixed
- Firefox: `click` and `fill_form` on controls inside a cross-site frame (`xframe=` refs) now work; synthetic pointer and key events were not delivered into those frames, so the companion activates or sets the control inside the frame and still reads the value back.
- Chrome: `set_viewport` phone presets now lay out at the requested phone width even on pages without a mobile viewport meta tag (previously 980px). Touch emulation is unchanged.
- A crashed owned tab is reported immediately on the next action instead of hanging until timeout.
- Leftover windows: after `close_tab`, `close_tabs_by_tag` or `close_all_owned_tabs` leaves a browser that the companion launched and still verifiably owns with no pages (or only its starter blank pages), the companion stops that browser and reports it in `stoppedEmptyBrowsers`. A browser the companion did not launch is never stopped this way. `browser_status` lists `browsersRunningWithNoTabs`.

## [0.3.0] - 2026-12-18

Firefox BiDi integration, cross-platform focus with the GNOME Focus Helper, stale-browser recovery, and cross-platform CI.

#### Added
- **Native Firefox WebDriver BiDi integration** for Firefox / Firefox ESR / Developer Edition / Nightly (standard, no geckodriver), alongside Chromium-family CDP, from a single daemon and `e2ee_v1` relay connection.
- Firefox companion profile isolation: dedicated profile moved to `~/browser-companion-mcp/firefox-profile` when the default would be a hidden directory or under `/tmp` (Snap Firefox confinement), `--no-remote` with isolated HOME/XDG, launch verification, launch locking, and stale-lock cleanup.
- `stop_browser` accepts an optional `browser` to stop one secondary instance only.
- **Cross-platform `focus_tab` OS raise** (Windows, macOS, Linux X11/Wayland) with honest visibility reporting.
- **GNOME Wayland focus, Option A + B:** bundled GNOME Shell 45–51 Focus Helper extension (`gnome-extension/browser-companion-focus@ksdm/`, scoped session D-Bus, no `Shell.Eval`) installed/removed with `browser-companion-mcp install-gnome-helper` / `uninstall-gnome-helper`, and an automatic urgent `org.freedesktop.Notifications` desktop notification fallback (Option B) when the helper is not installed or not loaded.
- **Stale-browser connection recovery:** verified companion PID state, a structured `isError` connection-failure contract, and `stop_browser` with `force: true` to terminate a verified stale companion-owned PID, including Snap Firefox via its systemd user scope.
- **Cross-platform GitHub Actions CI** (ubuntu / windows / macos): core jobs (typecheck, build, unit, Firefox, E2EE, transports) and live headed browser jobs (Xvfb on Linux) with before/after step screenshots (6 per browser) carrying strict per-browser, per-tab badges, uploaded as `ci-screenshots-<os>` artifacts.

#### Fixed
- Brave overlay/title-prefix injection hardened with a `MutationObserver`; CDP background windows minimised.
- Wayland background `newWindow` minimise verified and retried; attached personal windows guarded.
- Firefox tab titles reported in `list_owned_tabs` / `navigate_tab`; scrolling works on hidden Firefox background tabs; `launch_browser({ browser: "firefox" })` launches the Firefox secondary instead of reusing the primary Brave.
- Firefox profile lock fallback and attached-browser cleanup (only companion-owned tabs closed).

#### Documentation
- README, `docs/HELP.md`, and `docs/INTEGRATION.md` aligned with Firefox BiDi, recovery, and focus behaviour.

## [0.2.0] - 2026-12-18

- Released from `main` (`2649628`): opt-in multi-browser support (`list_browsers`, `--allowed-browsers`, on-demand isolated secondary browser instances). Published to npm as `browser-companion-mcp@0.2.0`.

## [0.1.0]

- Initial public release.

Firefox's BiDi WebSocket port still listens on 127.0.0.1, but it is useless to other local programs because the holder immediately claims and keeps Firefox's single allowed BiDi session, blocks session.end and session.new from clients, and terminates Firefox if that session ever ends.
