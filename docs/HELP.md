# User Help & FAQ

Brand: the locked Browser Companion MCP logo is Variant 2 · Guided Cursor, signed `by rippleweave.com`. Specification: [BRAND.md](BRAND.md); human-readable guide: [brand.html](brand.html).

This guide explains the visual indicators you see in the companion browser window, how privacy protection works, and how to troubleshoot common setup questions. The companion drives Chromium-family browsers (Brave, Google Chrome, Chromium, Microsoft Edge) over the Chrome DevTools Protocol (CDP) and Firefox over native WebDriver BiDi (no `geckodriver`, no extra npm dependencies).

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


## Multi-tab workflow (Chromium)

To put several tabs in **one** bot-owned window on a Chromium-family browser (Brave, Chrome, Chromium, Edge):

1. Launch with the Tab Groups helper enabled. It is on by default; pass `--tab-groups` to override `BROWSER_COMPANION_TAB_GROUPS=0`. Do not use `--no-tab-groups` if you need multiple tabs in one window and want them shown in the same tab group.
2. Open the first tab with `open_tab` and keep its returned `targetId`.
3. Open each later tab with `open_tab` using `newWindow: false`, `windowTargetId: "<first tab's targetId>"`, and the same `tag` as the first tab.
4. Check each later result: `windowCreated` is `false`, `confirmedWindowId` matches the first tab's `confirmedWindowId`, and `tabGroup.groupId` matches the first tab's `tabGroup.groupId` (`tabGroup.grouped` is `true`).
5. **Using the same `tag` alone does not mean the tabs share a window.** A `tag` only labels the tab group and selects tabs for `close_tabs_by_tag`. Without `windowTargetId`, `open_tab` opens a new window, and `newWindow: false` on its own is treated the same way (unless `--tack` is set). `windowTargetId` must name a tab in a window that the calling agent opened.

## Visual Indicators: What Do They Mean?

| Indicator | What it means |
| --- | --- |
| **Colored Tab Group** (e.g. `Agent · demo`, Chromium-family browsers) | Tabs created and owned by the assistant. Any tab you open yourself outside `open_tab` is never listed, read, clicked, or closed by the assistant. |
| **Fading colored viewport border** | The assistant is actively interacting with that specific tab right now (moving the mouse, clicking, dragging, typing, or running a working step). It fades in smoothly during actions and fades out automatically when idle. Each tab tracks its own border independently. |
| **Colored Bot Mouse Cursor + pill badge** | Shows where the assistant is clicking or dragging inside the page without taking over your real OS mouse pointer. Automatically hides when typing or after 1.5 seconds of inactivity. |
| **Flipping hourglass (`⏳` / `⌛`) in tab title & favicon** | The assistant is actively working on that tab. |
| **Privacy stand-off (border faded out; page title and favicon left unchanged)** | **Privacy Stand-Off is active.** The assistant is hard-locked out of reading or interacting with this tab so you can safely enter passwords and 2FA/OTP codes. For Turnstile/CAPTCHA checks, see [Known limitation: human checks](#known-limitation-human-checks). The page keeps its own title and favicon; BCM does not add a padlock. |

## Privacy Stand-Off: Why Can't the Assistant Read Login or MFA Screens?

Whenever an owned tab is on a sensitive screen — such as:
- A password field (`input[type="password"]`)
- A one-time passcode / MFA / 2FA input (`autocomplete="one-time-code"` or OTP/MFA fields)
- Cloudflare Access (`*.cloudflareaccess.com`, `/cdn-cgi/access`)
- Turnstile, hCaptcha, or reCAPTCHA challenges
- OAuth / SSO / sign-in URLs

the MCP server itself locks that tab (`privacyLocked: true`). While locked:
- **Zero visibility:** Screenshots, page text extraction, DOM evaluation, clicks, drags, and keystrokes are all refused by the server before reaching the browser.
- **No snooping:** Detection uses only URL metadata and strictly boolean DOM presence checks (never reading input values, page text, or screenshots).
- **Automatic resume:** Once you finish signing in and navigate away from the sensitive page, the privacy lock clears and the assistant can resume helping on that tab.

### Known limitation: human checks
Cloudflare human verification and other human checks can refuse the companion browser because it is controlled by a program. This limitation came in with <!-- bcm:generated:human-check-introduced-version -->0.5.0<!-- /bcm:generated -->, when the private control pipe was added. This remains unresolved. The companion does not hide automation. For these checks it returns: "This check often refuses a browser that a program controls. Open this address in your own browser." followed by the page address without credentials, query string or fragment. Open that address in your own browser. If the companion is using your own browser through the extension bridge, it returns: "This check is for a person. Complete it yourself, then ask me to carry on." without an address.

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

## Using multiple browsers (Chrome, Brave, Edge, Chromium, Firefox)

By default, `browser-companion-mcp` enforces strict single-browser isolation: only your primary startup browser is allowed.
To let an assistant open tabs in additional browsers (Chromium-family or Firefox) from the same daemon (for example, cross-browser QA),
start the server with `--allowed-browsers brave,chrome,firefox` or `--allowed-browsers all` (or set `BCM_ALLOWED_BROWSERS`).

- Call `list_browsers` to see which browsers are installed, allowed, and currently running.
- Pass `browser` (e.g. `"chrome"`, `"brave"`, `"edge"`, `"chromium"`, `"firefox"`, or `"custom"`) to `open_tab`. `launch_browser` also accepts a browser key such as `"firefox"`, or the path of an installed browser allowed by `--allowed-browsers`. To use a browser outside the detected or known install locations, the operator must start Browser Companion with `--browser <path>` or set `BROWSER_COMPANION_BIN`.
  - `launch_browser` reuses a running browser only if it is the same browser you requested, or if you omit `browser`. It rejects unsupported browsers, such as Safari, and lists the supported ones: `brave`, `chrome`, `chromium`, `edge`, `firefox` and `custom`. To open a different allowed browser alongside the current one, use its browser name; a binary path for a different browser returns an error and leaves the running browser open.
  - On Linux, the started process is verified before any CDP or BiDi command. For a wrapper script, the process must be the recorded interpreter running the authorized script, or an executable that the approved wrapper statically invokes. Firefox's recorded `firefox-bin` is also accepted. If a local process replaces the authorized wrapper itself at launch time, another script using the same interpreter cannot be distinguished after startup. On Linux, a native browser binary (including Firefox's firefox-bin, which is executed directly instead of through the firefox launcher) is started through the open file descriptor that was checked (/proc/self/fd/N), so swapping the name in between changes nothing. Known launcher scripts for Google Chrome, Brave and Chromium are skipped: Browser Companion starts the native browser binary next to the script (or the known distribution Chromium binary) through its checked file descriptor, and sets CHROME_WRAPPER and CHROME_VERSION_EXTRA. Other wrapper scripts start by name and only when they are system-owned. A mismatch kill stops the browser and the descendants it can still find in the process tree, including connected children that called setsid, as well as reparented descendants that still carry the per-launch environment token. When a systemd user manager is available, the browser is also placed in a transient user scope, and a mismatch kill stops that scope, which also covers descendants in that scope that cleared the token. Without a systemd user manager, or if creating the scope fails, a detached descendant that cleared the token can survive. Descendants that left before the scope was attached, or that moved to another cgroup, may also survive. On Linux, a launch is refused when the browser file, a wrapper's interpreter, the Firefox firefox-bin, or any parent directory up to / can be modified by the running user. Writable browsers are not supported in beta.1. The --allow-writable-browser flag and the BROWSER_COMPANION_ALLOW_WRITABLE_BROWSER environment variable are rejected with an error. Use a system-installed browser, or --browser with a system-owned binary.  This refusal is off on macOS until it has been tested there, and is not applied on Windows. A refused path tells the operator to use a system-installed browser or --browser with a system-owned binary. After a mismatch kill, a temporary profile (under the OS temp directory) is deleted; a persistent profile is marked tainted and later launches refuse it with a warning that it may have been exposed, until the operator checks it and removes the profile or its browser-companion-profile-tainted marker. A symlink is also refused when this user can replace it, that is when the folder containing the symlink can be modified by this user. The post-spawn identity check is repeated once when CDP or BiDi first answers, or when that wait times out, so a checked ELF that later replaces its own image is killed and the profile is tainted. Known Low: the checked fd stays open in the browser because exec through /proc/self/fd/N needs that fd to remain open; setting FD_CLOEXEC on it makes that exec fail with ENOENT. The post-spawn identity check is Linux-only (it reads /proc/<pid>/exe); on Windows and macOS it is a no-op and only the pre-spawn realpath and device/inode check applies.
- Firefox is driven over native WebDriver BiDi (no `geckodriver`). Chromium Tab Groups are Chromium-only, so Firefox tabs are marked by the title prefix instead.
- Each secondary browser launches on demand with its own isolated companion profile directory (`<profileDir>/browsers/<name>`,
  never touching your personal browser profiles) and its own loopback `127.0.0.1` debug port (CDP, or WebDriver BiDi for Firefox).
  When a Firefox profile path would sit under a hidden directory (such as `~/.local/share`) or under `/tmp` or `/var/tmp`,
  Firefox uses `~/browser-companion-mcp/firefox-profile` instead, because Snap Firefox cannot open hidden directories and has a private `/tmp`.
- Tab ownership, title-prefix labeling, padlock privacy stand-off (`wait_for_privacy_release`), and `stop_browser` clean teardown work
  identically across every running browser instance. Native colored Tab Groups are Chromium-family only.

## Troubleshooting

### Port `9222` is already in use (e.g., personal Brave or Chrome)
If your personal browser has remote debugging enabled on `127.0.0.1:9222`:
- `browser-companion-mcp` will **never** attach to your personal browser (it verifies both the profile marker and the process command line).
- By default, if port `9222` is occupied, the companion automatically picks a free loopback port instead.
- If you want the companion on `9222` specifically, disable remote debugging in your personal browser:
  - **Brave:** open `brave://inspect/#remote-debugging` and disable remote debugging.
  - **Chrome/Chromium:** check whether you launched it with `--remote-debugging-port=9222`.

### Which browser does it launch?
On startup, `browser-companion-mcp` checks in order:
1. Explicit `--browser <path>` or `BROWSER_COMPANION_BIN`
2. Your OS system default browser, if it is an installed Chromium-family browser (Brave, Chrome, Chromium, or Edge). A Firefox or Safari default is ignored.
3. Static fallback order: Brave -> Chrome -> Chromium -> Edge

Firefox is used as the primary browser only when you select it explicitly (`--browser` pointing at Firefox). Otherwise, enable it as a secondary browser with `--allowed-browsers` and pass `browser: "firefox"`.

To force a specific browser:
```bash
browser-companion-launch --browser /usr/bin/chromium
```

### Clean Shutdown & Session Restore
- **Stop cleanly:** Run `browser-companion-launch --stop` (or call the `stop_browser` tool). This asks the browser to close (CDP `Browser.close`, or BiDi `browser.close` for Firefox) and waits for the browser process group to exit cleanly.
  `stop_browser` also accepts an optional `browser` (stop only that browser) and `force: true` (also terminate a verified stale companion-owned process left over from a previous daemon, including Ubuntu Snap Firefox through its systemd user scope). On an attached browser that still holds your personal tabs, it closes only companion-owned tabs and leaves your tabs and the browser itself open.
- **Fresh start by default:** Fresh launches clear stale session-restore files and suppress crash-restore bubbles so old windows never pile up unexpectedly.
- **Opt-in session restore:** If you *want* to restore a previously terminated companion session, launch with:
  ```bash
  browser-companion-launch --restore-session
  ```
  or set `BROWSER_COMPANION_RESTORE_SESSION=1`.

### How to Reset the Isolated Companion Profile Safely
The companion browser stores all of its data in its own isolated directory (never touching your personal browser profile):
- Default path on Linux/macOS: `~/.local/share/browser-companion-mcp/profile`

To start completely fresh (clears companion cookies, logins, and tab state):
```bash
browser-companion-launch --stop
rm -rf ~/.local/share/browser-companion-mcp/profile
```

## Connecting Remotely: `--http` and `--relay`

Besides the default local `stdio` mode, the companion can be reached in two remote ways. The privacy stand-off described
above always runs locally inside the companion process, whichever way you connect.

### `--http`: direct Streamable HTTP (self-hosted, no relay)
`browser-companion-mcp --http` serves MCP at `http://127.0.0.1:3847/mcp` (health check: `GET /healthz`). You can expose it
privately with your own Cloudflare Tunnel or Tailscale Funnel.

- Bearer authentication (`Authorization: Bearer <token>` via `BCM_AUTH_TOKEN` / `--auth-token`, minimum 32 characters) is **always required** in `--http` mode, even on `127.0.0.1`; `--http` refuses to start if no token is set (or if the token is shorter than 32 characters). Active sessions are capped (`--http-max-sessions`, default `32`) and idle sessions expire after 30 minutes (`--http-session-ttl-ms`), skipping sessions with in-flight requests.
- Browser requests from other origins are rejected (`403`) to protect localhost from CSRF / DNS rebinding. Use
  `--allowed-origins <csv>` only to allow specific extra origins.
- `401 Unauthorized` means the Bearer token is missing or wrong.

### `--relay`: outbound WebSocket relay
`browser-companion-mcp --relay wss://relay.example.com/connect` connects **outbound** to any compatible `mcp-relay-v1`
relay, so no inbound port needs to be opened. Authenticate with `BCM_RELAY_TOKEN`. Plain `ws://` is only allowed on
loopback; remote relays must use `wss://`.

### End-to-end encryption (`--e2ee`, `--e2ee-peer-pubkey`)
Relay mode always uses end-to-end encryption (`e2ee_v1` / `e2ee_v2`: X25519 + HKDF-SHA256 + AES-256-GCM). `--e2ee` is
optional because `--relay` implies it. `--relay` with `--e2ee-peer-pubkey <base64url>` (or `BCM_E2EE_PEER_PUBKEY`) and
without `--e2ee` works. Without that pin the companion stops at startup. There is no off switch: `--no-e2ee` is not a
flag, and `BCM_E2EE=0` (or `false`, `no`, `off`) is refused at startup. Plaintext relay requests are refused. With the client's key pinned, the companion only accepts that client. That pin does not make the
relay unable to read the client's requests: the client must also pin the companion's public key,
obtained out of band. Without that client-side pin, a relay could substitute the companion key and
read those requests. Client-side pinning is not implemented in this repository. Obtain the client key through a channel you trust, not from the relay. The companion also keeps its record
of used messages when the key exchange is repeated, so an earlier encrypted message is not accepted a second time.

At relay startup the companion prints its lasting Ed25519 identity public key and grouped SHA-256 fingerprint on local stderr (persisted per instance in the OS keyring or an owner-only `0600` file; per-session ephemeral X25519 keys still do the encryption). Give that fingerprint to the client bridge out of band via `--pin`. Do not take it from the relay. Rotate the lasting identity key only with `browser-companion-mcp rotate-identity --confirm`.

The only supported way to use relay mode is a pinned client bridge that pins the companion's public key from a local pairing code, fingerprint or QR, or from explicit trust on first use with a confirm. Run `browser-companion-mcp bridge --relay <wss-url> --pin <fingerprint-or-pubkey> [--instance <name>]` (use `--print-client-pubkey` to get the bridge's X25519 key for the companion's `--e2ee-peer-pubkey`, and `--pin <new> --replace-pin` after an explicit `rotate-identity --confirm`). Clients that do not pin the companion key are unsupported and unsafe: a relay could substitute the companion key and decrypt the client's requests. With both pins verified out of band, MCP payloads stay end-to-end encrypted while outer transport metadata (timing, frame sizes, correlation IDs) remains visible to the relay. Never use the relay status field `companionPubKey` as the pin.

The companion prefers `e2ee_v2` (separate keys per direction and an encrypted agent name). During the transition it
still accepts legacy `e2ee_v1` until the session has authenticated an `e2ee_v2` message; after that the session is
pinned to `e2ee_v2` and refuses `e2ee_v1`, including after the key exchange is repeated. Pass `--e2ee-require-v2`
(or set `BCM_E2EE_REQUIRE_V2=1`) to refuse `e2ee_v1` from the first message. It is off by default for now (P).

### Relay disconnects and close codes
After an ordinary disconnect the companion reconnects automatically with exponential backoff (1 s doubling up to 30 s).
These close codes are **permanent**: the companion stops reconnecting, logs `Relay closed permanently`, and exits with code 1.

| Close code | Meaning | What to do |
| --- | --- | --- |
| `4001` | Key revoked / unauthorized | Check `BCM_RELAY_TOKEN`; if the key was revoked, register or issue a new one |
| `4003` | Forbidden | The key is valid but not allowed for this relay route; check the owner/application the key is scoped to |
| `4004` | Invalid endpoint | Check the relay URL path for typos |
| `1008` | Policy violation | The relay rejected the connection under its policy (e.g. protocol or quota rules); check the relay's message and your relay account |

### Stale Browser Connection Errors & Process Recovery

If the companion daemon restarts while an older companion browser is still open (for example, a Firefox window holding an old WebDriver BiDi session), tool calls return a structured `isError: true` JSON payload with:
- `code`: `STALE_BIDI_SESSION`, `CDP_UNREACHABLE`, or `BROWSER_CONNECTION_FAILED`
- `ownedPid`: verified PID of the companion-owned browser (or `null` if not verified)
- `canStopOwnedBrowser` & `recoveryAction`: tells the assistant whether it may call `stop_browser({ browser, force: true })` and retry once (`maxRetries: 1`), or stand down immediately and ask you.

**Safety guarantee:** The companion records only browsers it launched with its own isolated profile directory (in `owned-browsers.json`, mode `0600`) and re-verifies the live process command line against that exact profile path before ever signaling a PID. Your personal browser is never touched.

To opt out of forced stale-process recovery completely, start the server with `--no-process-recovery` or `BCM_PROCESS_RECOVERY=0`.

### Background Window Stacking & Priority Raising on GNOME Wayland (Linux)

On GNOME Wayland, background windows opened by `open_tab` (`focusMode: "background"`, the default) are placed at the **bottom of the desktop window stack** (the last window in stacking order) and kept there as other windows open or focus, instead of being minimised. You can also move any companion-owned window to a specific stack depth with `set_window_stack` (`"top"` / `0`, `"bottom"`, or a 0-based depth from the top).

To enable bottom-of-stack placement, arbitrary stack depth, and automatic cross-browser priority window raising (Firefox, Brave, and Chrome), install or upgrade to the bundled scoped GNOME Shell helper (v3) once:

```bash
npx browser-companion-mcp@beta install-gnome-helper
```

- **Why a one-time desktop log out and log back in is needed:** GNOME Shell on Wayland only scans newly installed local extensions when a Wayland session starts.
- **No reboot or computer restart is required.**
- **GNOME Shell helper v4:** Matches windows by browser PID / process group only (never title alone), unpins a background window immediately when you click or focus it, and disarms `KeepBehind` after catching the single companion-requested window.
- **Fallback when helper v3+/v4 is absent:** If the GNOME helper is not installed, is older than v3, or you are not on GNOME Wayland, `open_tab` with `focusMode: "background"` (and `set_window_stack` with `depth: "bottom"`) automatically falls back to minimising the companion window and reports `window_placement: "minimized_fallback"` and `background_fallback: true`. For `focus_tab`, `browser-companion-mcp` fires a native desktop notification (`org.freedesktop.Notifications`) with zero logoff.
- To remove it later: `npx browser-companion-mcp@beta uninstall-gnome-helper`.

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
   - **Companion restart:** user-session grants made before a companion process restart are orphaned until they expire or are revoked from the extension popup.
5. **Firefox:** returns `"not supported yet"` — Firefox does not allow an extension to attach a debugger to an existing personal tab without restarting Firefox; use the isolated companion Firefox window instead.

## Privacy and security in local mode and relay mode

The same local protections apply in every transport, because they run inside the companion process on your machine before any data is returned.

**Always (every mode)**
- **Dedicated companion profiles only.** The companion launches its own isolated profile (`--user-data-dir`, or `-profile` for Firefox). It never attaches to, reads, or drives your personal browser, cookies, history, saved logins or personal profile; personal profile paths are refused. In earlier releases, when that dedicated profile is held by another running browser or companion, it moves to a numbered slot (`-001` ...), which is also a dedicated companion profile.
- **Windows local debugging port (known gap).** On Windows the Unix-socket holder is not available, so Chromium-family browsers use port mode on `127.0.0.1`. Other programs running as the same user can reach that local debugging port. This remains a known gap on Windows.
- **Attach only to its own browser.** A marker in the companion profile, the live PID and the process command line are checked before attaching, so a personal browser with debugging enabled is never attached to.
- **Strict tab ownership.** Only tabs the companion opened through `open_tab` can be read, driven or closed. Window tools such as `set_window_stack` act only on exclusively companion-owned windows.
- **Privacy stand-off.** On password, MFA/OTP, CAPTCHA/Turnstile, Cloudflare Access and sign-in screens the tab is locked and content reads, screenshots and input are refused until you finish.
- **Loopback-only browser control.** CDP and WebDriver BiDi listen on `127.0.0.1` only.
- **Uploads are scoped.** `upload_file` only reads regular files inside one allowed upload directory (`--upload-dir` / `BCM_UPLOAD_DIR`, or the OS default `browser-companion-mcp/uploads` directory). The active directory is named in the startup log, the tool description, and every rejection.
- **Browser allowlist.** By default only the primary browser is allowed; `--allowed-browsers` / `BCM_ALLOWED_BROWSERS` opts in more.
- **No secrets in logs.** Tokens are read from environment variables, never logged.

**Local mode (`stdio` and `--http`)**
- `stdio` is only reachable by the local MCP client that started the companion.
- Chromium-family browsers default on Linux and macOS to a detached `--remote-debugging-pipe` holder over a private `0700`/`0600` Unix socket + 32-byte token (zero TCP debugging port, browser survives companion restarts; Windows named-pipe holder is not in this release; `--cdp-port` is an opt-in warning that opens a local control port reachable by other local programs; Firefox uses loopback WebDriver BiDi).
- `--http` binds to `127.0.0.1` by default and **always requires** `Authorization: Bearer <token>`, with session caps and idle TTL.
- Each profile folder persists a unique `companionId` (while the server instance lock and profile-slot claim PIDs keep two companions on the same folder apart) and stamps `companionId` + OS process start time on its browsers and pipe holders and confines `screenshot_tab` `savePath` to `<profile>/screenshots` (or `BCM_SCREENSHOT_DIR`). Browser requests from other `Origin` values get `403`.
- `--instance <name>` gives each bot its own profile folder and port, and numbered profile slots keep companions apart when a profile is held.

**Relay mode (`--relay`)**
- The companion connects outbound over `wss://`; cleartext `ws://` is refused off loopback.
- Relay mode always encrypts MCP payloads and requires `--e2ee-peer-pubkey <client-pubkey>` (`BCM_E2EE_PEER_PUBKEY`). `--e2ee` is optional. A missing pin, or `BCM_E2EE=0`, stops startup. The pinned client public key stops a relay from impersonating that client to the companion. The only supported way to use relay mode is a pinned client bridge that pins the companion's public key from a local pairing code, fingerprint or QR, or from explicit trust on first use with a confirm. Run `browser-companion-mcp bridge --relay <wss-url> --pin <fingerprint-or-pubkey> [--instance <name>]` (use `--print-client-pubkey` to get the bridge's X25519 key for the companion's `--e2ee-peer-pubkey`, and `--pin <new> --replace-pin` after an explicit `rotate-identity --confirm`). Clients that do not pin the companion key are unsupported and unsafe: a relay could substitute the companion key and decrypt the client's requests. With both pins verified out of band, MCP payloads stay end-to-end encrypted while outer transport metadata (timing, frame sizes, correlation IDs) remains visible to the relay. Never use the relay status field `companionPubKey` as the pin.
- Relay tokens come from `BCM_RELAY_TOKEN`, not the command line.
## Calling-agent brand labels

The bot cursor badge shows the brand of the AI harness driving the companion. When `--label` / `BROWSER_COMPANION_LABEL` is **not** set explicitly, owned tab title prefixes (e.g. `[Claude]`) and Chromium Tab Group names use the same brand; an explicit `--label` always keeps the tab titles and groups unchanged.

Resolution order (first non-empty wins):

1. Optional `agentName` parameter on `open_tab` (kept for that tab) or `launch_browser` (session default).
2. `X-Agent-Name` request header in `--http` mode (or `agentName` / `headers["x-agent-name"]` metadata on a relay `mcp_request` frame, if the relay forwards it).
3. MCP `initialize` `clientInfo.name` (e.g. `claude-code` -> `Claude`, `cursor-vscode` -> `Cursor`, `grok-bot` -> `Grok`).
4. `--agent-name <name>` or `BCM_AGENT_NAME`.
5. `Agent`.

Known brands: Grok, Codex, Cursor, Claude, Windsurf, Copilot, ChatGPT, Gemini, Cline, Roo, OpenCode, Aider, Continue, Zed, Goose, Kiro. Other names are stripped of HTML/control characters, trimmed, and truncated to 16 characters.

### Tool groups (`--tools`)

`--tools core,forms` (or `BCM_TOOLS` / `BROWSER_COMPANION_TOOLS`) loads only those tool groups. Groups: `core` (<!-- bcm:generated:tool-group-core-count -->22<!-- /bcm:generated --> tools, about <!-- bcm:generated:tool-group-core-tokens -->5131<!-- /bcm:generated --> tokens), `forms` (<!-- bcm:generated:tool-group-forms-count -->4<!-- /bcm:generated --> tools, about <!-- bcm:generated:tool-group-forms-tokens -->801<!-- /bcm:generated --> tokens), `debug` (<!-- bcm:generated:tool-group-debug-count -->5<!-- /bcm:generated --> tools, about <!-- bcm:generated:tool-group-debug-tokens -->1210<!-- /bcm:generated --> tokens), `display` (<!-- bcm:generated:tool-group-display-count -->9<!-- /bcm:generated --> tools, about <!-- bcm:generated:tool-group-display-tokens -->2083<!-- /bcm:generated --> tokens). The default `standard` loads the standard groups plus `end_user_browser_session` (<!-- bcm:generated:tool-group-standard-count -->41<!-- /bcm:generated --> tools, about <!-- bcm:generated:tool-group-standard-tokens -->9335<!-- /bcm:generated --> tokens). `all` is the old name for `standard` and behaves exactly the same. Restricted groups `network_mock` (<!-- bcm:generated:tool-group-network-mock-count -->3<!-- /bcm:generated --> tools, about <!-- bcm:generated:tool-group-network-mock-tokens -->850<!-- /bcm:generated --> tokens) and `user_browser` (<!-- bcm:generated:tool-group-user-browser-count -->3<!-- /bcm:generated --> tools, about <!-- bcm:generated:tool-group-user-browser-tokens -->630<!-- /bcm:generated --> tokens) load only when named. `--tools` saves context; it is not a privacy control, because `core` can still click, type, extract and take screenshots. `--tools` overrides the environment. Unknown or empty group lists stop startup. The choice is fixed at startup; tools outside the loaded groups are hidden from `tools/list` and refused with `tool '<name>' is disabled by --tools configuration`. `browser_status` shows the active groups under `tool_groups`.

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


### Waiting, forms, status, logs, dialogs, files, frames, phone views and recordings

- `wait_for`: wait for a selector state, text, URL change/contains, or the page settling instead of fixed pauses. On timeout it lists met and unmet conditions. While the privacy lock is on, page-content conditions are not checked.
- `set_handover` (`working`, `your_turn`, `clear`) shows an advisory banner on the page; `wait_for_user` waits for the URL to change afterwards.
- `fill_form` fills fields by selector/ref or label and reads back each value. It never submits the form.
- `click`, `type_text`, `press_key` and `navigate_tab` include `pageStatus`. `navigate_tab` / `close_tab` warn about possible unsaved edits unless `force: true`.
- `get_console_logs` and `get_network_logs` read logs of owned tabs only; nothing is returned while privacy-locked, and tokens are redacted.
- `add_network_mock`, `list_network_mocks`, and `clear_network_mocks` let an agent answer matching `http://` / `https://` requests on an owned tab with local test responses (status, headers, body) or block them (for example blocking an image or stubbing an API). Works on Chromium (CDP Fetch) and Firefox (WebDriver BiDi network intercepts). Rules are strictly per-tab, never touch unowned tabs, honour the privacy lock, keep everything local on the machine, and clear automatically when the tab closes.
- If a click opens an alert/confirm/prompt, the result reports `pageStatus.dialogOpen`; use `handle_dialog` to accept or dismiss it.
- `upload_file` only accepts regular files in the allowed upload directory (`--upload-dir` / `BCM_UPLOAD_DIR`, or the OS default). Place or copy files there before uploading. `get_downloads` lists files saved in `<profile>/companion-downloads`; downloads are never opened.
- Refs from `extract_page`: `shadow=<host> >> <sel>`, `frame=<iframe> >> <sel>`, `xframe=<frameId> >> <sel>`.
- `set_emulation` overrides per-tab `location` (`{ latitude, longitude, accuracy? }`), IANA `timezone`, BCP-47 `language`, `color_scheme` (`dark` / `light` / `no-preference` / `system`), `reduced_motion` (`reduce` / `no-preference` / `system`), and `offline` (`true` / `false`) on one owned tab, with `null` or `reset: true` to restore defaults. Chromium supports all six; Firefox WebDriver BiDi supports `location`, `timezone`, `language`, and `offline` and reports `color_scheme` and `reduced_motion` in `unsupported`. Refuses unowned and privacy-locked tabs.
- `set_viewport` emulates phone sizes and `reset: true` restores normal. `recording` saves PNG frames locally and pauses while privacy-locked. `find_element` finds elements by plain description. `screenshot_tab` `region` (`x`, `y`, `width`, `height` in CSS pixels) with `scale` (default 2, up to 4) returns a close-up.
- `record_script` records actions taken in an owned tab as a plain, readable JSON list of steps under `<profile>/scripts` (or `BCM_SCRIPT_DIR`, mode `0600`). Typed text for password/OTP/card fields or any field on a privacy-locked page is never saved and is kept as `"person enters this"`. By default, `keep_typed_text` is false, so typed text is dropped and the step is kept as `"person enters this"` unless recording starts with `keep_typed_text: true`. Private answers (OTP, memorable word, backup and recovery codes, and Welsh or Spanish labels such as "Cod diogelwch" and "Contraseña") stay redacted even when typed text is kept. `wait_for` `url_contains` has secrets stripped the same way as `navigate_tab`.
- `replay_script` runs a saved JSON run script on an owned tab without the AI and stops cleanly at the first step that no longer matches, requires a person to enter sensitive text, or hits a privacy lock, telling you which step stopped and why.
- On most websites, replay stops at each box and waits for a person to type. Clicking, scrolling and moving between pages replay by themselves. Form filling now hides what it typed more often than before.

Firefox's BiDi WebSocket port still listens on 127.0.0.1, but it is useless to other local programs because the holder immediately claims and keeps Firefox's single allowed BiDi session, blocks session.end and session.new from clients, and terminates Firefox if that session ever ends.

---

## Documentation Map (`by rippleweave.com`)

- **Getting Started (Human HTML):** `docs/index.html`
- **API Reference (Separate):** `docs/api.html` (Human) · `docs/API.md` (AI-optimised)
- **Security & Key Exchange:** `docs/security.html` (Human) · `docs/SECURITY.md` (AI-optimised)
- **LLM TL;DR (Markdown):** `docs/LLM_TLDR.md`
- **Integration & Recovery Contract:** `docs/INTEGRATION.md`
- **Replay Scripts:** `docs/replay-scripts.html` (Human) · `docs/replay-scripts.md` (Markdown)
- **Locked Brand & Logo Guide (Final v20):** `docs/brand.html` (Human) · `docs/BRAND.md` (AI-optimised)

If the relay connection drops while the bridge is waiting for an answer, the bridge exits and writes a JSON-RPC error for each request it had already sent and not yet answered: code `-32004`, `data.code` `outcome_unknown`. The message says the outcome is unknown, the action may have run, and the page state should be checked before retrying. No answer does not mean the action did not run.
