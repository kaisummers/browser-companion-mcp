# Changelog

All notable changes to `browser-companion-mcp` are documented here.

## [0.6.0-beta.1] - unreleased

Beta release for npm's `beta` tag. Testers: `npx -y browser-companion-mcp@beta`. npm `latest` stays on `0.2.0`. See [known issues](docs/KNOWN-ISSUES.md) before installing, especially on Windows and macOS.

### Upgrading to 0.6.0-beta.1

The same notes are in the [upgrade guide](docs/release/beta1-upgrade.md) ([HTML version](docs/release/beta1-upgrade.html)).

This upgrade changes which tools Browser Companion MCP offers when it starts, and what it saves when it records a script. If you are happy with the safer defaults, start the companion as usual without `--tools` and record your scripts as usual.

#### Tool groups

A tool group is a set of related tools that the AI assistant can use. The default group is now named `standard`, and `all` still works as an old name for `standard`. Neither one turns on the two hidden groups below, so `all` does not mean every tool.

Five tools are hidden by default. Hidden tools don't appear in the assistant's tool list, and the companion refuses to run them.

- **`network_mock`** lets the assistant pretend a website returned a different response, or block the website's requests, which is useful for testing. It hides three tools: `add_network_mock`, `list_network_mocks` and `clear_network_mocks`. It is hidden because fake or blocked responses change how a page behaves, and you could mistake those changes for what the real website does.
- **`user_browser`** lets the assistant ask to use tabs in the operator's personal browser and, once the operator agrees, act on those tabs. It hides two tools: `request_user_browser_session` and `user_browser_tab_action`. It is hidden because a personal browser can contain signed-in accounts and private pages, so the operator should choose when to offer this access.

`end_user_browser_session` is always available, whatever groups you choose, so the assistant can always end a session in a personal browser.

##### Turn on a hidden group

The operator chooses the groups when starting Browser Companion MCP. Add the `--tools` command-line option, followed by the groups, separated by commas. Include `standard` to keep the usual tools.

To keep the usual tools and add simulated network responses:

```bash
npx -y browser-companion-mcp@0.6.0-beta.1 --tools standard,network_mock
```

To keep the usual tools and add access to the operator's personal browser:

```bash
npx -y browser-companion-mcp@0.6.0-beta.1 --tools standard,user_browser
```

To turn on both hidden groups:

```bash
npx -y browser-companion-mcp@0.6.0-beta.1 --tools standard,network_mock,user_browser
```

If your assistant starts the companion itself, add two items to its argument list: `"--tools"` and, for example, `"standard,network_mock"`. If you use only `--tools network_mock` or `--tools user_browser`, the standard tools are not loaded.

The choice is fixed when the companion starts. Restart it to change the groups, and remove the option to return to the default. You can also set the `BCM_TOOLS` environment variable to the same comma-separated list. `--tools` takes priority over that variable.

#### Replay recording

A recording saves browser actions as a script that the companion can repeat later. By default, anything typed during a recording is left out of the saved script. Typed text is saved only if you start the recording with `record_script` and set `keep_typed_text: true`. Before sharing a recording that keeps typed text, check what it contains.

Boxes we recognise as private, and boxes we can't be sure about, are left out. No check is perfect, so read a recording before you share it.

On most websites, replay stops at each box and waits for a person to type. Clicking, scrolling and moving between pages replay by themselves. Form filling now hides what it typed more often than before.

### Included (from staging `c9323950`)

**Relay and encryption**
- **Breaking change:** relay mode always uses end-to-end encryption with a pinned client key, with no off switch. Set `--e2ee-peer-pubkey <client-pubkey>` or `BCM_E2EE_PEER_PUBKEY`, and remove `BCM_E2EE=0` if it is set. Local stdio and HTTP are unchanged.
- **Lasting identity key and pinned bridge:** each companion keeps an Ed25519 identity key, in the OS keyring when available. `browser-companion-mcp bridge` connects local MCP clients through the relay and checks that key. A mismatch fails closed.
- **Relay key store:** per-instance Linux Secret Service storage, with a lock check that does not prompt, command timeouts and absolute command paths.
- **E2EE v2:** separate keys for each direction and replay protection. Legacy `e2ee_v1` is deprecated; (P) support ends on 31 March 2027.
- Relay requests from different agents are isolated. Relay waits are capped and HTTP session cleanup is hardened.

**Privacy**
- The privacy lock is enforced for dialogs and viewport changes, and brief appearances of password fields are detected.
- `upload_file` is confined to one allowed directory.

**New tools**
- `find_element` finds elements by description, and `screenshot_tab` can capture a zoomed region. GIF and MP4 export are deferred.
- `set_emulation` sets location, time zone, language, colour scheme, reduced motion and offline mode per tab.
- `add_network_mock`, `list_network_mocks` and `clear_network_mocks` mock or block requests per tab.
- Opt-in access to granted tabs in your own browser with `request_user_browser_session`, `user_browser_tab_action` and `end_user_browser_session`. Each companion's user-session connection is isolated, and grant status is reported live.
- The cursor and hand-over banner show the controlling agent's icon.

**Platforms and fixes**
- **Windows pipe holder is opt-in:** `--windows-pipe-holder` or `BCM_WINDOWS_PIPE_HOLDER=1`. Off by default.
- Windows uses a randomly chosen loopback debugging port by default, and Windows and macOS process and path handling were improved.
- Firefox WebDriver BiDi fixes for geolocation, console capture, viewport and empty browsers.
- Foreground windows on GNOME Wayland are raised through GNOME Focus Helper v6, and an outdated helper is reported.
- Console capture in companion-launched windows is lazy: it turns on only when console logs are requested on an unlocked tab.
- The bundled extensions and their version checks are packaged together. The bundled browser extensions remain at version `0.5.0` (P).
- Documentation and branding updates.

### Additional changes in this release

- **Browser reuse:** `launch_browser` reuses a running browser only when it matches the requested browser, and rejects unsupported browsers such as Safari.
- **Tool groups:** `--tools` chooses which tool groups load at startup. The default group is `standard`. Restricted `network_mock` and `user_browser` groups load only when named. Legacy tool registration is disallowed.
- **Firefox tests:** fixes Firefox geolocation revocation and the dialog privacy test.
- **Generated documentation:** a release manifest built from the server supplies versions, tool counts and installation details in the documentation and registry metadata.
- **Verification pages and GNOME focus:** verification pages get no labels, and GNOME Focus Helper improves priority windows on GNOME Wayland.
- **Browser and host checks:** the launcher refuses to reuse a different browser, privacy checks handle trailing DNS dots, and invalid `--deny-sites` rules stop startup with an error naming the rule.
- **Closed shadow roots:** the privacy lock reads a browser-side snapshot, including closed shadow roots, before content tools run.
- **Launch path allowlist:** `launch_browser` accepts only allowed installed browsers or the binary configured by the operator. Writable browsers are not supported in beta.1. The `--allow-writable-browser` flag and the `BROWSER_COMPANION_ALLOW_WRITABLE_BROWSER` environment variable are rejected with an error. Use a system-installed browser, or `--browser` with a system-owned binary.
- **Replayable scripts:** `record_script` and `replay_script` save and repeat browser actions as JSON scripts.

### Known limitations

- **Human checks:** unresolved. This limitation came in with 0.5.0, when the private control pipe was added. Chrome and Brave report that the browser is controlled by a program when started with the control pipe. The companion does not hide automation. "This check often refuses a browser that a program controls. Open this address in your own browser."
- Writable browsers are not supported in beta.1. The `--allow-writable-browser` flag and the `BROWSER_COMPANION_ALLOW_WRITABLE_BROWSER` environment variable are rejected with an error. Use a system-installed browser, or `--browser` with a system-owned binary.
- **Background scrolling:** Scrolling a page that isn't in front can time out. Bring it to the front first (focus_tab), then scroll.
- **Two companions:** If you run two companions, give both the same never-visit list.
- **Very large pages:** Very large pages (over about 50,000 nodes) are locked.
- **Password boxes that disguise themselves.** The companion locks a page when it sees a password box, including when you press "show password". If a page turns its own password box into ordinary text the moment it is made, the companion can miss it. A screenshot, a script the assistant runs on the page, or the page's own console messages could then show what is in it, to the page and to the assistant. Reading the page normally still hides it. We are working on this. Until then, don't let an assistant use a page you don't trust with your passwords.
  <!-- Space for an additional Firefox sentence, pending confirmation. -->
- **Snap Firefox:** Not checked in this beta.

### Additional details: browser reuse

### Fixed
- `launch_browser` rejects unsupported browsers, such as Safari, with an error listing the supported browsers. It reuses a running browser only when it matches the requested browser. If a different browser's binary path is requested, it returns an error instead of silently using the running browser.

### Additional details: browser and host checks

### Security
- `browser-companion-launch` refuses to reuse a running browser that differs from `--browser`.
- Privacy checks recognise sensitive hosts with a trailing DNS dot, and the companion and user-session bridge match Google reCAPTCHA hosts exactly or by dot suffix.
- Both the companion and the user-session bridge extension enforce --deny-sites with or without one trailing DNS dot, for host, wildcard and URL rules.
- Both deny-sites checks refuse hosts with empty labels, and configuration canonicalises deny rules or rejects invalid ones.
- Upgrade note: these --deny-sites rules were accepted before and now stop the companion at startup with exit status 1: a host followed by a path (`bank.test/login`), a host followed by a port (`bank.test:443`), a wildcard scheme (`*://bank.test/*`), and rules with a user-information prefix (`user@bank.test`, `https://user@bank.test/`), as well as hosts with empty labels. Replace them with a host (`bank.test`), a subdomain wildcard (`*.bank.test`), or an HTTP(S) URL without user information; the startup error names the rule and the reason. For a URL containing user information, remove the `user:pass@` part and keep the host: for example, change `https://user:x@bank.com/` to `https://bank.com/`.
- The previously accepted rule `*.` no longer blocks sites written with a trailing dot; use a host rule such as `bank.test`, which blocks both `bank.test` and `bank.test.`.

### Additional details: launch_browser path allowlist

### Security
- `launch_browser` applies `--allowed-browsers` to binary paths as well as browser keys. Custom executables are accepted only if they match the binary the operator configured with `--browser` or `BROWSER_COMPANION_BIN`, comparing canonical paths.
- `launch_browser` path requests launch the canonical realpath and re-check the authorized device and inode before direct and pipe-holder spawns. Linux then verifies the started process before CDP or BiDi commands. Wrapper scripts are accepted only with their recorded interpreter and script path or a recorded static target; Firefox may use its recorded `firefox-bin`.
- A configured binary is classified by its full canonical path, so `<dir>/chromium/chrome` stays chromium; the configured symlink's own name never decides the family. Browser paths outside the known install locations remain refused, and the error tells the operator to use `--browser`.
- Executable identity is verified on every launch path: explicit path, browser key, default and secondary launches, in both direct and pipe-holder spawns.
- On Linux, a native browser binary (including Firefox's firefox-bin, which is executed directly instead of through the firefox launcher) is started through the open file descriptor that was checked (/proc/self/fd/N), so swapping the name in between changes nothing. Known launcher scripts for Google Chrome, Brave and Chromium are skipped: Browser Companion starts the native browser binary next to the script (or the known distribution Chromium binary) through its checked file descriptor, and sets CHROME_WRAPPER and CHROME_VERSION_EXTRA. Other wrapper scripts start by name and only when they are system-owned. A mismatch kill stops the browser and the descendants it can still find in the process tree, including connected children that called setsid, as well as reparented descendants that still carry the per-launch environment token. When a systemd user manager is available, the browser is also placed in a transient user scope, and a mismatch kill stops that scope, which also covers descendants in that scope that cleared the token. Without a systemd user manager, or if creating the scope fails, a detached descendant that cleared the token can survive. Descendants that left before the scope was attached, or that moved to another cgroup, may also survive.
- On Linux, a launch is refused when the browser file, a wrapper's interpreter, the Firefox firefox-bin, or any parent directory up to / can be modified by the running user. Writable browsers are not supported in beta.1. The --allow-writable-browser flag and the BROWSER_COMPANION_ALLOW_WRITABLE_BROWSER environment variable are rejected with an error. Use a system-installed browser, or --browser with a system-owned binary.  This refusal is off on macOS until it has been tested there, and is not applied on Windows. A refused path tells the operator to use a system-installed browser or --browser with a system-owned binary.
- After a mismatch kill, a temporary profile (under the OS temp directory) is deleted; a persistent profile is marked tainted and later launches refuse it with a warning that it may have been exposed, until the operator checks it and removes the profile or its browser-companion-profile-tainted marker.
- A symlink is also refused when this user can replace it, that is when the folder containing the symlink can be modified by this user. The post-spawn identity check is repeated once when CDP or BiDi first answers, or when that wait times out, so a checked ELF that later replaces its own image is killed and the profile is tainted. Known Low: the checked fd stays open in the browser because exec through /proc/self/fd/N needs that fd to remain open; setting FD_CLOEXEC on it makes that exec fail with ENOENT. The post-spawn identity check is Linux-only; it is a no-op on Windows and macOS.
- With `--remote-debugging-pipe`, Chromium inherits the CDP pipe fds 3 and 4 at spawn, before the post-spawn identity check. A swapped process could see those fds before it is killed; it is killed before any CDP command is sent.

### Additional details: privacy lock

### Security & Known Behaviour
- **Closed-shadow privacy lock:** `reconcilePrivacy` consults the browser-side pierced DOM snapshot (including closed shadow roots) before content tools run, ties privacy locks to the committed document (so same-document `location.hash`, `pushState`, and `replaceState` changes never release a lock), and retries incomplete/loading snapshots within a bounded 4-attempt / 2 s limit while requiring a stable final read.
- **Known behaviour (fail-closed privacy snapshot limits):**
  - Pages with more than 50,000 DOM nodes always lock.
  - An `<object>` with a `data:` URL, no `type` attribute, and a missing/unloaded page stays locked.

### Additional details: encrypted connections

### Changed
- `replay_script` acts only on the script start address, its own `navigate_tab` addresses, and an optional `sites` list noted while recording. Anywhere else it stops, whatever `stop_on_error` says.
- typed text is not saved unless recording starts with `keep_typed_text: true`. The default is false. Private answers are redacted, including OTP, memorable word, backup and recovery codes, "Cod diogelwch" and "Contraseña". Secrets in `wait_for` `url_contains` are stripped the same way as `navigate_tab`.
- **Replay fixes:** relay replay stops before the relay time limit and reports the next step; recording says so when it drops steps after 500; the `bcm.ever_password_elements` mark is no longer placed on the page global.
- **Breaking change in relay mode:** relay mode always uses end-to-end encryption with a pinned client key. There is no off switch and no sunset. `--relay` without `--e2ee` works when `--e2ee-peer-pubkey` or `BCM_E2EE_PEER_PUBKEY` holds the MCP client's public key. A missing pin stops startup. `BCM_E2EE=0`, `false`, `no` or `off` is refused at startup. `--no-e2ee` is not a flag and is rejected as an unknown argument. Local stdio and HTTP are unchanged.
- Upgrade: pass `--e2ee-peer-pubkey <client-pubkey>` or set `BCM_E2EE_PEER_PUBKEY`. Remove `BCM_E2EE=0` if it is set. `--e2ee` may stay but is no longer required.
- **Lasting companion identity key & `e2ee_kx_v2` handshake:** each companion instance now persists a lasting Ed25519 identity key (stored in the OS keyring via the secret-service backend when available, otherwise an owner-only `0600` file inside a `0700` directory; per-session ephemeral X25519 keys still perform ECDH encryption). In `key_exchange` frames, the companion signs its ephemeral X25519 public key with its lasting Ed25519 identity key (`kx_v: "e2ee_kx_v2"`, `identityPubKey`, `identitySig` — additive on the wire, required by the bridge). At relay startup the companion prints its lasting identity public key and grouped SHA-256 fingerprint on local stderr only. Rotation requires explicit confirmation via `browser-companion-mcp rotate-identity --confirm`.
- **Bridge handshake & lifecycle hardening:** each bridge connection now generates a fresh 32-byte `clientNonce`, the companion generates a fresh 32-byte `companionNonce`, both mix `SHA-256("bcm-e2ee-kx-v2-salt" || clientNonce || companionNonce)` into HKDF key derivation (fixing bridge-restart lockout B1 and cross-restart response replay B2), and the companion's `e2ee_kx_v2` Ed25519 signature covers `(domain, kx_v, e2ee_version, identityPubKey, ephemeralPubKey, clientPubKey, clientNonce, companionNonce)`. The bridge strictly requires `e2ee_v2` with no `e2ee_v1` downgrade (B4), fails closed cleanly when the relay socket drops after verification (B3), decodes stdin with a streaming `StringDecoder("utf8")` across chunk boundaries (B5), pauses the handshake timeout during human TOFU confirmation and guards against post-close pin writes (B6), writes an owner-only `companion-identity-key.keyring` marker to refuse silent fallback when a keyring-stored identity key is temporarily unavailable (B7), restricts `looks_locked` to non-zero `stderr` so instances named `unlocked`/`blocked` start cleanly (B8), and strips control/ANSI characters before logging untrusted relay error frames (B9).
- **Pinned local stdio MCP client bridge:** added `browser-companion-mcp bridge --relay <wss-url> --pin <fingerprint-or-pubkey> [--instance <name>]` as the only supported way to use relay mode. Verifies the companion's `e2ee_kx_v2` signature against the local pin, stores the pin in an owner-only `0600` per-instance file, persists the bridge's X25519 client keypair (`--print-client-pubkey` for companion `--e2ee-peer-pubkey`), ignores relay `companionPubKey`, requires explicit `/dev/tty` confirmation for `--trust-on-first-use`, requires `--pin <new> --replace-pin` for out-of-band rotation, and fails closed on mismatch or plaintext frames. With both pins verified out of band, MCP payloads are end-to-end encrypted; outer transport metadata (connection timing, frame sizes, correlation IDs) remains visible to the relay.

- **Relay session binding and identity rotation:** the companion remembers which greeting a request arrived under and drops that request's answer, or its error, if the session keys have changed since (B10), so a slow answer for a bridge that has gone cannot be delivered to a restarted bridge that reused the same request number. Once a client public key has greeted with a `clientNonce`, the companion refuses a later greeting from that key without one, so the relay cannot choose the salt and revive a held-back request (B11). This memory lasts while the companion process runs; its ephemeral key is new after each start. The owner-only keyring marker is also written when an existing identity key is found in the OS keyring, not only when the key is created (rest of B7). `rotate-identity --confirm` refuses to rotate while that marker says the key is in the OS keyring and the keyring cannot be reached, so a replaced key cannot come back when the keyring returns (B12). The duplicate `input.off("end")` in the bridge was removed.
- **Unknown outcome after a dropped relay connection:** if the relay connection ends while a request that the bridge has already sent is still unanswered, the bridge writes one JSON-RPC error for each such request id before it exits. The error code is `-32004`, `data.code` is `outcome_unknown`, and the message says: "The outcome is unknown: the connection ended before the answer arrived, and the action may have run. Check the page state before retrying." A missing answer does not mean the action did not run. Requests that were answered are not reported again. Requests still queued before verification were never sent, so they are not reported as unknown.

### Security
- Errors after decrypting a relay request return only the fixed code `invalid_request` or `internal_error`. A request that fails authentication or decryption returns `E2EE_DECRYPT_FAILED`. These error frames never include exception messages or plaintext. When possible, the error frame also carries an encrypted `e2ee` envelope (same AAD as `mcp_response`, containing `{"code": ..., "detail": ...}`). If encryption fails, only the fixed code is sent.

### Deprecated
- Legacy `e2ee_v1` is deprecated. (P) Support ends on **31 March 2027**. Until then it remains accepted for compatibility, unless `--e2ee-require-v2` is set or the session has already authenticated `e2ee_v2`. Move clients to `e2ee_v2`; a later release will remove `e2ee_v1`. The first authenticated legacy request for each relay client writes a deprecation warning to local stderr only.

### Additional details: key storage

### Fixed
- Relay API key store: check Secret Service lock state without unlocking, stop and kill external commands after 4 seconds, and run secret-tool only from `/usr/bin/secret-tool` or `/usr/local/bin/secret-tool`. If the lock state cannot be checked, secure storage is treated as unavailable.

### Additional details: foreground windows

### Added
- Relay API key store foundation: Linux Secret Service storage via `secret-tool`, one key slot per companion instance, availability probe that does not read the stored key, a locked-keyring result that is remembered for the process, and separate errors for an empty, whitespace, or overlong key. Not wired into start-up or a `connect` command yet.
- Find elements by description: new `find_element` tool matches a plain description against `extract_page` data (labels, text, placeholders, roles) locally, returns ranked selectors usable by `click`, `type_text`, `fill_form` and `wait_for`, and says when nothing matches. No model or network call. Field values are never returned. Refused while the privacy lock is on.
- Region zoom screenshots: `screenshot_tab` accepts an optional `region` (`x`, `y`, `width`, `height` in CSS pixels) and `scale` (default 2, up to 4). Chromium renders the clip at that scale; Firefox clips with WebDriver BiDi and the PNG is scaled locally inside the companion, with no external program. Same privacy lock rules as full screenshots.
- GIF/MP4 export of recordings is deferred: the earlier export depended on an external ffmpeg program and Linux font paths, which is not reliable across Windows and macOS.

### Fixed
- **Chromium console replay after a transient private field:** Lazy CDP `Runtime.enable` replays console messages from earlier in the document. An intervening privacy flush could already have consumed `PRIVACY_WATCH_SCRIPT`'s sticky `seen` flag, so a secret logged while a transient password field was present was kept when `get_console_logs` later replayed it. The watcher now records when a private interval ended, and pending console entries (and network requests, including late Firefox BiDi events) emitted at or before that time are dropped even if the later probe reports `seen: false`. Entries with no emission time are dropped fail-closed. Benign logs after the private interval, and after a fresh top-level navigation, are still captured. `Runtime.enable` stays lazy. Review follow-up: the private-interval cutoff is now companion-authoritative. When a probe reports a private field now or seen since the last probe, the cutoff is at least the companion's own clock, and a supplied `private_until_ms` that is not a positive finite number is treated as tampering and fails closed while no cutoff is stored yet, so a page that overrides `Date.now` or rewrites the watcher's `cleared_at` can no longer suppress the cutoff. Later clean probes do not advance the cutoff, so benign logs after the private interval are still captured. The watcher also runs in a Chromium isolated world / Firefox BiDi sandbox, which the page cannot reach, so deleting the main-world watcher state no longer hides a transient light-DOM password field. The main-world watcher is kept because an isolated realm cannot hook the page's `Element.prototype.attachShadow`, and a late open shadow root would otherwise go unobserved. Delta #2 review follow-up: the main-world watcher no longer uses `Symbol.for`. Its slot and brand are per-companion-session random keys, and once a document has been probed a missing slot fails closed. The watcher is also installed at document start, before page scripts can save the native `Element.prototype.attachShadow`. Closed shadow roots that page script cannot see, including declarative `<template shadowrootmode="closed">` and roots created through a pre-saved `attachShadow`, are detected from the browser side (CDP `DOM.getDocument` with `pierce: true` on Chromium, BiDi serialization with `includeShadowTree: "all"` on Firefox) without enabling `Runtime`. A Firefox `fragmentNavigated` hash change stays on the same document and no longer clears the private-interval cutoff. Delta review follow-up: the main-world watcher keeps its sticky state and observed shadow roots in a closure held by a non-configurable, non-writable, non-enumerable symbol slot, so deleting or overwriting `window.__bcmPrivWatch` can no longer reset it; the `attachShadow` hook observes closed shadow roots as well as open ones. Page-supplied private-interval times are capped at the companion clock plus 1 s, a clean probe never extends the cutoff into the future, and a main-frame navigation clears the previous document's cutoff, so a huge page `Date.now` can no longer blind console capture.
- **Per-companion user-session IPC isolation & opaque tab handles:** `NativeIpcServer` and `NativeIpcClient` now authenticate every companion with its unique `companion_id` and an in-memory 256-bit `companion_secret`, preventing same-user companions from impersonating each other. Grants, `browser_status`, `wait_for_approval`, `user_browser_tab_action`, and `end_user_browser_session` are bound to the owning `companion_id` and `agent_id`, and granted tabs use unguessable opaque handles (`utab_<32 hex>`) instead of raw sequential tab IDs.
- **Live native-host grant status, approval return, and `0755` wrapper installer:** `browser_status` now queries the native host's scoped `get_status` IPC op and returns `grant_id` and opaque `granted_tab_handles`/`granted_tabs`; `request_user_browser_session` supports `wait_for_approval: true` and `wait_for_user_browser_session`. `install-native-host` now writes an owner-only `0755` wrapper script (fixing standard umask-002 `0775` npm installs), validates target and ancestor permissions with actionable `chmod` remediation steps, supports `--browser chrome|brave|edge|chromium|all`, and pairs with `uninstall-native-host`.
- **Firefox WebDriver BiDi staging fixes & dialog race guard:** mapped `Browser.grantPermissions` / `Browser.setPermission` onto BiDi `permissions.setPermission` so `set_emulation` geolocation grants permission and resolves `getCurrentPosition`; fixed same-millisecond BiDi console deduplication so initial-load `console.warn` / `console.error` are never dropped; added a bounded fallback on `browsingContext.setViewport` to avoid 30s timeouts on headed narrow-window viewports (`iphone-se`); fixed empty-browser shutdown when closing the last owned Firefox tab; hardened `handle_dialog` against brief `Page.javascriptDialogOpening` arrival races.
- **GNOME Focus Helper v6 runtime version check:** `browser_status` and `open_tab` now probe `org.gnome.Shell.Extensions.BrowserCompanionFocus.Ping` against bundled v6 and emit a clear upgrade warning (`browser-companion-mcp install-gnome-helper` + GNOME Wayland logout/login note) when an older helper is loaded.
- **Headless `focus_tab` guard & docs sync:** `focus_tab` never calls OS window-raise in headless mode and always reports `windowRaised: false` (`raiseMethod: "headless"`). Synced `docs/API.md` (44 tools including `set_emulation`) and `docs/HELP.md` (`--http` refuses to start without an explicit bearer token).
- **Packaged extensions & version checks:** synced and exposed runtime versions for User Session Bridge (`v0.5.0`, pinned ID `phphcmpmnkimbbbcagdljajjfmmhanfp`, shown in popup + `browser_status` with host-vs-extension mismatch warning), Tab Groups MV3 helper (`v0.5.0`), and GNOME Focus Helper (`v6`). Added `npm run pack:extensions` (`scripts/pack-extensions.mjs`) and repeatable staging playbook (`npm run test:staging-playbook`).
  - **Companion restart and user-session grants:** user-session grants made before a companion process restart are orphaned until they expire or are revoked from the extension popup.
  - **Upgrading from 0.5.0 unpacked User Session Bridge:** load the new unpacked/extracted `user-session-bridge-v0.5.0` folder in `chrome://extensions` / `brave://extensions` (or reload in place); the pinned manifest `"key"` preserves the exact extension ID `phphcmpmnkimbbbcagdljajjfmmhanfp`, and `browser-companion-mcp install-native-host --browser all` updates all manifests cleanly. To remove, run `browser-companion-mcp uninstall-native-host --browser all` and remove the extension in the browser.
- **Privacy lock on `handle_dialog` actions and `set_viewport`:** `handle_dialog` with `accept` or `dismiss` and `set_viewport` (including `reset`) now enforce the privacy lock and refuse a privacy-locked tab with `PrivacyStandOffError`. `handle_dialog` without an action stays metadata-only and hides the dialog message and default prompt while the tab is locked. While a JavaScript dialog is open, a sensitive URL still engages the privacy lock without running page scripts, so the check cannot hang behind the dialog. A dialog that opens before the current document has passed a clean DOM privacy check fails closed, so dialog text stays hidden and `handle_dialog` actions, `set_viewport` and `set_window_bounds` are refused. `set_window_bounds` now refuses a privacy-locked tab. `buildPageStatus`, `wait_for` and `handle_dialog` metadata redact a stored dialog through one shared helper whenever the tab is locked or unverified.
- **Dialog privacy for subframe and post-load password fields:** While a JavaScript dialog is open, dialog text is shown and `handle_dialog` actions, `set_viewport`, `set_window_bounds` and `set_window_stack` are allowed only when the tab is not privacy-locked, the current document already passed a clean DOM privacy check with no unchecked child frames, and a fresh dialog-time check is clean. Otherwise the dialog text is redacted and those actions are refused. Firefox runs the boolean DOM check live while the dialog is open, in a BiDi sandbox (`bcm_privacy`) that page script cannot override, and also inspects closed shadow roots through browser-side BiDi node serialization (`includeShadowTree: "all"`), failing closed on errors. Chromium blocks DOM inspection while a dialog is open, so the companion takes a browser-side CDP snapshot (`DOM.getDocument` with `pierce: true`, including closed shadow roots and same-origin child frames) after a clean check and tracks CDP DOM mutation events; a dialog is treated as clean only while that baseline is still verified and no mutation that could add a sensitive field has arrived. Out-of-process child frames, scan errors and load-time dialogs fail closed. No page-world script or page-observable request is used. `set_window_stack` now refuses a privacy-locked tab.
- **E2EE v2 session ratchet and v2-only switch:** Once a relay E2EE session authenticates any `e2ee_v2` envelope, the session is pinned to `e2ee_v2` (`seen_v2`) and any later `e2ee_v1` envelope is rejected before decryption and never answered as `e2ee_v1`; the pin survives repeated key exchange (re-key). New `--e2ee-require-v2` flag and `BCM_E2EE_REQUIRE_V2` (`1`/`true`/`yes`) reject `e2ee_v1` from the first frame. Default stays off (P) while `e2ee_v1` fallback remains during the transition, with the `e2ee_v1` sunset aligned to the 28 Dec 2026 relay E2EE sunset window (2 releases or a fixed month, to be confirmed).
- **E2EE v2 directional keys, monotonic replay floor, and encrypted agent name:** Added `e2ee_v2` in `src/e2ee.ts` and `src/relay.ts` with separate HKDF-SHA256 keys per direction (`client_to_companion` and `companion_to_client`), public-key-bound HKDF salt (`companion_pub || client_pub`), mandatory structured delimiter-safe AAD (`e2ee_v2|<dir>|<type>|<id>`), all-zero / low-order X25519 peer key and shared-secret rejection, a bounded `2^32` monotonic send counter that fails closed on exhaustion, a non-forgetting sliding-window replay floor (covering both `e2ee_v2` and `e2ee_v1` so counters older than 10,000 messages remain permanently rejected), and encrypted inner `agent_name` payloads (ignoring plaintext outer `agentName` on `e2ee_v2`). Legacy `e2ee_v1` compatibility remains enabled by default during coordinated relay rollout (disable with `e2eeRequireV2: true`).
- **Cross-agent relay request isolation:** `RelayMcpTransport` now assigns each dispatched JSON-RPC request a unique internal request ID (also used to scope per-request relay `X-Agent-Name` metadata) and restores the caller's exact original `id` (preserving number vs string type) on the reply. Concurrent agents sharing the same caller JSON-RPC ID (for example both using `id: 1`) can no longer overwrite each other's pending response, receive each other's page data, or time out, and late responses after a timeout are dropped instead of broadcast as `mcp_notification`.
- **Transient password-field privacy watcher:** `PRIVACY_WATCH_SCRIPT` in `src/privacy.ts` now stores a check function instead of a one-time IIFE result, so `MutationObserver` and `focusin` callbacks re-run the boolean privacy check between probes and mark `seen: true` when a sensitive field appears and disappears before the next poll (dropping console/network logs and recording frames captured during that window).
- **Relay wait cap & cancellation:** In `--relay` mode, blocking wait tools (`wait_for_privacy_release`, `wait_for`, `wait_for_user`) are now capped safely below the 60 s relay dispatch timeout (50 s) so callers receive a structured timeout reply instead of the relay timing out while polling continues in the browser; `RelayMcpTransport.dispatch` also emits an MCP `notifications/cancelled` notification if a dispatch timeout occurs. Direct stdio and HTTP transports keep their full wait bounds.
- **HTTP session cleanup & post-body cap check:** `startHttpServer` now re-checks `sessions.size + pending_opens >= max_sessions` after reading the request body so concurrent first requests cannot race past `maxSessions`, and closes any uninitialized `McpServer` and `StreamableHTTPServerTransport` in a `finally` block on both new-session and recovery paths.
- **GNOME Wayland foreground opens:** `open_tab` with `focusMode: "foreground"` or `focus: true` now asks the GNOME Shell Focus Helper to activate the window on GNOME Wayland, both for a new window and for a new tab in an existing window. Before, only `focus_tab` did this, so a foreground open relied on the browser's own activation request, which GNOME refuses with the "Window is ready" notification and a shaking dock icon. The result reports `window_raised` and `raise_method`. Background opens never call `ActivateWindow`.
- **PID unknown:** GNOME Shell Focus Helper v6 lets `ActivateWindow` fall back to WM_CLASS only when the PID is 0 and the second argument is exactly one lowercase allowlisted browser token (`brave`, `chrome`, `chromium`, `edge`, `vivaldi`, `opera`, `firefox`), matched against an exact set of that browser's WM_CLASS values. Any other string, including a page title or a display name, is rejected without scanning windows. A non-zero PID matches only windows of that PID (or its process group) and never falls back to WM_CLASS; the companion no longer retries a missed PID with PID 0, so an unowned window is not raised. With PID 0, if the matching windows belong to more than one process, the helper refuses. The companion sends only the exact browser token (never a page title) to `ActivateWindow`, and sends no title to `SetWindowStack`. `ActivateWindow` returns `(activated, matched_by)` (`pid`, `token`, or empty) and `SetWindowStack` returns an empty matched-title field, so no window title is returned to session-bus callers. Title-only matching stays removed, and `SetWindowStack` stays PID-only. The companion retries a missed activation briefly while a new window maps. Re-run `install-gnome-helper` and log out and back in to load helper v6.
- GNOME helper calls now run `/usr/bin/gdbus` by absolute path.
- Companion-launched windows no longer use eager console capture or add labels on verification pages. CDP `Runtime.enable` is no longer sent when a tab is attached; console capture turns it on only for an explicit `get_console_logs` on an unlocked tab and turns it off again afterwards (earlier messages are replayed by Chromium and de-duplicated). Privacy-locked and verification pages never get `Runtime.enable`, and they get no main-world label injection: no title prefix, title observer, padlock or hourglass favicon. If a tab was labelled before the lock engaged, those BCM artefacts are removed. The privacy lock still blocks all AI read, screenshot and input tools on those pages. Launch flags were checked and contain no `--enable-automation`.

- Companion-launched windows no longer use eager console capture or add labels on verification pages. CDP `Runtime.enable` is no longer sent when a tab is attached; console capture turns it on only for an explicit `get_console_logs` on an unlocked tab and turns it off again afterwards (earlier messages are replayed by Chromium and de-duplicated). Privacy-locked and verification pages never get `Runtime.enable`, and they get no main-world label injection: no title prefix, title observer, padlock or hourglass favicon. If a tab was labelled before the lock engaged, those BCM artefacts are removed. The privacy lock still blocks all AI read, screenshot and input tools on those pages. Launch flags were checked and contain no `--enable-automation`.

### Known limitations
- **Human checks:** Cloudflare human verification still fails when the browser starts with `--remote-debugging-pipe`, because Chrome and Brave set `navigator.webdriver = true` from launch. This limitation came in with 0.5.0, when the private control pipe was added (commit b665c3f). The companion does not hide automation. Open the page in your own browser to complete the check.

### Security
- **Native messaging fixes:** The `--native-host` process tracks `policy_loaded` and, on `host_hello`, only sends `configure` with `policy_loaded: true` when the published deny-sites file loaded cleanly; otherwise it sends `policy_loaded: false`. The extension marks deny-sites configured only when `msg.policy_loaded === true`, and resets to unconfigured (user-tab commands blocked) otherwise, so a missing or unreadable deny-sites file can no longer fail open. The extension now uses the host-approved `expires_at` from `approve_session_result` instead of the popup `ttl_seconds`, and detaches and refuses if it is missing, invalid, or already past. `end_user_browser_session` falls back to the local manager only when the native host is unavailable; an `ok: false` reply, timeout, or unexpected close returns `ok: false`.

### Security
- **Native messaging security fixes:** The extension now implements the fixed internal `privacy_check` operation used by the host before user-tab actions, while keeping its own fail-closed pre-command privacy gate. Chrome/Brave/Edge native-host launches (`chrome-extension://<pinned-id>/`, plus optional Windows `--parent-window=<handle>`) now enter native-host mode, and non-pinned extension origins are rejected. `DOM.getDocument`, `DOM.describeNode`, and `DOM.querySelector` are removed from the user-tab CDP allowlist because they can expose hidden input values; safe reads use the named fixed operations. A missing or unreadable published deny-sites file leaves the extension unconfigured so user-tab commands stay blocked. The 1 MiB IPC line cap is enforced before buffering. The extension attaches `chrome.debugger` only after the host confirms approval, and `get_tab_url` reports origin + path only.

### Security
- **Native messaging security fixes:** Arbitrary `Runtime.evaluate` is hard-denied on granted user tabs and replaced by named, fixed extension-side reads (`read_page_summary`, `read_visible_text`, `read_safe_elements`) exposed through the new `user_browser_tab_action` tool (H1). The MCP server now reaches the extension through the `--native-host` process over the authenticated local IPC, every user-tab action goes through the grant/origin/privacy/allowlist gate, and the extension service worker enforces the privacy lock and `--deny-sites` fail-closed before `chrome.debugger.sendCommand`; configured deny-sites are passed to both managers and the extension (H5). Grants are reloaded from `chrome.storage.session` on alarms, lifecycle events, and messages, and expired or missing-debugger grants are detached and cleaned (M3). Accept enforces challenge expiry, the challenge is bound to the requested tab and origin, the popup shows the punycode-safe origin and requires the user to type the 6-digit code, and wrong codes incur a ~600ms host delay alongside the 3-failure lockout (M1). `pendingUrl` is checked, the origin is re-checked after each command with results discarded on mismatch, all `DOM.*` commands are refused, and screenshots/frame-tree reads are refused with cross-origin subframes (H2). Also: group-writable native host binaries are refused, tab-ID-only approvals without a known origin fail closed, IPC lines are capped at 1 MiB, rejected IPC sockets are closed cleanly, and a best-effort owner/permission check stands in for `SO_PEERCRED` (Node has no `getsockopt` binding).

### Added
- **Opt-in runtime user-browser session mode:** Keeps isolated companion profiles + owned-tabs-only as the secure default while adding `request_user_browser_session` and `end_user_browser_session` MCP tools, a Chromium Native Messaging host (`--native-host` / `install-native-host`), an opt-in MV3 bridge extension (`extension/user-session-bridge/`), and an optional ultra-strict `127.0.0.1` loopback fallback. Includes static deny-by-default CDP allowlist (H1), origin-locked per-tab grants with auto-revoke on cross-origin/internal-scheme navigation (H2), deterministic manifest key pinning and `0600`/`0700` authenticated local IPC (H3), strict Host/Origin/Sec-Fetch-Site/Bearer loopback checks (H4), full privacy-lock & `--deny-sites` enforcement on granted user tabs (H5), 90s challenge TTL with 3-failure lockout and 600ms consent-button delay (M1), zero popup inheritance with permanent revoke on `tabs.onRemoved`/`tabs.onReplaced`/`debugger.onDetach` (M2), and ephemeral `chrome.storage.session` + `chrome.alarms` fail-closed expiry (M3). Firefox returns a plain `"not supported yet"` response.

### Added
- per-tab network request mocking and blocking via `add_network_mock`, `list_network_mocks`, and `clear_network_mocks` (`src/network_mock.ts`). Supports fulfilling matching `http://` / `https://` requests with local status, headers, `content_type`, UTF-8 or base64 body, and optional delay, or blocking requests on both Chromium (CDP `Fetch`) and Firefox (WebDriver BiDi `network.addIntercept` / `network.provideResponse` / `network.failRequest`). Strictly scoped to owned tabs, honours the privacy lock (refusing tool calls and passing requests through untouched on locked/sensitive pages), enforces rule/header/body/scheme validation limits, and clears automatically when the tab closes.

### Security
- **Replay scripts:** shown-password fields (`type="text"` with `autocomplete="current-password"`) and password-named `type="text"` fields are treated as sensitive when recording and replaying `type_text`, `press_key`, and `fill_form`. The autocomplete check now splits on whitespace, `fill_form` returns its sensitivity classification, and replay pauses for the person instead of typing a secret. Script save writes a private temp file and renames it, and both save and load refuse symlinks and hard links.
- **Replay scripts (delta #2 hardening):** closed shadow roots fail closed via CDP `DOM.describeNode` and BiDi `includeShadowTree: "all"`; `type_text` and `press_key` recheck sensitivity before and after every key/focus move (catching auto-advancing split OTP fields and `\t`); replay checks every form field immediately before filling and aborts on sensitive targets; one shared classifier handles trailing autocomplete whitespace, `webauthn`, all `cc-*` tokens, camelCase/snake_case names, and accessible labels (`<label for>`, wrapping `<label>`, `aria-labelledby`); custom-picker and mid-fill sensitive values are redacted; script load uses `O_NONBLOCK` + directory pinning + generic JSON parse errors; script save loops `writeSync` and only unlinks temp files it created.

### Added
- **Replayable JSON run scripts:** added `record_script` (`start`, `stop`, `status`, `save`, `list`) and `replay_script` MCP tools backed by `src/run_script.ts`. Actions taken in an owned tab are saved as a plain, readable JSON list of steps with selectors/refs under `<profile>/scripts` (or `BCM_SCRIPT_DIR`, mode `0600`, with `realpath`/`lstat` traversal and symlink refusal). Sensitive input (password, OTP/MFA, payment-card fields, or any input on a privacy-locked page) is never saved and is recorded as `"person enters this"`. `replay_script` runs saved steps without the AI and stops cleanly at the first step that no longer matches, hits a `"person enters this"` step, or encounters a privacy lock, reporting the exact step.

## [0.5.0-rc.2] - unreleased

### Added
- Startup option `--tools` (env `BCM_TOOLS` / `BROWSER_COMPANION_TOOLS`, CLI overrides env) loads only the chosen tool groups: `core`, `forms`, `debug`, `display`, or `standard`. The default `standard` loads the standard groups `core`, `forms`, `debug` and `display`. `all` is the old name for `standard` and behaves exactly the same. Restricted groups `network_mock` and `user_browser` load only when named. `end_user_browser_session` is always loaded. `--tools` saves context and is not a privacy control. The selection is validated and frozen at startup. `tools/list` hides tools outside the loaded groups, and `tools/call` refuses them with `isError: true` and `tool '<name>' is disabled by --tools configuration`. `browser_status` reports the active groups and loaded tool count. Approximate token cost per group, from the real `tools/list` definitions: `core` 5042, `forms` 799, `debug` 618, `display` 2083, `network_mock` 850, `user_browser` 630, default `standard` 8653, every group 10020.
- Added `set_emulation` MCP tool for per-tab `location`, IANA `timezone`, BCP-47 `language`, `color_scheme`, `reduced_motion`, and `offline` emulation with per-setting clear and `reset: true`. Enforces tab ownership and privacy stand-off, isolates overrides to one owned tab, and cleanly reports Firefox WebDriver BiDi unsupported media features (`color_scheme`, `reduced_motion`) in `unsupported`.
- The bot cursor badge and the hand-over banner show the controlling agent's icon. Until provider brand guidelines are reviewed, the icon is a monogram (initials in a circle, colour derived from the agent name). An optional local PNG for an in-house agent can be given with `--agent-icon` / `BCM_AGENT_ICON`, optionally pinned with `--agent-icon-sha256` / `BCM_AGENT_ICON_SHA256` (PNG only, max 256 KiB, max 512 x 512). Invalid icons fall back to the monogram. The icon is drawn on a canvas in a closed shadow root, never loaded from a URL. `browser_status` reports `agent_icon`.

### Changed
- **Windows/macOS parity:** Windows Chromium-family launches use `--remote-debugging-port=0` on `127.0.0.1` and read the port from a strictly parsed `DevToolsActivePort` (CRLF or LF). `browser_status` adds `transportDiagnostic` and `platform`. Windows browser trees are stopped with `taskkill /T` from System32 using an argument list and a validated PID. Discovery adds Vivaldi and Opera on Windows and macOS and accepts only absolute executable paths. Default profiles use `%LOCALAPPDATA%` on Windows and `~/Library/Application Support` on macOS, keeping an existing `~/.local/share` profile. macOS `osascript` focus receives the PID or app name as an argument.

### Fixed
- `package.json` `repository.url` now points at `git+https://github.com/kaisummers/browser-companion-mcp.git`, so npm provenance matches the GitHub repository that publishes the package. `homepage` and `bugs` no longer point at the old GitLab namespace.

## [0.5.0-rc.1] - unreleased

### Release
- Release candidate `0.5.0-rc.1`, for npm's `beta` tag. Testers: `npx -y browser-companion-mcp@beta`. npm `latest` stays on `0.2.0`, so the bare `npx -y browser-companion-mcp` is unchanged.
- Ubuntu, macOS, and Windows all pass 6/6 in GitHub Actions CI. The pre-release checks passed 110/110 on Windows and macOS, and Linux desktop verification covers Brave, Chrome, and Firefox.

### Fixed (rc.4 ultrareview)
- The pipe holder no longer merges its own environment over the Firefox environment, so `SNAP_NAME` and `SNAP_INSTANCE_NAME` stay removed.
- A slow Firefox start no longer leaves Firefox running without its holder. The holder stops Firefox's process group if it is signalled during startup, skips the graceful wait when no control channel is open, caps each connection attempt at the remaining deadline, and reports the browser PID right after spawn so the parent can stop exactly that process.
- `open_tab` no longer blocks on slow sites or reports the browser unreachable. `Page.navigate` is bounded at 5 seconds and only that timeout is ignored; the requested URL stays in ownership until the page commits; navigation errors are reported as a warning; cleanup always runs; label and privacy rules are applied again when the slow page loads.
- On Windows, Chromium-family browsers no longer try the Unix-socket holder and fall back to port mode. `browser_status` reports the transport actually in use.
- Every path that starts the primary browser now moves tab-ownership state to the chosen profile slot, and live owned tabs (including tabs in a secondary browser) are carried into the new slot's file. The `companionId` check on loaded entries is kept.
- A Firefox profile locked by another Firefox falls back to the next slot again. Only log output written by the current launch is considered, so an old "already running" line cannot cause a false fallback.
- The HTTP auth-token minimum length and HTTP session limits are checked only in HTTP mode, so stdio and relay start even when leftover HTTP settings are invalid. No minimum length was added for the relay token.
- An invalid `BCM_HTTP_PORT` (for example `notaport`) is checked only in HTTP mode, so stdio and relay still start.
- The pre-release checks script always works in a fresh `bcm-prerelease-*` folder and removes only that folder, so a caller-supplied `BCM_PRERELEASE_WORK_DIR` is left in place.
- Process start times on macOS and Windows no longer depend on timezone or language. A start time that cannot be read keeps the record but never allows stopping or signalling the process.
- The process start-time check runs once when a browser is attached and is cached for that live connection, cleared on disconnect. Helper processes are started asynchronously, and a process is always re-verified before it is stopped.

### Upgrade from 0.4.x
- Records without a `companionId` stay **not mine** and are never adopted.
- `browser_status` reports a verified 0.4.x browser still open on the profile as `legacyBrowser`. `launch_browser` and `open_tab` stop with a message naming `stop_browser({ legacy: true })` and `useNewSlot: true`, and do not fall back automatically.
- `stop_browser({ legacy: true })` stops only that verified old browser (alive, exact profile argument, start time consistent with `startedAt`) and never attaches to it. `useNewSlot: true` on `launch_browser` or `open_tab` opens a fresh browser on the next free slot. An unverifiable or non-legacy holder still uses the normal slot fallback.

### Security
- **Windows known gap:** on Windows, Chromium-family browsers use port mode, so a local debugging port on `127.0.0.1` is open and reachable by other programs running as the same user.

## [0.5.0] - unreleased

### Family Architecture & Security Docs Cascade
- **Web Security HOLD H1–H5 tightened.** Shared host runtimes are documented as first-party modules only, with a CI dependency and import allowlist and untrusted parsers in a capped isolate or process. Per-module DPoP tokens document audience (`aud`) alongside RFC 8693 `app_id`. Notify keypairs are per-app and per-user, AAD is pinned canonical / uint32 length-prefixed rather than delimiter-concatenated, emitter authenticity requires a sender signature or HPKE Auth, and each key has a `2^32` random 96-bit GCM nonce cap. Opaque 128-bit `wake_id` values are single-use and consumed atomically; `device_install_id` and `hosted_app_ids` stay separate. Module icons are sanitised outlined-path SVG (32 KB cap) with `icon_sha256`, and `web_fallback` uses Rule 21 `\A`/`\z` full-match anchors.
- **Separate API Reference & Security docs (`docs/api.html`, `docs/API.md`, `docs/security.html`, `docs/SECURITY.md`):** Added dedicated human HTML and AI-optimised Markdown pages separated from Getting Started (`docs/index.html`), using external same-origin `docs/docs.css` and `docs/docs.js` for strict CSP (`style-src 'self'; script-src 'self'`) compliance.
- **Locked RippleWeave / `a.genticly.com` family target specification:** Documented Option B + `rippleweave_app_base` module descriptor (closed-enum `required_capabilities`, canonical-origin path-only `web_fallback`, client-compiled native hand-off map), per-module DPoP (`app_id`), mandatory `X-Org-Id` (`Vary: X-Org-Id`, `Cache-Control: private, no-store`), `X-RW-Client` + `min_client_version`, fail-closed unknown enums, RFC 9457 error shapes, RFC 9180 HPKE Base (P-256) + pinned canonical AAD, opaque 128-bit `wake_id` push wakes, hash-chained key transparency log, and Security Net v1.1 24-point pre-review gates — truthfully separated from live `v0.5.0` / `e2ee_v1` runtime behavior.
- **LLM TL;DR & cross-links:** Added `docs/LLM_TLDR.md` (Markdown) and updated `docs/index.html`, `docs/INTEGRATION.md`, `docs/HELP.md`, and `README.md` with clean navigation and documentation links.

### Brand
- **Synced to RippleWeave family logos Final v20 (Card 4 — Browser Companion MCP).** The `by rippleweave.com` badge now uses the canonical Protrusion B placement (`right: -16px`, `top: calc(100% - 3px)`, `9.5px`, `1.5px 6px`) with the lettering in front (`z-index: 2` over `1`). The anchor uses `min-width: 86px`, and its bottom is tuned so the badge sits 1px below the typographic text baseline. The hero and brand lockups match the Card 4 optical [icon] name gap, and the lockups reserve room so the 16px protrusion never clips on desktop or 390px mobile. `docs/brand.html` adds the v20 spec table and a copy-ready lockup HTML + CSS snippet; `docs/BRAND.md` records the v20 values.
- **Locked logo integrated into the living docs.** The locked Browser Companion MCP logo, Variant 2 · Guided Cursor, with the tucked bottom-right `by rippleweave.com` badge, is now the header and hero lockup and the favicon of `docs/index.html`. Added the human-readable brand guide `docs/brand.html`, the AI-optimised specification `docs/BRAND.md`, and standalone assets `docs/brand/browser-companion-mcp-mark.svg` and `docs/brand/browser-companion-mcp-favicon.svg`. Pure SVG and CSS, with `prefers-reduced-motion` support. Runtime status indicators (bot cursor, hourglass and padlock tab favicons) are unchanged.
- Moved a stray Firefox BiDi holder note that rendered after the docs page script into the Privacy and Security section of `docs/index.html`.

### Security
- **`upload_file` is confined to one allowlisted directory.** `--upload-dir <path>` (env `BCM_UPLOAD_DIR`) sets that directory. When unset, the OS default is used and created with mode `0700` if missing: Linux `$XDG_DATA_HOME/browser-companion-mcp/uploads` (or `~/.local/share/browser-companion-mcp/uploads`), macOS `~/Library/Application Support/browser-companion-mcp/uploads`, Windows `%LOCALAPPDATA%\browser-companion-mcp\uploads`. Paths are canonicalised with `realpath` before they are passed to Chromium or Firefox. Traversal, symlink escapes, and non-regular files are refused. The previous `<profile>/companion-uploads` folder and `BCM_UPLOAD_DIRS` no longer widen the allowlist. Every rejection, the startup log, and the MCP `upload_file` tool description name the active upload directory.

### 0.5.0-rc.3
- **Firefox BiDi holder owns the session:** client `session.end` and `session.new` are refused with a BiDi error and never forwarded. If the holder's BiDi session ends or its WebSocket to Firefox closes unexpectedly, the holder terminates Firefox and removes `bidi.sock` and `bidi.token`.
- **Default browser on a fresh install:** when no browser is named, an OS default of Firefox no longer wins over an installed Chromium browser. Preference is Brave, then Chrome, then Chromium, then Edge, then Firefox. An explicit Firefox choice is still honoured.
- **Docs:** Firefox's BiDi port still listens on `127.0.0.1`, but other local programs cannot use it while the holder keeps the single session.

### Security & Ownership Architecture
- **Unique Companion ID & OS Process Identity:** Each profile folder persists a unique UUID v4 (`browser-companion-id.json`, mode `0600`) and records both `companionId` and OS process start time (`/proc/<pid>/stat` field 22 on Linux, `ps lstart` on macOS, `CreationDate.Ticks` on Windows) on browser markers, pipe-holder markers, owned-browser records, and profile slot claims. Missing or mismatched `companionId`, or a recycled PID whose start time differs, is treated as **not mine**. Two companion servers started on the same profile folder are kept apart by the server instance lock (`browser-companion-server.lock`) and numbered profile-slot claim PIDs.
- **Strict Firefox & Browser Shutdown Ownership:** Dropped the shared `~/browser-companion-mcp/firefox-profile` fallback during `stop_browser` and recovery. One companion can never stop or recover another companion's Firefox.
- **Detached Browser Control Holder for Both Chromium CDP & Firefox BiDi:** On Linux and macOS, **both** Chromium-family browsers (Brave, Chrome, Chromium, Edge) and Firefox now launch via a minimal detached holder process (`dist/src/pipe-holder.js`) keyed per browser under `$XDG_RUNTIME_DIR/browser-companion-mcp/<companionId>/<browserKey>/{cdp|bidi}.sock` (`0700` companion + browser directories, `0600` Unix socket + 32-byte random `0600` token verified in constant time, single client at a time, monotonic proxy JSON-RPC ID rewriting so delayed replies from a disconnected client can never reach a new client). Chromium holders own `--remote-debugging-pipe` (fds 3/4, **zero TCP ports**) and detach lingering CDP sessions on reconnect; Firefox holders immediately claim Firefox's single allowed WebDriver BiDi session on startup (killing Firefox and failing closed if another local program grabbed it first) and hold it exclusively even while no companion is attached, keeping browsers alive across companion restarts. Windows named-pipe holder is not in 0.5.0. `--cdp-port <n>` / `BCM_CDP_PORT` remains an explicit opt-in (warning that it opens a local control port reachable by other local programs). `browser_status` and `launch_browser` report `transport: "pipe" | "websocket"` and `companionId`.
- **Always-Authenticated HTTP Mode + Session Cap & Idle Expiry:** `--http` now **always requires** a Bearer auth token of at least 32 characters (`BCM_AUTH_TOKEN` / `--auth-token`), even on `127.0.0.1` / loopback, and refuses to start without one (`--require-auth` is kept as a deprecated no-op). Active HTTP sessions (including recovered sessions) are capped at `32` by default (`--http-max-sessions` / `BCM_HTTP_MAX_SESSIONS`, returning HTTP `429` when full) and idle sessions expire after 30 minutes (`--http-session-ttl-ms` / `BCM_HTTP_SESSION_TTL_MS`), skipping any session with an in-flight request and refreshing `last_active_at` on completion.
- **Confined `screenshot_tab` `savePath`:** `savePath` is strictly confined inside the companion's screenshots directory (`<chosenProfileDir>/screenshots`, overridable via `BCM_SCREENSHOT_DIR`). Path traversal (`..`), out-of-root absolute paths, and destination or ancestor symlinks pointing outside that folder are refused before writing.

### GNOME Shell Focus Helper v4
- **PID-only Window Matching:** Removed the title-only fallback in `_find_matching_window` for both `SetWindowStack` and `ActivateWindow`. If no window matches the requested browser `pid` (or process group), the helper refuses rather than touching another application's window by title.
- **User Focus Unpins Background Windows:** Clicking or focusing a pinned background window (after the initial 700 ms open-guard) immediately unpins it so it stays in focus where you put it. `restacked` enforcement is deferred on `GLib.idle_add` and skips the focused window so raise and focus never race. `KeepBehind` now disarms after catching the single companion-requested window so windows you open yourself afterwards are not pinned.

### Profile Slots
- **Browser-only Process Check:** `live_processes_using_profile` now counts only real browser executables whose explicit profile argument (`--user-data-dir` or `-profile`/`--profile`) resolves to that exact folder — non-browser processes (`node`, test runners, shells) mentioning the path no longer mark a slot held.
- **State Files in Chosen Slot:** Tab-ownership (`browser-companion-owned-tabs.json`) and `owned-browsers.json` automatically follow the selected numbered profile slot (e.g. `<profile>-001`) instead of staying in slot 0.

### Bug Fixes
- **Strict `press_key` Parsing, Combos, and `F1`–`F12`:** `press_key` now splits combined key forms (`"Shift+k"`, `"Ctrl+A"`, `"Control+Shift+Z"`, `"Alt+F4"`, `"Ctrl++"`, while keeping literal `"+"`), reports the actually applied canonical `modifiers` and `key` in its response, supports `F1`–`F12` and `Insert` across both Chromium CDP and Firefox BiDi, and rejects unknown key names or unknown modifiers (such as `"super"`) with a clear error listing accepted values instead of silently succeeding.
- **Early Page-Load Console Capture:** `open_tab` now creates new tabs on `about:blank`, registers `sessionToTarget` and enables Runtime/Network/BiDi observation capture BEFORE navigating to the requested URL, so console messages logged during initial page load appear reliably in `get_console_logs`.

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
- Firefox profile clash in parallel runs: a Firefox profile under /tmp or /var/tmp now gets its own snap-safe folder under ~/browser-companion-mcp/firefox-profiles/, named from the profile path. Before, every such profile was mapped to the one shared ~/browser-companion-mcp/firefox-profile, so parallel test runs, or two companions with separate /tmp profiles, fought over one profile. Firefox then exited during startup, or its WebDriver BiDi connection closed, which made the Firefox set_window_bounds test fail in the parallel suite. Hidden profiles, including the default profile, still use the shared folder, so an existing Firefox profile is not moved.
- Firefox profile held by another Firefox: when the companion Firefox profile is held by a live Firefox that this companion cannot control or attach to, the companion now starts Firefox in a new session profile folder under ~/browser-companion-mcp/firefox-sessions/ instead of failing with "profile is still held by a live process". The Firefox holding the old profile is left untouched, and personal Firefox profiles are never used or moved. A Firefox this companion can attach to is still reused as before.
- Relay: confirmed that after a relay drop the companion reconnects with the same key and keeps its MCP server, so calls continue without a new `initialize` even though the relay gives a new relay session id. No relay change was needed.

## [0.4.1] - unreleased

### Fixed
- `press_key` with Shift alone now types the shifted character into the focused field: `shift+k` types `K`, shifted digits and punctuation type their US layout symbols (for example `shift+1` types `!`), and `Shift+Space` still types a space. Before, any held modifier dropped the typed text, so Shift reached the page but nothing was typed. With Ctrl, Alt or Meta held, alone or with Shift, no text is sent, so shortcuts such as `ctrl+a` still select all and type nothing. The case-insensitive modifier names and letter key codes from 0.4.0 are unchanged.

## [0.4.0] - unreleased

### Added
- Each bot owns its own companion instance:
  - `--relay`: before connecting, the companion asks the relay over HTTP whether another companion already holds this key's slot. If one does, it waits with backoff and checks again instead of connecting and displacing it. `--relay-takeover` (env `BCM_RELAY_TAKEOVER=1`) connects anyway and logs every takeover. Best effort until the relay itself refuses a second connection.
  - A companion that is replaced on the relay reports that it was replaced and retries with backoff, reconnecting only once the relay has no companion. A close meaning "slot in use" is handled the same way.
  - `--instance <name>` (env `BCM_INSTANCE`) gives a companion its own profile folder (`<data>/browser-companion-mcp/instances/<name>/profile`) and an automatic free port.
  - One running companion server per profile folder: a second server that would use the same profile is refused while the first is alive, with a hint to use `--instance`. A lock left by a stopped server is replaced.
- Window sizing and maximise: new `set_window_bounds` tool maximises, minimises, restores, sets the width and height (optionally left/top), or fullscreens (edge-to-edge) the window of an owned tab, on Chromium-family browsers (CDP) and Firefox (WebDriver BiDi). `open_tab` accepts optional `width`, `height` and `windowState`. A window that also holds a tab the companion does not own is refused. Default bot-owned window isolation and `--tack` are unchanged.
- Calling-agent brand labels: the visible bot cursor badge, and (unless `--label` / `BROWSER_COMPANION_LABEL` is set explicitly) the owned tab title prefix and Tab Group name, show the calling AI harness brand (e.g. `Grok`, `Cursor`, `Claude`, `Windsurf`, `Copilot`, `ChatGPT`, `Codex`, `Gemini`). Resolved per call in this order: optional `agentName` on `launch_browser` (session) / `open_tab` (tab), `X-Agent-Name` request header (HTTP, or relay-forwarded frame metadata), MCP `initialize` `clientInfo.name`, `--agent-name` / `BCM_AGENT_NAME`, then `Agent`. Unknown names are sanitised to plain text (max 16 chars); labels are rendered with `textContent` only.

### Fixed
- Relay `e2ee_v1`: `--e2ee` on `--relay` now requires the client's public key to be pinned with `--e2ee-peer-pubkey` (or `BCM_E2EE_PEER_PUBKEY`); without it the companion stops at startup with a message saying so. Existing setups that used `--e2ee` alone need the client key added.
- Relay `e2ee_v1`: the record of used messages is kept when the key exchange is repeated or changes, so an earlier encrypted message is not accepted again.
- Relay reconnect: the timers that wait before reconnecting, retrying after being replaced, or checking a busy relay slot are no longer unreferenced, so a companion with no browser open stays alive while it waits to reconnect instead of exiting. A deliberate shutdown still clears the timers and exits cleanly.
- `press_key`: modifier names are recognised regardless of case, so the lowercase names in its description (`ctrl`, `shift`, `alt`, `meta`) apply and the page sees the modifier flags. On Chromium, letter and digit keys now report their physical `code` (for example `KeyK`).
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
