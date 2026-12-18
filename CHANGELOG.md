# Changelog

All notable changes to `browser-companion-mcp` are documented here.

## [Unreleased]

### Planned for v0.2.1
- Window sizing & maximise: new `set_window_bounds` tool, plus optional `width` / `height` / `windowState` on `open_tab`, across Chromium-family CDP and Firefox WebDriver BiDi.

### Firefox integration & cross-platform focus (prepared as v0.2.0 on `feat/firefox-integration`)

> **Version note:** `0.2.0` was already released on 2026-12-18 from `main` (`2649628`, multi-browser support) and is published on npm as `latest`. The changes below are not yet released; the release version for them is still to be decided (no version bump has been made).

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
