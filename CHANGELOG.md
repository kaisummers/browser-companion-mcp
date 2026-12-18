# Changelog

All notable changes to `browser-companion-mcp` are documented here.

## [Unreleased]

### Planned for v0.3.1
- Window sizing & maximise: new `set_window_bounds` tool, plus optional `width` / `height` / `windowState` on `open_tab`, across Chromium-family CDP and Firefox WebDriver BiDi.
- Calling-agent brand labels: the visible bot cursor badge, and (unless `--label` / `BROWSER_COMPANION_LABEL` is set explicitly) the owned tab title prefix and Tab Group name, show the calling AI harness brand (e.g. `Grok`, `Cursor`, `Claude`, `Windsurf`, `Copilot`, `ChatGPT`, `Codex`, `Gemini`). Resolved per call in this order: optional `agentName` on `launch_browser` (session) / `open_tab` (tab), `X-Agent-Name` request header (HTTP, or relay-forwarded frame metadata), MCP `initialize` `clientInfo.name`, `--agent-name` / `BCM_AGENT_NAME`, then `Agent`. Unknown names are sanitised to plain text (max 16 chars); labels are rendered with `textContent` only.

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
