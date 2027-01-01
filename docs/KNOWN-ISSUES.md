# Known issues in <!-- bcm:generated:version -->0.6.0-beta.1<!-- /bcm:generated -->

Browser Companion MCP by rippleweave.com is a beta release. If you use Windows or macOS, read this page before installing, and check the table below for your system.

The issues below were recorded during previous release candidates. Fixes have been committed for most of them, but all of the issues in the following table were still open on 1 January 2027. Those fixes have not all been confirmed in a fresh Windows and macOS test run for this beta. Lane L2 may fix or close more of them before release.

## Windows and macOS

| Platform | What happened | Current state and workaround |
|---|---|---|
| Windows | By default, Chrome and Edge failed to start because the companion tried to use a control method that only Linux and macOS support. | Fixed: Windows now uses a local debugging port. **Security gap remains:** other programs running as the same Windows user can reach that port. See [Windows pipe holder](#windows-pipe-holder). |
| Windows and macOS | Changing the time zone or language could make the companion stop recognising its own browser, open a second one, and forget the first. | Fixed: start times no longer depend on time zone or language. If a start time cannot be read, the companion does not stop that process. Later macOS problems are listed in another row below. |
| Windows and macOS | Every tool call waited for a process check, which could freeze the companion. A slow or failed check could drop a live browser. | Fixed: the check runs once per connection and is repeated before a process is stopped. See also the macOS start-time issue below. |
| Linux (development) | During a cleanup, an automated agent deleted the live Firefox profile of another companion, mistaking it for test leftovers. | Not a Windows or macOS product bug. The folder `~/browser-companion-mcp` can contain live browser profiles. Before deleting anything there, check `browser_status` and whether a running browser uses the folder. |
| macOS | The process start-time check failed, so the companion did not recognise a browser left by an older release and could treat a live browser as stopped. | A fix was committed in `cab83b3`; not yet confirmed closed. If an old browser is still open, close it yourself and start a new one. |
| macOS | A screenshot could be refused as outside the screenshots folder when the profile was under `/var`, which macOS links to `/private/var`. | A fix was committed in `cab83b3`; not yet confirmed closed. Use a profile outside `/var` if the problem returns. |
| Windows | 18 core tests failed on Windows, including a test path with a doubled drive letter and a test browser without `.exe`. | A fix was committed in `cab83b3`, with further path work in `dcd6061`; not yet confirmed closed. |
| Windows and macOS | The cross-platform live test script reported false failures: it saved screenshots to a disallowed folder, and the hosted Windows runner had no desktop session for the foreground check. | Test setup only. A fix was committed in `cab83b3` and `de7b8b2`; not yet confirmed closed. The 26 functional checks themselves passed. |
| Linux (CI) | Live Firefox tests timed out on a slow hosted Linux runner, and failed tests could leave their browser session behind. | Test and CI issue. A fix was committed in `cab83b3`; not yet confirmed closed. |
| Linux (tests) | Live Firefox tests left their test profiles in `~/browser-companion-mcp/firefox-profiles/`. | Test cleanup only. A fix was committed in `cab83b3`; not yet confirmed closed and listed for L2. Remove only folders you know a test created; live profiles are stored beside them. |

## Windows pipe holder

The Windows pipe holder avoids opening a local debugging port. It is **opt-in and off by default**. Turn it on with `--windows-pipe-holder` or `BCM_WINDOWS_PIPE_HOLDER=1`.

**The helper program it needs does not ship in the npm package.** `npm pack --dry-run` shows no `native/` files: neither `bcm-win-pipe-helper.exe` nor its published checksum file. The companion looks for the helper at `native/windows-pipe-helper/bin/bcm-win-pipe-helper.exe` (or the path in `BCM_WINDOWS_PIPE_HELPER_PATH`) and refuses to use it unless it matches the published checksum. The helper is built in CI. Leave this option off unless you have a separate, matching helper and checksum.

## Firefox test flakes

- **Dialog and viewport privacy:** the privacy-lock fix for dialogs and viewport changes is merged. One Firefox test for it sometimes fails with "dialog never opened".
- **Firefox emulation:** two Firefox `set_emulation` subtests sometimes fail with "companion browser is not running".
- **Console replay:** a Chromium console-replay test has also failed intermittently.

These test failures are intermittent and have also appeared on staging. They do not weaken the privacy lock, but a failing run does not prove the feature works in that run.

## Other open issues

- **GNOME Wayland priority windows:** a window that should come to the front may only show a "Window is ready" notification. Install the current helper with `browser-companion-mcp install-gnome-helper`, then log out and back in.
- **Human checks:** unresolved. This limitation came in with <!-- bcm:generated:human-check-introduced-version -->0.5.0<!-- /bcm:generated -->, when the private control pipe was added. Chrome and Brave report that the browser is controlled by a program when started with the control pipe. The companion does not hide automation. "This check often refuses a browser that a program controls. Open this address in your own browser."
- **Relay reconnect:** if the companion cannot tell whether another companion is already connected to the relay, it connects anyway, which can disconnect the other one.
- **Relay encryption:** keys are pinned, but the relay can still see connection timing, message sizes and correlation identifiers.
- **Personal-browser access:** access granted to tabs in your own browser is lost to the companion if it restarts. The grant remains until it expires or you revoke it from the extension popup.
- **Dependency:** the `zod` advisory GHSA-mrhx-c7xc-m3w5 is pre-existing and its upgrade is tracked separately.
- **Recording export:** GIF and MP4 export of recordings is deferred to a later release.
- **Snap Firefox:** Not checked in this beta.
- **Background scrolling:** Scrolling a page that isn't in front can time out. Bring it to the front first (focus_tab), then scroll.
- **Two companions:** If you run two companions, give both the same never-visit list.
- **Very large pages:** Very large pages (over about 50,000 nodes) are locked.
- **Password boxes that disguise themselves.** The companion locks a page when it sees a password box, including when you press "show password". If a page turns its own password box into ordinary text the moment it is made, the companion can miss it. A screenshot, a script the assistant runs on the page, or the page's own console messages could then show the assistant what is in it. Reading the page normally still hides it. If the page itself copies what you type into visible text, reading the page will show that copy. We are working on this. Until then, don't let an assistant use a page you don't trust with your passwords.
  In Firefox, the companion doesn't yet watch the page in the background, so a screenshot or a script the assistant runs may show the password just after it's shown as text, before the page locks. Reading the page still hides the value.

## Writable browsers

Writable browsers are not supported in beta.1. The `--allow-writable-browser` flag and the `BROWSER_COMPANION_ALLOW_WRITABLE_BROWSER` environment variable are rejected with an error. Use a system-installed browser, or `--browser` with a system-owned binary.

## Automation summary

- Release: `<!-- bcm:generated:version -->0.6.0-beta.1<!-- /bcm:generated -->`.
- Windows and macOS: the fixes listed above have not all been confirmed in a fresh test run for this beta.
- Firefox tests: some dialog privacy-lock and emulation tests fail intermittently.
- Chromium tests: a console-replay test fails intermittently.
- Windows pipe holder: opt-in, default off; helper binary and checksum manifest are not in the npm package.
