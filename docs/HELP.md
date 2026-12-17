# User Help & FAQ

This guide explains the visual indicators you see in the companion browser window, how privacy protection works, and how to troubleshoot common setup questions.

## Visual Indicators: What Do They Mean?

| Indicator | What it means |
| --- | --- |
| **Colored Tab Group** (e.g. `Agent · demo`) | Tabs created and owned by the assistant. Any tab you open yourself outside `open_tab` is never listed, read, clicked, or closed by the assistant. |
| **Fading colored viewport border** | The assistant is actively interacting with that specific tab right now (moving the mouse, clicking, dragging, typing, or running a working step). It fades in smoothly during actions and fades out automatically when idle. Each tab tracks its own border independently. |
| **Colored Bot Mouse Cursor + pill badge** | Shows where the assistant is clicking or dragging inside the page without taking over your real OS mouse pointer. Automatically hides when typing or after 1.5 seconds of inactivity. |
| **Flipping hourglass (`⏳` / `⌛`) in tab title & favicon** | The assistant is actively working on that tab. |
| **Green padlock (`🔒`) in tab title & favicon (border faded out)** | **Privacy Stand-Off is active.** The assistant is hard-locked out of reading or interacting with this tab so you can safely enter passwords, 2FA/OTP codes, or pass a Turnstile/CAPTCHA check. |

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
- **Automatic resume:** Once you finish signing in and navigate away from the sensitive page, the padlock clears and the assistant can resume helping on that tab.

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
2. Your OS system default browser (if it is Chromium-family: Brave, Chrome, Chromium, or Edge)
3. Static fallback order: Brave -> Chrome -> Chromium -> Edge

To force a specific browser:
```bash
browser-companion-launch --browser /usr/bin/chromium
```

### Clean Shutdown & Session Restore
- **Stop cleanly:** Run `browser-companion-launch --stop` (or call the `stop_browser` tool). This sends CDP `Browser.close` and waits for the browser process group to exit cleanly so it records `exit_type: "Normal"`.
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
