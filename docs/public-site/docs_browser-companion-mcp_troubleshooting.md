# Troubleshooting & help

Site path: `/docs/browser-companion-mcp/troubleshooting`

Something not working? Most hiccups come down to a handful of causes. Find the symptom that matches what you see, grouped by transport, and apply the fix next to it. If you are still stuck, [contact us](/contact). The fixes below are for released v0.2.0 unless a row says otherwise.

On this page: Browser & CDP · Privacy stand-off · --http errors · Relay errors · E2EE · Registration & Turnstile · Not released yet

## Browser & CDP

| Symptom | Cause & fix |
| --- | --- |
| Port `9222` already in use | If something else holds `9222`, the companion picks a free loopback port automatically. It never uses a personal browser with remote debugging enabled, because it verifies the profile marker and process command line. To free `9222`, disable remote debugging in the personal browser (Brave: `brave://inspect/#remote-debugging`; Chrome/Chromium: check for `--remote-debugging-port=9222`). |
| Assistant cannot see or control a tab | Only tabs opened with `open_tab` are owned. Open the page through `open_tab`, then use the returned `targetId`. |
| Tabs are not grouped | The Tab Groups helper is disabled (`--no-tab-groups` / `BROWSER_COMPANION_TAB_GROUPS=0`) or unavailable (headless or a browser that blocks `--load-extension`). Title prefixes still mark owned tabs. |
| Wrong browser launches | Set `--browser <path>` or `BROWSER_COMPANION_BIN`. Otherwise the OS default Chromium-family browser is used, then Brave → Chrome → Chromium → Edge. |
| `Browser "<name>" is not allowed` | Secondary browsers need an opt-in: start with `--allowed-browsers <name>` or `--allowed-browsers all` (or `BCM_ALLOWED_BROWSERS`). `list_browsers` shows what is allowed. |
| Old windows reappear | Fresh launches clear stale session-restore files by default. Restore is opt-in via `--restore-session` or `BROWSER_COMPANION_RESTORE_SESSION=1`. |
| Start completely fresh | `browser-companion-launch --stop`, then remove `~/.local/share/browser-companion-mcp/profile` (clears companion cookies, logins and tab state only). |

## Privacy stand-off: padlock on a login page

This is expected: the tab shows the padlock and read/input tools return `Privacy stand-off active on tab ... (reason: ...)`. Do not retry the blocked tool. Ask the user to sign in or complete verification, and call `wait_for_privacy_release`. It resolves with `released: true` once the tab leaves the sensitive page, or returns `timedOut: true` with `privacyLocked: true` if the timeout (default 240000 ms) passes.

## `--http` errors

| Response | Cause & fix |
| --- | --- |
| `401 Unauthorized` | The server has a token configured (via `BCM_AUTH_TOKEN`, `--auth-token`, `--require-auth`, or a non-loopback bind) and the request lacks a matching `Authorization: Bearer <token>` header. If the token was auto-generated, copy it from the server's stderr output. |
| `403 Forbidden: cross-origin request rejected` | The request carried an `Origin` that is neither loopback nor listed in `--allowed-origins` / `BCM_ALLOWED_ORIGINS`. Add the exact origin (scheme + host + port). |
| `404` with `Session not found` | The `mcp-session-id` is unknown, for example after a server restart. Start a new session with an `initialize` POST. |
| `400` missing `mcp-session-id` | GET/DELETE without a session header. Send the session id returned by `initialize`. |
| `413` | Request body over 4 MiB. |
| Cannot use --http and --relay together | Choose one transport mode per process. |

## Relay errors

**Environment URLs.** Beta relay: `wss://testing-a.genticly.com/api/v1/ksdm/browser-companion-mcp` (keys start `gen_test_`). Production relay: `wss://a.genticly.com/api/v1/ksdm/browser-companion-mcp` (keys start `gen_live_`). A key only works on the environment that issued it.

| Symptom | Cause & fix |
| --- | --- |
| WebSocket close `4001`; companion logs "closed permanently" and exits | The API key is revoked or unauthorized. Issue a new key at [/register](/register) and update `BCM_RELAY_TOKEN`. A revoked key is not retried. |
| Close `4003` | Forbidden, or this companion was replaced by a newer companion session for the same key (limit: 1 concurrent session). In v0.2.0 the companion stops; stop the other companion and start this one again. See [Not released yet](#unreleased) for the branch that changes this. |
| Close `4004` | Invalid endpoint. Check the URL is exactly the relay URL for this environment. |
| Close `1008` | Policy violation. Check the client speaks subprotocol `mcp-relay-v1`. |
| Close `1000` Idle timeout | No activity for 15 minutes; the companion reconnects automatically. |
| HTTP `401` `MISSING_API_KEY` / `INVALID_API_KEY` | Send `Authorization: Bearer <API key>`. Beta keys (`gen_test_`) work only on `testing-a.genticly.com`; production keys (`gen_live_`) only on `a.genticly.com`. |
| HTTP `403` `KEY_REVOKED` / `APP_SCOPE_MISMATCH` | The key was revoked, or it is scoped to a different `<owner>/<application>`. |
| HTTP `503` `COMPANION_OFFLINE` | No companion is connected for this key. Start the companion with `--relay` using the same key, and check `GET .../status`. If a companion was running and then went offline, check its log for a `4003` close: another connection with the same key may have replaced it. |
| HTTP `429` `RATE_LIMIT_RPM` / `RATE_LIMIT_DAILY` | Over 30 requests/minute or 1,000/day. Honour `Retry-After` for the per-minute limit; the daily quota resets at 00:00 UTC. |
| HTTP `413` `FRAME_TOO_LARGE` | Request over 2 MB. Use smaller payloads, for example viewport rather than full-page screenshots. |
| Refusing insecure relay URL | Use `wss://`; `ws://` is allowed only on loopback. |

## E2EE

| Symptom | Cause & fix |
| --- | --- |
| `Peer X25519 public key does not match pinned --e2ee-peer-pubkey` | The agent presented a different X25519 key than the pinned one. Confirm the agent's current public key out of band; update `--e2ee-peer-pubkey` / `BCM_E2EE_PEER_PUBKEY` only if the change is expected. The pin must be the 32-byte key in base64url. |
| `plaintext mcp_request rejected` | The companion runs with `--e2ee` but the agent sent plaintext. The agent must perform `key_exchange` and send `e2ee_v1` envelopes. |
| HTTP `504` `KEY_EXCHANGE_TIMEOUT` | The companion did not answer `key_exchange` within 10 s; check that it was started with `--e2ee`. |
| HTTP `502` `INVALID_COMPANION_RESPONSE` | Companion response mode (E2EE vs plaintext) did not match the request. |
| `Replayed e2ee_v1 nonce rejected` | An envelope nonce was reused. Send each envelope once. |

## Registration & Turnstile

- If registration reports that the Turnstile check failed, complete the Turnstile widget again and resubmit; tokens are single-use and expire.
- The key is shown only once. If you lose it, revoke it at [/register#revoke](/register#revoke) and register a new one.
- Need more help? [Contact us](/contact).

## Not released yet

| Symptom | Where | Cause & fix |
| --- | --- | --- |
| `open_tab` opened a new window instead of a tab | `feat/window-isolation-default` | Expected: by default `open_tab` opens a new window owned by the calling agent. To add a tab to a window the agent already opened, pass `windowTargetId`. To get the v0.2.0 behaviour, start with `--tack` / `BCM_TACK=1` or pass `tack: true`. |
| `open_tab` result has `opened: false` or `status: "not_confirmed"` | `feat/window-isolation-default` | The tab or new window could not be confirmed; read `notConfirmedReason`. Do not assume the window is visible. |
| Refused to add a tab to the window of `windowTargetId` | `feat/window-isolation-default` | That window belongs to another agent, holds tabs the companion does not own, or was not opened as a new window by `open_tab`. Open a new window instead. |
| Companion log: "Relay slot was taken by a newer companion connection (code 4003)" | `feat/window-isolation-default` | Another companion connected with the same key. This companion waits and reconnects once the relay reports no companion. Stop the other companion if this one should hold the slot. |
| `--e2ee on --relay requires the client's pinned public key` | `feat/relay-session-hardening` | Start with `--e2ee-peer-pubkey <base64url>` or set `BCM_E2EE_PEER_PUBKEY` to the client's 32-byte X25519 public key. |
| Firefox does not start as a secondary browser | `staging` | Allow it with `--allowed-browsers firefox`, and check `list_browsers`. |
| `focus_tab` does not raise the window on GNOME Wayland | `staging` | Install the focus helper with `browser-companion-mcp install-gnome-helper`, then log out and back in. Until then an urgent desktop notification is sent instead. |
