# browser-companion-mcp in short (TLDR)

Site path: `/docs/browser-companion-mcp/tldr` (new page, linked from the quick start at `/docs/browser-companion-mcp`)

Checked against the code on 21 Dec 2026. **Released** means npm `browser-companion-mcp@0.2.0`. Anything marked **Unreleased** is on `staging` or a feature branch and is not on npm yet.

## What it is

- A local MCP server that lets an AI assistant drive a **dedicated browser** with its **own profile**. Your everyday browser, bookmarks and logins are left alone.
- Released v0.2.0 drives Brave, Chrome, Chromium and Edge over loopback CDP. Firefox over WebDriver BiDi is **unreleased** (on `staging`).
- It controls **only tabs it opened itself** with `open_tab`. Tabs you opened are never listed, read, clicked or closed.
- On login, MFA, CAPTCHA or sign-in screens the **privacy stand-off** locks the tab: the assistant cannot read or type there until you finish.

## Three ways to connect

| Mode | Use it when | Relay involved? |
| --- | --- | --- |
| `stdio` (default) | The AI app runs on the same computer and starts the server itself | No |
| `--http` | You want a local or self-hosted HTTP endpoint (`/mcp`, default `127.0.0.1:3847`), optionally behind your own tunnel | No |
| `--relay <wss-url>` | A remote AI agent needs to reach the browser on your computer through a.genticly.com | Yes, outbound `wss://` only |

- `--http` and `--relay` cannot be combined.
- Local modes need no account and no key. The relay needs an API key in `BCM_RELAY_TOKEN`.

## Quick start (local stdio)

```bash
npx -y browser-companion-mcp
```

Point your MCP client at that command. It looks idle because it is waiting for the client.

## Safety in one glance

- Loopback only: the browser debug port and the default `--http` bind are on `127.0.0.1`.
- Own profile directory; personal profile paths are refused.
- Only `http://` and `https://` URLs unless `--allow-unsafe-urls`; URLs with embedded credentials are always refused.
- Keep keys and tokens in environment variables, never on the command line.

## Not released yet (do not rely on these in v0.2.0)

- **`staging`:** Firefox, the GNOME Wayland focus helper, calling-agent brand labels, and 11 more tools (34 in total).
- **`feat/window-isolation-default`:** `open_tab` opens a new bot-owned window by default; `--tack` / `BCM_TACK` / `tack: true` opts back into a plain tab in an open window; open results report whether the window was confirmed; a companion replaced on the relay (close `4003` "replaced") waits and reconnects instead of stopping.
- **`feat/relay-session-hardening`:** `--e2ee` on `--relay` requires a pinned client key (`--e2ee-peer-pubkey` / `BCM_E2EE_PEER_PUBKEY`), and the used-message record survives a repeated key exchange.

## Where to read more

- [Quickstart & client setup](/docs/browser-companion-mcp)
- [Transports, flags, architecture and security](/docs/browser-companion-mcp/transports)
- [Tools & features](/docs/browser-companion-mcp/tools)
- [Troubleshooting](/docs/browser-companion-mcp/troubleshooting)
