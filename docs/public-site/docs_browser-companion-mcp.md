# Quickstart & client setup

Site path: `/docs/browser-companion-mcp`

`browser-companion-mcp` gives an AI assistant safe, tab-owned control of a dedicated local browser over a loopback debug connection. Released **v0.2.0** drives Chromium-family browsers (Brave, Chrome, Chromium, Edge) over the Chrome DevTools Protocol (CDP). This page takes you from zero to a working setup, then shows the configuration for popular AI clients. You need Node.js 22 or newer and a supported browser.

> **In a hurry?** Read the [TLDR](/docs/browser-companion-mcp/tldr): a one-page summary of these docs.

On this page: Before you start · Install & run · Tab Groups helper · First steps · Cursor · Claude Desktop · Grok Bot / generic clients · Remote setups · Versions

## Before you start

In plain English: `browser-companion-mcp` is a small program that runs on *your* computer. Your AI assistant talks to it using MCP, and it opens and drives a separate browser that belongs to the assistant. It uses its own browser profile, so your everyday browser, bookmarks and logins are left alone.

- **Node.js 22 or newer.** Check with `node --version`. If the command is not found, install Node.js from nodejs.org first.
- **A Chromium-family browser** such as Brave, Chrome, Chromium or Edge. (Firefox support is unreleased; see [Versions](#versions).)
- **An MCP client**: the AI app that will use the browser, for example Claude Desktop, Cursor or Grok Bot.
- **An API key only if you use the relay.** Running locally (`stdio` or `--http`) needs no account and no key. Keys are only needed for `--relay` through a.genticly.com ([get a free key](/register)).

Not sure whether to run it locally or through the relay? See [which mode should I choose?](/docs/browser-companion-mcp/transports#choose)

## 1. Install & run

Zero-install via `npx` (runs the local `stdio` MCP server):

```bash
npx -y browser-companion-mcp
```

**What you should see:** the command downloads the package (the first run can take a little while) and then appears to sit there doing nothing. That is normal: in the default local mode it is waiting for your MCP client to talk to it over standard input and output. Press `Ctrl+C` to stop it, and let your AI client start it for you using one of the configurations below.

**If something fails:** `npx: command not found` or an error about the Node.js version means Node.js is missing or older than 22; check `node --version`. If the download fails, check your internet connection or proxy. More fixes are on the [Troubleshooting](/docs/browser-companion-mcp/troubleshooting) page.

Or install from source:

```bash
git clone https://gitlab.com/kjsdigitalmedia/browser-companion-mcp.git
cd browser-companion-mcp
npm install
npm run build
node bin/browser-companion-mcp --help
```

Optionally start the dedicated browser ahead of time with `browser-companion-launch` (`--status`, `--stop`, `--json`). The MCP server reconnects to it later using the same profile directory.

## 2. Tab Groups helper extension (automatic)

There is nothing for you to do here, and nothing to install from a web store. The package bundles a minimal unpacked MV3 extension (`extension/`, permissions `tabs` and `tabGroups` only; no host permissions, content scripts or network access). The companion loads it automatically with `--load-extension` when it launches the dedicated browser, which places owned tabs into a colored Tab Group. Use `--no-tab-groups` (or `BROWSER_COMPANION_TAB_GROUPS=0`) to disable it; owned tabs then keep their `[<label>]` title prefix.

## 3. First steps for the assistant

Once the client is configured, you normally just ask your assistant in plain language, for example: *"Open https://example.com and tell me the page heading."* Behind the scenes the client calls `launch_browser` (or reuses a running companion browser), then `open_tab`, `extract_page`, `click`, `type_text` and so on. A dedicated browser opens with the assistant's tabs grouped and labelled. Only tabs opened via `open_tab` can be controlled.

**If nothing happens:** restart the AI client after editing its configuration, confirm the server shows up in the client's MCP server list, and see [Browser & CDP troubleshooting](/docs/browser-companion-mcp/troubleshooting#browser).

## Cursor (local stdio)

Add to `.cursor/mcp.json` (project) or `~/.cursor/mcp.json`:

```json
{
  "mcpServers": {
    "browser-companion": {
      "command": "npx",
      "args": ["-y", "browser-companion-mcp"],
      "env": {
        "BROWSER_COMPANION_LABEL": "Agent",
        "BROWSER_COMPANION_GROUP_COLOR": "blue"
      }
    }
  }
}
```

## Claude Desktop (local stdio)

Add to `claude_desktop_config.json`, then restart Claude Desktop:

```json
{
  "mcpServers": {
    "browser-companion": {
      "command": "npx",
      "args": ["-y", "browser-companion-mcp"],
      "env": {
        "BROWSER_COMPANION_LABEL": "Claude",
        "BROWSER_COMPANION_GROUP_COLOR": "orange"
      }
    }
  }
}
```

## Grok Bot / generic MCP clients (local stdio)

Any MCP client that can spawn a stdio server can run the local binary:

```json
{
  "command": "node",
  "args": [
    "/path/to/browser-companion-mcp/bin/browser-companion-mcp",
    "--label", "Assistant",
    "--group-color", "cyan"
  ]
}
```

## Remote setups

### Without the relay: self-hosted Streamable HTTP (`--http`)

The companion runs locally as a service that serves MCP over HTTP. Start it with a Bearer token kept in the environment:

```bash
export BCM_AUTH_TOKEN="$(openssl rand -base64 32)"
npx -y browser-companion-mcp --http --http-port 3847 --require-auth
```

Clients that support Streamable HTTP (for example Cursor's `url` form) connect to `/mcp`:

```json
{
  "mcpServers": {
    "browser-companion-http": {
      "url": "http://127.0.0.1:3847/mcp",
      "headers": { "Authorization": "Bearer <BCM_AUTH_TOKEN>" }
    }
  }
}
```

### With the relay (`--relay`) and your local companion

Your machine connects *outbound* to the relay; the remote agent sends MCP requests to the same route over HTTPS POST. Keep the key in `BCM_RELAY_TOKEN`, never on the command line:

```bash
export BCM_RELAY_TOKEN="$(secret-tool lookup service a.genticly account relay)"
npx -y browser-companion-mcp --relay wss://a.genticly.com/api/v1/ksdm/browser-companion-mcp --e2ee
```

**Environment URLs.** Beta relay: `wss://testing-a.genticly.com/api/v1/ksdm/browser-companion-mcp` (keys start `gen_test_`). Production relay: `wss://a.genticly.com/api/v1/ksdm/browser-companion-mcp` (keys start `gen_live_`). A key only works on the environment that issued it.

On the unreleased branch `feat/relay-session-hardening`, `--e2ee` on `--relay` also needs `--e2ee-peer-pubkey <client-pubkey>`. See [e2ee_v1](/docs/browser-companion-mcp/transports#e2ee).

Details for all three modes: [Transport Modes](/docs/browser-companion-mcp/transports).

## Versions

| Version | Where | Status |
| --- | --- | --- |
| v0.2.0 | npm `latest`, `main` | **Released.** These docs describe v0.2.0 unless a section says otherwise. Adds opt-in multi-browser support (`list_browsers`, `--allowed-browsers`). |
| v0.3.0 | `staging` | **Unreleased.** Firefox over WebDriver BiDi, GNOME Wayland focus helper, calling-agent brand labels, stale-browser recovery, and 11 more tools. |
| Later fixes | `feat/window-isolation-default`, `feat/relay-session-hardening` | **Unreleased, feature branches.** Bot-owned windows by default, `--tack`, confirmed open results, relay reconnect after being replaced, and required E2EE key pinning. |
| v0.4.0 | local branch `feat/v0.4.0` | **In progress, not finished.** Not documented here. |
