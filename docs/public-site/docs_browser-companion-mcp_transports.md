# Three transport modes

Site path: `/docs/browser-companion-mcp/transports`

A "transport" is simply *how* your AI assistant and `browser-companion-mcp` talk to each other. There are three ways, and this page helps you pick one before getting into the flags. In every mode the local padlock privacy stand-off runs inside your local companion process before any response leaves your machine. `--http` and `--relay` cannot be combined.

On this page: Which mode should I choose? · Mode 1: stdio · Mode 2: --http · Mode 3: --relay · e2ee_v1 · Relay wire contract · Process & architecture · Security · Flags & env vars · Not released yet

## Which mode should I choose?

Start with the simplest question: **is your AI assistant running on the same computer as the browser?**

- **Yes, same computer, and the assistant is a desktop app** (Claude Desktop, Cursor or Grok Bot on your laptop): choose **Mode 1: local `stdio`**. It is the default, needs no account, no key and no network connection for MCP. Easiest and most private.
- **The assistant runs elsewhere but you want to host the connection yourself** (for example another machine on your own network, or your own tunnel): choose **Mode 2: self-hosted `--http`**. The companion runs locally as a service and serves MCP over HTTP; you control the token, the bind address and any tunnel. The a.genticly.com relay is not involved at all.
- **The assistant runs in the cloud** (a remote AI agent) and you do not want to run tunnels or open ports: choose **Mode 3: `--relay` through a.genticly.com**. Your computer connects outwards to the gateway, and the remote agent sends its requests to the gateway with your API key. Add `--e2ee` so even the relay cannot read the contents.

| Mode | Best when | Needs | Network exposure |
| --- | --- | --- | --- |
| `stdio` (default) | The AI client runs on the same computer and can start programs | Node.js 22+ only | None: no listening socket for MCP |
| `--http` | You want a local or self-hosted HTTP endpoint, optionally behind your own tunnel | A Bearer token (`BCM_AUTH_TOKEN`) recommended; required off loopback | Loopback only by default (`127.0.0.1:3847`) |
| `--relay` | A remote AI agent needs to reach the browser on your computer | A free a.genticly.com API key (`BCM_RELAY_TOKEN`) | Outbound `wss://` connection only; no inbound ports |

Whichever you pick, the privacy stand-off and tab ownership rules are exactly the same. You are choosing a route for the messages, not a different set of safety rules.

## Mode 1 &middot; Local `stdio` (default)

**In plain English:** your AI app starts `browser-companion-mcp` itself, like opening a helper program, and the two chat privately through that program's input and output. Nothing listens on the network.

The MCP client spawns `browser-companion-mcp` as a child process and speaks MCP over stdin/stdout. No listening socket is opened for MCP, so there is zero network exposure. The server stops when the client closes it.

```bash
npx -y browser-companion-mcp
```

## Mode 2 &middot; Direct self-hosted `--http` (zero relay)

The companion runs locally as a service. It serves MCP Streamable HTTP at `/mcp` plus `GET /healthz`, and binds to `127.0.0.1:3847` by default. No relay, account or API key is involved.

```bash
export BCM_AUTH_TOKEN="$(openssl rand -base64 32)"
npx -y browser-companion-mcp --http --http-port 3847 --require-auth
```

- **Loopback by default.** `--http-host` / `--host` (env `BCM_HTTP_HOST`) changes the bind address. A non-loopback bind always enforces Bearer auth and generates a random token if none is set.
- **`--require-auth`** (env `BCM_REQUIRE_AUTH=1`) enforces `Authorization: Bearer <token>` even on loopback; missing or wrong tokens get HTTP `401`. Tokens are compared in constant time. Setting `BCM_AUTH_TOKEN` (or `--auth-token` / `--token`) also enables the check.
- **Origin guard.** Requests carrying an `Origin` header are accepted only from loopback origins or origins listed in `--allowed-origins <csv>` (env `BCM_ALLOWED_ORIGINS`); others get HTTP `403`. This blocks CSRF / DNS-rebinding from web pages. Non-browser clients omit `Origin`.
- Other responses: `404` unknown path or unknown `mcp-session-id`, `405` unsupported method, `413` body over 4 MiB, `400` invalid JSON or missing `mcp-session-id`.

### Remote access through your own tunnel

Keep the server on loopback with auth required, and expose it only through a tunnel you control:

```bash
cloudflared tunnel --url http://127.0.0.1:3847
# or
tailscale funnel 3847
```

Point the remote client at `https://<your-tunnel-host>/mcp` with `Authorization: Bearer $BCM_AUTH_TOKEN`. If a browser-based client sends a non-loopback `Origin`, add it to `--allowed-origins`.

## Mode 3 &middot; Plug-and-play `--relay`

**Environment URLs.** Beta relay: `wss://testing-a.genticly.com/api/v1/ksdm/browser-companion-mcp` (keys start `gen_test_`). Production relay: `wss://a.genticly.com/api/v1/ksdm/browser-companion-mcp` (keys start `gen_live_`). A key only works on the environment that issued it.

The companion opens an outbound WebSocket (subprotocol `mcp-relay-v1`) to the relay route, authenticated with your API key as a Bearer token:

```bash
export BCM_RELAY_TOKEN="<your gen_live_ API key>"
npx -y browser-companion-mcp --relay wss://a.genticly.com/api/v1/ksdm/browser-companion-mcp --e2ee
```

- Companion URL (WebSocket): `wss://a.genticly.com/api/v1/ksdm/browser-companion-mcp`. Use `wss://`; plain `ws://` is refused except on loopback.
- Agent URL (HTTPS POST of JSON-RPC 2.0, an `mcp_request` frame, an `e2ee_v1` envelope, or a `key_exchange` frame): `https://a.genticly.com/api/v1/ksdm/browser-companion-mcp` with `Authorization: Bearer <API key>`. `GET .../status` reports whether the companion is connected and its E2EE public key.
- The relay route is request/response over HTTPS POST; it is not an MCP Streamable HTTP session endpoint. Agents integrate by POSTing JSON-RPC requests.
- On disconnect the companion reconnects with exponential backoff, and stops on permanent close codes `4001`, `4003`, `4004` and `1008`. (On the unreleased branch `feat/window-isolation-default`, a `4003` close whose reason says the companion was *replaced* is treated differently; see [Not released yet](#unreleased).)
- The relay allows **one companion connection per key**. A newer companion connection replaces the old one, which is closed with `4003`.
- Without `--e2ee`, payloads travel as plaintext inside TLS 1.3 and the relay forwards them without storing them.

## e2ee_v1 end-to-end encryption

**In plain English:** relay traffic is always protected in transit by TLS 1.3, but without end-to-end encryption the relay itself handles the messages in readable form while forwarding them (in memory only, never stored). **End-to-end encryption** adds a second lock that only your companion and the AI agent hold the keys to: they agree on a shared secret directly, and everything in between, including the a.genticly.com relay, sees only scrambled data. `e2ee_v1` is the name of that encryption format. Turn it on with `--e2ee`; "pin" the agent's public key with `--e2ee-peer-pubkey` so your companion refuses to talk to an impostor holding a different key.

Released v0.2.0:

- `--e2ee` (env `BCM_E2EE=1`) enables `e2ee_v1`: X25519 ECDH key agreement, HKDF-SHA256 (info `mcp-relay-e2ee-v1`, optional salt from `key_exchange`), and AES-256-GCM.
- Nonces are 96-bit (4-byte random prefix + 64-bit monotonic counter); received nonces are tracked and replays rejected. The AES-GCM AAD is bound to the correlation id.
- With E2EE on, the companion rejects plaintext `mcp_request` frames.
- `--e2ee-peer-pubkey <base64url>` (env `BCM_E2EE_PEER_PUBKEY`) pins the agent's 32-byte X25519 public key and implies `--e2ee`. A different peer key fails with `Peer X25519 public key does not match pinned --e2ee-peer-pubkey`.
- The companion logs its own X25519 public key on connect so the agent can pin it in turn.
- **Pin the key.** Without a pin, the key exchange passes through the relay, so a relay that substituted its own key could read the traffic. Always start with `--e2ee-peer-pubkey`.

```bash
npx -y browser-companion-mcp --relay wss://a.genticly.com/api/v1/ksdm/browser-companion-mcp --e2ee-peer-pubkey <agent-x25519-pubkey-base64url>
```

**Unreleased (`feat/relay-session-hardening`):** the pin becomes mandatory. `--e2ee` on `--relay` without `--e2ee-peer-pubkey` (or `BCM_E2EE_PEER_PUBKEY`) stops at startup with `--e2ee on --relay requires the client's pinned public key`. The list of used messages is tied to the derived session key and is never cleared, so repeating or changing the key exchange cannot make an earlier message acceptable again.

## mcp-relay-v1 wire contract

This section is for developers building a relay client or agent integration. If you just want to use `browser-companion-mcp`, you can safely skip it; the companion handles all of this for you.

| Item | Detail |
| --- | --- |
| Upgrade headers | `Sec-WebSocket-Protocol: mcp-relay-v1`, `Authorization: Bearer <token>` |
| Ready | `{ "type": "ready", "sessionId": "...", "e2eeSupported": true }` (relay → companion) |
| Heartbeat | `{ "type": "ping", "ts": ... }` ↔ `{ "type": "pong", "ts": ... }`; companion pings every 60 s |
| Key exchange | `{ "type": "key_exchange", "pubKey": "<base64url X25519>", "salt": "<optional>" }` |
| Plaintext MCP | `{ "type": "mcp_request", "id": ..., "payload": <JSON-RPC> }` → `mcp_response` (or `mcp_ack` for notifications) |
| Encrypted MCP | `{ "type": "mcp_request", "id": ..., "e2ee": { "v": "e2ee_v1", "nonce": ..., "ciphertext": ..., "tag": ... } }` |
| Permanent close codes | `4001` key revoked/unauthorized · `4003` forbidden / replaced by newer session · `4004` invalid endpoint · `1008` policy violation |

## Process & architecture

```text
Without the relay (local):
  AI client ──stdio──▶ browser-companion-mcp ──loopback CDP──▶ dedicated browser (own profile)
  AI client ──HTTP /mcp (+ Bearer)──▶ browser-companion-mcp --http ──loopback CDP──▶ dedicated browser

With the relay:
  remote AI agent ──HTTPS POST──▶ a.genticly.com relay ◀──outbound wss://── browser-companion-mcp --relay ──loopback CDP──▶ dedicated browser
```

- **One server process per transport.** The same binary serves `stdio`, `--http` or `--relay`. Pick one per process.
- **Dedicated browser.** The companion launches the browser with its own `--user-data-dir` and a debug port bound to `127.0.0.1` (default `9222`, or a free port if that one is taken). It talks to the browser only over that loopback connection.
- **Finding a running companion browser.** `browser-companion-launch` or an earlier server run writes a marker file (`browser-companion-instance.json`) with the pid, port and profile. The server checks the marker and the process command line before reconnecting, so a personal browser with debugging enabled is never used.
- **Which browser.** `--browser` / `BROWSER_COMPANION_BIN`, else the OS default browser if it is Chromium-family, else Brave → Chrome → Chromium → Edge.
- **Multi-browser (v0.2.0, opt-in).** `--allowed-browsers brave,chrome,edge` or `all` lets `open_tab` take a `browser` key. Each secondary browser starts on demand with its own profile (`<profileDir>/browsers/<name>`) and its own loopback port. `list_browsers` shows what is installed, allowed and running.
- **Ownership state.** Tabs opened by `open_tab` are recorded in `browser-companion-owned-tabs.json` in the profile directory, so ownership survives a server restart. A corrupt state file fails closed.
- **Helper extension.** The bundled Tab Groups extension is loaded into the dedicated browser at launch.
- **Stopping.** `stop_browser` or `browser-companion-launch --stop` closes the companion browser gracefully and waits for it to exit.

## Security

- **Loopback only.** The browser debug port is bound to loopback, `BROWSER_COMPANION_HOST` must be loopback, and `--http` binds to `127.0.0.1` unless you change it.
- **Separate profile.** Personal browser profile paths, the home directory and filesystem roots are refused as the profile directory.
- **Tab ownership.** Every read, navigation, input, screenshot, focus and close checks that the tab was opened by `open_tab`.
- **Privacy stand-off.** Login, MFA/OTP, Cloudflare Access, Turnstile/CAPTCHA and sign-in pages lock the tab locally. See [Tools & features](/docs/browser-companion-mcp/tools#privacy).
- **URL policy.** Only `http://` and `https://` unless `--allow-unsafe-urls`; URLs with embedded credentials are always rejected.
- **`--http` protection.** Bearer auth (required off loopback, recommended on loopback) and the Origin guard.
- **Relay protection.** `wss://` only (plain `ws://` on loopback only), API key as a Bearer token, and optional `e2ee_v1`. Use `--e2ee` together with `--e2ee-peer-pubkey`.
- **Secrets.** Pass keys with `BCM_RELAY_TOKEN` and `BCM_AUTH_TOKEN`, loaded from your OS keyring. Flags such as `--relay-token` put secrets in the process argument list, where other local users can see them. If `--http` generates a token itself, it is printed once to stderr; treat that output as sensitive.

## CLI flags & environment variables

Released v0.2.0:

| CLI flag | Environment variable | Default / purpose |
| --- | --- | --- |
| `--browser <path>` | `BROWSER_COMPANION_BIN` | Auto-detect: OS default Chromium-family browser, else Brave → Chrome → Chromium → Edge |
| `--allowed-browsers <csv\|all>` | `BCM_ALLOWED_BROWSERS` (alias `BROWSER_COMPANION_ALLOWED_BROWSERS`) | Primary startup browser only. Opt-in list: `brave`, `chrome`, `chromium`, `edge`, `custom`, or `all` |
| `--profile-dir <path>` | `BROWSER_COMPANION_PROFILE_DIR` | `$XDG_DATA_HOME/browser-companion-mcp/profile` (default `~/.local/share/browser-companion-mcp/profile`) |
| `--port <n>` (0 = auto) | `BROWSER_COMPANION_PORT` | `9222` loopback CDP port; falls back to a free port if taken |
| `--headless` / `--headed` | `BROWSER_COMPANION_HEADLESS=1` | Headed |
| `--allow-unsafe-urls` | `BROWSER_COMPANION_ALLOW_UNSAFE_URLS=1` | Off; only `http://`/`https://` allowed |
| `--label <name>` | `BROWSER_COMPANION_LABEL` | `Agent` (max 60 chars) |
| `--group-color <color>` | `BROWSER_COMPANION_GROUP_COLOR` | `blue` (grey, blue, red, yellow, green, pink, purple, cyan, orange) |
| `--no-tab-groups` / `--tab-groups` | `BROWSER_COMPANION_TAB_GROUPS=0` | Tab Groups helper enabled |
| `--restore-session` / `--no-restore-session` | `BROWSER_COMPANION_RESTORE_SESSION=1` | Fresh start |
| – | `BROWSER_COMPANION_HOST` | Must be loopback; anything else is refused |
| – | `BROWSER_COMPANION_EXTRA_ARGS` | Extra Chromium flags (cannot override debugging/profile flags) |
| `--http` | `BCM_HTTP=1` | Off (stdio default) |
| `--http-port <n>` | `BCM_HTTP_PORT` | `3847` |
| `--http-host` / `--host <host>` | `BCM_HTTP_HOST` | `127.0.0.1` |
| `--auth-token` / `--token <tok>` | `BCM_AUTH_TOKEN` | None; auto-generated with `--require-auth` or non-loopback bind |
| `--require-auth` | `BCM_REQUIRE_AUTH=1` | Off on loopback; always on for non-loopback |
| `--allowed-origins <csv>` | `BCM_ALLOWED_ORIGINS` | Loopback origins only |
| `--relay <wss-url>` | `BCM_RELAY_URL` | None |
| `--relay-token <tok>` | `BCM_RELAY_TOKEN` | None; falls back to `--token`. Prefer the env var |
| `--e2ee` | `BCM_E2EE=1` | Off |
| `--e2ee-peer-pubkey <b64url>` | `BCM_E2EE_PEER_PUBKEY` | None; implies `--e2ee`. Recommended whenever `--e2ee` is used |
| `-h` / `--help` | – | Show help |

`BROWSER_COMPANION_HTTP`, `BROWSER_COMPANION_HTTP_PORT`, `BROWSER_COMPANION_HTTP_HOST`, `BROWSER_COMPANION_AUTH_TOKEN`, `BROWSER_COMPANION_RELAY_URL` and `BROWSER_COMPANION_RELAY_TOKEN` are accepted as aliases. Launcher-only flags: `--json`, `--status`, `--stop`.

### Flags added after v0.2.0 (not released)

| CLI flag | Environment variable | Where | Default / purpose |
| --- | --- | --- | --- |
| `--agent-name <name>` | `BCM_AGENT_NAME` | `staging` (unreleased) | Cursor brand label override; auto-detected from the MCP client name when omitted, falls back to `Agent` |
| `--no-process-recovery` | `BCM_PROCESS_RECOVERY=0` | `staging` (unreleased) | Process recovery on. Refuses to terminate stale companion-owned browser processes |
| `--allowed-browsers` value `firefox` | `BCM_ALLOWED_BROWSERS` | `staging` (unreleased) | Firefox can be allowed as a secondary browser |
| `install-gnome-helper` / `uninstall-gnome-helper` (subcommands) | – | `staging` (unreleased) | Install or remove the bundled GNOME Shell focus helper |
| – | `BCM_UPLOAD_DIRS` | `staging` (unreleased) | Extra folders `upload_file` may read from, besides `<profile>/companion-uploads` |
| `--tack` | `BCM_TACK=1` (alias `BROWSER_COMPANION_TACK`) | `feat/window-isolation-default` and branches built on it (unreleased) | Off. Lets `open_tab` add a plain tab to an already open window, as v0.2.0 does. Without it, `open_tab` opens a new window owned by the calling agent |
| `--e2ee` (changed) | `BCM_E2EE=1` | `feat/relay-session-hardening` (unreleased) | On `--relay`, requires `--e2ee-peer-pubkey`; otherwise the companion stops at startup |
| `--e2ee-peer-pubkey <b64url>` (changed) | `BCM_E2EE_PEER_PUBKEY` | `feat/relay-session-hardening` (unreleased) | Required with `--e2ee` on `--relay`; pins the client's 32-byte X25519 public key |

## Not released yet

These changes are on feature branches only. They are not in npm `latest` (v0.2.0) and not on `staging`.

### Bot-owned windows and `--tack` (`feat/window-isolation-default`)

- **Default: isolated.** `open_tab` opens a **new browser window** owned by the calling agent, instead of adding a tab to a window that is already open. `newWindow: false` without `--tack` or `windowTargetId` is treated the same way. Background windows open unfocused, behind the user's work where the platform allows it.
- **Joining a bot-owned window.** `windowTargetId` (the `targetId` of a tab from an earlier `open_tab` that created a new window) opens the new tab inside that window. It is refused if the window belongs to another agent, holds tabs the companion does not own, or was not opened as a new window by `open_tab`.
- **`--tack` opt-in.** Start the companion with `--tack` (or `BCM_TACK=1`), or pass `tack: true` to one `open_tab` call, to keep the v0.2.0 behaviour: a plain tab in the existing window unless `newWindow` is asked for.
- **Confirmed results.** `open_tab` reports `opened`, `status` (`opened` or `not_confirmed`), `windowConfirmed`, `windowCreated`, `confirmedWindowId`, and `notConfirmedReason` when it could not confirm. It also reports `owner`, `isolation` (`isolated` or `tack`) and `tack`. A caller should check `opened` before assuming a window appeared.
- **Helper over CDP.** The bundled helper is loaded over CDP so new tabs can join a bot-owned window.

### Relay reconnect after being replaced (`feat/window-isolation-default`)

When another companion connection takes the relay slot for the same key, the relay closes the earlier companion with `4003` and the reason "Replaced by newer companion session". In v0.2.0 and on `staging`, every `4003` is permanent and the companion stops. On this branch, a `4003` whose reason says *replaced* is not permanent: the displaced companion waits with backoff and checks `GET .../status` over HTTPS, and reconnects only once the relay reports no companion. It does not take the slot back from a companion that is still connected. Other `4003` closes, and `4001`, `4004` and `1008`, stay permanent.

### Pinned E2EE (`feat/relay-session-hardening`)

See [e2ee_v1](#e2ee). Also on this branch (from `fix/claude-retest-followups`): an `https://` relay address is accepted and used as `wss://`, and a missing or rejected relay key is reported clearly.
