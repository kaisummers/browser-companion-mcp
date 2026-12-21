#!/usr/bin/env node
import { loadConfig, loadTransportConfig, parseArgs } from "./config.js";
import { startStdioServer, VERSION } from "./server.js";
import { startHttpServer } from "./http.js";
import { startRelayClient } from "./relay.js";
import { cleanupOwned } from "./cleanup-owned.js";
import { installGnomeHelper, uninstallGnomeHelper } from "./gnome-helper.js";
import { acquireInstanceLock } from "./instance-lock.js";

const HELP = `browser-companion-mcp ${VERSION} - MCP server for dedicated local browsers (Chromium-family via CDP, Firefox via WebDriver BiDi)

Usage: browser-companion-mcp [options]
       browser-companion-mcp install-gnome-helper | uninstall-gnome-helper

Browser & CDP Options:
  --browser <path>             Browser binary (env BROWSER_COMPANION_BIN)
  --allowed-browsers <csv|all> Opt-in multi-browser allowlist: brave,chrome,chromium,edge,firefox,custom or all
                               (env BCM_ALLOWED_BROWSERS; default: primary startup browser only)
  --profile-dir <path>         Dedicated profile dir (env BROWSER_COMPANION_PROFILE_DIR,
                               default $XDG_DATA_HOME/browser-companion-mcp/profile)
  --port <n>                   Loopback CDP port, 0 = auto (env BROWSER_COMPANION_PORT, default 9222)
  --instance <name>            Named companion instance with its own profile folder and automatic port
                               (env BCM_INSTANCE); a second server on the same profile is refused
  --headless                   Launch headless (env BROWSER_COMPANION_HEADLESS=1)
  --allow-unsafe-urls          Allow file:, chrome:, javascript: etc. (env BROWSER_COMPANION_ALLOW_UNSAFE_URLS=1)
  --label <name>               Owned tab/group label (env BROWSER_COMPANION_LABEL, default "Agent")
  --agent-name <name>          Cursor brand label override (env BCM_AGENT_NAME); auto-detected from the
                               MCP client name when omitted, falls back to "Agent"
  --group-color <color>        Tab group color: grey,blue,red,yellow,green,pink,purple,cyan,orange (default "blue")
  --no-tab-groups              Disable bundled MV3 Tab Groups helper extension (env BROWSER_COMPANION_TAB_GROUPS=0)
  --no-process-recovery        Refuse terminating stale companion-owned browser PIDs (env BCM_PROCESS_RECOVERY=0)

Transport Modes (default: stdio):
  --http                       Enable direct self-hosted Streamable HTTP MCP mode (/mcp and /healthz)
  --http-port <n>              HTTP listen port, 0 = auto (env BCM_HTTP_PORT, default 3847)
  --http-host, --host <host>   HTTP bind host (env BCM_HTTP_HOST, default 127.0.0.1)
  --auth-token, --token <tok>  Bearer auth token for --http (env BCM_AUTH_TOKEN)
  --require-auth               Require Bearer auth in --http mode (auto-generates token if none set;
                               always enforced when bound to a non-loopback host)
  --allowed-origins <csv>      Extra allowed Origin headers for --http (env BCM_ALLOWED_ORIGINS)

  --relay <wss-url>            Connect outbound to a vendor-neutral WebSocket MCP relay (env BCM_RELAY_URL)
  --relay-token <tok>          Bearer token for --relay auth (env BCM_RELAY_TOKEN; falls back to --token)
  --e2ee                       Enable e2ee_v1 (X25519 + HKDF-SHA256 + AES-256-GCM) on --relay; needs --e2ee-peer-pubkey (env BCM_E2EE=1)
  --e2ee-peer-pubkey <b64url>  Pin client 32-byte X25519 public key, required with --e2ee on --relay (implies --e2ee; env BCM_E2EE_PEER_PUBKEY)
  --relay-takeover             Take over the relay companion slot even if another companion is connected
                               (logged; env BCM_RELAY_TAKEOVER=1). Without it, a companion waits while the slot is in use.

  -h, --help                   Show this help
`;

try {
  const subcmd = process.argv[2];
  if (subcmd === "install-gnome-helper") {
    const res = await installGnomeHelper();
    process.stdout.write(res.message);
    process.exit(0);
  }
  if (subcmd === "cleanup-owned") {
    const rest = process.argv.slice(3);
    const bi = rest.indexOf("--browser");
    const cfg = loadConfig(parseArgs(rest.filter((x, i) => x !== "--stop" && x !== "--force" && i !== bi && i !== bi + 1)));
    const res = await cleanupOwned({ profileDir: cfg.profileDir, stop: rest.includes("--stop"), force: rest.includes("--force"), browser: bi >= 0 ? rest[bi + 1] : undefined });
    process.stdout.write(JSON.stringify(res, null, 2) + "\n");
    process.exit(0);
  }
  if (subcmd === "uninstall-gnome-helper") {
    const res = await uninstallGnomeHelper();
    process.stdout.write(res.message);
    process.exit(0);
  }
  const args = parseArgs(process.argv.slice(2));
  if (args.help) {
    process.stdout.write(HELP);
    process.exit(0);
  }
  const config = loadConfig(args);
  const transport = loadTransportConfig(args);
  acquireInstanceLock(config.profileDir, config.instance);

  if (transport.mode === "http") {
    const handle = await startHttpServer(config, {
      host: transport.httpHost,
      port: transport.httpPort,
      authToken: transport.authToken,
      requireAuth: transport.requireAuth,
      allowedOrigins: transport.allowedOrigins,
    });
    const shutdown = () => {
      void handle.close().finally(() => process.exit(0));
    };
    process.on("SIGINT", shutdown);
    process.on("SIGTERM", shutdown);
  } else if (transport.mode === "relay") {
    const handle = await startRelayClient(config, {
      relayUrl: transport.relayUrl!,
      token: transport.relayToken,
      e2ee: transport.e2ee,
      e2eePeerPubKey: transport.e2eePeerPubKey,
      takeover: transport.relayTakeover,
      onPermanentClose: () => {
        void handle.close().finally(() => process.exit(1));
      },
    });
    const shutdown = () => {
      void handle.close().finally(() => process.exit(0));
    };
    process.on("SIGINT", shutdown);
    process.on("SIGTERM", shutdown);
  } else {
    await startStdioServer(config);
  }
} catch (e) {
  process.stderr.write(`browser-companion-mcp: ${(e as Error).message}\n`);
  process.exit(1);
}
