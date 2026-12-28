#!/usr/bin/env node
import path from "node:path";
import { loadConfig, loadTransportConfig, parseArgs } from "./config.js";
import { startStdioServer, VERSION } from "./server.js";
import { startHttpServer } from "./http.js";
import { startRelayClient } from "./relay.js";
import { installGnomeHelper, uninstallGnomeHelper } from "./gnome-helper.js";
import { acquireInstanceLock } from "./instance-lock.js";
import { active_upload_dir_path, validate_upload_dir_config } from "./upload_guard.js";

const HELP = `browser-companion-mcp ${VERSION} - MCP server for dedicated local browsers (Chromium-family via CDP, Firefox via WebDriver BiDi)

Usage: browser-companion-mcp [options]
       browser-companion-mcp install-gnome-helper | uninstall-gnome-helper

Browser & CDP Options:
  --browser <path>             Browser binary (env BROWSER_COMPANION_BIN)
  --allowed-browsers <csv|all> Opt-in multi-browser allowlist: brave,chrome,chromium,edge,firefox,custom or all
                               (env BCM_ALLOWED_BROWSERS; default: primary startup browser only)
  --profile-dir <path>         Dedicated profile dir (env BROWSER_COMPANION_PROFILE_DIR,
                               default $XDG_DATA_HOME/browser-companion-mcp/profile)
  --port <n>                   Loopback debugging port for Firefox BiDi / port mode, 0 = auto
                               (env BROWSER_COMPANION_PORT, default 9222)
  --cdp-port <n>               Opt-in TCP CDP port for Chromium-family browsers, 0 = auto (env BCM_CDP_PORT).
                               WARNING: opens a local control port that other local programs can reach.
                               Default on Linux/macOS: detached browser holder over a private 0700/0600 Unix
                               socket + 32-byte token (Chromium --remote-debugging-pipe with zero TCP ports;
                               Firefox exclusive BiDi session holder; browsers stay open across restarts)
                               Firefox BiDi still listens on 127.0.0.1, but other local programs cannot use it:
                               the holder keeps Firefox's single BiDi session, blocks client session.end/session.new,
                               and terminates Firefox if that session ever ends
  --instance <name>            Named companion instance with its own profile folder and automatic port
                               (env BCM_INSTANCE); a second server on the same profile moves to the next free
                               numbered profile slot (see --max-profile-slots)
  --max-profile-slots <n>      Fallback profile slots <profile>-001..-<n> used when the profile is held by a
                               running browser or companion (0-99, 0 = off; env BCM_MAX_PROFILE_SLOTS, default 5)
  --headless                   Launch headless (env BROWSER_COMPANION_HEADLESS=1)
  --headed                     Force a visible window, overriding --headless / BROWSER_COMPANION_HEADLESS=1
  --tack                       Allow open_tab to add a tab to a window that is already open (env BCM_TACK=1, default off:
                               every open_tab that does not name an owned window opens a new window)
  --allow-unsafe-urls          Allow file:, chrome:, javascript: etc. (env BROWSER_COMPANION_ALLOW_UNSAFE_URLS=1)
  --label <name>               Owned tab/group label (env BROWSER_COMPANION_LABEL, default "Agent")
  --agent-name <name>          Cursor brand label override (env BCM_AGENT_NAME); auto-detected from the
                               MCP client name when omitted, falls back to "Agent"
  --agent-icon <png>           Local PNG icon for the configured agent on the cursor badge and hand-over
                               banner (env BCM_AGENT_ICON); max 256 KiB, max 512 x 512, else a monogram
  --agent-icon-sha256 <hex>    Require the --agent-icon file to match this SHA-256 (env BCM_AGENT_ICON_SHA256)
  --group-color <color>        Tab group color: grey,blue,red,yellow,green,pink,purple,cyan,orange (default "blue")
  --no-tab-groups              Disable bundled MV3 Tab Groups helper extension (env BROWSER_COMPANION_TAB_GROUPS=0)
  --tab-groups                 Enable the Tab Groups helper, overriding BROWSER_COMPANION_TAB_GROUPS=0
  --restore-session            Restore the previous companion browser session instead of starting fresh
                               (env BROWSER_COMPANION_RESTORE_SESSION=1, default off)
  --no-restore-session         Start fresh, overriding --restore-session / BROWSER_COMPANION_RESTORE_SESSION=1
  --process-recovery           Allow terminating stale verified companion-owned browser PIDs (default on)
  --no-process-recovery        Refuse terminating stale companion-owned browser PIDs (env BCM_PROCESS_RECOVERY=0)
  --control-unopened-windows   Allow stop to act on a Firefox on a companion profile that this companion did not launch (env BCM_CONTROL_UNOPENED_WINDOWS=1, default off)

Transport Modes (default: stdio):
  --http                       Enable direct self-hosted Streamable HTTP MCP mode (/mcp and /healthz)
  --http-port <n>              HTTP listen port, 0 = auto (env BCM_HTTP_PORT, default 3847)
  --http-host, --host <host>   HTTP bind host (env BCM_HTTP_HOST, default 127.0.0.1)
  --auth-token, --token <tok>  Required Bearer auth token for --http (env BCM_AUTH_TOKEN; required even on 127.0.0.1)
  --require-auth               Deprecated no-op (Bearer auth is always required in --http mode)
  --http-max-sessions <n>      Max concurrent --http MCP sessions (env BCM_HTTP_MAX_SESSIONS, default 32)
  --http-session-ttl-ms <ms>   Idle --http session expiry in ms (env BCM_HTTP_SESSION_TTL_MS, default 1800000)
  --allowed-origins <csv>      Extra allowed Origin headers for --http (env BCM_ALLOWED_ORIGINS)

  --relay <wss-url>            Connect outbound to a vendor-neutral WebSocket MCP relay (env BCM_RELAY_URL)
  --relay-token <tok>          Bearer token for --relay auth (env BCM_RELAY_TOKEN; falls back to --token)
  --e2ee                       Enable e2ee_v1 (X25519 + HKDF-SHA256 + AES-256-GCM) on --relay; needs --e2ee-peer-pubkey (env BCM_E2EE=1)
  --e2ee-peer-pubkey <b64url>  Pin client 32-byte X25519 public key, required with --e2ee on --relay (implies --e2ee; env BCM_E2EE_PEER_PUBKEY)
  --relay-takeover             Take over the relay companion slot even if another companion is connected
                               (logged; env BCM_RELAY_TAKEOVER=1). Without it, a companion waits while the slot is in use.

Other environment variables:
  BROWSER_COMPANION_HOST       Must be 127.0.0.1, localhost or ::1; anything else is refused
  BROWSER_COMPANION_EXTRA_ARGS Extra browser flags (cannot override debugging or profile flags)
  --upload-dir <path>          Single directory upload_file may read from (env BCM_UPLOAD_DIR).
                               Default: OS data directory browser-companion-mcp/uploads, created with mode 0700.
                               Linux: $XDG_DATA_HOME/browser-companion-mcp/uploads (or ~/.local/share/...).
                               macOS: ~/Library/Application Support/browser-companion-mcp/uploads.
                               Windows: %LOCALAPPDATA%\\browser-companion-mcp\\uploads.
  BCM_SCREENSHOT_DIR           Dedicated folder for screenshot_tab savePath
                               (default: <profile>/screenshots; paths outside this folder are refused)

  -h, --help                   Show this help
`;

try {
  const subcmd = process.argv[2];
  if (subcmd === "install-gnome-helper") {
    const res = await installGnomeHelper();
    process.stdout.write(res.message);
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
  const upload_dir_ready = validate_upload_dir_config(
    config.upload_dir_is_default ? undefined : config.upload_dir,
    { create_default: true },
  );
  process.stderr.write("browser-companion-mcp: upload_file allowed directory: " + active_upload_dir_path(upload_dir_ready.upload_dir) + "\n");
  const transport = loadTransportConfig(args);
  // BCM-CR-013: when another live companion server holds this profile, lock the next free numbered slot.
  const instance_lock = acquireInstanceLock(config.profileDir, config.instance, { max_profile_slots: config.max_profile_slots });
  if (path.resolve(instance_lock.profileDir) !== path.resolve(config.profileDir)) {
    process.stderr.write("browser-companion-mcp: profile " + config.profileDir + " is held by another companion server; using profile slot " + instance_lock.profileDir + "\n");
    config.profileDir = instance_lock.profileDir;
  }

  if (transport.mode === "http") {
    const handle = await startHttpServer(config, {
      host: transport.httpHost,
      port: transport.httpPort,
      authToken: transport.authToken,
      requireAuth: transport.requireAuth,
      allowedOrigins: transport.allowedOrigins,
      maxSessions: transport.httpMaxSessions,
      sessionTtlMs: transport.httpSessionTtlMs,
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
