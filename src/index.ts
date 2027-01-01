#!/usr/bin/env node
import fs from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";
import { loadConfig, loadTransportConfig, parseArgs } from "./config.js";
import { reject_unsupported_writable_browser_opt_in } from "./browser_launch_identity.js";
import { startStdioServer, VERSION } from "./server.js";
import { startHttpServer } from "./http.js";
import { startRelayClient } from "./relay.js";
import { rotate_identity_key } from "./identity_key_store.js";
import { load_or_create_bridge_client_key } from "./pin_store.js";
import { start_relay_bridge } from "./bridge.js";
import { installGnomeHelper, uninstallGnomeHelper } from "./gnome-helper.js";
import { acquireInstanceLock } from "./instance-lock.js";
import { UserBrowserSessionManager, parse_deny_sites_list, resolve_configured_deny_sites } from "./user_browser_session.js";
import {
  NativeMessagingHost,
  NativeIpcServer,
  default_user_session_ipc_dir,
  user_session_ipc_id,
  read_deny_sites_for_native_host,
  derive_chromium_extension_id_from_key,
  detect_native_host_launch,
  install_native_host_manifest,
  uninstall_native_host_manifest,
  type NativeHostBrowser,
} from "./native_messaging_host.js";
import { active_upload_dir_path, validate_upload_dir_config } from "./upload_guard.js";

const HELP = `browser-companion-mcp ${VERSION} - MCP server for dedicated local browsers (Chromium-family via CDP, Firefox via WebDriver BiDi)

Usage: browser-companion-mcp [options]
       browser-companion-mcp install-gnome-helper | uninstall-gnome-helper
       browser-companion-mcp install-native-host [--extension-id <id>] [--browser chrome|brave|edge|chromium|all]
       browser-companion-mcp uninstall-native-host [--browser chrome|brave|edge|chromium|all]
       browser-companion-mcp --native-host
       browser-companion-mcp rotate-identity [--instance <name>] --confirm
       browser-companion-mcp bridge --relay <wss-url> [--pin <fingerprint-or-pubkey>] [--instance <name>] [--relay-token <tok>] [--trust-on-first-use] [--replace-pin] [--e2ee-require-v2] [--print-client-pubkey]

Browser & CDP Options:
  --browser <path>             Browser binary (env BROWSER_COMPANION_BIN)
  --allowed-browsers <csv|all> Opt-in multi-browser allowlist: brave,chrome,chromium,edge,firefox,custom or all
                               (env BCM_ALLOWED_BROWSERS; default: primary startup browser only)
  --profile-dir <path>         Dedicated profile dir (env BROWSER_COMPANION_PROFILE_DIR,
                               default $XDG_DATA_HOME/browser-companion-mcp/profile)
  --port <n>                   Loopback debugging port for Firefox BiDi / port mode, 0 = auto
                               (env BROWSER_COMPANION_PORT, default 9222)
  --cdp-port <n>               Opt-in TCP CDP port for Chromium-family browsers, 0 = auto (env BCM_CDP_PORT).
  --windows-pipe-holder        Opt-in Windows zero-port named-pipe holder for Chromium-family browsers (env BCM_WINDOWS_PIPE_HOLDER=1).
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
  Writable browsers are not supported in beta.1.
                               The --allow-writable-browser flag and BROWSER_COMPANION_ALLOW_WRITABLE_BROWSER
                               are rejected. Use a system-installed browser, or --browser
                               with a system-owned binary.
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
  --tools <groups|standard>    Load only some tool groups, comma-separated: core, forms, debug, display, or standard
                               (env BCM_TOOLS or BROWSER_COMPANION_TOOLS; CLI overrides env; default standard =
                               core, forms, debug, display; all is the old name for standard). Restricted groups network_mock and user_browser load
                               only when named. end_user_browser_session is always loaded. Fixed at startup;
                               tools outside the loaded groups are hidden and refused. Saves context; not a
                               privacy control (core can still click, type, extract and take screenshots)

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
  --e2ee                       Optional on --relay: encryption is always on there. Local stdio/http keep the previous meaning (env BCM_E2EE=1)
  --e2ee-peer-pubkey <b64url>  Pin client 32-byte X25519 public key, required on --relay (env BCM_E2EE_PEER_PUBKEY)
  --e2ee-require-v2            Require e2ee_v2 on --relay and reject legacy e2ee_v1 from the first frame (env BCM_E2EE_REQUIRE_V2=1)
                               Default off during the e2ee_v1 transition (P): a session that authenticates e2ee_v2 is
                               pinned to e2ee_v2 and refuses later e2ee_v1 frames, including after re-key.
  --relay-takeover             Take over the relay companion slot even if another companion is connected
                               (logged; env BCM_RELAY_TAKEOVER=1). Without it, a companion waits while the slot is in use.

Pinned Relay Client Bridge & Identity Key (AG-CR-243):
  bridge                       Run local stdio MCP client bridge over E2EE relay (only supported relay client)
    --relay <wss-url>          Relay WebSocket URL (env BCM_RELAY_URL)
    --pin <fp-or-pubkey>       Companion Ed25519 identity pubkey, grouped SHA-256 fingerprint, or bcm-pin-v1: code
                               (env BCM_BRIDGE_PIN); saved per instance in owner-only 0600 file once verified
    --instance <name>          Instance name, 1-32 chars [A-Za-z0-9_-], no dots (env BCM_INSTANCE, default "default")
    --relay-token, --token     Bearer token for relay auth (env BCM_RELAY_TOKEN)
    --trust-on-first-use       Prompt on /dev/tty to confirm fingerprint locally when no pin is saved (fails closed if non-interactive)
    --replace-pin              Explicitly replace a saved pin after out-of-band key rotation (requires --pin <new>)
    --e2ee-require-v2          Require e2ee_v2 and reject legacy e2ee_v1 frames (env BCM_E2EE_REQUIRE_V2=1)
    --print-client-pubkey      Print this instance's bridge X25519 public key (for companion --e2ee-peer-pubkey) and exit

  rotate-identity              Rotate the lasting per-instance companion Ed25519 identity key (requires --confirm)
    --instance <name>          Instance name (env BCM_INSTANCE, default "default")
    --confirm                  Required confirmation flag; rotating invalidates all pinned client bridges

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
  BCM_SCRIPT_DIR               Dedicated folder for record_script / replay_script JSON files
                               (default: <profile>/scripts; paths outside this folder are refused)

  -h, --help                   Show this help
`;

try {
  reject_unsupported_writable_browser_opt_in(
    process.argv.slice(2).some((arg) => arg === "--allow-writable-browser" || arg.startsWith("--allow-writable-browser=")),
    process.env,
  );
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
  if (subcmd === "rotate-identity") {
    const argv_rest = process.argv.slice(3);
    let instance: string | undefined = process.env.BCM_INSTANCE;
    let confirm = false;
    for (let i = 0; i < argv_rest.length; i++) {
      const a = argv_rest[i];
      const eq = a.indexOf("=");
      const [flag, inline] = a.startsWith("--") && eq > 0 ? [a.slice(0, eq), a.slice(eq + 1)] : [a, undefined];
      const val = () => {
        const v = inline ?? argv_rest[++i];
        if (v === undefined) throw new Error(`Missing value for ${flag}`);
        return v;
      };
      if (flag === "--confirm") confirm = true;
      else if (flag === "--instance") instance = val();
      else if (flag === "-h" || flag === "--help") {
        process.stdout.write(HELP);
        process.exit(0);
      } else {
        throw new Error(`Unknown argument for rotate-identity: ${a}`);
      }
    }
    const res = await rotate_identity_key({ instance, confirm });
    process.stdout.write(
      `Rotated companion identity key for instance "${res.identity.instance}" (${res.identity.storage}).\n` +
        (res.previous_fingerprint_grouped ? `Previous fingerprint sha256: ${res.previous_fingerprint_grouped}\n` : "") +
        `New identity public key:     ${res.identity.public_key_b64}\n` +
        `New fingerprint sha256:      ${res.identity.fingerprint_grouped}\n` +
        `Update each client bridge out of band with: --pin "${res.identity.fingerprint_grouped}" --replace-pin\n`,
    );
    process.exit(0);
  }
  if (subcmd === "bridge") {
    const argv_rest = process.argv.slice(3);
    let relay_url: string | undefined = process.env.BCM_RELAY_URL;
    let token: string | undefined = process.env.BCM_RELAY_TOKEN;
    let pin: string | undefined = process.env.BCM_BRIDGE_PIN;
    let instance: string | undefined = process.env.BCM_INSTANCE;
    let trust_on_first_use = false;
    let replace_pin = false;
    let e2ee_require_v2 = /^(1|true|yes)$/i.test((process.env.BCM_E2EE_REQUIRE_V2 ?? "").trim());
    let print_client_pubkey = false;
    for (let i = 0; i < argv_rest.length; i++) {
      const a = argv_rest[i];
      const eq = a.indexOf("=");
      const [flag, inline] = a.startsWith("--") && eq > 0 ? [a.slice(0, eq), a.slice(eq + 1)] : [a, undefined];
      const val = () => {
        const v = inline ?? argv_rest[++i];
        if (v === undefined) throw new Error(`Missing value for ${flag}`);
        return v;
      };
      if (flag === "--relay") relay_url = val();
      else if (flag === "--relay-token" || flag === "--token") token = val();
      else if (flag === "--pin") pin = val();
      else if (flag === "--instance") instance = val();
      else if (flag === "--trust-on-first-use") trust_on_first_use = true;
      else if (flag === "--replace-pin") replace_pin = true;
      else if (flag === "--e2ee-require-v2") e2ee_require_v2 = true;
      else if (flag === "--print-client-pubkey") print_client_pubkey = true;
      else if (flag === "-h" || flag === "--help") {
        process.stdout.write(HELP);
        process.exit(0);
      } else {
        throw new Error(`Unknown argument for bridge: ${a}`);
      }
    }
    if (print_client_pubkey) {
      const pair = load_or_create_bridge_client_key({ instance });
      process.stdout.write(pair.publicKeyBase64Url + "\n");
      process.exit(0);
    }
    if (!relay_url || !relay_url.trim()) {
      throw new Error("bridge requires --relay <wss-url> (or BCM_RELAY_URL).");
    }
    const handle = await start_relay_bridge({
      relay_url,
      token,
      instance,
      pin,
      trust_on_first_use,
      replace_pin,
      e2ee_require_v2,
      on_fatal_error: () => {
        void handle.close().finally(() => process.exit(1));
      },
    });
    const shutdown = () => {
      void handle.close().finally(() => process.exit(0));
    };
    process.on("SIGINT", shutdown);
    process.on("SIGTERM", shutdown);
    process.stdin.resume();
    await new Promise(() => {});
  }
  const native_host_launch = detect_native_host_launch(process.argv.slice(2), read_pinned_user_session_extension_id());
  if (native_host_launch === "rejected_extension") {
    process.stderr.write("Refusing native-host launch from a non-pinned extension origin.\n");
    process.exit(1);
  }
  if (native_host_launch === "native_host") {
    // H5: load configured --deny-sites (argv/env) unioned with the list published by the MCP server.
    const ipc_runtime_dir = default_user_session_ipc_dir();
    const ipc_session_id = user_session_ipc_id();
    // Low: fail closed when the MCP-published deny-sites file is missing/unreadable: leave the extension
    // unconfigured so it refuses every user-tab command, instead of assuming an empty deny list.
    const published_deny_sites = read_deny_sites_for_native_host(ipc_runtime_dir, ipc_session_id);
    const deny_sites_available = published_deny_sites !== null;
    const deny_sites = parse_deny_sites_list([
      ...resolve_configured_deny_sites(process.argv.slice(2)),
      ...(published_deny_sites ?? []),
    ]);
    const manager = new UserBrowserSessionManager({ deny_sites });
    const host = new NativeMessagingHost({ input: process.stdin, output: process.stdout, manager, host_version: VERSION });
    host.start();
    host.set_policy_loaded(deny_sites_available);
    if (deny_sites_available) host.configure_deny_sites(deny_sites);
    else process.stderr.write("deny_sites_unavailable: published deny-sites file missing or unreadable; user-tab commands stay blocked.\n");
    const ipc_server = new NativeIpcServer(ipc_runtime_dir, ipc_session_id);
    await ipc_server.start((msg, auth_ctx) => host.handle_mcp_ipc_request(msg, auth_ctx));
    const shutdown = () => {
      void ipc_server.stop().finally(() => host.close().finally(() => process.exit(0)));
    };
    process.on("SIGINT", shutdown);
    process.on("SIGTERM", shutdown);
    process.stdin.resume();
    // Stay alive while Chromium keeps stdin open.
    await new Promise(() => {});
  }
  if (subcmd === "install-native-host") {
    const argv_rest = process.argv.slice(3);
    const extension_ids: string[] = [];
    let browser_arg = "all";
    for (let i = 0; i < argv_rest.length; i++) {
      if (argv_rest[i] === "--extension-id" && argv_rest[i + 1]) {
        extension_ids.push(argv_rest[++i]);
      } else if (argv_rest[i] === "--browser" && argv_rest[i + 1]) {
        browser_arg = argv_rest[++i].toLowerCase();
      }
    }
    if (extension_ids.length === 0) {
      const pinned = read_pinned_user_session_extension_id();
      if (pinned) extension_ids.push(pinned);
    }
    const valid_browsers: NativeHostBrowser[] =
      browser_arg === "all"
        ? ["chrome", "brave", "edge", "chromium"]
        : (browser_arg.split(",").filter((b): b is NativeHostBrowser =>
            b === "chrome" || b === "brave" || b === "edge" || b === "chromium",
          ));
    if (valid_browsers.length === 0) {
      process.stderr.write(`Unsupported --browser value "${browser_arg}". Use chrome, brave, edge, chromium, or all.\n`);
      process.exit(1);
    }
    const host_path = path.resolve(process.argv[1] || "browser-companion-mcp");
    try {
      const res = install_native_host_manifest({
        host_path,
        extension_ids,
        browsers: valid_browsers,
        write_wrapper: true,
      });
      process.stdout.write(`Installed Native Messaging host manifest (${res.manifest.name}):\n`);
      if (res.wrapper_path) {
        process.stdout.write(`  Wrapper (0755): ${res.wrapper_path}\n`);
      }
      for (const file_path of res.written) {
        process.stdout.write(`  - ${file_path}\n`);
      }
      for (const hint of res.windows_registry_hints) {
        process.stdout.write(`  [Windows registry] ${hint}\n`);
      }
      process.exit(0);
    } catch (err) {
      process.stderr.write(`Failed to install Native Messaging host: ${(err as Error).message}\n`);
      process.exit(1);
    }
  }
  if (subcmd === "uninstall-native-host") {
    const argv_rest = process.argv.slice(3);
    let browser_arg = "all";
    for (let i = 0; i < argv_rest.length; i++) {
      if (argv_rest[i] === "--browser" && argv_rest[i + 1]) {
        browser_arg = argv_rest[++i].toLowerCase();
      }
    }
    const valid_browsers: NativeHostBrowser[] =
      browser_arg === "all"
        ? ["chrome", "brave", "edge", "chromium"]
        : (browser_arg.split(",").filter((b): b is NativeHostBrowser =>
            b === "chrome" || b === "brave" || b === "edge" || b === "chromium",
          ));
    if (valid_browsers.length === 0) {
      process.stderr.write(`Unsupported --browser value "${browser_arg}". Use chrome, brave, edge, chromium, or all.\n`);
      process.exit(1);
    }
    const res = uninstall_native_host_manifest({ browsers: valid_browsers });
    process.stdout.write(`Uninstalled Native Messaging host manifests:\n`);
    for (const file_path of res.removed) {
      process.stdout.write(`  Removed: ${file_path}\n`);
    }
    if (res.wrapper_removed) {
      process.stdout.write(`  Removed wrapper: ${res.wrapper_removed}\n`);
    }
    if (res.removed.length === 0 && !res.wrapper_removed) {
      process.stdout.write(`  (No manifests found for: ${valid_browsers.join(", ")})\n`);
    }
    for (const hint of res.windows_registry_hints) {
      process.stdout.write(`  [Windows registry] ${hint}\n`);
    }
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
      e2eeRequireV2: transport.e2ee_require_v2,
      takeover: transport.relayTakeover,
      instance: config.instance,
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

/** Pinned extension ID derived from the bundled user-session-bridge manifest "key". */
function read_pinned_user_session_extension_id(): string | null {
  try {
    const manifest_path = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "extension", "user-session-bridge", "manifest.json");
    const manifest = JSON.parse(fs.readFileSync(manifest_path, "utf8")) as { key?: string };
    return manifest.key ? derive_chromium_extension_id_from_key(manifest.key) : null;
  } catch {
    return null;
  }
}
