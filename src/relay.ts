import os from "node:os";
import path from "node:path";
import type { Transport } from "@modelcontextprotocol/sdk/shared/transport.js";
import type { JSONRPCMessage } from "@modelcontextprotocol/sdk/types.js";
import { CompanionConfig } from "./config.js";
import { Companion } from "./companion.js";
import { createServer, VERSION } from "./server.js";
import {
  E2EE_VERSION,
  E2EE_V2_VERSION,
  E2eeEnvelope,
  E2eeSession,
  E2eeVersion,
  build_e2ee_v2_aad,
  isE2eeEnvelope,
  e2ee_public_key_fingerprint,
} from "./e2ee.js";
import { headerValue } from "./agent-brand.js";
import { isLoopbackHost } from "./http.js";
import {
  derive_kx_v2_salt,
  generate_kx_nonce,
  load_or_create_identity_key,
  sign_ephemeral_key_exchange,
  type Ed25519IdentityKeyPair,
  type IdentityKeyStoreOptions,
} from "./identity_key_store.js";

export const RELAY_SUBPROTOCOL = "mcp-relay-v1";
export const PERMANENT_CLOSE_CODES = new Set<number>([1008, 4001, 4003, 4004]);
export const RELAY_DISPATCH_TIMEOUT_MS = 60_000;
export const RELAY_WAIT_HEADROOM_MS = 10_000;
/** (P) Proposed last day of support for legacy e2ee_v1. This release still accepts it. */
export const LEGACY_E2EE_V1_END_DATE = "2027-03-31";

/** Cap long-running tool waits below the relay dispatch timeout so callers get a clean reply instead of an orphaned browser wait. */
export function relay_tool_wait_cap_ms(dispatch_timeout_ms = RELAY_DISPATCH_TIMEOUT_MS): number {
  if (dispatch_timeout_ms > RELAY_WAIT_HEADROOM_MS) {
    return dispatch_timeout_ms - RELAY_WAIT_HEADROOM_MS;
  }
  return Math.max(100, Math.floor(dispatch_timeout_ms * 0.6));
}

export interface RelayClientOptions {
  relayUrl: string;
  token?: string;
  e2ee?: boolean;
  e2eePeerPubKey?: string;
  /** Require e2ee_v2 and reject legacy e2ee_v1 envelopes (default: false for transitional rollout). */
  e2eeRequireV2?: boolean;
  pingIntervalMs?: number;
  initialBackoffMs?: number;
  maxBackoffMs?: number;
  log?: (line: string) => void;
  /**
   * AG-CR-057: explicit takeover of a relay companion slot that another companion holds. Off by default:
   * the companion then waits (checking the relay status) instead of connecting and displacing it.
   * Every takeover is logged.
   */
  takeover?: boolean;
  /** Companion instance name used to scope the lasting Ed25519 identity key (default: "default"). */
  instance?: string;
  /** Pre-loaded lasting Ed25519 identity key (optional; loaded or created per instance if omitted). */
  identity_key?: Ed25519IdentityKeyPair;
  /** Override options for the lasting identity key store (data_dir, disable_keyring, etc.). */
  identity_key_store_options?: IdentityKeyStoreOptions;
  onPermanentClose?: (code: number, reason: string) => void;
}

export interface RelayClientHandle {
  companion: Companion;
  e2ee?: E2eeSession;
  identity_key?: Ed25519IdentityKeyPair;
  readonly connected: boolean;
  readonly sessionId?: string;
  readonly permanentCloseCode?: number;
  /** True while this companion is waiting because another companion holds the relay slot. */
  readonly waitingForSlot: boolean;
  /** True if this companion was replaced by another companion connection (and is retrying). */
  readonly replaced: boolean;
  waitForOpen: (timeoutMs?: number) => Promise<void>;
  close: () => Promise<void>;
}

interface RelayReadyFrame {
  type: "ready";
  sessionId?: string;
  e2eeSupported?: boolean;
}

interface RelayKeyExchangeFrame {
  type: "key_exchange";
  pubKey: string;
  salt?: string;
  v?: E2eeVersion;
  supportedVersions?: string[];
  reply?: boolean;
  clientNonce?: string;
}

interface RelayMcpRequestFrame {
  type: "mcp_request";
  id: string | number;
  payload?: JSONRPCMessage;
  e2ee?: E2eeEnvelope;
  /** Optional relay-forwarded request metadata (e.g. the caller's X-Agent-Name header). */
  agentName?: string;
  headers?: Record<string, unknown>;
}

/** Wrap a JSON-RPC request with an optional encrypted agent_name for e2ee_v2 transport. */
export function pack_encrypted_mcp_request(
  payload: JSONRPCMessage,
  agent_name?: string,
): { payload: JSONRPCMessage; agent_name?: string } {
  const trimmed = agent_name?.trim();
  return trimmed ? { payload, agent_name: trimmed } : { payload };
}

/**
 * Unpack a decrypted E2EE MCP request payload. Accepts either a wrapped
 * { payload: JSONRPCMessage, agent_name?: string } object or a bare JSON-RPC 2.0 message.
 */
export function unpack_encrypted_mcp_request(plaintext: string): {
  payload: JSONRPCMessage;
  agent_name?: string;
} {
  const parsed = JSON.parse(plaintext) as Record<string, unknown>;
  if (!parsed || typeof parsed !== "object") {
    throw new Error("Invalid decrypted MCP request payload");
  }
  if (parsed.payload && typeof parsed.payload === "object") {
    const inner = parsed.payload as Record<string, unknown>;
    if (inner.jsonrpc === "2.0") {
      const raw_name = typeof parsed.agent_name === "string"
        ? parsed.agent_name
        : typeof parsed.agentName === "string"
          ? parsed.agentName
          : undefined;
      return {
        payload: inner as unknown as JSONRPCMessage,
        agent_name: raw_name?.trim() || undefined,
      };
    }
  }
  if (parsed.jsonrpc === "2.0") {
    return { payload: parsed as unknown as JSONRPCMessage };
  }
  throw new Error("Invalid decrypted MCP request payload");
}

/**
 * Under e2ee_v2, never trust plaintext outer frame.agentName metadata — use only the
 * authenticated agent_name decrypted from inside the AEAD payload. Under legacy e2ee_v1,
 * prefer encrypted inner agent_name and fall back to outer frame metadata during rollout.
 */
export function resolve_e2ee_request_agent_name(
  envelope_version: E2eeVersion,
  encrypted_agent_name: string | undefined,
  outer_frame_agent_name: string | undefined,
): string | undefined {
  if (envelope_version === E2EE_V2_VERSION) {
    return encrypted_agent_name;
  }
  return encrypted_agent_name ?? outer_frame_agent_name;
}

/** Extract a relay-forwarded X-Agent-Name from an mcp_request frame, if the relay includes one. */
export function relayFrameAgentName(frame: Record<string, unknown>): string | undefined {
  if (typeof frame.agentName === "string") return frame.agentName;
  const h = frame.headers;
  return h && typeof h === "object" ? headerValue(h as Record<string, unknown>, "x-agent-name") : undefined;
}

/** Validate that a relay URL uses wss:// (or ws:// on loopback only for local testing). */
export function validateRelayUrl(rawUrl: string): URL {
  let u: URL;
  try {
    u = new URL(rawUrl);
  } catch {
    throw new Error(`Invalid relay URL: "${rawUrl}"`);
  }
  // AG-INC-008: an https:// address (as printed by setup pages) means the same TLS endpoint; use wss://.
  if (u.protocol === "https:") { u.protocol = "wss:"; return u; }
  if (u.protocol === "wss:") return u;
  if (u.protocol === "ws:" && isLoopbackHost(u.hostname)) return u;
  throw new Error(
    `Refusing insecure relay URL "${rawUrl}". Use wss:// (ws:// is only permitted on loopback hosts 127.0.0.1/localhost/::1).`,
  );
}

/**
 * In-process MCP Transport bridging the local McpServer to outbound relay frames.
 * Every relayed call passes through the exact same McpServer + Companion + src/privacy.ts stand-off.
 */
const INTERNAL_REQUEST_ID_PREFIX = "bcm_relay_req_";

interface PendingRelayRequest {
  original_id: string | number;
  resolve: (msg: JSONRPCMessage) => void;
  reject: (err: Error) => void;
  timer: NodeJS.Timeout;
  cleanup?: () => void;
}

export class RelayMcpTransport implements Transport {
  onmessage?: (message: JSONRPCMessage) => void;
  onclose?: () => void;
  onerror?: (error: Error) => void;

  private next_internal_id = 0;
  private readonly pending_responses = new Map<string, PendingRelayRequest>();
  private fallbackSend?: (msg: JSONRPCMessage) => void;

  setFallbackSender(fn: (msg: JSONRPCMessage) => void): void {
    this.fallbackSend = fn;
  }

  async start(): Promise<void> {
    // Managed by RelayClient
  }

  async send(message: JSONRPCMessage): Promise<void> {
    const id = "id" in message && message.id !== undefined ? String(message.id) : undefined;
    if (id !== undefined) {
      const entry = this.pending_responses.get(id);
      if (entry) {
        this.pending_responses.delete(id);
        clearTimeout(entry.timer);
        entry.cleanup?.();
        const restored = { ...message, id: entry.original_id } as JSONRPCMessage;
        entry.resolve(restored);
        return;
      }
      // Never leak a late/orphaned JSON-RPC response (e.g. after timeout) via mcp_notification.
      if (!("method" in message)) {
        return;
      }
    }
    this.fallbackSend?.(message);
  }

  async close(): Promise<void> {
    for (const entry of this.pending_responses.values()) {
      clearTimeout(entry.timer);
      entry.cleanup?.();
      entry.reject(new Error("Relay transport closed"));
    }
    this.pending_responses.clear();
    this.onclose?.();
  }

  /**
   * Dispatch one incoming JSON-RPC message into McpServer and await its matching response (if request).
   * AG-CR-190: assign a unique internal request id per dispatch so concurrent callers sharing the same
   * caller JSON-RPC id (e.g. id: 1) never overwrite each other's pending response or receive another
   * agent's page data, then restore the caller's exact original id on the reply.
   */
  dispatch(
    message: JSONRPCMessage,
    timeoutMs = RELAY_DISPATCH_TIMEOUT_MS,
    on_request_id?: (internal_id: string) => (() => void) | void,
  ): Promise<JSONRPCMessage | null> {
    const is_request = "id" in message && message.id !== undefined && "method" in message;
    if (!is_request) {
      this.onmessage?.(message);
      return Promise.resolve(null);
    }
    const original_id = message.id;
    const internal_id = `${INTERNAL_REQUEST_ID_PREFIX}${++this.next_internal_id}`;
    const rewritten_message = { ...message, id: internal_id } as JSONRPCMessage;
    return new Promise<JSONRPCMessage | null>((resolve, reject) => {
      const cleanup = on_request_id?.(internal_id) ?? undefined;
      const timer = setTimeout(() => {
        const entry = this.pending_responses.get(internal_id);
        if (entry) {
          this.pending_responses.delete(internal_id);
          entry.cleanup?.();
        }
        try {
          this.onmessage?.({
            jsonrpc: "2.0",
            method: "notifications/cancelled",
            // AG-CR-190 rewrites the request id before McpServer sees it, so cancel the internal id.
            params: { requestId: internal_id, reason: "Relay dispatch timeout" },
          });
        } catch {
          // Best-effort cancellation notification; always report the timeout.
        }
        reject(new Error(`Timed out waiting for MCP response to request ${String(original_id)}`));
      }, timeoutMs);
      timer.unref?.();
      this.pending_responses.set(internal_id, { original_id, resolve, reject, timer, cleanup });
      try {
        this.onmessage?.(rewritten_message);
      } catch (err) {
        clearTimeout(timer);
        this.pending_responses.delete(internal_id);
        cleanup?.();
        reject(err as Error);
      }
    });
  }
}

/**
 * Connect outbound to any compatible WebSocket MCP relay (--relay <url> mode).
 * 100% vendor-neutral; supports plaintext-over-TLS and optional e2ee_v1 (X25519 + HKDF-SHA256 + AES-256-GCM).
 */

/**
 * AG-INC-009: after being displaced (4003 "Replaced by newer companion session"), ask the relay over plain
 * HTTP(S) whether a companion is connected for this key, without opening a companion socket.
 * "online" = another companion holds the slot; "offline" = nobody does; "unknown" = could not tell.
 */
async function probeRelayCompanionState(relayUrl: URL, token: string | undefined): Promise<"online" | "offline" | "unknown"> {
  const statusUrl = new URL(relayUrl.toString());
  statusUrl.protocol = relayUrl.protocol === "ws:" ? "http:" : "https:";
  statusUrl.pathname = statusUrl.pathname.replace(/\/+$/, "") + "/status";
  try {
    const res = await fetch(statusUrl, {
      method: "GET",
      headers: token ? { Authorization: `Bearer ${token}` } : {},
      redirect: "manual",
      signal: AbortSignal.timeout(8000),
    });
    const text = await res.text().catch(() => "");
    if (res.status === 503 && /COMPANION_OFFLINE/.test(text)) return "offline";
    if (res.ok) return "online";
    return "unknown";
  } catch {
    return "unknown";
  }
}

/**
 * AG-INC-008: ask the relay once over plain HTTP(S) whether it accepts the key, so a rejected key is
 * reported plainly instead of an endless "Relay disconnected (code 1006); reconnecting" loop.
 * Returns the HTTP status when the relay refuses the key (401/403), otherwise undefined.
 * Network errors are ignored: the WebSocket connection then reports them as before.
 */
async function probeRelayAuth(relayUrl: URL, token: string): Promise<number | undefined> {
  const httpUrl = new URL(relayUrl.toString());
  httpUrl.protocol = relayUrl.protocol === "ws:" ? "http:" : "https:";
  try {
    const res = await fetch(httpUrl, {
      method: "GET",
      headers: { Authorization: `Bearer ${token}` },
      redirect: "manual",
      signal: AbortSignal.timeout(8000),
    });
    await res.body?.cancel().catch(() => undefined);
    return res.status === 401 || res.status === 403 ? res.status : undefined;
  } catch {
    return undefined;
  }
}

export async function startRelayClient(
  config: CompanionConfig,
  options: RelayClientOptions,
): Promise<RelayClientHandle> {
  const relayUrl = validateRelayUrl(options.relayUrl);
  const log = options.log ?? ((line: string) => process.stderr.write(line + "\n"));
  // AG-INC-008: without a key the relay just drops the connection (code 1006) and the companion retries forever.
  if (!options.token || !String(options.token).trim()) {
    throw new Error(
      `No relay API key is set for ${relayUrl.origin}${relayUrl.pathname}. Set BCM_RELAY_TOKEN (for example from the system keyring) and start again.`,
    );
  }
  const rejected = await probeRelayAuth(relayUrl, String(options.token));
  if (rejected) {
    throw new Error(
      `The relay ${relayUrl.origin}${relayUrl.pathname} rejected the API key (HTTP ${rejected}). Check BCM_RELAY_TOKEN; the key may be wrong, revoked, or for a different relay.`,
    );
  }
  const pingIntervalMs = options.pingIntervalMs ?? 60_000;
  const initialBackoffMs = options.initialBackoffMs ?? 1_000;
  const maxBackoffMs = options.maxBackoffMs ?? 30_000;
  // AG-CR-243: relay mode always uses E2EE. There is no off switch.
  if (options.e2ee === false) {
    throw new Error(
      "Relay mode always uses end-to-end encryption with a pinned client key, and this start tried to turn encryption off. Remove that setting and pass --e2ee-peer-pubkey <base64url> (or set BCM_E2EE_PEER_PUBKEY) with the MCP client's 32-byte X25519 public key, then start again.",
    );
  }
  const e2eeEnabled = true;
  // Relay E2EE requires the peer's public key to be pinned (--e2ee-peer-pubkey / BCM_E2EE_PEER_PUBKEY).
  if (!(options.e2eePeerPubKey && options.e2eePeerPubKey.trim())) {
    throw new Error(
      "--relay requires the client's pinned public key. Pass --e2ee-peer-pubkey <base64url> (or set BCM_E2EE_PEER_PUBKEY) with the 32-byte X25519 public key of the MCP client, then start again. Encryption is always on in relay mode; --e2ee is optional because it is implied.",
    );
  }

  const allow_v1_fallback = !options.e2eeRequireV2;
  const is_temp_profile = path.resolve(config.profileDir).startsWith(path.resolve(os.tmpdir()) + path.sep);
  const identity_opts: IdentityKeyStoreOptions = options.identity_key_store_options ?? {
    instance: options.instance ?? config.instance,
    ...(is_temp_profile ? { data_dir: path.join(config.profileDir, "identity"), disable_keyring: true } : {}),
  };
  const identity_key = options.identity_key ?? (await load_or_create_identity_key(identity_opts));

  const e2ee = e2eeEnabled
    ? new E2eeSession({
        pinnedPeerPubKey: options.e2eePeerPubKey,
        role: "companion",
        version: E2EE_V2_VERSION,
        allow_v1_fallback,
      })
    : undefined;
  // Local stderr only. This fingerprint is not a relay frame and must not be taken from the relay.
  if (e2ee) {
    log(
      "browser-companion-mcp: companion identity public key " +
        identity_key.public_key_b64 +
        " fingerprint sha256 " +
        identity_key.fingerprint_grouped +
        " (local only; give this to the client bridge via --pin out of band; do not trust a fingerprint received through the relay). " +
        "Persisted across restarts (" +
        identity_key.storage +
        "); rotate only with: browser-companion-mcp rotate-identity --confirm. " +
        "Session ephemeral X25519 key fingerprint sha256 " +
        e2ee_public_key_fingerprint(e2ee.publicKeyBase64Url) +
        ".",
    );
  }
  let active_e2ee_version: E2eeVersion = allow_v1_fallback ? E2EE_VERSION : E2EE_V2_VERSION;
  let legacy_warning_sent = false;
  /** Goes up each time a greeting changes the session keys. An answer goes only to the session that asked. */
  let session_epoch = 0;
  let last_plain_greeting: string | undefined;
  /** Clients that have greeted with a fresh random value. They never go back to a greeting without one. */
  const clients_with_nonce = new Set<string>();
  const warn_legacy_e2ee = (): void => {
    if (legacy_warning_sent) return;
    legacy_warning_sent = true;
    try {
      log("browser-companion-mcp: legacy e2ee_v1 is deprecated; support ends on " + LEGACY_E2EE_V1_END_DATE + " (P). Switch the client to e2ee_v2.");
    } catch {
      // A local logging failure must not affect the relay request.
    }
  };
  const supported_e2ee_versions: E2eeVersion[] = allow_v1_fallback
    ? [E2EE_V2_VERSION, E2EE_VERSION]
    : [E2EE_V2_VERSION];

  const relay_agent_names = new Map<string, string | undefined>();
  const { server, companion } = createServer(config, undefined, {
    getRelayAgentName: (requestId) => (requestId === undefined ? undefined : relay_agent_names.get(String(requestId))),
    max_tool_wait_ms: relay_tool_wait_cap_ms(RELAY_DISPATCH_TIMEOUT_MS),
  });
  const dispatchFrame = async (msg: JSONRPCMessage, name: string | undefined): Promise<JSONRPCMessage | null> => {
    return await transport.dispatch(msg, RELAY_DISPATCH_TIMEOUT_MS, (internal_id) => {
      relay_agent_names.set(internal_id, name);
      return () => { relay_agent_names.delete(internal_id); };
    });
  };
  const transport = new RelayMcpTransport();
  await server.connect(transport);

  let ws: WebSocket | undefined;
  let closed = false;
  let connected = false;
  let sessionId: string | undefined;
  let permanentCloseCode: number | undefined;
  let pingTimer: NodeJS.Timeout | undefined;
  let reconnectTimer: NodeJS.Timeout | undefined;
  let backoffMs = initialBackoffMs;
  let waitingForSlot = false;
  let replaced = false;
  let takeoverPending = Boolean(options.takeover);
  const takeover = Boolean(options.takeover);
  let openWaiters: Array<{ resolve: () => void; reject: (err: Error) => void }> = [];

  const sendFrame = (obj: unknown): void => {
    if (ws && ws.readyState === WebSocket.OPEN) {
      ws.send(JSON.stringify(obj));
    }
  };

  transport.setFallbackSender((msg) => {
    if (e2ee) {
      if (!e2ee.isReady) return;
      const env = active_e2ee_version === E2EE_V2_VERSION || e2ee.seen_v2
        ? e2ee.encrypt(msg, build_e2ee_v2_aad("s2c", "mcp_notification", sessionId ?? "none"), E2EE_V2_VERSION)
        : e2ee.encrypt(msg, undefined, E2EE_VERSION);
      sendFrame({ type: "mcp_notification", e2ee: env });
    }
  });

  const clearTimers = () => {
    if (pingTimer) { clearInterval(pingTimer); pingTimer = undefined; }
    if (reconnectTimer) { clearTimeout(reconnectTimer); reconnectTimer = undefined; }
  };

  const handleMessage = async (raw: string): Promise<void> => {
    if (raw === "pong") return;
    if (raw === "ping") {
      if (ws && ws.readyState === WebSocket.OPEN) ws.send("pong");
      return;
    }

    let frame: Record<string, unknown>;
    try {
      frame = JSON.parse(raw) as Record<string, unknown>;
    } catch {
      log("Relay sent invalid JSON frame; ignoring.");
      return;
    }

    const type = frame.type;

    if (type === "pong") return;
    if (type === "ping") {
      sendFrame({ type: "pong", ts: Date.now() });
      return;
    }

    if (type === "ready") {
      const r = frame as unknown as RelayReadyFrame;
      sessionId = r.sessionId;
      log(`Relay ready (sessionId=${sessionId ?? "none"}, e2ee=${e2ee ? "enabled" : "off"})`);
      if (e2ee) {
        sendFrame({
          type: "key_exchange",
          pubKey: e2ee.publicKeyBase64Url,
          v: E2EE_V2_VERSION,
          supportedVersions: supported_e2ee_versions,
          ...sign_ephemeral_key_exchange(identity_key, e2ee.publicKeyBase64Url),
        });
      }
      return;
    }

    if (type === "key_exchange") {
      if (!e2ee) return;
      const kx = frame as unknown as RelayKeyExchangeFrame;
      if (typeof kx.pubKey !== "string") return;
      try {
        const has_client_nonce = typeof kx.clientNonce === "string" && kx.clientNonce.trim().length > 0;
        const client_key = kx.pubKey.trim();
        if (!has_client_nonce && clients_with_nonce.has(client_key)) {
          // Without the client's random value, the relay could choose the salt and bring an earlier session's keys back.
          throw new Error("This client must send a fresh clientNonce.");
        }
        const companion_nonce = has_client_nonce ? generate_kx_nonce() : undefined;
        const effective_salt = has_client_nonce && companion_nonce
          ? derive_kx_v2_salt(kx.clientNonce!.trim(), companion_nonce)
          : kx.salt;
        e2ee.setPeerPublicKey(kx.pubKey, effective_salt);
        const plain_greeting = has_client_nonce ? undefined : JSON.stringify([client_key, effective_salt ?? null]);
        if (has_client_nonce || plain_greeting !== last_plain_greeting) session_epoch += 1;
        last_plain_greeting = plain_greeting;
        if (has_client_nonce) clients_with_nonce.add(client_key);
        if (kx.v === E2EE_V2_VERSION || kx.supportedVersions?.includes(E2EE_V2_VERSION)) {
          active_e2ee_version = E2EE_V2_VERSION;
        }
        if (!kx.reply) {
          const reply_version: E2eeVersion = has_client_nonce ? E2EE_V2_VERSION : active_e2ee_version;
          sendFrame({
            type: "key_exchange",
            pubKey: e2ee.publicKeyBase64Url,
            v: reply_version,
            supportedVersions: has_client_nonce ? [E2EE_V2_VERSION] : supported_e2ee_versions,
            reply: true,
            ...sign_ephemeral_key_exchange(
              identity_key,
              e2ee.publicKeyBase64Url,
              has_client_nonce && companion_nonce
                ? {
                    e2ee_version: reply_version,
                    client_pub_key_b64: kx.pubKey.trim(),
                    client_nonce_b64: kx.clientNonce!.trim(),
                    companion_nonce_b64: companion_nonce,
                  }
                : undefined,
            ),
          });
        }
      } catch (err) {
        sendFrame({ type: "error", code: "E2EE_KEY_EXCHANGE_FAILED", message: (err as Error).message });
      }
      return;
    }

    if (type === "mcp_request") {
      const req = frame as unknown as RelayMcpRequestFrame;
      const frameAgentName = relayFrameAgentName(frame);
      const corrId = req.id;
      const aad = String(corrId);

      if (e2ee) {
        if (!isE2eeEnvelope(req.e2ee)) {
          sendFrame({
            type: "error",
            id: corrId,
            code: "E2EE_REQUIRED",
            message: "Companion requires e2ee_v1 encrypted envelopes; plaintext mcp_request rejected.",
          });
          return;
        }
        // AG-CR-243 C1: exception messages can contain decrypted text (for example JSON.parse errors).
        // Track the stage separately and never forward or log those messages.
        let decrypted = false;
        let error_code: "E2EE_DECRYPT_FAILED" | "invalid_request" | "internal_error" = "E2EE_DECRYPT_FAILED";
        let local_detail = "The encrypted request failed authentication or decryption.";
        let error_response_aad: string | undefined;
        let error_response_version: E2eeVersion | undefined;
        let asked_in_epoch = session_epoch;
        const session_has_changed = (): boolean => {
          if (asked_in_epoch === session_epoch) return false;
          // Another session may be using the same request number, so it must not see this answer, or an error for it.
          log("browser-companion-mcp: dropped an answer for a client session that has ended.");
          return true;
        };
        try {
          if (!e2ee.isReady && req.e2ee.senderPubKey) {
            e2ee.setPeerPublicKey(req.e2ee.senderPubKey);
            session_epoch += 1;
            asked_in_epoch = session_epoch;
          }
          const env_version = req.e2ee.v;
          const req_aad = env_version === E2EE_V2_VERSION
            ? build_e2ee_v2_aad("c2s", "mcp_request", aad)
            : aad;
          const resp_aad = env_version === E2EE_V2_VERSION
            ? build_e2ee_v2_aad("s2c", "mcp_response", aad)
            : aad;
          const plaintext = e2ee.decrypt(req.e2ee, req_aad);
          decrypted = true;
          error_response_version = env_version;
          error_response_aad = resp_aad;
          error_code = "invalid_request";
          local_detail = "The decrypted request is not valid JSON or not an accepted MCP request.";
          // decrypt() ratchets the session to e2ee_v2 once a v2 envelope authenticates (seen_v2).
          if (e2ee.seen_v2) {
            active_e2ee_version = E2EE_V2_VERSION;
          }
          if (env_version === E2EE_VERSION) {
            warn_legacy_e2ee();
          }
          const unpacked = unpack_encrypted_mcp_request(plaintext);
          error_code = "internal_error";
          local_detail = "Processing the decrypted request failed.";
          const effective_agent_name = resolve_e2ee_request_agent_name(
            env_version,
            unpacked.agent_name,
            frameAgentName,
          );
          const resp = await dispatchFrame(unpacked.payload, effective_agent_name);
          if (session_has_changed()) return;
          local_detail = "Encrypting or sending the response to the decrypted request failed.";
          if (resp) {
            sendFrame({
              type: "mcp_response",
              id: corrId,
              e2ee: e2ee.encrypt(resp, resp_aad, env_version),
            });
          } else {
            sendFrame({ type: "mcp_ack", id: corrId });
          }
        } catch {
          if (session_has_changed()) return;
          let encrypted_error: E2eeEnvelope | undefined;
          if (decrypted && error_response_aad !== undefined && error_response_version !== undefined) {
            try {
              // If another request ratcheted the session to v2 meanwhile, answer in v2.
              const use_v2 = error_response_version === E2EE_V2_VERSION || e2ee.seen_v2;
              const error_aad = use_v2
                ? build_e2ee_v2_aad("s2c", "mcp_response", aad)
                : error_response_aad;
              encrypted_error = e2ee.encrypt(
                { code: error_code, detail: local_detail },
                error_aad,
                use_v2 ? E2EE_V2_VERSION : E2EE_VERSION,
              );
            } catch {
              // Fall back to the fixed code alone. Never send exception text.
            }
          }
          sendFrame({
            type: "error",
            id: corrId,
            code: error_code,
            ...(encrypted_error ? { e2ee: encrypted_error } : {}),
          });
          try {
            log("browser-companion-mcp: relay request " + error_code + ": " + local_detail);
          } catch {
            // The relay has already received the fixed error.
          }
        }
        return;
      }

      // Plaintext-over-TLS mode
      if (!req.payload || typeof req.payload !== "object") {
        sendFrame({ type: "error", id: corrId, code: "INVALID_PAYLOAD", message: "Missing JSON-RPC payload" });
        return;
      }
      try {
        const resp = await dispatchFrame(req.payload, frameAgentName);
        if (resp) {
          sendFrame({ type: "mcp_response", id: corrId, payload: resp });
        } else {
          sendFrame({ type: "mcp_ack", id: corrId });
        }
      } catch (err) {
        sendFrame({ type: "error", id: corrId, code: "MCP_ERROR", message: (err as Error).message });
      }
      return;
    }

    // Minimal raw JSON-RPC fallback (only when E2EE is disabled)
    if (!e2ee && frame.jsonrpc === "2.0") {
      try {
        const resp = await dispatchFrame(frame as unknown as JSONRPCMessage, relayFrameAgentName(frame));
        if (resp) sendFrame(resp);
      } catch (err) {
        log(`Relay raw JSON-RPC dispatch error: ${(err as Error).message}`);
      }
    }
  };

  const scheduleSlotCheck = (waitMs: number, why: string): void => {
    waitingForSlot = true;
    const delay = Math.min(Math.max(waitMs, 1000), Math.max(maxBackoffMs, 60000));
    reconnectTimer = setTimeout(() => {
      reconnectTimer = undefined;
      if (closed) return;
      void probeRelayCompanionState(relayUrl, options.token).then((state) => {
        if (closed) return;
        if (state === "offline") {
          waitingForSlot = false;
          log(`Relay has no companion connected; ${why} reconnecting.`);
          connect();
        } else {
          scheduleSlotCheck(Math.min(delay * 2, Math.max(maxBackoffMs, 60000)), why);
        }
      });
    }, delay);
  };

  // AG-CR-057 condition 1 (companion side, best effort until the relay refuses a second connection itself):
  // before opening a companion socket, ask the relay over HTTP whether a companion already holds this key's
  // slot. If one does, wait instead of connecting, because connecting would displace it. Only an explicit
  // --relay-takeover connects anyway, and that takeover is logged.
  const connectWhenSlotFree = async (first: boolean): Promise<void> => {
    if (closed) return;
    if (takeoverPending) {
      takeoverPending = false;
      const state = await probeRelayCompanionState(relayUrl, options.token);
      if (closed) return;
      log(`Relay takeover requested (--relay-takeover): connecting as companion${state === "online" ? " and replacing the companion currently connected for this key" : ""}.`);
      connect();
      return;
    }
    const state = await probeRelayCompanionState(relayUrl, options.token);
    if (closed) return;
    if (state === "online") {
      log(`Relay companion slot is in use by another companion${first ? "" : " (this companion was replaced)"}; not connecting, so it is not displaced. Waiting with backoff until the slot is free. Use --relay-takeover to take the slot deliberately.`);
      scheduleSlotCheck(Math.max(backoffMs, 5000), "slot free;");
      backoffMs = Math.min(backoffMs * 2, maxBackoffMs);
      return;
    }
    connect();
  };

  const connect = () => {
    if (closed) return;
    const headers: Record<string, string> = {};
    if (options.token) {
      headers.Authorization = `Bearer ${options.token}`;
    }
    // Node 22+ native WebSocket (undici) supports { protocols, headers }
    const wsOptions = {
      protocols: [RELAY_SUBPROTOCOL],
      headers: Object.keys(headers).length > 0 ? headers : undefined,
    };
    const socket = new WebSocket(relayUrl.toString(), wsOptions as unknown as string[]);
    ws = socket;

    socket.addEventListener("open", () => {
      connected = true;
      backoffMs = initialBackoffMs;
      log(`browser-companion-mcp ${VERSION} connected to relay ${relayUrl.origin}${relayUrl.pathname}`);
      if (e2ee) {
        const mode_label = allow_v1_fallback ? "e2ee_v2 + e2ee_v1 compat" : "e2ee_v2";
        log(`E2EE (${mode_label}) active — companion X25519 pubkey: ${e2ee.publicKeyBase64Url}`);
      }
      const waiters = openWaiters;
      openWaiters = [];
      for (const w of waiters) w.resolve();

      if (pingIntervalMs > 0) {
        pingTimer = setInterval(() => {
          sendFrame({ type: "ping", ts: Date.now() });
        }, pingIntervalMs);
        pingTimer.unref?.();
      }
    });

    socket.addEventListener("message", (ev) => {
      const raw = typeof ev.data === "string" ? ev.data : String(ev.data);
      void handleMessage(raw);
    });

    socket.addEventListener("error", () => {
      // Close event handles reconnect / reporting
    });

    socket.addEventListener("close", (ev) => {
      connected = false;
      if (pingTimer) { clearInterval(pingTimer); pingTimer = undefined; }
      const code = ev.code;
      const reason = ev.reason || "";

      if (closed) return;

      // AG-INC-009: the relay closes the previous companion with 4003 "Replaced by newer companion session"
      // when another companion-role connection takes the slot. That is a displacement, not a rejection,
      // so reconnect with backoff instead of stopping for good.
      const displaced = (code === 4003 && /replaced/i.test(reason)) || /slot[ _-]?in[ _-]?use/i.test(reason);
      if (PERMANENT_CLOSE_CODES.has(code) && !displaced) {
        permanentCloseCode = code;
        closed = true;
        log(`Relay closed permanently (code ${code}${reason ? `: ${reason}` : ""}); not reconnecting.`);
        const waiters = openWaiters;
        openWaiters = [];
        for (const w of waiters) w.reject(new Error(`Relay closed permanently (${code}: ${reason})`));
        options.onPermanentClose?.(code, reason);
        return;
      }

      const delay = backoffMs;
      backoffMs = Math.min(backoffMs * 2, maxBackoffMs);
      if (displaced) {
        // Do not take the slot back from a companion that is still connected: that would make two
        // companions replace each other in a loop. Reconnect only once the relay reports no companion.
        replaced = true;
        log(`This companion was replaced on the relay (code ${code}${reason ? `: ${reason}` : ""}); it will retry with backoff and reconnect once the relay has no companion, without displacing the one now connected.`);
        const waitThenCheck = (waitMs: number): void => {
          reconnectTimer = setTimeout(() => {
            reconnectTimer = undefined;
            if (closed) return;
            void probeRelayCompanionState(relayUrl, options.token).then((state) => {
              if (closed) return;
              if (state === "offline") {
                log("Relay has no companion connected; reconnecting.");
                connect();
              } else {
                waitThenCheck(Math.min(Math.max(waitMs * 2, 5000), Math.max(maxBackoffMs, 60000)));
              }
            });
          }, waitMs);
        };
        waitThenCheck(Math.max(delay, 5000));
        return;
      }
      log(`Relay disconnected (code ${code}); reconnecting in ${delay}ms...`);
      reconnectTimer = setTimeout(() => {
        reconnectTimer = undefined;
        // AG-CR-057: after a drop, another companion may have taken the slot; check before reconnecting.
        void connectWhenSlotFree(false);
      }, delay);
    });
  };

  void connectWhenSlotFree(true);

  const waitForOpen = (timeoutMs = 10_000): Promise<void> => {
    if (connected) return Promise.resolve();
    if (permanentCloseCode !== undefined) {
      return Promise.reject(new Error(`Relay closed permanently (${permanentCloseCode})`));
    }
    return new Promise<void>((resolve, reject) => {
      const timer = setTimeout(() => {
        openWaiters = openWaiters.filter((w) => w.resolve !== wrappedResolve);
        reject(new Error("Timed out waiting for relay WebSocket connection"));
      }, timeoutMs);
      const wrappedResolve = () => { clearTimeout(timer); resolve(); };
      const wrappedReject = (err: Error) => { clearTimeout(timer); reject(err); };
      openWaiters.push({ resolve: wrappedResolve, reject: wrappedReject });
    });
  };

  const close = async (): Promise<void> => {
    if (closed) return;
    closed = true;
    connected = false;
    clearTimers();
    if (ws && (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING)) {
      try { ws.close(1000, "Companion shutting down"); } catch { /* ignore */ }
    }
    await transport.close();
    await companion.disconnectAll();
  };

  return {
    companion,
    e2ee,
    identity_key,
    get connected() { return connected; },
    get sessionId() { return sessionId; },
    get permanentCloseCode() { return permanentCloseCode; },
    get waitingForSlot() { return waitingForSlot; },
    get replaced() { return replaced; },
    waitForOpen,
    close,
  };
}
