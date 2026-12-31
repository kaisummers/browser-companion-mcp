/**
 * AG-CR-243: local stdio MCP client bridge with pinned companion identity verification.
 *
 * - The AI/MCP client talks newline-delimited JSON-RPC 2.0 to this bridge on stdio.
 * - The bridge connects outbound over WebSocket to the relay, verifies the companion's
 *   e2ee_kx_v2 Ed25519 identity signature over its ephemeral X25519 public key against
 *   the local pin, and forwards MCP requests/responses strictly inside E2EE envelopes.
 * - Fail-closed rules:
 *   - NEVER reads or trusts relay status "companionPubKey" as a pin or trust source.
 *   - Missing or mismatched pin -> fails closed; sends zero MCP requests.
 *   - Plaintext relay frames -> rejected.
 *   - Trust on first use without explicit local confirm -> refused; stores no pin.
 *   - Key rotation without fresh --pin <new> --replace-pin -> refused.
 *   - All logs go to stderr; stdout carries only verified decrypted MCP JSON-RPC.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import readline from "node:readline";
import { StringDecoder } from "node:string_decoder";
import {
  E2eeSession,
  E2EE_V2_VERSION,
  build_e2ee_v2_aad,
  isE2eeEnvelope,
  type E2eeKeyPair,
  type E2eeVersion,
} from "./e2ee.js";
import {
  E2EE_KX_V2,
  generate_kx_nonce,
  validate_identity_instance,
  verify_ephemeral_key_exchange,
} from "./identity_key_store.js";
import {
  load_or_create_bridge_client_key,
  load_saved_pin,
  parse_pin_input,
  pin_matches_identity,
  save_pin,
  type ParsedPin,
  type SavedPinRecord,
} from "./pin_store.js";
import {
  RELAY_SUBPROTOCOL,
  pack_encrypted_mcp_request,
  validateRelayUrl,
} from "./relay.js";

/** Maximum accepted stdio JSON-RPC line length (16 MiB). */
export const MAX_BRIDGE_STDIO_LINE_BYTES = 16 * 1024 * 1024;

/** JSON-RPC server error: the relay connection ended before the answer arrived. */
export const OUTCOME_UNKNOWN_JSONRPC_CODE = -32004;
export const OUTCOME_UNKNOWN_MESSAGE =
  "The outcome is unknown: the connection ended before the answer arrived, and the action may have run. Check the page state before retrying.";

/** Strip ASCII/Unicode control characters (including ANSI escapes) and cap length before logging untrusted relay text. */
function sanitize_relay_log_text(value: unknown, max_len: number, code_only = false): string {
  const raw = typeof value === "string" ? value : "";
  const cleaned = code_only
    ? raw.replace(/[^A-Za-z0-9_.-]/g, "")
    : raw.replace(/[\x00-\x1f\x7f-\x9f]/g, " ").replace(/\s+/g, " ").trim();
  return cleaned.slice(0, max_len);
}

export interface TofuPromptInfo {
  instance: string;
  fingerprint_hex: string;
  fingerprint_grouped: string;
  pub_key_b64: string;
  source: string;
}

export interface BridgeOptions {
  relay_url: string;
  token?: string;
  instance?: string;
  pin?: string;
  trust_on_first_use?: boolean;
  replace_pin?: boolean;
  e2ee_require_v2?: boolean;
  data_dir?: string;
  env?: NodeJS.ProcessEnv;
  client_key_pair?: E2eeKeyPair;
  input?: NodeJS.ReadableStream;
  output?: NodeJS.WritableStream;
  log?: (msg: string) => void;
  /** Explicit local TOFU confirmation callback; must resolve true to store pin. */
  confirm_tofu?: (info: TofuPromptInfo) => Promise<boolean>;
  handshake_timeout_ms?: number;
  ping_interval_ms?: number;
  on_fatal_error?: (err: Error) => void;
}

export interface BridgeHandle {
  readonly instance: string;
  readonly client_pub_key_b64: string;
  readonly e2ee: E2eeSession;
  readonly connected: boolean;
  readonly verified: boolean;
  readonly verified_identity_fingerprint: string | undefined;
  readonly fatal_error: Error | undefined;
  wait_for_verified: (timeout_ms?: number) => Promise<void>;
  close: () => Promise<void>;
}

interface QueuedRequest {
  corr_id: string;
  payload: unknown;
}

/**
 * Default CLI TOFU prompt: reads from /dev/tty only (never from MCP stdin).
 * If no interactive terminal is available, fails closed (returns false) and stores no pin.
 */
async function default_tty_confirm_tofu(
  info: TofuPromptInfo,
  log: (msg: string) => void,
): Promise<boolean> {
  log(
    `[TOFU] Companion identity fingerprint received from untrusted relay (${info.source}):\n` +
      `  sha256: ${info.fingerprint_grouped}\n` +
      `  pubkey: ${info.pub_key_b64}\n` +
      `Compare this with the companion's local startup output before trusting it.`,
  );
  if (process.platform === "win32") {
    log("[TOFU] Non-interactive confirm is not allowed; re-run with --pin <fingerprint> after checking locally.");
    return false;
  }
  let tty_in: fs.ReadStream | undefined;
  let tty_out: fs.WriteStream | undefined;
  try {
    const fd_in = fs.openSync("/dev/tty", "r");
    const fd_out = fs.openSync("/dev/tty", "w");
    tty_in = fs.createReadStream("", { fd: fd_in, autoClose: true });
    tty_out = fs.createWriteStream("", { fd: fd_out, autoClose: true });
  } catch {
    log("[TOFU] No interactive /dev/tty available for explicit confirm; refusing without storing a pin. Re-run with --pin <fingerprint>.");
    return false;
  }
  try {
    const rl = readline.createInterface({ input: tty_in, output: tty_out });
    const answer = await new Promise<string>((resolve) => {
      rl.question(`Trust and pin this companion identity for instance "${info.instance}"? Type "yes" to confirm: `, (ans) => {
        rl.close();
        resolve(ans);
      });
    });
    return answer.trim() === "yes";
  } finally {
    tty_in?.destroy();
    tty_out?.destroy();
  }
}

export async function start_relay_bridge(options: BridgeOptions): Promise<BridgeHandle> {
  const relay_url = validateRelayUrl(options.relay_url);
  const instance = validate_identity_instance(options.instance);
  const log = options.log ?? ((m: string) => process.stderr.write(`[bridge] ${m}\n`));
  const input = options.input ?? process.stdin;
  const output = options.output ?? process.stdout;
  const pin_store_opts = { instance, data_dir: options.data_dir, env: options.env };

  // Validate pin flags & load any existing pin BEFORE opening any network connection.
  const saved_pin: SavedPinRecord | null = load_saved_pin(pin_store_opts);
  const cli_pin: ParsedPin | null = options.pin !== undefined && options.pin.trim() !== ""
    ? parse_pin_input(options.pin)
    : null;

  if (options.replace_pin && !cli_pin) {
    throw new Error("--replace-pin requires --pin <new-fingerprint-or-pubkey> confirmed out of band.");
  }

  let expected_pin: { fingerprint_hex: string; fingerprint_grouped: string; pub_key_b64?: string } | null = null;
  let pin_source: "cli_pin" | "tofu_confirmed" | "replaced_pin" = "cli_pin";
  let should_persist_pin = false;

  if (saved_pin) {
    if (cli_pin) {
      const same_fp = cli_pin.fingerprint_hex === saved_pin.fingerprint_hex;
      const same_pub = !cli_pin.pub_key_b64 || !saved_pin.pub_key_b64 || cli_pin.pub_key_b64 === saved_pin.pub_key_b64;
      if (!same_fp || !same_pub) {
        if (!options.replace_pin) {
          throw new Error(
            `--pin (${cli_pin.fingerprint_grouped}) does not match the saved pin (${saved_pin.fingerprint_grouped}) for instance "${instance}". If the companion identity key was rotated out of band, re-run with --pin <new-pin> --replace-pin.`,
          );
        }
        expected_pin = cli_pin;
        pin_source = "replaced_pin";
        should_persist_pin = true;
      } else {
        expected_pin = saved_pin;
      }
    } else {
      expected_pin = saved_pin;
    }
  } else if (cli_pin) {
    expected_pin = cli_pin;
    pin_source = "cli_pin";
    should_persist_pin = true;
  } else if (options.trust_on_first_use) {
    expected_pin = null;
    pin_source = "tofu_confirmed";
    should_persist_pin = true;
  } else {
    throw new Error(
      `No pinned companion key found for instance "${instance}". Pass --pin <fingerprint-or-pubkey> from the companion's local startup output, or pass --trust-on-first-use to review and confirm the fingerprint locally.`,
    );
  }

  const client_key_pair = options.client_key_pair ?? load_or_create_bridge_client_key(pin_store_opts);
  // B4: the bridge always requires e2ee_v2 with no downgrade to legacy e2ee_v1.
  const e2ee = new E2eeSession({
    keyPair: client_key_pair,
    role: "client",
    version: E2EE_V2_VERSION,
    allow_v1_fallback: false,
  });
  const active_e2ee_version: E2eeVersion = E2EE_V2_VERSION;
  const supported_e2ee_versions: E2eeVersion[] = [E2EE_V2_VERSION];
  // B1/B2: fresh 32-byte random nonce per bridge connection so restarted bridges derive unique session keys.
  const client_nonce = generate_kx_nonce();

  log(
    `Bridge ready for instance "${instance}". Client X25519 pubkey (pass to companion --e2ee-peer-pubkey): ${e2ee.publicKeyBase64Url}`,
  );

  let ws: WebSocket | undefined;
  let closed = false;
  let connected = false;
  let verified = false;
  let verifying = false;
  let verified_identity_fingerprint: string | undefined;
  let verified_identity_pub_key_b64: string | undefined;
  let fatal_error: Error | undefined;
  let session_id: string | undefined;
  let ping_timer: NodeJS.Timeout | undefined;
  let handshake_timer: NodeJS.Timeout | undefined;
  const queued_requests: QueuedRequest[] = [];
  /** Requests sent to the companion that have not been answered yet, keyed by correlation id. */
  const outstanding_requests = new Map<string, string | number>();
  let verified_waiters: Array<{ resolve: () => void; reject: (err: Error) => void }> = [];

  const send_frame = (obj: unknown): void => {
    if (ws && ws.readyState === WebSocket.OPEN) {
      ws.send(JSON.stringify(obj));
    }
  };

  const report_unknown_outcomes = (): void => {
    if (outstanding_requests.size === 0) return;
    const pending = [...outstanding_requests.values()];
    outstanding_requests.clear();
    for (const id of pending) {
      const reply = {
        jsonrpc: "2.0",
        id,
        error: {
          code: OUTCOME_UNKNOWN_JSONRPC_CODE,
          message: OUTCOME_UNKNOWN_MESSAGE,
          data: { code: "outcome_unknown" },
        },
      };
      try {
        output.write(JSON.stringify(reply) + "\n");
      } catch {
        // The MCP client may already have closed stdout; the bridge still fails closed.
      }
    }
  };

  const fail_closed = (err: Error): void => {
    if (fatal_error) return;
    fatal_error = err;
    verified = false;
    closed = true;
    queued_requests.length = 0;
    report_unknown_outcomes();
    if (ping_timer) { clearInterval(ping_timer); ping_timer = undefined; }
    if (handshake_timer) { clearTimeout(handshake_timer); handshake_timer = undefined; }
    input.off("data", on_stdin_data);
    input.off("end", on_stdin_end);
    log(`FAIL CLOSED: ${err.message}`);
    const waiters = verified_waiters;
    verified_waiters = [];
    for (const w of waiters) w.reject(err);
    if (ws && (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING)) {
      try { ws.close(1008, "Bridge pin verification failed"); } catch { /* ignore */ }
    }
    options.on_fatal_error?.(err);
  };

  const flush_queued_requests = (): void => {
    if (!verified || closed) return;
    while (queued_requests.length > 0) {
      const req = queued_requests.shift()!;
      send_encrypted_request(req.corr_id, req.payload);
    }
  };

  const send_encrypted_request = (corr_id: string, payload: unknown): void => {
    if (!verified || !e2ee.isReady || closed) {
      return;
    }
    const aad = active_e2ee_version === E2EE_V2_VERSION
      ? build_e2ee_v2_aad("c2s", "mcp_request", corr_id)
      : corr_id;
    const body = active_e2ee_version === E2EE_V2_VERSION
      ? pack_encrypted_mcp_request(payload as never)
      : payload;
    const env = e2ee.encrypt(body, aad, active_e2ee_version);
    const request_id = (payload as { id?: unknown } | null)?.id;
    if (typeof request_id === "string" || typeof request_id === "number") {
      outstanding_requests.set(corr_id, request_id);
    }
    send_frame({ type: "mcp_request", id: corr_id, e2ee: env });
  };

  const send_client_key_exchange = (): void => {
    send_frame({
      type: "key_exchange",
      pubKey: e2ee.publicKeyBase64Url,
      v: E2EE_V2_VERSION,
      supportedVersions: supported_e2ee_versions,
      kx_v: E2EE_KX_V2,
      clientNonce: client_nonce,
    });
  };

  const handle_key_exchange = async (frame: Record<string, unknown>): Promise<void> => {
    if (closed || verifying) return;
    verifying = true;
    try {
      // Never read companionPubKey from relay status frames; verify full B1/B2/B4 signed e2ee_kx_v2 handshake.
      const checked = verify_ephemeral_key_exchange({
        kx_v: frame.kx_v,
        e2ee_version: frame.v,
        identity_pub_key_b64: frame.identityPubKey,
        identity_sig_b64: frame.identitySig,
        ephemeral_pub_key_b64: frame.pubKey,
        client_pub_key_b64: e2ee.publicKeyBase64Url,
        expected_client_nonce_b64: client_nonce,
        client_nonce_b64: frame.clientNonce,
        companion_nonce_b64: frame.companionNonce,
      });

      // If already verified in this bridge session, refuse any identity change on re-key.
      if (verified_identity_pub_key_b64 && verified_identity_pub_key_b64 !== checked.identity_pub_key_b64) {
        throw new Error(
          `Companion identity key changed mid-session (expected ${verified_identity_fingerprint}, got ${checked.fingerprint_grouped}). The relay may have substituted the companion key.`,
        );
      }

      if (expected_pin) {
        if (!pin_matches_identity(expected_pin, checked.identity_pub_key_b64, checked.fingerprint_hex)) {
          throw new Error(
            `Companion identity key mismatch: pinned ${expected_pin.fingerprint_grouped}, received ${checked.fingerprint_grouped}. The companion key changed or the relay may have substituted it. Failing closed; no MCP request was sent.`,
          );
        }
      } else {
        // B6: pause the connection handshake timeout while waiting for human fingerprint confirmation.
        if (handshake_timer) { clearTimeout(handshake_timer); handshake_timer = undefined; }
        // Explicit TOFU confirmation required; never trust silently.
        const confirm_fn = options.confirm_tofu ?? ((info: TofuPromptInfo) => default_tty_confirm_tofu(info, log));
        const confirmed = await confirm_fn({
          instance,
          fingerprint_hex: checked.fingerprint_hex,
          fingerprint_grouped: checked.fingerprint_grouped,
          pub_key_b64: checked.identity_pub_key_b64,
          source: "relay key_exchange (untrusted until matched locally)",
        });
        // B6: if the bridge closed or failed while waiting for confirmation, never save the pin or flip verified.
        if (closed || fatal_error) return;
        if (confirmed !== true) {
          throw new Error(
            "Trust on first use was not confirmed. No pin was stored; failing closed.",
          );
        }
      }

      // Derive per-connection session keys from the authenticated ephemeral X25519 key + combined nonces salt.
      const ephemeral_pub = String(frame.pubKey);
      e2ee.setPeerPublicKey(ephemeral_pub, checked.combined_salt);

      // Persist pin only after cryptographic signature verification & pin/TOFU confirmation succeed.
      if (should_persist_pin) {
        save_pin(
          {
            version: 1,
            instance,
            fingerprint_hex: checked.fingerprint_hex,
            fingerprint_grouped: checked.fingerprint_grouped,
            pub_key_b64: checked.identity_pub_key_b64,
            pinned_at: new Date().toISOString(),
            source: pin_source,
          },
          pin_store_opts,
        );
        should_persist_pin = false;
      }

      verified_identity_fingerprint = checked.fingerprint_grouped;
      verified_identity_pub_key_b64 = checked.identity_pub_key_b64;
      expected_pin = {
        fingerprint_hex: checked.fingerprint_hex,
        fingerprint_grouped: checked.fingerprint_grouped,
        pub_key_b64: checked.identity_pub_key_b64,
      };
      verified = true;
      if (handshake_timer) { clearTimeout(handshake_timer); handshake_timer = undefined; }

      log(`Verified companion identity sha256 ${checked.fingerprint_grouped} (${active_e2ee_version}).`);
      const waiters = verified_waiters;
      verified_waiters = [];
      for (const w of waiters) w.resolve();
      flush_queued_requests();
    } catch (err) {
      fail_closed(err instanceof Error ? err : new Error(String(err)));
    } finally {
      verifying = false;
    }
  };

  const handle_message = async (raw: string): Promise<void> => {
    if (closed) return;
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
      send_frame({ type: "pong", ts: Date.now() });
      return;
    }

    if (type === "ready" || type === "status" || type === "companion_status") {
      // Explicitly ignore any relay-supplied companionPubKey or identity fields.
      if (typeof frame.sessionId === "string") session_id = frame.sessionId;
      if (type === "ready") {
        send_client_key_exchange();
      }
      return;
    }

    if (type === "key_exchange") {
      await handle_key_exchange(frame);
      return;
    }

    if (type === "mcp_response") {
      if (!verified || !e2ee.isReady) {
        log("Rejected mcp_response received before companion identity verification.");
        return;
      }
      if (!isE2eeEnvelope(frame.e2ee)) {
        fail_closed(new Error("Relay delivered a plaintext mcp_response; bridge refuses plaintext sessions."));
        return;
      }
      const corr_id = frame.id !== undefined ? String(frame.id) : "";
      const env_version = frame.e2ee.v;
      const resp_aad = env_version === E2EE_V2_VERSION
        ? build_e2ee_v2_aad("s2c", "mcp_response", corr_id)
        : corr_id;
      try {
        const plaintext = e2ee.decrypt(frame.e2ee, resp_aad);
        outstanding_requests.delete(corr_id);
        output.write(plaintext.trim() + "\n");
      } catch (err) {
        log(`Rejected mcp_response (id=${corr_id}): ${(err as Error).message}`);
      }
      return;
    }

    if (type === "mcp_notification") {
      if (!verified || !e2ee.isReady) return;
      if (!isE2eeEnvelope(frame.e2ee)) {
        fail_closed(new Error("Relay delivered a plaintext mcp_notification; bridge refuses plaintext sessions."));
        return;
      }
      const env_version = frame.e2ee.v;
      const notif_aad = env_version === E2EE_V2_VERSION
        ? build_e2ee_v2_aad("s2c", "mcp_notification", session_id ?? "none")
        : undefined;
      try {
        const plaintext = e2ee.decrypt(frame.e2ee, notif_aad);
        output.write(plaintext.trim() + "\n");
      } catch (err) {
        log(`Rejected mcp_notification: ${(err as Error).message}`);
      }
      return;
    }

    if (type === "error") {
      const code = sanitize_relay_log_text(frame.code, 64, true) || "RELAY_ERROR";
      const message = sanitize_relay_log_text(frame.message, 200, false) || "Relay error";
      log(`Relay error (${code}): ${message}`);
    }
  };

  // Stdio reader (newline-delimited JSON-RPC 2.0) with streaming UTF-8 decoding (B5)
  const stdin_decoder = new StringDecoder("utf8");
  let stdin_buf = "";
  const process_stdin_lines = () => {
    let idx: number;
    while ((idx = stdin_buf.indexOf("\n")) !== -1) {
      const line = stdin_buf.slice(0, idx).trim();
      stdin_buf = stdin_buf.slice(idx + 1);
      if (!line) continue;
      let parsed: Record<string, unknown>;
      try {
        parsed = JSON.parse(line) as Record<string, unknown>;
      } catch {
        log("Ignored malformed JSON line on stdio.");
        continue;
      }
      const corr_id =
        parsed.id !== undefined && parsed.id !== null
          ? String(parsed.id)
          : `n-${crypto.randomBytes(6).toString("hex")}`;
      if (verified) {
        send_encrypted_request(corr_id, parsed);
      } else {
        queued_requests.push({ corr_id, payload: parsed });
      }
    }
  };
  const on_stdin_data = (chunk: Buffer | string) => {
    if (closed) return;
    stdin_buf += typeof chunk === "string" ? chunk : stdin_decoder.write(chunk);
    if (Buffer.byteLength(stdin_buf, "utf8") > MAX_BRIDGE_STDIO_LINE_BYTES) {
      fail_closed(new Error("Stdio JSON-RPC frame exceeded maximum size limit."));
      return;
    }
    process_stdin_lines();
  };
  const on_stdin_end = () => {
    if (closed) return;
    const tail = stdin_decoder.end();
    if (tail) {
      stdin_buf += tail;
      process_stdin_lines();
    }
  };
  input.on("data", on_stdin_data);
  input.on("end", on_stdin_end);

  // Open WebSocket connection to relay
  const headers: Record<string, string> = {};
  if (options.token) {
    headers.Authorization = `Bearer ${options.token}`;
  }
  const ws_options = {
    protocols: [RELAY_SUBPROTOCOL],
    headers: Object.keys(headers).length > 0 ? headers : undefined,
  };
  const socket = new WebSocket(relay_url.toString(), ws_options as unknown as string[]);
  ws = socket;

  const handshake_timeout_ms = options.handshake_timeout_ms ?? 15_000;
  if (handshake_timeout_ms > 0) {
    handshake_timer = setTimeout(() => {
      if (!verified && !closed) {
        fail_closed(new Error("Timed out waiting for verified companion e2ee_kx_v2 handshake."));
      }
    }, handshake_timeout_ms);
    handshake_timer.unref?.();
  }

  socket.addEventListener("open", () => {
    connected = true;
    send_client_key_exchange();
    const ping_ms = options.ping_interval_ms ?? 60_000;
    if (ping_ms > 0) {
      ping_timer = setInterval(() => {
        send_frame({ type: "ping", ts: Date.now() });
      }, ping_ms);
      ping_timer.unref?.();
    }
  });

  socket.addEventListener("message", (ev) => {
    const raw = typeof ev.data === "string" ? ev.data : String(ev.data);
    void handle_message(raw);
  });

  socket.addEventListener("error", () => {
    // Handled on close.
  });

  socket.addEventListener("close", (ev) => {
    connected = false;
    if (ping_timer) { clearInterval(ping_timer); ping_timer = undefined; }
    if (!closed) {
      const reason_clean = sanitize_relay_log_text(ev.reason, 120, false);
      const detail = `code ${ev.code}${reason_clean ? `: ${reason_clean}` : ""}`;
      fail_closed(
        new Error(
          verified
            ? `Relay connection dropped after verification (${detail}); bridge closed cleanly so the MCP client can restart it.`
            : `Relay closed before companion identity was verified (${detail}).`,
        ),
      );
    }
  });

  const wait_for_verified = (timeout_ms = handshake_timeout_ms): Promise<void> => {
    if (verified) return Promise.resolve();
    if (fatal_error) return Promise.reject(fatal_error);
    return new Promise<void>((resolve, reject) => {
      const timer = setTimeout(() => {
        verified_waiters = verified_waiters.filter((w) => w.resolve !== wrapped_resolve);
        reject(new Error("Timed out waiting for bridge identity verification."));
      }, timeout_ms);
      const wrapped_resolve = () => { clearTimeout(timer); resolve(); };
      const wrapped_reject = (err: Error) => { clearTimeout(timer); reject(err); };
      verified_waiters.push({ resolve: wrapped_resolve, reject: wrapped_reject });
    });
  };

  const close = async (): Promise<void> => {
    if (closed) return;
    closed = true;
    connected = false;
    if (ping_timer) { clearInterval(ping_timer); ping_timer = undefined; }
    if (handshake_timer) { clearTimeout(handshake_timer); handshake_timer = undefined; }
    input.off("data", on_stdin_data);
    if (ws && (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING)) {
      try { ws.close(1000, "Bridge shutting down"); } catch { /* ignore */ }
    }
  };

  return {
    instance,
    client_pub_key_b64: e2ee.publicKeyBase64Url,
    e2ee,
    get connected() { return connected; },
    get verified() { return verified; },
    get verified_identity_fingerprint() { return verified_identity_fingerprint; },
    get fatal_error() { return fatal_error; },
    wait_for_verified,
    close,
  };
}
