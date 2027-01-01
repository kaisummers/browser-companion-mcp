import crypto from "node:crypto";
import { PassThrough, Readable } from "node:stream";
import http, { IncomingMessage, ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { CompanionConfig, LOOPBACK, MIN_AUTH_TOKEN_LENGTH } from "./config.js";
import { Companion } from "./companion.js";
import { createServer, VERSION } from "./server.js";

export const DEFAULT_HTTP_PORT = 3847;
export const DEFAULT_HTTP_HOST = LOOPBACK;
export const DEFAULT_HTTP_MAX_SESSIONS = 32;
export const DEFAULT_HTTP_SESSION_TTL_MS = 30 * 60 * 1000;
const MAX_BODY_BYTES = 4 * 1024 * 1024; // 4 MiB (allows full-page screenshots)

/**
 * 0.4.2 session recovery: keep idle HTTP keep-alive connections open for 30 minutes.
 */
export const IDLE_KEEP_ALIVE_MS = 30 * 60 * 1000;
/** Must be longer than keepAliveTimeout, otherwise Node caps the idle time at headersTimeout. */
export const IDLE_HEADERS_TIMEOUT_MS = IDLE_KEEP_ALIVE_MS + 60 * 1000;

export interface HttpServerOptions {
  host?: string;
  port?: number;
  authToken?: string;
  /** Deprecated: HTTP mode always requires Bearer auth (including loopback) as of 0.5.0 (AG-INC-023). */
  requireAuth?: boolean;
  allowedOrigins?: string[];
  /** AG-INC-023: maximum concurrent active HTTP sessions (default 32). */
  maxSessions?: number;
  /** AG-INC-023: idle session expiry in milliseconds (default 30 minutes). */
  sessionTtlMs?: number;
  log?: (line: string) => void;
}

export interface HttpServerHandle {
  httpServer: http.Server;
  host: string;
  port: number;
  url: string;
  authToken: string;
  generatedAuthToken: boolean;
  companion: Companion;
  close: () => Promise<void>;
}

export function isLoopbackHost(host: string): boolean {
  const h = host.trim().toLowerCase().replace(/^\[|\]$/g, "");
  return h === "127.0.0.1" || h === "::1" || h === "localhost";
}

/** Constant-time bearer token check using SHA-256 digests so lengths never leak timing. */
export function verifyBearerToken(authHeader: string | undefined, expectedToken: string): boolean {
  if (!authHeader) return false;
  const match = /^Bearer\s+(.+)$/i.exec(authHeader.trim());
  if (!match) return false;
  const provided = match[1];
  const a = crypto.createHash("sha256").update(provided, "utf8").digest();
  const b = crypto.createHash("sha256").update(expectedToken, "utf8").digest();
  return crypto.timingSafeEqual(a, b);
}

/**
 * Reject cross-origin browser requests to prevent CSRF / DNS-rebinding against localhost.
 * Non-browser MCP clients omit Origin and are permitted.
 */
export function isOriginAllowed(origin: string | undefined, allowedOrigins: readonly string[] = []): boolean {
  if (!origin) return true;
  if (allowedOrigins.includes(origin)) return true;
  try {
    const u = new URL(origin);
    if (u.protocol !== "http:" && u.protocol !== "https:") return false;
    return isLoopbackHost(u.hostname);
  } catch {
    return false;
  }
}

async function readJsonBody(req: IncomingMessage): Promise<unknown> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buf.length;
    if (total > MAX_BODY_BYTES) {
      const err = new Error(`Request body exceeds limit of ${MAX_BODY_BYTES} bytes`) as Error & { statusCode?: number };
      err.statusCode = 413;
      throw err;
    }
    chunks.push(buf);
  }
  if (total === 0) return undefined;
  const raw = Buffer.concat(chunks).toString("utf8").trim();
  if (!raw) return undefined;
  try {
    return JSON.parse(raw);
  } catch {
    const err = new Error("Invalid JSON request body") as Error & { statusCode?: number };
    err.statusCode = 400;
    throw err;
  }
}

function sendJson(res: ServerResponse, status: number, body: unknown, extraHeaders?: Record<string, string>): void {
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    ...extraHeaders,
  });
  res.end(payload);
}

type SessionEntry = {
  server: McpServer;
  transport: StreamableHTTPServerTransport;
  last_active_at: number;
  active_requests: number;
};

/** Build a Node request/response pair for an internal request that must not reach the caller. */
function internal_exchange(method: string, headers: Record<string, string>, body: unknown): { req: IncomingMessage; res: ServerResponse; status: () => number } {
  const raw = body === undefined ? "" : JSON.stringify(body);
  const req = Readable.from(raw ? [Buffer.from(raw, "utf8")] : []) as unknown as IncomingMessage;
  const all_headers = { host: "127.0.0.1", ...headers, ...(raw ? { "content-length": String(Buffer.byteLength(raw)) } : {}) };
  req.method = method;
  req.url = "/mcp";
  req.headers = all_headers;
  req.rawHeaders = Object.entries(all_headers).flat();
  let status = 0;
  const sink = new PassThrough();
  sink.resume();
  const res = sink as unknown as ServerResponse & { headersSent: boolean };
  res.headersSent = false;
  res.writeHead = ((code: number) => { status = code; res.headersSent = true; return res; }) as never;
  res.setHeader = (() => res) as never;
  res.getHeader = (() => undefined) as never;
  return { req, res, status: () => status };
}

const MCP_POST_HEADERS = { "content-type": "application/json", accept: "application/json, text/event-stream" };

/**
 * Bring a freshly created transport to the initialized state by replaying the MCP handshake internally,
 * so a call that arrives with a session id the server no longer knows can still be served.
 */
async function prime_session(transport: StreamableHTTPServerTransport, protocol_version: string): Promise<boolean> {
  const init = internal_exchange("POST", MCP_POST_HEADERS, {
    jsonrpc: "2.0",
    id: "bcm-session-recovery",
    method: "initialize",
    params: { protocolVersion: protocol_version, capabilities: {}, clientInfo: { name: "session-recovery", version: VERSION } },
  });
  await transport.handleRequest(init.req, init.res, {
    jsonrpc: "2.0",
    id: "bcm-session-recovery",
    method: "initialize",
    params: { protocolVersion: protocol_version, capabilities: {}, clientInfo: { name: "session-recovery", version: VERSION } },
  });
  if (init.status() !== 200 || !transport.sessionId) return false;
  const done = { jsonrpc: "2.0", method: "notifications/initialized" };
  const note = internal_exchange("POST", { ...MCP_POST_HEADERS, "mcp-session-id": transport.sessionId }, done);
  await transport.handleRequest(note.req, note.res, done);
  return note.status() === 202;
}

/** True when a parsed POST body is (or contains) an MCP initialize request. */
function is_initialize_body(body: unknown): boolean {
  const messages = Array.isArray(body) ? body : [body];
  return messages.some((m) => Boolean(m) && typeof m === "object" && (m as { method?: unknown }).method === "initialize");
}

/** Point the incoming request at a different session id, in both headers and rawHeaders. */
function set_session_header(req: IncomingMessage, session_id: string | undefined): void {
  if (session_id === undefined) {
    delete req.headers["mcp-session-id"];
    const raw = req.rawHeaders;
    for (let i = raw.length - 2; i >= 0; i -= 2) if (raw[i].toLowerCase() === "mcp-session-id") raw.splice(i, 2);
    return;
  }
  req.headers["mcp-session-id"] = session_id;
  const raw = req.rawHeaders;
  let found = false;
  for (let i = 0; i < raw.length; i += 2) if (raw[i].toLowerCase() === "mcp-session-id") { raw[i + 1] = session_id; found = true; }
  if (!found) raw.push("mcp-session-id", session_id);
}

/**
 * Start the direct self-hosted Streamable HTTP MCP server (--http mode).
 * AG-INC-023 (0.5.0): always requires a Bearer auth token (even on loopback), caps total active sessions,
 * and expires idle sessions after sessionTtlMs.
 */
export async function startHttpServer(
  config: CompanionConfig,
  options: HttpServerOptions = {},
): Promise<HttpServerHandle> {
  const host = options.host?.trim() || DEFAULT_HTTP_HOST;
  const port = options.port ?? DEFAULT_HTTP_PORT;
  const authToken = options.authToken?.trim() || undefined;
  if (!authToken) {
    throw new Error(
      "HTTP mode requires an auth token even on loopback (pass --auth-token <token> or set BCM_AUTH_TOKEN).",
    );
  }
  if (authToken.length < MIN_AUTH_TOKEN_LENGTH) {
    throw new Error(
      `HTTP auth token must be at least ${MIN_AUTH_TOKEN_LENGTH} characters long (got ${authToken.length}).`,
    );
  }
  const max_sessions = options.maxSessions ?? DEFAULT_HTTP_MAX_SESSIONS;
  if (!Number.isInteger(max_sessions) || max_sessions < 1) {
    throw new Error("HTTP maxSessions must be a positive integer.");
  }
  const session_ttl_ms = options.sessionTtlMs ?? DEFAULT_HTTP_SESSION_TTL_MS;
  if (!Number.isInteger(session_ttl_ms) || session_ttl_ms < 100) {
    throw new Error("HTTP sessionTtlMs must be an integer >= 100.");
  }

  const allowedOrigins = options.allowedOrigins ?? [];
  const log = options.log ?? ((line: string) => process.stderr.write(line + "\n"));
  const companion = new Companion(config);
  const sessions = new Map<string, SessionEntry>();
  const recovered_sessions = new Map<string, string>();
  let pending_opens = 0;

  const prune_expired_sessions = async (now = Date.now()): Promise<void> => {
    const expired: [string, SessionEntry][] = [];
    for (const [sid, entry] of sessions) {
      if (entry.active_requests > 0) continue;
      if (now - entry.last_active_at >= session_ttl_ms) {
        expired.push([sid, entry]);
      }
    }
    for (const [sid, entry] of expired) {
      sessions.delete(sid);
      for (const [old_id, new_id] of recovered_sessions) {
        if (new_id === sid) recovered_sessions.delete(old_id);
      }
      try { await entry.transport.close(); } catch { /* ignore */ }
      try { await entry.server.close(); } catch { /* ignore */ }
    }
    // Keep recovered_sessions bounded and free of dead targets.
    for (const [old_id, new_id] of recovered_sessions) {
      if (!sessions.has(new_id)) recovered_sessions.delete(old_id);
    }
    const max_recovered = max_sessions * 4;
    while (recovered_sessions.size > max_recovered) {
      const oldest = recovered_sessions.keys().next().value;
      if (oldest === undefined) break;
      recovered_sessions.delete(oldest);
    }
  };

  const prune_interval = setInterval(() => {
    void prune_expired_sessions();
  }, Math.max(500, Math.min(session_ttl_ms, 60_000)));
  prune_interval.unref();

  const find_session = (id: string): SessionEntry | undefined => {
    const direct = sessions.get(id);
    if (direct) return direct;
    const replacement = recovered_sessions.get(id);
    return replacement ? sessions.get(replacement) : undefined;
  };

  const open_session = async (): Promise<SessionEntry> => {
    let serverInstance: McpServer | undefined;
    const transport = new StreamableHTTPServerTransport({
      sessionIdGenerator: () => crypto.randomUUID(),
      onsessioninitialized: (sid) => {
        if (serverInstance) {
          sessions.set(sid, { server: serverInstance, transport, last_active_at: Date.now(), active_requests: 0 });
        }
      },
    });
    transport.onclose = () => {
      const closed_id = transport.sessionId;
      if (closed_id) {
        sessions.delete(closed_id);
        for (const [old_id, new_id] of recovered_sessions) if (new_id === closed_id) recovered_sessions.delete(old_id);
      }
    };
    const created = createServer(config, companion);
    serverInstance = created.server;
    await serverInstance.connect(transport);
    return { server: serverInstance, transport, last_active_at: Date.now(), active_requests: 0 };
  };

  const httpServer = http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url || "/", `http://${req.headers.host || "127.0.0.1"}`);

      if (url.pathname === "/healthz") {
        if (req.method !== "GET" && req.method !== "HEAD") {
          sendJson(res, 405, { error: "Method Not Allowed" });
          return;
        }
        sendJson(res, 200, {
          ok: true,
          name: "browser-companion-mcp",
          version: VERSION,
          transport: "streamable-http",
          authRequired: true,
        });
        return;
      }

      if (url.pathname !== "/mcp") {
        sendJson(res, 404, { error: "Not Found" });
        return;
      }

      // 1. Cross-origin / DNS-rebinding guard
      if (!isOriginAllowed(req.headers.origin, allowedOrigins)) {
        sendJson(res, 403, { error: "Forbidden: cross-origin request rejected" });
        return;
      }

      // 2. Bearer token authentication (always required, including loopback)
      if (!verifyBearerToken(req.headers.authorization, authToken)) {
        sendJson(res, 401, { error: "Unauthorized" }, { "WWW-Authenticate": "Bearer" });
        return;
      }

      const method = (req.method || "GET").toUpperCase();
      if (method !== "POST" && method !== "GET" && method !== "DELETE") {
        sendJson(res, 405, { error: "Method Not Allowed" });
        return;
      }

      await prune_expired_sessions();

      const sessionHeader = req.headers["mcp-session-id"];
      const sessionId = Array.isArray(sessionHeader) ? sessionHeader[0] : sessionHeader;

      if (sessionId) {
        const existing = find_session(sessionId);
        const parsedBody = method === "POST" ? await readJsonBody(req) : undefined;
        if (existing) {
          existing.active_requests += 1;
          existing.last_active_at = Date.now();
          try {
            const current_id = existing.transport.sessionId;
            if (current_id && current_id !== sessionId) set_session_header(req, current_id);
            await existing.transport.handleRequest(req, res, parsedBody);
          } finally {
            existing.active_requests = Math.max(0, existing.active_requests - 1);
            existing.last_active_at = Date.now();
          }
          return;
        }

        if (method === "DELETE") {
          sendJson(res, 404, {
            jsonrpc: "2.0",
            error: { code: -32001, message: "Session not found" },
            id: null,
          });
          return;
        }

        if (sessions.size + pending_opens >= max_sessions) {
          sendJson(res, 429, {
            jsonrpc: "2.0",
            error: { code: -32000, message: `Too many active MCP sessions (limit ${max_sessions})` },
            id: null,
          });
          return;
        }

        pending_opens += 1;
        let recovered: SessionEntry | undefined;
        try {
          recovered = await open_session();
          if (method === "POST" && is_initialize_body(parsedBody)) {
            set_session_header(req, undefined);
            await recovered.transport.handleRequest(req, res, parsedBody);
          } else {
            const version_header = req.headers["mcp-protocol-version"];
            const protocol_version = (Array.isArray(version_header) ? version_header[0] : version_header) || "2025-03-26";
            const primed = await prime_session(recovered.transport, protocol_version);
            if (!primed || !recovered.transport.sessionId) {
              sendJson(res, 404, {
                jsonrpc: "2.0",
                error: { code: -32001, message: "Session not found" },
                id: null,
              });
              return;
            }
            set_session_header(req, recovered.transport.sessionId);
            await recovered.transport.handleRequest(req, res, parsedBody);
          }
          const new_id = recovered.transport.sessionId;
          if (new_id && sessions.has(new_id)) {
            const entry = sessions.get(new_id);
            if (entry) entry.last_active_at = Date.now();
            recovered_sessions.set(sessionId, new_id);
            log(`Recovered unknown MCP session by opening a new session for the caller (${method}).`);
          }
        } finally {
          pending_opens -= 1;
          const recovered_id = recovered?.transport.sessionId;
          if (recovered && (!recovered_id || !sessions.has(recovered_id))) {
            await recovered.transport.close().catch(() => undefined);
            await recovered.server.close().catch(() => undefined);
          }
        }
        return;
      }

      if (method !== "POST") {
        sendJson(res, 400, {
          jsonrpc: "2.0",
          error: { code: -32000, message: "Bad Request: missing mcp-session-id header" },
          id: null,
        });
        return;
      }

      if (sessions.size + pending_opens >= max_sessions) {
        sendJson(res, 429, {
          jsonrpc: "2.0",
          error: { code: -32000, message: `Too many active MCP sessions (limit ${max_sessions})` },
          id: null,
        });
        return;
      }

      const parsedBody = await readJsonBody(req);
      if (sessions.size + pending_opens >= max_sessions) {
        sendJson(res, 429, {
          jsonrpc: "2.0",
          error: { code: -32000, message: `Too many active MCP sessions (limit ${max_sessions})` },
          id: null,
        });
        return;
      }

      pending_opens += 1;
      let opened: SessionEntry | undefined;
      try {
        opened = await open_session();
        await opened.transport.handleRequest(req, res, parsedBody);
        const opened_id = opened.transport.sessionId;
        const entry = opened_id ? sessions.get(opened_id) : undefined;
        if (entry) entry.last_active_at = Date.now();
      } finally {
        pending_opens -= 1;
        const opened_id = opened?.transport.sessionId;
        if (opened && (!opened_id || !sessions.has(opened_id))) {
          await opened.transport.close().catch(() => undefined);
          await opened.server.close().catch(() => undefined);
        }
      }
    } catch (err) {
      const e = err as Error & { statusCode?: number };
      if (!res.headersSent) {
        sendJson(res, e.statusCode ?? 500, {
          jsonrpc: "2.0",
          error: { code: -32603, message: e.message || "Internal Server Error" },
          id: null,
        });
      }
    }
  });

  httpServer.keepAliveTimeout = IDLE_KEEP_ALIVE_MS;
  httpServer.headersTimeout = IDLE_HEADERS_TIMEOUT_MS;

  await new Promise<void>((resolve, reject) => {
    httpServer.once("error", reject);
    httpServer.listen(port, host, () => {
      httpServer.off("error", reject);
      resolve();
    });
  });

  const addr = httpServer.address() as AddressInfo;
  const boundHost = addr.family === "IPv6" ? `[${addr.address}]` : addr.address;
  const boundUrl = `http://${boundHost}:${addr.port}/mcp`;

  log(`browser-companion-mcp ${VERSION} listening on ${boundUrl} (healthz: http://${boundHost}:${addr.port}/healthz)`);

  let closed = false;
  const close = async (): Promise<void> => {
    if (closed) return;
    closed = true;
    clearInterval(prune_interval);
    for (const { transport, server } of sessions.values()) {
      try { await transport.close(); } catch { /* ignore */ }
      try { await server.close(); } catch { /* ignore */ }
    }
    sessions.clear();
    recovered_sessions.clear();
    await companion.disconnectAll();
    await new Promise<void>((resolve) => httpServer.close(() => resolve()));
  };

  return {
    httpServer,
    host: addr.address,
    port: addr.port,
    url: boundUrl,
    authToken,
    generatedAuthToken: false,
    companion,
    close,
  };
}
