import crypto from "node:crypto";
import http, { IncomingMessage, ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { CompanionConfig, LOOPBACK } from "./config.js";
import { Companion } from "./companion.js";
import { createServer, VERSION } from "./server.js";

export const DEFAULT_HTTP_PORT = 3847;
export const DEFAULT_HTTP_HOST = LOOPBACK;
const MAX_BODY_BYTES = 4 * 1024 * 1024; // 4 MiB (allows full-page screenshots)

export interface HttpServerOptions {
  host?: string;
  port?: number;
  authToken?: string;
  requireAuth?: boolean;
  allowedOrigins?: string[];
  log?: (line: string) => void;
}

export interface HttpServerHandle {
  httpServer: http.Server;
  host: string;
  port: number;
  url: string;
  authToken?: string;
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

/**
 * Start the direct self-hosted Streamable HTTP MCP server (--http mode).
 * Shares one Companion instance (and its local privacy stand-off) across sessions.
 */
export async function startHttpServer(
  config: CompanionConfig,
  options: HttpServerOptions = {},
): Promise<HttpServerHandle> {
  const host = options.host?.trim() || DEFAULT_HTTP_HOST;
  const port = options.port ?? DEFAULT_HTTP_PORT;
  const nonLoopback = !isLoopbackHost(host);
  const mustAuth = Boolean(options.requireAuth || nonLoopback);
  let authToken = options.authToken?.trim() || undefined;
  let generatedAuthToken = false;

  if (mustAuth && !authToken) {
    authToken = crypto.randomBytes(32).toString("base64url");
    generatedAuthToken = true;
  }

  const allowedOrigins = options.allowedOrigins ?? [];
  const log = options.log ?? ((line: string) => process.stderr.write(line + "\n"));
  const companion = new Companion(config);
  const sessions = new Map<string, { server: McpServer; transport: StreamableHTTPServerTransport }>();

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
          authRequired: Boolean(authToken),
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

      // 2. Bearer token authentication
      if (authToken && !verifyBearerToken(req.headers.authorization, authToken)) {
        sendJson(res, 401, { error: "Unauthorized" }, { "WWW-Authenticate": "Bearer" });
        return;
      }

      const method = (req.method || "GET").toUpperCase();
      if (method !== "POST" && method !== "GET" && method !== "DELETE") {
        sendJson(res, 405, { error: "Method Not Allowed" });
        return;
      }

      const sessionHeader = req.headers["mcp-session-id"];
      const sessionId = Array.isArray(sessionHeader) ? sessionHeader[0] : sessionHeader;

      if (sessionId) {
        const existing = sessions.get(sessionId);
        if (!existing) {
          sendJson(res, 404, {
            jsonrpc: "2.0",
            error: { code: -32001, message: "Session not found" },
            id: null,
          });
          return;
        }
        const parsedBody = method === "POST" ? await readJsonBody(req) : undefined;
        await existing.transport.handleRequest(req, res, parsedBody);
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

      const parsedBody = await readJsonBody(req);
      let serverInstance: McpServer | undefined;
      const transport = new StreamableHTTPServerTransport({
        sessionIdGenerator: () => crypto.randomUUID(),
        onsessioninitialized: (sid) => {
          if (serverInstance) {
            sessions.set(sid, { server: serverInstance, transport });
          }
        },
      });
      transport.onclose = () => {
        if (transport.sessionId) {
          sessions.delete(transport.sessionId);
        }
      };

      const created = createServer(config, companion);
      serverInstance = created.server;
      await serverInstance.connect(transport);
      await transport.handleRequest(req, res, parsedBody);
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
  if (generatedAuthToken && authToken) {
    log(`Generated Bearer auth token (pass via Authorization: Bearer <token>): ${authToken}`);
  }

  let closed = false;
  const close = async (): Promise<void> => {
    if (closed) return;
    closed = true;
    for (const { transport } of sessions.values()) {
      try { await transport.close(); } catch { /* ignore */ }
    }
    sessions.clear();
    companion.browser.disconnect();
    await new Promise<void>((resolve) => httpServer.close(() => resolve()));
  };

  return {
    httpServer,
    host: addr.address,
    port: addr.port,
    url: boundUrl,
    authToken,
    generatedAuthToken,
    companion,
    close,
  };
}
