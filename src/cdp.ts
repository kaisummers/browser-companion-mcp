import type { Readable, Writable } from "node:stream";

/** Minimal zero-dependency Chrome DevTools Protocol client over Node 22's built-in WebSocket or stdio pipe (fds 3/4). */
export class CdpError extends Error {
  constructor(method: string, message: string, readonly code?: number) {
    super(`CDP ${method} failed: ${message}`);
  }
}

export type BrowserProtocol = "cdp" | "bidi";
export type BrowserTransportKind = "pipe" | "websocket";

/**
 * Common transport interface implemented by CdpClient (WebSocket), PipeCdpClient (Chromium --remote-debugging-pipe),
 * and BidiProtocolAdapter (Firefox WebDriver BiDi).
 */
export interface ProtocolClient {
  readonly protocol: BrowserProtocol;
  readonly transport?: BrowserTransportKind;
  readonly isClosed: boolean;
  onEvent(listener: (method: string, params: any, sessionId?: string) => void): () => void;
  send<T = any>(method: string, params?: Record<string, unknown>, sessionId?: string, timeoutMs?: number): Promise<T>;
  close(): void;
}

type Pending = { resolve: (v: any) => void; reject: (e: Error) => void; timer: NodeJS.Timeout };

/**
 * AG-INC-024 (0.5.0): CDP client over Chromium's --remote-debugging-pipe (NUL-delimited UTF-8 JSON-RPC
 * over inherited stdio fds 3 and 4). Opens ZERO TCP ports on loopback so no other local process can
 * connect to the browser control channel.
 */
export class PipeCdpClient implements ProtocolClient {
  readonly protocol: BrowserProtocol = "cdp";
  readonly transport: BrowserTransportKind = "pipe";
  private next_id = 1;
  private pending = new Map<number, Pending>();
  private listeners = new Set<(method: string, params: any, sessionId?: string) => void>();
  private closed = false;
  private read_buf: Buffer = Buffer.alloc(0);

  constructor(private readonly write_stream: Writable, private readonly read_stream: Readable) {
    this.read_stream.on("data", (chunk: Buffer | string) => {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, "utf8");
      this.on_chunk(buf);
    });
    this.read_stream.on("end", () => this.on_close());
    this.read_stream.on("close", () => this.on_close());
    this.read_stream.on("error", () => this.on_close());
    this.write_stream.on("close", () => this.on_close());
    this.write_stream.on("error", () => this.on_close());
  }

  get isClosed(): boolean {
    return this.closed;
  }

  private on_chunk(chunk: Buffer): void {
    this.read_buf = this.read_buf.length === 0 ? chunk : Buffer.concat([this.read_buf, chunk]);
    for (;;) {
      const nul = this.read_buf.indexOf(0);
      if (nul < 0) break;
      const frame = this.read_buf.subarray(0, nul).toString("utf8");
      this.read_buf = this.read_buf.subarray(nul + 1);
      if (frame) this.on_message(frame);
    }
  }

  private on_message(data: string): void {
    let msg: any;
    try { msg = JSON.parse(data); } catch { return; }
    if (typeof msg.id === "number") {
      const p = this.pending.get(msg.id);
      if (!p) return;
      this.pending.delete(msg.id);
      clearTimeout(p.timer);
      if (msg.error) p.reject(new CdpError("command", msg.error.message ?? JSON.stringify(msg.error), msg.error.code));
      else p.resolve(msg.result);
    } else if (typeof msg.method === "string") {
      for (const l of this.listeners) {
        try { l(msg.method, msg.params, msg.sessionId); } catch { /* ignore */ }
      }
    }
  }

  private on_close(): void {
    if (this.closed) return;
    this.closed = true;
    for (const [, p] of this.pending) {
      clearTimeout(p.timer);
      p.reject(new Error("CDP pipe connection closed"));
    }
    this.pending.clear();
  }

  onEvent(listener: (method: string, params: any, sessionId?: string) => void): () => void {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  send<T = any>(method: string, params: Record<string, unknown> = {}, sessionId?: string, timeoutMs = 30_000): Promise<T> {
    if (this.closed) return Promise.reject(new Error("CDP pipe connection closed"));
    const id = this.next_id++;
    const payload: Record<string, unknown> = { id, method, params };
    if (sessionId) payload.sessionId = sessionId;
    return new Promise<T>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`CDP ${method} timed out after ${timeoutMs}ms`));
      }, timeoutMs);
      this.pending.set(id, {
        resolve,
        reject: (e) => reject(e instanceof CdpError ? new CdpError(method, e.message.replace(/^CDP command failed: /, ""), e.code) : e),
        timer,
      });
      try {
        this.write_stream.write(JSON.stringify(payload) + "\0", "utf8");
      } catch (err) {
        this.pending.delete(id);
        clearTimeout(timer);
        reject(err instanceof Error ? err : new Error(String(err)));
      }
    });
  }

  close(): void {
    this.on_close();
    try { this.write_stream.destroy(); } catch { /* ignore */ }
    try { this.read_stream.destroy(); } catch { /* ignore */ }
  }
}

export class CdpClient implements ProtocolClient {
  readonly protocol: BrowserProtocol = "cdp";
  readonly transport: BrowserTransportKind = "websocket";
  private ws!: WebSocket;
  private nextId = 1;
  private pending = new Map<number, Pending>();
  private listeners = new Set<(method: string, params: any, sessionId?: string) => void>();
  private closed = false;

  static fromPipe(writeStream: Writable, readStream: Readable): PipeCdpClient {
    return new PipeCdpClient(writeStream, readStream);
  }

  static async connect(wsUrl: string, timeoutMs = 10_000): Promise<CdpClient> {
    const c = new CdpClient();
    await new Promise<void>((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`CDP WebSocket connect timed out: ${wsUrl}`)), timeoutMs);
      const ws = new WebSocket(wsUrl);
      c.ws = ws;
      ws.addEventListener("open", () => {
        clearTimeout(timer);
        resolve();
      });
      ws.addEventListener("error", (ev: any) => {
        clearTimeout(timer);
        reject(new Error(`CDP WebSocket error: ${ev?.message ?? "connection failed"}`));
      });
      ws.addEventListener("close", () => c.onClose());
      ws.addEventListener("message", (ev) => c.onMessage(String(ev.data)));
    });
    return c;
  }

  get isClosed(): boolean {
    return this.closed;
  }

  private onMessage(data: string): void {
    let msg: any;
    try { msg = JSON.parse(data); } catch { return; }
    if (typeof msg.id === "number") {
      const p = this.pending.get(msg.id);
      if (!p) return;
      this.pending.delete(msg.id);
      clearTimeout(p.timer);
      if (msg.error) p.reject(new CdpError("command", msg.error.message ?? JSON.stringify(msg.error), msg.error.code));
      else p.resolve(msg.result);
    } else if (typeof msg.method === "string") {
      for (const l of this.listeners) {
        try { l(msg.method, msg.params, msg.sessionId); } catch {}
      }
    }
  }

  private onClose(): void {
    this.closed = true;
    for (const [, p] of this.pending) {
      clearTimeout(p.timer);
      p.reject(new Error("CDP connection closed"));
    }
    this.pending.clear();
  }

  onEvent(listener: (method: string, params: any, sessionId?: string) => void): () => void {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  send<T = any>(method: string, params: Record<string, unknown> = {}, sessionId?: string, timeoutMs = 30_000): Promise<T> {
    if (this.closed) return Promise.reject(new Error("CDP connection closed"));
    const id = this.nextId++;
    const payload: Record<string, unknown> = { id, method, params };
    if (sessionId) payload.sessionId = sessionId;
    return new Promise<T>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`CDP ${method} timed out after ${timeoutMs}ms`));
      }, timeoutMs);
      this.pending.set(id, {
        resolve,
        reject: (e) => reject(e instanceof CdpError ? new CdpError(method, e.message.replace(/^CDP command failed: /, ""), e.code) : e),
        timer,
      });
      this.ws.send(JSON.stringify(payload));
    });
  }

  close(): void {
    try { this.ws.close(); } catch {}
    this.closed = true;
  }
}
