import { assertLoopbackWsUrl } from "./config.js";

export type BrowserProtocol = "cdp" | "bidi";

/** Minimal transport-agnostic protocol client shared by Chromium (CDP) and Firefox (WebDriver BiDi). */
export interface ProtocolClient {
  readonly protocol: BrowserProtocol;
  readonly isClosed: boolean;
  onEvent(listener: (method: string, params: any, sessionId?: string) => void): () => void;
  send<T = any>(method: string, params?: Record<string, unknown>, sessionId?: string, timeoutMs?: number): Promise<T>;
  close(): void;
}

interface Pending {
  resolve: (v: any) => void;
  reject: (e: Error) => void;
  timer: NodeJS.Timeout;
}

export class CdpError extends Error {
  constructor(public method: string, message: string, public code?: number) {
    super(`CDP ${method} failed: ${message}`);
  }
}

/** Minimal Chrome DevTools Protocol client over the browser-level WebSocket (flattened sessions). */
export class CdpClient implements ProtocolClient {
  readonly protocol: BrowserProtocol = "cdp";
  private ws!: WebSocket;
  private nextId = 1;
  private pending = new Map<number, Pending>();
  private listeners = new Set<(method: string, params: any, sessionId?: string) => void>();
  private closed = false;

  static async connect(wsUrl: string, timeoutMs = 10_000): Promise<CdpClient> {
    assertLoopbackWsUrl(wsUrl);
    const c = new CdpClient();
    await new Promise<void>((resolve, reject) => {
      const ws = new WebSocket(wsUrl);
      c.ws = ws;
      const timer = setTimeout(() => { try { ws.close(); } catch {} reject(new Error("Timed out connecting to CDP")); }, timeoutMs);
      ws.addEventListener("open", () => { clearTimeout(timer); resolve(); });
      ws.addEventListener("error", () => { clearTimeout(timer); reject(new Error("Failed to connect to CDP WebSocket")); });
    });
    c.ws.addEventListener("message", (ev) => c.onMessage(typeof ev.data === "string" ? ev.data : String(ev.data)));
    c.ws.addEventListener("close", () => c.onClose());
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
