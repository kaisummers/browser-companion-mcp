import { LOOPBACK, assertLoopbackWsUrl } from "./config.js";
import type { BrowserProtocol, ProtocolClient } from "./cdp.js";

interface Pending {
  resolve: (v: any) => void;
  reject: (e: Error) => void;
  timer: NodeJS.Timeout;
}

export class BidiError extends Error {
  constructor(
    public method: string,
    public errorCode: string,
    message: string,
  ) {
    super(`BiDi ${method} failed (${errorCode}): ${message}`);
  }
}

export interface BidiProbeResult {
  webSocketUrl: string;
  ready: boolean;
  message: string;
}

/** Probe a loopback WebDriver BiDi endpoint (ws://127.0.0.1:<port>/session) using static session.status. */
export async function probeBidi(port: number, timeoutMs = 1500): Promise<BidiProbeResult | undefined> {
  const wsUrl = `ws://${LOOPBACK}:${port}/session`;
  let client: BidiClient | undefined;
  try {
    client = await BidiClient.connect(wsUrl, timeoutMs);
    const res = await client.send<{ ready?: boolean; message?: string }>("session.status", {}, timeoutMs);
    return {
      webSocketUrl: wsUrl,
      ready: Boolean(res?.ready),
      message: typeof res?.message === "string" ? res.message : "",
    };
  } catch {
    return undefined;
  } finally {
    client?.close();
  }
}

/** Minimal W3C WebDriver BiDi WebSocket client (zero external dependencies; uses Node >=22 WebSocket). */
export class BidiClient {
  private ws!: WebSocket;
  private nextId = 1;
  private pending = new Map<number, Pending>();
  private listeners = new Set<(method: string, params: any) => void>();
  private closed = false;

  static async connect(wsUrl: string, timeoutMs = 10_000): Promise<BidiClient> {
    assertLoopbackWsUrl(wsUrl);
    const c = new BidiClient();
    await new Promise<void>((resolve, reject) => {
      const ws = new WebSocket(wsUrl);
      c.ws = ws;
      const timer = setTimeout(() => {
        try { ws.close(); } catch {}
        reject(new Error("Timed out connecting to WebDriver BiDi"));
      }, timeoutMs);
      ws.addEventListener("open", () => { clearTimeout(timer); resolve(); });
      ws.addEventListener("error", () => { clearTimeout(timer); reject(new Error("Failed to connect to WebDriver BiDi WebSocket")); });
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
      if (msg.type === "error" || msg.error) {
        p.reject(new BidiError("command", String(msg.error ?? "unknown error"), String(msg.message ?? JSON.stringify(msg))));
      } else {
        p.resolve(msg.result);
      }
    } else if (msg.type === "event" && typeof msg.method === "string") {
      for (const l of this.listeners) {
        try { l(msg.method, msg.params); } catch {}
      }
    }
  }

  private onClose(): void {
    this.closed = true;
    for (const [, p] of this.pending) {
      clearTimeout(p.timer);
      p.reject(new Error("WebDriver BiDi connection closed"));
    }
    this.pending.clear();
  }

  onEvent(listener: (method: string, params: any) => void): () => void {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  send<T = any>(method: string, params: Record<string, unknown> = {}, timeoutMs = 30_000): Promise<T> {
    if (this.closed) return Promise.reject(new Error("WebDriver BiDi connection closed"));
    const id = this.nextId++;
    const payload = { id, method, params };
    return new Promise<T>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`BiDi ${method} timed out after ${timeoutMs}ms`));
      }, timeoutMs);
      this.pending.set(id, {
        resolve,
        reject: (e) => reject(
          e instanceof BidiError
            ? new BidiError(method, e.errorCode, e.message.replace(/^BiDi command failed \([^)]+\): /, ""))
            : e,
        ),
        timer,
      });
      this.ws.send(JSON.stringify(payload));
    });
  }

  /** Best-effort fire-and-forget send used during teardown (e.g. session.end). */
  sendBestEffort(method: string, params: Record<string, unknown> = {}): void {
    if (this.closed) return;
    try {
      this.ws.send(JSON.stringify({ id: this.nextId++, method, params }));
    } catch { /* ignore */ }
  }

  close(): void {
    try { this.ws.close(); } catch {}
    this.closed = true;
  }
}

/** Deserialize a W3C WebDriver BiDi RemoteValue into a plain JavaScript value. */
export function deserializeRemoteValue(val: any): unknown {
  if (!val || typeof val !== "object") return undefined;
  switch (val.type) {
    case "undefined":
      return undefined;
    case "null":
      return null;
    case "string":
    case "boolean":
      return val.value;
    case "number": {
      if (typeof val.value === "number") return val.value;
      if (val.value === "NaN") return NaN;
      if (val.value === "Infinity") return Infinity;
      if (val.value === "-Infinity") return -Infinity;
      if (val.value === "-0") return -0;
      return Number(val.value);
    }
    case "bigint":
      return String(val.value ?? "0");
    case "array":
    case "set":
      return Array.isArray(val.value) ? val.value.map(deserializeRemoteValue) : [];
    case "object":
    case "map": {
      const out: Record<string, unknown> = {};
      if (Array.isArray(val.value)) {
        for (const entry of val.value) {
          if (!Array.isArray(entry) || entry.length < 2) continue;
          const [rawKey, rawVal] = entry;
          const key = typeof rawKey === "string" ? rawKey : String(deserializeRemoteValue(rawKey));
          out[key] = deserializeRemoteValue(rawVal);
        }
      }
      return out;
    }
    case "date":
      return typeof val.value === "string" ? val.value : String(val.value ?? "");
    case "regexp": {
      const pat = val.value?.pattern ?? "";
      const flags = val.value?.flags ?? "";
      return `/${pat}/${flags}`;
    }
    default:
      return "value" in val ? val.value : undefined;
  }
}

const BIDI_KEY_MAP: Record<string, string> = {
  Enter: "\uE007",
  Tab: "\uE004",
  Escape: "\uE00C",
  Backspace: "\uE003",
  Delete: "\uE017",
  Space: " ",
  ArrowUp: "\uE013",
  ArrowDown: "\uE015",
  ArrowLeft: "\uE012",
  ArrowRight: "\uE014",
  Home: "\uE011",
  End: "\uE010",
  PageUp: "\uE00E",
  PageDown: "\uE00F",
  Alt: "\uE00A",
  Control: "\uE009",
  Ctrl: "\uE009",
  Meta: "\uE03D",
  Shift: "\uE008",
};

function bidiKeyValue(key: string): string {
  if (key in BIDI_KEY_MAP) return BIDI_KEY_MAP[key];
  return key.length === 1 ? key : key;
}

function modifierKeysFromMask(mask: number): string[] {
  const keys: string[] = [];
  if (mask & 1) keys.push("\uE00A"); // Alt
  if (mask & 2) keys.push("\uE009"); // Control
  if (mask & 4) keys.push("\uE03D"); // Meta
  if (mask & 8) keys.push("\uE008"); // Shift
  return keys;
}

function mouseButtonCode(button?: string): number {
  if (button === "middle") return 1;
  if (button === "right") return 2;
  return 0;
}

const BIDI_SUBSCRIBED_EVENTS = [
  "browsingContext.contextCreated",
  "browsingContext.contextDestroyed",
  "browsingContext.domContentLoaded",
  "browsingContext.load",
  "browsingContext.navigationStarted",
  "browsingContext.fragmentNavigated",
];

/**
 * Adapts a native Firefox WebDriver BiDi connection to the shared ProtocolClient interface
 * used by BrowserManager and Companion, giving Firefox full MCP tool parity with zero
 * duplication in the Chromium CDP paths.
 */
export class BidiProtocolAdapter implements ProtocolClient {
  readonly protocol: BrowserProtocol = "bidi";
  readonly sessionId?: string;
  readonly browser: string;
  private listeners = new Set<(method: string, params: any, sessionId?: string) => void>();
  private browserClosed = false;

  private constructor(
    readonly raw: BidiClient,
    sessionId: string | undefined,
    browser: string,
  ) {
    this.sessionId = sessionId;
    this.browser = browser;
    raw.onEvent((method, params) => this.handleBidiEvent(method, params));
  }

  static async connect(
    port: number,
    opts: { sessionId?: string; timeoutMs?: number } = {},
  ): Promise<BidiProtocolAdapter> {
    const timeoutMs = opts.timeoutMs ?? 10_000;
    const baseUrl = `ws://${LOOPBACK}:${port}/session`;
    let client = await BidiClient.connect(baseUrl, timeoutMs);
    let sessionId: string | undefined;
    let browser = "Firefox";

    try {
      const res = await client.send<{
        sessionId?: string;
        capabilities?: { browserName?: string; browserVersion?: string };
      }>("session.new", { capabilities: {} }, timeoutMs);
      sessionId = res?.sessionId;
      const name = res?.capabilities?.browserName ?? "firefox";
      const ver = res?.capabilities?.browserVersion;
      const pretty = name.charAt(0).toUpperCase() + name.slice(1);
      browser = ver ? `${pretty}/${ver}` : pretty;
    } catch (err) {
      if (err instanceof BidiError && err.errorCode === "session not created" && opts.sessionId) {
        client.close();
        client = await BidiClient.connect(`${baseUrl}/${encodeURIComponent(opts.sessionId)}`, timeoutMs);
        sessionId = opts.sessionId;
      } else {
        client.close();
        throw err;
      }
    }

    return new BidiProtocolAdapter(client, sessionId, browser);
  }

  get isClosed(): boolean {
    return this.raw.isClosed;
  }

  onEvent(listener: (method: string, params: any, sessionId?: string) => void): () => void {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  private emit(method: string, params: any, sessionId?: string): void {
    for (const l of this.listeners) {
      try { l(method, params, sessionId); } catch {}
    }
  }

  private handleBidiEvent(method: string, params: any): void {
    const context = typeof params?.context === "string" ? params.context : undefined;
    if (!context) return;

    if (method === "browsingContext.navigationStarted" || method === "browsingContext.fragmentNavigated") {
      const url = typeof params?.url === "string" ? params.url : "";
      this.emit("Target.targetInfoChanged", {
        targetInfo: { targetId: context, type: "page", url, title: "" },
      });
      this.emit("Page.frameNavigated", { frame: { url } }, context);
    } else if (method === "browsingContext.domContentLoaded") {
      this.emit("Page.domContentEventFired", {}, context);
    } else if (method === "browsingContext.load") {
      this.emit("Page.loadEventFired", {}, context);
    } else if (method === "browsingContext.contextDestroyed") {
      this.emit("Target.targetDestroyed", { targetId: context });
    }
  }

  async send<T = any>(
    method: string,
    params: Record<string, unknown> = {},
    sessionId?: string,
    timeoutMs = 30_000,
  ): Promise<T> {
    switch (method) {
      case "Target.setDiscoverTargets": {
        await this.raw.send("session.subscribe", { events: BIDI_SUBSCRIBED_EVENTS }, timeoutMs);
        return {} as T;
      }

      case "Target.getTargets": {
        const res = await this.raw.send<{ contexts?: Array<{ context: string; url: string }> }>(
          "browsingContext.getTree",
          { maxDepth: 0 },
          timeoutMs,
        );
        const targetInfos = (res.contexts ?? []).map((c) => ({
          targetId: c.context,
          type: "page",
          title: "",
          url: c.url ?? "",
        }));
        return { targetInfos } as T;
      }

      case "Target.getTargetInfo": {
        const targetId = String(params.targetId ?? "");
        const res = await this.raw.send<{ contexts?: Array<{ context: string; url: string }> }>(
          "browsingContext.getTree",
          { root: targetId, maxDepth: 0 },
          timeoutMs,
        );
        const ctx = res.contexts?.[0];
        return {
          targetInfo: ctx ? { targetId: ctx.context, type: "page", title: "", url: ctx.url ?? "" } : undefined,
        } as T;
      }

      case "Target.createTarget": {
        const url = typeof params.url === "string" ? params.url : "about:blank";
        const type = params.newWindow ? "window" : "tab";
        const background = Boolean(params.background);
        const created = await this.raw.send<{ context: string }>(
          "browsingContext.create",
          { type, background },
          timeoutMs,
        );
        if (url && url !== "about:blank") {
          await this.raw.send(
            "browsingContext.navigate",
            { context: created.context, url, wait: "none" },
            timeoutMs,
          );
        }
        return { targetId: created.context } as T;
      }

      case "Target.closeTarget": {
        await this.raw.send("browsingContext.close", { context: String(params.targetId ?? "") }, timeoutMs);
        return { success: true } as T;
      }

      case "Target.activateTarget": {
        await this.raw.send("browsingContext.activate", { context: String(params.targetId ?? "") }, timeoutMs);
        return {} as T;
      }

      case "Page.bringToFront": {
        if (sessionId) {
          await this.raw.send("browsingContext.activate", { context: sessionId }, timeoutMs);
        }
        return {} as T;
      }

      case "Browser.getWindowForTarget": {
        const targetId = String(params.targetId ?? "");
        const tree = await this.raw.send<{ contexts?: Array<{ context: string; clientWindow?: string }> }>(
          "browsingContext.getTree",
          { root: targetId, maxDepth: 0 },
          timeoutMs,
        );
        const clientWindow = tree.contexts?.[0]?.clientWindow;
        if (!clientWindow) return {} as T;
        let state = "normal";
        let left: number | undefined;
        let top: number | undefined;
        let width: number | undefined;
        let height: number | undefined;
        try {
          const wins = await this.raw.send<{
            clientWindows?: Array<{ clientWindow: string; state?: string; x?: number; y?: number; width?: number; height?: number }>;
          }>("browser.getClientWindows", {}, timeoutMs);
          const match = (wins.clientWindows ?? []).find((w) => w.clientWindow === clientWindow);
          if (match) {
            state = match.state ?? "normal";
            left = match.x;
            top = match.y;
            width = match.width;
            height = match.height;
          }
        } catch {
          // older/mock BiDi without browser.getClientWindows
        }
        return {
          windowId: clientWindow,
          bounds: { windowState: state, left, top, width, height },
        } as T;
      }

      case "Browser.setWindowBounds": {
        const clientWindow = String(params.windowId ?? "");
        const bounds = (params.bounds ?? {}) as { windowState?: string };
        const state = bounds.windowState;
        if (clientWindow && state && ["minimized", "normal", "maximized", "fullscreen"].includes(state)) {
          await this.raw.send(
            "browser.setClientWindowState",
            { clientWindow, state },
            timeoutMs,
          );
        }
        return {} as T;
      }

      case "Target.attachToTarget": {
        return { sessionId: String(params.targetId ?? "") } as T;
      }

      case "Page.enable": {
        return {} as T;
      }

      case "Page.navigate": {
        const context = sessionId ?? String(params.targetId ?? "");
        try {
          await this.raw.send(
            "browsingContext.navigate",
            { context, url: String(params.url ?? ""), wait: "none" },
            timeoutMs,
          );
          return {} as T;
        } catch (err) {
          return { errorText: (err as Error).message } as T;
        }
      }

      case "Runtime.evaluate": {
        const context = sessionId ?? "";
        const res = await this.raw.send<{
          type: "success" | "exception";
          result?: any;
          exceptionDetails?: { text?: string; exception?: any };
        }>(
          "script.evaluate",
          {
            expression: String(params.expression ?? ""),
            target: { context },
            awaitPromise: Boolean(params.awaitPromise),
            resultOwnership: "none",
          },
          timeoutMs,
        );
        if (res.type === "exception") {
          const text = res.exceptionDetails?.text ?? "Page script error";
          return {
            result: {},
            exceptionDetails: { text, exception: { description: text } },
          } as T;
        }
        return { result: { value: deserializeRemoteValue(res.result) } } as T;
      }

      case "Input.dispatchMouseEvent": {
        const context = sessionId ?? "";
        const type = String(params.type ?? "");
        const x = Math.round(Number(params.x ?? 0));
        const y = Math.round(Number(params.y ?? 0));
        if (type === "mouseWheel") {
          await this.raw.send("input.performActions", {
            context,
            actions: [{
              type: "wheel",
              id: "wheel",
              actions: [{
                type: "scroll",
                x,
                y,
                deltaX: Math.round(Number(params.deltaX ?? 0)),
                deltaY: Math.round(Number(params.deltaY ?? 0)),
                origin: "viewport",
              }],
            }],
          }, timeoutMs);
          return {} as T;
        }
        const button = mouseButtonCode(typeof params.button === "string" ? params.button : undefined);
        const pointerActions: Record<string, unknown>[] = [];
        if (type === "mouseMoved") {
          pointerActions.push({ type: "pointerMove", x, y, origin: "viewport" });
        } else if (type === "mousePressed") {
          pointerActions.push({ type: "pointerDown", button });
        } else if (type === "mouseReleased") {
          pointerActions.push({ type: "pointerUp", button });
        }
        if (pointerActions.length > 0) {
          await this.raw.send("input.performActions", {
            context,
            actions: [{
              type: "pointer",
              id: "mouse",
              parameters: { pointerType: "mouse" },
              actions: pointerActions,
            }],
          }, timeoutMs);
        }
        return {} as T;
      }

      case "Input.dispatchTouchEvent": {
        const context = sessionId ?? "";
        const type = String(params.type ?? "");
        const points = Array.isArray(params.touchPoints) ? params.touchPoints as Array<{ x: number; y: number }> : [];
        const pt = points[0];
        const pointerActions: Record<string, unknown>[] = [];
        if (type === "touchStart" && pt) {
          pointerActions.push(
            { type: "pointerMove", x: Math.round(pt.x), y: Math.round(pt.y), origin: "viewport" },
            { type: "pointerDown", button: 0 },
          );
        } else if (type === "touchMove" && pt) {
          pointerActions.push({ type: "pointerMove", x: Math.round(pt.x), y: Math.round(pt.y), origin: "viewport" });
        } else if (type === "touchEnd") {
          pointerActions.push({ type: "pointerUp", button: 0 });
        }
        if (pointerActions.length > 0) {
          await this.raw.send("input.performActions", {
            context,
            actions: [{
              type: "pointer",
              id: "touch",
              parameters: { pointerType: "touch" },
              actions: pointerActions,
            }],
          }, timeoutMs);
        }
        return {} as T;
      }

      case "Input.dispatchKeyEvent": {
        const context = sessionId ?? "";
        const type = String(params.type ?? "");
        const keyStr = typeof params.text === "string" && params.text.length > 0 && params.key !== "Enter"
          ? params.text
          : String(params.key ?? "");
        const value = bidiKeyValue(keyStr);
        const modMask = typeof params.modifiers === "number" ? params.modifiers : 0;
        const modKeys = modifierKeysFromMask(modMask);
        const keyActions: Record<string, unknown>[] = [];
        if (type === "keyDown") {
          for (const mk of modKeys) keyActions.push({ type: "keyDown", value: mk });
          keyActions.push({ type: "keyDown", value });
        } else if (type === "keyUp") {
          keyActions.push({ type: "keyUp", value });
          for (const mk of [...modKeys].reverse()) keyActions.push({ type: "keyUp", value: mk });
        }
        if (keyActions.length > 0) {
          await this.raw.send("input.performActions", {
            context,
            actions: [{ type: "key", id: "keyboard", actions: keyActions }],
          }, timeoutMs);
        }
        return {} as T;
      }

      case "Page.captureScreenshot": {
        const context = sessionId ?? "";
        const format = params.format === "webp" ? "webp" : "png";
        const origin = params.captureBeyondViewport ? "document" : "viewport";
        const formatObj: Record<string, unknown> = { type: format === "webp" ? "image/webp" : "image/png" };
        if (format === "webp" && typeof params.quality === "number") {
          formatObj.quality = Math.max(0, Math.min(1, params.quality / 100));
        }
        const res = await this.raw.send<{ data: string }>(
          "browsingContext.captureScreenshot",
          { context, origin, format: formatObj },
          timeoutMs,
        );
        return { data: res.data } as T;
      }

      case "Browser.close": {
        this.browserClosed = true;
        await this.raw.send("browser.close", {}, timeoutMs);
        return {} as T;
      }

      default:
        throw new BidiError(method, "unsupported operation", `Unsupported protocol method for WebDriver BiDi: ${method}`);
    }
  }

  close(): void {
    if (!this.browserClosed && this.sessionId && !this.raw.isClosed) {
      this.raw.sendBestEffort("session.end", {});
    }
    this.raw.close();
  }
}
