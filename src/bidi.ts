import net from "node:net";
import { LOOPBACK, assertLoopbackWsUrl } from "./config.js";
import { http_status_phrase } from "./network_mock.js";
import type { PipeHolderControlReply } from "./pipe-holder.js";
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
  private ws?: WebSocket;
  private sock?: net.Socket;
  private read_buf: Buffer = Buffer.alloc(0);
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
    c.ws!.addEventListener("message", (ev) => c.onMessage(typeof ev.data === "string" ? ev.data : String(ev.data)));
    c.ws!.addEventListener("close", () => c.onClose());
    return c;
  }

  /**
   * AG-INC-024 (Option A): connect to a detached Firefox BiDi holder over its private 0600 Unix
   * domain socket, authenticate with the 32-byte random token, and speak NUL-delimited BiDi JSON-RPC.
   */
  static async connectHolderSocket(
    socket_path: string,
    token: string,
    timeout_ms = 5_000,
  ): Promise<{ client: BidiClient; sessionId?: string; browser?: string }> {
    return new Promise((resolve, reject) => {
      let settled = false;
      let buf: Buffer = Buffer.alloc(0);
      const sock = net.createConnection(socket_path);

      const fail = (err: Error) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        try { sock.destroy(); } catch { /* ignore */ }
        reject(err);
      };

      const timer = setTimeout(() => {
        fail(new Error(`BiDi holder socket connect timed out: ${socket_path}`));
      }, timeout_ms);

      const on_data = (chunk: Buffer) => {
        if (settled) return;
        buf = buf.length === 0 ? chunk : Buffer.concat([buf, chunk]);
        const nul = buf.indexOf(0);
        if (nul < 0) {
          if (buf.length > 64 * 1024) fail(new Error("BiDi holder handshake frame too large"));
          return;
        }
        const raw = buf.subarray(0, nul).toString("utf8");
        const leftover = buf.subarray(nul + 1);
        let reply: PipeHolderControlReply;
        try {
          reply = JSON.parse(raw) as PipeHolderControlReply;
        } catch {
          fail(new Error("BiDi holder returned invalid handshake frame"));
          return;
        }
        if (reply.bcmHolder === "busy") {
          fail(new Error("BiDi holder is busy: another companion client is already attached"));
          return;
        }
        if (reply.bcmHolder !== "ok") {
          fail(new Error(reply.error || "BiDi holder rejected connection"));
          return;
        }
        settled = true;
        clearTimeout(timer);
        sock.off("data", on_data);
        sock.off("error", on_error);
        sock.off("close", on_close);
        const c = new BidiClient();
        c.attachSocket(sock, leftover.length > 0 ? leftover : undefined);
        resolve({ client: c, sessionId: reply.bidiSessionId, browser: reply.browser });
      };

      const on_error = (err: Error) => fail(new Error(`BiDi holder socket error: ${err.message}`));
      const on_close = () => fail(new Error("BiDi holder closed connection during authentication"));

      sock.once("connect", () => { sock.write(token + "\0", "utf8"); });
      sock.on("data", on_data);
      sock.once("error", on_error);
      sock.once("close", on_close);
    });
  }

  private attachSocket(sock: net.Socket, initial_buf?: Buffer): void {
    this.sock = sock;
    sock.on("data", (chunk: Buffer) => {
      this.read_buf = this.read_buf.length === 0 ? chunk : Buffer.concat([this.read_buf, chunk]);
      for (;;) {
        const nul = this.read_buf.indexOf(0);
        if (nul < 0) break;
        const frame = this.read_buf.subarray(0, nul).toString("utf8");
        this.read_buf = this.read_buf.subarray(nul + 1);
        if (frame) this.onMessage(frame);
      }
    });
    sock.on("close", () => this.onClose());
    sock.on("error", () => this.onClose());
    if (initial_buf && initial_buf.length > 0) {
      queueMicrotask(() => {
        if (!this.closed) sock.emit("data", initial_buf);
      });
    }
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
      if (this.sock) {
        this.sock.write(JSON.stringify(payload) + "\0", "utf8");
      } else {
        this.ws!.send(JSON.stringify(payload));
      }
    });
  }

  /** Best-effort fire-and-forget send used during teardown (e.g. session.end). */
  sendBestEffort(method: string, params: Record<string, unknown> = {}): void {
    if (this.closed) return;
    try {
      const raw = JSON.stringify({ id: this.nextId++, method, params });
      if (this.sock) this.sock.write(raw + "\0", "utf8");
      else this.ws?.send(raw);
    } catch { /* ignore */ }
  }

  close(): void {
    try { this.ws?.close(); } catch {}
    try { this.sock?.destroy(); } catch {}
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
  Insert: "\uE016",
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
  F1: "\uE031",
  F2: "\uE032",
  F3: "\uE033",
  F4: "\uE034",
  F5: "\uE035",
  F6: "\uE036",
  F7: "\uE037",
  F8: "\uE038",
  F9: "\uE039",
  F10: "\uE03A",
  F11: "\uE03B",
  F12: "\uE03C",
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
  "browsingContext.navigationFailed",
  "browsingContext.fragmentNavigated",
  "log.entryAdded",
  "network.beforeRequestSent",
  "network.responseCompleted",
  "network.fetchError",
  "browsingContext.userPromptOpened",
  "browsingContext.userPromptClosed",
  "browsingContext.downloadWillBegin",
  "browsingContext.downloadEnd",
];

/** Firefox has no CDP DOM events; notify the companion that a background privacy snapshot is needed. */
const FIREFOX_CHANGE_NOTIFICATION_SCRIPT = `(() => {
  const notify = __bcm_changed;
  const apply = Reflect.apply;
  const OriginalObserver = MutationObserver;
  const attach = Element.prototype.attachShadow;
  const later = window.setTimeout.bind(window);
  let pending = false;
  const changed = () => {
    if (pending) return;
    pending = true;
    later(() => {
      pending = false;
      try { apply(notify, null, ["changed"]); } catch {}
    }, 50);
  };
  const opts = { subtree: true, childList: true, attributes: true, attributeFilter: ["type", "autocomplete", "style", "class", "disabled"] };
  const observer = new OriginalObserver(changed);
  observer.observe(document, opts);
  if (typeof attach === "function") {
    Element.prototype.attachShadow = function (...args) {
      const root = apply(attach, this, args);
      try { observer.observe(root, opts); changed(); } catch {}
      return root;
    };
  }
  for (const name of ["DOMContentLoaded", "load", "click", "keyup", "change", "input"]) {
    window.addEventListener(name, changed, true);
  }
})()`;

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
  private readonly holderBacked: boolean;
  private fetch_intercepts = new Map<string, string>();
  /** Child browsing context -> its parent context, so frame events route to the owning tab. */
  private child_parent = new Map<string, string>();

  private constructor(
    readonly raw: BidiClient,
    sessionId: string | undefined,
    browser: string,
    holderBacked = false,
  ) {
    this.sessionId = sessionId;
    this.browser = browser;
    this.holderBacked = holderBacked;
    raw.onEvent((method, params) => this.handleBidiEvent(method, params));
  }

  /** Connect to an existing detached Firefox BiDi holder over its 0600 Unix socket + 32-byte token. */
  static async connectHolder(
    socket_path: string,
    token: string,
    opts: { timeoutMs?: number } = {},
  ): Promise<BidiProtocolAdapter> {
    const { client, sessionId, browser } = await BidiClient.connectHolderSocket(
      socket_path,
      token,
      opts.timeoutMs ?? 5_000,
    );
    return new BidiProtocolAdapter(client, sessionId, browser || "Firefox", true);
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
      }>(
        "session.new",
        // AG-CR-025: leave alert/confirm/prompt open ("ignore") so the companion can report
        // them and the caller decides via handle_dialog, instead of Firefox auto-dismissing them.
        {
          capabilities: {
            alwaysMatch: {
              unhandledPromptBehavior: { alert: "ignore", confirm: "ignore", prompt: "ignore", default: "ignore" },
            },
          },
        },
        timeoutMs,
      );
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

  /** Top-level browsing context that owns this context (itself when it is a tab). */
  private root_context(context: string): string {
    let cur = context;
    const seen = new Set<string>();
    while (this.child_parent.has(cur) && !seen.has(cur)) {
      seen.add(cur);
      cur = this.child_parent.get(cur)!;
    }
    return cur;
  }

  private handleBidiEvent(method: string, params: any): void {
    // AG-CR-024: BiDi log entries carry their browsing context in source.context.
    const context = typeof params?.context === "string" ? params.context
      : typeof params?.source?.context === "string" ? params.source.context : undefined;
    if (!context) return;

    if (method === "browsingContext.contextCreated") {
      const parent = typeof params?.parent === "string" && params.parent ? params.parent : undefined;
      if (parent && parent !== context) this.child_parent.set(context, parent);
      else this.child_parent.delete(context);
      return;
    }

    // Child-frame events are delivered on the owning top-level tab session, with the child
    // context as frameId and parentId set, so the companion can pause mocking for that tab.
    const owner = this.root_context(context);
    if (method === "script.message") {
      if (params?.channel === "bcm_page_changed") this.emit("BCM.pageChanged", {}, owner);
      return;
    }
    const is_child = owner !== context;
    const parent_id = is_child ? (this.child_parent.get(context) ?? owner) : undefined;

    if (method === "browsingContext.navigationStarted" || method === "browsingContext.fragmentNavigated") {
      const url = typeof params?.url === "string" ? params.url : "";
      if (method === "browsingContext.navigationStarted") {
        this.emit("Page.frameStartedNavigating", { frameId: context, url, ...(parent_id ? { parentId: parent_id } : {}) }, owner);
      }
      if (!is_child) {
        this.emit("Target.targetInfoChanged", {
          targetInfo: { targetId: context, type: "page", url, title: "" },
        });
      }
      // AG-CR-191 delta #2: fragmentNavigated stays on the same document and must not clear the private-interval cutoff.
      const same_document = method === "browsingContext.fragmentNavigated";
      this.emit("Page.frameNavigated", { frame: { id: context, url, ...(parent_id ? { parentId: parent_id } : {}), ...(same_document ? { sameDocument: true } : {}) }, ...(same_document ? { sameDocument: true } : {}) }, owner);
    } else if (method === "browsingContext.domContentLoaded") {
      this.emit("Page.domContentEventFired", { frameId: context, ...(parent_id ? { parentId: parent_id } : {}) }, owner);
    } else if (method === "browsingContext.load") {
      this.emit("Page.loadEventFired", { frameId: context, ...(parent_id ? { parentId: parent_id } : {}) }, owner);
    } else if (method === "browsingContext.navigationFailed") {
      this.emit("Page.navigationFailed", { frameId: context, url: params?.url, ...(parent_id ? { parentId: parent_id } : {}) }, owner);
    } else if (method === "browsingContext.contextDestroyed") {
      const intercept = context ? this.fetch_intercepts.get(context) : undefined;
      if (context && intercept) {
        this.fetch_intercepts.delete(context);
        this.raw.sendBestEffort("network.removeIntercept", { intercept });
      }
      if (is_child) {
        this.child_parent.delete(context);
        this.emit("Page.frameDetached", { frameId: context, parentId: parent_id }, owner);
        return;
      }
      this.child_parent.delete(context);
      this.emit("Target.targetDestroyed", { targetId: context });
    } else if (method === "log.entryAdded") {
      // Map BiDi log entries onto the CDP console / exception events used by the companion.
      const level = String(params?.level ?? "info");
      const text = typeof params?.text === "string" ? params.text : "";
      if (params?.type === "javascript" && level === "error") {
        this.emit("Runtime.exceptionThrown", { exceptionDetails: { text }, timestamp: params?.timestamp }, context);
      } else {
        this.emit("Runtime.consoleAPICalled", { type: params?.method ?? (params?.type === "javascript" ? "error" : level), args: [{ value: text }], timestamp: params?.timestamp }, context);
      }
    } else if (method === "network.beforeRequestSent") {
      const req_id = String(params?.request?.request ?? "");
      this.emit("Network.requestWillBeSent", {
        requestId: req_id,
        type: undefined,
        timestamp: params?.timestamp,
        request: { url: params?.request?.url, method: params?.request?.method },
      }, owner);
      if (params?.isBlocked) {
        const req_headers: Record<string, string> = {};
        if (Array.isArray(params?.request?.headers)) {
          for (const hdr of params.request.headers) {
            if (hdr && typeof hdr.name === "string" && typeof hdr.value?.value === "string") {
              req_headers[hdr.name.toLowerCase()] = hdr.value.value;
            }
          }
        }
        const destination = typeof params?.request?.destination === "string" ? params.request.destination.toLowerCase() : "";
        const sec_fetch_dest = (req_headers["sec-fetch-dest"] ?? "").toLowerCase();
        const is_doc =
          Boolean(params?.navigation) ||
          destination === "document" ||
          destination === "iframe" ||
          destination === "object" ||
          destination === "embed" ||
          sec_fetch_dest === "document" ||
          sec_fetch_dest === "iframe" ||
          sec_fetch_dest === "object" ||
          sec_fetch_dest === "embed";
        if ((destination === "object" || destination === "embed") && !sec_fetch_dest) {
          req_headers["sec-fetch-dest"] = destination;
        }
        this.emit("Fetch.requestPaused", {
          requestId: req_id,
          resourceType: is_doc ? "Document" : undefined,
          frameId: context,
          navigation: params?.navigation ?? null,
          request: {
            url: params?.request?.url,
            method: params?.request?.method,
            headers: req_headers,
          },
        }, owner);
      }
    } else if (method === "network.responseCompleted") {
      this.emit("Network.responseReceived", {
        requestId: String(params?.request?.request ?? ""),
        type: undefined,
        response: { url: params?.response?.url ?? params?.request?.url, status: params?.response?.status },
      }, owner);
      this.emit("Network.loadingFinished", { requestId: String(params?.request?.request ?? "") }, owner);
    } else if (method === "network.fetchError") {
      this.emit("Network.loadingFailed", { requestId: String(params?.request?.request ?? ""), errorText: params?.errorText ?? "failed" }, owner);
    } else if (method === "browsingContext.userPromptOpened") {
      this.emit("Page.javascriptDialogOpening", { type: params?.type, message: params?.message ?? "", defaultPrompt: params?.defaultValue }, owner);
    } else if (method === "browsingContext.downloadWillBegin") {
      this.emit("Browser.downloadWillBegin", { frameId: owner, guid: String(params?.download ?? ""), url: params?.url, suggestedFilename: params?.suggestedFilename });
    } else if (method === "browsingContext.downloadEnd") {
      this.emit("Browser.downloadProgress", {
        guid: String(params?.download ?? ""),
        state: params?.status === "complete" ? "completed" : "canceled",
        ...(typeof params?.filepath === "string" ? { filePath: params.filepath } : {}),
      });
    } else if (method === "browsingContext.userPromptClosed") {
      this.emit("Page.javascriptDialogClosed", { accepted: params?.accepted }, owner);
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
        const bounds = (params.bounds ?? {}) as { windowState?: string; left?: number; top?: number; width?: number; height?: number };
        const state = bounds.windowState;
        if (!clientWindow) return {} as T;
        if (state && ["minimized", "maximized", "fullscreen"].includes(state)) {
          await this.raw.send("browser.setClientWindowState", { clientWindow, state }, timeoutMs);
          return {} as T;
        }
        // AG-REQ-005: size and position apply only to a normal window; browser.setClientWindowState takes
        // state "normal" together with x, y, width and height.
        const sized: Record<string, unknown> = { clientWindow, state: "normal" };
        for (const [from, to] of [["left", "x"], ["top", "y"], ["width", "width"], ["height", "height"]] as const) {
          const v = bounds[from];
          if (typeof v === "number" && Number.isFinite(v)) sized[to] = Math.round(v);
        }
        if (state === "normal" || Object.keys(sized).length > 2) {
          await this.raw.send("browser.setClientWindowState", sized, timeoutMs);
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
            // AG-CR-191 / AG-INC-048: an optional sandbox runs the script in a realm the page cannot tamper with.
            target: typeof params.sandbox === "string" && params.sandbox ? { context, sandbox: params.sandbox } : { context },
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
        // AG-CR-075 (2): region clip (CSS pixels). BiDi has no clip scale; the caller scales the PNG locally.
        const clip = params.clip as { x?: number; y?: number; width?: number; height?: number } | undefined;
        const clip_box = clip ? { clip: { type: "box", x: Number(clip.x ?? 0), y: Number(clip.y ?? 0), width: Number(clip.width), height: Number(clip.height) } } : {};
        const res = await this.raw.send<{ data: string }>(
          "browsingContext.captureScreenshot",
          { context, origin, format: formatObj, ...clip_box },
          timeoutMs,
        );
        return { data: res.data } as T;
      }

      case "Browser.close": {
        this.browserClosed = true;
        await this.raw.send("browser.close", {}, timeoutMs);
        return {} as T;
      }

      case "Runtime.enable":
      case "Network.enable":
      case "DOM.enable": {
        return {} as T;
      }

      case "Page.getFrameTree": {
        const context = sessionId ?? "";
        const res = await this.raw.send<{ contexts?: any[] }>("browsingContext.getTree", { root: context }, timeoutMs);
        const conv = (c: any): any => ({
          frame: { id: String(c.context), url: String(c.url ?? ""), parentId: c.parent ? String(c.parent) : undefined },
          childFrames: (c.children ?? []).map(conv),
        });
        const root = (res.contexts ?? [])[0] ?? { context, url: "", children: [] };
        return { frameTree: conv(root) } as T;
      }

      case "BCM.evaluateInFrame": {
        // Evaluate in a (child) browsing context. Returns by value.
        const res = await this.raw.send<any>("script.evaluate", {
          expression: String(params.expression ?? ""),
          target: typeof params.sandbox === "string" && params.sandbox
            ? { context: String(params.frameId ?? ""), sandbox: params.sandbox }
            : { context: String(params.frameId ?? "") },
          awaitPromise: true,
          resultOwnership: "none",
        }, timeoutMs);
        if (res.type === "exception") {
          const text = res.exceptionDetails?.text ?? "Page script error";
          return { result: {}, exceptionDetails: { text, exception: { description: text } } } as T;
        }
        return { result: { value: deserializeRemoteValue(res.result) } } as T;
      }

      case "BCM.inspectElementShadow": {
        const context = String(params.frameId ?? sessionId ?? "");
        const expression = String(params.expression ?? "null");
        const res = await this.raw.send<any>("script.evaluate", {
          expression,
          target: { context },
          awaitPromise: false,
          resultOwnership: "none",
          serializationOptions: { maxDomDepth: 2, includeShadowTree: "all" },
        }, timeoutMs);
        if (res?.exceptionDetails || res?.type === "exception" || !res?.result || res.result.type !== "node") {
          return { found: false, has_shadow: true, shadow_mode: "closed", unverified: true } as T;
        }
        const node_val = res.result.value;
        const shadow_root = node_val && typeof node_val === "object" ? node_val.shadowRoot ?? null : null;
        return {
          found: true,
          has_shadow: Boolean(shadow_root && shadow_root.type === "node"),
          shadow_mode: shadow_root?.value?.mode ?? null,
        } as T;
      }

      case "BCM.closedShadowPrivate": {
        // AG-INC-048: browser-side serialization of the document including closed shadow roots.
        const context = String(params.frameId ?? sessionId ?? "");
        const res = await this.raw.send<any>("script.evaluate", {
          expression: "document",
          target: { context },
          awaitPromise: false,
          resultOwnership: "none",
          serializationOptions: { maxDomDepth: 64, includeShadowTree: "all" },
        }, timeoutMs);
        return { tree: res?.result ?? null } as T;
      }

      case "Page.createIsolatedWorld": {
        // Firefox: child browsing contexts are addressed directly by script.evaluate.
        return { executionContextId: String(params.frameId ?? "") } as T;
      }

      case "Page.handleJavaScriptDialog": {
        const context = sessionId ?? "";
        const p: Record<string, unknown> = { context, accept: Boolean(params.accept) };
        if (typeof params.promptText === "string") p.userText = params.promptText;
        await this.raw.send("browsingContext.handleUserPrompt", p, timeoutMs);
        return {} as T;
      }

      case "BCM.setFileInputFiles": {
        const context = String(params.frameId ?? sessionId ?? "");
        const located = await this.raw.send<any>("script.evaluate", {
          expression: String(params.findExpression ?? ""),
          target: { context },
          awaitPromise: true,
          resultOwnership: "root",
        }, timeoutMs);
        if (located.type === "exception" || !located.result?.sharedId) throw new BidiError(method, "no such element", "File input not found");
        await this.raw.send("input.setFiles", {
          context,
          element: { sharedId: located.result.sharedId, handle: located.result.handle },
          files: params.files ?? [],
        }, timeoutMs);
        return {} as T;
      }

      case "Browser.setDownloadBehavior": {
        return {} as T;
      }

      case "Browser.grantPermissions": {
        // AG-INC-050: Map CDP Browser.grantPermissions (used by set_emulation geolocation) onto BiDi permissions.setPermission.
        const origin = typeof params.origin === "string" ? params.origin : "";
        const perms = Array.isArray(params.permissions) ? params.permissions : [];
        if (!origin || perms.length === 0) return {} as T;
        for (const p of perms) {
          const name = typeof p === "string" ? p : "";
          if (!name) continue;
          try {
            await this.raw.send("permissions.setPermission", {
              descriptor: { name },
              state: "granted",
              origin,
            }, timeoutMs);
          } catch (err) {
            if (err instanceof BidiError && (err.errorCode === "unknown command" || err.errorCode === "unsupported operation")) {
              return { unsupported: true, reason: "Permission overrides are not supported by this Firefox version." } as T;
            }
            throw err;
          }
        }
        return {} as T;
      }

      case "Browser.setPermission": {
        // AG-INC-050: Map CDP Browser.setPermission (e.g. geolocation) onto WebDriver BiDi permissions.setPermission.
        const perm_obj = params.permission && typeof params.permission === "object"
          ? (params.permission as { name?: unknown })
          : undefined;
        const name = typeof perm_obj?.name === "string" ? perm_obj.name : "";
        const origin = typeof params.origin === "string" ? params.origin : "";
        const raw_setting = typeof params.setting === "string" ? params.setting : "prompt";
        const state = raw_setting === "granted" ? "granted" : raw_setting === "denied" ? "denied" : "prompt";
        if (!name || !origin) return {} as T;
        try {
          await this.raw.send("permissions.setPermission", {
            descriptor: { name },
            state,
            origin,
          }, timeoutMs);
          return {} as T;
        } catch (err) {
          if (err instanceof BidiError && (err.errorCode === "unknown command" || err.errorCode === "unsupported operation")) {
            return { unsupported: true, reason: "Permission overrides are not supported by this Firefox version." } as T;
          }
          throw err;
        }
      }

      case "Emulation.setDeviceMetricsOverride": {
        const context = sessionId ?? "";
        const width = Math.round(Number(params.width));
        const height = Math.round(Number(params.height));
        const dpr = typeof params.deviceScaleFactor === "number" ? params.deviceScaleFactor : null;
        // AG-INC-050: On headed Linux/Wayland Firefox, browsingContext.setViewport can stall for 30s when
        // the window manager refuses to shrink below its minimum toolbar width (e.g. iphone-se 375px + DPR).
        const primary_timeout = Math.min(timeoutMs, 8_000);
        try {
          await this.raw.send("browsingContext.setViewport", {
            context,
            viewport: { width, height },
            devicePixelRatio: dpr,
          }, primary_timeout);
          return {} as T;
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          if (!/timed out/i.test(msg)) throw err;
          // Fallback: apply devicePixelRatio first, then retry viewport (clamping narrow widths if needed).
          const fallback_timeout = Math.min(timeoutMs, 5_000);
          if (dpr !== null) {
            await this.raw.send("browsingContext.setViewport", { context, devicePixelRatio: dpr }, fallback_timeout).catch(() => undefined);
          }
          try {
            await this.raw.send("browsingContext.setViewport", {
              context,
              viewport: { width: Math.max(width, 500), height },
            }, fallback_timeout);
          } catch {
            // Keep DPR/current size rather than failing with a 30s timeout on headed Wayland/GTK.
          }
          return {
            applied_with_fallback: true,
            note: "Firefox window manager constrained narrow viewport resize; applied best-effort viewport/DPR without stalling.",
          } as T;
        }
      }

      case "Emulation.clearDeviceMetricsOverride": {
        const context = sessionId ?? "";
        await this.raw.send("browsingContext.setViewport", { context, viewport: null, devicePixelRatio: null }, timeoutMs);
        return {} as T;
      }

      case "Emulation.setTouchEmulationEnabled":
      case "Emulation.setEmitTouchEventsForMouse": {
        return { unsupported: true } as T;
      }

      case "Emulation.setGeolocationOverride": {
        const context = sessionId ?? "";
        const coordinates = {
          latitude: Number(params.latitude),
          longitude: Number(params.longitude),
          ...(typeof params.accuracy === "number" ? { accuracy: params.accuracy } : {}),
        };
        try {
          await this.raw.send("emulation.setGeolocationOverride", { contexts: [context], coordinates }, timeoutMs);
          return {} as T;
        } catch (err) {
          if (err instanceof BidiError && (err.errorCode === "unknown command" || err.errorCode === "unsupported operation")) {
            return { unsupported: true, reason: "Geolocation emulation is not supported by this Firefox version." } as T;
          }
          throw err;
        }
      }

      case "Emulation.clearGeolocationOverride": {
        const context = sessionId ?? "";
        try {
          await this.raw.send("emulation.setGeolocationOverride", { contexts: [context], coordinates: null }, timeoutMs);
          return {} as T;
        } catch (err) {
          if (err instanceof BidiError && (err.errorCode === "unknown command" || err.errorCode === "unsupported operation")) {
            return { unsupported: true, reason: "Geolocation emulation is not supported by this Firefox version." } as T;
          }
          throw err;
        }
      }

      case "Emulation.setTimezoneOverride": {
        const context = sessionId ?? "";
        const timezone = typeof params.timezoneId === "string" && params.timezoneId.length > 0 ? params.timezoneId : null;
        try {
          await this.raw.send("emulation.setTimezoneOverride", { contexts: [context], timezone }, timeoutMs);
          return {} as T;
        } catch (err) {
          if (err instanceof BidiError && (err.errorCode === "unknown command" || err.errorCode === "unsupported operation")) {
            return { unsupported: true, reason: "Time zone emulation is not supported by this Firefox version." } as T;
          }
          throw err;
        }
      }

      case "Emulation.setLocaleOverride": {
        const context = sessionId ?? "";
        const locale = typeof params.locale === "string" && params.locale.length > 0 ? params.locale : null;
        try {
          await this.raw.send("emulation.setLocaleOverride", { contexts: [context], locale }, timeoutMs);
          return {} as T;
        } catch (err) {
          if (err instanceof BidiError && (err.errorCode === "unknown command" || err.errorCode === "unsupported operation")) {
            return { unsupported: true, reason: "Language/locale emulation is not supported by this Firefox version." } as T;
          }
          throw err;
        }
      }

      case "Emulation.setEmulatedMedia": {
        return {
          unsupported: true,
          reason: "Emulated media features (color_scheme and reduced_motion) are not supported by Firefox WebDriver BiDi.",
        } as T;
      }

      case "Network.emulateNetworkConditions": {
        const context = sessionId ?? "";
        const networkConditions = params.offline ? { type: "offline" } : null;
        try {
          await this.raw.send("emulation.setNetworkConditions", { contexts: [context], networkConditions }, timeoutMs);
          return {} as T;
        } catch (err) {
          if (err instanceof BidiError && (err.errorCode === "unknown command" || err.errorCode === "unsupported operation")) {
            return { unsupported: true, reason: "Offline network emulation is not supported by this Firefox version." } as T;
          }
          throw err;
        }
      }

      case "Fetch.enable": {
        const context = sessionId ?? "";
        if (!context) return {} as T;
        if (!this.fetch_intercepts.has(context)) {
          const res = await this.raw.send<{ intercept?: string }>(
            "network.addIntercept",
            { phases: ["beforeRequestSent"], contexts: [context] },
            timeoutMs,
          );
          if (res?.intercept) this.fetch_intercepts.set(context, res.intercept);
        }
        return {} as T;
      }

      case "Fetch.disable": {
        const context = sessionId ?? "";
        const intercept = this.fetch_intercepts.get(context);
        if (intercept) {
          this.fetch_intercepts.delete(context);
          try {
            await this.raw.send("network.removeIntercept", { intercept }, timeoutMs);
          } catch { /* intercept or context already gone */ }
        }
        return {} as T;
      }

      case "Fetch.fulfillRequest": {
        const request = String(params.requestId ?? "");
        const status_code = typeof params.responseCode === "number" ? params.responseCode : 200;
        const reason_phrase =
          typeof params.responsePhrase === "string" && params.responsePhrase
            ? params.responsePhrase
            : http_status_phrase(status_code);
        const raw_headers = Array.isArray(params.responseHeaders)
          ? (params.responseHeaders as Array<{ name: string; value: string }>)
          : [];
        const bidi_headers = raw_headers.map((h) => ({
          name: String(h.name),
          value: { type: "string", value: String(h.value) },
        }));
        const payload: Record<string, unknown> = {
          request,
          statusCode: status_code,
          reasonPhrase: reason_phrase,
          headers: bidi_headers,
        };
        if (typeof params.body === "string" && params.body.length > 0) {
          payload.body = { type: "base64", value: params.body };
        }
        await this.raw.send("network.provideResponse", payload, timeoutMs);
        return {} as T;
      }

      case "Fetch.failRequest": {
        await this.raw.send("network.failRequest", { request: String(params.requestId ?? "") }, timeoutMs);
        return {} as T;
      }

      case "Fetch.continueRequest": {
        await this.raw.send("network.continueRequest", { request: String(params.requestId ?? "") }, timeoutMs);
        return {} as T;
      }

      case "BCM.firefoxChangeNotifications": {
        await this.raw.send("session.subscribe", { events: ["script.message"] }, timeoutMs);
        await this.raw.send("script.addPreloadScript", {
          functionDeclaration: "(__bcm_changed) => { " + FIREFOX_CHANGE_NOTIFICATION_SCRIPT + "; }",
          arguments: [{ type: "channel", value: { channel: "bcm_page_changed" } }],
        }, timeoutMs);
        return {} as T;
      }

      case "Page.addScriptToEvaluateOnNewDocument": {
        await this.raw.send("script.addPreloadScript", {
          functionDeclaration: "() => { " + String(params.source ?? "") + "; }",
          ...(typeof params.worldName === "string" && params.worldName ? { sandbox: params.worldName } : {}),
        }, timeoutMs);
        return {} as T;
      }

      case "BCM.closedShadowPrivate": {
        const context = String(params.frameId ?? sessionId ?? "");
        const res = await this.raw.send<any>("script.evaluate", {
          expression: "document",
          target: { context },
          awaitPromise: false,
          resultOwnership: "none",
          serializationOptions: { maxDomDepth: 64, includeShadowTree: "all" },
        }, timeoutMs);
        return { tree: res?.result ?? null } as T;
      }

      default:
        throw new BidiError(method, "unsupported operation", `Unsupported protocol method for WebDriver BiDi: ${method}`);
    }
  }

  close(): void {
    // When backed by the detached BiDi holder, disconnecting a companion client must NOT
    // send session.end so the holder keeps Firefox's single BiDi session alive across restarts.
    if (!this.holderBacked && !this.browserClosed && this.sessionId && !this.raw.isClosed) {
      this.raw.sendBestEffort("session.end", {});
    }
    this.raw.close();
  }
}
