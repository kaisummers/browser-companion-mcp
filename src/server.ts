import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import { CompanionConfig } from "./config.js";
import { Companion } from "./companion.js";
import { agentCallStore, headerValue, resolveAgentBrand } from "./agent-brand.js";

export const VERSION = "0.3.0";

type ToolResult = { content: ({ type: "text"; text: string } | { type: "image"; data: string; mimeType: string })[]; isError?: boolean };

const json = (v: unknown): ToolResult => ({ content: [{ type: "text", text: JSON.stringify(v, null, 2) }] });

async function run(
  companion: Companion,
  fn: () => Promise<ToolResult>,
  context?: { browser?: string; targetId?: string },
): Promise<ToolResult> {
  try {
    return await fn();
  } catch (e) {
    const structured = companion.formatToolError(e, context);
    if (structured) {
      return { isError: true, content: [{ type: "text", text: JSON.stringify(structured, null, 2) }] };
    }
    return { isError: true, content: [{ type: "text", text: (e as Error).message ?? String(e) }] };
  }
}

const targetId = z.string().min(1).optional().describe("Owned tab targetId from open_tab / list_owned_tabs. May be omitted only if exactly one owned tab is open.");

export interface ServerOptions {
  /** Supplies the relay-forwarded X-Agent-Name for the request currently being dispatched (relay mode). */
  getRelayAgentName?: (requestId: string | number | undefined) => string | undefined;
}

export function createServer(config: CompanionConfig, existingCompanion?: Companion, serverOptions: ServerOptions = {}): { server: McpServer; companion: Companion } {
  const companion = existingCompanion ?? new Companion(config);
  const server = new McpServer({ name: "browser-companion-mcp", version: VERSION });

  // Calling-agent brand for the cursor label: capture MCP initialize clientInfo.name for this session.
  let clientInfoName: string | undefined;
  let sessionParamName: string | undefined;
  server.server.oninitialized = () => {
    clientInfoName = server.server.getClientVersion()?.name ?? clientInfoName;
  };

  // Wrap every tool handler so cursor rendering sees this request's agent identity (AsyncLocalStorage).
  const registerTool = server.registerTool.bind(server);
  (server as unknown as { registerTool: (name: string, def: unknown, cb: (...a: unknown[]) => unknown) => unknown }).registerTool = (name: string, def: unknown, cb: (...a: unknown[]) => unknown) =>
    registerTool(name as never, def as never, (async (args: Record<string, unknown> | undefined, extra: { requestId?: string | number; requestInfo?: { headers?: Record<string, unknown> } } | undefined) => {
      const param = typeof args?.agentName === "string" ? args.agentName : undefined;
      const headerName = headerValue(extra?.requestInfo?.headers, "x-agent-name") ?? serverOptions.getRelayAgentName?.(extra?.requestId);
      const ctx = {
        paramName: param,
        headerName,
        clientInfoName: clientInfoName ?? server.server.getClientVersion()?.name,
        sessionParamName,
      };
      if ((name === "launch_browser" || name === "open_tab") && param !== undefined && resolveAgentBrand(param)) {
        if (name === "launch_browser") sessionParamName = param;
      }
      const result = await agentCallStore.run(ctx, () => cb(args, extra));
      if (name === "open_tab" && param !== undefined && result && typeof result === "object" && !(result as { isError?: boolean }).isError) {
        const text = (result as { content?: { type: string; text?: string }[] }).content?.find((c) => c.type === "text")?.text;
        try {
          const id = text ? (JSON.parse(text) as { targetId?: unknown }).targetId : undefined;
          if (typeof id === "string") companion.setTabAgentName(id, param);
        } catch { /* non-JSON result: ignore */ }
      }
      return result;
    }) as never);

  // ---------- lifecycle ----------
  server.registerTool("browser_status", {
    title: "Companion browser status",
    description: "Report whether the dedicated companion browser is running, its loopback CDP port, binary, isolated profile directory and owned-tab counts.",
    inputSchema: {},
    annotations: { readOnlyHint: true },
  }, async () => run(companion, async () => json(await companion.status())));

  server.registerTool("list_browsers", {
    title: "List available browsers",
    description: "Report installed supported browsers (brave, chrome, chromium, edge, firefox, plus custom --browser if configured), their protocol (cdp or bidi), which ones are allowed by --allowed-browsers, which ones are currently running, their loopback debug port, and owned tab counts.",
    inputSchema: {},
    annotations: { readOnlyHint: true },
  }, async () => run(companion, async () => json(await companion.listBrowsers())));

  server.registerTool("launch_browser", {
    title: "Launch companion browser",
    description: "Launch (or reuse) the dedicated companion browser (Chromium-family over loopback CDP or Firefox over loopback WebDriver BiDi) with an isolated profile directory bound to 127.0.0.1 only.",
    inputSchema: {
      headless: z.boolean().optional().describe("Launch headless (default: configured value / headed)."),
      browser: z.string().optional().describe("Path or name of the browser binary to use (overrides auto-detection)."),
      agentName: z.string().max(200).optional().describe("Optional cursor brand label override for this session (e.g. Grok, Cursor)."),
      restoreSession: z.boolean().optional().describe("Opt-in: restore previous browser session instead of starting fresh (default false)."),
    },
  }, async ({ headless, browser, restoreSession }) => run(companion, async () => json(await companion.launch({ headless, browser, restoreSession })), { browser }));

  server.registerTool("stop_browser", {
    title: "Stop companion browser",
    description: "Gracefully close all running companion browser instances (primary and any on-demand secondary browsers, only if verified to use isolated companion profiles) and ensure no orphan processes remain.",
    inputSchema: {
      browser: z.string().optional().describe('Optional canonical browser key (e.g. "firefox") to stop only that browser. Omit to stop all companion browsers.'),
      force: z.boolean().optional().describe("When true and process recovery is enabled, terminate a verified stale companion-owned browser PID from persisted state even if it is not attached to the current daemon."),
    },
    annotations: { destructiveHint: true },
  }, async ({ browser, force }) => run(companion, async () => json(await companion.stop({ browser, force })), { browser }));

  // ---------- tabs ----------
  server.registerTool("open_tab", {
    title: "Open owned tab",
    description: "Open a new tab in the companion browser and record it as owned by this server. Only http:// and https:// URLs are allowed by default. Optional tag groups tabs for close_tabs_by_tag.",
    inputSchema: {
      url: z.string().optional().describe("http(s) URL to open. Defaults to about:blank."),
      tag: z.string().max(200).optional().describe('Optional group tag, e.g. "test-run-123".'),
      focus: z.boolean().optional().describe("Bring the new tab to the foreground (default false)."),
      newWindow: z.boolean().optional().describe("Open in a separate browser window instead of a tab in the existing window."),
      focusMode: z.enum(["foreground", "background"]).optional().describe('"foreground" focuses/brings the window/tab to the front; "background" opens it unfocused behind the active window.'),
      browser: z.string().optional().describe('Optional canonical browser key ("brave", "chrome", "chromium", "edge", "firefox", or "custom"). Defaults to the primary startup browser; secondary browsers require --allowed-browsers / BCM_ALLOWED_BROWSERS opt-in and launch on demand with isolated profiles.'),
      agentName: z.string().max(200).optional().describe("Optional cursor brand label override for this tab (e.g. Grok, Claude)."),
    },
  }, async ({ url, tag, focus, newWindow, focusMode, browser }) => run(companion, async () => json(await companion.openTab({ url, tag, focus, newWindow, focusMode, browser })), { browser }));

  server.registerTool("list_owned_tabs", {
    title: "List owned tabs",
    description: "List tabs opened by this companion across all running browser instances (with targetId, browser, tag, URL and title). Tabs opened by the user are never listed or controlled.",
    inputSchema: {
      browser: z.string().optional().describe('Optional canonical browser key ("brave", "chrome", "chromium", "edge", or "custom") to filter tabs by.'),
    },
    annotations: { readOnlyHint: true },
  }, async ({ browser }) => run(companion, async () => json(await companion.listOwnedTabs({ browser })), { browser }));

  server.registerTool("focus_tab", {
    title: "Focus owned tab",
    description: "Bring an owned tab to the foreground. Refuses tabs not owned by this companion.",
    inputSchema: { targetId },
  }, async ({ targetId }) => run(companion, async () => json(await companion.focusTab(targetId))));

  server.registerTool("navigate_tab", {
    title: "Navigate owned tab",
    description: "Navigate an owned tab to an http(s) URL. Refuses tabs not owned by this companion.",
    inputSchema: { targetId, url: z.string().describe("http(s) URL.") },
  }, async ({ targetId, url }) => run(companion, async () => json(await companion.navigateTab(targetId, url))));

  server.registerTool("close_tab", {
    title: "Close owned tab",
    description: "Close an owned tab. Returns an error for any tab not opened via open_tab.",
    inputSchema: { targetId: z.string().min(1).describe("Owned tab targetId.") },
    annotations: { destructiveHint: true },
  }, async ({ targetId }) => run(companion, async () => json(await companion.closeTab(targetId))));

  server.registerTool("close_tabs_by_tag", {
    title: "Close owned tabs by tag",
    description: "Close every owned tab that was opened with the given tag (e.g. all tabs of one test run).",
    inputSchema: { tag: z.string().min(1) },
    annotations: { destructiveHint: true },
  }, async ({ tag }) => run(companion, async () => json(await companion.closeTabsByTag(tag))));

  server.registerTool("close_all_owned_tabs", {
    title: "Close all owned tabs",
    description: "Close every tab owned by this companion. Never touches tabs the user opened.",
    inputSchema: {},
    annotations: { destructiveHint: true },
  }, async () => run(companion, async () => json(await companion.closeAllOwnedTabs())));

  server.registerTool("wait_for_privacy_release", {
    title: "Wait for privacy stand-off release",
    description: "Wait for the user to finish signing in / passing Turnstile or MFA and navigate away from a privacy-locked tab. Polls only safe URL metadata and boolean sensitive-screen absence — never reads input values, page text, or screenshots.",
    inputSchema: {
      targetId,
      timeoutMs: z.number().int().min(1000).max(600000).optional().describe("Maximum time to wait in ms (default 240000)."),
      pollMs: z.number().int().min(100).max(5000).optional().describe("Metadata polling interval in ms (default 500)."),
    },
    annotations: { readOnlyHint: true },
  }, async ({ targetId, timeoutMs, pollMs }) => run(companion, async () => json(await companion.waitForPrivacyRelease(targetId, { timeoutMs, pollMs }))));

  // ---------- input ----------
  const point = {
    selector: z.string().optional().describe("CSS selector of the element (e.g. from extract_page). Resolved to its bounding-box centre."),
    x: z.number().optional().describe("Viewport x coordinate in CSS pixels."),
    y: z.number().optional().describe("Viewport y coordinate in CSS pixels."),
  };

  server.registerTool("click", {
    title: "Click in owned tab",
    description: "Click by CSS selector or viewport (x, y) using CDP mouse events dispatched only inside the owned tab. Never moves the OS pointer.",
    inputSchema: { targetId, ...point, button: z.enum(["left", "right", "middle"]).optional(), clickCount: z.number().int().min(1).max(3).optional() },
  }, async ({ targetId, selector, x, y, button, clickCount }) => run(companion, async () => json(await companion.click(targetId, { selector, x, y, button, clickCount }))));

  server.registerTool("drag", {
    title: "Drag/swipe in owned tab",
    description: "Smoothly press, move, and release the virtual mouse from (fromX, fromY) to (toX, toY) inside an owned tab with the visible colored bot cursor.",
    inputSchema: {
      targetId,
      fromX: z.number().min(0).describe("Start viewport X in CSS pixels."),
      fromY: z.number().min(0).describe("Start viewport Y in CSS pixels."),
      toX: z.number().min(0).describe("End viewport X in CSS pixels."),
      toY: z.number().min(0).describe("End viewport Y in CSS pixels."),
      steps: z.number().int().min(2).max(60).optional().describe("Intermediate mouse move steps (default 16)."),
      durationMs: z.number().int().min(0).max(5000).optional().describe("Total drag duration in ms (default 400)."),
      mode: z.enum(["mouse", "touch"]).optional().describe('Input mode: "mouse" (default, CDP mouse events with buttons:1) or "touch" (CDP touch swipe events).'),
    },
  }, async ({ targetId, fromX, fromY, toX, toY, steps, durationMs, mode }) => run(companion, async () => json(await companion.drag(targetId, { fromX, fromY, toX, toY, steps, durationMs, mode }))));

  server.registerTool("hide_cursor", {
    title: "Hide bot cursor overlay",
    description: "Immediately hide the in-page colored bot mouse cursor overlay on an owned tab.",
    inputSchema: { targetId },
  }, async ({ targetId }) => run(companion, async () => json(await companion.hideCursor(targetId))));

  server.registerTool("set_tab_working", {
    title: "Set animated working indicator",
    description: "Start or stop a continuous animated flipping hourglass favicon + title indicator on an owned tab (avoids flicker across rapid action loops).",
    inputSchema: {
      targetId,
      active: z.boolean().describe("true to start the animated hourglass; false to stop and restore the original favicon and idle title."),
    },
  }, async ({ targetId, active }) => run(companion, async () => json(await companion.setTabWorking(targetId, active))));

  server.registerTool("move_mouse", {
    title: "Move virtual mouse in owned tab",
    description: "Dispatch a mouse-move (hover) inside the owned tab by selector or (x, y).",
    inputSchema: { targetId, ...point },
  }, async ({ targetId, selector, x, y }) => run(companion, async () => json(await companion.moveMouse(targetId, { selector, x, y }))));

  server.registerTool("scroll", {
    title: "Scroll owned tab",
    description: "Scroll the owned tab with a CDP mouse-wheel event. Positive deltaY scrolls down. Defaults to 600px down at the viewport centre.",
    inputSchema: { targetId, ...point, deltaX: z.number().optional(), deltaY: z.number().optional() },
  }, async ({ targetId, selector, x, y, deltaX, deltaY }) => run(companion, async () => json(await companion.scroll(targetId, { selector, x, y, deltaX, deltaY }))));

  server.registerTool("type_text", {
    title: "Type text in owned tab",
    description: "Type text with CDP key events into the focused element, optionally clicking a selector first, clearing it, and pressing Enter afterwards.",
    inputSchema: {
      targetId,
      text: z.string().max(10_000),
      selector: z.string().optional().describe("Optional field selector to click before typing."),
      clear: z.boolean().optional().describe("Select existing content and delete it before typing."),
      submit: z.boolean().optional().describe("Press Enter after typing."),
    },
  }, async ({ targetId, text, selector, clear, submit }) => run(companion, async () => json(await companion.typeText(targetId, { text, selector, clear, submit }))));

  server.registerTool("press_key", {
    title: "Press key in owned tab",
    description: "Press a key (e.g. Enter, Tab, Escape, ArrowDown, or a single character) with optional modifiers (ctrl, alt, shift, meta) in the owned tab.",
    inputSchema: { targetId, key: z.string().min(1), modifiers: z.array(z.string()).optional() },
  }, async ({ targetId, key, modifiers }) => run(companion, async () => json(await companion.pressKey(targetId, key, modifiers ?? []))));

  // ---------- extraction ----------
  server.registerTool("evaluate_page", {
    title: "Evaluate JavaScript in owned tab",
    description: "Run a JavaScript expression inside an owned tab and return its JSON-serializable result. Refuses tabs not owned by this companion.",
    inputSchema: {
      targetId,
      expression: z.string().min(1).max(50_000).describe("JavaScript expression (may return a Promise) evaluated in the owned tab."),
    },
  }, async ({ targetId, expression }) => run(companion, async () => json(await companion.evaluatePage(targetId, expression))));

  server.registerTool("extract_page", {
    title: "Extract structured page content",
    description: "DOM-first structured extraction of an owned tab: url, title, visible text (truncated), headings, links, form fields and interactive elements with CSS selectors and bounding boxes.",
    inputSchema: {
      targetId,
      maxTextChars: z.number().int().optional().describe("Max visible-text characters (default 6000)."),
      maxElements: z.number().int().optional().describe("Max items per list (default 100)."),
    },
    annotations: { readOnlyHint: true },
  }, async ({ targetId, maxTextChars, maxElements }) => run(companion, async () => json(await companion.extractPage(targetId, { maxTextChars, maxElements }))));

  server.registerTool("screenshot_tab", {
    title: "Screenshot owned tab",
    description: "Vision fallback: capture a PNG/WebP screenshot of an owned tab (viewport or full page) and return it as MCP image content. Optionally save to a file.",
    inputSchema: {
      targetId,
      format: z.enum(["png", "webp"]).optional(),
      fullPage: z.boolean().optional(),
      savePath: z.string().optional().describe("Optional file path to also save the image."),
      quality: z.number().int().min(0).max(100).optional().describe("WebP quality."),
    },
    annotations: { readOnlyHint: true },
  }, async ({ targetId, format, fullPage, savePath, quality }) => run(companion, async () => {
    const s = await companion.screenshot(targetId, { format, fullPage, savePath, quality });
    return { content: [{ type: "text", text: JSON.stringify(s.meta) }, { type: "image", data: s.base64, mimeType: s.mimeType }] };
  }));

  return { server, companion };
}

export async function startStdioServer(config: CompanionConfig): Promise<void> {
  const { server, companion } = createServer(config);
  const transport = new StdioServerTransport();
  await server.connect(transport);
  const shutdown = () => { companion.disconnectAll(); process.exit(0); };
  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
  process.stdin.on("close", shutdown);
}
