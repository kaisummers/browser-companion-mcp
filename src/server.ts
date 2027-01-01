import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import { CompanionConfig } from "./config.js";
import { build_server_instructions } from "./server_instructions.js";
import { Companion } from "./companion.js";
import { VALID_BLOCK_REASONS } from "./network_mock.js";
import { upload_file_tool_description } from "./upload_guard.js";
import { agentCallStore, headerValue, resolveAgentBrand } from "./agent-brand.js";
import { DEFAULT_TOOL_GROUPS, apply_tool_group_filter, format_tool_groups_status, registered_tool_names, track_registered_tools } from "./tool_groups.js";

export const VERSION = "0.6.0-beta.1";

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
  /** Optional upper bound on blocking tool waits (e.g. relay mode keeps waits below the 60 s relay timeout). */
  max_tool_wait_ms?: number;
}

function effective_wait_ms(requested_ms: number | undefined, default_ms: number, cap_ms: number | undefined): number | undefined {
  if (cap_ms === undefined) return requested_ms;
  return Math.min(requested_ms ?? default_ms, cap_ms);
}

export function createServer(config: CompanionConfig, existingCompanion?: Companion, serverOptions: ServerOptions = {}): { server: McpServer; companion: Companion } {
  const companion = existingCompanion ?? new Companion(config);
  const server = new McpServer({ name: "browser-companion-mcp", version: VERSION }, { instructions: build_server_instructions(config) });
  // AG-CR-111: record tool names before the first registration (before the agent-brand wrapper below).
  track_registered_tools(server);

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
  }, async () => run(companion, async () => json({
    ...(await companion.status()),
    tool_groups: format_tool_groups_status(config.tool_groups ?? DEFAULT_TOOL_GROUPS, registered_tool_names(server)),
  })));

  server.registerTool("list_browsers", {
    title: "List available browsers",
    description: "Report installed supported browsers (brave, chrome, chromium, edge, firefox, plus custom --browser if configured), their protocol (cdp or bidi), which ones are allowed by --allowed-browsers, which ones are currently running, their loopback debug port, and owned tab counts.",
    inputSchema: {},
    annotations: { readOnlyHint: true },
  }, async () => run(companion, async () => json(await companion.listBrowsers())));

  server.registerTool("launch_browser", {
    title: "Launch companion browser",
    description: "Launch (or reuse) the dedicated companion browser (Chromium-family over loopback CDP or Firefox over loopback WebDriver BiDi) with an isolated profile directory bound to 127.0.0.1 only. A browser path must be a detected allowed browser or the binary the operator configured; for a browser outside the known install locations, the operator must configure --browser <path> or BROWSER_COMPANION_BIN. On Linux, the launched process, including approved wrapper scripts and their recorded targets, is verified before CDP or BiDi commands are sent.",
    inputSchema: {
      headless: z.boolean().optional().describe("Launch headless (default: configured value / headed)."),
      browser: z.string().optional().describe("Path or name of the browser binary to use (overrides auto-detection)."),
      agentName: z.string().max(200).optional().describe("Optional cursor brand label override for this session (e.g. Grok, Cursor)."),
      restoreSession: z.boolean().optional().describe("Opt-in: restore previous browser session instead of starting fresh (default false)."),
      useNewSlot: z.boolean().optional().describe("Explicitly open a fresh browser on the next free profile slot when a verified 0.4.x legacy browser is still holding the base profile."),
    },
  }, async ({ headless, browser, restoreSession, useNewSlot }) => run(companion, async () => json(await companion.launch({ headless, browser, restoreSession, useNewSlot })), { browser }));

  server.registerTool("stop_browser", {
    title: "Stop companion browser",
    description: "Gracefully close all running companion browser instances (primary and any on-demand secondary browsers, only if verified to use isolated companion profiles) and ensure no orphan processes remain.",
    inputSchema: {
      browser: z.string().optional().describe('Optional canonical browser key (e.g. "firefox") to stop only that browser. Omit to stop all companion browsers.'),
      force: z.boolean().optional().describe("When true and process recovery is enabled, terminate a verified stale companion-owned browser PID from persisted state even if it is not attached to the current daemon."),
      legacy: z.boolean().optional().describe("One-off verified stop for a browser left open by an older 0.4.x companion on this profile (verifies PID liveness, exact profile argument, and start time; never attaches)."),
    },
    annotations: { destructiveHint: true },
  }, async ({ browser, force, legacy }) => run(companion, async () => json(await companion.stop({ browser, force, legacy })), { browser }));

  // ---------- tabs ----------
  server.registerTool("open_tab", {
    title: "Open owned tab",
    description: "Open a page in the companion browser and record it as owned by this server. By default it opens in a new browser window owned by the calling agent; the result reports opened/status so the caller can tell whether the window was confirmed. Only http:// and https:// URLs are allowed by default. Optional tag groups tabs for close_tabs_by_tag.",
    inputSchema: {
      url: z.string().optional().describe("http(s) URL to open. Defaults to about:blank."),
      tag: z.string().max(200).optional().describe('Optional group tag, e.g. "test-run-123".'),
      focus: z.boolean().optional().describe("Bring the new tab to the foreground (default false)."),
      newWindow: z.boolean().optional().describe("Open in a separate browser window instead of a tab in the existing window."),
      focusMode: z.enum(["foreground", "background"]).optional().describe('"foreground" focuses/brings the window/tab to the front; "background" (default) places the window at the bottom of the window stack and keeps it there (falls back to minimising if the OS stacking helper is unavailable).'),
      browser: z.string().optional().describe('Optional canonical browser key ("brave", "chrome", "chromium", "edge", "firefox", or "custom"). Defaults to the primary startup browser; secondary browsers require --allowed-browsers / BCM_ALLOWED_BROWSERS opt-in and launch on demand with isolated profiles.'),
      agentName: z.string().max(200).optional().describe("Optional cursor brand label override for this tab (e.g. Grok, Claude)."),
      windowTargetId: z.string().min(1).optional().describe("Open as a tab inside the bot-owned window that holds this owned tab (from an earlier open_tab that created a new window). Refused if that window belongs to another agent or holds tabs the companion does not own."),
      width: z.number().int().min(100).max(16384).optional().describe("Optional window width in pixels (with height)."),
      height: z.number().int().min(100).max(16384).optional().describe("Optional window height in pixels (with width)."),
      windowState: z.enum(["normal", "maximized", "minimized", "fullscreen"]).optional().describe("Optional window state: maximized, fullscreen (edge-to-edge), minimized or normal."),
      tack: z.boolean().optional().describe("Opt-in (--tack): allow a plain tab in an already open window. Off by default: open_tab opens a new window unless windowTargetId names a window owned by the calling agent."),
      useNewSlot: z.boolean().optional().describe("Explicitly open a fresh browser on the next free profile slot when a verified 0.4.x legacy browser is still holding the base profile."),
    },
  }, async ({ url, tag, focus, newWindow, focusMode, browser, agentName, windowTargetId, tack, width, height, windowState, useNewSlot }) => run(companion, async () => json(await companion.openTab({ url, tag, focus, newWindow, focusMode, browser, agentName, windowTargetId, tack, width, height, windowState, useNewSlot })), { browser }));

  server.registerTool("list_owned_tabs", {
    title: "List owned tabs",
    description: "List tabs opened by this companion across all running browser instances (with targetId, browser, tag, URL and title). Tabs opened by the user are never listed or controlled.",
    inputSchema: {
      browser: z.string().optional().describe('Optional canonical browser key ("brave", "chrome", "chromium", "edge", or "custom") to filter tabs by.'),
    },
    annotations: { readOnlyHint: true },
  }, async ({ browser }) => run(companion, async () => json(await companion.listOwnedTabs({ browser })), { browser }));

  server.registerTool("set_window_bounds", {
    title: "Resize, maximise or fullscreen an owned window",
    description: "Change the window that holds an owned tab: maximise it, minimise it, restore it (normal), set its width and height (optionally left/top), or make it fullscreen edge-to-edge. Works on Chromium-family browsers (CDP) and Firefox (WebDriver BiDi). Refuses a window that also holds a tab the companion does not own. Returns the resulting window bounds and state.",
    inputSchema: {
      targetId,
      width: z.number().int().min(100).max(16384).optional().describe("Window width in pixels (with height)."),
      height: z.number().int().min(100).max(16384).optional().describe("Window height in pixels (with width)."),
      left: z.number().int().optional().describe("Optional window left position in pixels."),
      top: z.number().int().optional().describe("Optional window top position in pixels."),
      windowState: z.enum(["normal", "maximized", "minimized", "fullscreen"]).optional().describe('"maximized", "fullscreen" (edge-to-edge), "minimized", or "normal".'),
    },
  }, async ({ targetId: tid, width, height, left, top, windowState }) => run(companion, async () => json(await companion.setWindowBounds(tid, { width, height, left, top, windowState }))));

  server.registerTool("set_window_stack", {
    title: "Set owned window stack depth",
    description: 'Place an owned window at a specific depth in the desktop window stack ("top" or 0 = front, "bottom" = last in stack and kept at bottom, or a 0-based integer from the top). Refuses windows that also hold a tab the companion does not own. Falls back to minimising for "bottom" when GNOME Shell Focus Helper v3+ is unavailable.',
    inputSchema: {
      targetId,
      depth: z
        .union([z.enum(["top", "bottom"]), z.number().int().min(0)])
        .describe('Stack depth from the top: "top" or 0 = front, "bottom" = last in stack (kept at bottom), or a 0-based integer (1 = behind top window, 2 = third from top, etc.).'),
    },
  }, async ({ targetId: tid, depth }) => run(companion, async () => json(await companion.set_window_stack(tid, { depth }))));

  server.registerTool("focus_tab", {
    title: "Focus owned tab",
    description: "Bring an owned tab to the foreground. Refuses tabs not owned by this companion.",
    inputSchema: { targetId },
  }, async ({ targetId }) => run(companion, async () => json(await companion.focusTab(targetId))));

  server.registerTool("navigate_tab", {
    title: "Navigate owned tab",
    description: "Navigate an owned tab to an http(s) URL. Refuses tabs not owned by this companion.",
    inputSchema: { targetId, url: z.string().describe("http(s) URL."), force: z.boolean().optional().describe("Proceed even if the tab has possible unsaved form edits.") },
  }, async ({ targetId, url, force }) => run(companion, async () => json(await companion.navigateTab(targetId, url, { force }))));

  server.registerTool("close_tab", {
    title: "Close owned tab",
    description: "Close an owned tab. Returns an error for any tab not opened via open_tab.",
    inputSchema: { targetId: z.string().min(1).describe("Owned tab targetId."), force: z.boolean().optional().describe("Close even if the tab has possible unsaved form edits.") },
    annotations: { destructiveHint: true },
  }, async ({ targetId, force }: { targetId: string; force?: boolean }) => run(companion, async () => json(await companion.closeTab(targetId, { force }))));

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
  }, async ({ targetId, timeoutMs, pollMs }) => run(companion, async () => json(await companion.waitForPrivacyRelease(targetId, {
    timeoutMs: effective_wait_ms(timeoutMs, 240_000, serverOptions.max_tool_wait_ms),
    pollMs,
  }))));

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

  // AG-CR-075 (1): find elements by plain description.
  server.registerTool("find_element", {
    title: "Find elements by description",
    description: "Find elements in an owned tab by a plain description (for example 'the Sign up button' or 'search box'). Matches locally against extract_page data (labels, text, placeholders, roles) and returns ranked selectors usable by click, type_text, fill_form and wait_for. Says when nothing matches. Never returns field values. Refused while the privacy lock is on.",
    inputSchema: {
      targetId,
      description: z.string().min(1).max(300).describe("Plain description of the element."),
      maxResults: z.number().int().min(1).max(20).optional().describe("Maximum matches to return (default 5)."),
    },
    annotations: { readOnlyHint: true },
  }, async ({ targetId, description, maxResults }) => run(companion, async () => json(await companion.findElement(targetId, { description, maxResults }))));

  server.registerTool("screenshot_tab", {
    title: "Screenshot owned tab",
    description: "Vision fallback: capture a PNG/WebP screenshot of an owned tab (viewport or full page) and return it as MCP image content. Optionally save to a file. Optional region (CSS pixels) with scale returns a close-up of that region.",
    inputSchema: {
      targetId,
      format: z.enum(["png", "webp"]).optional(),
      fullPage: z.boolean().optional(),
      savePath: z.string().optional().describe("Optional filename or path inside the companion screenshots folder (<profileDir>/screenshots or BCM_SCREENSHOT_DIR). Paths outside that folder or via symlinks are refused."),
      quality: z.number().int().min(0).max(100).optional().describe("WebP quality."),
      region: z.object({ x: z.number(), y: z.number(), width: z.number(), height: z.number() }).optional().describe("Optional close-up region in CSS pixels (x, y, width, height)."),
      scale: z.number().min(0.1).max(4).optional().describe("Zoom factor for region (default 2, up to 4). Needs region."),
    },
    annotations: { readOnlyHint: true },
  }, async ({ targetId, format, fullPage, savePath, quality, region, scale }) => run(companion, async () => {
    const s = await companion.screenshot(targetId, { format, fullPage, savePath, quality, region, scale });
    return { content: [{ type: "text", text: JSON.stringify(s.meta) }, { type: "image", data: s.base64, mimeType: s.mimeType }] };
  }));


  // ---------- AG-CR-020..027 ----------
  server.registerTool("wait_for", {
    title: "Wait for a page condition",
    description: "Wait until conditions hold in an owned tab: a selector is visible/enabled/hidden/gone (refs from extract_page, including shadow= and frame=/xframe= refs), text appears or disappears, the URL contains a string or changes, and/or the page settles (loaded, no DOM changes for quietMs). Returns which conditions were met or unmet on timeout. Page-content conditions are not checked while the privacy lock is on.",
    inputSchema: {
      targetId,
      selector: z.string().optional(),
      state: z.enum(["visible", "enabled", "hidden", "gone"]).optional().describe("Selector state to wait for (default visible)."),
      text: z.string().optional().describe("Visible text to wait for."),
      textGone: z.boolean().optional().describe("Wait for the text to disappear instead."),
      urlContains: z.string().optional(),
      urlChanged: z.boolean().optional().describe("Wait for the URL to differ from the URL at call time."),
      settled: z.boolean().optional().describe("Wait until document is complete and the DOM has been quiet."),
      quietMs: z.number().int().min(100).max(5000).optional(),
      timeoutMs: z.number().int().min(100).max(120000).optional().describe("Default 15000."),
    },
    annotations: { readOnlyHint: true },
  }, async (a) => run(companion, async () => json(await companion.waitFor(a.targetId, {
    ...a,
    timeoutMs: effective_wait_ms(a.timeoutMs, 15_000, serverOptions.max_tool_wait_ms),
  }))));

  server.registerTool("set_handover", {
    title: "Show on-page handover signal",
    description: "Show an advisory on-page banner on an owned tab: 'working' (agent working, please wait) or 'your_turn' (with a short message naming the action), or 'clear'. The banner never blocks clicks, and clears on navigation, on stop_browser, and by itself if the agent disconnects.",
    inputSchema: { targetId, state: z.enum(["working", "your_turn", "clear"]), message: z.string().max(200).optional() },
  }, async ({ targetId, state, message }) => run(companion, async () => json(await companion.setHandover(targetId, { state, message }))));

  server.registerTool("wait_for_user", {
    title: "Wait for the user to finish",
    description: "After handing over with set_handover, wait until the page URL changes (or contains urlContains), using URL metadata only. Default timeout 60000 ms.",
    inputSchema: { targetId, timeoutMs: z.number().int().min(100).max(120000).optional(), urlContains: z.string().optional() },
    annotations: { readOnlyHint: true },
  }, async ({ targetId, timeoutMs, urlContains }) => run(companion, async () => json(await companion.waitForUser(targetId, {
    timeoutMs: effective_wait_ms(timeoutMs, 60_000, serverOptions.max_tool_wait_ms),
    urlContains,
  }))));

  server.registerTool("fill_form", {
    title: "Fill form fields without submitting",
    description: "Set text fields, native dropdowns, checkboxes, radio buttons and common custom pickers by selector/ref or visible label, then read back the value the page holds. Each field reports set, rejected or not found. Never submits the form and never returns password or card values.",
    inputSchema: {
      targetId,
      fields: z.array(z.object({
        selector: z.string().optional(),
        label: z.string().optional().describe("Visible label, placeholder or name (used when selector is omitted)."),
        value: z.union([z.string(), z.boolean()]).optional(),
        checked: z.boolean().optional().describe("For checkboxes/radios."),
      })).min(1).max(50),
    },
  }, async ({ targetId, fields }) => run(companion, async () => json(await companion.fillForm(targetId, fields))));

  server.registerTool("get_console_logs", {
    title: "Read console logs of an owned tab",
    description: "Read-only console messages and page errors captured for an owned tab since it was attached. Filter by level or text, with a size limit. Nothing is captured or returned while the privacy lock is on; token-like text is redacted.",
    inputSchema: { targetId, level: z.string().optional(), contains: z.string().optional(), limit: z.number().int().min(1).max(500).optional(), clear: z.boolean().optional() },
    annotations: { readOnlyHint: true },
  }, async ({ targetId, level, contains, limit, clear }) => run(companion, async () => json(await companion.getConsoleLogs(targetId, { level, contains, limit, clear }))));

  server.registerTool("add_network_mock", {
    title: "Add network mock or block rule for owned tab",
    description: "Intercept matching http(s) requests on an owned tab and either fulfill them with a local test response (status, headers, content_type, body) or block them. Rules are scoped to the owned tab, honour the privacy lock, never affect other tabs, and clear automatically when the tab closes.",
    inputSchema: {
      targetId,
      url_pattern: z.string().min(1).max(2048).describe("URL pattern to match (http/https glob with * or ?, exact URL, /path, or substring)."),
      method: z.string().min(2).max(16).optional().describe("Optional HTTP method filter (e.g. GET, POST)."),
      action: z.enum(["fulfill", "block"]).optional().describe("Whether to fulfill with test data (default) or block the request."),
      status: z.number().int().min(100).max(599).optional().describe("HTTP status code for fulfill (default 200)."),
      headers: z.record(z.string(), z.string()).optional().describe("Optional response headers for fulfill (max 64 headers, no CR/LF)."),
      content_type: z.string().min(1).max(256).optional().describe("Optional Content-Type header shortcut (e.g. application/json)."),
      body: z.string().optional().describe("Optional response body text (or base64 when body_base64 is true; max 1 MiB)."),
      body_base64: z.boolean().optional().describe("Set true if body is base64-encoded binary data."),
      delay_ms: z.number().int().min(0).max(30000).optional().describe("Optional simulated latency in ms (0-30000)."),
      error_reason: z.enum(VALID_BLOCK_REASONS).optional().describe("Optional failure reason when action is block (default BlockedByClient)."),
    },
  }, async (a) => run(companion, async () => json(await companion.add_network_mock(a.targetId, {
    url_pattern: a.url_pattern,
    method: a.method,
    action: a.action,
    status: a.status,
    headers: a.headers,
    content_type: a.content_type,
    body: a.body,
    body_base64: a.body_base64,
    delay_ms: a.delay_ms,
    error_reason: a.error_reason,
  }))));

  server.registerTool("list_network_mocks", {
    title: "List network mock rules on owned tab",
    description: "List active network mock and block rules registered on an owned tab, including hit counts.",
    inputSchema: { targetId },
    annotations: { readOnlyHint: true },
  }, async ({ targetId }) => run(companion, async () => json(await companion.list_network_mocks(targetId))));

  server.registerTool("clear_network_mocks", {
    title: "Clear network mock rules on owned tab",
    description: "Remove a single network mock rule by rule_id, or clear all network mock rules on an owned tab and disable interception.",
    inputSchema: {
      targetId,
      rule_id: z.string().min(1).optional().describe("Optional rule_id to remove; omit to clear all rules on the tab."),
    },
  }, async ({ targetId, rule_id }) => run(companion, async () => json(await companion.clear_network_mocks(targetId, rule_id))));

  server.registerTool("get_network_logs", {
    title: "Read network logs of an owned tab",
    description: "Read-only network requests (method, URL, status, duration, failure) captured for an owned tab. Headers, cookies and bodies are never captured; tokens in URLs are redacted. Nothing is captured or returned while the privacy lock is on.",
    inputSchema: {
      targetId, urlContains: z.string().optional(), method: z.string().optional(),
      statusMin: z.number().int().optional(), statusMax: z.number().int().optional(), failedOnly: z.boolean().optional(),
      limit: z.number().int().min(1).max(500).optional(), clear: z.boolean().optional(),
    },
    annotations: { readOnlyHint: true },
  }, async (a) => run(companion, async () => json(await companion.getNetworkLogs(a.targetId, a))));

  server.registerTool("handle_dialog", {
    title: "Report or handle a JavaScript dialog",
    description: "Without action: report the open alert/confirm/prompt/beforeunload dialog on an owned tab. With action accept or dismiss: handle it (promptText for prompts).",
    inputSchema: { targetId, action: z.enum(["accept", "dismiss"]).optional(), promptText: z.string().optional() },
  }, async ({ targetId, action, promptText }) => run(companion, async () => json(await companion.handleDialog(targetId, { action, promptText }))));

  server.registerTool("upload_file", {
    title: "Upload files to a file input",
    description: upload_file_tool_description(companion.active_upload_dir()),
    inputSchema: { targetId, selector: z.string().min(1), files: z.array(z.string().min(1)).min(1).max(20) },
  }, async ({ targetId, selector, files }) => run(companion, async () => json(await companion.uploadFile(targetId, { selector, files }))));

  server.registerTool("get_downloads", {
    title: "List downloads of an owned tab",
    description: "List downloads started by an owned tab, saved in <profile>/companion-downloads, with state, progress and final path. Files are never opened or run.",
    inputSchema: { targetId },
    annotations: { readOnlyHint: true },
  }, async ({ targetId }) => run(companion, async () => json(await companion.getDownloads(targetId))));

  server.registerTool("set_viewport", {
    title: "Emulate a phone-size viewport",
    description: "Emulate a viewport on an owned tab by preset (iphone-se, iphone-14, pixel-7, ipad-mini) or width/height, with optional pixel density, mobile/touch and orientation. reset: true restores the normal viewport.",
    inputSchema: {
      targetId, preset: z.string().optional(), width: z.number().int().optional(), height: z.number().int().optional(),
      deviceScaleFactor: z.number().min(0.1).max(5).optional(), mobile: z.boolean().optional(), touch: z.boolean().optional(),
      orientation: z.enum(["portrait", "landscape"]).optional(), reset: z.boolean().optional(),
    },
  }, async (a) => run(companion, async () => json(await companion.setViewport(a.targetId, a))));

  server.registerTool("set_emulation", {
    title: "Emulate location, time zone, language, media preferences, or offline mode",
    description: "Override per-tab emulation settings on one owned tab: location ({ latitude, longitude, accuracy? }), IANA timezone, BCP-47 language, color_scheme (dark | light | no-preference | system), reduced_motion (reduce | no-preference | system), and offline (true | false). Pass null for any setting or reset: true to restore normal behaviour. Settings not supported by Firefox WebDriver BiDi are reported in unsupported.",
    inputSchema: {
      targetId,
      location: z.object({
        latitude: z.number(),
        longitude: z.number(),
        accuracy: z.number().optional(),
      }).nullable().optional(),
      timezone: z.string().nullable().optional(),
      language: z.string().nullable().optional(),
      color_scheme: z.enum(["dark", "light", "no-preference", "system"]).nullable().optional(),
      reduced_motion: z.enum(["reduce", "no-preference", "system"]).nullable().optional(),
      offline: z.boolean().nullable().optional(),
      reset: z.boolean().optional(),
    },
  }, async (a) => run(companion, async () => json(await companion.set_emulation(a.targetId, a))));

  server.registerTool("recording", {
    title: "Record an owned tab to local frames",
    description: "Start, stop or check an optional recording of an owned tab as PNG frames in <profile>/companion-recordings. Off by default, shows a REC indicator, limited to maxSeconds (default 60, max 300), and paused while the privacy lock is on.",
    inputSchema: { targetId, action: z.enum(["start", "stop", "status"]), maxSeconds: z.number().int().min(5).max(300).optional(), intervalMs: z.number().int().min(250).max(5000).optional() },
  }, async ({ targetId, action, maxSeconds, intervalMs }) => run(companion, async () => json(await companion.recording(targetId, { action, maxSeconds, intervalMs }))));

  server.registerTool("request_user_browser_session", {
    title: "Request opt-in access to the user's running browser",
    description:
      "Ask the user at runtime to grant temporary access to selected tab(s) in their personal Chromium browser via the opt-in User Session Bridge extension (no restart required). Issues a 6-digit visual confirmation code and waits for the user to click 'Accept AI into browser session'. Once approved, call browser_status (or pass wait_for_approval: true) to receive the grant_id and opaque tab_handle values. Isolated companion mode remains the default; Firefox returns 'not supported yet'.",
    inputSchema: {
      reason: z.string().max(240).optional(),
      scope: z.enum(["active_tab", "selected_tabs"]).optional(),
      ttl_seconds: z.number().int().min(60).max(3600).optional(),
      browser: z.enum(["chromium", "firefox"]).optional(),
      wait_for_approval: z.boolean().optional(),
      wait_timeout_seconds: z.number().int().min(1).max(95).optional(),
    },
  }, async ({ reason, scope, ttl_seconds, browser, wait_for_approval, wait_timeout_seconds }) =>
    run(companion, async () => json(await companion.request_user_browser_session({ reason, scope, ttl_seconds, browser, wait_for_approval, wait_timeout_seconds }))));

  server.registerTool("user_browser_tab_action", {
    title: "Act on a granted user-browser tab",
    description:
      "Run a named, fixed read operation (read_page_summary, read_visible_text, read_safe_elements) or an allowlisted CDP method on a tab the user granted in the opt-in User Session Bridge using its opaque tab_handle (utab_...) from browser_status or approval. Raw numeric tab IDs and arbitrary JavaScript evaluation are refused. Every action passes the caller-ownership, grant, origin-lock, privacy-lock, and deny-sites checks.",
    inputSchema: {
      tab_handle: z.string().min(1).optional(),
      tab_id: z.number().int().min(1).optional(),
      operation: z.enum(["read_page_summary", "read_visible_text", "read_safe_elements"]).optional(),
      method: z.string().max(80).optional(),
      params: z.record(z.unknown()).optional(),
    },
  }, async ({ tab_handle, tab_id, operation, method, params }) =>
    run(companion, async () => json(await companion.user_browser_tab_action({ tab_handle, tab_id, operation, method, params }))));

  server.registerTool("end_user_browser_session", {
    title: "End active user-browser session",
    description: "Immediately revoke an active user-browser session grant (or all grants), detach chrome.debugger from granted tabs, and destroy the session token.",
    inputSchema: {
      grant_id: z.string().min(1).optional(),
    },
  }, async ({ grant_id }) =>
    run(companion, async () => json(await companion.end_user_browser_session(grant_id))));
  server.registerTool("record_script", {
    title: "Record owned-tab actions as a replayable JSON script",
    description: "Start, stop, save, check status, or list plain JSON run scripts of actions taken in an owned tab. Password fields and any field on a privacy-locked page are never saved and are kept as 'person enters this'. Scripts are confined to <profile>/scripts (or BCM_SCRIPT_DIR).",
    inputSchema: {
      targetId,
      action: z.enum(["start", "stop", "status", "save", "list"]),
      name: z.string().min(1).max(120).optional().describe("Optional readable name for the recorded run script."),
      save_path: z.string().min(1).optional().describe("Relative filename (e.g. 'flow.json') or path inside <profile>/scripts."),
      keep_typed_text: z.boolean().optional().describe("Keep typed text in the recording. Default false: typed text is dropped and the step is kept as person enters this."),
    },
  }, async ({ targetId, action, name, save_path, keep_typed_text }) =>
    run(companion, async () => json(await companion.record_script(targetId, { action, name, save_path, keep_typed_text })), { targetId }));

  server.registerTool("replay_script", {
    title: "Replay a saved JSON run script without the AI",
    description: "Run a saved JSON run script from <profile>/scripts (or an inline script object) on an owned tab without AI involvement. Stops cleanly at the first step that no longer matches, hits a 'person enters this' step, or hits a privacy-locked page, reporting the exact step.",
    inputSchema: {
      targetId,
      script_path: z.string().min(1).optional().describe("Relative filename or path inside <profile>/scripts."),
      script: z.record(z.unknown()).optional().describe("Optional inline run script JSON object."),
      stop_on_error: z.boolean().optional().describe("Stop at the first failing step (default true)."),
      step_delay_ms: z.number().int().min(0).max(5000).optional().describe("Optional pause between steps in milliseconds."),
    },
  }, async ({ targetId, script_path, script, stop_on_error, step_delay_ms }) =>
    run(companion, async () => json(await companion.replay_script(targetId, { script_path, script, stop_on_error, step_delay_ms, ...(serverOptions.max_tool_wait_ms !== undefined ? { max_duration_ms: serverOptions.max_tool_wait_ms } : {}) })), { targetId }));
  // AG-CR-111: freeze the loaded tool set for this server (tools/list and tools/call).
  apply_tool_group_filter(server, config.tool_groups ?? DEFAULT_TOOL_GROUPS);

  return { server, companion };
}

export async function startStdioServer(config: CompanionConfig): Promise<void> {
  const { server, companion } = createServer(config);
  const transport = new StdioServerTransport();
  await server.connect(transport);
  let shutting_down = false;
  const shutdown = () => {
    if (shutting_down) return;
    shutting_down = true;
    // Wait for geolocation grants to be restored before exiting, but never hang shutdown.
    const exit_timer = setTimeout(() => process.exit(0), 4000);
    void companion.disconnectAll().then(() => process.exit(0), () => process.exit(0));
  };
  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
  process.stdin.on("close", shutdown);
}
