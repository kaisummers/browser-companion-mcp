/**
 * AG-CR-111: choose which tool groups load at startup, to save the AI's context.
 *
 * The selection comes from --tools (or BCM_TOOLS / BROWSER_COMPANION_TOOLS), is validated once at
 * startup, and is frozen. No MCP tool can change it afterwards. The default is "all", which loads
 * every tool exactly as before.
 */

export const TOOL_GROUPS = ["core", "forms", "debug", "display"] as const;
export type ToolGroup = (typeof TOOL_GROUPS)[number];

/**
 * Every registered MCP tool mapped to exactly one group.
 * - core: status, browsers, tabs, navigate, click, pointer, type, keys, scroll, extract, screenshot, wait
 * - forms: forms and files (fill_form, upload, downloads, dialogs)
 * - debug: console, network, evaluate
 * - display: window placement, viewport emulation, recording, cursor, working indicator, handover
 */
export const TOOL_GROUP_BY_TOOL: Readonly<Record<string, ToolGroup>> = Object.freeze({
  browser_status: "core",
  list_browsers: "core",
  launch_browser: "core",
  stop_browser: "core",
  open_tab: "core",
  list_owned_tabs: "core",
  focus_tab: "core",
  navigate_tab: "core",
  close_tab: "core",
  close_tabs_by_tag: "core",
  close_all_owned_tabs: "core",
  wait_for_privacy_release: "core",
  click: "core",
  drag: "core",
  move_mouse: "core",
  scroll: "core",
  type_text: "core",
  press_key: "core",
  extract_page: "core",
  screenshot_tab: "core",
  wait_for: "core",

  fill_form: "forms",
  upload_file: "forms",
  get_downloads: "forms",
  handle_dialog: "forms",

  evaluate_page: "debug",
  get_console_logs: "debug",
  get_network_logs: "debug",

  set_window_bounds: "display",
  set_window_stack: "display",
  hide_cursor: "display",
  set_tab_working: "display",
  set_handover: "display",
  wait_for_user: "display",
  set_viewport: "display",
  recording: "display",
});

export interface ToolGroupSelection {
  /** True when every tool is loaded (the default). */
  readonly all: boolean;
  /** Active groups, in canonical order. Every group when all is true. */
  readonly groups: readonly ToolGroup[];
  /** Where the selection came from. */
  readonly source: "default" | "cli" | "env";
}

const VALID_GROUPS_TEXT = [...TOOL_GROUPS, "all"].join(", ");

function freeze_selection(all: boolean, groups: readonly ToolGroup[], source: ToolGroupSelection["source"]): ToolGroupSelection {
  return Object.freeze({ all, groups: Object.freeze([...groups]), source });
}

export const DEFAULT_TOOL_GROUPS: ToolGroupSelection = freeze_selection(true, TOOL_GROUPS, "default");

/** Parse and validate a comma-separated group list. Throws a clear error for empty or unknown lists. */
export function parse_tool_groups(raw: string, label: string, source: ToolGroupSelection["source"]): ToolGroupSelection {
  const parts = raw.split(",").map((part) => part.trim().toLowerCase()).filter((part) => part.length > 0);
  if (parts.length === 0) {
    throw new Error(`${label} is empty: name at least one tool group. Valid groups: ${VALID_GROUPS_TEXT}`);
  }
  const unknown = parts.filter((part) => part !== "all" && !(TOOL_GROUPS as readonly string[]).includes(part));
  if (unknown.length > 0) {
    throw new Error(`${label} names unknown tool group${unknown.length > 1 ? "s" : ""} ${unknown.map((u) => `'${u}'`).join(", ")}. Valid groups: ${VALID_GROUPS_TEXT}`);
  }
  if (parts.includes("all")) return freeze_selection(true, TOOL_GROUPS, source);
  const chosen = TOOL_GROUPS.filter((group) => parts.includes(group));
  return freeze_selection(false, chosen, source);
}

/** Resolve the startup selection: CLI --tools overrides BCM_TOOLS, which overrides BROWSER_COMPANION_TOOLS; default "all". */
export function resolve_tool_groups(cli_value: string | undefined, env: NodeJS.ProcessEnv = process.env): ToolGroupSelection {
  if (cli_value !== undefined) return parse_tool_groups(cli_value, "--tools", "cli");
  if (env.BCM_TOOLS !== undefined) return parse_tool_groups(env.BCM_TOOLS, "BCM_TOOLS", "env");
  if (env.BROWSER_COMPANION_TOOLS !== undefined) return parse_tool_groups(env.BROWSER_COMPANION_TOOLS, "BROWSER_COMPANION_TOOLS", "env");
  return DEFAULT_TOOL_GROUPS;
}

/**
 * Whether a tool is loaded. With "all", every tool is loaded, including any tool missing from the map,
 * so the default never changes behaviour. With a subset, an unmapped tool is not loaded (fail closed);
 * the unit test asserts every registered tool is mapped.
 */
export function is_tool_loaded(tool_name: string, selection: ToolGroupSelection): boolean {
  if (selection.all) return true;
  const group = TOOL_GROUP_BY_TOOL[tool_name];
  return group !== undefined && selection.groups.includes(group);
}

export function disabled_tool_message(tool_name: string, selection: ToolGroupSelection): string {
  const group = TOOL_GROUP_BY_TOOL[tool_name];
  const belongs = group ? ` (group '${group}')` : "";
  return `tool '${tool_name}' is disabled by --tools configuration${belongs}; loaded groups: ${selection.groups.join(",")}`;
}

/** Status block for browser_status. */
export function format_tool_groups_status(selection: ToolGroupSelection, registered_tools: readonly string[]): Record<string, unknown> {
  const loaded = registered_tools.filter((name) => is_tool_loaded(name, selection));
  const per_group: Record<string, number> = {};
  for (const group of TOOL_GROUPS) per_group[group] = registered_tools.filter((name) => TOOL_GROUP_BY_TOOL[name] === group).length;
  return {
    all: selection.all,
    active: [...selection.groups],
    source: selection.source,
    loaded_tool_count: loaded.length,
    registered_tool_count: registered_tools.length,
    tools_per_group: per_group,
    fixed_at_startup: true,
  };
}

/** Approximate token cost of serialized tool definitions: ceil(JSON length / 4). */
export function approximate_tokens(tools: unknown): number {
  return Math.ceil(JSON.stringify(tools).length / 4);
}

// ---------- MCP request filtering ----------

type JsonRpcRequest = { method?: string; params?: { name?: unknown } };
type RawHandler = (request: JsonRpcRequest, extra: unknown) => Promise<unknown>;
type ToolResultLike = { content: { type: "text"; text: string }[]; isError?: boolean };

interface FilterableServer {
  server: unknown;
  _registeredTools?: Record<string, unknown>;
}

/**
 * Freeze the loaded tool set on one MCP server:
 * - tools/list omits tools outside the loaded groups;
 * - tools/call for a registered tool outside the loaded groups returns isError: true without running it.
 * Unknown tool names keep the SDK's normal "not found" behaviour.
 */
export function apply_tool_group_filter(mcp_server: unknown, selection: ToolGroupSelection): readonly string[] {
  const holder = mcp_server as FilterableServer;
  const registered = holder._registeredTools ?? {};
  const registered_names = Object.freeze(Object.keys(registered));
  if (selection.all) return registered_names;

  const protocol = holder.server as { _requestHandlers?: Map<string, RawHandler> };
  const handlers = protocol._requestHandlers;
  const original_list = handlers?.get("tools/list");
  const original_call = handlers?.get("tools/call");
  if (!handlers || !original_list || !original_call) {
    throw new Error("AG-CR-111: cannot apply --tools because the MCP tool handlers are not installed");
  }

  handlers.set("tools/list", async (request, extra) => {
    const result = (await original_list(request, extra)) as { tools?: { name: string }[] };
    if (!result || !Array.isArray(result.tools)) return result;
    return { ...result, tools: result.tools.filter((tool) => is_tool_loaded(tool.name, selection)) };
  });

  handlers.set("tools/call", async (request, extra) => {
    const name = request?.params?.name;
    if (typeof name === "string" && Object.prototype.hasOwnProperty.call(registered, name) && !is_tool_loaded(name, selection)) {
      const refusal: ToolResultLike = { isError: true, content: [{ type: "text", text: disabled_tool_message(name, selection) }] };
      return refusal;
    }
    return original_call(request, extra);
  });

  return registered_names;
}

/** Names of the tools registered on a server (used for status counts). */
export function registered_tool_names(mcp_server: unknown): readonly string[] {
  return Object.freeze(Object.keys((mcp_server as FilterableServer)._registeredTools ?? {}));
}
