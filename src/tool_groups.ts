/**
 * AG-CR-111: choose which tool groups load at startup, to save the AI's context.
 *
 * The selection comes from --tools (or BCM_TOOLS / BROWSER_COMPANION_TOOLS), is validated once at
 * startup, and is frozen. No MCP tool can change it afterwards.
 *
 * "standard" (the default) loads the standard groups: core, forms, debug and display.
 * "all" is the old name for "standard" and behaves the same.
 * The restricted groups network_mock and user_browser load only when they are named explicitly.
 * end_user_browser_session is always loaded, so a granted personal-browser session can always be ended.
 *
 * --tools reduces the AI's context. It is not a privacy control: core still includes click, type_text,
 * extract_page and screenshot_tab.
 */

export const STANDARD_TOOL_GROUPS = ["core", "forms", "debug", "display"] as const;
export const RESTRICTED_TOOL_GROUPS = ["network_mock", "user_browser"] as const;
export const TOOL_GROUPS = [...STANDARD_TOOL_GROUPS, ...RESTRICTED_TOOL_GROUPS] as const;
export type ToolGroup = (typeof TOOL_GROUPS)[number];

/** Always loaded, whatever --tools selects. */
export const ALWAYS_LOADED_TOOLS: readonly string[] = Object.freeze(["end_user_browser_session"]);

/**
 * Every MCP tool mapped to exactly one group, including tools added by MRs that are not merged yet
 * (save_pdf, performance_trace, audit_page, set_throttling, record_script, replay_script).
 * - core: status, browsers, tabs, navigate, click, pointer, type, keys, scroll, extract, find, screenshot, wait
 * - forms: forms and files (fill_form, upload, downloads, dialogs, save_pdf)
 * - debug: console, network logs, evaluate, performance, audit, throttling, run scripts
 * - display: window placement, viewport and device emulation, recording, cursor, working indicator, handover
 * - network_mock (restricted): add, list and clear network mocks
 * - user_browser (restricted): request and use an opt-in personal-browser session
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
  find_element: "core",
  screenshot_tab: "core",
  wait_for: "core",

  fill_form: "forms",
  upload_file: "forms",
  get_downloads: "forms",
  handle_dialog: "forms",
  save_pdf: "forms",

  evaluate_page: "debug",
  get_console_logs: "debug",
  get_network_logs: "debug",
  performance_trace: "debug",
  audit_page: "debug",
  set_throttling: "debug",
  record_script: "debug",
  replay_script: "debug",

  set_window_bounds: "display",
  set_window_stack: "display",
  hide_cursor: "display",
  set_tab_working: "display",
  set_handover: "display",
  wait_for_user: "display",
  set_viewport: "display",
  set_emulation: "display",
  recording: "display",

  add_network_mock: "network_mock",
  list_network_mocks: "network_mock",
  clear_network_mocks: "network_mock",

  request_user_browser_session: "user_browser",
  user_browser_tab_action: "user_browser",
  end_user_browser_session: "user_browser",
});

export interface ToolGroupSelection {
  /** True when --tools is "standard" (or its old name "all") or omitted: the standard groups, not the restricted groups. */
  readonly all: boolean;
  /** Active groups, in canonical order. */
  readonly groups: readonly ToolGroup[];
  /** Where the selection came from. */
  readonly source: "default" | "cli" | "env";
}

const VALID_GROUPS_TEXT = [...TOOL_GROUPS, "standard"].join(", ") + " (all is the old name for standard)";

function freeze_selection(all: boolean, groups: readonly ToolGroup[], source: ToolGroupSelection["source"]): ToolGroupSelection {
  return Object.freeze({ all, groups: Object.freeze([...groups]), source });
}

export const DEFAULT_TOOL_GROUPS: ToolGroupSelection = freeze_selection(true, STANDARD_TOOL_GROUPS, "default");

function is_group(name: string): name is ToolGroup {
  return (TOOL_GROUPS as readonly string[]).includes(name);
}

/** Parse and validate a comma-separated group list. Throws a clear error for empty or unknown lists. */
export function parse_tool_groups(raw: string, label: string, source: ToolGroupSelection["source"]): ToolGroupSelection {
  const parts = raw.split(",").map((part) => part.trim().toLowerCase()).filter((part) => part.length > 0);
  if (parts.length === 0) {
    throw new Error(`${label} is empty: name at least one tool group. Valid groups: ${VALID_GROUPS_TEXT}`);
  }
  const unknown = parts.filter((part) => part !== "standard" && part !== "all" && !is_group(part));
  if (unknown.length > 0) {
    throw new Error(`${label} names unknown tool group${unknown.length > 1 ? "s" : ""} ${unknown.map((u) => `'${u}'`).join(", ")}. Valid groups: ${VALID_GROUPS_TEXT}`);
  }
  const all = parts.includes("standard") || parts.includes("all");
  const chosen = TOOL_GROUPS.filter((group) => parts.includes(group) || (all && (STANDARD_TOOL_GROUPS as readonly string[]).includes(group)));
  return freeze_selection(all, chosen, source);
}

/** Resolve the startup selection: CLI --tools overrides BCM_TOOLS, which overrides BROWSER_COMPANION_TOOLS; default "standard". */
export function resolve_tool_groups(cli_value: string | undefined, env: NodeJS.ProcessEnv = process.env): ToolGroupSelection {
  if (cli_value !== undefined) return parse_tool_groups(cli_value, "--tools", "cli");
  if (env.BCM_TOOLS !== undefined) return parse_tool_groups(env.BCM_TOOLS, "BCM_TOOLS", "env");
  if (env.BROWSER_COMPANION_TOOLS !== undefined) return parse_tool_groups(env.BROWSER_COMPANION_TOOLS, "BROWSER_COMPANION_TOOLS", "env");
  return DEFAULT_TOOL_GROUPS;
}

/**
 * Whether a tool is loaded.
 * Always-loaded tools stay reachable. An unmapped tool is loaded only when every group is active,
 * so a new tool is never silently exposed to a narrower selection; the unit test fails if any
 * registered tool is unmapped.
 */
export function is_tool_loaded(tool_name: string, selection: ToolGroupSelection): boolean {
  if (ALWAYS_LOADED_TOOLS.includes(tool_name)) return true;
  const group = Object.prototype.hasOwnProperty.call(TOOL_GROUP_BY_TOOL, tool_name) ? TOOL_GROUP_BY_TOOL[tool_name] : undefined;
  if (group === undefined) return TOOL_GROUPS.every((known) => selection.groups.includes(known));
  return selection.groups.includes(group);
}

export function disabled_tool_message(tool_name: string, selection: ToolGroupSelection): string {
  const group = Object.prototype.hasOwnProperty.call(TOOL_GROUP_BY_TOOL, tool_name) ? TOOL_GROUP_BY_TOOL[tool_name] : undefined;
  const belongs = group ? ` (group '${group}')` : "";
  return `tool '${tool_name}' is disabled by --tools configuration${belongs}; loaded groups: ${selection.groups.join(",")}`;
}

export interface ReplayStepGroupCheck {
  readonly allowed: boolean;
  readonly tool: string;
  readonly group?: ToolGroup;
  readonly message?: string;
}

/**
 * AG-CR-111 / AG-CR-112: replay_script must refuse a step whose tool group is not loaded.
 * MR !15 calls this before running each step, passing the step's action (a tool name such as "fill_form").
 */
export function check_replay_step_tool_group(step_action: string, selection: ToolGroupSelection): ReplayStepGroupCheck {
  const group = Object.prototype.hasOwnProperty.call(TOOL_GROUP_BY_TOOL, step_action) ? TOOL_GROUP_BY_TOOL[step_action] : undefined;
  if (is_tool_loaded(step_action, selection)) return Object.freeze({ allowed: true, tool: step_action, ...(group ? { group } : {}) });
  return Object.freeze({
    allowed: false,
    tool: step_action,
    ...(group ? { group } : {}),
    message: `replay step '${step_action}' is disabled by --tools configuration${group ? ` (group '${group}')` : ""}; loaded groups: ${selection.groups.join(",")}`,
  });
}

/** Status block for browser_status. */
export function format_tool_groups_status(selection: ToolGroupSelection, registered_tools: readonly string[]): Record<string, unknown> {
  const loaded = registered_tools.filter((name) => is_tool_loaded(name, selection));
  const per_group: Record<string, number> = {};
  for (const group of TOOL_GROUPS) per_group[group] = registered_tools.filter((name) => TOOL_GROUP_BY_TOOL[name] === group).length;
  return {
    standard: selection.all,
    all: selection.all, // old name, kept for compatibility
    active: [...selection.groups],
    restricted_groups: [...RESTRICTED_TOOL_GROUPS],
    always_loaded: [...ALWAYS_LOADED_TOOLS],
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

// ---------- MCP request filtering (public transport path) ----------

type JsonRpcMessage = {
  jsonrpc?: string;
  id?: string | number;
  method?: string;
  params?: { name?: unknown };
  result?: { tools?: { name: string }[] };
};

interface TransportLike {
  onmessage?: (message: JsonRpcMessage, extra?: unknown) => void;
  send: (message: unknown, options?: unknown) => Promise<void>;
}

interface RegisteringServer {
  registerTool: (name: string, ...rest: unknown[]) => unknown;
}

const registered_names_by_server = new WeakMap<object, Set<string>>();

/**
 * Record every tool name passed to registerTool. Call once, before the first tool is registered.
 * This uses the public registerTool method rather than SDK-internal fields.
 */
export function track_registered_tools(mcp_server: object): void {
  const holder = mcp_server as RegisteringServer;
  const names = new Set<string>();
  registered_names_by_server.set(mcp_server, names);
  const original_register = holder.registerTool.bind(mcp_server);
  holder.registerTool = (name: string, ...rest: unknown[]) => {
    names.add(name);
    return original_register(name, ...rest);
  };
}

/** Names of the tools registered on a server (used for status counts). */
export function registered_tool_names(mcp_server: object): readonly string[] {
  return Object.freeze([...(registered_names_by_server.get(mcp_server) ?? [])]);
}

/**
 * Freeze the loaded tool set on one MCP server. Call after the last tool registration.
 *
 * The filter wraps the public Transport passed to server.connect():
 * - a tools/call for a registered tool outside the loaded groups is answered with isError: true
 *   and never reaches the SDK handler;
 * - a tools/list response omits tools outside the loaded groups.
 * Unknown tool names are passed through, so the SDK returns its normal "not found" error.
 */
export function apply_tool_group_filter(mcp_server: { server: object }, selection: ToolGroupSelection): void {
  const registered = registered_names_by_server.get(mcp_server) ?? new Set<string>();
  const protocol = mcp_server.server as { connect: (transport: TransportLike) => Promise<void> };
  const original_connect = protocol.connect.bind(protocol);
  protocol.connect = (transport: TransportLike) => original_connect(wrap_transport(transport, selection, registered));
}

function wrap_transport(transport: TransportLike, selection: ToolGroupSelection, registered: ReadonlySet<string>): TransportLike {
  const list_request_ids = new Set<string | number>();
  return new Proxy(transport, {
    get(target, property) {
      if (property === "send") {
        return async (message: JsonRpcMessage, options?: unknown) => {
          if (message && message.id !== undefined && list_request_ids.delete(message.id) && Array.isArray(message.result?.tools)) {
            const filtered = {
              ...message,
              result: { ...message.result, tools: message.result!.tools!.filter((tool) => is_tool_loaded(tool.name, selection)) },
            };
            return target.send(filtered, options);
          }
          return target.send(message, options);
        };
      }
      const value = Reflect.get(target, property, target);
      return typeof value === "function" ? value.bind(target) : value;
    },
    set(target, property, value) {
      if (property === "onmessage" && typeof value === "function") {
        const handler = value as (message: JsonRpcMessage, extra?: unknown) => void;
        target.onmessage = (message, extra) => {
          if (message && typeof message === "object" && message.method === "tools/list" && message.id !== undefined) {
            list_request_ids.add(message.id);
          }
          if (message && typeof message === "object" && message.method === "tools/call" && message.id !== undefined) {
            const name = message.params?.name;
            if (typeof name === "string" && registered.has(name) && !is_tool_loaded(name, selection)) {
              void target.send({
                jsonrpc: "2.0",
                id: message.id,
                result: { isError: true, content: [{ type: "text", text: disabled_tool_message(name, selection) }] },
              });
              return;
            }
          }
          handler(message, extra);
        };
        return true;
      }
      return Reflect.set(target, property, value, target);
    },
  });
}
