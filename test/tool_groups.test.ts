// AG-CR-111: startup tool groups (--tools / BCM_TOOLS / BROWSER_COMPANION_TOOLS).
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { loadConfig, parseArgs } from "../src/config.js";
import { createServer } from "../src/server.js";
import {
  TOOL_GROUPS,
  TOOL_GROUP_BY_TOOL,
  approximate_tokens,
  is_tool_loaded,
  parse_tool_groups,
  resolve_tool_groups,
  check_replay_step_tool_group,
} from "../src/tool_groups.js";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), "bcm-toolgroups-"));

interface Connected {
  client: Client;
  names: () => Promise<string[]>;
  definitions: () => Promise<{ name: string }[]>;
  call: (name: string, args?: Record<string, unknown>) => Promise<{ isError: boolean; text: string }>;
  close: () => Promise<void>;
}

async function connect(args: string[], env: NodeJS.ProcessEnv = {}): Promise<Connected> {
  const config = loadConfig({ ...parseArgs(args), profileDir: tmp(), port: 0 }, { BROWSER_COMPANION_HEADLESS: "1", ...env });
  const { server, companion } = createServer(config);
  const [client_transport, server_transport] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: "tool-groups-test", version: "0" });
  await Promise.all([server.connect(server_transport), client.connect(client_transport)]);
  return {
    client,
    definitions: async () => (await client.listTools()).tools as { name: string }[],
    names: async () => (await client.listTools()).tools.map((t) => t.name).sort(),
    call: async (name, args = {}) => {
      const result = (await client.callTool({ name, arguments: args })) as { isError?: boolean; content: { type: string; text?: string }[] };
      return { isError: result.isError === true, text: result.content.map((c) => c.text ?? "").join("\n") };
    },
    close: async () => {
      await client.close();
      companion.disconnectAll();
    },
  };
}

const ALWAYS = ["end_user_browser_session"];
const expected_for = (groups: string[], registered_names: string[]) =>
  registered_names.filter((name) => ALWAYS.includes(name) || groups.includes(TOOL_GROUP_BY_TOOL[name])).sort();

async function registered_names(): Promise<string[]> {
  const mcp = await connect(["--tools", "all,network_mock,user_browser"]);
  try {
    return await mcp.names();
  } finally {
    await mcp.close();
  }
}

test("default 'all' loads the standard groups but not restricted groups, and every registered tool is mapped", async () => {
  const registered = await registered_names();
  const mcp = await connect([]);
  try {
    const names = await mcp.names();
    assert.ok(registered.length >= 44, `expected the full tool set, got ${registered.length}`);
    const unmapped = registered.filter((name) => TOOL_GROUP_BY_TOOL[name] === undefined);
    assert.deepEqual(unmapped, [], "every registered tool must belong to a tool group");
    for (const group of Object.values(TOOL_GROUP_BY_TOOL)) assert.ok((TOOL_GROUPS as readonly string[]).includes(group));
    assert.deepEqual(names, expected_for(["core", "forms", "debug", "display"], registered));
    for (const restricted of ["add_network_mock", "list_network_mocks", "clear_network_mocks", "request_user_browser_session", "user_browser_tab_action"]) {
      assert.ok(registered.includes(restricted), restricted);
      assert.ok(!names.includes(restricted), `${restricted} is restricted and not loaded by default`);
    }
    assert.ok(names.includes("end_user_browser_session"), "end_user_browser_session is always loaded");
    assert.ok(names.includes("find_element"));
    assert.ok(names.includes("set_emulation"));
  } finally {
    await mcp.close();
  }
  const explicit_all = await connect(["--tools", "all"]);
  const base = await connect([]);
  try {
    assert.deepEqual(await explicit_all.names(), await base.names());
  } finally {
    await explicit_all.close();
    await base.close();
  }
});

test("tools/list matches the chosen groups: core, core,forms, core,debug, display", async () => {
  const all_names = await registered_names();
  for (const [spec, groups] of [
    ["core", ["core"]],
    ["core,forms", ["core", "forms"]],
    ["core,debug", ["core", "debug"]],
    ["display", ["display"]],
    ["forms,debug,display", ["forms", "debug", "display"]],
    ["network_mock", ["network_mock"]],
    ["core,user_browser", ["core", "user_browser"]],
    ["all,network_mock", ["core", "forms", "debug", "display", "network_mock"]],
  ] as [string, string[]][]) {
    const mcp = await connect(["--tools", spec]);
    try {
      assert.deepEqual(await mcp.names(), expected_for(groups, all_names), spec);
    } finally {
      await mcp.close();
    }
  }
});

test("tools/call fails closed for a tool outside the loaded groups", async () => {
  const mcp = await connect(["--tools", "core"]);
  try {
    const refused = await mcp.call("evaluate_page", { expression: "1+1" });
    assert.equal(refused.isError, true);
    assert.match(refused.text, /tool 'evaluate_page' is disabled by --tools configuration/);
    // Refusal happens before argument validation, so bad arguments cannot reveal or run the tool.
    const refused_bad_args = await mcp.call("fill_form", { nonsense: true });
    assert.equal(refused_bad_args.isError, true);
    assert.match(refused_bad_args.text, /tool 'fill_form' is disabled by --tools configuration/);
    const recording = await mcp.call("recording", { action: "status" });
    assert.equal(recording.isError, true);
    assert.match(recording.text, /disabled by --tools configuration/);
    // Unknown tools keep the normal error, not the disabled message.
    const unknown = await mcp.call("no_such_tool");
    assert.equal(unknown.isError, true);
    assert.doesNotMatch(unknown.text, /disabled by --tools/);
    // A loaded tool still runs.
    const status = await mcp.call("browser_status");
    assert.equal(status.isError, false);
  } finally {
    await mcp.close();
  }

  const debug = await connect(["--tools", "core,debug"]);
  try {
    const forms = await debug.call("upload_file", { selector: "input", paths: ["x"] });
    assert.equal(forms.isError, true);
    assert.match(forms.text, /tool 'upload_file' is disabled by --tools configuration/);
  } finally {
    await debug.close();
  }
});

test("browser_status reports the active tool groups and loaded tool count", async () => {
  const total = (await registered_names()).length;
  const base = await connect([]);
  const all_status = JSON.parse((await base.call("browser_status")).text) as { tool_groups: Record<string, unknown> };
  await base.close();
  assert.equal(all_status.tool_groups.all, true);
  assert.deepEqual(all_status.tool_groups.active, ["core", "forms", "debug", "display"]);
  assert.equal(all_status.tool_groups.loaded_tool_count, (await (async () => { const m = await connect([]); try { return (await m.names()).length; } finally { await m.close(); } })()));
  assert.equal(all_status.tool_groups.registered_tool_count, total);
  assert.equal(all_status.tool_groups.fixed_at_startup, true);

  const mcp = await connect(["--tools", "core,forms"]);
  try {
    const listed = (await mcp.names()).length;
    const status = JSON.parse((await mcp.call("browser_status")).text) as { tool_groups: Record<string, unknown> };
    assert.equal(status.tool_groups.all, false);
    assert.deepEqual(status.tool_groups.active, ["core", "forms"]);
    assert.equal(status.tool_groups.source, "cli");
    assert.equal(status.tool_groups.loaded_tool_count, listed);
    assert.equal(status.tool_groups.registered_tool_count, total);
  } finally {
    await mcp.close();
  }
});

test("unknown or empty group lists are rejected with the valid group names", () => {
  assert.throws(() => loadConfig(parseArgs(["--tools", "core,nope"]), {}), /unknown tool group 'nope'.*Valid groups: core, forms, debug, display, network_mock, user_browser, standard/);
  assert.throws(() => loadConfig(parseArgs(["--tools", "core,nope"]), {}), /unknown tool group/);
  assert.throws(() => loadConfig({}, { BCM_TOOLS: "everything" }), /BCM_TOOLS names unknown tool group 'everything'/);
  assert.throws(() => loadConfig(parseArgs(["--tools", ""]), {}), /--tools is empty/);
  assert.throws(() => loadConfig(parseArgs(["--tools", " , "]), {}), /--tools is empty/);
  assert.throws(() => loadConfig({}, { BROWSER_COMPANION_TOOLS: "" }), /BROWSER_COMPANION_TOOLS is empty/);
  assert.throws(() => parseArgs(["--tools"]), /Missing value for --tools/);
});

test("CLI --tools overrides env, BCM_TOOLS overrides BROWSER_COMPANION_TOOLS, default is all", () => {
  assert.equal(loadConfig({}, {}).tool_groups?.all, true);
  assert.equal(loadConfig({}, {}).tool_groups?.source, "default");
  const env_long = resolve_tool_groups(undefined, { BROWSER_COMPANION_TOOLS: "display" });
  assert.deepEqual([...env_long.groups], ["display"]);
  const env_short = resolve_tool_groups(undefined, { BCM_TOOLS: "forms", BROWSER_COMPANION_TOOLS: "display" });
  assert.deepEqual([...env_short.groups], ["forms"]);
  const cli = loadConfig(parseArgs(["--tools=core,debug"]), { BCM_TOOLS: "display" }).tool_groups!;
  assert.deepEqual([...cli.groups], ["core", "debug"]);
  assert.equal(cli.source, "cli");
  // CLI wins even when the env value is invalid.
  assert.deepEqual([...loadConfig(parseArgs(["--tools", "core"]), { BCM_TOOLS: "bogus" }).tool_groups!.groups], ["core"]);
  // Case, spaces and duplicates are normalised; "all" anywhere means all.
  assert.deepEqual([...parse_tool_groups(" Core , core,FORMS ", "--tools", "cli").groups], ["core", "forms"]);
  assert.equal(parse_tool_groups("core,all", "--tools", "cli").all, true);
});

test("the selection is frozen at startup and no tool can change it", async () => {
  const selection = parse_tool_groups("core", "--tools", "cli");
  assert.ok(Object.isFrozen(selection));
  assert.ok(Object.isFrozen(selection.groups));
  assert.throws(() => {
    (selection as { all: boolean }).all = true;
  });
  assert.throws(() => {
    (selection.groups as string[]).push("debug");
  });
  assert.equal(is_tool_loaded("evaluate_page", selection), false);

  const env: NodeJS.ProcessEnv = { BCM_TOOLS: "core" };
  const config = loadConfig({ profileDir: tmp(), port: 0 }, env);
  env.BCM_TOOLS = "all";
  assert.equal(config.tool_groups?.all, false, "later env changes do not widen the selection");

  const mcp = await connect(["--tools", "core"]);
  try {
    // Try to enable debug through tool arguments; the refusal must stay.
    await mcp.call("browser_status", { tools: "all" });
    const refused = await mcp.call("evaluate_page", { expression: "1", tools: "all", groups: ["debug"] });
    assert.equal(refused.isError, true);
    assert.match(refused.text, /disabled by --tools configuration/);
    assert.ok(!(await mcp.names()).includes("evaluate_page"));
  } finally {
    await mcp.close();
  }
});

test("approximate token costs are computed from the real tools/list definitions", async () => {
  const base = await connect(["--tools", "all,network_mock,user_browser"]);
  try {
    const definitions = await base.definitions();
    const costs: Record<string, { tools: number; tokens: number }> = {};
    for (const group of TOOL_GROUPS) {
      const tools = definitions.filter((tool) => TOOL_GROUP_BY_TOOL[tool.name] === group);
      costs[group] = { tools: tools.length, tokens: approximate_tokens(tools) };
    }
    costs.all = { tools: definitions.length, tokens: approximate_tokens(definitions) };
    console.log("AG_CR_111_TOKEN_COSTS " + JSON.stringify(costs));
    assert.equal(approximate_tokens(definitions), Math.ceil(JSON.stringify(definitions).length / 4));
  } finally {
    await base.close();
  }
});

test("the server process refuses an unknown --tools group at startup", () => {
  const profile = tmp();
  const result = spawnSync(process.execPath, [path.join(ROOT, "bin", "browser-companion-mcp"), "--tools", "core,bogus"], {
    env: { ...process.env, BROWSER_COMPANION_PROFILE_DIR: profile, BROWSER_COMPANION_PORT: "0" },
    encoding: "utf8",
    timeout: 20000,
  });
  assert.equal(result.status, 1);
  assert.match(result.stderr, /unknown tool group 'bogus'/);
  const help = spawnSync(process.execPath, [path.join(ROOT, "bin", "browser-companion-mcp"), "--help"], { encoding: "utf8", timeout: 20000 });
  assert.match(help.stdout, /--tools <groups\|standard>/);
});

test("restricted groups load only when named, and end_user_browser_session stays reachable", async () => {
  const core = await connect(["--tools", "core"]);
  try {
    const names = await core.names();
    assert.ok(names.includes("end_user_browser_session"));
    assert.ok(!names.includes("request_user_browser_session"));
    const ended = await core.call("end_user_browser_session", {});
    assert.doesNotMatch(ended.text, /disabled by --tools configuration/);
    const request = await core.call("request_user_browser_session", {});
    assert.equal(request.isError, true);
    assert.match(request.text, /tool 'request_user_browser_session' is disabled by --tools configuration/);
    const mock = await core.call("add_network_mock", {});
    assert.equal(mock.isError, true);
    assert.match(mock.text, /tool 'add_network_mock' is disabled by --tools configuration/);
  } finally {
    await core.close();
  }

  const mocks = await connect(["--tools", "network_mock"]);
  try {
    const names = await mocks.names();
    assert.ok(names.includes("add_network_mock"));
    assert.ok(names.includes("list_network_mocks"));
    assert.ok(names.includes("clear_network_mocks"));
    assert.ok(names.includes("end_user_browser_session"));
    assert.ok(!names.includes("click"));
  } finally {
    await mocks.close();
  }
});

test("tools from other open MRs are mapped ahead of merge", () => {
  assert.equal(TOOL_GROUP_BY_TOOL.save_pdf, "forms");
  assert.equal(TOOL_GROUP_BY_TOOL.performance_trace, "debug");
  assert.equal(TOOL_GROUP_BY_TOOL.audit_page, "debug");
  assert.equal(TOOL_GROUP_BY_TOOL.set_throttling, "debug");
  assert.equal(TOOL_GROUP_BY_TOOL.record_script, "debug");
  assert.equal(TOOL_GROUP_BY_TOOL.replay_script, "debug");
});

test("replay step check refuses a step whose tool group is disabled", () => {
  const core = parse_tool_groups("core", "--tools", "cli");
  assert.equal(check_replay_step_tool_group("click", core).allowed, true);
  const fill = check_replay_step_tool_group("fill_form", core);
  assert.equal(fill.allowed, false);
  assert.equal(fill.group, "forms");
  assert.match(fill.message ?? "", /replay step 'fill_form' is disabled by --tools configuration/);
  const all = parse_tool_groups("all", "--tools", "cli");
  assert.equal(check_replay_step_tool_group("fill_form", all).allowed, true);
  assert.equal(check_replay_step_tool_group("not_a_tool", core).allowed, false);
});

test("disabled-tool refusals do not use SDK-internal request handlers", async () => {
  const source = fs.readFileSync(path.join(ROOT, "src", "tool_groups.ts"), "utf8");
  assert.doesNotMatch(source, /_requestHandlers/);
  assert.doesNotMatch(source, /_registeredTools/);
  const mcp = await connect(["--tools", "core"]);
  try {
    const refused = await mcp.call("evaluate_page", { expression: "1+1" });
    assert.equal(refused.isError, true);
    assert.match(refused.text, /^tool 'evaluate_page' is disabled by --tools configuration/);
    const listed = await mcp.names();
    assert.ok(!listed.includes("evaluate_page"));
    assert.ok(listed.includes("click"));
  } finally {
    await mcp.close();
  }
});

test("default standard and its old name all behave the same", async () => {
  assert.deepEqual([...resolve_tool_groups(undefined, {}).groups], ["core", "forms", "debug", "display"]);
  for (const suffix of ["", ",network_mock", ",user_browser", ",network_mock,user_browser"]) {
    assert.deepEqual(
      parse_tool_groups("standard" + suffix, "--tools", "cli"),
      parse_tool_groups("all" + suffix, "--tools", "cli"),
    );
  }
  for (const name of ["standard", "all"]) {
    assert.deepEqual([...resolve_tool_groups(undefined, { BCM_TOOLS: name }).groups], ["core", "forms", "debug", "display"]);
    assert.deepEqual([...resolve_tool_groups(undefined, { BROWSER_COMPANION_TOOLS: name }).groups], ["core", "forms", "debug", "display"]);
  }
  const connections = await Promise.all([connect([]), connect(["--tools", "standard"]), connect(["--tools", "all"])]);
  try {
    const base = await connections[0].definitions();
    assert.equal(base.length, 41); // standard set plus record_script and replay_script
    for (const mcp of connections) {
      assert.deepEqual(await mcp.definitions(), base);
      const names = await mcp.names();
      assert.ok(names.includes("end_user_browser_session"));
      for (const restricted of ["add_network_mock", "request_user_browser_session"]) {
        assert.ok(!names.includes(restricted));
        const refused = await mcp.call(restricted, {});
        assert.equal(refused.isError, true);
        assert.match(refused.text, /disabled by --tools configuration/);
      }
      const status = JSON.parse((await mcp.call("browser_status")).text) as { tool_groups: Record<string, unknown> };
      assert.equal(status.tool_groups.standard, true);
      assert.equal(status.tool_groups.all, true);
    }
  } finally {
    for (const mcp of connections) await mcp.close();
  }
});
