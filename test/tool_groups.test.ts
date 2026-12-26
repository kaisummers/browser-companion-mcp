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

const expected_for = (groups: string[], all_names: string[]) =>
  all_names.filter((name) => groups.includes(TOOL_GROUP_BY_TOOL[name])).sort();

test("default 'all' loads every registered tool, and every registered tool is mapped to a group", async () => {
  const mcp = await connect([]);
  try {
    const names = await mcp.names();
    assert.ok(names.length >= 36, `expected the full tool set, got ${names.length}`);
    const unmapped = names.filter((name) => TOOL_GROUP_BY_TOOL[name] === undefined);
    assert.deepEqual(unmapped, [], "every registered tool must belong to a tool group");
    for (const name of Object.keys(TOOL_GROUP_BY_TOOL)) assert.ok(names.includes(name), `mapped tool ${name} is registered`);
    for (const group of Object.values(TOOL_GROUP_BY_TOOL)) assert.ok((TOOL_GROUPS as readonly string[]).includes(group));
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
  const base = await connect([]);
  const all_names = await base.names();
  await base.close();
  for (const [spec, groups] of [
    ["core", ["core"]],
    ["core,forms", ["core", "forms"]],
    ["core,debug", ["core", "debug"]],
    ["display", ["display"]],
    ["forms,debug,display", ["forms", "debug", "display"]],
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
  const base = await connect([]);
  const total = (await base.names()).length;
  const all_status = JSON.parse((await base.call("browser_status")).text) as { tool_groups: Record<string, unknown> };
  await base.close();
  assert.equal(all_status.tool_groups.all, true);
  assert.deepEqual(all_status.tool_groups.active, ["core", "forms", "debug", "display"]);
  assert.equal(all_status.tool_groups.loaded_tool_count, total);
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
  assert.throws(() => loadConfig(parseArgs(["--tools", "core,nope"]), {}), /unknown tool group 'nope'.*Valid groups: core, forms, debug, display, all/);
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
  const base = await connect([]);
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
  assert.match(help.stdout, /--tools <groups\|all>/);
});
