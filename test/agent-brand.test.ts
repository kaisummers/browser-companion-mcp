import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { resolveAgentBrand, pickAgentLabel, sanitizeAgentName, DEFAULT_AGENT_LABEL, agentCallStore } from "../src/agent-brand.js";
import { applyCompanionPrefix, stripCompanionPrefix, formatTitlePrefix, titlePrefixGuardScript } from "../src/labels.js";
import { ensureBotCursorScript } from "../src/cursor.js";
import { parseArgs, loadConfig } from "../src/config.js";
import { Companion } from "../src/companion.js";
import { relayFrameAgentName } from "../src/relay.js";
import { startHttpServer } from "../src/http.js";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");

test("agent brand mapping for known harness clientInfo names", () => {
  const cases: [string, string][] = [
    ["grok-bot", "Grok"], ["Grok Bot", "Grok"], ["grokbot-cli", "Grok"], ["main-grok-bot", "Grok"],
    ["cursor-vscode", "Cursor"], ["Cursor", "Cursor"],
    ["claude-desktop", "Claude"], ["claude-code", "Claude"], ["claude-ai", "Claude"],
    ["windsurf", "Windsurf"], ["codeium-windsurf", "Windsurf"],
    ["vscode-copilot", "Copilot"], ["Visual Studio Code", "Copilot"], ["copilot", "Copilot"],
    ["chatgpt", "ChatGPT"], ["openai-mcp", "ChatGPT"],
    ["codex", "Codex"], ["codex-mcp-client", "Codex"],
    ["gemini-cli", "Gemini"], ["antigravity", "Gemini"],
    ["cline", "Cline"], ["roo-code", "Roo"], ["opencode", "OpenCode"], ["aider", "Aider"],
    ["continue", "Continue"], ["zed", "Zed"], ["goose", "Goose"], ["kiro", "Kiro"],
  ];
  for (const [raw, brand] of cases) assert.equal(resolveAgentBrand(raw), brand, raw);
});

test("agent brand sanitization, truncation and empty fallback", () => {
  assert.equal(resolveAgentBrand("<script>alert(1)</script>"), "alert(1)");
  assert.equal(resolveAgentBrand("<b>My</b> Bot"), "My Bot");
  assert.equal(resolveAgentBrand("a<b"), "ab");
  assert.equal(resolveAgentBrand("Foo\n\tBar\u0000Baz"), "Foo Bar Baz");
  assert.equal(resolveAgentBrand("  spaced   out  "), "spaced out");
  assert.equal(resolveAgentBrand("abcdefghijklmnopqrstuvwxyz"), "abcdefghijklmnop");
  assert.equal(resolveAgentBrand("123456789012345\u{1f600}xyz"), "123456789012345\u{1f600}");
  assert.equal(resolveAgentBrand("<script>cursor-vscode</script>"), "Cursor");
  for (const empty of ["", "   ", "\n\t", "<b></b>", "<>", undefined, null]) {
    assert.equal(resolveAgentBrand(empty as string | undefined | null), undefined, JSON.stringify(empty));
  }
  assert.equal(sanitizeAgentName("<i>x</i>"), "x");
  assert.equal(pickAgentLabel({}), DEFAULT_AGENT_LABEL);
  assert.equal(pickAgentLabel({ paramName: "  ", headerName: "<>" }), "Agent");
});

test("agent label precedence: param > header > clientInfo > config > Agent", () => {
  const all = { paramName: "cline", headerName: "windsurf", clientInfoName: "claude-code", configName: "gemini-cli" };
  assert.equal(pickAgentLabel(all), "Cline");
  assert.equal(pickAgentLabel({ ...all, paramName: undefined }), "Windsurf");
  assert.equal(pickAgentLabel({ ...all, paramName: undefined, headerName: undefined }), "Claude");
  assert.equal(pickAgentLabel({ configName: all.configName }), "Gemini");
  assert.equal(pickAgentLabel({}), "Agent");
  assert.equal(pickAgentLabel({ ...all, paramName: "<b></b>" }), "Windsurf");
  assert.equal(pickAgentLabel({ clientInfoName: "My Custom Harness" }), "My Custom Harnes");
});

test("--agent-name flag and BCM_AGENT_NAME env", () => {
  assert.equal(parseArgs(["--agent-name", "Grok Bot"]).agentName, "Grok Bot");
  assert.equal(parseArgs(["--agent-name=Cursor"]).agentName, "Cursor");
  assert.equal(loadConfig({ agentName: "Claude" }, {}).agentName, "Claude");
  assert.equal(loadConfig({}, { BCM_AGENT_NAME: "windsurf" }).agentName, "windsurf");
  assert.equal(loadConfig({}, {}).agentName, undefined);
  assert.equal(loadConfig({}, {}).label, "Agent");
});

test("cursor script renders label via textContent only (no HTML injection)", () => {
  const evil = '</script><img src=x onerror=alert(1)>"' + String.fromCharCode(39, 96);
  const script = ensureBotCursorScript(evil);
  assert.ok(script.includes("badge.textContent = " + JSON.stringify(evil)));
  assert.ok(!script.includes("innerHTML"));
  assert.ok(ensureBotCursorScript().includes('badge.textContent = "Agent"'));
  const created: any[] = [];
  const mk = () => { const el: any = { style: {}, children: [], setAttribute() {}, appendChild(c: any) { this.children.push(c); }, textContent: "" }; created.push(el); return el; };
  const doc: any = { getElementById: () => null, createElement: mk, createElementNS: mk, documentElement: mk(), body: null };
  const win: any = {};
  new Function("document", "window", "return " + script)(doc, win);
  const badge = created.find((e) => e.id === "__bcm-bot-cursor-badge");
  assert.equal(badge.textContent, evil);
});

test("companion cursor label follows precedence and keeps custom --label as fallback", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-brand-"));
  const mk = (extra: Record<string, string>) => new Companion(loadConfig({}, { BROWSER_COMPANION_PROFILE_DIR: dir, ...extra }));
  const c = mk({});
  assert.equal(c.cursorLabel(), "Agent");
  agentCallStore.run({ clientInfoName: "claude-code" }, () => assert.equal(c.cursorLabel(), "Claude"));
  agentCallStore.run({ clientInfoName: "claude-code", headerName: "windsurf" }, () => assert.equal(c.cursorLabel(), "Windsurf"));
  agentCallStore.run({ clientInfoName: "claude-code", sessionParamName: "grok-bot" }, () => assert.equal(c.cursorLabel(), "Grok"));
  c.setTabAgentName("T1", "roo-code");
  agentCallStore.run({ clientInfoName: "claude-code", headerName: "windsurf" }, () => {
    assert.equal(c.cursorLabel("T1"), "Roo");
    assert.equal(c.cursorLabel("T2"), "Windsurf");
  });
  agentCallStore.run({ paramName: "zed", clientInfoName: "claude-code" }, () => assert.equal(c.cursorLabel("T1"), "Zed"));
  const cfg = mk({ BCM_AGENT_NAME: "kiro" });
  assert.equal(cfg.cursorLabel(), "Kiro");
  agentCallStore.run({ clientInfoName: "gemini-cli" }, () => assert.equal(cfg.cursorLabel(), "Gemini"));
  const custom = mk({ BROWSER_COMPANION_LABEL: "MyBot" });
  assert.equal(custom.cursorLabel(), "MyBot");
  agentCallStore.run({ clientInfoName: "cursor-vscode" }, () => assert.equal(custom.cursorLabel(), "Cursor"));
});

test("relay frame agent name extraction", () => {
  assert.equal(relayFrameAgentName({ type: "mcp_request", agentName: "Grok" }), "Grok");
  assert.equal(relayFrameAgentName({ type: "mcp_request", headers: { "X-Agent-Name": "Cursor" } }), "Cursor");
  assert.equal(relayFrameAgentName({ type: "mcp_request" }), undefined);
});

test("tab title label uses the agent brand unless --label was explicitly set", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-brand-"));
  const mk = (extra: Record<string, string>) => new Companion(loadConfig(parseArgs(extra.ARGS ? extra.ARGS.split(" ") : []), { BROWSER_COMPANION_PROFILE_DIR: dir, ...extra }));
  const c = mk({});
  assert.equal(c.tabLabel(), "Agent");
  agentCallStore.run({ clientInfoName: "claude-code" }, () => assert.equal(c.tabLabel(), "Claude"));
  agentCallStore.run({ clientInfoName: "cursor-vscode" }, () => assert.equal(formatTitlePrefix({ label: c.tabLabel() }), "[Cursor]"));
  const explicit = mk({ ARGS: "--label Agent" });
  assert.equal(explicit.config.labelExplicit, true);
  agentCallStore.run({ clientInfoName: "claude-code" }, () => assert.equal(explicit.tabLabel(), "Agent"));
  const custom = mk({ BROWSER_COMPANION_LABEL: "MyBot" });
  agentCallStore.run({ clientInfoName: "claude-code" }, () => assert.equal(custom.tabLabel(), "MyBot"));
  assert.equal(loadConfig({}, {}).labelExplicit, false);
  // Prefixes from an earlier label are stripped so brands never stack.
  assert.equal(applyCompanionPrefix("[Agent] Example", { label: "Claude", previousLabels: ["Agent"] }), "[Claude] Example");
  assert.equal(stripCompanionPrefix("[Cursor \u00b7 demo] [Agent] Example", ["Claude", "Cursor", "Agent"]), "Example");
  assert.ok(titlePrefixGuardScript({ label: "Claude", previousLabels: ["Agent"] }).includes("window.__bcmTitleStrip"));
});

type ToolOut = { value?: unknown; title?: string; labeledTitle?: string; targetId?: string };

async function stdioBadge(
  clientName: string,
  env: Record<string, string>,
  launchArgs: Record<string, unknown> = {},
  openArgs: Record<string, unknown> = {},
  cliArgs: string[] = [],
): Promise<{ badge: string; title: string }> {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-brand-stdio-"));
  const client = new Client({ name: clientName, version: "0.0.0" });
  const cleanEnv = { ...process.env, BROWSER_COMPANION_PROFILE_DIR: dir, BROWSER_COMPANION_PORT: "0", BROWSER_COMPANION_HEADLESS: "1", BCM_AGENT_NAME: "", ...env } as Record<string, string>;
  if (!env.BROWSER_COMPANION_LABEL) delete cleanEnv.BROWSER_COMPANION_LABEL;
  const transport = new StdioClientTransport({ command: process.execPath, args: [path.join(ROOT, "bin", "browser-companion-mcp"), "--browser", "/usr/bin/google-chrome", ...cliArgs], env: cleanEnv, stderr: "pipe" });
  await client.connect(transport);
  const call = async (name: string, args: Record<string, unknown> = {}): Promise<ToolOut> => {
    const r = (await client.callTool({ name, arguments: args })) as { isError?: boolean; content?: { type: string; text?: string }[] };
    const text = (r.content ?? []).filter((c) => c.type === "text").map((c) => c.text ?? "").join("\n");
    assert.ok(!r.isError, name + ": " + text);
    return JSON.parse(text) as ToolOut;
  };
  try {
    await call("launch_browser", { headless: true, ...launchArgs });
    const tab = await call("open_tab", { url: "https://example.com/", ...openArgs });
    await call("move_mouse", { targetId: tab.targetId, x: 30, y: 30 });
    const res = await call("evaluate_page", { targetId: tab.targetId, expression: "document.getElementById('__bcm-bot-cursor-badge').textContent + '|' + document.title" });
    const [badge, title] = String(res.value).split("|");
    return { badge, title };
  } finally {
    try { await call("stop_browser"); } catch { /* ignore */ }
    await client.close();
  }
}

test("stdio: cursor label and tab title auto-detect MCP clientInfo.name, honour BCM_AGENT_NAME, agentName params and explicit --label", { timeout: 240_000 }, async () => {
  let r = await stdioBadge("claude-code", {});
  assert.equal(r.badge, "Claude");
  assert.ok(/^\[Claude(?: · [^\]]+)?\] /.test(r.title), r.title);
  // Unknown client names are shown as sanitised plain text.
  r = await stdioBadge("bcm-test", {});
  assert.equal(r.badge, "bcm-test");
  assert.ok(/^\[bcm-test(?: · [^\]]+)?\] /.test(r.title), r.title);
  // clientInfo.name outranks BCM_AGENT_NAME, even when the client name is not a known brand.
  r = await stdioBadge("bcm-test", { BCM_AGENT_NAME: "grok-bot" });
  assert.equal(r.badge, "bcm-test");
  r = await stdioBadge("claude-code", { BCM_AGENT_NAME: "grok-bot" });
  assert.equal(r.badge, "Claude");
  r = await stdioBadge("claude-code", {}, { agentName: "windsurf" });
  assert.equal(r.badge, "Windsurf");
  assert.ok(/^\[Windsurf(?: · [^\]]+)?\] /.test(r.title), r.title);
  r = await stdioBadge("claude-code", {}, {}, { agentName: "<b>Zed</b>" });
  assert.equal(r.badge, "Zed");
  assert.ok(/^\[Zed(?: · [^\]]+)?\] /.test(r.title), r.title);
  // Explicit --label keeps the tab title, while the cursor still shows the detected brand.
  r = await stdioBadge("claude-code", {}, {}, {}, ["--label", "MyBot"]);
  assert.equal(r.badge, "Claude");
  assert.ok(/^\[MyBot(?: · [^\]]+)?\] /.test(r.title), r.title);
});

async function parseMcp(res: Response): Promise<{ result: { content?: { type: string; text?: string }[]; isError?: boolean } }> {
  const text = await res.text();
  if ((res.headers.get("content-type") ?? "").includes("text/event-stream")) {
    const line = text.split("\n").find((l) => l.startsWith("data:"));
    return line ? JSON.parse(line.slice(5)) : { result: {} };
  }
  return text ? JSON.parse(text) : { result: {} };
}

test("HTTP: X-Agent-Name header overrides MCP clientInfo.name for the cursor label and tab title", { timeout: 240_000 }, async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-brand-http-"));
  const handle = await startHttpServer(loadConfig({}, { BROWSER_COMPANION_PROFILE_DIR: dir, BROWSER_COMPANION_PORT: "0", BROWSER_COMPANION_HEADLESS: "1", BROWSER_COMPANION_BIN: "/usr/bin/google-chrome" }), { port: 0, authToken: "test-brand-http-token-1234567890", log: () => {} });
  let id = 0;
  const post = async (body: unknown, extra: Record<string, string> = {}, sid?: string) => {
    const res = await fetch(handle.url, {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json, text/event-stream", Authorization: `Bearer ${handle.authToken}`, ...(sid ? { "mcp-session-id": sid } : {}), ...extra },
      body: JSON.stringify(body),
    });
    return { res, json: await parseMcp(res) };
  };
  const tool = async (sid: string, name: string, args: Record<string, unknown> = {}, extra: Record<string, string> = {}): Promise<ToolOut> => {
    const { json } = await post({ jsonrpc: "2.0", id: ++id, method: "tools/call", params: { name, arguments: args } }, extra, sid);
    const text = (json.result.content ?? []).filter((c) => c.type === "text").map((c) => c.text ?? "").join("\n");
    assert.ok(!json.result.isError, name + ": " + text);
    return JSON.parse(text) as ToolOut;
  };
  const session = async (clientName: string) => {
    const { res } = await post({ jsonrpc: "2.0", id: ++id, method: "initialize", params: { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: clientName, version: "0" } } });
    const sid = res.headers.get("mcp-session-id")!;
    await post({ jsonrpc: "2.0", method: "notifications/initialized" }, {}, sid);
    return sid;
  };
  const look = async (sid: string, targetId: string, extra: Record<string, string> = {}) => {
    await tool(sid, "move_mouse", { targetId, x: 30, y: 30 }, extra);
    const r = await tool(sid, "evaluate_page", { targetId, expression: "document.getElementById('__bcm-bot-cursor-badge').textContent + '|' + document.title" }, extra);
    const [badge, title] = String(r.value).split("|");
    return { badge, title };
  };
  try {
    const a = await session("cursor-vscode");
    await tool(a, "launch_browser", { headless: true });
    const tabA = await tool(a, "open_tab", { url: "https://example.com/" });
    let r = await look(a, tabA.targetId!);
    assert.equal(r.badge, "Cursor");
    assert.ok(/^\[Cursor(?: · [^\]]+)?\] /.test(r.title), r.title);
    r = await look(a, tabA.targetId!, { "X-Agent-Name": "grok-bot" });
    assert.equal(r.badge, "Grok");
    assert.ok(/^\[Grok(?: · [^\]]+)?\] /.test(r.title), "brand switch must replace, not stack: " + r.title);
    r = await look(a, tabA.targetId!, { "x-agent-name": "<i>Windsurf</i>" });
    assert.equal(r.badge, "Windsurf");
    assert.ok(/^\[Windsurf(?: · [^\]]+)?\] /.test(r.title), r.title);
    r = await look(a, tabA.targetId!);
    assert.equal(r.badge, "Cursor");
    assert.ok(/^\[Cursor(?: · [^\]]+)?\] /.test(r.title), r.title);
    const b = await session("gemini-cli");
    const tabB = await tool(b, "open_tab", { url: "https://example.com/" });
    assert.equal((await look(b, tabB.targetId!)).badge, "Gemini");
    assert.equal((await look(a, tabA.targetId!)).badge, "Cursor");
    const tabC = await tool(a, "open_tab", { url: "https://example.com/", agentName: "roo-code" });
    r = await look(a, tabC.targetId!, { "X-Agent-Name": "claude" });
    assert.equal(r.badge, "Roo");
    assert.ok(/^\[Roo(?: · [^\]]+)?\] /.test(r.title), r.title);
  } finally {
    try { await handle.companion.stop(); } catch { /* ignore */ }
    await handle.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
