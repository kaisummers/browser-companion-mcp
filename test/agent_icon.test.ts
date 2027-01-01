import "./stub_launch_identity_gate.js";
import { fileURLToPath as stub_file_url } from "node:url";
process.env.NODE_OPTIONS = [process.env.NODE_OPTIONS, "--import=" + stub_file_url(new URL("./stub_launch_identity_gate.js", import.meta.url))].filter(Boolean).join(" ");
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import zlib from "node:zlib";
import crypto from "node:crypto";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { fileURLToPath } from "node:url";
import {
  decode_png,
  downscale_rgba,
  load_agent_icon_override,
  monogram_initials,
  monogram_color,
  resolve_agent_icon,
  agent_icon_script,
  agent_icon_status,
  MAX_AGENT_ICON_BYTES,
} from "../src/agent_icon.js";
import { parseArgs, loadConfig } from "../src/config.js";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");

function chunk(type: string, data: Buffer): Buffer {
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length);
  const body = Buffer.concat([Buffer.from(type, "latin1"), data]);
  const crc = Buffer.alloc(4);
  crc.writeUInt32BE(zlib.crc32(body) >>> 0);
  return Buffer.concat([len, body, crc]);
}

/** Minimal PNG encoder for tests: 8-bit RGBA or RGB, filter 0. */
function make_png(width: number, height: number, rgba_fill: [number, number, number, number], opts: { color_type?: number; interlace?: number } = {}): Buffer {
  const color_type = opts.color_type ?? 6;
  const channels = color_type === 2 ? 3 : 4;
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8;
  ihdr[9] = color_type;
  ihdr[12] = opts.interlace ?? 0;
  const rows: Buffer[] = [];
  for (let y = 0; y < height; y++) {
    const row = Buffer.alloc(1 + width * channels);
    for (let x = 0; x < width; x++) {
      for (let c = 0; c < channels; c++) row[1 + x * channels + c] = rgba_fill[c];
    }
    rows.push(row);
  }
  const sig = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  return Buffer.concat([sig, chunk("IHDR", ihdr), chunk("IDAT", zlib.deflateSync(Buffer.concat(rows))), chunk("IEND", Buffer.alloc(0))]);
}

test("AG-CR-119: monogram initials and stable colours per agent label", () => {
  assert.equal(monogram_initials("Grok"), "G");
  assert.equal(monogram_initials("Claude"), "C");
  assert.equal(monogram_initials("bcm-test"), "BT");
  assert.equal(monogram_initials("My Bot"), "MB");
  assert.equal(monogram_initials("<b>"), "B");
  assert.equal(monogram_initials("<>"), "?");
  assert.equal(monogram_color("Grok"), monogram_color("Grok"));
  assert.match(monogram_color("Claude"), /^hsl\(\d+ 62% 36%\)$/);
  const grok = resolve_agent_icon("Grok");
  const claude = resolve_agent_icon("Claude");
  assert.equal(grok.kind, "monogram");
  assert.equal(claude.kind, "monogram");
  assert.notDeepEqual(grok, claude);
});

test("AG-CR-119: PNG decoder reads RGBA pixels and downscales", () => {
  const d = decode_png(make_png(4, 2, [10, 200, 30, 255]));
  assert.equal(d.width, 4);
  assert.equal(d.height, 2);
  assert.deepEqual([...d.rgba.subarray(0, 4)], [10, 200, 30, 255]);
  const rgb = decode_png(make_png(3, 3, [1, 2, 3, 255], { color_type: 2 }));
  assert.deepEqual([...rgb.rgba.subarray(4, 8)], [1, 2, 3, 255]);
  const small = downscale_rgba(decode_png(make_png(256, 128, [9, 9, 9, 255])), 64);
  assert.equal(small.width, 64);
  assert.equal(small.height, 32);
  assert.deepEqual([...small.rgba.subarray(0, 4)], [9, 9, 9, 255]);
});

test("AG-CR-119: custom icon validation rejects non-PNG, oversize, bad CRC, interlaced, URLs and hash mismatch", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-agent-icon-unit-"));
  try {
    const good = path.join(dir, "good.png");
    fs.writeFileSync(good, make_png(16, 16, [255, 0, 0, 255]));
    const loaded = load_agent_icon_override(good);
    assert.equal(loaded.state, "loaded");
    if (loaded.state === "loaded") assert.equal(loaded.sha256, crypto.createHash("sha256").update(fs.readFileSync(good)).digest("hex"));

    const svg = path.join(dir, "evil.png");
    fs.writeFileSync(svg, '<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"><script>alert(1)</script></svg>');
    assert.equal(load_agent_icon_override(svg).state, "rejected");

    const html = path.join(dir, "page.png");
    fs.writeFileSync(html, "<img src=x onerror=alert(1)>");
    assert.equal(load_agent_icon_override(html).state, "rejected");

    const big = path.join(dir, "big.png");
    fs.writeFileSync(big, Buffer.concat([make_png(8, 8, [0, 0, 0, 255]), Buffer.alloc(MAX_AGENT_ICON_BYTES)]));
    assert.equal(load_agent_icon_override(big).state, "rejected");

    const wide = path.join(dir, "wide.png");
    fs.writeFileSync(wide, make_png(513, 4, [0, 0, 0, 255]));
    assert.equal(load_agent_icon_override(wide).state, "rejected");

    const bad_crc = Buffer.from(make_png(8, 8, [0, 0, 0, 255]));
    bad_crc[29] ^= 0xff;
    const crc_file = path.join(dir, "crc.png");
    fs.writeFileSync(crc_file, bad_crc);
    assert.equal(load_agent_icon_override(crc_file).state, "rejected");

    const interlaced = path.join(dir, "interlaced.png");
    fs.writeFileSync(interlaced, make_png(8, 8, [0, 0, 0, 255], { interlace: 1 }));
    assert.equal(load_agent_icon_override(interlaced).state, "rejected");

    assert.equal(load_agent_icon_override("https://example.com/icon.png").state, "rejected");
    assert.equal(load_agent_icon_override("data:image/png;base64,iVBORw0KGgo=").state, "rejected");
    assert.equal(load_agent_icon_override(path.join(dir, "missing.png")).state, "rejected");
    assert.equal(load_agent_icon_override(undefined).state, "none");

    const sha = crypto.createHash("sha256").update(fs.readFileSync(good)).digest("hex");
    assert.equal(load_agent_icon_override(good, sha).state, "loaded");
    assert.equal(load_agent_icon_override(good, "0".repeat(64)).state, "rejected");

    const rejected = load_agent_icon_override(svg);
    assert.equal(resolve_agent_icon("Agent", rejected, "Agent").kind, "monogram");
    assert.equal(resolve_agent_icon("Agent", loaded, "Agent").kind, "png");
    assert.equal(resolve_agent_icon("Grok", loaded, "Agent").kind, "monogram");
    const status = agent_icon_status(loaded);
    assert.equal(status.custom_icon, "loaded");
    assert.ok(!JSON.stringify(status).includes(dir));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("AG-CR-119: icon script draws on canvas in a closed shadow root and never embeds markup, URLs or data URIs", () => {
  const script = agent_icon_script(resolve_agent_icon("Claude"), "cursor");
  assert.ok(script.includes("mode: 'closed'"));
  assert.ok(!script.includes("innerHTML"));
  assert.ok(!script.includes("data:image"));
  assert.ok(!script.includes("<img"));
  assert.ok(!/https?:/.test(script));
  const handover = agent_icon_script(resolve_agent_icon("Grok"), "handover");
  assert.ok(handover.includes("__bcm_handover"));
});

test("AG-CR-119: --agent-icon and --agent-icon-sha256 flags and env", () => {
  const args = parseArgs(["--agent-icon", "/tmp/icon.png", "--agent-icon-sha256", "abc"]);
  assert.equal(args.agent_icon, "/tmp/icon.png");
  assert.equal(args.agent_icon_sha256, "abc");
  const cfg = loadConfig({}, { BCM_AGENT_ICON: " /tmp/a.png ", BCM_AGENT_ICON_SHA256: "ff" });
  assert.equal(cfg.agent_icon, "/tmp/a.png");
  assert.equal(cfg.agent_icon_sha256, "ff");
  assert.equal(loadConfig({}, {}).agent_icon, undefined);
});

type ToolOut = Record<string, any>;

async function with_stdio(
  client_name: string,
  env: Record<string, string>,
  fn: (call: (name: string, args?: Record<string, unknown>) => Promise<ToolOut>) => Promise<void>,
  browser = "/usr/bin/google-chrome",
): Promise<void> {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-agent-icon-"));
  const client = new Client({ name: client_name, version: "0.0.0" });
  const clean_env = { ...process.env, BROWSER_COMPANION_PROFILE_DIR: dir, BROWSER_COMPANION_PORT: "0", BROWSER_COMPANION_HEADLESS: "1", BCM_AGENT_NAME: "", BCM_AGENT_ICON: "", ...env } as Record<string, string>;
  delete clean_env.BROWSER_COMPANION_LABEL;
  const transport = new StdioClientTransport({ command: process.execPath, args: [path.join(ROOT, "bin", "browser-companion-mcp"), "--browser", browser], env: clean_env, stderr: "pipe" });
  await client.connect(transport);
  const call = async (name: string, args: Record<string, unknown> = {}): Promise<ToolOut> => {
    const r = (await client.callTool({ name, arguments: args })) as { isError?: boolean; content?: { type: string; text?: string }[] };
    const text = (r.content ?? []).filter((c) => c.type === "text").map((c) => c.text ?? "").join("\n");
    assert.ok(!r.isError, name + ": " + text);
    return JSON.parse(text) as ToolOut;
  };
  try {
    await fn(call);
  } finally {
    try { await call("stop_browser"); } catch { /* ignore */ }
    await client.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

const INSPECT = [
  "(() => {",
  "  const badge = document.getElementById('__bcm-bot-cursor-badge');",
  "  const cursor_root = document.getElementById('__bcm-bot-cursor');",
  "  const host = badge && badge.querySelector(':scope > [data-bcm-agent-icon-host=cursor]');",
  "  const banner = document.getElementById('__bcm_handover');",
  "  const bhost = banner && banner.shadowRoot ? banner.shadowRoot.querySelector('[data-bcm-agent-icon-host=handover]') : null;",
  "  const html = document.documentElement.outerHTML;",
  "  return JSON.stringify({",
  "    badge_text: badge ? badge.textContent : null,",
  "    cursor_visible: cursor_root ? cursor_root.style.visibility : null,",
  "    cursor_icon: Boolean(host),",
  "    cursor_icon_closed: host ? host.shadowRoot === null && host.children.length === 0 : null,",
  "    banner_present: Boolean(banner),",
  "    banner_icon: Boolean(bhost),",
  "    banner_icon_closed: bhost ? bhost.shadowRoot === null && bhost.children.length === 0 : null,",
  "    light_dom_canvas: document.querySelectorAll('canvas').length,",
  "    data_image_in_dom: html.indexOf('data:image/png') !== -1 || html.indexOf('data:image/webp') !== -1,",
  "    title: document.title,",
  "  });",
  "})()",
].join("\n");

async function inspect(call: (n: string, a?: Record<string, unknown>) => Promise<ToolOut>, targetId: string): Promise<ToolOut> {
  const r = await call("evaluate_page", { targetId, expression: INSPECT });
  return JSON.parse(String(r.value));
}

async function live_icon_flow(browser: string, label: string): Promise<void> {
  await with_stdio("claude-code", {}, async (call) => {
    await call("launch_browser", { headless: true });
    const tab = await call("open_tab", { url: "https://example.com/" });
    const id = tab.targetId as string;
    await call("move_mouse", { targetId: id, x: 40, y: 40 });
    let s = await inspect(call, id);
    assert.equal(s.badge_text, "Claude", label);
    assert.equal(s.cursor_icon, true, label + " cursor icon missing");
    assert.equal(s.cursor_icon_closed, true, label + " cursor icon not in a closed shadow root");
    assert.equal(s.light_dom_canvas, 0, label);
    assert.equal(s.data_image_in_dom, false, label);
    assert.ok(/^\[Claude(?: · [^\]]+)?\] /.test(s.title), s.title);

    await call("set_handover", { targetId: id, state: "working", message: "Please wait" });
    s = await inspect(call, id);
    assert.equal(s.banner_present, true, label);
    assert.equal(s.banner_icon, true, label + " banner icon missing");
    assert.equal(s.banner_icon_closed, true, label);

    await call("set_handover", { targetId: id, state: "your_turn" });
    s = await inspect(call, id);
    assert.equal(s.banner_icon, true, label + " your_turn banner icon missing");

    await call("set_handover", { targetId: id, state: "clear" });
    s = await inspect(call, id);
    assert.equal(s.banner_present, false, label + " banner not removed");
    assert.equal(s.banner_icon, false, label);

    await call("hide_cursor", { targetId: id });
    s = await inspect(call, id);
    assert.equal(s.cursor_visible, "hidden", label);

    const status = await call("browser_status");
    assert.equal(status.agent_icon.default, "monogram");
    assert.equal(status.agent_icon.custom_icon, "none");
  }, browser);
}

test("AG-CR-119: Chromium shows the agent monogram on the bot cursor and hand-over banner, and removes it with the banner", { timeout: 240_000 }, async () => {
  await live_icon_flow("/usr/bin/google-chrome", "chromium");
});

const firefox_bin = process.env.BCM_TEST_FIREFOX ?? "/workspace/bcsb-firefox-verify/ff/firefox/firefox";
test("AG-CR-119: Firefox shows the agent monogram on the bot cursor and hand-over banner", { timeout: 300_000, skip: !fs.existsSync(firefox_bin) && "Firefox not installed" }, async () => {
  await live_icon_flow(firefox_bin, "firefox");
});

test("AG-CR-119: custom PNG accepted for the default agent, invalid custom icon falls back and is reported", { timeout: 300_000 }, async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-agent-icon-png-"));
  const png = path.join(dir, "inhouse.png");
  fs.writeFileSync(png, make_png(32, 32, [0, 128, 255, 255]));
  try {
    await with_stdio("Agent", { BCM_AGENT_ICON: png }, async (call) => {
      await call("launch_browser", { headless: true });
      const tab = await call("open_tab", { url: "https://example.com/" });
      const id = tab.targetId as string;
      await call("move_mouse", { targetId: id, x: 40, y: 40 });
      await call("set_handover", { targetId: id, state: "working" });
      const s = await inspect(call, id);
      assert.equal(s.badge_text, "Agent");
      assert.equal(s.cursor_icon, true);
      assert.equal(s.cursor_icon_closed, true);
      assert.equal(s.banner_icon, true);
      assert.equal(s.data_image_in_dom, false);
      const status = await call("browser_status");
      assert.equal(status.agent_icon.custom_icon, "loaded");
    });

    const bad = path.join(dir, "bad.png");
    fs.writeFileSync(bad, '<svg onload="alert(1)"></svg>');
    await with_stdio("claude-code", { BCM_AGENT_ICON: bad }, async (call) => {
      await call("launch_browser", { headless: true });
      const tab = await call("open_tab", { url: "https://example.com/" });
      const id = tab.targetId as string;
      await call("move_mouse", { targetId: id, x: 40, y: 40 });
      const s = await inspect(call, id);
      assert.equal(s.badge_text, "Claude");
      assert.equal(s.cursor_icon, true);
      assert.equal(s.cursor_icon_closed, true);
      const status = await call("browser_status");
      assert.equal(status.agent_icon.custom_icon, "rejected");
    });
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
