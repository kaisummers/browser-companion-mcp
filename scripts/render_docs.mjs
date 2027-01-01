#!/usr/bin/env node
// Render marked docs regions from dist/release-manifest.json (AG-CR-259).
// Region: <!-- bcm:generated:NAME --> ... <!-- /bcm:generated -->
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const manifest = JSON.parse(fs.readFileSync(path.join(root, "dist", "release-manifest.json"), "utf8"));

const START = /<!-- bcm:generated:([a-z0-9_-]+) -->/g;
const END = "<!-- /bcm:generated -->";

const spec = manifest.npm_install_spec;
const version = manifest.version;
const tag = manifest.npm_dist_tag;
const tools = manifest.tools.count;
const helper = manifest.gnome_helper_version;
const bearer = manifest.flags.http_bearer_required_on_loopback
  ? "required, including on 127.0.0.1"
  : "not required on loopback";

function esc(s) {
  return String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

function cell_text(cell) {
  if (cell && typeof cell === "object") {
    const bits = [cell.status, "source: " + cell.source];
    if (cell.tested_on) bits.push("tested " + cell.tested_on);
    return bits.join("; ");
  }
  return String(cell ?? "");
}

const table_legend = "Each cell is the support status, then where that status comes from: `build` means it was derived from the detection code, `human_tested` means a person tested it on the given date, and `not_tested` means it was not derived and has not been tested.";

function md_table() {
  const rows = manifest.support_table.map((r) => "| " + [r.browser, r.engine, cell_text(r.linux), cell_text(r.macos), cell_text(r.windows)].join(" | ") + " |");
  return ["| Browser | Engine | Linux | macOS | Windows |", "| --- | --- | --- | --- | --- |", ...rows, "", table_legend].join("\n");
}

function html_table() {
  const rows = manifest.support_table.map((r) => "          <tr><td>" + esc(r.browser) + "</td><td>" + esc(r.engine) + "</td><td>" + esc(cell_text(r.linux)) + "</td><td>" + esc(cell_text(r.macos)) + "</td><td>" + esc(cell_text(r.windows)) + "</td></tr>");
  return ["      <table>", "        <thead><tr><th>Browser</th><th>Engine</th><th>Linux</th><th>macOS</th><th>Windows</th></tr></thead>", "        <tbody>", ...rows, "        </tbody>", "      </table>", "      <p>" + esc(table_legend.replace(/`/g, "")) + "</p>"].join("\n");
}

function firefox_json() {
  return [
    "{",
    '  "mcpServers": {',
    '    "browser-companion": {',
    '      "command": "npx",',
    '      "args": ["-y", "' + spec + '", "--browser", "firefox", "--allowed-browsers", "firefox"]',
    "    }",
    "  }",
    "}",
  ].join("\n");
}

function firefox_config_md() {
  return [
    "Firefox is not picked automatically when it is the operating system's default browser. Select it explicitly:",
    "",
    "```json",
    firefox_json(),
    "```",
  ].join("\n");
}

function firefox_config_html() {
  return [
    "      <p>Firefox is not picked automatically when it is the operating system's default browser. Select it explicitly:</p>",
    '      <div class="code-wrap"><pre><code>' + esc(firefox_json()) + "</code></pre></div>",
  ].join("\n");
}

function cmd_html(c) {
  return '      <div class="code-wrap"><pre><code>' + esc(c) + "</code></pre></div>";
}

function getting_started_md() {
  return [
    "## Getting started",
    "",
    "Each block below is one copy-paste command chain. Browser Companion MCP by rippleweave.com, version " + version + ".",
    "",
    "**Install from npm**",
    "```bash",
    "npx -y " + spec,
    "```",
    "",
    "**Local mode over stdio (Cursor, Claude Desktop and other desktop clients)** — add this to the client's MCP config:",
    "```json",
    "{",
    '  "mcpServers": {',
    '    "browser-companion": {',
    '      "command": "npx",',
    '      "args": ["-y", "' + spec + '"]',
    "    }",
    "  }",
    "}",
    "```",
    "",
    "**Firefox (WebDriver BiDi, explicit selection)**",
    firefox_config_md(),
    "",
    "**Local mode over HTTP (loopback, bearer token " + bearer + ")**",
    "```bash",
    'export BCM_AUTH_TOKEN="$(openssl rand -base64 32)" && npx -y ' + spec + " --http --http-port 3847",
    "```",
    "The client calls `http://127.0.0.1:3847/mcp` with `Authorization: Bearer $BCM_AUTH_TOKEN`.",
    "",
    "**Relay mode with end-to-end encryption (remote clients)** — store the relay token in your keyring once, then:",
    "```bash",
    'export BCM_RELAY_TOKEN="$(secret-tool lookup service browser-companion-mcp account relay)" && npx -y ' + spec + " --relay wss://your-relay.example/connect --e2ee --e2ee-peer-pubkey <client-pubkey>",
    "```",
    "",
    "**GNOME Shell helper v" + helper + " on GNOME Wayland (bottom-of-stack background windows, click-to-focus unpin, PID-only matching, `set_window_stack`)**",
    "```bash",
    "npx -y " + spec + " install-gnome-helper",
    "```",
    "Then log out of the desktop and log back in once (no reboot). GNOME Shell on Wayland loads new extensions when the session starts.",
    "",
    "**See every option**",
    "```bash",
    "npx -y " + spec + " --help",
    "```",
    "",
    "**Optional: install from source**",
    "```bash",
    "git clone <repository-url> browser-companion-mcp && cd browser-companion-mcp && npm install && npm run build && npm test",
    "```",
  ].join("\n");
}

function getting_started_html() {
  return [
    "      <h2>Getting Started &amp; How to Install</h2>",
    "      <p>Each box is one copy-paste command chain. Browser Companion MCP by rippleweave.com, version " + version + ".</p>",
    "      <h3>Install from npm</h3>",
    cmd_html("npx -y " + spec),
    "      <h3>Local mode over stdio</h3>",
    "      <p>Desktop clients such as Cursor and Claude Desktop start the companion themselves. Point the client's MCP config at <code>npx -y " + spec + "</code>.</p>",
    "      <h3>Firefox (WebDriver BiDi, explicit selection)</h3>",
    firefox_config_html(),
    "      <h3>Local mode over HTTP (loopback, bearer token " + bearer + ")</h3>",
    cmd_html('export BCM_AUTH_TOKEN="$(openssl rand -base64 32)" && npx -y ' + spec + " --http --http-port 3847"),
    "      <p>The client calls <code>http://127.0.0.1:3847/mcp</code> with <code>Authorization: Bearer &lt;token&gt;</code>.</p>",
    "      <h3>Relay mode with end-to-end encryption</h3>",
    cmd_html('export BCM_RELAY_TOKEN="$(secret-tool lookup service browser-companion-mcp account relay)" && npx -y ' + spec + " --relay wss://your-relay.example/connect --e2ee --e2ee-peer-pubkey <client-pubkey>"),
    "      <h3>GNOME Shell helper v" + helper + " on GNOME Wayland</h3>",
    cmd_html("npx -y " + spec + " install-gnome-helper"),
    "      <p>Then log out of the desktop and log back in once (no reboot), because GNOME Shell on Wayland loads new extensions when the session starts.</p>",
    "      <h3>See every option</h3>",
    cmd_html("npx -y " + spec + " --help"),
    "      <h3>Optional: install from source</h3>",
    cmd_html("git clone <repository-url> browser-companion-mcp && cd browser-companion-mcp && npm install && npm run build && npm test"),
  ].join("\n");
}

const blocks = {
  "replay-source": (html) => {
    const url = "https://github.com/kaisummers/browser-companion-mcp/tree/v0.6.0-beta.1";
    return html
      ? '<a href="' + url + '">the public source repository (v0.6.0-beta.1)</a>'
      : "[the public source repository (v0.6.0-beta.1)](" + url + ")";
  },
  "human-check-introduced-version": () => "0.5.0",
  version: () => version,
  "npm-tag": () => tag,
  "install-spec": () => spec,
  "tool-count": () => String(tools),
  "gnome-helper-version": () => "v" + helper,
  "http-bearer": () => bearer,
  "support-table": (html) => (html ? html_table() : md_table()),
  "firefox-config": (html) => (html ? firefox_config_html() : firefox_config_md()),
  install: (html) => html
    ? [
        "      <p>Install from npm with <code>npx</code>. This release is published under the <code>" + tag + "</code> tag:</p>",
        cmd_html("npx -y " + spec),
        "      <p>Optional, later: build from source.</p>",
        cmd_html("git clone <repository-url> browser-companion-mcp && cd browser-companion-mcp && npm install && npm run build"),
      ].join("\n")
    : [
        "Install from npm with `npx`. This release is published under the `" + tag + "` tag:",
        "",
        "```bash",
        "npx -y " + spec,
        "```",
        "",
        "Optional, later: build from source.",
        "",
        "```bash",
        "git clone <repository-url> browser-companion-mcp",
        "cd browser-companion-mcp",
        "npm install",
        "npm run build",
        "```",
      ].join("\n"),
  "getting-started": (html) => (html ? getting_started_html() : getting_started_md()),
};

// Tool-group counts and token estimates come from the release manifest (BCM-CR-043).
const group_summaries = [
  ...manifest.tool_groups.groups.map((g) => [g.name, { count: g.tools.length, approximate_tokens: g.approximate_tokens }]),
  ["standard", manifest.tool_groups.standard],
  ["every", manifest.tool_groups.every_group],
];
for (const [name, summary] of group_summaries) {
  if (!summary) continue;
  const key = "tool-group-" + name.replaceAll("_", "-");
  Object.defineProperty(blocks, key + "-count", { value: () => String(summary.count), enumerable: true });
  if (summary.approximate_tokens !== undefined) {
    Object.defineProperty(blocks, key + "-tokens", { value: () => String(summary.approximate_tokens), enumerable: true });
  }
}

export function render_text(text, html, file) {
  let out = "";
  let i = 0;
  START.lastIndex = 0;
  let m;
  while ((m = START.exec(text))) {
    const end = text.indexOf(END, m.index);
    if (end < 0) throw new Error(file + ": unclosed generated region " + m[1]);
    const fn = blocks[m[1]];
    if (!fn) throw new Error(file + ": unknown generated region " + m[1]);
    const line_start = text.lastIndexOf("\n", m.index - 1) + 1;
    const inline = text.slice(line_start, m.index).trim() !== "";
    const body = fn(html);
    out += text.slice(i, m.index) + m[0] + (inline ? body : "\n" + body + "\n") + END;
    i = end + END.length;
    START.lastIndex = i;
  }
  return out + text.slice(i);
}

function walk(dir, acc = []) {
  for (const name of fs.readdirSync(dir)) {
    const p = path.join(dir, name);
    if (fs.statSync(p).isDirectory()) walk(p, acc);
    else if (/\.(md|html)$/.test(name)) acc.push(p);
  }
  return acc;
}

const is_main = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (is_main) {
  const files = [path.join(root, "README.md"), ...walk(path.join(root, "docs"))];
  let changed = 0;
  for (const file of files) {
    const before = fs.readFileSync(file, "utf8");
    if (!before.includes("<!-- bcm:generated:")) continue;
    const after = render_text(before, file.endsWith(".html"), path.relative(root, file));
    if (after !== before) {
      fs.writeFileSync(file, after);
      changed++;
    }
  }
  console.log("rendered docs regions in " + changed + " file(s)");
}
