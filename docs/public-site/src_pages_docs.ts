import type { Env } from "../config.ts";
import { isStagingEnv } from "../config.ts";
import { renderPage, escapeHtml } from "../layout.ts";

/**
 * browser-companion-mcp documentation.
 * Every flag, env var, tool and behaviour below is verified against
 * browser-companion-mcp v0.2.0 src/ (released; later unreleased work is marked as unreleased) (config.ts, server.ts, privacy.ts, http.ts, relay.ts, e2ee.ts, extension/)
 * and the a.genticly.com gateway (gateway/src/).
 */

export const DOC_ROUTES = [
  { path: "/docs", label: "Docs Home" },
  { path: "/docs/browser-companion-mcp", label: "Quickstart & Clients" },
  { path: "/docs/browser-companion-mcp/tldr", label: "TLDR" },
  { path: "/docs/browser-companion-mcp/transports", label: "Transports" },
  { path: "/docs/browser-companion-mcp/tools", label: "Tools & Features" },
  { path: "/docs/browser-companion-mcp/troubleshooting", label: "Troubleshooting" },
] as const;

export const MCP_TOOLS = [
  "browser_status", "list_browsers", "launch_browser", "stop_browser", "open_tab", "list_owned_tabs", "focus_tab",
  "navigate_tab", "close_tab", "close_tabs_by_tag", "close_all_owned_tabs", "wait_for_privacy_release",
  "click", "drag", "hide_cursor", "set_tab_working", "move_mouse", "scroll", "type_text", "press_key",
  "evaluate_page", "extract_page", "screenshot_tab",
] as const;

interface Ctx {
  relayWs: string;
  relayHttps: string;
  envName: string;
  keyPrefix: string;
}

function ctxFor(env: Env): Ctx {
  const staging = isStagingEnv(env);
  const host = staging ? "testing-a.genticly.com" : "a.genticly.com";
  return {
    relayWs: "wss://" + host + "/api/v1/ksdm/browser-companion-mcp",
    relayHttps: "https://" + host + "/api/v1/ksdm/browser-companion-mcp",
    envName: staging ? "Beta (staging)" : "Production",
    keyPrefix: staging ? "gen_test_" : "gen_live_",
  };
}

function pre(code: string): string {
  return "<pre><code>" + escapeHtml(code) + "</code></pre>";
}

function subnav(path: string): string {
  return (
    '<nav class="docs-nav" aria-label="Documentation">' +
    DOC_ROUTES.map(
      (r) =>
        '<a class="badge ' + (r.path === path ? "badge-green" : "badge-slate") + '" href="' + r.path + '"' +
        (r.path === path ? ' aria-current="page"' : "") + ">" + escapeHtml(r.label) + "</a>",
    ).join("\n") +
    "</nav>"
  );
}

function pager(path: string): string {
  const i = DOC_ROUTES.findIndex((r) => r.path === path);
  const prev = i > 0 ? DOC_ROUTES[i - 1] : undefined;
  const next = i >= 0 && i < DOC_ROUTES.length - 1 ? DOC_ROUTES[i + 1] : undefined;
  return (
    '<nav class="docs-pager section" aria-label="Previous and next documentation page">' +
    (prev ? '<a class="btn btn-secondary" href="' + prev.path + '">&larr; ' + escapeHtml(prev.label) + "</a>" : "<span></span>") +
    (next ? '<a class="btn btn-secondary" href="' + next.path + '">' + escapeHtml(next.label) + " &rarr;</a>" : "<span></span>") +
    "</nav>"
  );
}

function toc(items: [string, string][]): string {
  return (
    '<nav class="docs-toc" aria-label="On this page"><strong>On this page:</strong> ' +
    items.map(([id, label]) => '<a href="#' + id + '">' + escapeHtml(label) + "</a>").join(" &middot; ") +
    "</nav>"
  );
}

/**
 * Inline <code> wrapping rules (mobile):
 * - Short single tokens (flags, package names, identifiers) never split: CSS white-space: nowrap.
 * - Long URLs / route strings keep the single-line ellipsis chip + title (inherited from the base code rule).
 * - Multi-word inline code (commands, headers, error text) wraps only BETWEEN words: each word is wrapped in
 *   a nowrap span, so "--http" or "browser-companion-mcp" inside a phrase never breaks at its hyphen.
 */
const LONG_ROUTE = /^(?:wss?|https?):\/\//;

function inlineCode(html: string): string {
  const parts = html.split(/(<pre>[\s\S]*?<\/pre>)/);
  return parts
    .map((part, i) => {
      if (i % 2 === 1) return part;
      return part.replace(/<code>([^<]*)<\/code>/g, (_m, text: string) => {
        const plain = text.replace(/&[a-z]+;|&#\d+;/g, "x");
        if (/\s/.test(text.trim())) {
          const words = text.trim().split(/\s+/).map((w) => '<span class="code-word">' + w + "</span>").join(" ");
          return '<code class="code-phrase">' + words + "</code>";
        }
        if (LONG_ROUTE.test(plain) || plain.length > 40) {
          return '<code class="code-truncate" title="' + text.replace(/"/g, "&quot;") + '">' + text + "</code>";
        }
        return "<code>" + text + "</code>";
      });
    })
    .join("");
}

function page(env: Env, url: URL, path: string, title: string, description: string, body: string): Response {
  return renderPage(env, url, {
    title,
    description,
    path,
    bodyHtml: inlineCode(subnav(path) + body + pager(path)),
  });
}

function hostsNote(c: Ctx): string {
  return (
    '<div class="alert alert-info"><strong>Environment URLs.</strong> You are viewing the ' + escapeHtml(c.envName) +
    " portal. Beta relay: <code>wss://testing-a.genticly.com/api/v1/ksdm/browser-companion-mcp</code> (keys start <code>gen_test_</code>). " +
    "Production relay: <code>wss://a.genticly.com/api/v1/ksdm/browser-companion-mcp</code> (keys start <code>gen_live_</code>). " +
    "A key only works on the environment that issued it.</div>"
  );
}

// ---------------------------------------------------------------- /docs
export function handleDocsIndex(env: Env, url: URL): Response {
  const c = ctxFor(env);
  const body = `
    <section class="hero">
      <div class="eyebrow">Documentation</div>
      <h1>a.genticly.com developer documentation</h1>
      <p class="page-lead">Welcome! <strong>a.genticly.com</strong> is an AI agent API &amp; MCP gateway platform: a secure front door that lets AI assistants use tools and services &mdash; including a browser on your own computer &mdash; without you handing over passwords or opening ports on your firewall. New here? Start with the plain-English overview below; the technical detail is layered underneath when you want it.</p>
    </section>

    <section class="section" id="overview">
      <h2>What is a.genticly.com &amp; MCP?</h2>
      <p>AI assistants are great at reading, writing and reasoning, but on their own they cannot click around a website, fill in a form, or talk to your own tools. <strong>MCP</strong> (the <em>Model Context Protocol</em>) is an open standard that gives an AI assistant a tidy, agreed way to use outside tools &mdash; think of it as a universal plug socket between the assistant and the things it can do.</p>
      <p><strong>a.genticly.com</strong> is the gateway that sits in the middle of that connection. It checks who is calling (with an API key), applies fair-use limits, and passes each request along to the right tool or hosted service. It is built so that the sensitive parts stay where they belong: on your side.</p>
      <h3>The problem it solves</h3>
      <ul class="check-list">
        <li><strong>No handing over passwords.</strong> When a page asks for a login, a verification code or a bot check, the local companion steps aside and lets <em>you</em> do it (the &ldquo;local padlock privacy stand-off&rdquo;).</li>
        <li><strong>No opening firewall ports.</strong> Your computer connects <em>outwards</em> to a.genticly.com, so nothing on your network needs to be exposed to the internet.</li>
        <li><strong>No surprises about what the assistant can touch.</strong> The assistant can only control browser tabs it opened itself &mdash; never the tabs you opened.</li>
      </ul>
      <h3>How the pieces fit together</h3>
      <ol class="docs-flow-plain">
        <li><strong>Your AI assistant</strong> (Claude Desktop, Cursor, Grok Bot or any MCP client) decides it needs a tool and sends a request.</li>
        <li><strong>The a.genticly.com gateway</strong> checks the API key, applies rate limits, and relays the request. It keeps requests in memory only &mdash; no payload storage and no content logs.</li>
        <li><strong>Your local tool or hosted service</strong> does the work &mdash; for example <code>browser-companion-mcp</code>, a small program on your machine that drives a dedicated browser window &mdash; and sends the answer back the same way.</li>
      </ol>
      <p class="muted">In short: <em>your AI assistant &harr; a.genticly.com gateway &harr; your local tool or hosted service.</em> If your assistant and your tool run on the same computer, you can skip the gateway entirely &mdash; the <a href="/docs/browser-companion-mcp/transports#choose">Transport Modes</a> guide explains when that makes sense.</p>
    </section>

    <section class="section" id="learning-path">
      <h2>Your learning path</h2>
      <p>Each step builds on the one before, from &ldquo;what is this?&rdquo; to the full reference.</p>
      <ol class="docs-steps">
        <li><a href="/docs#overview"><strong>1. Plain-English overview</strong></a><span>What a.genticly.com and MCP are, and how the pieces fit together. (You are here.)</span></li>
        <li><a href="/docs/browser-companion-mcp#install"><strong>2. Guided Quickstart</strong></a><span>From zero to a working browser assistant, step by step, with the commands to run and what to check if something fails.</span></li>
        <li><a href="/docs/browser-companion-mcp#cursor"><strong>3. Client Setup</strong></a><span>Copy-paste configuration for Claude Desktop, Cursor, Grok Bot and generic MCP clients.</span></li>
        <li><a href="/docs/browser-companion-mcp/transports#choose"><strong>4. Transport Modes &mdash; which mode should I choose?</strong></a><span>Local <code>stdio</code>, self-hosted <code>--http</code>, or the <code>--relay</code> through a.genticly.com, explained in plain English before the flags.</span></li>
        <li><a href="/docs/browser-companion-mcp/tools#privacy"><strong>5. Privacy &amp; Security</strong></a><span>What end-to-end encryption (<code>e2ee_v1</code>) and the local padlock privacy stand-off actually do, in everyday language.</span></li>
        <li><a href="/docs/browser-companion-mcp/tools#tools"><strong>6. Full Tool Reference</strong></a><span>All ${MCP_TOOLS.length} tools &mdash; lifecycle, tabs, navigation, reading pages, input and privacy &mdash; with parameters and examples.</span></li>
        <li><a href="/docs/browser-companion-mcp/troubleshooting"><strong>7. Troubleshooting</strong></a><span>Common symptoms, what causes them, and the exact fix.</span></li>
      </ol>
    </section>

    <section class="section">
      <h2>Platform</h2>
      <div class="grid grid-3">
        <div class="card" id="getting-started">
          <h3>Getting started</h3>
          <p class="muted"><a href="/register">Get a free API key</a> &mdash; it is your assistant&rsquo;s pass for the gateway. Then call a governed route under <code>/api/v1/&lt;owner&gt;/&lt;application&gt;</code> with <code>Authorization: Bearer &lt;key&gt;</code>. See the <a href="/services">AI agent integrations</a>.</p>
        </div>
        <div class="card" id="api-keys">
          <h3>API keys &amp; auth</h3>
          <p class="muted">Keys are shown once, stored only as SHA-256 hashes, scoped to an owner/application route, and revocable instantly from <a href="/register">/register</a>. Details: <a href="/docs/browser-companion-mcp/tools#keys">API keys, auth &amp; secret hygiene</a>.</p>
        </div>
        <div class="card" id="rate-limits">
          <h3>Rate limits &amp; errors</h3>
          <p class="muted">The free tier allows 1,000 requests per day and 30 requests per minute burst (<a href="/pricing">pricing</a>). See <a href="/docs/browser-companion-mcp/tools#limits">rate limits &amp; quotas</a> and <a href="/docs/browser-companion-mcp/troubleshooting">troubleshooting</a> for <code>401</code>, <code>403</code> and <code>429</code> responses.</p>
        </div>
      </div>
    </section>
    <section class="section">
      <h2>Flagship integration: browser-companion-mcp</h2>
      <p><code>browser-companion-mcp</code> is the first flagship integration on the platform: an open-source (MIT) MCP server that lets an AI assistant drive a dedicated browser window on your computer. Here is the command that starts it locally:</p>
      ${pre("npx -y browser-companion-mcp")}
      <div class="grid grid-2">
        <div class="card card-accent">
          <span class="badge badge-green">Start here</span>
          <h3><a href="/docs/browser-companion-mcp">Quickstart &amp; Client Setup</a></h3>
          <p class="muted">Install and run it, check that it works, and copy-paste configs for Claude Desktop, Cursor, Grok Bot, and generic MCP clients.</p>
        </div>
        <div class="card">
          <span class="badge badge-slate">3 modes</span>
          <h3><a href="/docs/browser-companion-mcp/transports">Transport Modes</a></h3>
          <p class="muted">Which mode should you choose? A plain-English comparison of local <code>stdio</code>, direct self-hosted <code>--http</code>, and plug-and-play <code>--relay</code>, with optional end-to-end encryption (<code>e2ee_v1</code>).</p>
        </div>
        <div class="card">
          <span class="badge badge-slate">${MCP_TOOLS.length} tools</span>
          <h3><a href="/docs/browser-companion-mcp/tools">Tools &amp; Feature Reference</a></h3>
          <p class="muted">All ${MCP_TOOLS.length} MCP tools explained with their parameters, plus the local padlock privacy stand-off, tab ownership, the Tab Groups helper, API keys and quotas.</p>
        </div>
        <div class="card">
          <span class="badge badge-slate">Help</span>
          <h3><a href="/docs/browser-companion-mcp/troubleshooting">Troubleshooting &amp; Help</a></h3>
          <p class="muted">Common errors and exact fixes: relay close code <code>4001</code>, HTTP <code>401</code>/<code>403</code>, <code>429</code>, E2EE pinning, privacy stand-off.</p>
        </div>
      </div>
    </section>
    <section class="section">
      <h2>Endpoints</h2>
      ${hostsNote(c)}
      <ul class="check-list">
        <li>Service guide: <a href="/services/browser-companion-mcp">/services/browser-companion-mcp</a></li>
        <li>Get or revoke an API key: <a href="/register">/register</a></li>
        <li>Open-source package: <a href="https://gitlab.com/kjsdigitalmedia/browser-companion-mcp">gitlab.com/kjsdigitalmedia/browser-companion-mcp</a> (MIT, vendor-neutral)</li>
      </ul>
    </section>`;
  return page(env, url, "/docs", "Developer Docs: AI Agent Gateway & MCP", "Developer documentation for the a.genticly.com AI agent gateway: API keys, rate limits, relay endpoints, and integration guides for browser-companion-mcp.", body);
}

// ---------------------------------------------------------------- quickstart
export function handleDocsQuickstart(env: Env, url: URL): Response {
  const c = ctxFor(env);
  const body = `
<section class="hero">
      <div class="eyebrow">browser-companion-mcp &middot; Quickstart</div>
      <h1>Quickstart &amp; client setup</h1>
      <p class="page-lead"><code>browser-companion-mcp</code> gives an AI assistant safe, tab-owned control of a dedicated local browser over a loopback debug connection. Released <strong>v0.2.0</strong> drives Chromium-family browsers (Brave, Chrome, Chromium, Edge) over the Chrome DevTools Protocol (CDP). This page takes you from zero to a working setup, then shows the configuration for popular AI clients. You need Node.js 22 or newer and a supported browser.</p>
    </section>
    ${toc([["before", "Before you start"], ["install", "1. Install & run"], ["extension", "2. Tab Groups helper extension (automatic)"], ["first", "3. First steps for the assistant"], ["cursor", "Cursor (local stdio)"], ["claude", "Claude Desktop (local stdio)"], ["generic", "Grok Bot / generic MCP clients (local stdio)"], ["remote", "Remote setups"], ["versions", "Versions"]])}

    <div class="alert alert-info"><strong>In a hurry?</strong> Read the <a href="/docs/browser-companion-mcp/tldr">TLDR</a>: a one-page summary of these docs.</div>
    <section class="section" id="before">
    <h2>Before you start</h2>
    <p>In plain English: <code>browser-companion-mcp</code> is a small program that runs on <em>your</em> computer. Your AI assistant talks to it using MCP, and it opens and drives a separate browser that belongs to the assistant. It uses its own browser profile, so your everyday browser, bookmarks and logins are left alone.</p>
    <ul class="check-list">
    <li><strong>Node.js 22 or newer.</strong> Check with <code>node --version</code>. If the command is not found, install Node.js from nodejs.org first.</li>
    <li><strong>A Chromium-family browser</strong> such as Brave, Chrome, Chromium or Edge. (Firefox support is unreleased; see <a href="#versions">Versions</a>.)</li>
    <li><strong>An MCP client</strong>: the AI app that will use the browser, for example Claude Desktop, Cursor or Grok Bot.</li>
    <li><strong>An API key only if you use the relay.</strong> Running locally (<code>stdio</code> or <code>--http</code>) needs no account and no key. Keys are only needed for <code>--relay</code> through a.genticly.com (<a href="/register">get a free key</a>).</li>
    </ul>
    <p>Not sure whether to run it locally or through the relay? See <a href="/docs/browser-companion-mcp/transports#choose">which mode should I choose?</a></p>
    </section>
    <section class="section" id="install">
    <h2>1. Install &amp; run</h2>
    <p>Zero-install via <code>npx</code> (runs the local <code>stdio</code> MCP server):</p>
    <pre><code>npx -y browser-companion-mcp</code></pre>
    <p><strong>What you should see:</strong> the command downloads the package (the first run can take a little while) and then appears to sit there doing nothing. That is normal: in the default local mode it is waiting for your MCP client to talk to it over standard input and output. Press <code>Ctrl+C</code> to stop it, and let your AI client start it for you using one of the configurations below.</p>
    <p><strong>If something fails:</strong> <code>npx: command not found</code> or an error about the Node.js version means Node.js is missing or older than 22; check <code>node --version</code>. If the download fails, check your internet connection or proxy. More fixes are on the <a href="/docs/browser-companion-mcp/troubleshooting">Troubleshooting</a> page.</p>
    <p>Or install from source:</p>
    <pre><code>git clone https://gitlab.com/kjsdigitalmedia/browser-companion-mcp.git
    cd browser-companion-mcp
    npm install
    npm run build
    node bin/browser-companion-mcp --help</code></pre>
    <p>Optionally start the dedicated browser ahead of time with <code>browser-companion-launch</code> (<code>--status</code>, <code>--stop</code>, <code>--json</code>). The MCP server reconnects to it later using the same profile directory.</p>
    </section>
    <section class="section" id="extension">
    <h2>2. Tab Groups helper extension (automatic)</h2>
    <p>There is nothing for you to do here, and nothing to install from a web store. The package bundles a minimal unpacked MV3 extension (<code>extension/</code>, permissions <code>tabs</code> and <code>tabGroups</code> only; no host permissions, content scripts or network access). The companion loads it automatically with <code>--load-extension</code> when it launches the dedicated browser, which places owned tabs into a colored Tab Group. Use <code>--no-tab-groups</code> (or <code>BROWSER_COMPANION_TAB_GROUPS=0</code>) to disable it; owned tabs then keep their <code>[&lt;label&gt;]</code> title prefix.</p>
    </section>
    <section class="section" id="first">
    <h2>3. First steps for the assistant</h2>
    <p>Once the client is configured, you normally just ask your assistant in plain language, for example: <em>"Open https://example.com and tell me the page heading."</em> Behind the scenes the client calls <code>launch_browser</code> (or reuses a running companion browser), then <code>open_tab</code>, <code>extract_page</code>, <code>click</code>, <code>type_text</code> and so on. A dedicated browser opens with the assistant's tabs grouped and labelled. Only tabs opened via <code>open_tab</code> can be controlled.</p>
    <p><strong>If nothing happens:</strong> restart the AI client after editing its configuration, confirm the server shows up in the client's MCP server list, and see <a href="/docs/browser-companion-mcp/troubleshooting#browser">Browser &amp; CDP troubleshooting</a>.</p>
    </section>
    <section class="section" id="cursor">
    <h2>Cursor (local stdio)</h2>
    <p>Add to <code>.cursor/mcp.json</code> (project) or <code>~/.cursor/mcp.json</code>:</p>
    <pre><code>{
      "mcpServers": {
        "browser-companion": {
          "command": "npx",
          "args": ["-y", "browser-companion-mcp"],
          "env": {
            "BROWSER_COMPANION_LABEL": "Agent",
            "BROWSER_COMPANION_GROUP_COLOR": "blue"
          }
        }
      }
    }</code></pre>
    </section>
    <section class="section" id="claude">
    <h2>Claude Desktop (local stdio)</h2>
    <p>Add to <code>claude_desktop_config.json</code>, then restart Claude Desktop:</p>
    <pre><code>{
      "mcpServers": {
        "browser-companion": {
          "command": "npx",
          "args": ["-y", "browser-companion-mcp"],
          "env": {
            "BROWSER_COMPANION_LABEL": "Claude",
            "BROWSER_COMPANION_GROUP_COLOR": "orange"
          }
        }
      }
    }</code></pre>
    </section>
    <section class="section" id="generic">
    <h2>Grok Bot / generic MCP clients (local stdio)</h2>
    <p>Any MCP client that can spawn a stdio server can run the local binary:</p>
    <pre><code>{
      "command": "node",
      "args": [
        "/path/to/browser-companion-mcp/bin/browser-companion-mcp",
        "--label", "Assistant",
        "--group-color", "cyan"
      ]
    }</code></pre>
    </section>
    <section class="section" id="remote">
    <h2>Remote setups</h2>
    <h3>Without the relay: self-hosted Streamable HTTP (<code>--http</code>)</h3>
    <p>The companion runs locally as a service that serves MCP over HTTP. Start it with a Bearer token kept in the environment:</p>
    <pre><code>export BCM_AUTH_TOKEN="$(openssl rand -base64 32)"
    npx -y browser-companion-mcp --http --http-port 3847 --require-auth</code></pre>
    <p>Clients that support Streamable HTTP (for example Cursor's <code>url</code> form) connect to <code>/mcp</code>:</p>
    <pre><code>{
      "mcpServers": {
        "browser-companion-http": {
          "url": "http://127.0.0.1:3847/mcp",
          "headers": { "Authorization": "Bearer &lt;BCM_AUTH_TOKEN&gt;" }
        }
      }
    }</code></pre>
    <h3>With the relay (<code>--relay</code>) and your local companion</h3>
    <p>Your machine connects <em>outbound</em> to the relay; the remote agent sends MCP requests to the same route over HTTPS POST. Keep the key in <code>BCM_RELAY_TOKEN</code>, never on the command line:</p>
    <pre><code>export BCM_RELAY_TOKEN="$(secret-tool lookup service a.genticly account relay)"
    npx -y browser-companion-mcp --relay ${escapeHtml(c.relayWs)} --e2ee</code></pre>
    ${hostsNote(c)}
    <p>On the unreleased branch <code>feat/relay-session-hardening</code>, <code>--e2ee</code> on <code>--relay</code> also needs <code>--e2ee-peer-pubkey &lt;client-pubkey&gt;</code>. See <a href="/docs/browser-companion-mcp/transports#e2ee">e2ee_v1</a>.</p>
    <p>Details for all three modes: <a href="/docs/browser-companion-mcp/transports">Transport Modes</a>.</p>
    </section>
    <section class="section" id="versions">
    <h2>Versions</h2>
    <div class="table-wrap docs-table"><table><thead><tr><th scope="col">Version</th><th scope="col">Where</th><th scope="col">Status</th></tr></thead><tbody>
    <tr><td data-label="Version">v0.2.0</td><td data-label="Where">npm <code>latest</code>, <code>main</code></td><td data-label="Status"><strong>Released.</strong> These docs describe v0.2.0 unless a section says otherwise. Adds opt-in multi-browser support (<code>list_browsers</code>, <code>--allowed-browsers</code>).</td></tr>
    <tr><td data-label="Version">v0.3.0</td><td data-label="Where"><code>staging</code></td><td data-label="Status"><strong>Unreleased.</strong> Firefox over WebDriver BiDi, GNOME Wayland focus helper, calling-agent brand labels, stale-browser recovery, and 11 more tools.</td></tr>
    <tr><td data-label="Version">Later fixes</td><td data-label="Where"><code>feat/window-isolation-default</code>, <code>feat/relay-session-hardening</code></td><td data-label="Status"><strong>Unreleased, feature branches.</strong> Bot-owned windows by default, <code>--tack</code>, confirmed open results, relay reconnect after being replaced, and required E2EE key pinning.</td></tr>
    <tr><td data-label="Version">v0.4.0</td><td data-label="Where">local branch <code>feat/v0.4.0</code></td><td data-label="Status"><strong>In progress, not finished.</strong> Not documented here.</td></tr>
    </tbody></table></div>
    </section>`;
  return page(env, url, "/docs/browser-companion-mcp", "a.genticly — browser-companion-mcp Quickstart", "Install browser-companion-mcp v0.2.0 and configure Claude Desktop, Cursor, Grok Bot and generic MCP clients for stdio, --http and --relay.", body);
}

// ---------------------------------------------------------------- transports
export function handleDocsTransports(env: Env, url: URL): Response {
  const c = ctxFor(env);
  const body = `
<section class="hero">
      <div class="eyebrow">browser-companion-mcp &middot; Transports</div>
      <h1>Three transport modes</h1>
      <p class="page-lead">A "transport" is simply <em>how</em> your AI assistant and <code>browser-companion-mcp</code> talk to each other. There are three ways, and this page helps you pick one before getting into the flags. In every mode the local padlock privacy stand-off runs inside your local companion process before any response leaves your machine. <code>--http</code> and <code>--relay</code> cannot be combined.</p>
    </section>
    ${toc([["choose", "Which mode should I choose?"], ["stdio", "Mode 1 &middot; Local stdio (default)"], ["http", "Mode 2 &middot; Direct self-hosted --http (zero relay)"], ["relay", "Mode 3 &middot; Plug-and-play --relay"], ["e2ee", "e2ee_v1 end-to-end encryption"], ["wire", "mcp-relay-v1 wire contract"], ["architecture", "Process & architecture"], ["security", "Security"], ["flags", "CLI flags & environment variables"], ["unreleased", "Not released yet"]])}

    <section class="section" id="choose">
    <h2>Which mode should I choose?</h2>
    <p>Start with the simplest question: <strong>is your AI assistant running on the same computer as the browser?</strong></p>
    <ul class="check-list">
    <li><strong>Yes, same computer, and the assistant is a desktop app</strong> (Claude Desktop, Cursor or Grok Bot on your laptop): choose <strong>Mode 1: local <code>stdio</code></strong>. It is the default, needs no account, no key and no network connection for MCP. Easiest and most private.</li>
    <li><strong>The assistant runs elsewhere but you want to host the connection yourself</strong> (for example another machine on your own network, or your own tunnel): choose <strong>Mode 2: self-hosted <code>--http</code></strong>. The companion runs locally as a service and serves MCP over HTTP; you control the token, the bind address and any tunnel. The a.genticly.com relay is not involved at all.</li>
    <li><strong>The assistant runs in the cloud</strong> (a remote AI agent) and you do not want to run tunnels or open ports: choose <strong>Mode 3: <code>--relay</code> through a.genticly.com</strong>. Your computer connects outwards to the gateway, and the remote agent sends its requests to the gateway with your API key. Add <code>--e2ee</code> so even the relay cannot read the contents.</li>
    </ul>
    <div class="table-wrap docs-table"><table><thead><tr><th scope="col">Mode</th><th scope="col">Best when</th><th scope="col">Needs</th><th scope="col">Network exposure</th></tr></thead><tbody>
    <tr><td data-label="Mode"><code>stdio</code> (default)</td><td data-label="Best when">The AI client runs on the same computer and can start programs</td><td data-label="Needs">Node.js 22+ only</td><td data-label="Network exposure">None: no listening socket for MCP</td></tr>
    <tr><td data-label="Mode"><code>--http</code></td><td data-label="Best when">You want a local or self-hosted HTTP endpoint, optionally behind your own tunnel</td><td data-label="Needs">A Bearer token (<code>BCM_AUTH_TOKEN</code>) recommended; required off loopback</td><td data-label="Network exposure">Loopback only by default (<code>127.0.0.1:3847</code>)</td></tr>
    <tr><td data-label="Mode"><code>--relay</code></td><td data-label="Best when">A remote AI agent needs to reach the browser on your computer</td><td data-label="Needs">A free a.genticly.com API key (<code>BCM_RELAY_TOKEN</code>)</td><td data-label="Network exposure">Outbound <code>wss://</code> connection only; no inbound ports</td></tr>
    </tbody></table></div>
    <p>Whichever you pick, the privacy stand-off and tab ownership rules are exactly the same. You are choosing a route for the messages, not a different set of safety rules.</p>
    </section>
    <section class="section" id="stdio">
    <h2>Mode 1 &middot; Local <code>stdio</code> (default)</h2>
    <p><strong>In plain English:</strong> your AI app starts <code>browser-companion-mcp</code> itself, like opening a helper program, and the two chat privately through that program's input and output. Nothing listens on the network.</p>
    <p>The MCP client spawns <code>browser-companion-mcp</code> as a child process and speaks MCP over stdin/stdout. No listening socket is opened for MCP, so there is zero network exposure. The server stops when the client closes it.</p>
    <pre><code>npx -y browser-companion-mcp</code></pre>
    </section>
    <section class="section" id="http">
    <h2>Mode 2 &middot; Direct self-hosted <code>--http</code> (zero relay)</h2>
    <p>The companion runs locally as a service. It serves MCP Streamable HTTP at <code>/mcp</code> plus <code>GET /healthz</code>, and binds to <code>127.0.0.1:3847</code> by default. No relay, account or API key is involved.</p>
    <pre><code>export BCM_AUTH_TOKEN="$(openssl rand -base64 32)"
    npx -y browser-companion-mcp --http --http-port 3847 --require-auth</code></pre>
    <ul class="check-list">
    <li><strong>Loopback by default.</strong> <code>--http-host</code> / <code>--host</code> (env <code>BCM_HTTP_HOST</code>) changes the bind address. A non-loopback bind always enforces Bearer auth and generates a random token if none is set.</li>
    <li><strong><code>--require-auth</code></strong> (env <code>BCM_REQUIRE_AUTH=1</code>) enforces <code>Authorization: Bearer &lt;token&gt;</code> even on loopback; missing or wrong tokens get HTTP <code>401</code>. Tokens are compared in constant time. Setting <code>BCM_AUTH_TOKEN</code> (or <code>--auth-token</code> / <code>--token</code>) also enables the check.</li>
    <li><strong>Origin guard.</strong> Requests carrying an <code>Origin</code> header are accepted only from loopback origins or origins listed in <code>--allowed-origins &lt;csv&gt;</code> (env <code>BCM_ALLOWED_ORIGINS</code>); others get HTTP <code>403</code>. This blocks CSRF / DNS-rebinding from web pages. Non-browser clients omit <code>Origin</code>.</li>
    <li>Other responses: <code>404</code> unknown path or unknown <code>mcp-session-id</code>, <code>405</code> unsupported method, <code>413</code> body over 4 MiB, <code>400</code> invalid JSON or missing <code>mcp-session-id</code>.</li>
    </ul>
    <h3>Remote access through your own tunnel</h3>
    <p>Keep the server on loopback with auth required, and expose it only through a tunnel you control:</p>
    <pre><code>cloudflared tunnel --url http://127.0.0.1:3847
    # or
    tailscale funnel 3847</code></pre>
    <p>Point the remote client at <code>https://&lt;your-tunnel-host&gt;/mcp</code> with <code>Authorization: Bearer $BCM_AUTH_TOKEN</code>. If a browser-based client sends a non-loopback <code>Origin</code>, add it to <code>--allowed-origins</code>.</p>
    </section>
    <section class="section" id="relay">
    <h2>Mode 3 &middot; Plug-and-play <code>--relay</code></h2>
    ${hostsNote(c)}
    <p>The companion opens an outbound WebSocket (subprotocol <code>mcp-relay-v1</code>) to the relay route, authenticated with your API key as a Bearer token:</p>
    <pre><code>export BCM_RELAY_TOKEN="&lt;your ${escapeHtml(c.keyPrefix)} API key&gt;"
    npx -y browser-companion-mcp --relay ${escapeHtml(c.relayWs)} --e2ee</code></pre>
    <ul class="check-list">
    <li>Companion URL (WebSocket): <code>${escapeHtml(c.relayWs)}</code>. Use <code>wss://</code>; plain <code>ws://</code> is refused except on loopback.</li>
    <li>Agent URL (HTTPS POST of JSON-RPC 2.0, an <code>mcp_request</code> frame, an <code>e2ee_v1</code> envelope, or a <code>key_exchange</code> frame): <code>${escapeHtml(c.relayHttps)}</code> with <code>Authorization: Bearer &lt;API key&gt;</code>. <code>GET .../status</code> reports whether the companion is connected and its E2EE public key.</li>
    <li>The relay route is request/response over HTTPS POST; it is not an MCP Streamable HTTP session endpoint. Agents integrate by POSTing JSON-RPC requests.</li>
    <li>On disconnect the companion reconnects with exponential backoff, and stops on permanent close codes <code>4001</code>, <code>4003</code>, <code>4004</code> and <code>1008</code>. (On the unreleased branch <code>feat/window-isolation-default</code>, a <code>4003</code> close whose reason says the companion was <em>replaced</em> is treated differently; see <a href="#unreleased">Not released yet</a>.)</li>
    <li>The relay allows <strong>one companion connection per key</strong>. A newer companion connection replaces the old one, which is closed with <code>4003</code>.</li>
    <li>Without <code>--e2ee</code>, payloads travel as plaintext inside TLS 1.3 and the relay forwards them without storing them.</li>
    </ul>
    </section>
    <section class="section" id="e2ee">
    <h2>e2ee_v1 end-to-end encryption</h2>
    <p><strong>In plain English:</strong> relay traffic is always protected in transit by TLS 1.3, but without end-to-end encryption the relay itself handles the messages in readable form while forwarding them (in memory only, never stored). <strong>End-to-end encryption</strong> adds a second lock that only your companion and the AI agent hold the keys to: they agree on a shared secret directly, and everything in between, including the a.genticly.com relay, sees only scrambled data. <code>e2ee_v1</code> is the name of that encryption format. Turn it on with <code>--e2ee</code>; "pin" the agent's public key with <code>--e2ee-peer-pubkey</code> so your companion refuses to talk to an impostor holding a different key.</p>
    <p>Released v0.2.0:</p>
    <ul class="check-list">
    <li><code>--e2ee</code> (env <code>BCM_E2EE=1</code>) enables <code>e2ee_v1</code>: X25519 ECDH key agreement, HKDF-SHA256 (info <code>mcp-relay-e2ee-v1</code>, optional salt from <code>key_exchange</code>), and AES-256-GCM.</li>
    <li>Nonces are 96-bit (4-byte random prefix + 64-bit monotonic counter); received nonces are tracked and replays rejected. The AES-GCM AAD is bound to the correlation id.</li>
    <li>With E2EE on, the companion rejects plaintext <code>mcp_request</code> frames.</li>
    <li><code>--e2ee-peer-pubkey &lt;base64url&gt;</code> (env <code>BCM_E2EE_PEER_PUBKEY</code>) pins the agent's 32-byte X25519 public key and implies <code>--e2ee</code>. A different peer key fails with <code>Peer X25519 public key does not match pinned --e2ee-peer-pubkey</code>.</li>
    <li>The companion logs its own X25519 public key on connect so the agent can pin it in turn.</li>
    <li><strong>Pin the key.</strong> Without a pin, the key exchange passes through the relay, so a relay that substituted its own key could read the traffic. Always start with <code>--e2ee-peer-pubkey</code>.</li>
    </ul>
    <pre><code>npx -y browser-companion-mcp --relay ${escapeHtml(c.relayWs)} --e2ee-peer-pubkey &lt;agent-x25519-pubkey-base64url&gt;</code></pre>
    <p><strong>Unreleased (<code>feat/relay-session-hardening</code>):</strong> the pin becomes mandatory. <code>--e2ee</code> on <code>--relay</code> without <code>--e2ee-peer-pubkey</code> (or <code>BCM_E2EE_PEER_PUBKEY</code>) stops at startup with <code>--e2ee on --relay requires the client's pinned public key</code>. The list of used messages is tied to the derived session key and is never cleared, so repeating or changing the key exchange cannot make an earlier message acceptable again.</p>
    </section>
    <section class="section" id="wire">
    <h2>mcp-relay-v1 wire contract</h2>
    <p>This section is for developers building a relay client or agent integration. If you just want to use <code>browser-companion-mcp</code>, you can safely skip it; the companion handles all of this for you.</p>
    <div class="table-wrap docs-table"><table><thead><tr><th scope="col">Item</th><th scope="col">Detail</th></tr></thead><tbody>
    <tr><td data-label="Item">Upgrade headers</td><td data-label="Detail"><code>Sec-WebSocket-Protocol: mcp-relay-v1</code>, <code>Authorization: Bearer &lt;token&gt;</code></td></tr>
    <tr><td data-label="Item">Ready</td><td data-label="Detail"><code>{ "type": "ready", "sessionId": "...", "e2eeSupported": true }</code> (relay → companion)</td></tr>
    <tr><td data-label="Item">Heartbeat</td><td data-label="Detail"><code>{ "type": "ping", "ts": ... }</code> ↔ <code>{ "type": "pong", "ts": ... }</code>; companion pings every 60 s</td></tr>
    <tr><td data-label="Item">Key exchange</td><td data-label="Detail"><code>{ "type": "key_exchange", "pubKey": "&lt;base64url X25519&gt;", "salt": "&lt;optional&gt;" }</code></td></tr>
    <tr><td data-label="Item">Plaintext MCP</td><td data-label="Detail"><code>{ "type": "mcp_request", "id": ..., "payload": &lt;JSON-RPC&gt; }</code> → <code>mcp_response</code> (or <code>mcp_ack</code> for notifications)</td></tr>
    <tr><td data-label="Item">Encrypted MCP</td><td data-label="Detail"><code>{ "type": "mcp_request", "id": ..., "e2ee": { "v": "e2ee_v1", "nonce": ..., "ciphertext": ..., "tag": ... } }</code></td></tr>
    <tr><td data-label="Item">Permanent close codes</td><td data-label="Detail"><code>4001</code> key revoked/unauthorized · <code>4003</code> forbidden / replaced by newer session · <code>4004</code> invalid endpoint · <code>1008</code> policy violation</td></tr>
    </tbody></table></div>
    </section>
    <section class="section" id="architecture">
    <h2>Process &amp; architecture</h2>
    <pre><code>Without the relay (local):
      AI client ──stdio──▶ browser-companion-mcp ──loopback CDP──▶ dedicated browser (own profile)
      AI client ──HTTP /mcp (+ Bearer)──▶ browser-companion-mcp --http ──loopback CDP──▶ dedicated browser

    With the relay:
      remote AI agent ──HTTPS POST──▶ a.genticly.com relay ◀──outbound wss://── browser-companion-mcp --relay ──loopback CDP──▶ dedicated browser</code></pre>
    <ul class="check-list">
    <li><strong>One server process per transport.</strong> The same binary serves <code>stdio</code>, <code>--http</code> or <code>--relay</code>. Pick one per process.</li>
    <li><strong>Dedicated browser.</strong> The companion launches the browser with its own <code>--user-data-dir</code> and a debug port bound to <code>127.0.0.1</code> (default <code>9222</code>, or a free port if that one is taken). It talks to the browser only over that loopback connection.</li>
    <li><strong>Finding a running companion browser.</strong> <code>browser-companion-launch</code> or an earlier server run writes a marker file (<code>browser-companion-instance.json</code>) with the pid, port and profile. The server checks the marker and the process command line before reconnecting, so a personal browser with debugging enabled is never used.</li>
    <li><strong>Which browser.</strong> <code>--browser</code> / <code>BROWSER_COMPANION_BIN</code>, else the OS default browser if it is Chromium-family, else Brave → Chrome → Chromium → Edge.</li>
    <li><strong>Multi-browser (v0.2.0, opt-in).</strong> <code>--allowed-browsers brave,chrome,edge</code> or <code>all</code> lets <code>open_tab</code> take a <code>browser</code> key. Each secondary browser starts on demand with its own profile (<code>&lt;profileDir&gt;/browsers/&lt;name&gt;</code>) and its own loopback port. <code>list_browsers</code> shows what is installed, allowed and running.</li>
    <li><strong>Ownership state.</strong> Tabs opened by <code>open_tab</code> are recorded in <code>browser-companion-owned-tabs.json</code> in the profile directory, so ownership survives a server restart. A corrupt state file fails closed.</li>
    <li><strong>Helper extension.</strong> The bundled Tab Groups extension is loaded into the dedicated browser at launch.</li>
    <li><strong>Stopping.</strong> <code>stop_browser</code> or <code>browser-companion-launch --stop</code> closes the companion browser gracefully and waits for it to exit.</li>
    </ul>
    </section>
    <section class="section" id="security">
    <h2>Security</h2>
    <ul class="check-list">
    <li><strong>Loopback only.</strong> The browser debug port is bound to loopback, <code>BROWSER_COMPANION_HOST</code> must be loopback, and <code>--http</code> binds to <code>127.0.0.1</code> unless you change it.</li>
    <li><strong>Separate profile.</strong> Personal browser profile paths, the home directory and filesystem roots are refused as the profile directory.</li>
    <li><strong>Tab ownership.</strong> Every read, navigation, input, screenshot, focus and close checks that the tab was opened by <code>open_tab</code>.</li>
    <li><strong>Privacy stand-off.</strong> Login, MFA/OTP, Cloudflare Access, Turnstile/CAPTCHA and sign-in pages lock the tab locally. See <a href="/docs/browser-companion-mcp/tools#privacy">Tools &amp; features</a>.</li>
    <li><strong>URL policy.</strong> Only <code>http://</code> and <code>https://</code> unless <code>--allow-unsafe-urls</code>; URLs with embedded credentials are always rejected.</li>
    <li><strong><code>--http</code> protection.</strong> Bearer auth (required off loopback, recommended on loopback) and the Origin guard.</li>
    <li><strong>Relay protection.</strong> <code>wss://</code> only (plain <code>ws://</code> on loopback only), API key as a Bearer token, and optional <code>e2ee_v1</code>. Use <code>--e2ee</code> together with <code>--e2ee-peer-pubkey</code>.</li>
    <li><strong>Secrets.</strong> Pass keys with <code>BCM_RELAY_TOKEN</code> and <code>BCM_AUTH_TOKEN</code>, loaded from your OS keyring. Flags such as <code>--relay-token</code> put secrets in the process argument list, where other local users can see them. If <code>--http</code> generates a token itself, it is printed once to stderr; treat that output as sensitive.</li>
    </ul>
    </section>
    <section class="section" id="flags">
    <h2>CLI flags &amp; environment variables</h2>
    <p>Released v0.2.0:</p>
    <div class="table-wrap docs-table"><table><thead><tr><th scope="col">CLI flag</th><th scope="col">Environment variable</th><th scope="col">Default / purpose</th></tr></thead><tbody>
    <tr><td data-label="CLI flag"><code>--browser &lt;path&gt;</code></td><td data-label="Environment variable"><code>BROWSER_COMPANION_BIN</code></td><td data-label="Default / purpose">Auto-detect: OS default Chromium-family browser, else Brave → Chrome → Chromium → Edge</td></tr>
    <tr><td data-label="CLI flag"><code>--allowed-browsers &lt;csv|all&gt;</code></td><td data-label="Environment variable"><code>BCM_ALLOWED_BROWSERS</code> (alias <code>BROWSER_COMPANION_ALLOWED_BROWSERS</code>)</td><td data-label="Default / purpose">Primary startup browser only. Opt-in list: <code>brave</code>, <code>chrome</code>, <code>chromium</code>, <code>edge</code>, <code>custom</code>, or <code>all</code></td></tr>
    <tr><td data-label="CLI flag"><code>--profile-dir &lt;path&gt;</code></td><td data-label="Environment variable"><code>BROWSER_COMPANION_PROFILE_DIR</code></td><td data-label="Default / purpose"><code>$XDG_DATA_HOME/browser-companion-mcp/profile</code> (default <code>~/.local/share/browser-companion-mcp/profile</code>)</td></tr>
    <tr><td data-label="CLI flag"><code>--port &lt;n&gt;</code> (0 = auto)</td><td data-label="Environment variable"><code>BROWSER_COMPANION_PORT</code></td><td data-label="Default / purpose"><code>9222</code> loopback CDP port; falls back to a free port if taken</td></tr>
    <tr><td data-label="CLI flag"><code>--headless</code> / <code>--headed</code></td><td data-label="Environment variable"><code>BROWSER_COMPANION_HEADLESS=1</code></td><td data-label="Default / purpose">Headed</td></tr>
    <tr><td data-label="CLI flag"><code>--allow-unsafe-urls</code></td><td data-label="Environment variable"><code>BROWSER_COMPANION_ALLOW_UNSAFE_URLS=1</code></td><td data-label="Default / purpose">Off; only <code>http://</code>/<code>https://</code> allowed</td></tr>
    <tr><td data-label="CLI flag"><code>--label &lt;name&gt;</code></td><td data-label="Environment variable"><code>BROWSER_COMPANION_LABEL</code></td><td data-label="Default / purpose"><code>Agent</code> (max 60 chars)</td></tr>
    <tr><td data-label="CLI flag"><code>--group-color &lt;color&gt;</code></td><td data-label="Environment variable"><code>BROWSER_COMPANION_GROUP_COLOR</code></td><td data-label="Default / purpose"><code>blue</code> (grey, blue, red, yellow, green, pink, purple, cyan, orange)</td></tr>
    <tr><td data-label="CLI flag"><code>--no-tab-groups</code> / <code>--tab-groups</code></td><td data-label="Environment variable"><code>BROWSER_COMPANION_TAB_GROUPS=0</code></td><td data-label="Default / purpose">Tab Groups helper enabled</td></tr>
    <tr><td data-label="CLI flag"><code>--restore-session</code> / <code>--no-restore-session</code></td><td data-label="Environment variable"><code>BROWSER_COMPANION_RESTORE_SESSION=1</code></td><td data-label="Default / purpose">Fresh start</td></tr>
    <tr><td data-label="CLI flag">–</td><td data-label="Environment variable"><code>BROWSER_COMPANION_HOST</code></td><td data-label="Default / purpose">Must be loopback; anything else is refused</td></tr>
    <tr><td data-label="CLI flag">–</td><td data-label="Environment variable"><code>BROWSER_COMPANION_EXTRA_ARGS</code></td><td data-label="Default / purpose">Extra Chromium flags (cannot override debugging/profile flags)</td></tr>
    <tr><td data-label="CLI flag"><code>--http</code></td><td data-label="Environment variable"><code>BCM_HTTP=1</code></td><td data-label="Default / purpose">Off (stdio default)</td></tr>
    <tr><td data-label="CLI flag"><code>--http-port &lt;n&gt;</code></td><td data-label="Environment variable"><code>BCM_HTTP_PORT</code></td><td data-label="Default / purpose"><code>3847</code></td></tr>
    <tr><td data-label="CLI flag"><code>--http-host</code> / <code>--host &lt;host&gt;</code></td><td data-label="Environment variable"><code>BCM_HTTP_HOST</code></td><td data-label="Default / purpose"><code>127.0.0.1</code></td></tr>
    <tr><td data-label="CLI flag"><code>--auth-token</code> / <code>--token &lt;tok&gt;</code></td><td data-label="Environment variable"><code>BCM_AUTH_TOKEN</code></td><td data-label="Default / purpose">None; auto-generated with <code>--require-auth</code> or non-loopback bind</td></tr>
    <tr><td data-label="CLI flag"><code>--require-auth</code></td><td data-label="Environment variable"><code>BCM_REQUIRE_AUTH=1</code></td><td data-label="Default / purpose">Off on loopback; always on for non-loopback</td></tr>
    <tr><td data-label="CLI flag"><code>--allowed-origins &lt;csv&gt;</code></td><td data-label="Environment variable"><code>BCM_ALLOWED_ORIGINS</code></td><td data-label="Default / purpose">Loopback origins only</td></tr>
    <tr><td data-label="CLI flag"><code>--relay &lt;wss-url&gt;</code></td><td data-label="Environment variable"><code>BCM_RELAY_URL</code></td><td data-label="Default / purpose">None</td></tr>
    <tr><td data-label="CLI flag"><code>--relay-token &lt;tok&gt;</code></td><td data-label="Environment variable"><code>BCM_RELAY_TOKEN</code></td><td data-label="Default / purpose">None; falls back to <code>--token</code>. Prefer the env var</td></tr>
    <tr><td data-label="CLI flag"><code>--e2ee</code></td><td data-label="Environment variable"><code>BCM_E2EE=1</code></td><td data-label="Default / purpose">Off</td></tr>
    <tr><td data-label="CLI flag"><code>--e2ee-peer-pubkey &lt;b64url&gt;</code></td><td data-label="Environment variable"><code>BCM_E2EE_PEER_PUBKEY</code></td><td data-label="Default / purpose">None; implies <code>--e2ee</code>. Recommended whenever <code>--e2ee</code> is used</td></tr>
    <tr><td data-label="CLI flag"><code>-h</code> / <code>--help</code></td><td data-label="Environment variable">–</td><td data-label="Default / purpose">Show help</td></tr>
    </tbody></table></div>
    <p><code>BROWSER_COMPANION_HTTP</code>, <code>BROWSER_COMPANION_HTTP_PORT</code>, <code>BROWSER_COMPANION_HTTP_HOST</code>, <code>BROWSER_COMPANION_AUTH_TOKEN</code>, <code>BROWSER_COMPANION_RELAY_URL</code> and <code>BROWSER_COMPANION_RELAY_TOKEN</code> are accepted as aliases. Launcher-only flags: <code>--json</code>, <code>--status</code>, <code>--stop</code>.</p>
    <h3>Flags added after v0.2.0 (not released)</h3>
    <div class="table-wrap docs-table"><table><thead><tr><th scope="col">CLI flag</th><th scope="col">Environment variable</th><th scope="col">Where</th><th scope="col">Default / purpose</th></tr></thead><tbody>
    <tr><td data-label="CLI flag"><code>--agent-name &lt;name&gt;</code></td><td data-label="Environment variable"><code>BCM_AGENT_NAME</code></td><td data-label="Where"><code>staging</code> (unreleased)</td><td data-label="Default / purpose">Cursor brand label override; auto-detected from the MCP client name when omitted, falls back to <code>Agent</code></td></tr>
    <tr><td data-label="CLI flag"><code>--no-process-recovery</code></td><td data-label="Environment variable"><code>BCM_PROCESS_RECOVERY=0</code></td><td data-label="Where"><code>staging</code> (unreleased)</td><td data-label="Default / purpose">Process recovery on. Refuses to terminate stale companion-owned browser processes</td></tr>
    <tr><td data-label="CLI flag"><code>--allowed-browsers</code> value <code>firefox</code></td><td data-label="Environment variable"><code>BCM_ALLOWED_BROWSERS</code></td><td data-label="Where"><code>staging</code> (unreleased)</td><td data-label="Default / purpose">Firefox can be allowed as a secondary browser</td></tr>
    <tr><td data-label="CLI flag"><code>install-gnome-helper</code> / <code>uninstall-gnome-helper</code> (subcommands)</td><td data-label="Environment variable">–</td><td data-label="Where"><code>staging</code> (unreleased)</td><td data-label="Default / purpose">Install or remove the bundled GNOME Shell focus helper</td></tr>
    <tr><td data-label="CLI flag">–</td><td data-label="Environment variable"><code>BCM_UPLOAD_DIRS</code></td><td data-label="Where"><code>staging</code> (unreleased)</td><td data-label="Default / purpose">Extra folders <code>upload_file</code> may read from, besides <code>&lt;profile&gt;/companion-uploads</code></td></tr>
    <tr><td data-label="CLI flag"><code>--tack</code></td><td data-label="Environment variable"><code>BCM_TACK=1</code> (alias <code>BROWSER_COMPANION_TACK</code>)</td><td data-label="Where"><code>feat/window-isolation-default</code> and branches built on it (unreleased)</td><td data-label="Default / purpose">Off. Lets <code>open_tab</code> add a plain tab to an already open window, as v0.2.0 does. Without it, <code>open_tab</code> opens a new window owned by the calling agent</td></tr>
    <tr><td data-label="CLI flag"><code>--e2ee</code> (changed)</td><td data-label="Environment variable"><code>BCM_E2EE=1</code></td><td data-label="Where"><code>feat/relay-session-hardening</code> (unreleased)</td><td data-label="Default / purpose">On <code>--relay</code>, requires <code>--e2ee-peer-pubkey</code>; otherwise the companion stops at startup</td></tr>
    <tr><td data-label="CLI flag"><code>--e2ee-peer-pubkey &lt;b64url&gt;</code> (changed)</td><td data-label="Environment variable"><code>BCM_E2EE_PEER_PUBKEY</code></td><td data-label="Where"><code>feat/relay-session-hardening</code> (unreleased)</td><td data-label="Default / purpose">Required with <code>--e2ee</code> on <code>--relay</code>; pins the client's 32-byte X25519 public key</td></tr>
    </tbody></table></div>
    </section>
    <section class="section" id="unreleased">
    <h2>Not released yet</h2>
    <p>These changes are on feature branches only. They are not in npm <code>latest</code> (v0.2.0) and not on <code>staging</code>.</p>
    <h3>Bot-owned windows and <code>--tack</code> (<code>feat/window-isolation-default</code>)</h3>
    <ul class="check-list">
    <li><strong>Default: isolated.</strong> <code>open_tab</code> opens a <strong>new browser window</strong> owned by the calling agent, instead of adding a tab to a window that is already open. <code>newWindow: false</code> without <code>--tack</code> or <code>windowTargetId</code> is treated the same way. Background windows open unfocused, behind the user's work where the platform allows it.</li>
    <li><strong>Joining a bot-owned window.</strong> <code>windowTargetId</code> (the <code>targetId</code> of a tab from an earlier <code>open_tab</code> that created a new window) opens the new tab inside that window. It is refused if the window belongs to another agent, holds tabs the companion does not own, or was not opened as a new window by <code>open_tab</code>.</li>
    <li><strong><code>--tack</code> opt-in.</strong> Start the companion with <code>--tack</code> (or <code>BCM_TACK=1</code>), or pass <code>tack: true</code> to one <code>open_tab</code> call, to keep the v0.2.0 behaviour: a plain tab in the existing window unless <code>newWindow</code> is asked for.</li>
    <li><strong>Confirmed results.</strong> <code>open_tab</code> reports <code>opened</code>, <code>status</code> (<code>opened</code> or <code>not_confirmed</code>), <code>windowConfirmed</code>, <code>windowCreated</code>, <code>confirmedWindowId</code>, and <code>notConfirmedReason</code> when it could not confirm. It also reports <code>owner</code>, <code>isolation</code> (<code>isolated</code> or <code>tack</code>) and <code>tack</code>. A caller should check <code>opened</code> before assuming a window appeared.</li>
    <li><strong>Helper over CDP.</strong> The bundled helper is loaded over CDP so new tabs can join a bot-owned window.</li>
    </ul>
    <h3>Relay reconnect after being replaced (<code>feat/window-isolation-default</code>)</h3>
    <p>When another companion connection takes the relay slot for the same key, the relay closes the earlier companion with <code>4003</code> and the reason "Replaced by newer companion session". In v0.2.0 and on <code>staging</code>, every <code>4003</code> is permanent and the companion stops. On this branch, a <code>4003</code> whose reason says <em>replaced</em> is not permanent: the displaced companion waits with backoff and checks <code>GET .../status</code> over HTTPS, and reconnects only once the relay reports no companion. It does not take the slot back from a companion that is still connected. Other <code>4003</code> closes, and <code>4001</code>, <code>4004</code> and <code>1008</code>, stay permanent.</p>
    <h3>Pinned E2EE (<code>feat/relay-session-hardening</code>)</h3>
    <p>See <a href="#e2ee">e2ee_v1</a>. Also on this branch (from <code>fix/claude-retest-followups</code>): an <code>https://</code> relay address is accepted and used as <code>wss://</code>, and a missing or rejected relay key is reported clearly.</p>
    </section>`;
  return page(env, url, "/docs/browser-companion-mcp/transports", "a.genticly — browser-companion-mcp Transports", "stdio, self-hosted --http and --relay with e2ee_v1, process, architecture, security, and every CLI flag including --allowed-browsers and the unreleased --tack.", body);
}

// ---------------------------------------------------------------- tools & features

export function handleDocsTools(env: Env, url: URL): Response {
  const c = ctxFor(env);
  const body = `
<section class="hero">
      <div class="eyebrow">browser-companion-mcp &middot; Reference</div>
      <h1>Tools &amp; feature reference</h1>
      <p class="page-lead">A "tool" is one action an AI assistant can ask <code>browser-companion-mcp</code> to perform, such as opening a tab, clicking a button or reading a page. This page lists all 23 MCP tools exposed by <code>browser-companion-mcp</code> <strong>v0.2.0</strong> (the released npm <code>latest</code>), grouped by what they do, then explains the privacy stand-off, tab ownership, API keys and relay quotas. Tools added after v0.2.0 are listed separately as unreleased. You never call these tools by hand; your assistant does, but knowing what each one does helps you understand and trust what it is doing.</p>
    </section>
    ${toc([["tools", "All 23 MCP tools"], ["privacy", "Local padlock privacy stand-off"], ["ownership", "Tab ownership & Tab Groups"], ["multibrowser", "Multi-browser (v0.2.0, opt-in)"], ["keys", "API keys, auth & secret hygiene"], ["limits", "Rate limits & quotas (Free Beta defaults)"], ["gateway-http-responses", "Gateway HTTP responses"], ["unreleased", "Not released yet"]])}

    <section class="section" id="tools">
    <h2>All 23 MCP tools</h2>
    <p>Every tab tool accepts <code>targetId</code>; it may be omitted when exactly one owned tab is open.</p>
    <h3>Lifecycle</h3>
    <div class="table-wrap docs-table"><table><thead><tr><th scope="col">Tool</th><th scope="col">Key parameters</th><th scope="col">Description</th></tr></thead><tbody>
    <tr><td data-label="Tool"><code>browser_status</code></td><td data-label="Key parameters">–</td><td data-label="Description">Running state, loopback CDP port, binary, isolated profile directory, owned/total tab counts (read-only).</td></tr>
    <tr><td data-label="Tool"><code>list_browsers</code></td><td data-label="Key parameters">–</td><td data-label="Description">Installed Chromium-family browsers (Brave, Chrome, Chromium, Edge, plus a custom <code>--browser</code>), which are allowed by <code>--allowed-browsers</code>, which are running, their loopback CDP port, and owned tab counts. Added in v0.2.0.</td></tr>
    <tr><td data-label="Tool"><code>launch_browser</code></td><td data-label="Key parameters"><code>headless</code>, <code>browser</code>, <code>restoreSession</code></td><td data-label="Description">Launch or reuse the dedicated companion browser with an isolated profile and CDP bound to 127.0.0.1.</td></tr>
    <tr><td data-label="Tool"><code>stop_browser</code></td><td data-label="Key parameters">–</td><td data-label="Description">Gracefully close the companion browser, only if verified to use the companion profile; no orphan processes.</td></tr>
    </tbody></table></div>
    <h3>Tabs</h3>
    <div class="table-wrap docs-table"><table><thead><tr><th scope="col">Tool</th><th scope="col">Key parameters</th><th scope="col">Description</th></tr></thead><tbody>
    <tr><td data-label="Tool"><code>open_tab</code></td><td data-label="Key parameters"><code>url</code>, <code>tag</code>, <code>focus</code>, <code>newWindow</code>, <code>focusMode</code> (<code>foreground</code>/<code>background</code>), <code>browser</code></td><td data-label="Description">Open a new tab (default <code>about:blank</code>) and record it as owned. Only http(s) URLs by default; <code>tag</code> groups tabs for <code>close_tabs_by_tag</code>. <code>browser</code> picks an allowed secondary browser, which starts on demand.</td></tr>
    <tr><td data-label="Tool"><code>list_owned_tabs</code></td><td data-label="Key parameters"><code>browser</code> (filter)</td><td data-label="Description">List owned tabs with <code>targetId</code>, browser, tag, URL and title. User-opened tabs are never listed.</td></tr>
    <tr><td data-label="Tool"><code>focus_tab</code></td><td data-label="Key parameters"><code>targetId</code></td><td data-label="Description">Bring an owned tab to the foreground; refuses unowned tabs.</td></tr>
    <tr><td data-label="Tool"><code>navigate_tab</code></td><td data-label="Key parameters"><code>targetId</code>, <code>url</code></td><td data-label="Description">Navigate an owned tab to an http(s) URL.</td></tr>
    <tr><td data-label="Tool"><code>close_tab</code></td><td data-label="Key parameters"><code>targetId</code> (required)</td><td data-label="Description">Close an owned tab; errors for any tab not opened via <code>open_tab</code>.</td></tr>
    <tr><td data-label="Tool"><code>close_tabs_by_tag</code></td><td data-label="Key parameters"><code>tag</code></td><td data-label="Description">Close every owned tab opened with the given tag.</td></tr>
    <tr><td data-label="Tool"><code>close_all_owned_tabs</code></td><td data-label="Key parameters">–</td><td data-label="Description">Close every owned tab; never touches tabs the user opened.</td></tr>
    </tbody></table></div>
    <h3>Privacy</h3>
    <div class="table-wrap docs-table"><table><thead><tr><th scope="col">Tool</th><th scope="col">Key parameters</th><th scope="col">Description</th></tr></thead><tbody>
    <tr><td data-label="Tool"><code>wait_for_privacy_release</code></td><td data-label="Key parameters"><code>targetId</code>, <code>timeoutMs</code> (1000–600000, default 240000), <code>pollMs</code> (100–5000, default 500)</td><td data-label="Description">Wait until the user finishes sign-in / Turnstile / MFA and navigates away from a privacy-locked tab. Polls only URL metadata and boolean sensitive-screen checks.</td></tr>
    </tbody></table></div>
    <h3>Input (tab-scoped CDP events; never moves the OS pointer)</h3>
    <div class="table-wrap docs-table"><table><thead><tr><th scope="col">Tool</th><th scope="col">Key parameters</th><th scope="col">Description</th></tr></thead><tbody>
    <tr><td data-label="Tool"><code>click</code></td><td data-label="Key parameters"><code>targetId</code>, <code>selector</code> or <code>x</code>,<code>y</code>, <code>button</code> (left/right/middle), <code>clickCount</code> (1–3)</td><td data-label="Description">Click by CSS selector or viewport coordinates inside the owned tab.</td></tr>
    <tr><td data-label="Tool"><code>drag</code></td><td data-label="Key parameters"><code>targetId</code>, <code>fromX</code>, <code>fromY</code>, <code>toX</code>, <code>toY</code>, <code>steps</code> (2–60, default 16), <code>durationMs</code> (0–5000, default 400), <code>mode</code> (<code>mouse</code>/<code>touch</code>)</td><td data-label="Description">Smooth press → move → release drag or swipe with the visible colored bot cursor.</td></tr>
    <tr><td data-label="Tool"><code>hide_cursor</code></td><td data-label="Key parameters"><code>targetId</code></td><td data-label="Description">Immediately hide the in-page bot cursor overlay.</td></tr>
    <tr><td data-label="Tool"><code>set_tab_working</code></td><td data-label="Key parameters"><code>targetId</code>, <code>active</code></td><td data-label="Description">Start or stop the animated flipping hourglass favicon and title indicator (avoids flicker across action loops).</td></tr>
    <tr><td data-label="Tool"><code>move_mouse</code></td><td data-label="Key parameters"><code>targetId</code>, <code>selector</code> or <code>x</code>,<code>y</code></td><td data-label="Description">Hover inside the owned tab.</td></tr>
    <tr><td data-label="Tool"><code>scroll</code></td><td data-label="Key parameters"><code>targetId</code>, <code>selector</code> or <code>x</code>,<code>y</code>, <code>deltaX</code>, <code>deltaY</code></td><td data-label="Description">Mouse-wheel scroll; positive <code>deltaY</code> scrolls down (default 600 px down at viewport centre).</td></tr>
    <tr><td data-label="Tool"><code>type_text</code></td><td data-label="Key parameters"><code>targetId</code>, <code>text</code> (max 10,000 chars), <code>selector</code>, <code>clear</code>, <code>submit</code></td><td data-label="Description">Type into the focused element, optionally clicking a selector first, clearing it, and pressing Enter.</td></tr>
    <tr><td data-label="Tool"><code>press_key</code></td><td data-label="Key parameters"><code>targetId</code>, <code>key</code>, <code>modifiers</code> (<code>ctrl</code>, <code>alt</code>, <code>shift</code>, <code>meta</code>)</td><td data-label="Description">Press a key such as Enter, Tab, Escape, ArrowDown or a single character.</td></tr>
    </tbody></table></div>
    <h3>Extraction</h3>
    <div class="table-wrap docs-table"><table><thead><tr><th scope="col">Tool</th><th scope="col">Key parameters</th><th scope="col">Description</th></tr></thead><tbody>
    <tr><td data-label="Tool"><code>evaluate_page</code></td><td data-label="Key parameters"><code>targetId</code>, <code>expression</code> (max 50,000 chars)</td><td data-label="Description">Evaluate a JavaScript expression (may return a Promise) in an owned tab and return its JSON result.</td></tr>
    <tr><td data-label="Tool"><code>extract_page</code></td><td data-label="Key parameters"><code>targetId</code>, <code>maxTextChars</code> (default 6000), <code>maxElements</code> (default 100)</td><td data-label="Description">DOM-first structured extraction: URL, title, visible text, headings, links, form fields and interactive elements with selectors and bounding boxes.</td></tr>
    <tr><td data-label="Tool"><code>screenshot_tab</code></td><td data-label="Key parameters"><code>targetId</code>, <code>format</code> (png/webp), <code>fullPage</code>, <code>savePath</code>, <code>quality</code> (WebP)</td><td data-label="Description">Vision fallback: PNG/WebP screenshot returned as MCP image content, optionally saved to a file.</td></tr>
    </tbody></table></div>
    </section>
    <section class="section" id="privacy">
    <h2>Local padlock privacy stand-off</h2>
    <p><strong>In plain English:</strong> imagine the assistant is helping you with a task and the website asks you to sign in. Privacy stand-off is the companion politely stepping out of the room: it notices the login, verification or bot-check page, puts a padlock on that tab, and refuses to read or type anything there until you have finished and moved on. It all happens locally on your machine, and it only looks at clues such as the page address and whether a password box exists, never at what you type.</p>
    <p>Implemented in <code>src/privacy.ts</code> and enforced by the local companion in all three transport modes, before any response leaves your machine. An owned tab is locked (<code>privacyLocked: true</code>) when any of these match:</p>
    <div class="table-wrap docs-table"><table><thead><tr><th scope="col">Reason</th><th scope="col">Trigger</th></tr></thead><tbody>
    <tr><td data-label="Reason"><code>password-field</code></td><td data-label="Trigger">The page contains an enabled <code>input[type="password"]</code>.</td></tr>
    <tr><td data-label="Reason"><code>mfa-otp</code></td><td data-label="Trigger">An input with <code>autocomplete="one-time-code"</code>, or whose name, id or autocomplete matches otp, totp, mfa, 2fa, passcode, verification code, security code or auth code.</td></tr>
    <tr><td data-label="Reason"><code>turnstile</code></td><td data-label="Trigger">Cloudflare Turnstile: host <code>challenges.cloudflare.com</code>, path <code>/cdn-cgi/challenge-platform</code>, or Turnstile widgets/iframes in the DOM.</td></tr>
    <tr><td data-label="Reason"><code>captcha</code></td><td data-label="Trigger">hCaptcha or reCAPTCHA hosts (<code>hcaptcha.com</code>, <code>recaptcha.net</code>, <code>google.com/recaptcha</code>) or their widgets/iframes in the DOM.</td></tr>
    <tr><td data-label="Reason"><code>cloudflare-access</code></td><td data-label="Trigger">Host <code>cloudflareaccess.com</code> / <code>*.cloudflareaccess.com</code>, or path <code>/cdn-cgi/access</code>.</td></tr>
    <tr><td data-label="Reason"><code>auth-url</code></td><td data-label="Trigger">Known identity providers (<code>accounts.google.com</code>, <code>login.microsoftonline.com</code>, <code>login.live.com</code>, <code>appleid.apple.com</code>, <code>id.atlassian.com</code>, <code>*.auth0.com</code>, <code>*.okta.com</code>, <code>*.onelogin.com</code>), or a path segment such as login, signin, sso, oauth, authorize, auth, mfa, 2fa, otp, passcode, verify, verification, password, reset-password, forgot-password or challenge.</td></tr>
    </tbody></table></div>
    <p>Detection uses URL metadata and strictly boolean DOM presence checks; it never reads input values, page text, HTML or screenshots. There is no separate banking-site rule: a banking page is locked when it matches one of the triggers above (for example a password or OTP field, or a login path).</p>
    <h3>While locked</h3>
    <ul class="check-list">
    <li>Content-reading and input tools are hard-refused at the server layer: <code>extract_page</code>, <code>screenshot_tab</code>, <code>evaluate_page</code>, <code>click</code>, <code>drag</code>, <code>move_mouse</code>, <code>scroll</code>, <code>type_text</code>, <code>press_key</code>, and <code>set_tab_working</code> with <code>active: true</code>. The error starts <code>Privacy stand-off active on tab &lt;targetId&gt; (reason: &lt;reason&gt;)</code>.</li>
    <li>The active viewport border fades out, the bot cursor hides, and the hourglass is replaced by a padlock (🔒 title prefix and SVG padlock favicon).</li>
    <li>The assistant should not retry blocked tools; it calls <code>wait_for_privacy_release</code>, which resolves once the user navigates away from the sensitive page.</li>
    </ul>
    </section>
    <section class="section" id="ownership">
    <h2>Tab ownership &amp; Tab Groups</h2>
    <p><strong>In plain English:</strong> the assistant gets its own browser and its own set of tabs, a bit like a guest room. It can rearrange its own room freely, but it cannot wander into yours: tabs you opened yourself are off limits.</p>
    <ul class="check-list">
    <li><strong>Isolated profile.</strong> The browser always runs with its own <code>--user-data-dir</code>; personal browser profile paths, the home directory and filesystem roots are refused.</li>
    <li><strong>Strict ownership.</strong> Only tabs created by <code>open_tab</code> are controllable. Every read, navigation, input, screenshot, focus and close checks ownership first. Ownership is stored in <code>browser-companion-owned-tabs.json</code> in the profile dir and survives server restarts; a corrupt state file fails closed.</li>
    <li><strong>Reconnect only to our own instance.</strong> A marker file (<code>browser-companion-instance.json</code>) records pid, port and profile; the server verifies it before reconnecting, so a personal browser with debugging enabled is never used.</li>
    <li><strong>Title prefixes (always on).</strong> Owned tabs show <code>[&lt;label&gt;]</code> or <code>[&lt;label&gt; · &lt;tag&gt;]</code>, and <code>[&lt;label&gt; · working]</code> while an action runs.</li>
    <li><strong>Native Tab Groups.</strong> The bundled MV3 helper places newly opened owned tabs into a colored Tab Group named <code>&lt;label&gt;</code> (or <code>&lt;label&gt; · &lt;tag&gt;</code>), reusing an existing group of the same name. If disabled or unavailable (for example headless), it falls back silently to title prefixes.</li>
    <li><strong>URL policy.</strong> Only <code>http://</code> and <code>https://</code> unless <code>--allow-unsafe-urls</code>; URLs with embedded credentials are always rejected.</li>
    <li><strong>Where new tabs go in v0.2.0.</strong> <code>open_tab</code> adds a tab to the companion browser's existing window unless <code>newWindow: true</code> is passed. The unreleased bot-owned window default and <code>--tack</code> are described under <a href="#unreleased">Not released yet</a>.</li>
    </ul>
    </section>
    <section class="section" id="multibrowser">
    <h2>Multi-browser (v0.2.0, opt-in)</h2>
    <p>By default only the primary startup browser is allowed. Start the server with <code>--allowed-browsers brave,chrome,edge</code> or <code>--allowed-browsers all</code> (or <code>BCM_ALLOWED_BROWSERS</code>) to let the assistant use more Chromium-family browsers from the same server, for example for cross-browser checks.</p>
    <ol>
    <li>Call <code>list_browsers</code> to see which browsers are installed, allowed and running.</li>
    <li>Pass <code>browser</code> (for example <code>"chrome"</code>, <code>"brave"</code>, <code>"edge"</code>, <code>"chromium"</code> or <code>"custom"</code>) to <code>open_tab</code>.</li>
    <li>Each secondary browser starts on demand with its own isolated profile (<code>&lt;profileDir&gt;/browsers/&lt;name&gt;</code>) and its own loopback port.</li>
    <li>Tab-scoped tools route to the browser that owns the <code>targetId</code>. <code>stop_browser</code> closes every companion browser it started.</li>
    </ol>
    </section>
    <section class="section" id="keys">
    <h2>API keys, auth &amp; secret hygiene</h2>
    <ul class="check-list">
    <li><strong>Issue once.</strong> <code>/register</code> verifies Cloudflare Turnstile, stores the developer record, and shows the new key (<code>gen_live_...</code> on production) exactly once with a copy button. Only its SHA-256 hash is stored, scoped to <code>ksdm/browser-companion-mcp</code>.</li>
    <li><strong>Revoke instantly.</strong> Paste the key into the revoke form at <code>/register#revoke</code> (POST <code>/revoke</code>, Turnstile-protected). Revoked keys are rejected by the gateway, and live companion WebSockets are closed with code <code>4001</code>.</li>
    <li><strong>Prefer environment variables.</strong> Pass relay keys via <code>BCM_RELAY_TOKEN</code> and HTTP tokens via <code>BCM_AUTH_TOKEN</code>. <code>--relay-token</code> / <code>--auth-token</code> put secrets in the process argument list, where other local users and tools can read them (for example via <code>ps</code>).</li>
    </ul>
    <h3>Load the key from your OS keyring at start</h3>
    <div class="table-wrap docs-table"><table><thead><tr><th scope="col">OS</th><th scope="col">Store</th><th scope="col">Load into <code>BCM_RELAY_TOKEN</code></th></tr></thead><tbody>
    <tr><td data-label="OS">Linux (GNOME Keyring)</td><td data-label="Store"><code>secret-tool store --label="a.genticly relay" service a.genticly account relay</code></td><td data-label="Load into \`BCM_RELAY_TOKEN\`"><code>export BCM_RELAY_TOKEN="$(secret-tool lookup service a.genticly account relay)"</code></td></tr>
    <tr><td data-label="OS">macOS Keychain</td><td data-label="Store"><code>security add-generic-password -s a.genticly-relay -a relay -w</code></td><td data-label="Load into \`BCM_RELAY_TOKEN\`"><code>export BCM_RELAY_TOKEN="$(security find-generic-password -s a.genticly-relay -a relay -w)"</code></td></tr>
    <tr><td data-label="OS">Windows</td><td data-label="Store">Store the key in Windows Credential Manager (Credential Manager → Generic credential)</td><td data-label="Load into \`BCM_RELAY_TOKEN\`">Read it into <code>$env:BCM_RELAY_TOKEN</code> with a credential helper before starting the companion</td></tr>
    </tbody></table></div>
    <pre><code>export BCM_RELAY_TOKEN="$(secret-tool lookup service a.genticly account relay)"
    npx -y browser-companion-mcp --relay ${escapeHtml(c.relayWs)} --e2ee --e2ee-peer-pubkey &lt;agent-x25519-pubkey-base64url&gt;</code></pre>
    </section>
    <section class="section" id="limits">
    <h2>Rate limits &amp; quotas (Free Beta defaults)</h2>
    <div class="table-wrap docs-table"><table><thead><tr><th scope="col">Limit</th><th scope="col">Default</th><th scope="col">When exceeded</th></tr></thead><tbody>
    <tr><td data-label="Limit">MCP requests per day (UTC)</td><td data-label="Default">1,000 per key</td><td data-label="When exceeded">HTTP <code>429 RATE_LIMIT_DAILY</code></td></tr>
    <tr><td data-label="Limit">MCP requests per minute (sliding 60 s)</td><td data-label="Default">30 per key</td><td data-label="When exceeded">HTTP <code>429 RATE_LIMIT_RPM</code> with <code>Retry-After</code></td></tr>
    <tr><td data-label="Limit">Concurrent companion sessions</td><td data-label="Default">1 per key</td><td data-label="When exceeded">A newer companion connection replaces the old one, which is closed with <code>4003</code></td></tr>
    <tr><td data-label="Limit">Max frame size</td><td data-label="Default">2 MB</td><td data-label="When exceeded">HTTP <code>413 FRAME_TOO_LARGE</code>; WebSocket close <code>1009</code></td></tr>
    <tr><td data-label="Limit">Idle timeout</td><td data-label="Default">15 minutes</td><td data-label="When exceeded">Companion WebSocket closed with <code>1000</code> (Idle timeout)</td></tr>
    <tr><td data-label="Limit">Request timeout</td><td data-label="Default">60 seconds</td><td data-label="When exceeded">HTTP <code>504 COMPANION_TIMEOUT</code></td></tr>
    <tr><td data-label="Limit">Key exchange timeout</td><td data-label="Default">10 seconds</td><td data-label="When exceeded">HTTP <code>504 KEY_EXCHANGE_TIMEOUT</code></td></tr>
    </tbody></table></div>
    </section>
    <section class="section" id="gateway-http-responses">
    <h2>Gateway HTTP responses</h2>
    <div class="table-wrap docs-table"><table><thead><tr><th scope="col">Status</th><th scope="col">Code</th><th scope="col">Meaning</th></tr></thead><tbody>
    <tr><td data-label="Status">400</td><td data-label="Code"><code>INVALID_PATH</code>, <code>INVALID_SLUG</code>, <code>RESERVED_SLUG</code>, <code>INVALID_JSON</code>, <code>UNSUPPORTED_FRAME</code>, <code>UNSUPPORTED_SUBPROTOCOL</code></td><td data-label="Meaning">Malformed path, body, frame, or wrong WebSocket subprotocol</td></tr>
    <tr><td data-label="Status">401</td><td data-label="Code"><code>MISSING_API_KEY</code>, <code>INVALID_API_KEY</code></td><td data-label="Meaning">No Bearer key, or unknown key</td></tr>
    <tr><td data-label="Status">403</td><td data-label="Code"><code>KEY_REVOKED</code>, <code>APP_SCOPE_MISMATCH</code>, <code>APP_UNAVAILABLE</code>, <code>IP_BLOCKED</code></td><td data-label="Meaning">Revoked key, key scoped to another owner/application, unavailable app, or blocked IP</td></tr>
    <tr><td data-label="Status">404</td><td data-label="Code"><code>NOT_FOUND</code>, <code>UNSUPPORTED_API_VERSION</code></td><td data-label="Meaning">Unknown route or API version</td></tr>
    <tr><td data-label="Status">405</td><td data-label="Code"><code>METHOD_NOT_ALLOWED</code></td><td data-label="Meaning">Use WebSocket upgrade (companion) or POST (agent client)</td></tr>
    <tr><td data-label="Status">409</td><td data-label="Code"><code>DUPLICATE_CORRELATION_ID</code></td><td data-label="Meaning">A request with this id is already in flight</td></tr>
    <tr><td data-label="Status">413</td><td data-label="Code"><code>FRAME_TOO_LARGE</code></td><td data-label="Meaning">Body over 2 MB</td></tr>
    <tr><td data-label="Status">429</td><td data-label="Code"><code>RATE_LIMIT_RPM</code>, <code>RATE_LIMIT_DAILY</code></td><td data-label="Meaning">Rate limit or daily quota exceeded</td></tr>
    <tr><td data-label="Status">502</td><td data-label="Code"><code>INVALID_COMPANION_RESPONSE</code></td><td data-label="Meaning">Companion response did not match request mode (E2EE vs plaintext)</td></tr>
    <tr><td data-label="Status">503</td><td data-label="Code"><code>COMPANION_OFFLINE</code>, <code>GATEWAY_PAUSED</code></td><td data-label="Meaning">No companion connected for this key, or gateway paused</td></tr>
    <tr><td data-label="Status">504</td><td data-label="Code"><code>COMPANION_TIMEOUT</code>, <code>KEY_EXCHANGE_TIMEOUT</code></td><td data-label="Meaning">Companion did not respond in time</td></tr>
    </tbody></table></div>
    </section>
    <section class="section" id="unreleased">
    <h2>Not released yet</h2>
    <h3>On <code>staging</code> (v0.3.0, unreleased)</h3>
    <p><strong>Firefox over WebDriver BiDi.</strong> Firefox is driven over native WebDriver BiDi, with no <code>geckodriver</code>. Allow it with <code>--allowed-browsers firefox</code> (or <code>all</code>) and pass <code>browser: "firefox"</code>, or select it as the primary browser with <code>--browser</code> pointing at Firefox. A Firefox OS default is not picked automatically. Firefox has no Chromium Tab Groups, so its owned tabs are marked by the title prefix. When the Firefox profile would sit under a hidden directory (such as <code>~/.local/share</code>) or under <code>/tmp</code>, Firefox uses <code>~/browser-companion-mcp/firefox-profile</code> instead, because Snap Firefox cannot open hidden directories and has a private <code>/tmp</code>.</p>
    <p><strong>GNOME Wayland focus helper (Linux).</strong> On GNOME Wayland (GNOME Shell 45–51), a background window cannot raise itself. <code>browser-companion-mcp install-gnome-helper</code> installs the bundled GNOME Shell extension, which exports only <code>Ping()</code> and <code>ActivateWindow(pid, titleHint)</code> on the session bus (no <code>Shell.Eval</code>). Log out and back in once after installing. <code>uninstall-gnome-helper</code> removes it. Without the helper, <code>focus_tab</code> sends an urgent desktop notification instead. Privacy-locked tabs never put their titles in notifications.</p>
    <p><strong>Calling-agent brand labels.</strong> The bot cursor badge shows the brand of the AI app driving the companion. When <code>--label</code> / <code>BROWSER_COMPANION_LABEL</code> is not set explicitly, owned tab title prefixes (for example <code>[Claude]</code>) and Chromium Tab Group names use the same brand; an explicit <code>--label</code> keeps tab titles and groups unchanged. Resolution order, first non-empty wins:</p>
    <ol>
    <li><code>agentName</code> on <code>open_tab</code> (kept for that tab) or <code>launch_browser</code> (session default).</li>
    <li><code>X-Agent-Name</code> request header in <code>--http</code> mode (or <code>agentName</code> / <code>headers["x-agent-name"]</code> metadata on a relay <code>mcp_request</code> frame, if the relay forwards it).</li>
    <li>MCP <code>initialize</code> <code>clientInfo.name</code> (for example <code>claude-code</code> → <code>Claude</code>, <code>cursor-vscode</code> → <code>Cursor</code>, <code>grok-bot</code> → <code>Grok</code>).</li>
    <li><code>--agent-name &lt;name&gt;</code> or <code>BCM_AGENT_NAME</code>.</li>
    <li><code>Agent</code>.</li>
    </ol>
    <p>Known brands: Grok, Codex, Cursor, Claude, Windsurf, Copilot, ChatGPT, Gemini, Cline, Roo, OpenCode, Aider, Continue, Zed, Goose, Kiro. Other names are stripped of HTML/control characters, trimmed, and truncated to 16 characters.</p>
    <p><strong>Stale-browser recovery.</strong> <code>stop_browser</code> accepts <code>browser</code> (stop one browser) and <code>force: true</code> (also terminate a verified stale companion-owned process left by an earlier server). Disable forced recovery with <code>--no-process-recovery</code> or <code>BCM_PROCESS_RECOVERY=0</code>.</p>
    <p><strong>11 more tools (34 in total):</strong></p>
    <div class="table-wrap docs-table"><table><thead><tr><th scope="col">Tool</th><th scope="col">Description</th></tr></thead><tbody>
    <tr><td data-label="Tool"><code>wait_for</code></td><td data-label="Description">Wait for a selector state, text, URL change or the page settling; reports met and unmet conditions on timeout. Page-content conditions are not checked while privacy-locked.</td></tr>
    <tr><td data-label="Tool"><code>set_handover</code></td><td data-label="Description">Advisory on-page banner ("working" or "your turn"); never blocks clicks, clears on navigation, <code>stop_browser</code>, or if the agent disconnects.</td></tr>
    <tr><td data-label="Tool"><code>wait_for_user</code></td><td data-label="Description">After a handover, wait until the URL changes, using URL metadata only.</td></tr>
    <tr><td data-label="Tool"><code>fill_form</code></td><td data-label="Description">Fill fields by selector/ref or label without submitting; reads values back; never returns password or card values.</td></tr>
    <tr><td data-label="Tool"><code>get_console_logs</code></td><td data-label="Description">Read-only console messages for an owned tab; nothing while privacy-locked; token-like text redacted.</td></tr>
    <tr><td data-label="Tool"><code>get_network_logs</code></td><td data-label="Description">Read-only requests (method, URL, status, duration, failure); headers, cookies and bodies never captured; tokens in URLs redacted.</td></tr>
    <tr><td data-label="Tool"><code>handle_dialog</code></td><td data-label="Description">Report or accept/dismiss a JavaScript dialog.</td></tr>
    <tr><td data-label="Tool"><code>upload_file</code></td><td data-label="Description">Set files on a file input, only from <code>&lt;profile&gt;/companion-uploads</code> or folders in <code>BCM_UPLOAD_DIRS</code>.</td></tr>
    <tr><td data-label="Tool"><code>get_downloads</code></td><td data-label="Description">List downloads of an owned tab, saved in <code>&lt;profile&gt;/companion-downloads</code>; never opened or run.</td></tr>
    <tr><td data-label="Tool"><code>set_viewport</code></td><td data-label="Description">Emulate a viewport by preset (<code>iphone-se</code>, <code>iphone-14</code>, <code>pixel-7</code>, <code>ipad-mini</code>) or width/height; <code>reset</code> restores it.</td></tr>
    <tr><td data-label="Tool"><code>recording</code></td><td data-label="Description">Optional PNG-frame recording to <code>&lt;profile&gt;/companion-recordings</code>; off by default, REC indicator, length limit, paused while privacy-locked.</td></tr>
    </tbody></table></div>
    <p>Frames and shadow DOM: <code>extract_page</code> also returns frame and shadow-host refs, and the privacy lock covers the whole tab when a frame or shadow root shows a sensitive field. Payment card fields are treated as sensitive (<code>payment-card</code>).</p>
    <h3>On <code>feat/window-isolation-default</code> (unreleased)</h3>
    <p><code>open_tab</code> gains <code>windowTargetId</code> and <code>tack</code>, opens a new bot-owned window by default, and reports <code>opened</code>, <code>status</code>, <code>windowConfirmed</code>, <code>windowCreated</code>, <code>confirmedWindowId</code>, <code>owner</code>, <code>isolation</code> and <code>tack</code>. <code>agentName</code> is also accepted. See <a href="/docs/browser-companion-mcp/transports#unreleased">Transports: Not released yet</a>.</p>
    <p>Window sizing and maximise (planned <code>set_window_bounds</code>), per-bot companion instances and the leftover-window fix are part of v0.4.0, which is still being built, and are not documented here.</p>
    </section>`;
  return page(env, url, "/docs/browser-companion-mcp/tools", "a.genticly — browser-companion-mcp Tools & Features", "The 23 MCP tools in browser-companion-mcp v0.2.0, privacy stand-off, tab ownership, Tab Groups, multi-browser, API keys and quotas, plus unreleased tools.", body);
}

// ---------------------------------------------------------------- troubleshooting
export function handleDocsTroubleshooting(env: Env, url: URL): Response {
  const c = ctxFor(env);
  const body = `
<section class="hero">
      <div class="eyebrow">browser-companion-mcp &middot; Help</div>
      <h1>Troubleshooting &amp; help</h1>
      <p class="page-lead">Something not working? Most hiccups come down to a handful of causes. Find the symptom that matches what you see, grouped by transport, and apply the fix next to it. If you are still stuck, <a href="/contact">contact us</a>. The fixes below are for released v0.2.0 unless a row says otherwise.</p>
    </section>
    ${toc([["browser", "Browser & CDP"], ["privacy", "Privacy stand-off: padlock on a login page"], ["http", "--http errors"], ["relay", "Relay errors"], ["e2ee", "E2EE"], ["portal", "Registration & Turnstile"], ["unreleased", "Not released yet"]])}

    <section class="section" id="browser">
    <h2>Browser &amp; CDP</h2>
    <div class="table-wrap docs-table"><table><thead><tr><th scope="col">Symptom</th><th scope="col">Cause &amp; fix</th></tr></thead><tbody>
    <tr><td data-label="Symptom">Port <code>9222</code> already in use</td><td data-label="Cause &amp; fix">If something else holds <code>9222</code>, the companion picks a free loopback port automatically. It never uses a personal browser with remote debugging enabled, because it verifies the profile marker and process command line. To free <code>9222</code>, disable remote debugging in the personal browser (Brave: <code>brave://inspect/#remote-debugging</code>; Chrome/Chromium: check for <code>--remote-debugging-port=9222</code>).</td></tr>
    <tr><td data-label="Symptom">Assistant cannot see or control a tab</td><td data-label="Cause &amp; fix">Only tabs opened with <code>open_tab</code> are owned. Open the page through <code>open_tab</code>, then use the returned <code>targetId</code>.</td></tr>
    <tr><td data-label="Symptom">Tabs are not grouped</td><td data-label="Cause &amp; fix">The Tab Groups helper is disabled (<code>--no-tab-groups</code> / <code>BROWSER_COMPANION_TAB_GROUPS=0</code>) or unavailable (headless or a browser that blocks <code>--load-extension</code>). Title prefixes still mark owned tabs.</td></tr>
    <tr><td data-label="Symptom">Wrong browser launches</td><td data-label="Cause &amp; fix">Set <code>--browser &lt;path&gt;</code> or <code>BROWSER_COMPANION_BIN</code>. Otherwise the OS default Chromium-family browser is used, then Brave → Chrome → Chromium → Edge.</td></tr>
    <tr><td data-label="Symptom"><code>Browser "&lt;name&gt;" is not allowed</code></td><td data-label="Cause &amp; fix">Secondary browsers need an opt-in: start with <code>--allowed-browsers &lt;name&gt;</code> or <code>--allowed-browsers all</code> (or <code>BCM_ALLOWED_BROWSERS</code>). <code>list_browsers</code> shows what is allowed.</td></tr>
    <tr><td data-label="Symptom">Old windows reappear</td><td data-label="Cause &amp; fix">Fresh launches clear stale session-restore files by default. Restore is opt-in via <code>--restore-session</code> or <code>BROWSER_COMPANION_RESTORE_SESSION=1</code>.</td></tr>
    <tr><td data-label="Symptom">Start completely fresh</td><td data-label="Cause &amp; fix"><code>browser-companion-launch --stop</code>, then remove <code>~/.local/share/browser-companion-mcp/profile</code> (clears companion cookies, logins and tab state only).</td></tr>
    </tbody></table></div>
    </section>
    <section class="section" id="privacy">
    <h2>Privacy stand-off: padlock on a login page</h2>
    <p>This is expected: the tab shows the padlock and read/input tools return <code>Privacy stand-off active on tab ... (reason: ...)</code>. Do not retry the blocked tool. Ask the user to sign in or complete verification, and call <code>wait_for_privacy_release</code>. It resolves with <code>released: true</code> once the tab leaves the sensitive page, or returns <code>timedOut: true</code> with <code>privacyLocked: true</code> if the timeout (default 240000 ms) passes.</p>
    </section>
    <section class="section" id="http">
    <h2><code>--http</code> errors</h2>
    <div class="table-wrap docs-table"><table><thead><tr><th scope="col">Response</th><th scope="col">Cause &amp; fix</th></tr></thead><tbody>
    <tr><td data-label="Response"><code>401 Unauthorized</code></td><td data-label="Cause &amp; fix">The server has a token configured (via <code>BCM_AUTH_TOKEN</code>, <code>--auth-token</code>, <code>--require-auth</code>, or a non-loopback bind) and the request lacks a matching <code>Authorization: Bearer &lt;token&gt;</code> header. If the token was auto-generated, copy it from the server's stderr output.</td></tr>
    <tr><td data-label="Response"><code>403 Forbidden: cross-origin request rejected</code></td><td data-label="Cause &amp; fix">The request carried an <code>Origin</code> that is neither loopback nor listed in <code>--allowed-origins</code> / <code>BCM_ALLOWED_ORIGINS</code>. Add the exact origin (scheme + host + port).</td></tr>
    <tr><td data-label="Response"><code>404</code> with <code>Session not found</code></td><td data-label="Cause &amp; fix">The <code>mcp-session-id</code> is unknown, for example after a server restart. Start a new session with an <code>initialize</code> POST.</td></tr>
    <tr><td data-label="Response"><code>400</code> missing <code>mcp-session-id</code></td><td data-label="Cause &amp; fix">GET/DELETE without a session header. Send the session id returned by <code>initialize</code>.</td></tr>
    <tr><td data-label="Response"><code>413</code></td><td data-label="Cause &amp; fix">Request body over 4 MiB.</td></tr>
    <tr><td data-label="Response">Cannot use --http and --relay together</td><td data-label="Cause &amp; fix">Choose one transport mode per process.</td></tr>
    </tbody></table></div>
    </section>
    <section class="section" id="relay">
    <h2>Relay errors</h2>
    ${hostsNote(c)}
    <div class="table-wrap docs-table"><table><thead><tr><th scope="col">Symptom</th><th scope="col">Cause &amp; fix</th></tr></thead><tbody>
    <tr><td data-label="Symptom">WebSocket close <code>4001</code>; companion logs "closed permanently" and exits</td><td data-label="Cause &amp; fix">The API key is revoked or unauthorized. Issue a new key at <a href="/register">/register</a> and update <code>BCM_RELAY_TOKEN</code>. A revoked key is not retried.</td></tr>
    <tr><td data-label="Symptom">Close <code>4003</code></td><td data-label="Cause &amp; fix">Forbidden, or this companion was replaced by a newer companion session for the same key (limit: 1 concurrent session). In v0.2.0 the companion stops; stop the other companion and start this one again. See <a href="#unreleased">Not released yet</a> for the branch that changes this.</td></tr>
    <tr><td data-label="Symptom">Close <code>4004</code></td><td data-label="Cause &amp; fix">Invalid endpoint. Check the URL is exactly the relay URL for this environment.</td></tr>
    <tr><td data-label="Symptom">Close <code>1008</code></td><td data-label="Cause &amp; fix">Policy violation. Check the client speaks subprotocol <code>mcp-relay-v1</code>.</td></tr>
    <tr><td data-label="Symptom">Close <code>1000</code> Idle timeout</td><td data-label="Cause &amp; fix">No activity for 15 minutes; the companion reconnects automatically.</td></tr>
    <tr><td data-label="Symptom">HTTP <code>401</code> <code>MISSING_API_KEY</code> / <code>INVALID_API_KEY</code></td><td data-label="Cause &amp; fix">Send <code>Authorization: Bearer &lt;API key&gt;</code>. Beta keys (<code>gen_test_</code>) work only on <code>testing-a.genticly.com</code>; production keys (<code>gen_live_</code>) only on <code>a.genticly.com</code>.</td></tr>
    <tr><td data-label="Symptom">HTTP <code>403</code> <code>KEY_REVOKED</code> / <code>APP_SCOPE_MISMATCH</code></td><td data-label="Cause &amp; fix">The key was revoked, or it is scoped to a different <code>&lt;owner&gt;/&lt;application&gt;</code>.</td></tr>
    <tr><td data-label="Symptom">HTTP <code>503</code> <code>COMPANION_OFFLINE</code></td><td data-label="Cause &amp; fix">No companion is connected for this key. Start the companion with <code>--relay</code> using the same key, and check <code>GET .../status</code>. If a companion was running and then went offline, check its log for a <code>4003</code> close: another connection with the same key may have replaced it.</td></tr>
    <tr><td data-label="Symptom">HTTP <code>429</code> <code>RATE_LIMIT_RPM</code> / <code>RATE_LIMIT_DAILY</code></td><td data-label="Cause &amp; fix">Over 30 requests/minute or 1,000/day. Honour <code>Retry-After</code> for the per-minute limit; the daily quota resets at 00:00 UTC.</td></tr>
    <tr><td data-label="Symptom">HTTP <code>413</code> <code>FRAME_TOO_LARGE</code></td><td data-label="Cause &amp; fix">Request over 2 MB. Use smaller payloads, for example viewport rather than full-page screenshots.</td></tr>
    <tr><td data-label="Symptom">Refusing insecure relay URL</td><td data-label="Cause &amp; fix">Use <code>wss://</code>; <code>ws://</code> is allowed only on loopback.</td></tr>
    </tbody></table></div>
    </section>
    <section class="section" id="e2ee">
    <h2>E2EE</h2>
    <div class="table-wrap docs-table"><table><thead><tr><th scope="col">Symptom</th><th scope="col">Cause &amp; fix</th></tr></thead><tbody>
    <tr><td data-label="Symptom"><code>Peer X25519 public key does not match pinned --e2ee-peer-pubkey</code></td><td data-label="Cause &amp; fix">The agent presented a different X25519 key than the pinned one. Confirm the agent's current public key out of band; update <code>--e2ee-peer-pubkey</code> / <code>BCM_E2EE_PEER_PUBKEY</code> only if the change is expected. The pin must be the 32-byte key in base64url.</td></tr>
    <tr><td data-label="Symptom"><code>plaintext mcp_request rejected</code></td><td data-label="Cause &amp; fix">The companion runs with <code>--e2ee</code> but the agent sent plaintext. The agent must perform <code>key_exchange</code> and send <code>e2ee_v1</code> envelopes.</td></tr>
    <tr><td data-label="Symptom">HTTP <code>504</code> <code>KEY_EXCHANGE_TIMEOUT</code></td><td data-label="Cause &amp; fix">The companion did not answer <code>key_exchange</code> within 10 s; check that it was started with <code>--e2ee</code>.</td></tr>
    <tr><td data-label="Symptom">HTTP <code>502</code> <code>INVALID_COMPANION_RESPONSE</code></td><td data-label="Cause &amp; fix">Companion response mode (E2EE vs plaintext) did not match the request.</td></tr>
    <tr><td data-label="Symptom"><code>Replayed e2ee_v1 nonce rejected</code></td><td data-label="Cause &amp; fix">An envelope nonce was reused. Send each envelope once.</td></tr>
    </tbody></table></div>
    </section>
    <section class="section" id="portal">
    <h2>Registration &amp; Turnstile</h2>
    <ul class="check-list">
    <li>If registration reports that the Turnstile check failed, complete the Turnstile widget again and resubmit; tokens are single-use and expire.</li>
    <li>The key is shown only once. If you lose it, revoke it at <a href="/register#revoke">/register#revoke</a> and register a new one.</li>
    <li>Need more help? <a href="/contact">Contact us</a>.</li>
    </ul>
    </section>
    <section class="section" id="unreleased">
    <h2>Not released yet</h2>
    <div class="table-wrap docs-table"><table><thead><tr><th scope="col">Symptom</th><th scope="col">Where</th><th scope="col">Cause &amp; fix</th></tr></thead><tbody>
    <tr><td data-label="Symptom"><code>open_tab</code> opened a new window instead of a tab</td><td data-label="Where"><code>feat/window-isolation-default</code></td><td data-label="Cause &amp; fix">Expected: by default <code>open_tab</code> opens a new window owned by the calling agent. To add a tab to a window the agent already opened, pass <code>windowTargetId</code>. To get the v0.2.0 behaviour, start with <code>--tack</code> / <code>BCM_TACK=1</code> or pass <code>tack: true</code>.</td></tr>
    <tr><td data-label="Symptom"><code>open_tab</code> result has <code>opened: false</code> or <code>status: "not_confirmed"</code></td><td data-label="Where"><code>feat/window-isolation-default</code></td><td data-label="Cause &amp; fix">The tab or new window could not be confirmed; read <code>notConfirmedReason</code>. Do not assume the window is visible.</td></tr>
    <tr><td data-label="Symptom">Refused to add a tab to the window of <code>windowTargetId</code></td><td data-label="Where"><code>feat/window-isolation-default</code></td><td data-label="Cause &amp; fix">That window belongs to another agent, holds tabs the companion does not own, or was not opened as a new window by <code>open_tab</code>. Open a new window instead.</td></tr>
    <tr><td data-label="Symptom">Companion log: "Relay slot was taken by a newer companion connection (code 4003)"</td><td data-label="Where"><code>feat/window-isolation-default</code></td><td data-label="Cause &amp; fix">Another companion connected with the same key. This companion waits and reconnects once the relay reports no companion. Stop the other companion if this one should hold the slot.</td></tr>
    <tr><td data-label="Symptom"><code>--e2ee on --relay requires the client's pinned public key</code></td><td data-label="Where"><code>feat/relay-session-hardening</code></td><td data-label="Cause &amp; fix">Start with <code>--e2ee-peer-pubkey &lt;base64url&gt;</code> or set <code>BCM_E2EE_PEER_PUBKEY</code> to the client's 32-byte X25519 public key.</td></tr>
    <tr><td data-label="Symptom">Firefox does not start as a secondary browser</td><td data-label="Where"><code>staging</code></td><td data-label="Cause &amp; fix">Allow it with <code>--allowed-browsers firefox</code>, and check <code>list_browsers</code>.</td></tr>
    <tr><td data-label="Symptom"><code>focus_tab</code> does not raise the window on GNOME Wayland</td><td data-label="Where"><code>staging</code></td><td data-label="Cause &amp; fix">Install the focus helper with <code>browser-companion-mcp install-gnome-helper</code>, then log out and back in. Until then an urgent desktop notification is sent instead.</td></tr>
    </tbody></table></div>
    </section>`;
  return page(env, url, "/docs/browser-companion-mcp/troubleshooting", "a.genticly — browser-companion-mcp Troubleshooting", "Fixes for browser-companion-mcp issues: CDP port, privacy stand-off, --http 401/403, relay close codes, rate limits and E2EE key pinning.", body);
}

// ---------------------------------------------------------------- /docs/browser-companion-mcp/tldr
export function handleDocsTldr(env: Env, url: URL): Response {
  const body = `
<section class="hero">
      <div class="eyebrow">browser-companion-mcp &middot; TLDR</div>
      <h1>browser-companion-mcp in short (TLDR)</h1>
      <p class="page-lead">Checked against the code on 21 Dec 2026. <strong>Released</strong> means npm <code>browser-companion-mcp@0.2.0</code>. Anything marked <strong>Unreleased</strong> is on <code>staging</code> or a feature branch and is not on npm yet.</p>
    </section>
    ${toc([["what-it-is", "What it is"], ["three-ways-to-connect", "Three ways to connect"], ["quick-start-local-stdio", "Quick start (local stdio)"], ["safety-in-one-glance", "Safety in one glance"], ["not-released-yet-do-not-rely-on-these-in-v0-2-0", "Not released yet (do not rely on these in v0.2.0)"], ["where-to-read-more", "Where to read more"]])}

    <section class="section" id="what-it-is">
    <h2>What it is</h2>
    <ul class="check-list">
    <li>A local MCP server that lets an AI assistant drive a <strong>dedicated browser</strong> with its <strong>own profile</strong>. Your everyday browser, bookmarks and logins are left alone.</li>
    <li>Released v0.2.0 drives Brave, Chrome, Chromium and Edge over loopback CDP. Firefox over WebDriver BiDi is <strong>unreleased</strong> (on <code>staging</code>).</li>
    <li>It controls <strong>only tabs it opened itself</strong> with <code>open_tab</code>. Tabs you opened are never listed, read, clicked or closed.</li>
    <li>On login, MFA, CAPTCHA or sign-in screens the <strong>privacy stand-off</strong> locks the tab: the assistant cannot read or type there until you finish.</li>
    </ul>
    </section>
    <section class="section" id="three-ways-to-connect">
    <h2>Three ways to connect</h2>
    <div class="table-wrap docs-table"><table><thead><tr><th scope="col">Mode</th><th scope="col">Use it when</th><th scope="col">Relay involved?</th></tr></thead><tbody>
    <tr><td data-label="Mode"><code>stdio</code> (default)</td><td data-label="Use it when">The AI app runs on the same computer and starts the server itself</td><td data-label="Relay involved?">No</td></tr>
    <tr><td data-label="Mode"><code>--http</code></td><td data-label="Use it when">You want a local or self-hosted HTTP endpoint (<code>/mcp</code>, default <code>127.0.0.1:3847</code>), optionally behind your own tunnel</td><td data-label="Relay involved?">No</td></tr>
    <tr><td data-label="Mode"><code>--relay &lt;wss-url&gt;</code></td><td data-label="Use it when">A remote AI agent needs to reach the browser on your computer through a.genticly.com</td><td data-label="Relay involved?">Yes, outbound <code>wss://</code> only</td></tr>
    </tbody></table></div>
    <ul class="check-list">
    <li><code>--http</code> and <code>--relay</code> cannot be combined.</li>
    <li>Local modes need no account and no key. The relay needs an API key in <code>BCM_RELAY_TOKEN</code>.</li>
    </ul>
    </section>
    <section class="section" id="quick-start-local-stdio">
    <h2>Quick start (local stdio)</h2>
    <pre><code>npx -y browser-companion-mcp</code></pre>
    <p>Point your MCP client at that command. It looks idle because it is waiting for the client.</p>
    </section>
    <section class="section" id="safety-in-one-glance">
    <h2>Safety in one glance</h2>
    <ul class="check-list">
    <li>Loopback only: the browser debug port and the default <code>--http</code> bind are on <code>127.0.0.1</code>.</li>
    <li>Own profile directory; personal profile paths are refused.</li>
    <li>Only <code>http://</code> and <code>https://</code> URLs unless <code>--allow-unsafe-urls</code>; URLs with embedded credentials are always refused.</li>
    <li>Keep keys and tokens in environment variables, never on the command line.</li>
    </ul>
    </section>
    <section class="section" id="not-released-yet-do-not-rely-on-these-in-v0-2-0">
    <h2>Not released yet (do not rely on these in v0.2.0)</h2>
    <ul class="check-list">
    <li><strong><code>staging</code>:</strong> Firefox, the GNOME Wayland focus helper, calling-agent brand labels, and 11 more tools (34 in total).</li>
    <li><strong><code>feat/window-isolation-default</code>:</strong> <code>open_tab</code> opens a new bot-owned window by default; <code>--tack</code> / <code>BCM_TACK</code> / <code>tack: true</code> opts back into a plain tab in an open window; open results report whether the window was confirmed; a companion replaced on the relay (close <code>4003</code> "replaced") waits and reconnects instead of stopping.</li>
    <li><strong><code>feat/relay-session-hardening</code>:</strong> <code>--e2ee</code> on <code>--relay</code> requires a pinned client key (<code>--e2ee-peer-pubkey</code> / <code>BCM_E2EE_PEER_PUBKEY</code>), and the used-message record survives a repeated key exchange.</li>
    </ul>
    </section>
    <section class="section" id="where-to-read-more">
    <h2>Where to read more</h2>
    <ul class="check-list">
    <li><a href="/docs/browser-companion-mcp">Quickstart &amp; client setup</a></li>
    <li><a href="/docs/browser-companion-mcp/transports">Transports, flags, architecture and security</a></li>
    <li><a href="/docs/browser-companion-mcp/tools">Tools &amp; features</a></li>
    <li><a href="/docs/browser-companion-mcp/troubleshooting">Troubleshooting</a></li>
    </ul>
    </section>`;
  return page(env, url, "/docs/browser-companion-mcp/tldr", "a.genticly — browser-companion-mcp TLDR", "A one-page summary of the browser-companion-mcp docs: what it is, stdio, --http and --relay, safety, and what is not released yet.", body);
}
