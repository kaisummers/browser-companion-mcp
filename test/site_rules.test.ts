import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { loadConfig, parseArgs } from "../src/config.js";
import { Companion } from "../src/companion.js";
import { createServer } from "../src/server.js";
import { detectInstalledBrowsers } from "../src/discovery.js";
import {
  EMPTY_SITE_RULES,
  is_denied_subresource,
  normalize_hostname,
  build_blocked_page_data_url,
  build_blocked_page_html,
  create_site_rules,
  evaluate_site_url,
  evaluate_subframe_urls,
  format_site_rules_status,
  match_site_pattern,
  normalize_site_pattern,
  parse_site_rule_list,
  redact_site_url,
} from "../src/site_rules.js";
import { UserBrowserSessionManager, is_site_denied } from "../src/user_browser_session.js";
import { remove_snap_safe_firefox_profiles } from "./firefox_profile_cleanup.js";

function make_temp_profile(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function find_chromium_binary(): string | undefined {
  const installed = detectInstalledBrowsers();
  for (const key of ["chrome", "chromium", "brave", "edge"] as const) {
    const found = installed.find((entry) => entry.browser === key && entry.installed && entry.executablePath);
    if (found?.executablePath) return found.executablePath;
  }
  return undefined;
}

function find_firefox_binary(): string | undefined {
  if (process.env.BCM_TEST_FIREFOX && fs.existsSync(process.env.BCM_TEST_FIREFOX)) {
    return process.env.BCM_TEST_FIREFOX;
  }
  const fallback = "/workspace/bcsb-firefox-verify/ff/firefox/firefox";
  if (fs.existsSync(fallback)) return fallback;
  const installed = detectInstalledBrowsers();
  const ff = installed.find((entry) => entry.browser === "firefox" && entry.installed && entry.executablePath);
  return ff?.executablePath ?? undefined;
}

interface TestSiteServer {
  port: number;
  hits: Map<string, number>;
  close(): Promise<void>;
}

async function start_test_site_server(): Promise<TestSiteServer> {
  const hits = new Map<string, number>();
  let server_port = 0;
  const server = http.createServer((req, res) => {
    const pathname = (req.url ?? "/").split("?")[0];
    hits.set(pathname, (hits.get(pathname) ?? 0) + 1);

    if (pathname === "/start") {
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      res.end(`<!doctype html><html><head><title>Allowed Start</title></head><body>
        <h1>Allowed Start</h1>
        <a id="go-blocked" href="http://127.0.0.1:${server_port}/blocked-link">Go to blocked site</a>
      </body></html>`);
      return;
    }
    if (pathname === "/redir") {
      res.writeHead(302, { Location: `http://127.0.0.1:${server_port}/redirect-target` });
      res.end();
      return;
    }
    if (pathname === "/with-subframe") {
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      res.end(`<!doctype html><html><head><title>With Subframe</title></head><body>
        <h1>Main Allowed</h1>
        <iframe src="http://127.0.0.1:${server_port}/subframe"></iframe>
      </body></html>`);
      return;
    }
    if (pathname === "/secret") {
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8", "Set-Cookie": "denied_secret=leaked; Path=/" });
      res.end("<!doctype html><html><head><title>Denied Secret</title></head><body>DENIED_SECRET_BODY<script>try{localStorage.setItem('denied_secret','leaked')}catch{}</script></body></html>");
      return;
    }
    if (pathname === "/asset") {
      res.writeHead(200, { "Content-Type": "text/plain" });
      res.end("denied asset");
      return;
    }
    if (pathname === "/actions") {
      const denied = `http://127.0.0.1:${server_port}`;
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      res.end(`<!doctype html><html><head><title>Actions</title></head><body>
        <h1>Actions</h1>
        <a id="enter-link" href="${denied}/enter-link">Enter link</a>
        <form id="f" action="${denied}/form-submit" method="get"><input id="q" name="q"></form>
        <img src="${denied}/asset-img" alt="">
        <script>
          fetch("${denied}/asset-fetch").catch(() => {});
          try { navigator.sendBeacon("${denied}/asset-beacon", "x"); } catch {}
        </script>
      </body></html>`);
      return;
    }
    if (pathname === "/worker-page") {
      const denied = `http://127.0.0.1:${server_port}`;
      const denied_ws = `ws://127.0.0.1:${server_port}`;
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      res.end(`<!doctype html><html><head><title>Worker &amp; WS</title></head><body>
        <h1>Worker &amp; WS</h1>
        <script>
          try {
            const ws = new WebSocket("${denied_ws}/ws-denied");
            ws.onerror = () => {};
          } catch {}
          const w = new Worker("/worker.js");
          w.onerror = () => {};
        </script>
      </body></html>`);
      return;
    }
    if (pathname === "/worker.js") {
      const denied = `http://127.0.0.1:${server_port}`;
      res.writeHead(200, { "Content-Type": "application/javascript; charset=utf-8" });
      res.end(`fetch("${denied}/worker-fetch").catch(() => {});`);
      return;
    }
    if (pathname === "/mock-page") {
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      res.end(`<!doctype html><html><head><title>Mock Page</title></head><body>
        <div id="out">pending</div>
        <script>
          fetch("/api/data").then((r) => r.text()).then((t) => { document.getElementById("out").textContent = t; }).catch(() => {});
        </script>
      </body></html>`);
      return;
    }
    if (pathname === "/api/data") {
      res.writeHead(200, { "Content-Type": "text/plain" });
      res.end("live-api");
      return;
    }
    if (pathname === "/popup") {
      const denied = `http://127.0.0.1:${server_port}`;
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      res.end(`<!doctype html><html><head><title>Popup</title></head><body>
        <button id="pop-denied" onclick="window.open('${denied}/popup-denied')">denied</button>
        <button id="pop-noopener" onclick="window.open('${denied}/popup-noopener', '_blank', 'noopener')">noopener</button>
        <button id="pop-js" onclick="window.open('javascript:document.title=1')">js</button>
        <button id="pop-blob" onclick="window.open(URL.createObjectURL(new Blob(['<p>blob</p>'], { type: 'text/html' })))">blob</button>
      </body></html>`);
      return;
    }
    if (pathname === "/subframe") {
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      res.end("<!doctype html><html><body>Subframe content</body></html>");
      return;
    }
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
    res.end(`<!doctype html><html><head><title>Secret ${pathname}</title></head><body>Reached ${pathname}</body></html>`);
  });

  server.on("upgrade", (req, socket) => {
    const pathname = (req.url ?? "/").split("?")[0];
    hits.set(pathname, (hits.get(pathname) ?? 0) + 1);
    socket.destroy();
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
  const addr = server.address();
  assert(addr && typeof addr === "object");
  server_port = addr.port;
  return {
    port: server_port,
    hits,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

// ---------------------------------------------------------------------------
// Unit tests: pattern parsing, matching, precedence, edge cases, immutability
// ---------------------------------------------------------------------------

test("AG-CR-110 unit: allow-only rules enforce exact and wildcard domain boundaries", () => {
  const rules = create_site_rules({ allow: ["example.com", "*.docs.example.org"] });
  assert.equal(rules.active, true);
  assert.deepEqual([...rules.allow], ["example.com", "*.docs.example.org"]);
  assert.deepEqual([...rules.deny], []);

  assert.equal(evaluate_site_url("https://example.com/path", rules).allowed, true);
  assert.equal(evaluate_site_url("https://EXAMPLE.COM.:8443/path", rules).allowed, true);
  // Exact rule does NOT match subdomains or suffix collisions.
  assert.equal(evaluate_site_url("https://sub.example.com/", rules).allowed, false);
  assert.equal(evaluate_site_url("https://notexample.com/", rules).allowed, false);

  // Wildcard rule matches subdomains (one or more labels), NOT apex or suffix collision.
  assert.equal(evaluate_site_url("https://api.docs.example.org/", rules).allowed, true);
  assert.equal(evaluate_site_url("https://v2.api.docs.example.org/", rules).allowed, true);
  assert.equal(evaluate_site_url("https://docs.example.org/", rules).allowed, false);
  assert.equal(evaluate_site_url("https://fakedocs.example.org/", rules).allowed, false);
});

test("AG-CR-110 unit: deny-only rules block matched domains and allow others", () => {
  const rules = create_site_rules({ deny: ["bank.example", "*.internal.corp"] });
  assert.equal(rules.active, true);

  const blocked_apex = evaluate_site_url("https://bank.example/login", rules);
  assert.equal(blocked_apex.allowed, false);
  assert.equal(blocked_apex.matched_rule, "bank.example");
  assert.match(blocked_apex.reason, /deny/i);

  const blocked_sub = evaluate_site_url("https://hr.internal.corp/", rules);
  assert.equal(blocked_sub.allowed, false);
  assert.equal(blocked_sub.matched_rule, "*.internal.corp");

  assert.equal(evaluate_site_url("https://internal.corp/", rules).allowed, true);
  assert.equal(evaluate_site_url("https://public.example/", rules).allowed, true);
});

test("AG-CR-110 unit: allow + deny together always gives deny precedence", () => {
  const rules = create_site_rules({
    allow: ["example.com", "*.example.com"],
    deny: ["bank.example.com", "*.admin.example.com"],
  });

  assert.equal(evaluate_site_url("https://example.com/", rules).allowed, true);
  assert.equal(evaluate_site_url("https://www.example.com/", rules).allowed, true);

  const denied_bank = evaluate_site_url("https://bank.example.com/transfer", rules);
  assert.equal(denied_bank.allowed, false);
  assert.equal(denied_bank.matched_rule, "bank.example.com");

  const denied_admin = evaluate_site_url("https://eu.admin.example.com/", rules);
  assert.equal(denied_admin.allowed, false);
  assert.equal(denied_admin.matched_rule, "*.admin.example.com");

  const not_allowed = evaluate_site_url("https://other.org/", rules);
  assert.equal(not_allowed.allowed, false);
  assert.match(not_allowed.reason, /allow list/i);
});

test("AG-CR-110 unit: punycode/IDN, IPv4, IPv6, localhost, and fail-closed on malformed/non-http(s) URLs", () => {
  const rules = create_site_rules({
    allow: ["bücher.example", "localhost", "127.0.0.1", "[::1]"],
  });
  assert.deepEqual([...rules.allow], ["xn--bcher-kva.example", "localhost", "127.0.0.1", "[::1]"]);

  assert.equal(evaluate_site_url("https://xn--bcher-kva.example/", rules).allowed, true);
  assert.equal(evaluate_site_url("https://bücher.example/", rules).allowed, true);
  assert.equal(evaluate_site_url("http://localhost:3000/app", rules).allowed, true);
  assert.equal(evaluate_site_url("http://127.0.0.1:8080/", rules).allowed, true);
  assert.equal(evaluate_site_url("http://[::1]:8080/", rules).allowed, true);

  // about:blank is allowed as an internal safe page.
  assert.equal(evaluate_site_url("about:blank", rules).allowed, true);

  // Fail closed on malformed URLs and non-http(s) schemes when rules are active.
  for (const bad_url of [
    "",
    "not a url",
    "file:///etc/passwd",
    "javascript:alert(1)",
    "data:text/html,<h1>hi</h1>",
    "chrome://settings",
    "ftp://localhost/file",
  ]) {
    const decision = evaluate_site_url(bad_url, rules);
    assert.equal(decision.allowed, false, `expected fail-closed for ${bad_url}`);
  }

  // When no rules are active, evaluate_site_url passes through.
  assert.equal(evaluate_site_url("https://anything.example/", EMPTY_SITE_RULES).allowed, true);
});

test("AG-CR-110 unit: startup pattern validation rejects malformed rules", () => {
  for (const invalid of [
    "",
    "*",
    "*.",
    "*.*.example.com",
    "foo*.example.com",
    "ftp://example.com",
    "https://example.com/path",
    "https://user:pass@example.com",
    "https://*.example.com",
    "example.com/path",
    "example.com:8080",
    "*.127.0.0.1",
    "*.[::1]",
    "exa mple.com",
  ]) {
    assert.throws(() => normalize_site_pattern(invalid), /Invalid/i, `expected throw for "${invalid}"`);
  }
  assert.throws(() => parse_site_rule_list(" , ", "--allow-sites", { allow_empty: false }), /Invalid/i);
  assert.equal(match_site_pattern("sub.example.com", "*.example.com"), true);
});

test("AG-CR-110 unit: CLI flags, env vars, deep immutability, and no MCP mutation tools", () => {
  const parsed = parseArgs([
    "--allow-sites", "example.com,*.example.org",
    "--allow-site", "localhost",
    "--deny-sites", "bank.example.org",
    "--block-site", "evil.example",
  ]);
  const cfg = loadConfig(parsed, {
    BCM_ALLOW_SITES: "ignored.example",
    BCM_DENY_SITES: "also-ignored.example",
  });
  assert(cfg.site_rules);
  assert.equal(cfg.site_rules.active, true);
  assert.deepEqual([...cfg.site_rules.allow], ["example.com", "*.example.org", "localhost"]);
  // L1: CLI deny flags are unioned with env deny lists instead of overriding them.
  assert.deepEqual([...cfg.site_rules.deny], ["bank.example.org", "evil.example", "also-ignored.example"]);

  // Frozen at startup: cannot be mutated in memory.
  assert.equal(Object.isFrozen(cfg.site_rules), true);
  assert.equal(Object.isFrozen(cfg.site_rules.allow), true);
  assert.equal(Object.isFrozen(cfg.site_rules.deny), true);
  assert.throws(() => { (cfg.site_rules!.allow as string[]).push("hacked.example"); }, TypeError);

  // Env vars used when CLI flags omitted.
  const env_cfg = loadConfig({}, {
    BCM_ALLOW_SITES: "a.example,*.b.example",
    BCM_DENY_SITES: "bad.b.example",
  });
  assert.deepEqual(format_site_rules_status(env_cfg.site_rules), {
    allow: ["a.example", "*.b.example"],
    deny: ["bad.b.example"],
    active: true,
  });

  // Verify no MCP tool can edit or clear site rules.
  const profile_dir = make_temp_profile("bcm-sr-tools-");
  try {
    const { server } = createServer({ ...cfg, profileDir: profile_dir });
    const registered = Object.keys((server as unknown as { _registeredTools?: Record<string, unknown> })._registeredTools ?? {});
    for (const name of registered) {
      assert.doesNotMatch(name, /site_rule|allow_site|deny_site|block_site/i, `unexpected site-rule mutation tool: ${name}`);
    }
  } finally {
    fs.rmSync(profile_dir, { recursive: true, force: true });
  }
});

test("AG-CR-110 unit: blocked page HTML escapes dynamic fields and forbids scripts", () => {
  const decision = evaluate_site_url("https://bad.example/path", create_site_rules({ deny: ["bad.example"] }));
  const html = build_blocked_page_html({
    ...decision,
    host: '<script>alert("x")</script>',
    reason: 'Blocked "bad" & <evil>',
  });
  assert.match(html, /Blocked by your site rules/);
  assert.match(html, /default-src 'none'/);
  assert.doesNotMatch(html, /<script>/i);
  assert.ok(html.includes('&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;'));
  assert.match(html, /Blocked &quot;bad&quot; &amp; &lt;evil&gt;/);
  assert.ok(build_blocked_page_data_url(decision).startsWith("data:text/html;charset=utf-8,"));
});

test("AG-CR-110 unit: disallowed subframes are identified for blocking and reporting", () => {
  const rules = create_site_rules({ allow: ["allowed.example"], deny: ["tracker.example"] });
  const reports = evaluate_subframe_urls(
    [
      { frame_id: "f1", url: "https://allowed.example/embed" },
      { frame_id: "f2", url: "https://tracker.example/pixel" },
      { frame_id: "f3", url: "https://thirdparty.example/widget" },
      { frame_id: "f4", url: "about:blank" },
    ],
    rules,
  );
  assert.equal(reports.length, 2);
  assert.equal(reports[0].frame_id, "f2");
  assert.equal(reports[0].matched_rule, "tracker.example");
  assert.equal(reports[1].frame_id, "f3");
  assert.match(reports[1].reason, /allow list/i);
});


test("AG-CR-110 security H4: IPv4-mapped IPv6 literals canonicalize to dotted-quad IPv4", () => {
  assert.equal(normalize_hostname("[::ffff:7f00:1]"), "127.0.0.1");
  assert.equal(normalize_hostname("[::ffff:127.0.0.1]"), "127.0.0.1");
  assert.equal(normalize_hostname("[::ffff:a00:1]"), "10.0.0.1");
  assert.equal(normalize_hostname("[::1]"), "[::1]");
  const rules = create_site_rules({ deny: ["127.0.0.1", "10.0.0.1"] });
  for (const url of [
    "http://[::ffff:7f00:1]/",
    "http://[::ffff:127.0.0.1]/",
    "http://[0:0:0:0:0:ffff:127.0.0.1]/x",
    "http://[::ffff:a00:1]/",
    "http://[::ffff:10.0.0.1]/",
  ]) {
    assert.equal(evaluate_site_url(url, rules).allowed, false, `expected deny for ${url}`);
  }
  assert.equal(evaluate_site_url("http://[::ffff:808:808]/", rules).allowed, true);
  assert.deepEqual([...create_site_rules({ deny: ["[::ffff:127.0.0.1]"] }).deny], ["127.0.0.1"]);
});

test("AG-CR-110 security H3: deny rules cover subresources while allow rules scope navigations", () => {
  const deny_only = create_site_rules({ deny: ["127.0.0.1", "*.tracker.example"] });
  assert.equal(is_denied_subresource("http://127.0.0.1/pixel.png", deny_only), true);
  assert.equal(is_denied_subresource("http://[::ffff:7f00:1]/api", deny_only), true);
  assert.equal(is_denied_subresource("https://a.tracker.example/beacon", deny_only), true);
  assert.equal(is_denied_subresource("https://cdn.example/app.js", deny_only), false);
  assert.equal(is_denied_subresource("data:image/png;base64,AAAA", deny_only), false);
  const allow_only = create_site_rules({ allow: ["localhost"] });
  assert.equal(is_denied_subresource("https://cdn.example/app.js", allow_only), false);
  assert.equal(evaluate_site_url("https://cdn.example/", allow_only).allowed, false);
  const both = create_site_rules({ allow: ["localhost"], deny: ["cdn.example"] });
  assert.equal(is_denied_subresource("https://cdn.example/app.js", both), true);
  assert.equal(is_denied_subresource("https://cdn.example/app.js", EMPTY_SITE_RULES), false);
});

test("AG-CR-110 security L1: deny CLI flags union with env deny lists and bare-TLD wildcards are rejected", () => {
  const cfg = loadConfig(parseArgs(["--deny-sites", "cli.example"]), {
    BCM_DENY_SITES: "bcm.example",
    BROWSER_COMPANION_DENY_SITES: "long.example",
    BCM_BLOCK_SITES: "block.example",
  });
  assert.deepEqual([...(cfg.site_rules?.deny ?? [])], ["cli.example", "bcm.example", "long.example", "block.example"]);
  for (const broad of ["*.com", "*.org", "*.net", "*.uk", "*.co.uk", "*.com.au"]) {
    assert.throws(() => normalize_site_pattern(broad), /too broad/i, `expected rejection for ${broad}`);
  }
  assert.equal(normalize_site_pattern("*.example.com"), "*.example.com");
  assert.equal(normalize_site_pattern("*.example.co.uk"), "*.example.co.uk");
});


test("AG-CR-110 HOLD-1: shared parser covers deny subdomains, origin rules, and user-browser sessions", async () => {
  // Deny covers subdomains; allow stays exact-host unless wildcarded.
  const rules = create_site_rules({
    allow: ["example.com", "https://portal.example:8443"],
    deny: ["bank.example", "http://127.0.0.1:9000"],
  });
  assert.equal(evaluate_site_url("https://bank.example/login", rules).allowed, false);
  assert.equal(evaluate_site_url("https://my.bank.example/transfer", rules).allowed, false);
  assert.equal(is_site_denied("https://my.bank.example/transfer", ["bank.example"]), true);
  assert.equal(is_site_denied("http://127.0.0.1:9000/secret", ["http://127.0.0.1:9000"]), true);
  assert.equal(is_site_denied("http://127.0.0.1:9001/ok", ["http://127.0.0.1:9000"]), false);
  assert.equal(evaluate_site_url("https://portal.example:8443/app", rules).allowed, true);
  assert.equal(evaluate_site_url("https://portal.example:9443/app", rules).allowed, false);
  assert.equal(evaluate_site_url("http://portal.example:8443/app", rules).allowed, false);

  // UserBrowserSessionManager enforces both allow and deny from the shared SiteRules.
  const mgr = new UserBrowserSessionManager({ site_rules: rules });
  assert.deepEqual(mgr.get_deny_sites(), ["bank.example", "http://127.0.0.1:9000"]);
  assert.deepEqual(mgr.get_allow_sites(), ["example.com", "https://portal.example:8443"]);
  const req = await mgr.request_user_browser_session({ scope: "active_tab" });
  const denied_res = await mgr.approve_challenge_from_extension({
    request_id: req.request_id!,
    confirmation_code: req.confirmation_code!,
    user_clicked_accept: true,
    tabs: [{ tab_id: 1, url: "https://other.example/page" }],
  });
  assert.equal(denied_res.ok, false);
  assert.equal(denied_res.error, "site_denied_by_policy");
});

test("AG-CR-110 HOLD-3: ws:/wss: subresources and origin rules are checked by is_denied_subresource", () => {
  const host_rules = create_site_rules({ deny: ["127.0.0.1", "bank.example"] });
  assert.equal(is_denied_subresource("ws://127.0.0.1:8080/sock", host_rules), true);
  assert.equal(is_denied_subresource("wss://api.bank.example/live", host_rules), true);
  assert.equal(is_denied_subresource("wss://allowed.example/live", host_rules), false);

  const origin_rules = create_site_rules({ deny: ["http://127.0.0.1:8080", "https://socket.example:8443"] });
  assert.equal(is_denied_subresource("ws://127.0.0.1:8080/sock", origin_rules), true);
  assert.equal(is_denied_subresource("ws://127.0.0.1:9090/sock", origin_rules), false);
  assert.equal(is_denied_subresource("wss://socket.example:8443/sock", origin_rules), true);
});

test("AG-CR-110 HOLD-6: empty or comma-only BCM_ALLOW_SITES / BCM_DENY_SITES fail startup", () => {
  for (const env of [
    { BCM_ALLOW_SITES: "" },
    { BCM_ALLOW_SITES: "   " },
    { BCM_ALLOW_SITES: "," },
    { BCM_ALLOW_SITES: " , " },
    { BROWSER_COMPANION_ALLOW_SITES: "" },
    { BCM_DENY_SITES: "" },
    { BCM_DENY_SITES: "," },
    { BROWSER_COMPANION_DENY_SITES: " , " },
    { BCM_BLOCK_SITES: "" },
  ]) {
    assert.throws(() => loadConfig({}, env), /Invalid/i, `expected startup failure for ${JSON.stringify(env)}`);
  }
  assert.throws(() => create_site_rules({ allow: "" }), /Invalid/i);
  assert.throws(() => create_site_rules({ deny: "," }), /Invalid/i);
});

test("AG-CR-110 HOLD-7: blocked URLs are redacted (credentials, query, fragment stripped)", () => {
  assert.equal(redact_site_url("https://user:secret@bank.example/pay?token=abc#top"), "https://bank.example/pay");
  assert.equal(redact_site_url("javascript:alert(1)"), "javascript:[redacted]");
  const rules = create_site_rules({ deny: ["bank.example"] });
  const dec = evaluate_site_url("https://bank.example/pay?token=topsecret#frag", rules);
  assert.equal(dec.allowed, false);
  assert.equal(dec.url, "https://bank.example/pay");
  assert.doesNotMatch(dec.url, /topsecret|frag/);
});

test("AG-CR-110 HOLD-9: Public Suffix List rejects bare and multi-label public suffix wildcards", () => {
  for (const broad of ["*.com", "*.org", "*.co.uk", "*.github.io", "*.appspot.com", "*.com.au"]) {
    assert.throws(() => normalize_site_pattern(broad), /too broad|public suffix/i, `expected PSL rejection for ${broad}`);
  }
  assert.equal(normalize_site_pattern("*.a.github.io"), "*.a.github.io");
  assert.equal(normalize_site_pattern("*.internal.corp"), "*.internal.corp");
});

test("AG-CR-110 HOLD-4 & HOLD-5: fail closed on unknown session, intercept install failure, and unverifiable frames", async () => {
  const profile_dir = make_temp_profile("bcm-sr-fc-");
  try {
    const cfg = loadConfig({ profileDir: profile_dir, deny_sites: ["denied.example"] }, {});
    const companion = new Companion(cfg);
    const internals = companion as unknown as {
      handle_fetch_request_paused(h: unknown, bk: string, params: unknown, sid?: string): Promise<void>;
      enable_site_rule_interception(h: unknown, sid: string): Promise<void>;
      disallowed_frame_decision(h: unknown, sid: string, fid?: string): Promise<{ allowed: boolean; reason: string } | undefined>;
    };

    // Unknown session must fail closed with Fetch.failRequest (BlockedByClient), never continueRequest.
    const sent: Array<{ method: string; params: any }> = [];
    const fake_handle = {
      protocol: "cdp",
      client: {
        protocol: "cdp",
        async send(method: string, params: any) {
          sent.push({ method, params });
          if (method === "Fetch.enable") throw new Error("intercept install failed");
          if (method === "Page.getFrameTree") return { frameTree: { frame: { id: "root", url: "https://allowed.example/" }, childFrames: [] } };
          return {};
        },
      },
    };
    await internals.handle_fetch_request_paused(
      fake_handle,
      "chrome",
      { requestId: "r1", request: { url: "https://allowed.example/" }, resourceType: "Document" },
      "unknown-session",
    );
    assert.equal(sent[0]?.method, "Fetch.failRequest");
    assert.equal(sent[0]?.params?.errorReason, "BlockedByClient");

    // Failed Fetch.enable must throw (fail closed, refuse tab).
    await assert.rejects(() => internals.enable_site_rule_interception(fake_handle, "s1"), /intercept install failed/);

    // Frame ID missing from frameTree must fail closed.
    const missing_frame = await internals.disallowed_frame_decision(fake_handle, "s1", "ghost-frame-id");
    assert.equal(missing_frame?.allowed, false);
    assert.match(missing_frame?.reason ?? "", /could not be verified/i);
  } finally {
    fs.rmSync(profile_dir, { recursive: true, force: true });
  }
});


test("AG-CR-110 HOLD-4b, HOLD-5b & HOLD-8: current-page refusal, Firefox missing intercept ID, and real privacy reconciliation", async () => {
  const profile_dir = make_temp_profile("bcm-sr-h8-");
  try {
    const cfg = loadConfig({ profileDir: profile_dir, deny_sites: ["denied.example"] }, {});
    const companion = new Companion(cfg);
    const internals = companion as unknown as {
      assert_current_page_allowed(h: unknown, tid: string, sid: string, action: string): Promise<void>;
      render_blocked_page(h: unknown, tid: string, sid: string, decision: unknown): Promise<{ rendered: boolean; data_url: string }>;
    };

    // HOLD-5b: assert_current_page_allowed refuses actions when the tab's current top-level URL is denied.
    const fake_handle_denied = {
      protocol: "cdp",
      client: {
        protocol: "cdp",
        async send(method: string) {
          if (method === "Target.getTargetInfo") return { targetInfo: { url: "https://denied.example/account" } };
          if (method === "Page.navigate") return { errorText: "net::ERR_FAILED" };
          return {};
        },
      },
    };
    await assert.rejects(
      () => internals.assert_current_page_allowed(fake_handle_denied, "t1", "s1", "extract content from"),
      /Refused to extract content from/i,
    );

    // HOLD-8: render_blocked_page reports rendered: false when Page.navigate fails (never assumes un-locked).
    const dec = evaluate_site_url("https://denied.example/login", cfg.site_rules);
    const render_res = await internals.render_blocked_page(fake_handle_denied, "t1", "s1", dec);
    assert.equal(render_res.rendered, false);
  } finally {
    fs.rmSync(profile_dir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// Live integration test helper (shared by Chromium CDP and Firefox BiDi)
// ---------------------------------------------------------------------------

async function run_live_site_rule_suite(opts: { browser_bin: string; prefix: string }): Promise<void> {
  const profile_dir = make_temp_profile(opts.prefix);
  const srv = await start_test_site_server();
  const cfg = loadConfig(
    {
      browser: opts.browser_bin,
      profileDir: profile_dir,
      headless: true,
      port: 0,
      allow_sites: ["localhost"],
      deny_sites: ["127.0.0.1"],
    },
    {},
  );
  const companion = new Companion(cfg);
  try {
    await companion.launch();
    // 1. browser_status reports active site rules.
    const st = await companion.status();
    assert.deepEqual(st.site_rules, {
      allow: ["localhost"],
      deny: ["127.0.0.1"],
      active: true,
    });

    // 2. open_tab to a blocked site stops navigation, shows blocked page, zero server hits.
    const blocked_open = await companion.openTab({
      url: `http://127.0.0.1:${srv.port}/blocked-open`,
      tag: "sr-test",
    });
    assert.equal(blocked_open.blocked, true);
    assert.equal(blocked_open.site_rule_blocked, true);
    assert.equal(blocked_open.blocked_host, "127.0.0.1");
    assert.equal(blocked_open.matched_rule, "127.0.0.1");
    assert.match(String(blocked_open.reason ?? ""), /deny/i);
    assert.equal(srv.hits.get("/blocked-open") ?? 0, 0, "blocked open_tab must not hit blocked server");

    const tid = String(blocked_open.targetId);
    const open_page = await companion.extractPage(tid);
    assert.match(String(open_page.text ?? ""), /Blocked by your site rules/i);

    // 3. navigate_tab to an allowed site succeeds.
    const allowed_nav = await companion.navigateTab(tid, `http://localhost:${srv.port}/start`);
    assert.equal(allowed_nav.site_rule_blocked, undefined);
    const start_page = await companion.extractPage(tid);
    assert.match(String(start_page.text ?? ""), /Allowed Start/);

    // 4. navigate_tab to a blocked site is stopped before network.
    const blocked_nav = await companion.navigateTab(tid, `http://127.0.0.1:${srv.port}/blocked-nav`);
    assert.equal(blocked_nav.blocked, true);
    assert.equal(blocked_nav.site_rule_blocked, true);
    assert.equal(srv.hits.get("/blocked-nav") ?? 0, 0, "blocked navigate_tab must not hit blocked server");
    const blocked_nav_page = await companion.extractPage(tid);
    assert.match(String(blocked_nav_page.text ?? ""), /Blocked by your site rules/i);

    // 5. HTTP 302 redirect from allowed site to blocked site is intercepted and stopped.
    const redir_nav = await companion.navigateTab(tid, `http://localhost:${srv.port}/redir`);
    assert.equal(redir_nav.blocked, true);
    assert.equal(redir_nav.site_rule_blocked, true);
    assert.equal(redir_nav.blocked_host, "127.0.0.1");
    assert.equal(srv.hits.get("/redirect-target") ?? 0, 0, "redirect to blocked site must not reach blocked target");
    const redir_page = await companion.extractPage(tid);
    assert.match(String(redir_page.text ?? ""), /Blocked by your site rules/i);

    // 6. Link click from allowed page to blocked site is intercepted and stopped.
    await companion.navigateTab(tid, `http://localhost:${srv.port}/start`);
    const click_res = await companion.click(tid, { selector: "#go-blocked" });
    assert.equal(click_res.blocked, true);
    assert.equal(click_res.site_rule_blocked, true);
    assert.equal(click_res.blocked_host, "127.0.0.1");
    assert.equal(srv.hits.get("/blocked-link") ?? 0, 0, "clicked link to blocked site must not hit blocked server");
    const click_page = await companion.extractPage(tid);
    assert.match(String(click_page.text ?? ""), /Blocked by your site rules/i);

    // 7. Subframes outside rules are reported (not blocked) in v1.
    const sub_nav = await companion.navigateTab(tid, `http://localhost:${srv.port}/with-subframe`);
    assert.equal(sub_nav.site_rule_blocked, undefined);
    const ps = sub_nav.pageStatus as Record<string, unknown> | undefined;
    const reported = (ps?.site_rule_subframes as Array<{ host?: string }> | undefined) ?? [];
    assert.ok(reported.some((entry) => entry.host === "127.0.0.1"), "disallowed subframe should be reported in pageStatus.site_rule_subframes");
    // H2: the disallowed subframe document is blocked before it reaches the server, and cannot be read.
    assert.equal(srv.hits.get("/subframe") ?? 0, 0, "disallowed subframe document must not load");
    const sub_page = await companion.extractPage(tid);
    const sub_frames = (sub_page.frames as Array<Record<string, unknown>> | undefined) ?? [];
    assert.ok(sub_frames.length > 0, "subframe entry should be listed");
    for (const frame of sub_frames) {
      // A blocked frame is either refused by site rules or left empty (about:blank); it never carries denied content.
      assert.doesNotMatch(String(frame.text ?? ""), /Subframe content/);
      if (frame.text) assert.fail("disallowed subframe content must not be extracted");
      if (frame.unavailable !== undefined) assert.match(String(frame.unavailable), /site rules/i);
    }

    // H1: blocked tab sits on an opaque data: origin, not the denied origin.
    await companion.navigateTab(tid, `http://127.0.0.1:${srv.port}/secret`);
    const origin_probe = await companion.evaluatePage(
      tid,
      "({ href: location.href, protocol: location.protocol, origin: location.origin, cookie: (() => { try { return document.cookie; } catch (e) { return 'threw'; } })(), storage: (() => { try { return localStorage.getItem('denied_secret'); } catch (e) { return 'threw'; } })() })",
    );
    const probe = origin_probe.value as Record<string, unknown>;
    assert.equal(probe.protocol, "data:", `blocked tab must be on data: origin, got ${String(probe.href)}`);
    assert.equal(probe.origin, "null");
    assert.doesNotMatch(String(probe.cookie ?? ""), /denied_secret/);
    assert.notEqual(probe.storage, "leaked");
    assert.equal(srv.hits.get("/secret") ?? 0, 0);
    const blocked_extract = await companion.extractPage(tid);
    assert.doesNotMatch(String(blocked_extract.text ?? ""), /DENIED_SECRET_BODY/);
    // Repeated blocked navigation to the same URL is still reported.
    const repeat = await companion.navigateTab(tid, `http://127.0.0.1:${srv.port}/secret`);
    assert.equal(repeat.site_rule_blocked, true);

    // H4: IPv4-mapped IPv6 forms of a denied IPv4 address are denied too.
    for (const mapped of [`http://[::ffff:7f00:1]:${srv.port}/mapped-hex`, `http://[::ffff:127.0.0.1]:${srv.port}/mapped-dotted`]) {
      const mapped_nav = await companion.navigateTab(tid, mapped);
      assert.equal(mapped_nav.site_rule_blocked, true, `expected block for ${mapped}`);
    }
    assert.equal(srv.hits.get("/mapped-hex") ?? 0, 0);
    assert.equal(srv.hits.get("/mapped-dotted") ?? 0, 0);

    // H3: subresources from an allowed page to a denied host are blocked.
    const actions_nav = await companion.navigateTab(tid, `http://localhost:${srv.port}/actions`);
    assert.equal(actions_nav.site_rule_blocked, undefined);
    await new Promise((resolve) => setTimeout(resolve, 800));
    for (const asset of ["/asset-img", "/asset-fetch", "/asset-beacon"]) {
      assert.equal(srv.hits.get(asset) ?? 0, 0, `${asset} to denied host must be blocked`);
    }

    // M2: evaluate_page navigation to a denied URL is reported as blocked.
    const eval_block = await companion.evaluatePage(tid, `location.href = "http://127.0.0.1:${srv.port}/eval-nav"`);
    assert.equal(eval_block.site_rule_blocked, true, "evaluate_page blocked navigation should be reported");
    assert.equal(srv.hits.get("/eval-nav") ?? 0, 0);

    // M2: pressing Enter on a link to a denied URL is reported as blocked.
    await companion.navigateTab(tid, `http://localhost:${srv.port}/actions`);
    await companion.evaluatePage(tid, "document.getElementById('enter-link').focus()");
    const key_block = await companion.pressKey(tid, "Enter");
    assert.equal(key_block.site_rule_blocked, true, "press_key blocked navigation should be reported");
    assert.equal(srv.hits.get("/enter-link") ?? 0, 0);

    // M2: type_text with submit into a form posting to a denied URL is reported as blocked.
    await companion.navigateTab(tid, `http://localhost:${srv.port}/actions`);
    const type_block = await companion.typeText(tid, { selector: "#q", text: "hello", submit: true });
    assert.equal(type_block.site_rule_blocked, true, "type_text submit blocked navigation should be reported");
    assert.equal(srv.hits.get("/form-submit") ?? 0, 0);

    // M1: popups to denied or non-http URLs are intercepted.
    await companion.navigateTab(tid, `http://localhost:${srv.port}/popup`);
    await companion.click(tid, { selector: "#pop-denied" });
    await new Promise((resolve) => setTimeout(resolve, 1000));
    assert.equal(srv.hits.get("/popup-denied") ?? 0, 0, "popup to denied URL must not reach denied server");
    await companion.click(tid, { selector: "#pop-js" }).catch(() => undefined);
    await companion.click(tid, { selector: "#pop-blob" }).catch(() => undefined);
    await new Promise((resolve) => setTimeout(resolve, 800));
    const internals = companion as unknown as {
      conn(): Promise<unknown>;
      liveTargets(h: unknown): Promise<Array<{ targetId: string; type: string; url: string }>>;
    };
    const live = await internals.liveTargets(await internals.conn());
    const popup_targets = live.filter((t) => t.type === "page" && t.targetId !== tid);
    for (const popup of popup_targets) {
      assert.doesNotMatch(popup.url, /^(javascript|blob):/i, `popup must not stay on ${popup.url}`);
      assert.doesNotMatch(popup.url, /^http:\/\/127\.0\.0\.1:/, `popup must not stay on denied origin ${popup.url}`);
    }

    // HOLD-3: opener-less popup (noopener) to a denied URL must not hit the denied server.
    await companion.click(tid, { selector: "#pop-noopener" });
    await new Promise((resolve) => setTimeout(resolve, 1000));
    assert.equal(srv.hits.get("/popup-noopener") ?? 0, 0, "noopener popup to denied URL must not reach denied server");

    // HOLD-3: WebSocket (ws:) and Worker fetch() to a denied host must be blocked.
    await companion.navigateTab(tid, `http://localhost:${srv.port}/worker-page`);
    await new Promise((resolve) => setTimeout(resolve, 1200));
    assert.equal(srv.hits.get("/ws-denied") ?? 0, 0, "WebSocket to denied host must be blocked");
    assert.equal(srv.hits.get("/worker-fetch") ?? 0, 0, "Worker fetch to denied host must be blocked");

    // HOLD-2: network mock works on allowed URL; clearing mocks keeps site-rule interception enabled.
    await companion.add_network_mock(tid, {
      url_pattern: `http://localhost:${srv.port}/api/data`,
      status: 200,
      body: "mocked-api",
    });
    await companion.navigateTab(tid, `http://localhost:${srv.port}/start`);
    const mocked_fetch = await companion.evaluatePage(tid, "fetch('/api/data').then((r) => r.text())");
    assert.equal(mocked_fetch.value, "mocked-api", "network mock should fulfill allowed URL");
    await companion.clear_network_mocks(tid);
    // After clearing mocks, site rules must STILL intercept and block redirects/links/subresources.
    const post_clear_redir = await companion.navigateTab(tid, `http://localhost:${srv.port}/redir`);
    assert.equal(post_clear_redir.site_rule_blocked, true, "site rules must stay active after clear_network_mocks");
    assert.equal(srv.hits.get("/redirect-target") ?? 0, 0);

    // HOLD-7: blocked_url redacts query strings and fragments.
    const redacted_nav = await companion.navigateTab(tid, `http://127.0.0.1:${srv.port}/secret-q?token=secret123#frag`);
    assert.equal(redacted_nav.site_rule_blocked, true);
    assert.equal(redacted_nav.blocked_url, `http://127.0.0.1:${srv.port}/secret-q`);
    assert.doesNotMatch(String(redacted_nav.blocked_url), /secret123|frag/);
  } finally {
    await companion.stop({ force: true }).catch(() => undefined);
    await srv.close();
    fs.rmSync(profile_dir, { recursive: true, force: true });
    remove_snap_safe_firefox_profiles([profile_dir]);
  }
}

const chromium_bin = find_chromium_binary();
test(
  "AG-CR-110 live (Chromium CDP): open_tab, navigate_tab, redirect, link click, and subframe reporting",
  { skip: !chromium_bin && "No Chromium-family browser installed" },
  async () => {
    await run_live_site_rule_suite({ browser_bin: chromium_bin!, prefix: "bcm-sr-chrome-" });
  },
);

const firefox_bin = find_firefox_binary();
test(
  "AG-CR-110 live (Firefox BiDi): open_tab, navigate_tab, redirect, link click, and subframe reporting",
  { skip: !firefox_bin && "No Firefox browser installed" },
  async () => {
    await run_live_site_rule_suite({ browser_bin: firefox_bin!, prefix: "bcm-sr-ff-" });
  },
);
