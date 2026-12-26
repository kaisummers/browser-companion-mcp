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
  PH_SITE_RULES_SUBFRAMES,
  build_blocked_page_data_url,
  build_blocked_page_html,
  create_site_rules,
  evaluate_site_url,
  evaluate_subframe_urls,
  format_site_rules_status,
  match_site_pattern,
  normalize_site_pattern,
  parse_site_rule_list,
} from "../src/site_rules.js";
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
    if (pathname === "/subframe") {
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      res.end("<!doctype html><html><body>Subframe content</body></html>");
      return;
    }
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
    res.end(`<!doctype html><html><head><title>Secret ${pathname}</title></head><body>Reached ${pathname}</body></html>`);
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
    "https://example.com",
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
  assert.deepEqual([...cfg.site_rules.deny], ["bank.example.org", "evil.example"]);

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

test("AG-CR-110 unit: subframes are reported (not blocked) in v1 (PH-SITE-RULES-SUBFRAMES)", () => {
  assert.equal(PH_SITE_RULES_SUBFRAMES, "PH-SITE-RULES-SUBFRAMES");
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
