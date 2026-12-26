import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { Companion } from "../src/companion.js";
import { loadConfig } from "../src/config.js";
import {
  compile_url_matcher,
  create_network_mock_rule,
  http_status_phrase,
  MAX_MOCK_BODY_BYTES,
  MAX_MOCK_HEADERS,
  MAX_MOCK_RULES_PER_TAB,
  NetworkMockRegistry,
  validate_mock_body,
  validate_mock_headers,
  validate_url_pattern,
} from "../src/network_mock.js";
import { NotOwnedError } from "../src/ownership.js";
import { PrivacyStandOffError } from "../src/privacy.js";
import { remove_snap_safe_firefox_profiles } from "./firefox_profile_cleanup.js";

const TINY_PNG = Buffer.from(
  "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=",
  "base64",
);

interface LocalTestServer {
  url: string;
  counts: { api: number; img: number; secret: number };
  close: () => Promise<void>;
}

async function start_local_server(): Promise<LocalTestServer> {
  const counts = { api: 0, img: 0, secret: 0 };
  const server = http.createServer((req, res) => {
    const req_url = new URL(req.url ?? "/", "http://127.0.0.1");
    if (req_url.pathname === "/api/items") {
      counts.api += 1;
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ source: "real", hits: counts.api }));
      return;
    }
    if (req_url.pathname === "/logo.png") {
      counts.img += 1;
      res.writeHead(200, { "Content-Type": "image/png" });
      res.end(TINY_PNG);
      return;
    }
    if (req_url.pathname === "/api/secret") {
      counts.secret += 1;
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ source: "real-secret", hits: counts.secret }));
      return;
    }
    if (req_url.pathname === "/login") {
      res.writeHead(200, { "Content-Type": "text/html" });
      res.end(`<!doctype html><html><head><title>Login</title></head><body>
        <h1>Sign in</h1>
        <form><input type="password" name="pw" /></form>
      </body></html>`);
      return;
    }
    if (req_url.pathname === "/vault-form") {
      res.writeHead(200, { "Content-Type": "text/html" });
      res.end(`<!doctype html><html><head><title>Vault</title></head><body>
        <input type="password" id="pw" />
        <script>
          window.addEventListener("load", () => {
            setInterval(() => { fetch("/api/secret").catch(() => {}); }, 300);
          });
        </script>
      </body></html>`);
      return;
    }
    res.writeHead(200, { "Content-Type": "text/html" });
    res.end(`<!doctype html><html><head><title>Mock Test</title></head><body>
      <h1>Network Mock Test Page</h1>
      <div id="status">ready</div>
    </body></html>`);
  });

  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
  const addr = server.address();
  const port = typeof addr === "object" && addr ? addr.port : 0;
  return {
    url: `http://127.0.0.1:${port}`,
    counts,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

// ---------------------------------------------------------------------------
// Unit tests: pattern validation, matching, header/body caps, registry
// ---------------------------------------------------------------------------

test("AG-CR-116 unit: url_pattern validation rejects unsafe schemes, control chars, and excessive wildcards", () => {
  assert.equal(validate_url_pattern("https://example.com/api/*"), "https://example.com/api/*");
  assert.equal(validate_url_pattern("http://127.0.0.1:8080/api/items"), "http://127.0.0.1:8080/api/items");
  assert.equal(validate_url_pattern("/api/items"), "/api/items");
  assert.equal(validate_url_pattern("*/logo.png"), "*/logo.png");

  assert.throws(() => validate_url_pattern(""), /empty/i);
  assert.throws(() => validate_url_pattern("   "), /empty/i);
  assert.throws(() => validate_url_pattern("file:///etc/passwd"), /scheme/i);
  assert.throws(() => validate_url_pattern("javascript:alert(1)"), /scheme/i);
  assert.throws(() => validate_url_pattern("data:text/html,hi"), /scheme/i);
  assert.throws(() => validate_url_pattern("chrome://settings"), /scheme/i);
  assert.throws(() => validate_url_pattern("about:blank"), /scheme/i);
  assert.throws(() => validate_url_pattern("http://example.com/a\r\nb"), /control/i);
  assert.throws(() => validate_url_pattern("a".repeat(2049)), /maximum length/i);
  assert.throws(() => validate_url_pattern("a*b*c*d*e*f*g*h*i*j*k*l*m*n*o*p*q*r"), /wildcards/i);
});

test("AG-CR-116 unit: compile_url_matcher matches http(s) patterns and never matches non-http(s) URLs", () => {
  const exact = compile_url_matcher("http://127.0.0.1:3000/api/items");
  assert.equal(exact("http://127.0.0.1:3000/api/items"), true);
  assert.equal(exact("http://127.0.0.1:3000/api/items?x=1"), false);

  const glob = compile_url_matcher("*/api/items*");
  assert.equal(glob("http://127.0.0.1:3000/api/items"), true);
  assert.equal(glob("https://example.com/v1/api/items?page=2"), true);
  assert.equal(glob("file:///api/items"), false);
  assert.equal(glob("chrome://api/items"), false);
  assert.equal(glob("data:text/plain,/api/items"), false);

  const path_exact = compile_url_matcher("/api/items");
  assert.equal(path_exact("http://127.0.0.1:3000/api/items"), true);
  assert.equal(path_exact("http://127.0.0.1:3000/api/items?foo=1"), true);
  assert.equal(path_exact("http://127.0.0.1:3000/api/other"), false);

  const path_glob = compile_url_matcher("/api/*.json");
  assert.equal(path_glob("http://127.0.0.1:3000/api/users.json"), true);
  assert.equal(path_glob("http://127.0.0.1:3000/api/users.xml"), false);

  const sub = compile_url_matcher("logo.png");
  assert.equal(sub("http://127.0.0.1:3000/assets/logo.png"), true);
  assert.equal(sub("file:///assets/logo.png"), false);
});

test("AG-CR-116 unit: headers and body validation enforce CRLF hygiene and size caps", () => {
  const ok = validate_mock_headers({ "X-Test": "abc" }, "application/json");
  assert.equal(ok.content_type, "application/json");
  assert.equal(ok.response_headers.length, 2);

  // Explicit Content-Type header takes precedence over content_type shortcut
  const dup = validate_mock_headers({ "content-type": "text/plain" }, "application/json");
  assert.equal(dup.response_headers.length, 1);
  assert.equal(dup.content_type, "text/plain");

  assert.throws(() => validate_mock_headers({ "Bad Name": "1" }), /Invalid HTTP header name/i);
  assert.throws(() => validate_mock_headers({ ":status": "200" }), /Invalid HTTP header name/i);
  assert.throws(() => validate_mock_headers({ "X-Test": "ok\r\nX-Injected: bad" }), /CR, LF, or NUL/i);
  assert.throws(() => validate_mock_headers(undefined, "text/plain\nX-Evil: 1"), /CR, LF, or NUL/i);

  const too_many: Record<string, string> = {};
  for (let i = 0; i <= MAX_MOCK_HEADERS; i++) too_many[`X-H-${i}`] = "1";
  assert.throws(() => validate_mock_headers(too_many), /maximum/i);

  const text_body = validate_mock_body('{"ok":true}', false);
  assert.equal(Buffer.from(text_body.body_base64, "base64").toString("utf8"), '{"ok":true}');
  assert.equal(text_body.body_bytes, 11);

  const b64_body = validate_mock_body(TINY_PNG.toString("base64"), true);
  assert.equal(b64_body.body_bytes, TINY_PNG.length);

  assert.throws(() => validate_mock_body("not valid base64!!!", true), /valid base64/i);
  assert.throws(() => validate_mock_body("x".repeat(MAX_MOCK_BODY_BYTES + 1), false), /maximum size/i);
});

test("AG-CR-116 unit: NetworkMockRegistry caps rules, filters by method, tracks hits, and clears cleanly", () => {
  const reg = new NetworkMockRegistry();
  const r1 = reg.add_rule("tab-1", { url_pattern: "/api/items", method: "post", status: 201, body: "created" });
  const r2 = reg.add_rule("tab-1", { url_pattern: "/api/items", status: 200, body: "any" });

  assert.equal(reg.match_request("tab-1", "http://127.0.0.1/api/items", "POST")?.rule_id, r1.rule_id);
  assert.equal(reg.match_request("tab-1", "http://127.0.0.1/api/items", "GET")?.rule_id, r2.rule_id);
  assert.equal(reg.match_request("tab-2", "http://127.0.0.1/api/items", "GET"), undefined);

  const list = reg.list_rules("tab-1");
  assert.equal(list.rules.length, 2);
  assert.equal(list.rules[0].hits, 1);
  assert.equal(list.rules[1].hits, 1);

  const rem = reg.remove_rule("tab-1", r1.rule_id);
  assert.equal(rem.removed, true);
  assert.equal(rem.remaining, 1);

  const clr = reg.clear_tab("tab-1");
  assert.equal(clr.cleared, 1);
  assert.equal(reg.has_rules("tab-1"), false);

  for (let i = 0; i < MAX_MOCK_RULES_PER_TAB; i++) {
    reg.add_rule("tab-cap", { url_pattern: `/api/${i}` });
  }
  assert.throws(() => reg.add_rule("tab-cap", { url_pattern: "/api/overflow" }), /maximum/i);

  assert.throws(() => create_network_mock_rule("m1", { url_pattern: "/x", status: 99 }), /status/i);
  assert.throws(() => create_network_mock_rule("m2", { url_pattern: "/x", delay_ms: 99_999 }), /delay_ms/i);
  assert.equal(http_status_phrase(418), "I'm a Teapot");
});

// ---------------------------------------------------------------------------
// Live Chromium integration test: fulfill, block, isolation, clear, tab close, privacy lock
// ---------------------------------------------------------------------------

test("AG-CR-116 live Chromium: fulfill API, block image, per-tab isolation, clear, tab close, and privacy lock", async () => {
  const srv = await start_local_server();
  const profile_dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-mock-chr-"));
  const companion = new Companion(loadConfig({ profileDir: profile_dir, port: 0, headless: true }, {}));

  try {
    await companion.launch({ headless: true });

    const tab_a = await companion.openTab({ url: srv.url + "/" });
    const tid_a = String(tab_a.targetId);

    // 1. Baseline real API call hits server
    const real_res = await companion.evaluatePage(tid_a, `(async () => {
      const r = await fetch("/api/items");
      return { status: r.status, body: await r.json() };
    })()`) as { value: { status: number; body: { source: string } } };
    assert.equal(real_res.value.status, 200);
    assert.equal(real_res.value.body.source, "real");
    assert.equal(srv.counts.api, 1);

    // 2. Add fulfill rule for /api/items and block rule for */logo.png
    const added_api = await companion.add_network_mock(tid_a, {
      url_pattern: "/api/items",
      action: "fulfill",
      status: 201,
      content_type: "application/json",
      headers: { "X-Mock-Source": "bcm-test" },
      body: JSON.stringify({ source: "mocked", items: [1, 2, 3] }),
    });
    const api_rule_id = (added_api.rule as { rule_id: string }).rule_id;
    assert.equal(added_api.added, true);

    const added_img = await companion.add_network_mock(tid_a, {
      url_pattern: "*/logo.png*",
      action: "block",
      error_reason: "BlockedByClient",
    });
    assert.equal(added_img.added, true);

    const listed = await companion.list_network_mocks(tid_a) as { enabled: boolean; count: number; rules: Array<{ rule_id: string; hits: number }> };
    assert.equal(listed.enabled, true);
    assert.equal(listed.count, 2);

    // 3. API call is answered by mock rule; real server NOT hit
    const mocked_res = await companion.evaluatePage(tid_a, `(async () => {
      const r = await fetch("/api/items");
      return { status: r.status, header: r.headers.get("x-mock-source"), body: await r.json() };
    })()`) as { value: { status: number; header: string; body: { source: string; items: number[] } } };
    assert.equal(mocked_res.value.status, 201);
    assert.equal(mocked_res.value.header, "bcm-test");
    assert.equal(mocked_res.value.body.source, "mocked");
    assert.deepEqual(mocked_res.value.body.items, [1, 2, 3]);
    assert.equal(srv.counts.api, 1, "real server must not be hit when mocked");

    // 4. Blocked image fails to load; real server NOT hit
    const img_blocked = await companion.evaluatePage(tid_a, `new Promise((resolve) => {
      const img = new Image();
      img.onload = () => resolve("loaded");
      img.onerror = () => resolve("blocked");
      img.src = "/logo.png?t=" + Date.now();
    })`) as { value: string };
    assert.equal(img_blocked.value, "blocked");
    assert.equal(srv.counts.img, 0, "real server must not be hit when image is blocked");

    // 5. Per-tab isolation: tab B is NOT affected by tab A's rules
    const tab_b = await companion.openTab({ url: srv.url + "/" });
    const tid_b = String(tab_b.targetId);
    const tab_b_res = await companion.evaluatePage(tid_b, `(async () => {
      const r = await fetch("/api/items");
      return { status: r.status, body: await r.json() };
    })()`) as { value: { status: number; body: { source: string } } };
    assert.equal(tab_b_res.value.body.source, "real");
    assert.equal(srv.counts.api, 2);

    const listed_b = await companion.list_network_mocks(tid_b) as { count: number };
    assert.equal(listed_b.count, 0);

    // 6. Unowned tab refusal
    await assert.rejects(
      () => companion.add_network_mock("unowned-target-999", { url_pattern: "/api/items" }),
      (e: unknown) => e instanceof NotOwnedError,
    );
    await assert.rejects(
      () => companion.list_network_mocks("unowned-target-999"),
      (e: unknown) => e instanceof NotOwnedError,
    );
    await assert.rejects(
      () => companion.clear_network_mocks("unowned-target-999"),
      (e: unknown) => e instanceof NotOwnedError,
    );

    // 7. Remove single rule restores real API while image stays blocked
    const rem = await companion.clear_network_mocks(tid_a, api_rule_id);
    assert.equal(rem.removed, true);
    assert.equal(rem.remaining, 1);

    const restored_api = await companion.evaluatePage(tid_a, `(async () => {
      const r = await fetch("/api/items");
      return { status: r.status, body: await r.json() };
    })()`) as { value: { status: number; body: { source: string } } };
    assert.equal(restored_api.value.body.source, "real");
    assert.equal(srv.counts.api, 3);

    // 8. Clear all rules restores image loading
    const clr = await companion.clear_network_mocks(tid_a);
    assert.equal(clr.cleared, 1);
    assert.equal(clr.remaining, 0);

    const img_loaded = await companion.evaluatePage(tid_a, `new Promise((resolve) => {
      const img = new Image();
      img.onload = () => resolve("loaded");
      img.onerror = () => resolve("blocked");
      img.src = "/logo.png?t=" + Date.now();
    })`) as { value: string };
    assert.equal(img_loaded.value, "loaded");
    assert.equal(srv.counts.img, 1);

    // 9. Rules clear automatically when tab closes
    await companion.add_network_mock(tid_a, { url_pattern: "/api/items", body: "gone" });
    await companion.closeTab(tid_a, { force: true });
    await assert.rejects(
      () => companion.list_network_mocks(tid_a),
      (e: unknown) => e instanceof NotOwnedError,
    );

    // 10. Privacy lock: refuse adding/listing/clearing mocks on locked page, and do not mock requests on locked page
    const tab_priv = await companion.openTab({ url: srv.url + "/" });
    const tid_priv = String(tab_priv.targetId);
    await companion.add_network_mock(tid_priv, {
      url_pattern: "/api/secret",
      action: "fulfill",
      status: 200,
      body: JSON.stringify({ source: "mocked-secret" }),
    });
    await companion.navigateTab(tid_priv, srv.url + "/login");
    await assert.rejects(
      () => companion.add_network_mock(tid_priv, { url_pattern: "/api/other" }),
      (e: unknown) => e instanceof PrivacyStandOffError,
    );
    await assert.rejects(
      () => companion.list_network_mocks(tid_priv),
      (e: unknown) => e instanceof PrivacyStandOffError,
    );
    await assert.rejects(
      () => companion.clear_network_mocks(tid_priv),
      (e: unknown) => e instanceof PrivacyStandOffError,
    );

    // Also test DOM-detected password field page: background fetch must hit real server, not mock
    await companion.navigateTab(tid_priv, srv.url + "/vault-form");
    await assert.rejects(
      () => companion.list_network_mocks(tid_priv),
      (e: unknown) => e instanceof PrivacyStandOffError,
    );
    await new Promise((r) => setTimeout(r, 600));
    assert.ok(srv.counts.secret >= 1, "privacy-locked page requests must pass through to real server, not be mocked");

    await companion.closeTab(tid_b, { force: true });
    await companion.closeTab(tid_priv, { force: true });
  } finally {
    await companion.stop({ force: true }).catch(() => undefined);
    await srv.close();
    fs.rmSync(profile_dir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// Live Firefox (WebDriver BiDi) integration test
// ---------------------------------------------------------------------------

const FIREFOX_BIN = process.env.BCM_TEST_FIREFOX ?? (fs.existsSync("/workspace/bcsb-firefox-verify/ff/firefox/firefox") ? "/workspace/bcsb-firefox-verify/ff/firefox/firefox" : "");

test("AG-CR-116 live Firefox BiDi: fulfill API, block image, clear rules, tab close, and privacy lock", { skip: !FIREFOX_BIN && "Firefox not installed" }, async () => {
  const srv = await start_local_server();
  const profile_dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-mock-ff-"));
  const companion = new Companion(loadConfig({ browser: FIREFOX_BIN, profileDir: profile_dir, port: 0, headless: true }, {}));

  try {
    await companion.launch({ headless: true });

    const tab_a = await companion.openTab({ url: srv.url + "/" });
    const tid_a = String(tab_a.targetId);

    // 1. Add fulfill + block rules on Firefox tab
    await companion.add_network_mock(tid_a, {
      url_pattern: "/api/items",
      action: "fulfill",
      status: 201,
      content_type: "application/json",
      headers: { "X-Mock-Source": "bcm-ff" },
      body: JSON.stringify({ source: "mocked-ff", ok: true }),
    });
    await companion.add_network_mock(tid_a, {
      url_pattern: "*/logo.png*",
      action: "block",
    });

    // 2. API call answered by mock rule; real server NOT hit
    const mocked_res = await companion.evaluatePage(tid_a, `(async () => {
      const r = await fetch("/api/items");
      return { status: r.status, header: r.headers.get("x-mock-source"), body: await r.json() };
    })()`) as { value: { status: number; header: string; body: { source: string; ok: boolean } } };
    assert.equal(mocked_res.value.status, 201);
    assert.equal(mocked_res.value.header, "bcm-ff");
    assert.equal(mocked_res.value.body.source, "mocked-ff");
    assert.equal(srv.counts.api, 0, "real server must not be hit when mocked on Firefox");

    // 3. Blocked image fails to load; real server NOT hit
    const img_blocked = await companion.evaluatePage(tid_a, `new Promise((resolve) => {
      const img = new Image();
      img.onload = () => resolve("loaded");
      img.onerror = () => resolve("blocked");
      img.src = "/logo.png?t=" + Date.now();
    })`) as { value: string };
    assert.equal(img_blocked.value, "blocked");
    assert.equal(srv.counts.img, 0, "real server must not be hit when image is blocked on Firefox");

    // 4. Clear rules restores real API + image
    const clr = await companion.clear_network_mocks(tid_a);
    assert.equal(clr.cleared, 2);
    assert.equal(clr.remaining, 0);

    const real_res = await companion.evaluatePage(tid_a, `(async () => {
      const r = await fetch("/api/items");
      return { status: r.status, body: await r.json() };
    })()`) as { value: { status: number; body: { source: string } } };
    assert.equal(real_res.value.body.source, "real");
    assert.equal(srv.counts.api, 1);

    // 5. Privacy lock honoured on Firefox
    await companion.navigateTab(tid_a, srv.url + "/login");
    await assert.rejects(
      () => companion.add_network_mock(tid_a, { url_pattern: "/api/items" }),
      (e: unknown) => e instanceof PrivacyStandOffError,
    );

    await companion.closeTab(tid_a, { force: true });
  } finally {
    await companion.stop({ force: true }).catch(() => undefined);
    await srv.close();
    fs.rmSync(profile_dir, { recursive: true, force: true });
    remove_snap_safe_firefox_profiles([profile_dir]);
  }
});
