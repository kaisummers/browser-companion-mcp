import "./stub_launch_identity_gate.js";
import { fileURLToPath as stub_file_url } from "node:url";
process.env.NODE_OPTIONS = [process.env.NODE_OPTIONS, "--import=" + stub_file_url(new URL("./stub_launch_identity_gate.js", import.meta.url))].filter(Boolean).join(" ");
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
  MAX_MATCH_URL_LENGTH,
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
  counts: {
    api: number;
    img: number;
    secret: number;
    account_doc: number;
    app_js: number;
    login_doc: number;
    login_app_js: number;
    frame_app_js: number;
    frame_login_app_js: number;
    frame_ok_js: number;
    frame_late_js: number;
    download: number;
  };
  close: () => Promise<void>;
}

async function wait_until(
  predicate: () => boolean | Promise<boolean>,
  timeout_ms: number,
  label: string,
): Promise<void> {
  const deadline = Date.now() + timeout_ms;
  while (Date.now() < deadline) {
    if (await predicate()) return;
    await new Promise((r) => setTimeout(r, 50));
  }
  assert.fail(`Timed out after ${timeout_ms}ms waiting for: ${label}`);
}

async function start_local_server(): Promise<LocalTestServer> {
  const counts = {
    api: 0,
    img: 0,
    secret: 0,
    account_doc: 0,
    app_js: 0,
    login_doc: 0,
    login_app_js: 0,
    frame_app_js: 0,
    frame_login_app_js: 0,
    frame_ok_js: 0,
    frame_late_js: 0,
    download: 0,
  };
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
    if (req_url.pathname === "/app.js") {
      counts.app_js += 1;
      res.writeHead(200, { "Content-Type": "application/javascript" });
      res.end("window.__real_app_js = true;");
      return;
    }
    if (req_url.pathname === "/login-app.js") {
      counts.login_app_js += 1;
      res.writeHead(200, { "Content-Type": "application/javascript" });
      res.end("window.__real_login_app_js = true;");
      return;
    }
    if (req_url.pathname === "/account") {
      counts.account_doc += 1;
      res.writeHead(200, { "Content-Type": "text/html" });
      res.end(`<!doctype html><html><head><title>Account</title><script src="/app.js"></script></head><body>
        <h1>Account Settings</h1>
        <form><input type="password" name="pw" /></form>
      </body></html>`);
      return;
    }
    if (req_url.pathname === "/login") {
      counts.login_doc += 1;
      res.writeHead(200, { "Content-Type": "text/html" });
      res.end(`<!doctype html><html><head><title>Login</title><script src="/login-app.js"></script></head><body>
        <h1>Sign in</h1>
        <form><input type="password" name="pw" /></form>
      </body></html>`);
      return;
    }
    if (req_url.pathname === "/frame-app.js") {
      counts.frame_app_js += 1;
      res.writeHead(200, { "Content-Type": "application/javascript" });
      res.end("window.__real_frame_app_js = true;");
      return;
    }
    if (req_url.pathname === "/frame-login-app.js") {
      counts.frame_login_app_js += 1;
      res.writeHead(200, { "Content-Type": "application/javascript" });
      res.end("window.__real_frame_login_app_js = true;");
      return;
    }
    if (req_url.pathname === "/frame-late.js") {
      counts.frame_late_js += 1;
      res.writeHead(200, { "Content-Type": "application/javascript" });
      res.end("window.__real_frame_late_js = true;");
      return;
    }
    if (req_url.pathname === "/frame-vault-late") {
      res.writeHead(200, { "Content-Type": "text/html" });
      res.end(`<!doctype html><html><head><title>Vault frame late</title><script src="/frame-app.js"></script></head><body>
        <form><input type="password" name="pw" /></form>
        <script>setTimeout(() => { const s = document.createElement("script"); s.src = "/frame-late.js"; document.head.appendChild(s); }, 1500);</script>
      </body></html>`);
      return;
    }
    if (req_url.pathname === "/host-vault-object") {
      res.writeHead(200, { "Content-Type": "text/html" });
      res.end(`<!doctype html><html><head><title>Host object</title></head><body><object data="/frame-vault" type="text/html"></object></body></html>`);
      return;
    }
    if (req_url.pathname === "/host-vault-embed") {
      res.writeHead(200, { "Content-Type": "text/html" });
      res.end(`<!doctype html><html><head><title>Host embed</title></head><body><embed src="/frame-vault" type="text/html"></body></html>`);
      return;
    }
    if (req_url.pathname === "/host-spoof-embed") {
      const declared = (req_url.searchParams.get("type") ?? "").replace(/"/g, "");
      res.writeHead(200, { "Content-Type": "text/html" });
      res.end(`<!doctype html><html><head><title>Host spoof embed</title></head><body><embed src="/frame-vault" type="${declared}"></body></html>`);
      return;
    }
    if (req_url.pathname === "/host-vault-object-late") {
      res.writeHead(200, { "Content-Type": "text/html" });
      res.end(`<!doctype html><html><head><title>Host object late</title></head><body><object data="/frame-vault-late" type="text/html"></object></body></html>`);
      return;
    }
    if (req_url.pathname === "/frame-ok.js") {
      counts.frame_ok_js += 1;
      res.writeHead(200, { "Content-Type": "application/javascript" });
      res.end("window.__real_frame_ok_js = true;");
      return;
    }
    if (req_url.pathname === "/frame-vault") {
      res.writeHead(200, { "Content-Type": "text/html" });
      res.end(`<!doctype html><html><head><title>Vault frame</title><script src="/frame-app.js"></script></head><body>
        <form><input type="password" name="pw" /></form>
      </body></html>`);
      return;
    }
    if (req_url.pathname === "/login/frame") {
      res.writeHead(200, { "Content-Type": "text/html" });
      res.end(`<!doctype html><html><head><title>Login frame</title><script src="/frame-login-app.js"></script></head><body>
        <p>frame login</p>
      </body></html>`);
      return;
    }
    if (req_url.pathname === "/frame-ok") {
      res.writeHead(200, { "Content-Type": "text/html" });
      res.end(`<!doctype html><html><head><title>OK frame</title><script src="/frame-ok.js"></script></head><body><p>ok</p></body></html>`);
      return;
    }
    if (req_url.pathname === "/host-vault-frame") {
      res.writeHead(200, { "Content-Type": "text/html" });
      res.end(`<!doctype html><html><head><title>Host vault</title></head><body><iframe src="/frame-vault"></iframe></body></html>`);
      return;
    }
    if (req_url.pathname === "/host-login-frame") {
      res.writeHead(200, { "Content-Type": "text/html" });
      res.end(`<!doctype html><html><head><title>Host login</title></head><body><iframe src="/login/frame"></iframe></body></html>`);
      return;
    }
    if (req_url.pathname === "/download.bin") {
      counts.download += 1;
      res.writeHead(200, { "Content-Type": "application/octet-stream", "Content-Disposition": "attachment; filename=download.bin" });
      res.end("download-bytes");
      return;
    }
    if (req_url.pathname === "/host-download") {
      res.writeHead(200, { "Content-Type": "text/html" });
      res.end(`<!doctype html><html><head><title>Download host</title></head><body><a id="dl" download href="/download.bin">download</a></body></html>`);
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
      <a id="to-account" href="/account">Account</a>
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

test("AG-CR-116 unit: compile_url_matcher is linear-time (no ReDoS) and caps checked URL length", () => {
  const adversarial_16 = compile_url_matcher("*a".repeat(16) + "b");
  const adversarial_8 = compile_url_matcher("*a".repeat(8) + "b");
  const url_100 = "http://example.com/" + "a".repeat(100);
  const url_4000 = "http://example.com/" + "a".repeat(4000);

  const t0 = performance.now();
  assert.equal(adversarial_8(url_100), false);
  assert.equal(adversarial_16(url_100), false);
  assert.equal(adversarial_16(url_4000), false);
  const elapsed_ms = performance.now() - t0;
  assert.ok(elapsed_ms < 50, `expected linear-time glob match (<50ms), got ${elapsed_ms.toFixed(2)}ms`);

  const star_all = compile_url_matcher("*");
  const oversized = "http://example.com/" + "x".repeat(MAX_MATCH_URL_LENGTH);
  assert.equal(star_all(oversized), false, "URLs exceeding MAX_MATCH_URL_LENGTH must not match");
  assert.equal(star_all("http://example.com/ok"), true);
});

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


async function locked(companion: Companion, tid: string): Promise<boolean> {
  try {
    await companion.list_network_mocks(tid);
    return false;
  } catch (e) {
    return e instanceof PrivacyStandOffError;
  }
}

async function run_iframe_privacy_checks(companion: Companion, srv: LocalTestServer, tid: string, label: string): Promise<void> {
  const add_mock = async (pattern: string) => {
    const added = await companion.add_network_mock(tid, {
      url_pattern: pattern,
      action: "fulfill",
      status: 200,
      content_type: pattern.endsWith(".js") ? "application/javascript" : "application/json",
      body: pattern.endsWith(".js") ? "window.__spoofed_frame = true;" : JSON.stringify({ source: "mocked" }),
    });
    return (added.rule as { rule_id: string }).rule_id;
  };

  await companion.navigateTab(tid, srv.url + "/");
  const vault_rule = await add_mock("/frame-app.js");
  const login_rule = await add_mock("/frame-login-app.js");
  const api_rule = await add_mock("/api/items");

  const cases: Array<{ name: string; initial?: string; insert?: string; counter: "frame_app_js" | "frame_login_app_js" }> = [
    { name: "vault iframe loaded with host", initial: "/host-vault-frame", counter: "frame_app_js" },
    { name: "vault iframe inserted later", insert: "/frame-vault", counter: "frame_app_js" },
    { name: "login iframe loaded with host", initial: "/host-login-frame", counter: "frame_login_app_js" },
    { name: "login iframe inserted later", insert: "/login/frame", counter: "frame_login_app_js" },
  ];

  for (const c of cases) {
    await companion.navigateTab(tid, srv.url + "/");
    assert.equal(await locked(companion, tid), false, `${label}: host should be unlocked before ${c.name}`);
    const before = srv.counts[c.counter];
    if (c.initial) {
      await companion.navigateTab(tid, srv.url + c.initial);
    } else {
      await companion.evaluatePage(tid, `(() => { const f = document.createElement("iframe"); f.src = ${JSON.stringify(c.insert)}; document.body.appendChild(f); return true; })()`);
    }
    await wait_until(() => srv.counts[c.counter] > before, 8_000, `${label}: real ${c.counter} for ${c.name}`);
    await wait_until(() => locked(companion, tid), 8_000, `${label}: owning tab locks for ${c.name}`);
  }

  await companion.navigateTab(tid, srv.url + "/");
  const listed = await companion.list_network_mocks(tid) as { rules: Array<{ rule_id: string; hits: number }> };
  for (const rid of [vault_rule, login_rule]) {
    const rule = listed.rules.find((x) => x.rule_id === rid);
    assert.equal(rule?.hits, 0, `${label}: sensitive iframe script rule ${rid} must have 0 mock hits`);
  }

  // Non-sensitive iframe on a non-sensitive host must release the navigation pause so mocking resumes.
  await companion.evaluatePage(tid, `(() => { const f = document.createElement("iframe"); f.id = "ok-frame"; f.src = "/frame-ok"; document.body.appendChild(f); return true; })()`);
  await wait_until(() => srv.counts.frame_ok_js > 0, 8_000, `${label}: normal iframe script loaded`);
  const real_before = srv.counts.api;
  let mocked = false;
  const deadline = Date.now() + 8_000;
  while (Date.now() < deadline) {
    const res = await companion.evaluatePage(tid, `(async () => { const r = await fetch("/api/items?resume=" + Date.now()); return (await r.json()).source; })()`) as { value: string };
    if (res.value === "mocked") { mocked = true; break; }
    await new Promise((r) => setTimeout(r, 100));
  }
  assert.equal(mocked, true, `${label}: mocking on the host must resume after a normal iframe loads`);
  assert.equal(srv.counts.api, real_before, `${label}: resumed mock must not hit the real API`);
  void api_rule;

  // <a download> must not leave mocking paused on the tab.
  await companion.navigateTab(tid, srv.url + "/host-download");
  await companion.click(tid, { selector: "#dl" });
  await wait_until(() => srv.counts.download > 0, 8_000, `${label}: download started`);
  let resumed_after_download = false;
  const dl_deadline = Date.now() + 8_000;
  const real_before_dl = srv.counts.api;
  while (Date.now() < dl_deadline) {
    const res = await companion.evaluatePage(tid, `(async () => { const r = await fetch("/api/items?dl=" + Date.now()); return (await r.json()).source; })()`) as { value: string };
    if (res.value === "mocked") { resumed_after_download = true; break; }
    await new Promise((r) => setTimeout(r, 100));
  }
  assert.equal(resumed_after_download, true, `${label}: mocking must resume after an <a download> click`);
  assert.equal(srv.counts.api, real_before_dl, `${label}: download resume must not hit the real API`);
}


async function run_object_embed_privacy_checks(companion: Companion, srv: LocalTestServer, tid: string, label: string): Promise<void> {
  const add_mock = async (pattern: string) => {
    const added = await companion.add_network_mock(tid, {
      url_pattern: pattern,
      action: "fulfill",
      status: 200,
      content_type: "application/javascript",
      body: "window.__spoofed_embed = true;",
    });
    return (added.rule as { rule_id: string }).rule_id;
  };

  await companion.navigateTab(tid, srv.url + "/");
  const app_rule = await add_mock("/frame-app.js");
  const late_rule = await add_mock("/frame-late.js");

  const insert = (tag: "object" | "embed", src: string) =>
    `(() => { const el = document.createElement(${JSON.stringify(tag)}); el.setAttribute("type", "text/html"); document.body.appendChild(el); el.setAttribute(${JSON.stringify(tag === "object" ? "data" : "src")}, ${JSON.stringify(src)}); return true; })()`;

  const cases: Array<{ name: string; initial?: string; insert?: string; late?: boolean }> = [
    { name: "vault object loaded with host", initial: "/host-vault-object" },
    { name: "vault embed loaded with host", initial: "/host-vault-embed" },
    { name: "vault object inserted later", insert: insert("object", "/frame-vault") },
    { name: "vault embed inserted later", insert: insert("embed", "/frame-vault") },
    { name: "vault object with late-injected script", initial: "/host-vault-object-late", late: true },
  ];

  for (const c of cases) {
    await companion.navigateTab(tid, srv.url + "/");
    assert.equal(await locked(companion, tid), false, `${label}: host should be unlocked before ${c.name}`);
    const before = srv.counts.frame_app_js;
    const late_before = srv.counts.frame_late_js;
    if (c.initial) await companion.navigateTab(tid, srv.url + c.initial);
    else await companion.evaluatePage(tid, c.insert!);
    await wait_until(() => srv.counts.frame_app_js > before, 8_000, `${label}: real frame_app_js for ${c.name}`);
    if (c.late) await wait_until(() => srv.counts.frame_late_js > late_before, 8_000, `${label}: real late script inside object for ${c.name}`);
    await wait_until(() => locked(companion, tid), 8_000, `${label}: owning tab locks for ${c.name}`);
  }

  await companion.navigateTab(tid, srv.url + "/");
  const listed = await companion.list_network_mocks(tid) as { rules: Array<{ rule_id: string; hits: number }> };
  for (const rid of [app_rule, late_rule]) {
    const rule = listed.rules.find((x) => x.rule_id === rid);
    assert.equal(rule?.hits, 0, `${label}: sensitive object/embed script rule ${rid} must have 0 mock hits`);
  }
}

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
    await wait_until(() => srv.counts.secret >= 1, 5_000, "real /api/secret hit on /vault-form");

    // 11. HOLD-2 regression: content-only sensitive page (/account with <input type="password">)
    // and URL-sensitive /login script (/login-app.js) must NEVER be mocked via navigate_tab,
    // location.href, or link click.
    await companion.navigateTab(tid_priv, srv.url + "/");
    const acc_doc_rule = await companion.add_network_mock(tid_priv, {
      url_pattern: "/account",
      action: "fulfill",
      status: 200,
      content_type: "text/html",
      body: "<html><body><h1>SPOOFED ACCOUNT</h1></body></html>",
    });
    const app_js_rule = await companion.add_network_mock(tid_priv, {
      url_pattern: "/app.js",
      action: "fulfill",
      status: 200,
      content_type: "application/javascript",
      body: "window.__spoofed_app_js = true;",
    });
    const login_js_rule = await companion.add_network_mock(tid_priv, {
      url_pattern: "/login-app.js",
      action: "fulfill",
      status: 200,
      content_type: "application/javascript",
      body: "window.__spoofed_login_app_js = true;",
    });
    const acc_doc_id = (acc_doc_rule.rule as { rule_id: string }).rule_id;
    const app_js_id = (app_js_rule.rule as { rule_id: string }).rule_id;
    const login_js_id = (login_js_rule.rule as { rule_id: string }).rule_id;

    // 11a. navigate_tab to /account
    const before_a_doc = srv.counts.account_doc;
    const before_a_js = srv.counts.app_js;
    await companion.navigateTab(tid_priv, srv.url + "/account");
    await wait_until(() => srv.counts.account_doc > before_a_doc && srv.counts.app_js > before_a_js, 5_000, "Chromium navigate_tab /account + /app.js real hits");
    await assert.rejects(
      () => companion.list_network_mocks(tid_priv),
      (e: unknown) => e instanceof PrivacyStandOffError,
    );

    // 11b. location.href to /account
    await companion.navigateTab(tid_priv, srv.url + "/");
    const before_b_doc = srv.counts.account_doc;
    const before_b_js = srv.counts.app_js;
    await companion.evaluatePage(tid_priv, `location.href = "/account"; "navigating"`);
    await wait_until(() => srv.counts.account_doc > before_b_doc && srv.counts.app_js > before_b_js, 5_000, "Chromium location.href /account + /app.js real hits");
    await wait_until(async () => {
      try { await companion.list_network_mocks(tid_priv); return false; } catch (e) { return e instanceof PrivacyStandOffError; }
    }, 5_000, "Chromium privacy lock after location.href /account");

    // 11c. link click to /account
    await companion.navigateTab(tid_priv, srv.url + "/");
    const before_c_doc = srv.counts.account_doc;
    const before_c_js = srv.counts.app_js;
    await companion.click(tid_priv, { selector: "#to-account" });
    await wait_until(() => srv.counts.account_doc > before_c_doc && srv.counts.app_js > before_c_js, 5_000, "Chromium link click /account + /app.js real hits");
    await wait_until(async () => {
      try { await companion.list_network_mocks(tid_priv); return false; } catch (e) { return e instanceof PrivacyStandOffError; }
    }, 5_000, "Chromium privacy lock after link click /account");

    // 11d. /login with /login-app.js
    const before_l_js = srv.counts.login_app_js;
    await companion.navigateTab(tid_priv, srv.url + "/login");
    await wait_until(() => srv.counts.login_app_js > before_l_js, 5_000, "Chromium /login-app.js real hit");
    await assert.rejects(
      () => companion.list_network_mocks(tid_priv),
      (e: unknown) => e instanceof PrivacyStandOffError,
    );

    // Confirm 0 mock hits for all three sensitive rules after returning to unlocked page
    await companion.navigateTab(tid_priv, srv.url + "/");
    const priv_listed = await companion.list_network_mocks(tid_priv) as { rules: Array<{ rule_id: string; hits: number }> };
    for (const rid of [acc_doc_id, app_js_id, login_js_id]) {
      const r = priv_listed.rules.find((x) => x.rule_id === rid);
      assert.equal(r?.hits, 0, `sensitive rule ${rid} must have 0 mock hits on Chromium`);
    }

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

    // 5. HOLD-2 regression on Firefox: content-only sensitive page (/account + /app.js) via
    // navigate_tab, location.href, link click, and URL-sensitive /login + /login-app.js
    const ff_acc_doc = await companion.add_network_mock(tid_a, {
      url_pattern: "/account",
      action: "fulfill",
      status: 200,
      content_type: "text/html",
      body: "<html><body><h1>SPOOFED FF ACCOUNT</h1></body></html>",
    });
    const ff_app_js = await companion.add_network_mock(tid_a, {
      url_pattern: "/app.js",
      action: "fulfill",
      status: 200,
      content_type: "application/javascript",
      body: "window.__spoofed_ff_app_js = true;",
    });
    const ff_login_js = await companion.add_network_mock(tid_a, {
      url_pattern: "/login-app.js",
      action: "fulfill",
      status: 200,
      content_type: "application/javascript",
      body: "window.__spoofed_ff_login_app_js = true;",
    });
    const ff_acc_doc_id = (ff_acc_doc.rule as { rule_id: string }).rule_id;
    const ff_app_js_id = (ff_app_js.rule as { rule_id: string }).rule_id;
    const ff_login_js_id = (ff_login_js.rule as { rule_id: string }).rule_id;

    // 5a. navigate_tab to /account
    const ff_a_doc = srv.counts.account_doc;
    const ff_a_js = srv.counts.app_js;
    await companion.navigateTab(tid_a, srv.url + "/account");
    await wait_until(() => srv.counts.account_doc > ff_a_doc && srv.counts.app_js > ff_a_js, 5_000, "Firefox navigate_tab /account + /app.js real hits");
    await assert.rejects(
      () => companion.list_network_mocks(tid_a),
      (e: unknown) => e instanceof PrivacyStandOffError,
    );

    // 5b. location.href to /account
    await companion.navigateTab(tid_a, srv.url + "/");
    const ff_b_doc = srv.counts.account_doc;
    const ff_b_js = srv.counts.app_js;
    await companion.evaluatePage(tid_a, `location.href = "/account"; "navigating"`);
    await wait_until(() => srv.counts.account_doc > ff_b_doc && srv.counts.app_js > ff_b_js, 5_000, "Firefox location.href /account + /app.js real hits");
    await wait_until(async () => {
      try { await companion.list_network_mocks(tid_a); return false; } catch (e) { return e instanceof PrivacyStandOffError; }
    }, 5_000, "Firefox privacy lock after location.href /account");

    // 5c. link click to /account
    await companion.navigateTab(tid_a, srv.url + "/");
    const ff_c_doc = srv.counts.account_doc;
    const ff_c_js = srv.counts.app_js;
    await companion.click(tid_a, { selector: "#to-account" });
    await wait_until(() => srv.counts.account_doc > ff_c_doc && srv.counts.app_js > ff_c_js, 5_000, "Firefox link click /account + /app.js real hits");
    await wait_until(async () => {
      try { await companion.list_network_mocks(tid_a); return false; } catch (e) { return e instanceof PrivacyStandOffError; }
    }, 5_000, "Firefox privacy lock after link click /account");

    // 5d. /login loading /login-app.js
    const ff_l_js = srv.counts.login_app_js;
    await companion.navigateTab(tid_a, srv.url + "/login");
    await wait_until(() => srv.counts.login_app_js > ff_l_js, 5_000, "Firefox /login-app.js real hit");
    await assert.rejects(
      () => companion.add_network_mock(tid_a, { url_pattern: "/api/items" }),
      (e: unknown) => e instanceof PrivacyStandOffError,
    );

    // Confirm 0 mock hits on Firefox for all three sensitive rules
    await companion.navigateTab(tid_a, srv.url + "/");
    const ff_listed = await companion.list_network_mocks(tid_a) as { rules: Array<{ rule_id: string; hits: number }> };
    for (const rid of [ff_acc_doc_id, ff_app_js_id, ff_login_js_id]) {
      const r = ff_listed.rules.find((x) => x.rule_id === rid);
      assert.equal(r?.hits, 0, `sensitive rule ${rid} must have 0 mock hits on Firefox`);
    }

    await companion.closeTab(tid_a, { force: true });
  } finally {
    await companion.stop({ force: true }).catch(() => undefined);
    await srv.close();
    fs.rmSync(profile_dir, { recursive: true, force: true });
    remove_snap_safe_firefox_profiles([profile_dir]);
  }
});

test("AG-CR-116 live Chromium: same-origin sensitive iframe subresources pass through and normal iframe resumes mocking", async () => {
  const srv = await start_local_server();
  const profile_dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-mock-chr-frame-"));
  const companion = new Companion(loadConfig({ profileDir: profile_dir, port: 0, headless: true }, {}));
  try {
    await companion.launch({ headless: true });
    const tab = await companion.openTab({ url: srv.url + "/" });
    await run_iframe_privacy_checks(companion, srv, String(tab.targetId), "Chromium");
  } finally {
    await companion.stop({ force: true }).catch(() => undefined);
    await srv.close();
    fs.rmSync(profile_dir, { recursive: true, force: true });
  }
});

test("AG-CR-116 live Firefox BiDi: same-origin sensitive iframe subresources pass through and normal iframe resumes mocking", { skip: !FIREFOX_BIN && "Firefox not installed" }, async () => {
  const srv = await start_local_server();
  const profile_dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-mock-ff-frame-"));
  const companion = new Companion(loadConfig({ browser: FIREFOX_BIN, profileDir: profile_dir, port: 0, headless: true }, {}));
  try {
    await companion.launch({ headless: true });
    const tab = await companion.openTab({ url: srv.url + "/" });
    await run_iframe_privacy_checks(companion, srv, String(tab.targetId), "Firefox");
  } finally {
    await companion.stop({ force: true }).catch(() => undefined);
    await srv.close();
    fs.rmSync(profile_dir, { recursive: true, force: true });
    remove_snap_safe_firefox_profiles([profile_dir]);
  }
});


test("AG-CR-116 live Chromium: sensitive <object>/<embed> documents pass subresources through and lock the tab", async () => {
  const srv = await start_local_server();
  const profile_dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-mock-chr-object-"));
  const companion = new Companion(loadConfig({ profileDir: profile_dir, port: 0, headless: true }, {}));
  try {
    await companion.launch({ headless: true });
    const tab = await companion.openTab({ url: srv.url + "/" });
    await run_object_embed_privacy_checks(companion, srv, String(tab.targetId), "Chromium");
  } finally {
    await companion.stop({ force: true }).catch(() => undefined);
    await srv.close();
    fs.rmSync(profile_dir, { recursive: true, force: true });
  }
});

test("AG-CR-116 live Firefox BiDi: sensitive <object>/<embed> documents pass subresources through and lock the tab", { skip: !FIREFOX_BIN && "Firefox not installed" }, async () => {
  const srv = await start_local_server();
  const profile_dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-mock-ff-object-"));
  const companion = new Companion(loadConfig({ browser: FIREFOX_BIN, profileDir: profile_dir, port: 0, headless: true }, {}));
  try {
    await companion.launch({ headless: true });
    const tab = await companion.openTab({ url: srv.url + "/" });
    await run_object_embed_privacy_checks(companion, srv, String(tab.targetId), "Firefox");
  } finally {
    await companion.stop({ force: true }).catch(() => undefined);
    await srv.close();
    fs.rmSync(profile_dir, { recursive: true, force: true });
    remove_snap_safe_firefox_profiles([profile_dir]);
  }
});


const SPOOFED_EMBED_TYPES = ["video/mp4", "audio/mpeg", "AUDIO/MPEG", "video/mp4; codecs=avc1", "application/pdf"];

async function run_spoofed_embed_type_checks(companion: Companion, srv: LocalTestServer, tid: string, label: string): Promise<void> {
  await companion.navigateTab(tid, srv.url + "/");
  const added = await companion.add_network_mock(tid, {
    url_pattern: "/frame-app.js",
    action: "fulfill",
    status: 200,
    content_type: "application/javascript",
    body: "window.__spoofed_embed = true;",
  });
  const rule_id = (added.rule as { rule_id: string }).rule_id;

  for (const declared of SPOOFED_EMBED_TYPES) {
    for (const mode of ["static", "dynamic"] as const) {
      const name = mode + " embed type=" + declared;
      await companion.navigateTab(tid, srv.url + "/");
      assert.equal(await locked(companion, tid), false, label + ": host should be unlocked before " + name);
      const before = srv.counts.frame_app_js;
      if (mode === "static") {
        await companion.navigateTab(tid, srv.url + "/host-spoof-embed?type=" + encodeURIComponent(declared));
      } else {
        await companion.evaluatePage(tid, "(() => { const el = document.createElement(\"embed\"); el.setAttribute(\"type\", " + JSON.stringify(declared) + "); document.body.appendChild(el); el.setAttribute(\"src\", \"/frame-vault\"); return true; })()");
      }
      await wait_until(() => srv.counts.frame_app_js > before, 8_000, label + ": real frame_app_js for " + name);
      await wait_until(() => locked(companion, tid), 8_000, label + ": owning tab locks for " + name);
      await assert.rejects(
        () => companion.evaluatePage(tid, "1 + 1"),
        (e: unknown) => e instanceof PrivacyStandOffError,
        label + ": evaluate_page must be blocked for " + name,
      );
    }
  }

  await companion.navigateTab(tid, srv.url + "/");
  const listed = await companion.list_network_mocks(tid) as { rules: Array<{ rule_id: string; hits: number }> };
  const rule = listed.rules.find((x) => x.rule_id === rule_id);
  assert.equal(rule?.hits, 0, label + ": spoofed embed script rule must have 0 mock hits");
}

async function run_benign_object_embed_mock_checks(companion: Companion, srv: LocalTestServer, tid: string, label: string): Promise<void> {
  await companion.navigateTab(tid, srv.url + "/");
  await companion.add_network_mock(tid, {
    url_pattern: "/api/items*",
    action: "fulfill",
    status: 200,
    content_type: "application/json",
    body: JSON.stringify({ source: "mocked" }),
  });

  const probe_mocked = async (name: string) => {
    const real_before = srv.counts.api;
    let mocked = false;
    const deadline = Date.now() + 8_000;
    while (Date.now() < deadline) {
      const res = await companion.evaluatePage(tid, "(async () => { const r = await fetch(\"/api/items?probe=\" + Date.now()); return (await r.json()).source; })()") as { value: string };
      if (res.value === "mocked") { mocked = true; break; }
      await new Promise((r) => setTimeout(r, 100));
    }
    assert.equal(mocked, true, label + ": top-page mocking must not stay paused " + name);
    assert.equal(srv.counts.api, real_before, label + ": probe must not hit the real API " + name);
    assert.equal(await locked(companion, tid), false, label + ": benign embedded content must not lock the tab " + name);
  };

  const cases: Array<{ tag: "object" | "embed"; kind: "image" | "html"; src: string; type: string }> = [
    { tag: "object", kind: "image", src: "/logo.png", type: "image/png" },
    { tag: "embed", kind: "image", src: "/logo.png", type: "image/png" },
    { tag: "object", kind: "html", src: "/frame-ok", type: "text/html" },
    { tag: "embed", kind: "html", src: "/frame-ok", type: "text/html" },
  ];

  for (const c of cases) {
    const name = "benign " + c.tag + " " + c.kind;
    await companion.navigateTab(tid, srv.url + "/?case=" + encodeURIComponent(name));
    await probe_mocked("before " + name);
    const attr = c.tag === "object" ? "data" : "src";
    await companion.evaluatePage(tid, "(() => { const el = document.createElement(" + JSON.stringify(c.tag) + "); el.id = \"benign\"; el.setAttribute(\"type\", " + JSON.stringify(c.type) + "); document.body.appendChild(el); el.setAttribute(" + JSON.stringify(attr) + ", " + JSON.stringify(c.src) + "); return true; })()");
    await new Promise((r) => setTimeout(r, 1500));
    await probe_mocked("after " + name + " loads");
    await companion.evaluatePage(tid, "(() => { const el = document.getElementById(\"benign\"); if (el) el.remove(); return true; })()");
    await new Promise((r) => setTimeout(r, 1000));
    await probe_mocked("after " + name + " is removed");
  }
}

test("AG-CR-116 live Chromium: spoofed <embed> type serving a password document locks the tab", async () => {
  const srv = await start_local_server();
  const profile_dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-mock-chr-spoof-"));
  const companion = new Companion(loadConfig({ profileDir: profile_dir, port: 0, headless: true }, {}));
  try {
    await companion.launch({ headless: true });
    const tab = await companion.openTab({ url: srv.url + "/" });
    await run_spoofed_embed_type_checks(companion, srv, String(tab.targetId), "Chromium");
  } finally {
    await companion.stop({ force: true }).catch(() => undefined);
    await srv.close();
    fs.rmSync(profile_dir, { recursive: true, force: true });
  }
});

test("AG-CR-116 live Firefox BiDi: spoofed <embed> type serving a password document locks the tab", { skip: !FIREFOX_BIN && "Firefox not installed" }, async () => {
  const srv = await start_local_server();
  const profile_dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-mock-ff-spoof-"));
  const companion = new Companion(loadConfig({ browser: FIREFOX_BIN, profileDir: profile_dir, port: 0, headless: true }, {}));
  try {
    await companion.launch({ headless: true });
    const tab = await companion.openTab({ url: srv.url + "/" });
    await run_spoofed_embed_type_checks(companion, srv, String(tab.targetId), "Firefox");
  } finally {
    await companion.stop({ force: true }).catch(() => undefined);
    await srv.close();
    fs.rmSync(profile_dir, { recursive: true, force: true });
    remove_snap_safe_firefox_profiles([profile_dir]);
  }
});

test("AG-CR-116 live Chromium: benign <object>/<embed> does not wedge top-page mocking", async () => {
  const srv = await start_local_server();
  const profile_dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-mock-chr-benign-"));
  const companion = new Companion(loadConfig({ profileDir: profile_dir, port: 0, headless: true }, {}));
  try {
    await companion.launch({ headless: true });
    const tab = await companion.openTab({ url: srv.url + "/" });
    await run_benign_object_embed_mock_checks(companion, srv, String(tab.targetId), "Chromium");
  } finally {
    await companion.stop({ force: true }).catch(() => undefined);
    await srv.close();
    fs.rmSync(profile_dir, { recursive: true, force: true });
  }
});

test("AG-CR-116 live Firefox BiDi: benign <object>/<embed> does not wedge top-page mocking", { skip: !FIREFOX_BIN && "Firefox not installed" }, async () => {
  const srv = await start_local_server();
  const profile_dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-mock-ff-benign-"));
  const companion = new Companion(loadConfig({ browser: FIREFOX_BIN, profileDir: profile_dir, port: 0, headless: true }, {}));
  try {
    await companion.launch({ headless: true });
    const tab = await companion.openTab({ url: srv.url + "/" });
    await run_benign_object_embed_mock_checks(companion, srv, String(tab.targetId), "Firefox");
  } finally {
    await companion.stop({ force: true }).catch(() => undefined);
    await srv.close();
    fs.rmSync(profile_dir, { recursive: true, force: true });
    remove_snap_safe_firefox_profiles([profile_dir]);
  }
});
