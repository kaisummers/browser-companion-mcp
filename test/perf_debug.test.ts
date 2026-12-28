import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { createServer } from "../src/server.js";
import { loadConfig } from "../src/config.js";
import {
  assert_chromium_only,
  build_audit_result,
  build_trace_summary,
  default_trace_dir,
  resolve_safe_trace_path,
  redact_audit_sample,
  resolve_throttling_options,
  sanitize_trace_events,
  write_trace_file_secure,
  type DomAuditSnapshot,
} from "../src/perf_debug.js";
import { remove_snap_safe_firefox_profiles } from "./firefox_profile_cleanup.js";

// ---------------------------------------------------------------------------
// Unit tests (no browser required)
// ---------------------------------------------------------------------------

test("resolve_safe_trace_path confines files inside traces directory and blocks traversal/symlinks", () => {
  const tmp_root = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-trace-path-"));
  const traces_dir = path.join(tmp_root, "traces");
  const outside_dir = path.join(tmp_root, "outside");
  fs.mkdirSync(outside_dir, { recursive: true });
  try {
    assert.equal(default_trace_dir(tmp_root, {}), path.join(path.resolve(tmp_root), "traces"));
    assert.equal(default_trace_dir(tmp_root, { BCM_TRACE_DIR: outside_dir }), path.resolve(outside_dir));

    const ok_rel = resolve_safe_trace_path("run1.json", traces_dir);
    assert.equal(ok_rel, path.join(fs.realpathSync.native(traces_dir), "run1.json"));

    const ok_nested = resolve_safe_trace_path("sub/run2.json", traces_dir);
    assert.equal(ok_nested, path.join(fs.realpathSync.native(traces_dir), "sub", "run2.json"));

    assert.throws(() => resolve_safe_trace_path("", traces_dir), /Invalid trace save_path/i);
    assert.throws(() => resolve_safe_trace_path("bad\0.json", traces_dir), /Invalid trace save_path/i);
    assert.throws(() => resolve_safe_trace_path("../escape.json", traces_dir), /Refusing to save trace outside/i);
    assert.throws(() => resolve_safe_trace_path(path.join(outside_dir, "evil.json"), traces_dir), /Refusing to save trace outside/i);

    const existing_dir = path.join(traces_dir, "a_dir");
    fs.mkdirSync(existing_dir, { recursive: true });
    assert.throws(() => resolve_safe_trace_path("a_dir", traces_dir), /destination is a directory/i);

    if (process.platform !== "win32") {
      const outside_file = path.join(outside_dir, "secret.json");
      fs.writeFileSync(outside_file, "{}");
      const link_leaf = path.join(traces_dir, "link.json");
      fs.symlinkSync(outside_file, link_leaf);
      assert.throws(() => resolve_safe_trace_path("link.json", traces_dir), /Refusing to save trace outside/i);

      const link_dir = path.join(traces_dir, "link_dir");
      fs.symlinkSync(outside_dir, link_dir);
      assert.throws(() => resolve_safe_trace_path("link_dir/out.json", traces_dir), /Refusing to save trace outside/i);
    }
  } finally {
    fs.rmSync(tmp_root, { recursive: true, force: true });
  }
});

test("sanitize_trace_events drops screenshots and redacts URLs, headers, cookies, and tokens", () => {
  const sanitized = sanitize_trace_events([
    { name: "Screenshot", args: { snapshot: "base64secret" } },
    { name: "PaintImage", args: { data: "img" } },
    {
      name: "ResourceSendRequest",
      ts: 1000,
      args: {
        data: {
          url: "https://user:pass@example.test/api?access_token=tok123&ok=1",
          requestHeaders: { Authorization: "Bearer supersecret", Cookie: "sid=xyz" },
          cookie: "a=b",
          note: "Authorization: Bearer rawtok999 and sk_live_abcdef123456",
          inline: "data:image/png;base64,AAAA",
        },
      },
    },
  ]);

  assert.equal(sanitized.length, 1);
  const raw_json = JSON.stringify(sanitized);
  assert.ok(!raw_json.includes("tok123"), "query token redacted");
  assert.ok(!raw_json.includes("user:pass"), "URL credentials redacted");
  assert.ok(!raw_json.includes("supersecret"), "requestHeaders redacted");
  assert.ok(!raw_json.includes("rawtok999"), "bearer token in text redacted");
  assert.ok(!raw_json.includes("sk_live_abcdef123456"), "bare API key redacted");
  assert.ok(!raw_json.includes("AAAA"), "data URL redacted");
  assert.equal((sanitized[0].args?.data as Record<string, unknown>).cookie, "[redacted]");
  assert.equal((sanitized[0].args?.data as Record<string, unknown>).requestHeaders, "[redacted]");
});

test("resolve_throttling_options validates presets, custom values, and reset", () => {
  const slow = resolve_throttling_options({ network: "slow-3g", cpu: "4x" });
  assert.equal(slow.network?.preset, "slow_3g");
  assert.equal(slow.network?.latency_ms, 2000);
  assert.equal(slow.cpu_rate, 4);

  const reset = resolve_throttling_options({ reset: true });
  assert.equal(reset.reset, true);
  assert.equal(reset.network?.preset, "none");
  assert.equal(reset.cpu_rate, 1);

  assert.throws(() => resolve_throttling_options({}), /needs at least one/i);
  assert.throws(() => resolve_throttling_options({ network: "2g_invalid" }), /Unknown network throttling preset/i);
  assert.throws(() => resolve_throttling_options({ cpu_rate: 99 }), /between 1 and 20/i);
});

test("build_trace_summary falls back to raw CDP trace events and redacts slowest request URLs", () => {
  const summary = build_trace_summary({
    duration_ms: 850,
    network_entries: [
      { id: "1", at: new Date().toISOString(), method: "GET", url: "https://example.test/slow?api_key=abc999", status: 200, durationMs: 420, startedAt: 0 },
      { id: "2", at: new Date().toISOString(), method: "GET", url: "https://example.test/fast", status: 200, durationMs: 15, startedAt: 0 },
    ],
    trace_events: [
      { name: "navigationStart", ts: 1_000_000 },
      { name: "largestContentfulPaint::Candidate", ts: 1_350_000 },
      { name: "RunTask", ts: 1_100_000, dur: 95_000 },
      { name: "LayoutShift", ts: 1_200_000, args: { data: { score: 0.12, had_recent_input: false } } },
    ],
  });

  assert.equal(summary.largest_paint_ms, 350);
  assert.equal(summary.long_tasks.count, 1);
  assert.equal(summary.long_tasks.total_blocking_ms, 45);
  assert.equal(summary.layout_shifts.cls_score, 0.12);
  assert.equal(summary.slowest_requests[0].duration_ms, 420);
  assert.ok(!summary.slowest_requests[0].url.includes("abc999"));
});

test("build_audit_result scores and filters accessibility, best_practices, and seo findings", () => {
  const snap: DomAuditSnapshot = {
    url: "https://example.test/page?token=secret1",
    title: "",
    html_lang: "",
    compat_mode: "BackCompat",
    has_charset: false,
    has_main: false,
    has_canonical: false,
    meta_desc: "",
    meta_viewport: "",
    meta_robots: "noindex",
    h1_count: 0,
    skipped_headings: ["h1 -> h3"],
    imgs_missing_alt: { count: 1, samples: ['<img src="/a.png">'] },
    imgs_unsized: { count: 1, samples: ['<img src="/a.png">'] },
    unlabeled_controls: { count: 1, samples: ['<input name="q">'] },
    unnamed_buttons: { count: 0, samples: [] },
    unnamed_links: { count: 0, samples: [] },
    generic_links: { count: 1, samples: ['<a href="/x">'] },
    unsafe_blank_links: { count: 1, samples: ['<a href="/out">'] },
    positive_tabindex: { count: 0, samples: [] },
    duplicate_ids: { count: 0, samples: [] },
    deprecated_els: { count: 0, samples: [] },
    mixed_content: { count: 0, samples: [] },
  };
  const res = build_audit_result({ target_id: "t1", snapshot: snap });
  assert.ok(!res.url.includes("secret1"));
  assert.ok(res.summary.by_category.accessibility >= 4);
  assert.ok(res.summary.by_category.best_practices >= 3);
  assert.ok(res.summary.by_category.seo >= 4);
  assert.ok(res.scores.accessibility < 100);

  const seo_only = build_audit_result({ target_id: "t1", snapshot: snap, categories: ["seo"], max_findings: 2 });
  assert.equal(seo_only.findings.length, 2);
  assert.ok(seo_only.findings.every((f) => f.category === "seo"));
});

test("assert_chromium_only throws plain Firefox unsupported message on BiDi", () => {
  assert.doesNotThrow(() => assert_chromium_only(false, "audit_page"));
  assert.throws(() => assert_chromium_only(true, "audit_page"), /audit_page is not supported on Firefox yet/i);
  assert.throws(() => assert_chromium_only(true, "performance_trace"), /performance_trace is not supported on Firefox yet/i);
  assert.throws(() => assert_chromium_only(true, "set_throttling"), /set_throttling is not supported on Firefox yet/i);
});


test("Low #1: audit_page samples redact relative URL query/fragment and sensitive element IDs", () => {
  assert.equal(redact_audit_sample('<img src="/api/reset?token=secret">'), '<img src="/api/reset?[redacted]">');
  assert.equal(redact_audit_sample('<a href="/x#access_token=abc">'), '<a href="/x#[redacted]">');
  assert.equal(redact_audit_sample("#reset-token-abc"), "#[redacted]");
  assert.equal(redact_audit_sample("#a8f3c9d2e1b04756"), "#[redacted]");
  assert.equal(redact_audit_sample("#status"), "#status");

  const snap = {
    url: "https://example.test/", title: "Example page title", html_lang: "en", compat_mode: "CSS1Compat",
    has_charset: true, has_main: true, has_canonical: true, meta_desc: "d", meta_viewport: "width=device-width", meta_robots: "",
    h1_count: 1, skipped_headings: [],
    imgs_missing_alt: { count: 1, samples: ['<img src="/api/reset?token=relsecret123">'] },
    imgs_unsized: { count: 0, samples: [] },
    unlabeled_controls: { count: 1, samples: ['<input name="q" id="session_token_9f8e7d6c">'] },
    unnamed_buttons: { count: 0, samples: [] }, unnamed_links: { count: 0, samples: [] }, generic_links: { count: 0, samples: [] },
    unsafe_blank_links: { count: 0, samples: [] }, positive_tabindex: { count: 0, samples: [] },
    duplicate_ids: { count: 1, samples: ["#password-reset-token"] },
    deprecated_els: { count: 0, samples: [] }, mixed_content: { count: 0, samples: [] },
  } as unknown as DomAuditSnapshot;
  const result = build_audit_result({ target_id: "t", snapshot: snap });
  const text = JSON.stringify(result.findings);
  assert.ok(!text.includes("relsecret123"), "relative URL query token redacted");
  assert.ok(!text.includes("session_token_9f8e7d6c"), "sensitive element id redacted");
  assert.ok(!text.includes("password-reset-token"), "sensitive duplicate id redacted");
});

test("Low #3: throttling preset lookup rejects prototype keys constructor/__proto__/toString", () => {
  for (const name of ["constructor", "__proto__", "toString", "hasOwnProperty"]) {
    assert.throws(() => resolve_throttling_options({ network: name }), /Unknown network throttling preset/i, name);
  }
  for (const name of ["constructor", "__proto__", "toString"]) {
    assert.throws(() => resolve_throttling_options({ cpu: name }), /Unknown CPU throttling preset/i, name);
  }
  assert.equal(resolve_throttling_options({ network: "4g" }).network?.preset, "4g");
});

test("Low #2: trace write rejects symlinks and hard links and always writes mode 0600", { skip: process.platform === "win32" }, () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-trace-write-"));
  try {
    const fresh = path.join(dir, "fresh.json");
    write_trace_file_secure(fresh, "{}");
    assert.equal(fs.statSync(fresh).mode & 0o777, 0o600);

    const loose = path.join(dir, "loose.json");
    fs.writeFileSync(loose, "old", { mode: 0o644 });
    fs.chmodSync(loose, 0o644);
    write_trace_file_secure(loose, "{\"new\":true}");
    assert.equal(fs.readFileSync(loose, "utf8"), '{"new":true}');
    assert.equal(fs.statSync(loose).mode & 0o777, 0o600, "overwrite replaces loose permissions with 0600");

    const victim = path.join(dir, "victim.txt");
    fs.writeFileSync(victim, "victim");
    const link = path.join(dir, "link.json");
    fs.symlinkSync(victim, link);
    assert.throws(() => write_trace_file_secure(link, "{}"), /symbolic link/i);
    assert.equal(fs.readFileSync(victim, "utf8"), "victim");

    const hard_src = path.join(dir, "hard_src.json");
    fs.writeFileSync(hard_src, "hard");
    const hard = path.join(dir, "hard.json");
    fs.linkSync(hard_src, hard);
    assert.throws(() => write_trace_file_secure(hard, "{}"), /hard link/i);
    assert.equal(fs.readFileSync(hard_src, "utf8"), "hard");

    assert.deepEqual(fs.readdirSync(dir).filter((f) => f.endsWith(".tmp")), [], "no temp files left behind");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
// ---------------------------------------------------------------------------
// Live browser integration tests (local HTTP server only, zero external network)
// ---------------------------------------------------------------------------

let http_server: http.Server;
let base_url = "";
let profile_dir = "";
let client: Client;
let companion_ref: { stop: (o?: Record<string, unknown>) => Promise<unknown>; disconnectAll: () => void };

async function call_tool(name: string, args: Record<string, unknown> = {}): Promise<{ is_error: boolean; text: string; json?: any }> {
  const res = await client.callTool({ name, arguments: args });
  const text = (res.content as any[]).filter((c) => c.type === "text").map((c) => c.text).join("\n");
  let json: any;
  try { json = JSON.parse(text); } catch { /* plain text */ }
  return { is_error: Boolean(res.isError), text, json };
}

before(async () => {
  const payload_bytes = Buffer.alloc(120 * 1024, 0x61);
  http_server = http.createServer((req, res) => {
    const req_url = req.url || "/";
    if (req_url.startsWith("/slow.js")) {
      setTimeout(() => {
        res.writeHead(200, { "Content-Type": "application/javascript", "Cache-Control": "no-store" });
        res.end(`
          (function () {
            const start = performance.now();
            while (performance.now() - start < 70) {}
            window.__slow_loaded = true;
          })();
        `);
      }, 320);
      return;
    }
    if (req_url.startsWith("/payload.bin")) {
      res.writeHead(200, { "Content-Type": "application/octet-stream", "Cache-Control": "no-store" });
      res.end(payload_bytes);
      return;
    }
    if (req_url.startsWith("/missing-404.png")) {
      res.writeHead(404, { "Content-Type": "text/plain" });
      res.end("not found");
      return;
    }
    if (req_url.startsWith("/perf")) {
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" });
      res.end(`<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Local Performance Test Page</title></head>
<body>
  <main>
    <h1 style="font-size:48px;">Performance Test Hero Heading</h1>
    <p>Testing local performance trace and slow resource detection.</p>
  </main>
  <script src="/slow.js?api_key=supersecret123"></script>
</body>
</html>`);
      return;
    }
    if (req_url.startsWith("/audit-issues")) {
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" });
      res.end(`<html>
<head><title>Hi</title></head>
<body>
  <img src="/missing-404.png">
  <input type="text" name="search_box">
  <a href="https://example.invalid/out" target="_blank">click here</a>
  <script>console.error("Failed auth token=secret999");</script>
</body>
</html>`);
      return;
    }
    if (req_url.startsWith("/throttle-test")) {
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" });
      res.end(`<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Throttle Test Page</title></head>
<body>
  <main><h1>Throttle Test</h1><div id="status">pending</div></main>
  <script>
    window.__fetch_ms = null;
    const t0 = performance.now();
    fetch("/payload.bin?cb=" + Date.now(), { cache: "no-store" })
      .then((r) => r.arrayBuffer())
      .then(() => {
        window.__fetch_ms = Math.round(performance.now() - t0);
        document.getElementById("status").textContent = "done:" + window.__fetch_ms;
      });
  </script>
</body>
</html>`);
      return;
    }
    if (req_url.startsWith("/login")) {
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      res.end(`<!DOCTYPE html>
<html lang="en"><head><title>Sign in</title></head>
<body><form><input id="pw" type="password" value="topsecretpw"></form></body></html>`);
      return;
    }
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
    res.end(`<!DOCTYPE html><html lang="en"><head><title>Safe Page</title></head><body><main><h1>Safe</h1></main></body></html>`);
  });

  await new Promise<void>((resolve) => http_server.listen(0, "127.0.0.1", () => resolve()));
  const addr = http_server.address() as { port: number };
  base_url = `http://127.0.0.1:${addr.port}`;

  profile_dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-perf-test-"));
  const cfg = loadConfig({ profileDir: profile_dir, headless: true });
  const { server, companion } = createServer(cfg);
  companion_ref = companion;
  const [c_tr, s_tr] = InMemoryTransport.createLinkedPair();
  await server.connect(s_tr);
  client = new Client({ name: "perf-debug-test", version: "1.0.0" });
  await client.connect(c_tr);

  const launched = await call_tool("launch_browser", { headless: true });
  assert.equal(launched.is_error, false, launched.text);
  // Keep one owned tab alive across subtests so close_tab does not auto-stop the empty companion browser.
  const keeper = await call_tool("open_tab", { url: `${base_url}/safe` });
  assert.equal(keeper.is_error, false, keeper.text);
});

after(async () => {
  try { await companion_ref?.stop({ force: true }); } catch { /* ignore */ }
  try { companion_ref?.disconnectAll(); } catch { /* ignore */ }
  try { await client?.close(); } catch { /* ignore */ }
  try { http_server?.close(); } catch { /* ignore */ }
  if (profile_dir) fs.rmSync(profile_dir, { recursive: true, force: true });
});

test("AG-CR-113: performance_trace captures slow local resource, summary metrics, and confined redacted raw trace file", async () => {
  const opened = await call_tool("open_tab", { url: `${base_url}/safe` });
  assert.equal(opened.is_error, false, opened.text);
  const tid = opened.json.targetId as string;

  const started = await call_tool("performance_trace", { targetId: tid, action: "start" });
  assert.equal(started.is_error, false, started.text);
  assert.equal(started.json.started, true);

  const status = await call_tool("performance_trace", { targetId: tid, action: "status" });
  assert.equal(status.is_error, false, status.text);
  assert.equal(status.json.active, true);

  const nav = await call_tool("navigate_tab", { targetId: tid, url: `${base_url}/perf` });
  assert.equal(nav.is_error, false, nav.text);

  const waited = await call_tool("wait_for", { targetId: tid, text: "Performance Test Hero Heading", timeoutMs: 8000 });
  assert.equal(waited.is_error, false, waited.text);
  // Wait for slow.js to finish executing
  await new Promise((r) => setTimeout(r, 500));

  // Traversal save_path must be refused while trace remains stoppable
  const bad_save = await call_tool("performance_trace", { targetId: tid, action: "stop", save_path: "../escape.json" });
  assert.equal(bad_save.is_error, true);
  assert.match(bad_save.text, /Refusing to save trace outside/i);

  const stopped = await call_tool("performance_trace", { targetId: tid, action: "stop", save_path: "local-perf.json" });
  assert.equal(stopped.is_error, false, stopped.text);
  assert.equal(stopped.json.stopped, true);
  assert.ok(stopped.json.summary.trace_event_count > 0, "captured raw trace events");
  assert.ok(typeof stopped.json.summary.load_time_ms === "number" && stopped.json.summary.load_time_ms >= 250, `expected load_time_ms >= 250, got ${stopped.json.summary.load_time_ms}`);

  const slow_req = (stopped.json.summary.slowest_requests as any[]).find((r) => String(r.url).includes("/slow.js"));
  assert.ok(slow_req, `expected /slow.js in slowest_requests: ${JSON.stringify(stopped.json.summary.slowest_requests)}`);
  assert.ok(slow_req.duration_ms >= 250, `expected /slow.js duration >= 250ms, got ${slow_req.duration_ms}`);
  assert.ok(!slow_req.url.includes("supersecret123"), "secret query param must be redacted in summary");

  // Verify saved trace file is confined inside <profile>/traces and redacted
  const saved_path = stopped.json.saved_path as string;
  assert.ok(saved_path.startsWith(fs.realpathSync.native(path.join(profile_dir, "traces"))));
  assert.ok(fs.existsSync(saved_path), "trace file written");
  const raw_content = fs.readFileSync(saved_path, "utf8");
  assert.ok(!raw_content.includes("supersecret123"), "secret query param must be redacted in raw trace file");
  const parsed = JSON.parse(raw_content);
  assert.ok(Array.isArray(parsed.traceEvents) && parsed.traceEvents.length > 0);

  await call_tool("close_tab", { targetId: tid, force: true });
});

test("AG-CR-113: audit_page detects accessibility, best_practices, and seo issues locally with redaction", async () => {
  const opened = await call_tool("open_tab", { url: `${base_url}/audit-issues` });
  assert.equal(opened.is_error, false, opened.text);
  const tid = opened.json.targetId as string;
  await new Promise((r) => setTimeout(r, 300));

  const audited = await call_tool("audit_page", { targetId: tid });
  assert.equal(audited.is_error, false, audited.text);
  const rules = new Set((audited.json.findings as any[]).map((f) => f.rule_id));
  assert.ok(rules.has("html_lang"), "missing lang detected");
  assert.ok(rules.has("img_alt"), "missing img alt detected");
  assert.ok(rules.has("form_label"), "unlabeled input detected");
  assert.ok(rules.has("target_blank_rel"), "unsafe target=_blank detected");
  assert.ok(rules.has("meta_description"), "missing meta description detected");
  assert.ok(rules.has("console_errors"), "console error detected");
  assert.ok(rules.has("failed_requests"), "404 image request detected");
  assert.ok(!audited.text.includes("secret999"), "console token must be redacted in audit output");

  const seo_only = await call_tool("audit_page", { targetId: tid, categories: ["seo"] });
  assert.equal(seo_only.is_error, false, seo_only.text);
  assert.ok((seo_only.json.findings as any[]).every((f) => f.category === "seo"));

  await call_tool("close_tab", { targetId: tid, force: true });
});

test("AG-CR-113: set_throttling measurably slows local page resource load and resets cleanly", async () => {
  const opened = await call_tool("open_tab", { url: `${base_url}/throttle-test` });
  assert.equal(opened.is_error, false, opened.text);
  const tid = opened.json.targetId as string;

  await call_tool("wait_for", { targetId: tid, text: "done:", timeoutMs: 8000 });
  const baseline_eval = await call_tool("evaluate_page", { targetId: tid, expression: "window.__fetch_ms" });
  assert.equal(baseline_eval.is_error, false, baseline_eval.text);
  const baseline_ms = Number(baseline_eval.json.value);
  assert.ok(Number.isFinite(baseline_ms) && baseline_ms >= 0, `baseline_ms: ${baseline_ms}`);

  // Apply slow_3g + 4x CPU throttling
  const throttled = await call_tool("set_throttling", { targetId: tid, network: "slow_3g", cpu: "4x" });
  assert.equal(throttled.is_error, false, throttled.text);
  assert.equal(throttled.json.network.preset, "slow_3g");
  assert.equal(throttled.json.cpu_rate, 4);

  await call_tool("navigate_tab", { targetId: tid, url: `${base_url}/throttle-test?throttled=1` });
  await call_tool("wait_for", { targetId: tid, text: "done:", timeoutMs: 15000 });
  const slow_eval = await call_tool("evaluate_page", { targetId: tid, expression: "window.__fetch_ms" });
  assert.equal(slow_eval.is_error, false, slow_eval.text);
  const slow_ms = Number(slow_eval.json.value);
  assert.ok(
    slow_ms > baseline_ms + 1000,
    `expected slow_3g fetch (${slow_ms}ms) to be > 1000ms slower than baseline (${baseline_ms}ms)`,
  );

  // Reset throttling
  const reset = await call_tool("set_throttling", { targetId: tid, reset: true });
  assert.equal(reset.is_error, false, reset.text);
  assert.equal(reset.json.reset, true);
  assert.equal(reset.json.network.preset, "none");
  assert.equal(reset.json.cpu_rate, 1);

  await call_tool("close_tab", { targetId: tid, force: true });
});

test("AG-CR-113 security: privacy lock blocks all three tools and discards mid-trace captures", async () => {
  const opened = await call_tool("open_tab", { url: `${base_url}/login` });
  assert.equal(opened.is_error, false, opened.text);
  const tid = opened.json.targetId as string;

  for (const [tool, args] of [
    ["performance_trace", { targetId: tid, action: "start" }],
    ["audit_page", { targetId: tid }],
    ["set_throttling", { targetId: tid, network: "slow_3g" }],
  ] as [string, Record<string, unknown>][]) {
    const res = await call_tool(tool, args);
    assert.equal(res.is_error, true, `${tool} must be blocked on privacy-locked tab`);
    assert.match(res.text, /Privacy stand-off active/i);
    assert.ok(!res.text.includes("topsecretpw"));
  }

  // Unowned tab refusal
  for (const [tool, args] of [
    ["performance_trace", { targetId: "unowned-target-id", action: "start" }],
    ["audit_page", { targetId: "unowned-target-id" }],
    ["set_throttling", { targetId: "unowned-target-id", network: "slow_3g" }],
  ] as [string, Record<string, unknown>][]) {
    const res = await call_tool(tool, args);
    assert.equal(res.is_error, true, `${tool} must refuse unowned tab`);
    assert.match(res.text, /not owned/i);
  }

  await call_tool("close_tab", { targetId: tid, force: true });

  // Mid-trace privacy lock: start on safe page, navigate to /login, stop must refuse & not write file
  const safe_tab = await call_tool("open_tab", { url: `${base_url}/safe` });
  assert.equal(safe_tab.is_error, false, safe_tab.text);
  const sid = safe_tab.json.targetId as string;

  const st = await call_tool("performance_trace", { targetId: sid, action: "start" });
  assert.equal(st.is_error, false, st.text);

  await call_tool("navigate_tab", { targetId: sid, url: `${base_url}/login` });
  const stopped = await call_tool("performance_trace", { targetId: sid, action: "stop", save_path: "should-not-exist.json" });
  assert.equal(stopped.is_error, true, "stop must refuse on privacy-locked tab");
  assert.match(stopped.text, /Privacy stand-off active/i);
  assert.equal(fs.existsSync(path.join(profile_dir, "traces", "should-not-exist.json")), false, "no trace file written on locked tab");

  await call_tool("close_tab", { targetId: sid, force: true });
});


test("AG-CR-113 security: trace start refused while another tab is privacy-locked", async () => {
  const target = await call_tool("open_tab", { url: `${base_url}/safe` });
  assert.equal(target.is_error, false, target.text);
  const tid = target.json.targetId as string;
  const locked = await call_tool("open_tab", { url: `${base_url}/login` });
  assert.equal(locked.is_error, false, locked.text);
  const lid = locked.json.targetId as string;
  try {
    const started = await call_tool("performance_trace", { targetId: tid, action: "start" });
    assert.equal(started.is_error, true, "start must be refused while another tab is privacy-locked");
    assert.match(started.text, /Privacy stand-off active/i);
    assert.ok(!started.text.includes("topsecretpw"));
    const status = await call_tool("performance_trace", { targetId: tid, action: "status" });
    assert.equal(status.json?.active ?? false, false, "no trace left running after refusal");
  } finally {
    await call_tool("close_tab", { targetId: lid, force: true });
    await call_tool("close_tab", { targetId: tid, force: true });
  }
});

test("AG-CR-113 security: another tab navigating to a login page mid-trace makes stop fail closed with no file", async () => {
  const target = await call_tool("open_tab", { url: `${base_url}/safe` });
  const tid = target.json.targetId as string;
  const other = await call_tool("open_tab", { url: `${base_url}/safe?other=1` });
  const oid = other.json.targetId as string;
  const file_name = "mid-trace-other-tab-locked.json";
  try {
    const started = await call_tool("performance_trace", { targetId: tid, action: "start" });
    assert.equal(started.is_error, false, started.text);
    const nav = await call_tool("navigate_tab", { targetId: oid, url: `${base_url}/login` });
    assert.equal(nav.is_error, false, nav.text);
    await new Promise((r) => setTimeout(r, 800));
    // Navigate the other tab away again: the trace must stay tainted because it WAS locked during capture.
    await call_tool("navigate_tab", { targetId: oid, url: `${base_url}/safe?other=2` });
    await new Promise((r) => setTimeout(r, 500));
    const stopped = await call_tool("performance_trace", { targetId: tid, action: "stop", save_path: file_name });
    assert.equal(stopped.is_error, true, "stop must refuse when another tab was privacy-locked during the trace");
    assert.match(stopped.text, /Privacy stand-off active/i);
    assert.equal(fs.existsSync(path.join(profile_dir, "traces", file_name)), false, "no trace file written");
  } finally {
    await call_tool("performance_trace", { targetId: tid, action: "stop" }).catch(() => undefined);
    await call_tool("close_tab", { targetId: oid, force: true });
    await call_tool("close_tab", { targetId: tid, force: true });
  }
});

test("AG-CR-113 security: saved trace excludes a concurrent foreign tab's URL and origin", async () => {
  let foreign_hits = 0;
  const foreign_server = http.createServer((req, res) => {
    foreign_hits += 1;
    res.writeHead(200, { "Content-Type": req.url?.endsWith(".png") ? "image/png" : "text/html; charset=utf-8", "Cache-Control": "no-store" });
    res.end(`<!DOCTYPE html><html lang="en"><head><title>Foreign</title></head><body><h1>FOREIGNMARKERXYZ</h1><img src="/FOREIGNMARKERXYZ.png"><script>fetch("/FOREIGNMARKERXYZ-data.json").catch(() => {});</script></body></html>`);
  });
  await new Promise<void>((resolve) => foreign_server.listen(0, "127.0.0.1", () => resolve()));
  const foreign_port = (foreign_server.address() as { port: number }).port;
  // "localhost" vs "127.0.0.1" gives the foreign tab a distinct origin.
  const foreign_origin = `http://localhost:${foreign_port}`;
  const target = await call_tool("open_tab", { url: `${base_url}/perf` });
  const tid = target.json.targetId as string;
  let fid: string | undefined;
  try {
    const started = await call_tool("performance_trace", { targetId: tid, action: "start", reload: true });
    assert.equal(started.is_error, false, started.text);
    const foreign = await call_tool("open_tab", { url: `${foreign_origin}/FOREIGNMARKERXYZ` });
    assert.equal(foreign.is_error, false, foreign.text);
    fid = foreign.json.targetId as string;
    await call_tool("navigate_tab", { targetId: tid, url: `${base_url}/perf?again=1` });
    await new Promise((r) => setTimeout(r, 1500));
    assert.ok(foreign_hits > 0, "foreign tab loaded");
    const stopped = await call_tool("performance_trace", { targetId: tid, action: "stop", save_path: "foreign-filter.json" });
    assert.equal(stopped.is_error, false, stopped.text);
    const saved = stopped.json.saved_path as string;
    const content = fs.readFileSync(saved, "utf8");
    const parsed = JSON.parse(content);
    assert.ok(Array.isArray(parsed.traceEvents) && parsed.traceEvents.length > 0, "saved trace is valid and non-empty");
    assert.equal(content.split("FOREIGNMARKERXYZ").length - 1, 0, "foreign tab URL marker absent");
    assert.equal(content.split(foreign_origin).length - 1, 0, "foreign tab origin absent");
    assert.equal(content.split(`localhost:${foreign_port}`).length - 1, 0, "foreign tab host absent");
    assert.equal(content.includes("bcm-trace-scope-"), false, "internal scope marker removed");
    assert.equal(fs.statSync(saved).mode & 0o777, 0o600);
  } finally {
    if (fid) await call_tool("close_tab", { targetId: fid, force: true });
    await call_tool("close_tab", { targetId: tid, force: true });
    foreign_server.close();
  }
});

test("AG-CR-113: Firefox returns plain unsupported message for all three tools", { skip: !process.env.BCM_TEST_FIREFOX }, async () => {
  const ff_profile = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-perf-ff-"));
  const ff_cfg = loadConfig({
    profileDir: ff_profile,
    headless: true,
    browser: process.env.BCM_TEST_FIREFOX,
    allowedBrowsers: ["firefox"],
  });
  const { server: ff_srv, companion: ff_comp } = createServer(ff_cfg);
  const [c_tr, s_tr] = InMemoryTransport.createLinkedPair();
  await ff_srv.connect(s_tr);
  const ff_client = new Client({ name: "perf-ff-test", version: "1.0.0" });
  await ff_client.connect(c_tr);

  const call_ff = async (name: string, args: Record<string, unknown> = {}) => {
    const res = await ff_client.callTool({ name, arguments: args });
    const text = (res.content as any[]).filter((c) => c.type === "text").map((c) => c.text).join("\n");
    let json: any;
    try { json = JSON.parse(text); } catch { /* plain text */ }
    return { is_error: Boolean(res.isError), text, json };
  };

  try {
    const launched = await call_ff("launch_browser", { headless: true, browser: "firefox" });
    assert.equal(launched.is_error, false, launched.text);
    const opened = await call_ff("open_tab", { url: `${base_url}/safe`, browser: "firefox" });
    assert.equal(opened.is_error, false, opened.text);
    const tid = opened.json.targetId as string;

    for (const [tool, args] of [
      ["performance_trace", { targetId: tid, action: "start" }],
      ["audit_page", { targetId: tid }],
      ["set_throttling", { targetId: tid, network: "slow_3g" }],
    ] as [string, Record<string, unknown>][]) {
      const res = await call_ff(tool, args);
      assert.equal(res.is_error, true, `${tool} must report unsupported on Firefox`);
      assert.match(res.text, /not supported on Firefox yet/i);
    }

    await call_ff("close_tab", { targetId: tid, force: true });
  } finally {
    try { await ff_comp.stop({ force: true }); } catch { /* ignore */ }
    try { ff_comp.disconnectAll(); } catch { /* ignore */ }
    try { await ff_client.close(); } catch { /* ignore */ }
    remove_snap_safe_firefox_profiles([ff_profile]);
    fs.rmSync(ff_profile, { recursive: true, force: true });
  }
});
