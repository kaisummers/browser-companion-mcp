#!/usr/bin/env node
// AG-CR-105: manually triggered pre-release checks for browser-companion-mcp (Windows and macOS runners,
// and any local machine). Drives the built MCP server over stdio against a local 127.0.0.1 test server only.
//
// Checks, per browser:
//   1. console/network redaction + early capture: a page logs a secret-like console message and fires a
//      fetch with a token query parameter on load; get_console_logs / get_network_logs must show the early
//      load events with the secrets redacted.
//   2. key chords / F-keys / unknown keys: "Shift+k", select-all (Meta+a on macOS, Control+a elsewhere),
//      F5 reach the page; "NotARealKey" and "Super+a" are rejected cleanly.
//   3. slow-site open_tab + ownership/privacy: open_tab on a page whose response is delayed ~1.5 s; the tab
//      is listed by list_owned_tabs; an unknown targetId and another companion's tab are refused; a page
//      with a password field engages the privacy stand-off.
//   4. slot -001 with live tabs: a second companion started on the same profile dir while the first has a
//      live tab falls back to <profile>-001, opens its own tab, and cannot see or close the first's tab.
//   5. relative screenshot save + escape refusal: a relative filename is saved inside the companion
//      screenshots folder; "../escape.png" and an absolute path outside that folder are refused.
//
// Every browser, local HTTP server, temp profile and snap-safe Firefox profile folder this script created
// is removed in finally blocks. Exit code 1 when any check fails, 2 on a fatal error.
//
// Usage: npm run build && node scripts/ci-prerelease-checks.mjs
// Env:
//   BCM_PRERELEASE_BROWSERS=chrome,firefox   only test these browser keys (default: every installed supported browser)
//   BCM_PRERELEASE_WORK_DIR=<dir>            parent folder; a fresh bcm-prerelease-* subfolder is created inside it and only that subfolder is removed (default parent: cwd)
//   BCM_PRERELEASE_REPORT=<file>             JSON report path (default: bcm-prerelease-report.json in cwd)
//   BCM_PRERELEASE_HEADLESS=1                launch browsers headless
import http from "node:http";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const PLATFORM = process.platform;
const HEADLESS = /^(1|true|yes)$/i.test(process.env.BCM_PRERELEASE_HEADLESS ?? "");
// AG-CR-105: always work inside a fresh mkdtemp folder, and delete only that folder.
// A caller-supplied BCM_PRERELEASE_WORK_DIR is the parent and is never removed.
const supplied_work_dir = process.env.BCM_PRERELEASE_WORK_DIR;
const work_dir_base = path.resolve(supplied_work_dir ?? process.cwd());
if (supplied_work_dir !== undefined) fs.mkdirSync(work_dir_base, { recursive: true });
const WORK_DIR = fs.mkdtempSync(path.join(work_dir_base, "bcm-prerelease-"));
const REPORT = path.resolve(process.env.BCM_PRERELEASE_REPORT ?? path.join(process.cwd(), "bcm-prerelease-report.json"));
const ORDER = ["chrome", "edge", "firefox", "brave", "chromium"];
const SLOW_DELAY_MS = 1500;
const MAX_PROFILE_SLOTS = 5;
// Fake secret-looking values used only by the local test page; they must never appear in returned logs.
const CONSOLE_SECRET = "earlyconsole" + "secret" + "7Q2x";
const NETWORK_SECRET = "earlynetwork" + "secret" + "9Zx4";

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const report = { platform: PLATFORM, arch: process.arch, node: process.version, headless: HEADLESS, browsers: [], checks: [] };
const failures = [];
const companions = new Set();
const servers = new Set();
const created_profile_dirs = new Set();

function log(msg) { console.log("[bcm-prerelease] " + msg); }
function check(browser, name, ok, detail = {}) {
  report.checks.push({ browser, check: name, ok: !!ok, ...detail });
  console.log((ok ? "PASS" : "FAIL") + " " + browser + " :: " + name + (Object.keys(detail).length ? " " + JSON.stringify(detail).slice(0, 700) : ""));
  if (!ok) failures.push(browser + " :: " + name);
  return !!ok;
}
function info(browser, name, detail = {}) {
  report.checks.push({ browser, check: name, info: true, ...detail });
  console.log("INFO " + browser + " :: " + name + " " + JSON.stringify(detail).slice(0, 700));
}
const short = (r) => (r?.json ?? r?.text ?? "").toString ? JSON.stringify(r?.json ?? r?.text).slice(0, 400) : String(r?.text).slice(0, 400);

// ---------------------------------------------------------------- local test server
const KEY_PAGE = "<!doctype html><html><head><meta charset='utf-8'><title>prerelease keys</title></head><body>" +
  "<input id='f' value='alpha beta gamma' autofocus><script>" +
  "window.__log=[];for(const t of ['keydown','keyup'])document.addEventListener(t,(e)=>{window.__log.push({type:t,key:e.key,code:e.code,ctrl:e.ctrlKey,shift:e.shiftKey,alt:e.altKey,meta:e.metaKey});},true);" +
  "document.getElementById('f').focus();" +
  "<\/script></body></html>";
const EARLY_PAGE = "<!doctype html><html><head><meta charset='utf-8'><title>prerelease early</title>" +
  "<script>console.log('early load token=" + CONSOLE_SECRET + "');fetch('/api/early?access_token=" + NETWORK_SECRET + "&probe=early').catch(()=>{});<\/script>" +
  "</head><body><h1>early capture</h1></body></html>";
const LOGIN_PAGE = "<!doctype html><html><head><meta charset='utf-8'><title>Sign in</title></head><body><h1>Sign in</h1>" +
  "<form><input type='text' name='user'><input type='password' name='pw'></form></body></html>";
const plain_page = (name) => "<!doctype html><html><head><meta charset='utf-8'><title>prerelease " + name + "</title></head><body><h1>" + name + "</h1></body></html>";

function start_server() {
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      const url = new URL(req.url ?? "/", "http://127.0.0.1");
      const send = (type, body) => { res.writeHead(200, { "content-type": type, "cache-control": "no-store" }); res.end(body); };
      if (url.pathname === "/slow") {
        // Slow site: hold the response headers back for ~1.5 s before answering.
        setTimeout(() => { if (!res.destroyed) send("text/html; charset=utf-8", plain_page("slow")); }, SLOW_DELAY_MS);
        return;
      }
      if (url.pathname === "/early") return send("text/html; charset=utf-8", EARLY_PAGE);
      if (url.pathname === "/keys") return send("text/html; charset=utf-8", KEY_PAGE);
      if (url.pathname === "/login") return send("text/html; charset=utf-8", LOGIN_PAGE);
      if (url.pathname.startsWith("/api/")) return send("application/json", "{\"ok\":true}");
      return send("text/html; charset=utf-8", plain_page("root"));
    });
    servers.add(server);
    server.listen(0, "127.0.0.1", () => resolve({ server, base: "http://127.0.0.1:" + server.address().port }));
  });
}

// ---------------------------------------------------------------- MCP companions
async function start_companion(profile_dir, label) {
  fs.mkdirSync(path.dirname(profile_dir), { recursive: true });
  created_profile_dirs.add(profile_dir);
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [path.join(ROOT, "bin", "browser-companion-mcp"), "--allowed-browsers", "all", "--profile-dir", profile_dir, "--port", "0", "--label", label],
    env: { ...process.env, BCM_ALLOWED_BROWSERS: "all", BROWSER_COMPANION_PROFILE_DIR: profile_dir, BROWSER_COMPANION_PORT: "0", BROWSER_COMPANION_LABEL: label, BROWSER_COMPANION_HEADLESS: HEADLESS ? "1" : "0" },
    stderr: "pipe",
  });
  const client = new Client({ name: "bcm-prerelease", version: "0.0.0" });
  const stderr_lines = [];
  await client.connect(transport);
  transport.stderr?.on("data", (d) => { stderr_lines.push(String(d)); });
  const companion = {
    client, profile_dir, stderr_lines,
    async call(name, args = {}) {
      try {
        const r = await client.callTool({ name, arguments: args }, undefined, { timeout: 120_000 });
        const text = (r.content ?? []).filter((c) => c.type === "text").map((c) => c.text).join("\n");
        let json;
        try { json = JSON.parse(text); } catch { json = undefined; }
        return { ok: !r.isError, json, text };
      } catch (e) {
        return { ok: false, text: String(e?.message ?? e) };
      }
    },
    async close() {
      try { await this.call("stop_browser", {}); } catch { /* ignore */ }
      await sleep(1000);
      try { await client.close(); } catch { /* ignore */ }
      companions.delete(companion);
    },
  };
  companions.add(companion);
  return companion;
}

async function evaluate(companion, target_id, expression) {
  const r = await companion.call("evaluate_page", { targetId: target_id, expression });
  return r.ok ? r.json?.value : { __error: r.text };
}
const tab_ids = (list) => (list?.json?.tabs ?? list?.json?.ownedTabs ?? []).map((t) => t.targetId ?? t.id).filter(Boolean);

// ---------------------------------------------------------------- process inspection
function list_processes() {
  try {
    if (PLATFORM === "win32") {
      const out = execFileSync("powershell", ["-NoProfile", "-NonInteractive", "-Command",
        "Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,Name,CommandLine | ConvertTo-Json -Compress"], { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
      const arr = JSON.parse(out || "[]");
      return (Array.isArray(arr) ? arr : [arr]).map((p) => ({ pid: p.ProcessId, name: p.Name ?? "", args: p.CommandLine ?? "" }));
    }
    const out = execFileSync("ps", ["-eo", "pid=,comm=,args="], { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
    return out.split("\n").map((l) => l.trim()).filter(Boolean).map((l) => {
      const m = l.match(/^(\d+)\s+(\S+)\s*(.*)$/);
      return m ? { pid: Number(m[1]), name: m[2], args: m[3] } : null;
    }).filter(Boolean);
  } catch (e) {
    info("all", "process list unavailable", { error: String(e?.message ?? e) });
    return [];
  }
}
const norm = (s) => String(s).replace(/\\/g, "/").toLowerCase();
function leftover_processes() {
  const needles = [norm(WORK_DIR)];
  return list_processes().filter((p) => needles.some((n) => norm(p.args).includes(n)) && !/ci-prerelease-checks/.test(p.args));
}

// AG-INC-044: a Firefox profile under /tmp is mapped to ~/browser-companion-mcp/firefox-profiles/<hash>.
// Remove only the hashed folders that belong to profile dirs this script created.
function remove_snap_safe_firefox_profiles() {
  const profiles_root = path.join(os.homedir(), "browser-companion-mcp", "firefox-profiles");
  const in_tmp = (p) => { const r = path.resolve(p); return r === "/tmp" || r.startsWith("/tmp/") || r.startsWith("/var/tmp/"); };
  const keys = new Set();
  for (const dir of created_profile_dirs) {
    for (const base of [dir, path.join(dir, "browsers", "firefox")]) {
      for (let slot = 0; slot <= MAX_PROFILE_SLOTS; slot++) {
        const candidate = slot === 0 ? base : base + "-" + String(slot).padStart(3, "0");
        if (in_tmp(candidate)) keys.add(crypto.createHash("sha256").update(path.resolve(candidate)).digest("hex").slice(0, 16));
      }
    }
  }
  if (!keys.size || !fs.existsSync(profiles_root)) return [];
  const removed = [];
  for (const name of fs.readdirSync(profiles_root)) {
    const m = /^([0-9a-f]{16})(?:-\d{3,})?$/.exec(name);
    if (!m || !keys.has(m[1])) continue;
    fs.rmSync(path.join(profiles_root, name), { recursive: true, force: true });
    removed.push(name);
  }
  return removed;
}

// ---------------------------------------------------------------- checks
async function check_early_capture_and_redaction(browser, c, base) {
  const t = await c.call("open_tab", { url: base + "/early", browser, tag: "prerelease-1" });
  const id = t.json?.targetId;
  if (!check(browser, "1 early page opened", t.ok && !!id, { res: short(t) })) return;
  await sleep(1500);
  const console_logs = await c.call("get_console_logs", { targetId: id });
  const console_text = JSON.stringify(console_logs.json?.entries ?? console_logs.text);
  const early_console = (console_logs.json?.entries ?? []).filter((e) => String(e.text ?? "").includes("early load"));
  check(browser, "1 get_console_logs captured the console message logged on page load", console_logs.ok && early_console.length > 0, { entries: console_logs.json?.entries ?? short(console_logs) });
  check(browser, "1 console secret redacted", early_console.length > 0 && !console_text.includes(CONSOLE_SECRET) && /\[redacted/.test(console_text), { entries: early_console });

  const network_logs = await c.call("get_network_logs", { targetId: id });
  const network_text = JSON.stringify(network_logs.json?.entries ?? network_logs.text);
  const entries = network_logs.json?.entries ?? [];
  const early_fetch = entries.filter((e) => String(e.url ?? "").includes("/api/early"));
  const document_req = entries.filter((e) => String(e.url ?? "").includes("/early") && !String(e.url ?? "").includes("/api/"));
  check(browser, "1 get_network_logs captured the fetch fired on page load", network_logs.ok && early_fetch.length > 0, { entries });
  // The document request itself is issued before the tab exists, so it is reported as info only; the
  // on-load fetch and console message above are the early-capture evidence.
  info(browser, "1 early document request present in network logs", { count: document_req.length });
  check(browser, "1 network token query parameter redacted", early_fetch.length > 0 && !network_text.includes(NETWORK_SECRET) && early_fetch.some((e) => /redacted/i.test(String(e.url))), { entries: early_fetch });
  await c.call("close_tab", { targetId: id, force: true });
}

async function check_keys(browser, c, base) {
  const t = await c.call("open_tab", { url: base + "/keys", browser, tag: "prerelease-2", focusMode: "foreground" });
  const id = t.json?.targetId;
  if (!check(browser, "2 keys page opened", t.ok && !!id, { res: short(t) })) return;
  await sleep(800);
  const press_and_read = async (key, modifiers) => {
    await evaluate(c, id, "window.__log=[]; (function(){var f=document.getElementById('f'); f.focus(); f.setSelectionRange(0,0); return true;})()");
    const p = await c.call("press_key", { targetId: id, key, ...(modifiers ? { modifiers } : {}) });
    await sleep(250);
    const raw_events = await evaluate(c, id, "JSON.stringify(window.__log)");
    let events;
    try { events = JSON.parse(raw_events); } catch { events = raw_events; }
    return { p, down: Array.isArray(events) ? events.filter((e) => e.type === "keydown") : [], events };
  };

  const shift_k = await press_and_read("Shift+k");
  check(browser, "2 Shift+k reaches the page with Shift held", shift_k.p.ok && shift_k.down.some((e) => e.shift && String(e.key).toLowerCase() === "k"), { res: short(shift_k.p), events: shift_k.events });

  const select_all_key = PLATFORM === "darwin" ? "Meta+a" : "Control+a";
  const select_all = await press_and_read(select_all_key);
  const modifier_seen = select_all.down.some((e) => (PLATFORM === "darwin" ? e.meta : e.ctrl) && String(e.key).toLowerCase() === "a");
  const selection = await evaluate(c, id, "(function(){var f=document.getElementById('f'); return f.selectionEnd - f.selectionStart;})()");
  check(browser, "2 select-all (" + select_all_key + ") reaches the page", select_all.p.ok && modifier_seen, { res: short(select_all.p), events: select_all.events, selectedChars: selection });
  info(browser, "2 select-all selected characters in the input", { selectedChars: selection });

  const f5 = await c.call("press_key", { targetId: id, key: "F5" });
  check(browser, "2 F5 accepted", f5.ok && f5.json?.key === "F5", { res: short(f5) });
  await sleep(1500);
  // F5 may reload the page; the tab must still be owned and usable afterwards.
  const after_f5 = await c.call("evaluate_page", { targetId: id, expression: "document.title" });
  check(browser, "2 tab still usable after F5", after_f5.ok, { res: short(after_f5) });

  const unknown_key = await c.call("press_key", { targetId: id, key: "NotARealKey" });
  check(browser, "2 unknown key NotARealKey rejected cleanly", !unknown_key.ok && /unknown key/i.test(unknown_key.text), { res: unknown_key.text.slice(0, 300) });
  const unknown_mod = await c.call("press_key", { targetId: id, key: "Super+a" });
  check(browser, "2 unknown modifier Super+a rejected cleanly", !unknown_mod.ok && /unknown modifier/i.test(unknown_mod.text), { res: unknown_mod.text.slice(0, 300) });
  const unknown_mod_list = await c.call("press_key", { targetId: id, key: "a", modifiers: ["Super"] });
  check(browser, "2 unknown modifier in modifiers list rejected cleanly", !unknown_mod_list.ok && /unknown modifier/i.test(unknown_mod_list.text), { res: unknown_mod_list.text.slice(0, 300) });
  await c.call("close_tab", { targetId: id, force: true });
}

async function check_slow_site_ownership_privacy(browser, c, base) {
  const started = Date.now();
  const t = await c.call("open_tab", { url: base + "/slow", browser, tag: "prerelease-3" });
  const elapsed = Date.now() - started;
  const id = t.json?.targetId;
  if (!check(browser, "3 open_tab on slow site (~1.5 s delay) succeeded", t.ok && !!id, { elapsedMs: elapsed, res: short(t) })) return null;
  let loaded = false;
  for (let i = 0; i < 20 && !loaded; i++) {
    const title = await evaluate(c, id, "document.title + '|' + location.pathname");
    loaded = typeof title === "string" && title.includes("/slow") && title.includes("slow");
    if (!loaded) await sleep(500);
  }
  check(browser, "3 slow page finished loading in the owned tab", loaded, { title: await evaluate(c, id, "document.title") });

  const owned = await c.call("list_owned_tabs", {});
  check(browser, "3 list_owned_tabs lists the slow-site tab", owned.ok && tab_ids(owned).includes(id), { tabs: tab_ids(owned) });

  const fake_id = "NOT-OWNED-" + crypto.randomBytes(6).toString("hex");
  for (const tool of ["evaluate_page", "screenshot_tab", "close_tab"]) {
    const r = await c.call(tool, tool === "evaluate_page" ? { targetId: fake_id, expression: "1" } : { targetId: fake_id });
    check(browser, "3 " + tool + " on an unowned tab refused", !r.ok && /not owned/i.test(r.text), { res: r.text.slice(0, 300) });
  }

  const login = await c.call("open_tab", { url: base + "/login", browser, tag: "prerelease-3" });
  const login_id = login.json?.targetId;
  if (check(browser, "3 login page (password field) opened", login.ok && !!login_id, { res: short(login) })) {
    await sleep(1200);
    const extract = await c.call("extract_page", { targetId: login_id });
    check(browser, "3 privacy stand-off blocks extract_page on the password page", !extract.ok && /privacy stand-off/i.test(extract.text), { res: extract.text.slice(0, 300) });
    const shot = await c.call("screenshot_tab", { targetId: login_id });
    check(browser, "3 privacy stand-off blocks screenshot_tab on the password page", !shot.ok && /privacy stand-off/i.test(shot.text), { res: shot.text.slice(0, 300) });
    const logs = await c.call("get_console_logs", { targetId: login_id });
    check(browser, "3 privacy stand-off withholds console logs on the password page", !logs.ok || logs.json?.privacyLocked === true, { res: short(logs) });
    await c.call("close_tab", { targetId: login_id, force: true });
  }
  return id;
}

async function check_slot_fallback(browser, c, first_profile, base, first_tab_id) {
  if (!first_tab_id) {
    const t = await c.call("open_tab", { url: base + "/", browser, tag: "prerelease-4" });
    first_tab_id = t.json?.targetId;
  }
  if (!check(browser, "4 first companion has a live tab open", !!first_tab_id, { firstTab: first_tab_id })) return;
  const first_status = await c.call("browser_status", {});
  const second = await start_companion(first_profile, "Pre-release 2");
  try {
    const second_status = await second.call("browser_status", {});
    const second_dir = String(second_status.json?.profileDir ?? "");
    check(browser, "4 second companion on the same profile dir falls back to slot -001",
      second_status.ok && norm(second_dir) === norm(first_profile + "-001"),
      { firstProfile: first_status.json?.profileDir, firstSlot: first_status.json?.profileSlot, secondProfile: second_dir, secondSlot: second_status.json?.profileSlot, stderr: second.stderr_lines.join("").slice(0, 300) });
    check(browser, "4 companions have distinct companionIds", !!first_status.json?.companionId && !!second_status.json?.companionId && first_status.json.companionId !== second_status.json.companionId,
      { first: first_status.json?.companionId, second: second_status.json?.companionId });

    const launch = await second.call("launch_browser", { browser });
    const t2 = await second.call("open_tab", { url: base + "/second", browser, tag: "prerelease-4" });
    const second_id = t2.json?.targetId;
    if (!check(browser, "4 second companion opens its own isolated tab", launch.ok && t2.ok && !!second_id, { launch: short(launch), open: short(t2) })) return;

    const second_list = await second.call("list_owned_tabs", {});
    const second_ids = tab_ids(second_list);
    check(browser, "4 second companion lists its own tab and not the first companion's tab", second_ids.includes(second_id) && !second_ids.includes(first_tab_id), { tabs: second_ids, firstTab: first_tab_id });

    const cross_eval = await second.call("evaluate_page", { targetId: first_tab_id, expression: "1" });
    check(browser, "4 second companion cannot read the first companion's tab", !cross_eval.ok && /not owned/i.test(cross_eval.text), { res: cross_eval.text.slice(0, 300) });
    const cross_close = await second.call("close_tab", { targetId: first_tab_id, force: true });
    check(browser, "4 second companion cannot close the first companion's tab", !cross_close.ok && /not owned/i.test(cross_close.text), { res: cross_close.text.slice(0, 300) });
    await second.call("close_all_owned_tabs", {});
    await sleep(800);

    const first_list = await c.call("list_owned_tabs", {});
    const first_alive = await evaluate(c, first_tab_id, "location.pathname");
    check(browser, "4 first companion's tab is still open and owned after the second companion's actions", tab_ids(first_list).includes(first_tab_id) && typeof first_alive === "string", { tabs: tab_ids(first_list), path: first_alive });
  } finally {
    await second.close();
  }
  await c.call("close_tab", { targetId: first_tab_id, force: true });
}

async function check_screenshot_paths(browser, c, base, profile_dir) {
  const t = await c.call("open_tab", { url: base + "/", browser, tag: "prerelease-5" });
  const id = t.json?.targetId;
  if (!check(browser, "5 page opened for screenshots", t.ok && !!id, { res: short(t) })) return;
  await sleep(500);
  const status = await c.call("browser_status", {});
  const effective_profile = String(status.json?.profileDir ?? profile_dir);
  const shot_root = process.env.BCM_SCREENSHOT_DIR?.trim() ? path.resolve(process.env.BCM_SCREENSHOT_DIR) : path.join(effective_profile, "screenshots");

  const rel_name = "prerelease-relative-" + browser + ".png";
  const rel = await c.call("screenshot_tab", { targetId: id, savePath: rel_name });
  const saved_to = rel.json?.savedTo;
  const inside = typeof saved_to === "string" && fs.existsSync(saved_to) && norm(path.dirname(fs.realpathSync.native(saved_to))) === norm(fs.existsSync(shot_root) ? fs.realpathSync.native(shot_root) : shot_root);
  const png = inside && fs.readFileSync(saved_to).subarray(0, 4).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47]));
  check(browser, "5 relative screenshot filename saved inside the companion screenshots folder", rel.ok && inside && png, { savedTo: saved_to, expectedRoot: shot_root, res: rel.ok ? undefined : rel.text.slice(0, 300) });

  const escape_targets = [path.resolve(shot_root, "..", "escape.png"), path.resolve(effective_profile, "escape.png")];
  const traversal = await c.call("screenshot_tab", { targetId: id, savePath: "../escape.png" });
  check(browser, "5 path traversal ../escape.png refused", !traversal.ok && /refus/i.test(traversal.text) && !escape_targets.some((p) => fs.existsSync(p)), { res: traversal.text.slice(0, 300) });

  const outside_dir = fs.mkdtempSync(path.join(WORK_DIR, "outside-"));
  const outside_path = path.join(outside_dir, "outside.png");
  const absolute = await c.call("screenshot_tab", { targetId: id, savePath: outside_path });
  check(browser, "5 absolute path outside the screenshots folder refused", !absolute.ok && /refus/i.test(absolute.text) && !fs.existsSync(outside_path), { res: absolute.text.slice(0, 300) });
  await c.call("close_tab", { targetId: id, force: true });
}

async function test_browser(browser, base) {
  const profile_dir = path.join(WORK_DIR, "profile-" + browser);
  const c = await start_companion(profile_dir, "Pre-release");
  try {
    const launch = await c.call("launch_browser", { browser });
    if (!check(browser, "launch_browser", launch.ok, { res: short(launch) })) return;
    for (const [name, fn] of [
      ["1 console/network redaction + early capture", () => check_early_capture_and_redaction(browser, c, base)],
      ["2 key chords / F-keys / unknown keys", () => check_keys(browser, c, base)],
    ]) {
      try { await fn(); } catch (e) { check(browser, name + " completed without exception", false, { error: String(e?.stack ?? e).slice(0, 800) }); }
    }
    let slow_id = null;
    try { slow_id = await check_slow_site_ownership_privacy(browser, c, base); } catch (e) { check(browser, "3 slow-site open_tab + ownership/privacy completed without exception", false, { error: String(e?.stack ?? e).slice(0, 800) }); }
    try { await check_slot_fallback(browser, c, profile_dir, base, slow_id); } catch (e) { check(browser, "4 slot -001 with live tabs completed without exception", false, { error: String(e?.stack ?? e).slice(0, 800) }); }
    try { await check_screenshot_paths(browser, c, base, profile_dir); } catch (e) { check(browser, "5 relative screenshot save + escape refusal completed without exception", false, { error: String(e?.stack ?? e).slice(0, 800) }); }
  } finally {
    await c.close();
  }
}

async function main() {
  fs.mkdirSync(WORK_DIR, { recursive: true });
  let server_handle;
  try {
    server_handle = await start_server();
    const probe = await start_companion(path.join(WORK_DIR, "probe-profile"), "Pre-release");
    let targets = [];
    try {
      const lb = await probe.call("list_browsers", {});
      const installed = (lb.json?.browsers ?? []).filter((b) => b.installed && ORDER.includes(b.browser)).map((b) => b.browser);
      const only = (process.env.BCM_PRERELEASE_BROWSERS ?? "").split(",").map((s) => s.trim().toLowerCase()).filter(Boolean);
      targets = ORDER.filter((b) => installed.includes(b) && (only.length === 0 || only.includes(b)));
      log("installed supported browsers: " + (installed.join(", ") || "none") + "; testing: " + (targets.join(", ") || "none"));
      check("all", "at least one supported browser installed", targets.length > 0, { installed });
    } finally {
      await probe.close();
    }
    report.browsers = targets;
    for (const b of targets) {
      log("=== " + b + " ===");
      try { await test_browser(b, server_handle.base); } catch (e) { check(b, "scenario completed without exception", false, { error: String(e?.stack ?? e).slice(0, 800) }); }
    }
  } finally {
    for (const c of [...companions]) { try { await c.close(); } catch { /* ignore */ } }
    for (const s of servers) { try { s.closeAllConnections?.(); s.close(); } catch { /* ignore */ } }
    await sleep(1500);
    const leftovers = leftover_processes();
    check("all", "zero leftover browser or holder processes from this run", leftovers.length === 0, { leftovers: leftovers.map((p) => ({ pid: p.pid, name: p.name, args: p.args.slice(0, 200) })) });
    const removed_ff = remove_snap_safe_firefox_profiles();
    if (removed_ff.length) info("all", "removed snap-safe Firefox profile folders created by this run", { removed: removed_ff });
    try { fs.rmSync(WORK_DIR, { recursive: true, force: true }); } catch { /* ignore */ }
  }
  report.failures = failures;
  fs.writeFileSync(REPORT, JSON.stringify(report, null, 2));
  const scored = report.checks.filter((c) => !c.info);
  log("report written to " + REPORT);
  log((failures.length ? "RESULT: FAIL" : "RESULT: PASS") + " (" + scored.filter((c) => c.ok).length + "/" + scored.length + " checks passed)" + (failures.length ? "\n  - " + failures.join("\n  - ") : ""));
  process.exit(failures.length ? 1 : 0);
}

main().catch(async (e) => {
  console.error("[bcm-prerelease] fatal:", e);
  for (const c of [...companions]) { try { await c.close(); } catch { /* ignore */ } }
  for (const s of servers) { try { s.close(); } catch { /* ignore */ } }
  remove_snap_safe_firefox_profiles();
  try { fs.rmSync(WORK_DIR, { recursive: true, force: true }); } catch { /* ignore */ }
  process.exit(2);
});
