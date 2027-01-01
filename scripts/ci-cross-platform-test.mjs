#!/usr/bin/env node
// Cross-platform live browser smoke/E2E test for browser-companion-mcp (GitHub Actions + local).
//
// Drives the built MCP server over stdio (no relay, no network beyond a local 127.0.0.1 test page)
// through every installed, supported browser and checks:
//   list_browsers -> launch_browser -> background newWindow -> priority foreground newWindow
//   -> mouse sweep + cursor/border/title overlays -> fake-form DOM fill/submit (click/type_text/press_key)
//   -> focus_tab + real OS foreground-window check -> clean stop_browser + zero orphan processes.
// On macOS it also prints a Safari/safaridriver capability report (groundwork only).
//
// Usage: npm run build && node scripts/ci-cross-platform-test.mjs
// Env:
//   BCM_CI_BROWSERS=chrome,firefox   only test these browser keys (default: every installed supported browser)
//   BCM_CI_PROFILE_DIR=<dir>        dedicated companion profile dir (default: <cwd>/bcm-ci-profile-<pid>)
//   BCM_CI_REPORT=<file>            write the JSON report here (default: bcm-ci-report.json in cwd)
//   BCM_CI_STRICT_OS_FOCUS=1        treat an OS focus mismatch as a failure on every platform (default: fail on Windows only)
//   BCM_CI_HEADLESS=1               launch browsers headless (skips OS focus checks)
//   BCM_CI_SCREENSHOT_DIR=<dir>     where step PNG screenshots are saved (default: bcm-ci-screenshots in cwd)
import http from "node:http";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const PLATFORM = process.platform;
const LABEL = "CI Bot";
const TAG = "bcm-ci";
const HEADLESS = /^(1|true|yes)$/i.test(process.env.BCM_CI_HEADLESS ?? "");
// AG-INC-042: hosted Windows runners have no interactive foreground window (the probe reports "Idle"),
// so the OS foreground check is reported as info there. Elsewhere Windows stays strict.
const HOSTED_WINDOWS_CI = PLATFORM === "win32" && process.env.GITHUB_ACTIONS === "true";
const STRICT_OS_FOCUS = !HOSTED_WINDOWS_CI && (PLATFORM === "win32" || /^(1|true|yes)$/i.test(process.env.BCM_CI_STRICT_OS_FOCUS ?? ""));
const PROFILE_DIR = path.resolve(process.env.BCM_CI_PROFILE_DIR ?? path.join(ROOT, "bcm-ci-profile-" + process.pid));
const REPORT = path.resolve(process.env.BCM_CI_REPORT ?? path.join(process.cwd(), "bcm-ci-report.json"));
const SCREENSHOT_DIR = path.resolve(process.env.BCM_CI_SCREENSHOT_DIR ?? path.join(process.cwd(), "bcm-ci-screenshots"));
const OS_NAME = { win32: "Windows", darwin: "macOS", linux: "Linux" }[PLATFORM] ?? PLATFORM;
const PNG_MAGIC = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
const ORDER = ["chrome", "edge", "firefox", "brave", "chromium"];
const OS_PROCESS_NAMES = {
  chrome: ["chrome", "google chrome", "google-chrome"],
  edge: ["msedge", "microsoft edge"],
  firefox: ["firefox", "firefox-bin", "firefox.exe"],
  brave: ["brave", "brave browser", "brave-browser"],
  chromium: ["chromium", "chromium-browser"],
};

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const report = { platform: PLATFORM, arch: process.arch, node: process.version, headless: HEADLESS, profileDir: PROFILE_DIR, browsers: {}, checks: [], safari: null, orphans: null, screenshotDir: SCREENSHOT_DIR, screenshots: [] };
const failures = [];

function log(msg) { console.log("[bcm-ci] " + msg); }
function check(browser, name, ok, detail = {}) {
  const entry = { browser, check: name, ok: !!ok, ...detail };
  report.checks.push(entry);
  console.log((ok ? "PASS" : "FAIL") + " " + browser + " :: " + name + (Object.keys(detail).length ? " " + JSON.stringify(detail).slice(0, 600) : ""));
  if (!ok) failures.push(browser + " :: " + name);
  return !!ok;
}
function info(browser, name, detail = {}) {
  report.checks.push({ browser, check: name, info: true, ...detail });
  console.log("INFO " + browser + " :: " + name + " " + JSON.stringify(detail).slice(0, 800));
}

// ---------------------------------------------------------------- local test server
const PAGE = (name) => "<!doctype html><html><head><meta charset='utf-8'><title>BCM CI " + name + "</title></head>" +
  "<body style='margin:0;min-height:2400px;font-family:system-ui,sans-serif'><h1>BCM CI " + name + " page</h1>" +
  "<p>Deterministic local test page served from 127.0.0.1.</p><div style='height:1800px'></div><p id='bottom'>bottom</p></body></html>";
function startServer() {
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      const name = (req.url ?? "/").replace(/[^a-z-]/gi, "") || "root";
      res.writeHead(200, { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" });
      res.end(PAGE(name));
    });
    server.listen(0, "127.0.0.1", () => resolve({ server, base: "http://127.0.0.1:" + server.address().port }));
  });
}

// ---------------------------------------------------------------- MCP client
let client;
let transport;
async function startMcp() {
  fs.mkdirSync(PROFILE_DIR, { recursive: true });
  transport = new StdioClientTransport({
    command: process.execPath,
    args: [path.join(ROOT, "bin", "browser-companion-mcp"), "--allowed-browsers", "all", "--profile-dir", PROFILE_DIR, "--port", "0", "--label", LABEL],
    env: { ...process.env, BROWSER_COMPANION_ALLOW_WRITABLE_BROWSER: "1", BCM_ALLOWED_BROWSERS: "all", BROWSER_COMPANION_PROFILE_DIR: PROFILE_DIR, BROWSER_COMPANION_PORT: "0", BROWSER_COMPANION_LABEL: LABEL, BROWSER_COMPANION_HEADLESS: HEADLESS ? "1" : "0" },
    stderr: "pipe",
  });
  client = new Client({ name: "bcm-ci", version: "0.0.0" });
  await client.connect(transport);
  transport.stderr?.on("data", (d) => process.stderr.write("[mcp] " + d));
}
async function call(name, args = {}) {
  try {
    const r = await client.callTool({ name, arguments: args }, undefined, { timeout: 90_000 });
    const text = (r.content ?? []).filter((c) => c.type === "text").map((c) => c.text).join("\n");
    let json;
    try { json = JSON.parse(text); } catch { json = undefined; }
    return { ok: !r.isError, json, text };
  } catch (e) {
    return { ok: false, text: String(e?.message ?? e) };
  }
}
async function evaluate(targetId, expression) {
  const r = await call("evaluate_page", { targetId, expression });
  return r.ok ? r.json?.value : { __error: r.text };
}
const tid = (r) => r.json?.targetId;

// ---------------------------------------------------------------- process inspection
function listProcesses() {
  try {
    if (PLATFORM === "win32") {
      const out = execFileSync("powershell", ["-NoProfile", "-NonInteractive", "-Command",
        "Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,Name,CommandLine | ConvertTo-Json -Compress"], { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
      const arr = JSON.parse(out || "[]");
      return (Array.isArray(arr) ? arr : [arr]).map((p) => ({ pid: p.ProcessId, ppid: p.ParentProcessId, name: p.Name ?? "", args: p.CommandLine ?? "" }));
    }
    const out = execFileSync("ps", ["-eo", "pid=,ppid=,comm=,args="], { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
    return out.split("\n").map((l) => l.trim()).filter(Boolean).map((l) => {
      const m = l.match(/^(\d+)\s+(\d+)\s+(\S+)\s*(.*)$/);
      return m ? { pid: Number(m[1]), ppid: Number(m[2]), name: m[3], args: m[4] } : null;
    }).filter(Boolean);
  } catch (e) {
    info("all", "process-list-unavailable", { error: String(e?.message ?? e) });
    return [];
  }
}
const norm = (s) => String(s).replace(/\\/g, "/").toLowerCase();
/** Browser processes that belong to this CI run: command line references our profile dir, or (Firefox) our snap-safe fallback dir. */
function companionProcesses() {
  const ffFallback = path.join(os.homedir(), "browser-companion-mcp", "firefox-profile");
  const needles = [norm(PROFILE_DIR)];
  if (PROFILE_USED_FF_FALLBACK) needles.push(norm(ffFallback));
  return listProcesses().filter((p) => needles.some((n) => norm(p.args).includes(n)) && !/ci-cross-platform-test/.test(p.args));
}
let PROFILE_USED_FF_FALLBACK = false;

// AG-INC-043: when launch_browser fails on a hosted runner, print the tail of the browser's own log so a
// runner-only startup failure is visible in the CI output. The browser writes browser-companion-browser.log
// in its profile dir (primary browser: PROFILE_DIR; others: PROFILE_DIR/browsers/<key>), including slot -NNN folders.
const BROWSER_LOG_NAMES = ["browser-companion-browser.log", "browser.log"];
function logBrowserLogTail(browser, launch, max_lines = 60) {
  const dirs = new Set([PROFILE_DIR, path.join(PROFILE_DIR, "browsers", browser)]);
  if (typeof launch?.json?.profileDir === "string") dirs.add(launch.json.profileDir);
  for (let slot = 1; slot <= 5; slot++) {
    const suffix = "-" + String(slot).padStart(3, "0");
    dirs.add(PROFILE_DIR + suffix);
    dirs.add(path.join(PROFILE_DIR, "browsers", browser + suffix));
  }
  if (browser === "firefox") {
    dirs.add(path.join(os.homedir(), "browser-companion-mcp", "firefox-profile"));
    const ff_root = path.join(os.homedir(), "browser-companion-mcp", "firefox-profiles");
    try { for (const name of fs.readdirSync(ff_root)) dirs.add(path.join(ff_root, name)); } catch { /* none */ }
  }
  let found = 0;
  for (const dir of dirs) {
    for (const name of BROWSER_LOG_NAMES) {
      const file = path.join(dir, name);
      let raw;
      try { raw = fs.readFileSync(file, "utf8"); } catch { continue; }
      found++;
      const lines = raw.replace(/\s+$/, "").split(/\n/).slice(-max_lines);
      log(`${browser}: last ${lines.length} line(s) of ${file}`);
      for (const line of lines) console.log("    " + line);
    }
  }
  if (!found) log(`${browser}: no browser log found under ${PROFILE_DIR}`);
}

// ---------------------------------------------------------------- OS foreground window probes
function probeForeground() {
  if (HEADLESS) return { supported: false, reason: "headless" };
  try {
    if (PLATFORM === "win32") {
      const ps = [
        "Add-Type -TypeDefinition 'using System; using System.Text; using System.Runtime.InteropServices; public static class BcmFg {",
        " [DllImport(\"user32.dll\")] public static extern IntPtr GetForegroundWindow();",
        " [DllImport(\"user32.dll\")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);",
        " [DllImport(\"user32.dll\", CharSet=CharSet.Unicode)] public static extern int GetWindowText(IntPtr h, StringBuilder s, int n); }'",
        "$h=[BcmFg]::GetForegroundWindow(); $p=[uint32]0; [void][BcmFg]::GetWindowThreadProcessId($h,[ref]$p)",
        "$sb=New-Object System.Text.StringBuilder 1024; [void][BcmFg]::GetWindowText($h,$sb,1024)",
        "$n=(Get-Process -Id $p -ErrorAction SilentlyContinue).ProcessName",
        "@{ hwnd=[int64]$h; pid=$p; title=$sb.ToString(); process=$n } | ConvertTo-Json -Compress",
        // Newlines, not "; ": a "; " after the "{" of the C# class made Add-Type fail to compile
        // (AddTypeCompilerError) on every foreground probe, so the Windows log filled with that noise.
      ].join("\n");
      const j = JSON.parse(execFileSync("powershell", ["-NoProfile", "-NonInteractive", "-Command", ps], { encoding: "utf8", timeout: 30_000 }));
      return { supported: true, method: "GetForegroundWindow", ...j };
    }
    if (PLATFORM === "darwin") {
      try {
        const name = execFileSync("osascript", ["-e", 'tell application "System Events" to get name of first application process whose frontmost is true'], { encoding: "utf8", timeout: 20_000, stdio: ["ignore", "pipe", "pipe"] }).trim();
        let unixId;
        try { unixId = Number(execFileSync("osascript", ["-e", 'tell application "System Events" to get unix id of first application process whose frontmost is true'], { encoding: "utf8", timeout: 20_000, stdio: ["ignore", "pipe", "pipe"] }).trim()); } catch { /* optional */ }
        return { supported: true, method: "osascript/System Events", process: name, pid: unixId };
      } catch (e) {
        const err = String(e?.stderr ?? e?.message ?? e).trim();
        return { supported: false, method: "osascript/System Events", reason: "System Events unavailable (macOS TCC/Accessibility may restrict automation on this runner)", error: err.slice(0, 400) };
      }
    }
    // Linux: best effort via X11 tools (works under Xvfb only if a window manager / EWMH is present).
    const env = { ...process.env };
    try {
      const id = execFileSync("xdotool", ["getactivewindow"], { encoding: "utf8", env, timeout: 10_000, stdio: ["ignore", "pipe", "pipe"] }).trim();
      const pid = Number(execFileSync("xdotool", ["getwindowpid", id], { encoding: "utf8", env, timeout: 10_000, stdio: ["ignore", "pipe", "pipe"] }).trim());
      const title = execFileSync("xdotool", ["getwindowname", id], { encoding: "utf8", env, timeout: 10_000, stdio: ["ignore", "pipe", "pipe"] }).trim();
      const proc = listProcesses().find((p) => p.pid === pid);
      return { supported: true, method: "xdotool", pid, title, process: proc?.name ?? "" };
    } catch { /* fall through */ }
    return { supported: false, method: "xdotool", reason: "no active-window source on Linux (xdotool missing or no EWMH window manager, e.g. plain Xvfb)" };
  } catch (e) {
    return { supported: false, reason: "probe failed", error: String(e?.message ?? e).slice(0, 400) };
  }
}
function foregroundMatches(fg, browser) {
  const names = OS_PROCESS_NAMES[browser] ?? [browser];
  const p = String(fg.process ?? "").toLowerCase().replace(/\.exe$/, "");
  return names.some((n) => p === n || p.includes(n));
}

// ---------------------------------------------------------------- Safari groundwork (macOS)
function safariReport() {
  if (PLATFORM !== "darwin") return { skipped: true, reason: "not macOS" };
  const run = (cmd, args) => { try { return execFileSync(cmd, args, { encoding: "utf8", timeout: 20_000, stdio: ["ignore", "pipe", "pipe"] }).trim(); } catch (e) { return "unavailable: " + String(e?.stderr ?? e?.message ?? e).trim().slice(0, 200); } };
  const driverPath = run("which", ["safaridriver"]);
  return {
    safaridriverPath: driverPath,
    safaridriverVersion: driverPath.startsWith("/") ? run(driverPath, ["--version"]) : run("safaridriver", ["--version"]),
    safariVersion: run("defaults", ["read", "/Applications/Safari.app/Contents/Info.plist", "CFBundleShortVersionString"]),
    safariBuild: run("defaults", ["read", "/Applications/Safari.app/Contents/Info.plist", "CFBundleVersion"]),
    macOS: run("sw_vers", ["-productVersion"]),
    note: "Groundwork only: Safari automation needs 'safaridriver --enable' + 'Allow Remote Automation'; WebDriver/BiDi driver is a future milestone.",
  };
}

// ---------------------------------------------------------------- page probes
const OVERLAY_PROBE = "(() => { const c = document.getElementById('__bcm-bot-cursor'); const b = document.getElementById('__bcm-active-border');" +
  " const cs = c ? getComputedStyle(c) : null;" +
  " return { title: document.title, cursor: !!c, cursorVisible: !!c && cs.display !== 'none' && cs.visibility !== 'hidden', border: !!b," +
  " visibility: document.visibilityState, hasFocus: document.hasFocus(), w: innerWidth, h: innerHeight, url: location.href }; })()";

function formScript(name) {
  return "(() => { const B = " + JSON.stringify(name) + ";" +
    " document.title = 'Welcome - ' + B + ' Form Test';" +
    " document.body.style.margin = '0';" +
    " document.body.innerHTML = '<div style=\"min-height:100vh;display:flex;align-items:center;justify-content:center;background:#f4f6fb;font-family:system-ui,sans-serif\">'" +
    " + '<div style=\"background:#fff;padding:36px 44px;border-radius:16px;width:420px\">'" +
    " + '<h1>Welcome - ' + B + ' Companion Test</h1>'" +
    " + '<form id=\"test-form\" style=\"display:flex;flex-direction:column;gap:12px\">'" +
    " + '<input id=\"test-name\" placeholder=\"Full name\" style=\"padding:10px;font-size:16px\">'" +
    " + '<input id=\"test-email\" type=\"email\" placeholder=\"Email address\" style=\"padding:10px;font-size:16px\">'" +
    " + '<textarea id=\"test-notes\" placeholder=\"Test notes\" rows=\"3\" style=\"padding:10px;font-size:16px\"></textarea>'" +
    " + '<button id=\"test-submit\" type=\"submit\" style=\"padding:12px;font-size:16px\">Submit Test Form</button>'" +
    " + '</form><div id=\"test-status\" style=\"margin-top:18px\"></div></div></div>';" +
    " window.__bcmSubmitted = 0;" +
    " document.getElementById('test-form').addEventListener('submit', (e) => { e.preventDefault(); window.__bcmSubmitted++;" +
    "   document.getElementById('test-status').textContent = 'Submitted for ' + document.getElementById('test-name').value + ' (' + document.getElementById('test-email').value + ')'; });" +
    " return { title: document.title, fields: ['test-name','test-email','test-notes','test-submit','test-status'].map((i) => !!document.getElementById(i)) }; })()";
}
const FORM_STATE = "({ name: document.getElementById('test-name')?.value, email: document.getElementById('test-email')?.value, notes: document.getElementById('test-notes')?.value," +
  " status: document.getElementById('test-status')?.textContent, submitted: window.__bcmSubmitted, active: document.activeElement?.id, title: document.title })";


// ---------------------------------------------------------------- step screenshots + visual badge
const cap = (s) => s.charAt(0).toUpperCase() + s.slice(1);
/**
 * Draw a high-contrast badge pill in the top-right corner of the page (inset so it never covers the
 * active border edges, the centered form, or the bot cursor elsewhere on the page).
 * Text: "<Browser> · <OS> · <Background Tab|Priority Tab> · <Step Name>" plus a timestamp; optional detail lines underneath.
 * A badge only ever names its own browser (enforced by badgeBrowserCheck).
 */
const BROWSER_NAMES = ["chrome", "firefox", "brave", "edge", "chromium", "safari"];
function badgeText(browser, tabIdentity, stepName) {
  return cap(browser) + " \u00b7 " + OS_NAME + " \u00b7 " + tabIdentity + " \u00b7 " + stepName;
}
/** Assert the badge (title + status lines) names its own browser and no other browser from BROWSER_NAMES. */
function badgeBrowserCheck(browser, badge, lines) {
  const all = [badge ?? "", ...(lines ?? [])].join("\n").toLowerCase();
  const own = browser.toLowerCase();
  const others = BROWSER_NAMES.filter((b) => b !== own && new RegExp("(^|[^a-z])" + b + "([^a-z]|$)").test(all));
  const namesOwn = (badge ?? "").toLowerCase().startsWith(own + " \u00b7 ");
  return { ok: namesOwn && others.length === 0, namesOwn, otherBrowsersMentioned: others };
}
function badgeScript(browser, tabIdentity, stepName, lines = []) {
  const text = badgeText(browser, tabIdentity, stepName);
  return "(() => { const ID = '__bcm-ci-step-badge'; document.getElementById(ID)?.remove();" +
    " const el = document.createElement('div'); el.id = ID;" +
    " el.style.cssText = 'position:fixed;top:14px;right:14px;z-index:2147483646;pointer-events:none;max-width:46vw;'" +
    " + 'background:#111827;color:#fde047;border:3px solid #fde047;border-radius:14px;padding:8px 14px;'" +
    " + 'font:700 14px/1.35 system-ui,-apple-system,Segoe UI,sans-serif;box-shadow:0 4px 14px rgba(0,0,0,.45);text-align:right';" +
    " const t = document.createElement('div'); t.textContent = " + JSON.stringify(text) + "; el.appendChild(t);" +
    " const ts = document.createElement('div'); ts.style.cssText = 'font-weight:600;font-size:12px;color:#fff'; ts.textContent = new Date().toISOString(); el.appendChild(ts);" +
    " for (const line of " + JSON.stringify(lines) + ") { const d = document.createElement('div'); d.style.cssText = 'font-weight:600;font-size:12px;color:#e5e7eb;white-space:normal'; d.textContent = line; el.appendChild(d); }" +
    " document.documentElement.appendChild(el); const r = el.getBoundingClientRect();" +
    " return { badge: t.textContent, lines: [...el.children].slice(2).map((d) => d.textContent), fullText: el.textContent, timestamp: ts.textContent, rect: { top: r.top, right: r.right, width: r.width, height: r.height } }; })()";
}
function pngInfo(file) {
  try {
    const buf = fs.readFileSync(file);
    const png = buf.length >= 24 && buf.subarray(0, 8).equals(PNG_MAGIC);
    return { exists: true, bytes: buf.length, png, width: png ? buf.readUInt32BE(16) : null, height: png ? buf.readUInt32BE(20) : null };
  } catch {
    return { exists: false, bytes: 0, png: false, width: null, height: null };
  }
}
/** Update the badge, capture a PNG through screenshot_tab, and assert the file is a valid non-empty PNG (> 1 KB). */
async function captureStep(browser, targetId, fileName, tabIdentity, stepName, lines = []) {
  const file = path.join(SCREENSHOT_DIR, fileName);
  try { fs.rmSync(file, { force: true }); } catch { /* ignore */ }
  let badge = null;
  if (targetId) badge = await evaluate(targetId, badgeScript(browser, tabIdentity, stepName, lines));
  // Read the badge back from the live DOM so the assertion covers what is actually rendered.
  const rendered = targetId ? await evaluate(targetId, "(() => { const el = document.getElementById('__bcm-ci-step-badge'); return el ? { badge: el.children[0]?.textContent ?? '', lines: [...el.children].slice(2).map((d) => d.textContent) } : null; })()") : null;
  // AG-INC-042: save under a relative filename inside the companion screenshots folder (absolute paths
  // outside it are refused), then copy the saved file into the CI artifact directory.
  const shot = targetId ? await call("screenshot_tab", { targetId, format: "png", savePath: fileName }) : { ok: false, text: "no targetId" };
  const saved_to = typeof shot.json?.savedTo === "string" ? shot.json.savedTo : undefined;
  if (shot.ok && saved_to && fs.existsSync(saved_to)) {
    try { fs.copyFileSync(saved_to, file); } catch { /* checked below by pngInfo */ }
  }
  const infoP = pngInfo(file);
  const entry = { browser, tab: tabIdentity, step: stepName, file: fileName, path: file, ...infoP, badge: rendered?.badge ?? badge?.badge ?? null, badgeLines: rendered?.lines ?? badge?.lines ?? [], badgeTimestamp: badge?.timestamp ?? null };
  const bc = badgeBrowserCheck(browser, entry.badge, entry.badgeLines);
  entry.badgeBrowserCheck = bc;
  report.screenshots.push(entry);
  check(browser, "screenshot " + fileName, shot.ok && infoP.exists && infoP.bytes > 1024 && infoP.png,
    { file: fileName, bytes: infoP.bytes, png: infoP.png, width: infoP.width, height: infoP.height, badge: entry.badge, ...(shot.ok ? {} : { error: shot.text.slice(0, 300) }) });
  check(browser, "badge names only " + browser + " (" + fileName + ")", !!rendered && bc.ok, { badge: entry.badge, lines: entry.badgeLines, ...bc });
  return entry;
}

// ---------------------------------------------------------------- per-browser scenario
async function testBrowser(browser, base) {
  const R = (report.browsers[browser] = {});
  const launch = await call("launch_browser", { browser, headless: HEADLESS });
  R.launch = launch.json ?? launch.text;
  if (!check(browser, "launch_browser", launch.ok, { res: launch.json ?? launch.text })) {
    logBrowserLogTail(browser, launch);
    return;
  }
  if (browser === "firefox" && typeof launch.json?.profileDir === "string" && norm(launch.json.profileDir).includes(norm(path.join(os.homedir(), "browser-companion-mcp", "firefox-profile")))) PROFILE_USED_FF_FALLBACK = true;
  await sleep(1000);

  // Background newWindow
  const bg = await call("open_tab", { browser, url: base + "/background", newWindow: true, focusMode: "background", tag: TAG });
  const bgId = tid(bg);
  R.background = bg.json ?? bg.text;
  check(browser, "background newWindow opened", bg.ok && !!bgId && bg.json?.focusMode === "background", { res: bg.json ?? bg.text });
  await sleep(800);

  // Priority foreground newWindow
  const pr = await call("open_tab", { browser, url: base + "/priority", newWindow: true, focusMode: "foreground", tag: TAG });
  const prId = tid(pr);
  R.priority = pr.json ?? pr.text;
  if (!check(browser, "priority foreground newWindow opened", pr.ok && !!prId && pr.json?.focusMode === "foreground", { res: pr.json ?? pr.text })) return;
  check(browser, "background and priority windows are distinct tabs", !!bgId && bgId !== prId, { bgId, prId });
  await sleep(800);

  // Background window must not hold focus once the priority window is open.
  if (bgId) {
    const bgState = await evaluate(bgId, "({ visibility: document.visibilityState, hasFocus: document.hasFocus() })");
    R.backgroundState = bgState;
    check(browser, "background window is not focused", bgState && bgState.hasFocus === false, { state: bgState });
    await captureStep(browser, bgId, "01-" + browser + "-background.png", "Background Tab", "Background Window",
      ["focusMode: background", "hasFocus: " + bgState?.hasFocus + ", visibility: " + bgState?.visibility]);
  }

  // Title prefix on the priority tab
  const before = await evaluate(prId, OVERLAY_PROBE);
  check(browser, "tab title prefix [" + LABEL + "]", typeof before?.title === "string" && before.title.startsWith("[" + LABEL), { title: before?.title });
  await captureStep(browser, prId, "02-" + browser + "-priority-before-mouse.png", "Priority Tab", "Before Mouse Sweep & Overlays", ["focusMode: foreground", "title: " + (before?.title ?? "")]);

  // Mouse sweep
  const W = before?.w || 1024, H = before?.h || 720;
  const x0 = Math.round(W * 0.15), y0 = Math.round(H * 0.2), x1 = Math.round(W * 0.85), y1 = Math.round(H * 0.8);
  let sweepOk = 0;
  const N = 20;
  for (let i = 0; i < N; i++) {
    const p = i / (N - 1);
    const x = Math.round(x0 + (x1 - x0) * p);
    const y = Math.round(y0 + (y1 - y0) * p + Math.sin(p * Math.PI) * H * 0.1);
    const m = await call("move_mouse", { targetId: prId, x, y });
    if (m.ok) sweepOk++;
    await sleep(60);
  }
  check(browser, "mouse sweep " + N + " moves", sweepOk === N, { ok: sweepOk, total: N });
  await sleep(400);
  const after = await evaluate(prId, OVERLAY_PROBE);
  R.overlays = after;
  check(browser, "cursor overlay #__bcm-bot-cursor present", after?.cursor === true, { overlays: after });
  check(browser, "active border #__bcm-active-border present", after?.border === true, { overlays: after });
  check(browser, "title prefix kept after sweep", typeof after?.title === "string" && after.title.startsWith("[" + LABEL), { title: after?.title });
  await captureStep(browser, prId, "03-" + browser + "-priority-after-mouse.png", "Priority Tab", "After Mouse Sweep & Overlays",
    ["cursor: " + !!after?.cursor + ", border: " + !!after?.border, "title: " + (after?.title ?? "")]);

  // Fake-form tab: DOM creation, click / type_text / press_key fill, submit
  const ft = await call("open_tab", { browser, url: base + "/form", newWindow: false, focusMode: "foreground", tag: TAG });
  const formId = tid(ft);
  if (check(browser, "form tab opened", ft.ok && !!formId, { res: ft.json ?? ft.text })) {
    await sleep(500);
    const inj = await evaluate(formId, formScript(browser));
    check(browser, "fake-form DOM created", Array.isArray(inj?.fields) && inj.fields.every(Boolean), { inject: inj });
    const pre = await evaluate(formId, FORM_STATE);
    check(browser, "fake form is empty before fill", !pre?.name && !pre?.email && !pre?.notes && !(pre?.submitted > 0), { state: pre });
    await captureStep(browser, formId, "04-" + browser + "-form-before.png", "Priority Tab", "Form Before",
      ["empty form injected", "filled: " + !!(pre?.name || pre?.email || pre?.notes) + ", submitted: " + (pre?.submitted ?? 0)]);
    const fills = [["#test-name", "Kai Summers"], ["#test-email", "ci@example.com"], ["#test-notes", "CI cross-platform test on " + browser]];
    const fillLog = [];
    for (const [sel, text] of fills) {
      const c = await call("click", { targetId: formId, selector: sel });
      const t = await call("type_text", { targetId: formId, text, clear: true });
      fillLog.push({ sel, click: c.ok, type: t.ok, err: c.ok && t.ok ? undefined : (c.text + " | " + t.text).slice(0, 300) });
      await sleep(150);
    }
    check(browser, "form filled via click + type_text", fillLog.every((f) => f.click && f.type), { fillLog });
    // Submit with the keyboard: focus the submit button and press Enter (falls back to click if Enter does not submit).
    await call("click", { targetId: formId, selector: "#test-notes" });
    const tab = await call("press_key", { targetId: formId, key: "Tab" });
    const enter = await call("press_key", { targetId: formId, key: "Enter" });
    await sleep(400);
    let st = await evaluate(formId, FORM_STATE);
    let submittedVia = "press_key Enter";
    if (!(st?.submitted > 0)) {
      const s = await call("click", { targetId: formId, selector: "#test-submit" });
      submittedVia = "click #test-submit (Enter did not submit; click ok=" + s.ok + ")";
      await sleep(400);
      st = await evaluate(formId, FORM_STATE);
    }
    R.form = { state: st, submittedVia, tab: tab.ok, enter: enter.ok };
    check(browser, "press_key Tab/Enter dispatched", tab.ok && enter.ok, { tab: tab.ok, enter: enter.ok });
    check(browser, "form values retained", st?.name === "Kai Summers" && st?.email === "ci@example.com" && st?.notes === "CI cross-platform test on " + browser, { state: st });
    check(browser, "form submitted", st?.submitted > 0 && /^Submitted for Kai Summers \(ci@example\.com\)$/.test(st?.status ?? ""), { state: st, submittedVia });
    info(browser, "form submit method", { submittedVia });
    await captureStep(browser, formId, "05-" + browser + "-form-after.png", "Priority Tab", "Form After",
      ["submitted: " + (st?.submitted ?? 0) + " via " + submittedVia, "status: " + (st?.status ?? "")]);
  }
  if (!formId) for (const n of ["04-" + browser + "-form-before.png", "05-" + browser + "-form-after.png"]) check(browser, "screenshot " + n, false, { error: "form tab not opened" });

  // focus_tab on the priority tab + OS foreground check
  const f = await call("focus_tab", { targetId: prId });
  check(browser, "focus_tab returned focused", f.ok && f.json?.focused === true, { res: f.json ?? f.text });
  await sleep(1200);
  const pageFocus = await evaluate(prId, "({ visibility: document.visibilityState, hasFocus: document.hasFocus() })");
  const fg = probeForeground();
  R.focus = { tool: f.json ?? f.text, page: pageFocus, os: fg };
  info(browser, "page focus state after focus_tab", { page: pageFocus });
  if (!fg.supported) {
    info(browser, "OS foreground check skipped", fg);
  } else {
    const match = foregroundMatches(fg, browser);
    if (STRICT_OS_FOCUS) check(browser, "OS foreground window belongs to " + browser, match, { os: fg });
    else info(browser, "OS foreground window " + (match ? "matches " : "does NOT match ") + browser + " (reported, non-strict on " + PLATFORM + ")", { os: fg });
  }

  // Never print the foreground process/app name into the badge: only matched / mismatch / skipped.
  const osSummary = !fg.supported ? "OS foreground: skipped" : foregroundMatches(fg, browser) ? "OS foreground: matched" : "OS foreground: mismatch";
  await captureStep(browser, prId, "06-" + browser + "-focus-return.png", "Priority Tab", "Focus Return",
    ["focus_tab: focused=" + (f.json?.focused === true) + (f.ok ? "" : " (error)"), osSummary,
     "page: hasFocus=" + pageFocus?.hasFocus + ", visibility=" + pageFocus?.visibility]);

  // Clean up this browser's tabs and stop only this browser.
  const closed = await call("close_tabs_by_tag", { tag: TAG });
  info(browser, "close_tabs_by_tag", { res: closed.json ?? closed.text });
  const stop = await call("stop_browser", { browser });
  check(browser, "stop_browser({ browser })", stop.ok, { res: stop.json ?? stop.text });
  await sleep(1500);
  const left = companionProcesses().filter((p) => new RegExp(browser === "edge" ? "msedge|edge" : browser, "i").test(p.name + " " + p.args));
  check(browser, "no orphan processes after stop", left.length === 0, { left: left.map((p) => ({ pid: p.pid, name: p.name })) });
}

// ---------------------------------------------------------------- main
async function main() {
  fs.mkdirSync(SCREENSHOT_DIR, { recursive: true });
  for (const f of fs.readdirSync(SCREENSHOT_DIR)) if (f.endsWith(".png")) fs.rmSync(path.join(SCREENSHOT_DIR, f), { force: true });
  const { server, base } = await startServer();
  log("local test server at " + base + "; profile dir " + PROFILE_DIR + "; platform " + PLATFORM + "; screenshots " + SCREENSHOT_DIR);
  report.safari = safariReport();
  if (PLATFORM === "darwin") {
    console.log("[bcm-ci] Safari/safaridriver capability report:\n" + JSON.stringify(report.safari, null, 2));
  }
  await startMcp();
  try {
    const lb = await call("list_browsers", {});
    report.listBrowsers = lb.json ?? lb.text;
    check("all", "list_browsers", lb.ok && Array.isArray(lb.json?.browsers), { res: lb.json ?? lb.text });
    const installed = (lb.json?.browsers ?? []).filter((b) => b.installed && ORDER.includes(b.browser)).map((b) => b.browser);
    const only = (process.env.BCM_CI_BROWSERS ?? "").split(",").map((s) => s.trim().toLowerCase()).filter(Boolean);
    const targets = ORDER.filter((b) => installed.includes(b) && (only.length === 0 || only.includes(b)));
    log("installed supported browsers: " + (installed.join(", ") || "none") + "; testing: " + (targets.join(", ") || "none"));
    check("all", "at least one supported browser installed", targets.length > 0, { installed });
    for (const b of targets) {
      log("=== " + b + " ===");
      try { await testBrowser(b, base); } catch (e) { check(b, "scenario completed without exception", false, { error: String(e?.stack ?? e).slice(0, 800) }); }
    }
  } finally {
    const stopAll = await call("stop_browser", {});
    info("all", "final stop_browser (all)", { res: stopAll.json ?? stopAll.text });
    await sleep(1500);
    try { await client.close(); } catch { /* ignore */ }
    server.close();
  }
  await sleep(1000);
  const orphans = companionProcesses();
  report.orphans = orphans.map((p) => ({ pid: p.pid, name: p.name, args: p.args.slice(0, 200) }));
  check("all", "zero orphan companion browser processes", orphans.length === 0, { orphans: report.orphans });
  report.failures = failures;
  fs.writeFileSync(REPORT, JSON.stringify(report, null, 2));
  const passed = report.checks.filter((c) => !c.info && c.ok).length;
  const total = report.checks.filter((c) => !c.info).length;
  log("report written to " + REPORT);
  log((failures.length ? "RESULT: FAIL" : "RESULT: PASS") + " (" + passed + "/" + total + " checks passed)" + (failures.length ? "\n  - " + failures.join("\n  - ") : ""));
  try { fs.rmSync(PROFILE_DIR, { recursive: true, force: true }); } catch { /* ignore */ }
  process.exit(failures.length ? 1 : 0);
}

main().catch((e) => { console.error("[bcm-ci] fatal:", e); process.exit(2); });
