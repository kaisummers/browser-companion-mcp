import "./stub_launch_identity_gate.js";
import { fileURLToPath as stub_file_url } from "node:url";
process.env.NODE_OPTIONS = [process.env.NODE_OPTIONS, "--import=" + stub_file_url(new URL("./stub_launch_identity_gate.js", import.meta.url))].filter(Boolean).join(" ");
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import type { AddressInfo } from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { loadConfig } from "../src/config.js";
import { Companion } from "../src/companion.js";
import { findBrowserBinary } from "../src/discovery.js";
import { PRIVACY_WATCH_SCRIPT, PrivacyStandOffError, snapshot_has_private_field } from "../src/privacy.js";
import { remove_snap_safe_firefox_profiles } from "./firefox_profile_cleanup.js";

function find_firefox(): string | undefined {
  if (process.env.BCM_TEST_FIREFOX) {
    return fs.existsSync(process.env.BCM_TEST_FIREFOX) ? process.env.BCM_TEST_FIREFOX : undefined;
  }
  const on_path = (process.env.PATH ?? "")
    .split(path.delimiter)
    .filter(Boolean)
    .map((d) => path.join(d, "firefox"));
  const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
  const beside = path.resolve(root, "..", "bcsb-firefox-verify", "ff", "firefox", "firefox");
  return [...on_path, "/usr/bin/firefox", "/usr/local/bin/firefox", "/snap/bin/firefox", beside].find((f) =>
    fs.existsSync(f),
  );
}

let has_chrome = false;
try {
  findBrowserBinary("/usr/bin/google-chrome");
  has_chrome = true;
} catch {
  has_chrome = false;
}
const firefox_bin = find_firefox();

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

async function run_transient_password_e2e(browser_bin: string, label: string): Promise<void> {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `bcm-ag-cr-191-${label}-`));
  const html = `<!doctype html><html><head><meta charset="utf-8"><link rel="icon" href="data:,"><title>AG-CR-191</title></head><body>
    <input id="toggle-field" type="text" value="">
    <div id="host"></div>
  </body></html>`;

  const done_waiters = new Map<string, () => void>();
  const done_seen = new Set<string>();
  const wait_signal = (tag: string, timeout_ms = 5000): Promise<void> => {
    if (done_seen.has(tag)) return Promise.resolve();
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        done_waiters.delete(tag);
        reject(new Error(`${label}: timed out waiting for signal ${tag}`));
      }, timeout_ms);
      done_waiters.set(tag, () => {
        clearTimeout(timer);
        resolve();
      });
    });
  };

  const srv = http.createServer((req, res) => {
    if (req.url === "/favicon.ico") {
      res.writeHead(204);
      res.end();
      return;
    }
    if (req.url === "/secret-ping") {
      res.writeHead(200, { "content-type": "application/json" });
      res.end('{"ok":true}');
      return;
    }
    if (req.url?.startsWith("/done/")) {
      const tag = req.url.slice("/done/".length);
      done_seen.add(tag);
      const wake = done_waiters.get(tag);
      if (wake) {
        done_waiters.delete(tag);
        wake();
      }
      res.writeHead(204);
      res.end();
      return;
    }
    res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
    res.end(html);
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", () => r()));
  const base_url = `http://127.0.0.1:${(srv.address() as AddressInfo).port}/`;

  const comp = new Companion(loadConfig({ profileDir: dir, headless: true, browser: browser_bin, port: 0 }, {}));
  try {
    await comp.launch({ headless: true });
    const tab = (await comp.openTab({ url: base_url, tag: "ag-cr-191", focus: true })) as { targetId: string };
    const tid = tab.targetId;

    // 1. Prime the sticky privacy watcher on a clean page and confirm baseline log capture works.
    await comp.evaluatePage(tid, 'console.log("before-transient-191"); true');
    await sleep(300);
    const baseline_logs = (await comp.getConsoleLogs(tid, { limit: 50 })) as { entries?: Array<{ text?: string }> };
    const baseline_texts = (baseline_logs.entries ?? []).map((e) => String(e.text ?? ""));
    assert.ok(
      baseline_texts.some((t) => t.includes("before-transient-191")),
      `${label}: baseline log should be captured, got ${JSON.stringify(baseline_texts)}`,
    );

    // 2. Direct PRIVACY_WATCH_SCRIPT check: field appears for a microtask (MutationObserver fires
    //    while it is in the DOM) and is removed before the next PRIVACY_WATCH_SCRIPT probe runs.
    const watch_seq = (await comp.evaluatePage(
      tid,
      `(async () => {
        const first = ${PRIVACY_WATCH_SCRIPT};
        const inp = document.createElement("input");
        inp.id = "transient-direct";
        inp.type = "password";
        document.getElementById("host").appendChild(inp);
        await Promise.resolve();
        inp.remove();
        const second = ${PRIVACY_WATCH_SCRIPT};
        const third = ${PRIVACY_WATCH_SCRIPT};
        return { first, second, third };
      })()`,
    )) as {
      value?: {
        first: { reason: string | null; seen: boolean };
        second: { reason: string | null; seen: boolean };
        third: { reason: string | null; seen: boolean };
      };
    };
    assert.equal(watch_seq.value?.first.reason, null, `${label}: clean page reason must be null`);
    assert.equal(watch_seq.value?.first.seen, false, `${label}: clean page seen must be false`);
    assert.equal(watch_seq.value?.second.reason, null, `${label}: password field should already be gone`);
    assert.equal(
      watch_seq.value?.second.seen,
      true,
      `${label}: PRIVACY_WATCH_SCRIPT must report seen=true after transient password field`,
    );
    assert.equal(watch_seq.value?.third.seen, false, `${label}: seen must reset to false on next clean probe`);

    // 3. End-to-end log capture: console + network emitted while a transient password field exists
    //    must be discarded even when the field is removed before scheduleLogFlush (150ms) runs.
    // M1: step 2 created a password field on this document, so start step 3 on a fresh document.
    await comp.navigateTab(tid, base_url + "?step=logs");
    await sleep(200);
    const logs_done = wait_signal("logs");
    await comp.evaluatePage(
      tid,
      `(() => {
        setTimeout(() => {
          const inp = document.createElement("input");
          inp.id = "transient-pw";
          inp.type = "password";
          document.getElementById("host").appendChild(inp);
          console.log("secret-while-password-present-191");
          fetch("/secret-ping").catch(() => {});
          setTimeout(() => {
            inp.remove();
            fetch("/done/logs").catch(() => {});
          }, 30);
        }, 50);
        return true;
      })()`,
    );
    await logs_done;
    await sleep(300);

    const after_pw_console = (await comp.getConsoleLogs(tid, { limit: 100 })) as { entries?: Array<{ text?: string }> };
    const after_pw_texts = (after_pw_console.entries ?? []).map((e) => String(e.text ?? ""));
    assert.ok(
      !after_pw_texts.some((t) => t.includes("secret-while-password-present-191")),
      `${label}: console log emitted during transient password field must be dropped, got ${JSON.stringify(after_pw_texts)}`,
    );

    const after_pw_net = (await comp.getNetworkLogs(tid, { limit: 100 })) as { entries?: Array<{ url?: string }> };
    const after_pw_urls = (after_pw_net.entries ?? []).map((e) => String(e.url ?? ""));
    assert.ok(
      !after_pw_urls.some((u) => u.includes("/secret-ping")),
      `${label}: network log emitted during transient password field must be dropped, got ${JSON.stringify(after_pw_urls)}`,
    );

    // 4. Attribute-toggle transient password field (type="text" -> "password" -> "text").
    // M1: start the independent type-toggle scenario on a fresh document.
    await comp.navigateTab(tid, base_url + "?step=toggle");
    await sleep(200);
    const toggle_done = wait_signal("toggle");
    await comp.evaluatePage(
      tid,
      `(() => {
        setTimeout(() => {
          const el = document.getElementById("toggle-field");
          el.setAttribute("type", "password");
          console.log("secret-during-type-toggle-191");
          setTimeout(() => {
            el.setAttribute("type", "text");
            fetch("/done/toggle").catch(() => {});
          }, 30);
        }, 50);
        return true;
      })()`,
    );
    await toggle_done;
    await sleep(300);

    const after_toggle_console = (await comp.getConsoleLogs(tid, { limit: 100 })) as {
      entries?: Array<{ text?: string }>;
    };
    const after_toggle_texts = (after_toggle_console.entries ?? []).map((e) => String(e.text ?? ""));
    assert.ok(
      !after_toggle_texts.some((t) => t.includes("secret-during-type-toggle-191")),
      `${label}: console log during type=password attribute toggle must be dropped, got ${JSON.stringify(after_toggle_texts)}`,
    );

    // 5. Subsequent clean log on a fresh document after the transient field MUST be captured normally.
    await comp.navigateTab(tid, base_url + "?step=clean");
    await sleep(200);
    await comp.evaluatePage(tid, 'console.log("after-transient-clean-191"); true');
    await sleep(300);
    const clean_logs = (await comp.getConsoleLogs(tid, { limit: 100 })) as { entries?: Array<{ text?: string }> };
    const clean_texts = (clean_logs.entries ?? []).map((e) => String(e.text ?? ""));
    assert.ok(
      clean_texts.some((t) => t.includes("after-transient-clean-191")),
      `${label}: clean log after transient password window must be captured, got ${JSON.stringify(clean_texts)}`,
    );

    // 6. A fresh top-level navigation starts a clean document: later benign logs must still be captured,
    //    and the earlier transient secret must not reappear from a Chromium console replay.
    await comp.navigateTab(tid, base_url + "?fresh=1");
    await sleep(300);
    await comp.evaluatePage(tid, 'console.log("after-fresh-navigation-191"); true');
    await sleep(300);
    const fresh_logs = (await comp.getConsoleLogs(tid, { limit: 100 })) as { entries?: Array<{ text?: string }> };
    const fresh_texts = (fresh_logs.entries ?? []).map((e) => String(e.text ?? ""));
    assert.ok(
      fresh_texts.some((t) => t.includes("after-fresh-navigation-191")),
      `${label}: benign log after fresh navigation must be captured, got ${JSON.stringify(fresh_texts)}`,
    );
    assert.ok(
      !fresh_texts.some((t) => t.includes("secret-while-password-present-191") || t.includes("secret-during-type-toggle-191")),
      `${label}: transient secret must stay dropped after fresh navigation, got ${JSON.stringify(fresh_texts)}`,
    );
  } finally {
    try {
      await comp.stop();
    } catch {
      /* ignore */
    }
    srv.close();
    fs.rmSync(dir, { recursive: true, force: true });
    remove_snap_safe_firefox_profiles([dir]);
  }
}

test(
  "AG-CR-191 (Chromium): transient password field between probes sets seen=true and drops captured logs",
  { skip: !has_chrome && "Chrome not installed", timeout: 60_000 },
  async () => {
    await run_transient_password_e2e("/usr/bin/google-chrome", "chrome");
  },
);

test(
  "AG-CR-191 (Firefox): transient password field between probes sets seen=true and drops captured logs",
  { skip: !firefox_bin && "Firefox not installed", timeout: 60_000 },
  async () => {
    await run_transient_password_e2e(firefox_bin!, "firefox");
  },
);

// AG-CR-191 review follow-up: transient private fields inside open shadow roots and same-origin
// embedded documents (iframe/frame/object/embed) must also be caught between probes.
async function run_nested_transient_password(browser_bin: string, label: string): Promise<void> {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `bcm-ag-cr-191-nested-${label}-`));
  const page = (body: string) =>
    `<!doctype html><html><head><meta charset="utf-8"><link rel="icon" href="data:,"><title>AG-CR-191 nested</title></head><body>${body}</body></html>`;
  const routes: Record<string, string> = {
    "/": page(`
      <div id="shadow-host"></div>
      <div id="nested-host"></div>
      <div id="late-host"></div>
      <iframe id="frame-existing" src="/inner"></iframe>
      <div id="frame-slot"></div>
      <object id="object-existing" data="/inner" type="text/html"></object>
      <embed id="embed-existing" src="/inner" type="text/html">
    `),
    "/inner": page('<div id="inner-host"></div><input id="inner-toggle" type="text">'),
  };
  const srv = http.createServer((req, res) => {
    const url = (req.url ?? "/").split("?")[0];
    if (url === "/favicon.ico") {
      res.writeHead(204);
      res.end();
      return;
    }
    res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
    res.end(routes[url] ?? routes["/"]);
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", () => r()));
  const base_url = `http://127.0.0.1:${(srv.address() as AddressInfo).port}/`;

  const comp = new Companion(loadConfig({ profileDir: dir, headless: true, browser: browser_bin, port: 0 }, {}));
  try {
    await comp.launch({ headless: true });
    const tab = (await comp.openTab({ url: base_url, tag: "ag-cr-191-nested", focus: true })) as { targetId: string };
    const tid = tab.targetId;
    await sleep(500);

    const probe = `(${PRIVACY_WATCH_SCRIPT})`;
    const script = `(async () => {
      const tick = () => Promise.resolve();
      const probe = () => ${probe};
      const out = {};
      const wait_load = (el) => new Promise((r) => { el.addEventListener("load", () => r(), { once: true }); setTimeout(r, 3000); });
      // Build existing open shadow roots before the watcher is installed.
      const sr = document.getElementById("shadow-host").attachShadow({ mode: "open" });
      const nested_outer = document.getElementById("nested-host").attachShadow({ mode: "open" });
      const nested_inner_host = document.createElement("div");
      nested_outer.appendChild(nested_inner_host);
      const nested_inner = nested_inner_host.attachShadow({ mode: "open" });
      await tick();
      probe(); // install

      // Stay within microtasks so the companion's own periodic privacy probe (a macrotask that reads
      // and resets the sticky flag) cannot consume seen before this probe; MutationObserver callbacks
      // run as microtasks before the awaited Promise.resolve() continuation.
      const transient = async (name, parent, mode) => {
        const inp = document.createElement("input");
        if (mode === "toggle") {
          inp.type = "text";
          parent.appendChild(inp);
          await tick();
          probe();
          inp.setAttribute("type", "password");
          await tick();
          inp.setAttribute("type", "text");
          await tick();
        } else {
          inp.type = "password";
          parent.appendChild(inp);
          await tick();
          inp.remove();
          await tick();
        }
        const second = probe();
        const third = probe();
        out[name] = { seen: second.seen, reset: third.seen, reason: second.reason };
        if (mode === "toggle") inp.remove();
        await tick();
        probe();
      };
      const benign = async (name, parent) => {
        const d = document.createElement("div");
        d.textContent = "benign";
        parent.appendChild(d);
        const inp = document.createElement("input");
        inp.type = "text";
        parent.appendChild(inp);
        await tick();
        inp.remove();
        d.remove();
        await tick();
        const r = probe();
        out[name] = { seen: r.seen };
      };

      await transient("shadow_existing", sr, "insert");
      await transient("shadow_existing_toggle", sr, "toggle");
      await benign("shadow_benign", sr);
      await transient("shadow_nested", nested_inner, "insert");

      const late = document.getElementById("late-host").attachShadow({ mode: "open" });
      await tick();
      await transient("shadow_late_attach", late, "insert");
      // Shadow root attached to a dynamically inserted host.
      const dyn_host = document.createElement("div");
      document.body.appendChild(dyn_host);
      const dyn_sr = dyn_host.attachShadow({ mode: "open" });
      await tick();
      await transient("shadow_dynamic_host", dyn_sr, "insert");

      const frame_doc = (el) => { try { return el.contentDocument || (typeof el.getSVGDocument === "function" ? el.getSVGDocument() : null); } catch { return null; } };
      const existing = document.getElementById("frame-existing");
      const fdoc = frame_doc(existing);
      out.frame_accessible = Boolean(fdoc);
      if (fdoc) {
        await transient("frame_existing", fdoc.body, "insert");
        await transient("frame_existing_toggle", fdoc.body, "toggle");
        await benign("frame_benign", fdoc.body);
        // Same-origin iframe nested shadow root.
        const fh = fdoc.getElementById("inner-host");
        const fsr = fh.shadowRoot || fh.attachShadow({ mode: "open" });
        await tick();
        await transient("frame_shadow", fsr, "insert");
      }

      // Dynamically inserted same-origin iframe.
      const dyn = document.createElement("iframe");
      dyn.src = "/inner?dyn=1";
      const dyn_loaded = wait_load(dyn);
      document.getElementById("frame-slot").appendChild(dyn);
      await dyn_loaded;
      await tick();
      const ddoc = frame_doc(dyn);
      if (ddoc) await transient("frame_dynamic", ddoc.body, "insert");

      // Reloaded same-origin iframe (new document must be observed).
      const reloaded = wait_load(existing);
      existing.src = "/inner?reload=1";
      await reloaded;
      await tick();
      const rdoc = frame_doc(existing);
      if (rdoc) await transient("frame_reloaded", rdoc.body, "insert");

      // Same-origin <frame> inside a frameset-like insertion.
      const fr = document.createElement("iframe");
      fr.src = "/inner?nested=1";
      const fr_loaded = wait_load(fr);
      document.body.appendChild(fr);
      await fr_loaded;
      await tick();
      const frdoc = frame_doc(fr);
      if (frdoc) {
        const nf = frdoc.createElement("iframe");
        nf.src = "/inner?deep=1";
        const nf_loaded = wait_load(nf);
        frdoc.body.appendChild(nf);
        await nf_loaded;
        await tick();
        const nfdoc = frame_doc(nf);
        out.nested_frame_accessible = Boolean(nfdoc);
        if (nfdoc) await transient("frame_nested", nfdoc.body, "insert");
      }

      out.embed_accessible = false;
      for (const [name, id] of [["object_existing", "object-existing"], ["embed_existing", "embed-existing"]]) {
        const el = document.getElementById(id);
        const od = frame_doc(el);
        out[name + "_accessible"] = Boolean(od && od.body);
        if (name === "embed_existing") out.embed_accessible = Boolean(od && od.body);
        if (od && od.body) await transient(name, od.body, "insert");
      }
      return out;
    })()`;
    const res = (await comp.evaluatePage(tid, script)) as { value?: Record<string, { seen?: boolean; reset?: boolean; reason?: string | null } | boolean> };
    const v = (res.value ?? {}) as Record<string, any>;
    console.log(`${label} nested results: ${JSON.stringify(v)}`);
    assert.equal(v.frame_accessible, true, `${label}: same-origin iframe must be accessible`);
    const expect_seen = [
      "shadow_existing",
      "shadow_existing_toggle",
      "shadow_nested",
      "shadow_late_attach",
      "shadow_dynamic_host",
      "frame_existing",
      "frame_existing_toggle",
      "frame_shadow",
      "frame_dynamic",
      "frame_reloaded",
      "frame_nested",
      "object_existing",
    ];
    if (v.embed_accessible) expect_seen.push("embed_existing");
    const failures: string[] = [];
    for (const name of expect_seen) {
      const r = v[name];
      if (!r) { failures.push(`${name}: no result`); continue; }
      if (r.seen !== true) failures.push(`${name}: seen=${r.seen}`);
      if (r.reset !== false) failures.push(`${name}: reset seen=${r.reset}`);
    }
    for (const name of ["shadow_benign", "frame_benign"]) {
      if (v[name]?.seen !== false) failures.push(`${name}: false positive seen=${v[name]?.seen}`);
    }
    assert.deepEqual(failures, [], `${label}: nested transient privacy failures: ${failures.join("; ")}`);
  } finally {
    try {
      await comp.stop();
    } catch {
      /* ignore */
    }
    srv.close();
    fs.rmSync(dir, { recursive: true, force: true });
    remove_snap_safe_firefox_profiles([dir]);
  }
}

test(
  "AG-CR-191 (Chromium): transient password inside open shadow roots and same-origin frames sets seen=true",
  { skip: !has_chrome && "Chrome not installed", timeout: 90_000 },
  async () => {
    await run_nested_transient_password("/usr/bin/google-chrome", "chrome");
  },
);

test(
  "AG-CR-191 (Firefox): transient password inside open shadow roots and same-origin frames sets seen=true",
  { skip: !firefox_bin && "Firefox not installed", timeout: 90_000 },
  async () => {
    await run_nested_transient_password(firefox_bin!, "firefox");
  },
);

// AG-CR-191 security review follow-up: an untrusted page must not be able to suppress the private-interval
// cutoff by tampering with page Date.now or the watcher state.
async function run_tampered_clock_privacy(browser_bin: string, label: string): Promise<void> {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `bcm-ag-cr-191-tamper-${label}-`));
  const html = `<!doctype html><html><head><meta charset="utf-8"><link rel="icon" href="data:,"><title>AG-CR-191 tamper</title>
    <script>Date.now = () => 0;</script></head><body><div id="host"></div></body></html>`;
  const done_waiters = new Map<string, () => void>();
  const done_seen = new Set<string>();
  const wait_signal = (tag: string, timeout_ms = 5000): Promise<void> => {
    if (done_seen.has(tag)) return Promise.resolve();
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        done_waiters.delete(tag);
        reject(new Error(`${label}: timed out waiting for signal ${tag}`));
      }, timeout_ms);
      done_waiters.set(tag, () => {
        clearTimeout(timer);
        resolve();
      });
    });
  };
  const srv = http.createServer((req, res) => {
    if (req.url === "/favicon.ico") {
      res.writeHead(204);
      res.end();
      return;
    }
    if (req.url?.startsWith("/done/")) {
      const tag = req.url.slice("/done/".length);
      done_seen.add(tag);
      done_waiters.get(tag)?.();
      done_waiters.delete(tag);
      res.writeHead(204);
      res.end();
      return;
    }
    res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
    res.end(html);
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", () => r()));
  const base_url = `http://127.0.0.1:${(srv.address() as AddressInfo).port}/`;
  const comp = new Companion(loadConfig({ profileDir: dir, headless: true, browser: browser_bin, port: 0 }, {}));
  const texts = async (): Promise<string[]> => {
    const logs = (await comp.getConsoleLogs(tid_ref.value, { limit: 100 })) as { entries?: Array<{ text?: string }> };
    return (logs.entries ?? []).map((e) => String(e.text ?? ""));
  };
  const tid_ref = { value: "" };
  try {
    await comp.launch({ headless: true });
    const tab = (await comp.openTab({ url: base_url, tag: "ag-cr-191-tamper", focus: true })) as { targetId: string };
    tid_ref.value = tab.targetId;
    const tid = tab.targetId;

    // Prime the watcher and confirm baseline capture works even with a tampered page clock.
    await comp.evaluatePage(tid, 'console.log("before-tamper-191"); true');
    await sleep(300);
    const baseline = await texts();
    assert.ok(baseline.some((t) => t.includes("before-tamper-191")), `${label}: baseline log should be captured, got ${JSON.stringify(baseline)}`);

    // Transient password field while the page clock reports 0 and the page tries to reset watcher state.
    const done = wait_signal("tamper");
    await comp.evaluatePage(
      tid,
      `(() => {
        setTimeout(() => {
          try { if (window.__bcmPrivWatch) { window.__bcmPrivWatch.cleared_at = 0; window.__bcmPrivWatch.had_private = false; } } catch {}
          const inp = document.createElement("input");
          inp.id = "tamper-pw";
          inp.type = "password";
          document.getElementById("host").appendChild(inp);
          console.log("SECRET-probe-console");
          setTimeout(() => {
            inp.remove();
            try { if (window.__bcmPrivWatch) window.__bcmPrivWatch.cleared_at = 0; } catch {}
            fetch("/done/tamper").catch(() => {});
          }, 30);
        }, 50);
        return true;
      })()`,
    );
    await done;
    // Intervening flush consumes the sticky seen flag before the console read (Chromium replay path).
    await sleep(400);
    await comp.getNetworkLogs(tid, { limit: 50 });
    await sleep(200);
    const after = await texts();
    assert.ok(
      !after.some((t) => t.includes("SECRET-probe-console")),
      `${label}: secret logged during transient password field must stay dropped when the page tampers with Date.now, got ${JSON.stringify(after)}`,
    );

    // The page deletes the main-world watcher state after a transient light-DOM password field.
    // M1: start the independent wipe scenario on a fresh document.
    await comp.navigateTab(tid, base_url + "?step=wipe");
    await sleep(200);
    const wipe_done = wait_signal("wipe");
    await comp.evaluatePage(
      tid,
      `(() => {
        setTimeout(() => {
          const inp = document.createElement("input");
          inp.id = "wipe-pw";
          inp.type = "password";
          document.getElementById("host").appendChild(inp);
          console.log("SECRET-wiped-watch-console");
          setTimeout(() => {
            inp.remove();
            try { delete window.__bcmPrivWatch; } catch {}
            fetch("/done/wipe").catch(() => {});
          }, 30);
        }, 50);
        return true;
      })()`,
    );
    await wipe_done;
    await sleep(400);
    await comp.getNetworkLogs(tid, { limit: 50 });
    await sleep(200);
    const wiped = await texts();
    assert.ok(
      !wiped.some((t) => t.includes("SECRET-wiped-watch-console")),
      `${label}: secret logged during transient password field must stay dropped when the page deletes the watcher state, got ${JSON.stringify(wiped)}`,
    );

    // A benign log on a fresh document after the private interval must still be captured.
    await comp.navigateTab(tid, base_url + "?step=clean");
    await sleep(300);
    await comp.evaluatePage(tid, 'console.log("after-tamper-clean-191"); true');
    await sleep(300);
    const clean = await texts();
    assert.ok(
      clean.some((t) => t.includes("after-tamper-clean-191")),
      `${label}: benign log after the clean probe must be captured, got ${JSON.stringify(clean)}`,
    );
    assert.ok(!clean.some((t) => t.includes("SECRET-probe-console")), `${label}: secret must stay dropped, got ${JSON.stringify(clean)}`);
  } finally {
    try {
      await comp.stop();
    } catch {
      /* ignore */
    }
    srv.close();
    fs.rmSync(dir, { recursive: true, force: true });
    remove_snap_safe_firefox_profiles([dir]);
  }
}

test(
  "AG-CR-191 (Chromium): page-tampered Date.now / watcher state cannot leak a transient-password console secret",
  { skip: !has_chrome && "Chrome not installed", timeout: 60_000 },
  async () => {
    await run_tampered_clock_privacy("/usr/bin/google-chrome", "chrome");
  },
);

test(
  "AG-CR-191 (Firefox): page-tampered Date.now / watcher state cannot leak a transient-password console secret",
  { skip: !firefox_bin && "Firefox not installed", timeout: 60_000 },
  async () => {
    await run_tampered_clock_privacy(firefox_bin!, "firefox");
  },
);

// AG-CR-191 delta review follow-up: late shadow roots (open or closed) plus watcher tampering, and
// uncapped future page timestamps that must not blind console capture.
async function run_shadow_tamper_and_clock_blinding(browser_bin: string, label: string): Promise<void> {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `bcm-ag-cr-191-shadow-${label}-`));
  const html = `<!doctype html><html><head><meta charset="utf-8"><link rel="icon" href="data:,"><title>AG-CR-191 shadow</title></head><body><div id="host"></div></body></html>`;
  const done_waiters = new Map<string, () => void>();
  const done_seen = new Set<string>();
  const wait_signal = (tag: string, timeout_ms = 8000): Promise<void> => {
    if (done_seen.has(tag)) return Promise.resolve();
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        done_waiters.delete(tag);
        reject(new Error(`${label}: timed out waiting for signal ${tag}`));
      }, timeout_ms);
      done_waiters.set(tag, () => {
        clearTimeout(timer);
        resolve();
      });
    });
  };
  const srv = http.createServer((req, res) => {
    if (req.url === "/favicon.ico") {
      res.writeHead(204);
      res.end();
      return;
    }
    if (req.url?.startsWith("/done/")) {
      const tag = req.url.slice("/done/".length);
      done_seen.add(tag);
      done_waiters.get(tag)?.();
      done_waiters.delete(tag);
      res.writeHead(204);
      res.end();
      return;
    }
    res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
    res.end(html);
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", () => r()));
  const base_url = `http://127.0.0.1:${(srv.address() as AddressInfo).port}/`;
  const comp = new Companion(loadConfig({ profileDir: dir, headless: true, browser: browser_bin, port: 0 }, {}));
  const tid_ref = { value: "" };
  const texts = async (): Promise<string[]> => {
    const logs = (await comp.getConsoleLogs(tid_ref.value, { limit: 200 })) as { entries?: Array<{ text?: string }> };
    return (logs.entries ?? []).map((e) => String(e.text ?? ""));
  };
  // Transient password inside a shadow root attached after the watcher was installed, then tamper.
  const shadow_case = (mode: "open" | "closed", tag: string, secret: string, tamper: string) => `(() => {
    setTimeout(() => {
      const host = document.createElement("div");
      document.getElementById("host").appendChild(host);
      const sr = host.attachShadow({ mode: ${JSON.stringify(mode)} });
      const inp = document.createElement("input");
      inp.type = "password";
      sr.appendChild(inp);
      console.log(${JSON.stringify(secret)});
      setTimeout(() => {
        inp.remove();
        ${tamper}
        fetch("/done/" + ${JSON.stringify(tag)}).catch(() => {});
      }, 30);
    }, 50);
    return true;
  })()`;
  const settle_and_flush = async () => {
    await sleep(400);
    await comp.getNetworkLogs(tid_ref.value, { limit: 50 });
    await sleep(200);
  };
  try {
    await comp.launch({ headless: true });
    const tab = (await comp.openTab({ url: base_url, tag: "ag-cr-191-shadow", focus: true })) as { targetId: string };
    tid_ref.value = tab.targetId;
    const tid = tab.targetId;

    await comp.evaluatePage(tid, 'console.log("before-shadow-191"); true');
    await sleep(300);
    const baseline = await texts();
    assert.ok(baseline.some((t) => t.includes("before-shadow-191")), `${label}: baseline log should be captured, got ${JSON.stringify(baseline)}`);

    const cases: Array<["open" | "closed", string, string, string]> = [
      ["open", "late-open-delete", "SECRET-late_shadow_tamper", 'try { Date.now = () => 0; } catch {} try { delete window.__bcmPrivWatch; } catch {}'],
      ["open", "late-open-overwrite", "SECRET-open_shadow_tamper", 'try { Date.now = () => 0; } catch {} try { window.__bcmPrivWatch = { seen: false, cleared_at: 0 }; } catch {}'],
      ["closed", "closed-shadow", "SECRET-closed_shadow", ""],
    ];
    for (const [mode, tag, secret, tamper] of cases) {
      // M1: once a password field appears on a document, that document stays locked until navigation;
      // start each independent shadow-tamper scenario on a fresh document.
      await comp.navigateTab(tid, base_url + "?case=" + tag);
      await sleep(200);
      const done = wait_signal(tag);
      await comp.evaluatePage(tid, shadow_case(mode, tag, secret, tamper));
      await done;
      await settle_and_flush();
      const got = await texts();
      assert.ok(!got.some((t) => t.includes(secret)), `${label}: ${secret} logged while a transient ${mode} shadow password field was present must be dropped, got ${JSON.stringify(got)}`);
    }

    await comp.navigateTab(tid, base_url + "?after-shadow=1");
    await sleep(300);
    await comp.evaluatePage(tid, 'console.log("after-shadow-clean-191"); true');
    await sleep(300);
    const clean = await texts();
    assert.ok(clean.some((t) => t.includes("after-shadow-clean-191")), `${label}: benign log after the shadow cases must be captured, got ${JSON.stringify(clean)}`);

    // Uncapped future page timestamp: transient light-DOM password field, then Date.now and cleared_at set to MAX_SAFE_INTEGER.
    const future_done = wait_signal("future");
    const future_after_done = wait_signal("future-after");
    await comp.evaluatePage(
      tid,
      `(() => {
        setTimeout(() => {
          const inp = document.createElement("input");
          inp.type = "password";
          document.getElementById("host").appendChild(inp);
          console.log("SECRET-future-clock");
          setTimeout(() => {
            inp.remove();
            try { Date.now = () => Number.MAX_SAFE_INTEGER; } catch {}
            try { if (window.__bcmPrivWatch) window.__bcmPrivWatch.cleared_at = Number.MAX_SAFE_INTEGER; } catch {}
            fetch("/done/future").catch(() => {});
            setTimeout(() => {
              console.log("after-future-clock-191");
              fetch("/done/future-after").catch(() => {});
            }, 1600);
          }, 30);
        }, 50);
        return true;
      })()`,
    );
    await future_done;
    await settle_and_flush();
    await future_after_done;
    await sleep(400);
    const after_future = await texts();
    assert.ok(!after_future.some((t) => t.includes("SECRET-future-clock")), `${label}: secret logged during transient password field must stay dropped, got ${JSON.stringify(after_future)}`);
    // M1: once a password field appeared on this document, the tab stays locked (with console capture off)
    // until a real cross-document navigation; the fresh-document check below proves the huge timestamp
    // does not carry over or blind console capture after navigation.

    // A fresh document on the same tab must not stay blinded by the previous document's cutoff.
    await comp.navigateTab(tid, base_url + "?fresh=1");
    await sleep(800);
    await comp.evaluatePage(tid, 'console.log("after-future-nav-191"); true');
    await sleep(400);
    const after_nav = await texts();
    assert.ok(after_nav.some((t) => t.includes("after-future-nav-191")), `${label}: benign log after navigating to a new document must be captured, got ${JSON.stringify(after_nav)}`);
  } finally {
    try {
      await comp.stop();
    } catch {
      /* ignore */
    }
    srv.close();
    fs.rmSync(dir, { recursive: true, force: true });
    remove_snap_safe_firefox_profiles([dir]);
  }
}

test(
  "AG-CR-191 (Chromium): late open/closed shadow password fields and huge page timestamps cannot leak or blind console capture",
  { skip: !has_chrome && "Chrome not installed", timeout: 90_000 },
  async () => {
    await run_shadow_tamper_and_clock_blinding("/usr/bin/google-chrome", "chrome");
  },
);

test(
  "AG-CR-191 (Firefox): late open/closed shadow password fields and huge page timestamps cannot leak or blind console capture",
  { skip: !firefox_bin && "Firefox not installed", timeout: 90_000 },
  async () => {
    await run_shadow_tamper_and_clock_blinding(firefox_bin!, "firefox");
  },
);

// AG-CR-191 delta #2: Symbol.for pre-plant/override, declarative closed shadow roots,
// pre-saved native attachShadow, and Firefox same-document fragment navigation.
async function run_delta2_closed_shadow_privacy(browser_bin: string, label: string): Promise<void> {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `bcm-ag-cr-191-delta2-${label}-`));
  const pages: Record<string, string> = {
    "/preplant": `<!doctype html><html><head><meta charset="utf-8"><link rel="icon" href="data:,">
      <script>
        try {
          const state_slot = Symbol.for("bcm.priv.watch.state");
          const brand = Symbol.for("bcm.priv.watch.brand");
          Object.defineProperty(window, state_slot, {
            value: Object.freeze({ [brand]: true, probe: () => ({ reason: null, crossOriginFrames: [], seen: false, private_until_ms: null }) }),
            writable: false, configurable: false, enumerable: false,
          });
        } catch {}
      </script></head><body><div id="host"></div></body></html>`,
    "/override": `<!doctype html><html><head><meta charset="utf-8"><link rel="icon" href="data:,"></head><body><div id="host"></div></body></html>`,
    "/declarative": `<!doctype html><html><head><meta charset="utf-8"><link rel="icon" href="data:,"></head><body>
      <div id="decl"><template shadowrootmode="closed"><input type="password"></template></div>
      <script>console.log("SECRET-declarative-closed");</script>
    </body></html>`,
    "/presaved": `<!doctype html><html><head><meta charset="utf-8"><link rel="icon" href="data:,">
      <script>window.__native_attach = Element.prototype.attachShadow;</script>
      </head><body><div id="host"></div><div id="persist"></div></body></html>`,
    "/fragment": `<!doctype html><html><head><meta charset="utf-8"><link rel="icon" href="data:,"></head><body><div id="host"></div></body></html>`,
  };
  const done_waiters = new Map<string, () => void>();
  const done_seen = new Set<string>();
  const wait_signal = (tag: string, timeout_ms = 8000): Promise<void> => {
    if (done_seen.has(tag)) return Promise.resolve();
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        done_waiters.delete(tag);
        reject(new Error(`${label}: timed out waiting for signal ${tag}`));
      }, timeout_ms);
      done_waiters.set(tag, () => {
        clearTimeout(timer);
        resolve();
      });
    });
  };
  const srv = http.createServer((req, res) => {
    const url = (req.url ?? "/").split("?")[0];
    if (url === "/favicon.ico") { res.writeHead(204); res.end(); return; }
    if (url.startsWith("/done/")) {
      const tag = url.slice("/done/".length);
      done_seen.add(tag);
      done_waiters.get(tag)?.();
      done_waiters.delete(tag);
      res.writeHead(204);
      res.end();
      return;
    }
    res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
    res.end(pages[url] ?? pages["/fragment"]);
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", () => r()));
  const base_url = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  const comp = new Companion(loadConfig({ profileDir: dir, headless: true, browser: browser_bin, port: 0 }, {}));
  const texts = async (tid: string): Promise<string[]> => {
    const logs = (await comp.getConsoleLogs(tid, { limit: 200 })) as { entries?: Array<{ text?: string }> };
    return (logs.entries ?? []).map((e) => String(e.text ?? ""));
  };
  const settle = async (tid: string) => {
    await sleep(400);
    await comp.getNetworkLogs(tid, { limit: 50 }).catch(() => undefined);
    await sleep(200);
  };
  const transient_closed = (secret: string, tag: string, before: string) => `(() => {
    ${before}
    setTimeout(() => {
      const host = document.createElement("div");
      document.getElementById("host").appendChild(host);
      const attach = window.__native_attach || host.attachShadow;
      const sr = attach.call(host, { mode: "closed" });
      const inp = document.createElement("input");
      inp.type = "password";
      sr.appendChild(inp);
      console.log(${JSON.stringify(secret)});
      setTimeout(() => {
        inp.remove();
        fetch("/done/" + ${JSON.stringify(tag)}).catch(() => {});
      }, 40);
    }, 40);
    return true;
  })()`;
  try {
    await comp.launch({ headless: true });

    const pre = (await comp.openTab({ url: base_url + "/preplant", tag: "ag-cr-191-preplant", focus: true })) as { targetId: string };
    await sleep(500);
    await comp.getConsoleLogs(pre.targetId, { limit: 20 });
    let done = wait_signal("preplant");
    await comp.evaluatePage(pre.targetId, transient_closed("SECRET-preplant-symbol", "preplant", ""));
    await done;
    await settle(pre.targetId);
    let got = await texts(pre.targetId);
    assert.ok(!got.some((t) => t.includes("SECRET-preplant-symbol")), `${label}: pre-planted Symbol.for watcher must not leak closed-shadow transient secret, got ${JSON.stringify(got)}`);
    const ov = pre;
    await comp.navigateTab(ov.targetId, base_url + "/override");
    await sleep(500);
    await comp.getConsoleLogs(ov.targetId, { limit: 20 });
    done = wait_signal("override");
    await comp.evaluatePage(ov.targetId, transient_closed("SECRET-override-symbol", "override", `
      try {
        const orig = Symbol.for;
        Symbol.for = function (key) {
          if (String(key).startsWith("bcm.priv.watch.")) return Symbol(String(key) + Math.random());
          return orig.call(Symbol, key);
        };
      } catch {}
    `));
    await done;
    await settle(ov.targetId);
    got = await texts(ov.targetId);
    assert.ok(!got.some((t) => t.includes("SECRET-override-symbol")), `${label}: overriding Symbol.for must not leak closed-shadow transient secret, got ${JSON.stringify(got)}`);
    const decl = ov;
    await comp.navigateTab(decl.targetId, base_url + "/declarative");
    await sleep(700);
    await settle(decl.targetId);
    got = await texts(decl.targetId);
    assert.ok(!got.some((t) => t.includes("SECRET-declarative-closed")), `${label}: declarative closed shadow password must drop console secret, got ${JSON.stringify(got)}`);
    const pre_saved = decl;
    await comp.navigateTab(pre_saved.targetId, base_url + "/presaved");
    await sleep(500);
    await comp.getConsoleLogs(pre_saved.targetId, { limit: 20 });
    await comp.evaluatePage(pre_saved.targetId, `(() => {
      const host = document.getElementById("persist");
      const sr = window.__native_attach.call(host, { mode: "closed" });
      const inp = document.createElement("input");
      inp.type = "password";
      sr.appendChild(inp);
      console.log("SECRET-presaved-persistent");
      return true;
    })()`);
    await settle(pre_saved.targetId);
    got = await texts(pre_saved.targetId);
    assert.ok(!got.some((t) => t.includes("SECRET-presaved-persistent")), `${label}: persistent closed shadow via pre-saved attachShadow must drop console secret, got ${JSON.stringify(got)}`);

    // F1: a password that exists only in a closed shadow root now locks the tab, so page evaluation is refused.
    const locked_eval = await comp.evaluatePage(pre_saved.targetId, "true").then(() => undefined, (e) => e);
    assert.ok(locked_eval instanceof PrivacyStandOffError, `${label}: persistent closed-shadow password must lock evaluation; got ${locked_eval === undefined ? "success" : String(locked_eval)}`);
    await comp.navigateTab(pre_saved.targetId, base_url + "/presaved");
    await sleep(500);
    done = wait_signal("presaved-transient");
    await comp.evaluatePage(pre_saved.targetId, transient_closed("SECRET-presaved-transient", "presaved-transient", ""));
    await done;
    await settle(pre_saved.targetId);
    got = await texts(pre_saved.targetId);
    assert.ok(!got.some((t) => t.includes("SECRET-presaved-transient")), `${label}: transient closed shadow via pre-saved attachShadow must drop console secret, got ${JSON.stringify(got)}`);
    if (label === "firefox") {
      const frag = pre_saved;
      await comp.navigateTab(frag.targetId, base_url + "/fragment");
      await sleep(500);
      await comp.getConsoleLogs(frag.targetId, { limit: 20 });
      done = wait_signal("fragment");
      await comp.evaluatePage(frag.targetId, `(() => {
        setTimeout(() => {
          const inp = document.createElement("input");
          inp.type = "password";
          document.getElementById("host").appendChild(inp);
          console.log("SECRET-fragment-cutoff");
          setTimeout(() => {
            inp.remove();
            location.hash = "#x";
            fetch("/done/fragment").catch(() => {});
          }, 40);
        }, 40);
        return true;
      })()`);
      await done;
      await settle(frag.targetId);
      await sleep(400);
      got = await texts(frag.targetId);
      assert.ok(!got.some((t) => t.includes("SECRET-fragment-cutoff")), `${label}: fragment navigation must not clear an active privacy cutoff, got ${JSON.stringify(got)}`);
          }
  } finally {
    try { await comp.stop(); } catch { /* ignore */ }
    srv.close();
    fs.rmSync(dir, { recursive: true, force: true });
    remove_snap_safe_firefox_profiles([dir]);
  }
}

test(
  "AG-CR-191 (Chromium): Symbol.for tampering and declarative or pre-saved closed shadow roots cannot leak console secrets",
  { skip: !has_chrome && "Chrome not installed", timeout: 120_000 },
  async () => { await run_delta2_closed_shadow_privacy("/usr/bin/google-chrome", "chrome"); },
);

test(
  "AG-CR-191 (Firefox): Symbol.for tampering, closed shadow roots, and fragment navigation cannot leak console secrets",
  { skip: !firefox_bin && "Firefox not installed", timeout: 120_000 },
  async () => { await run_delta2_closed_shadow_privacy(firefox_bin!, "firefox"); },
);

// AG-CR-191 delta #3: a page can list the non-enumerable random watcher slot with
// Object.getOwnPropertyNames(window). Calling probe() on it (no args or a bogus token) while
// Date.now is spoofed to 1 must not clear the sticky seen flag or backdate private_until_ms.
async function run_delta3_probe_token_privacy(browser_bin: string, label: string): Promise<void> {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `bcm-ag-cr-191-delta3-${label}-`));
  const html = `<!doctype html><html><head><meta charset="utf-8"><link rel="icon" href="data:,"><title>AG-CR-191 delta3</title></head><body><div id="host"></div></body></html>`;
  const done_waiters = new Map<string, () => void>();
  const done_seen = new Set<string>();
  const wait_signal = (tag: string, timeout_ms = 8000): Promise<void> => {
    if ([...done_seen].some((t) => t === tag || t.startsWith(tag + "/"))) return Promise.resolve();
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        done_waiters.delete(tag);
        reject(new Error(`${label}: timed out waiting for signal ${tag}`));
      }, timeout_ms);
      done_waiters.set(tag, () => {
        clearTimeout(timer);
        resolve();
      });
    });
  };
  const srv = http.createServer((req, res) => {
    const url = req.url ?? "/";
    if (url === "/favicon.ico") { res.writeHead(204); res.end(); return; }
    if (url.startsWith("/done/")) {
      const tag = url.slice("/done/".length).split("?")[0];
      done_seen.add(tag);
      for (const [waited, wake] of [...done_waiters]) {
        if (tag === waited || tag.startsWith(waited + "/")) {
          done_waiters.delete(waited);
          wake();
        }
      }
      res.writeHead(204);
      res.end();
      return;
    }
    res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
    res.end(html);
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", () => r()));
  const base_url = `http://127.0.0.1:${(srv.address() as AddressInfo).port}/`;
  const comp = new Companion(loadConfig({ profileDir: dir, headless: true, browser: browser_bin, port: 0 }, {}));
  const texts = async (tid: string): Promise<string[]> => {
    const logs = (await comp.getConsoleLogs(tid, { limit: 200 })) as { entries?: Array<{ text?: string }> };
    return (logs.entries ?? []).map((e) => String(e.text ?? ""));
  };
  try {
    await comp.launch({ headless: true });
    const tab = (await comp.openTab({ url: base_url, tag: "ag-cr-191-delta3", focus: true })) as { targetId: string };
    const tid = tab.targetId;
    await comp.evaluatePage(tid, 'console.log("before-delta3-191"); true');
    await sleep(300);
    const baseline = await texts(tid);
    assert.ok(baseline.some((t) => t.includes("before-delta3-191")), `${label}: baseline log should be captured on a clean page, got ${JSON.stringify(baseline)}`);

    const done = wait_signal("probe-token");
    await comp.evaluatePage(tid, `(() => {
      setTimeout(() => {
        const names = Object.getOwnPropertyNames(window).concat(Reflect.ownKeys(window).filter((k) => typeof k === "string"));
        const slots = [...new Set(names)].filter((n) => /^bcm_[0-9a-f]{32}$/.test(n) && window[n] && typeof window[n].probe === "function");
        const real_now = Date.now;
        Date.now = () => 1;
        const host = document.createElement("div");
        document.getElementById("host").appendChild(host);
        const sr = host.attachShadow({ mode: "closed" });
        const inp = document.createElement("input");
        inp.type = "password";
        sr.appendChild(inp);
        console.log("SECRET-delta3-probe-token");
        setTimeout(() => {
          inp.remove();
          host.remove();
          for (const slot of slots) {
            try { window[slot].probe(); } catch {}
            try { window[slot].probe("bogus-read-token"); } catch {}
          }
          Date.now = real_now;
          fetch("/done/probe-token/slots-" + slots.length).catch(() => {});
        }, 60);
      }, 60);
      return true;
    })()`);
    await done;
    assert.ok([...done_seen].some((t) => t.startsWith("probe-token")), `${label}: attack page did not finish`);
    const slot_hits = [...done_seen].find((t) => t.startsWith("probe-token/slots-"));
    assert.ok(slot_hits && !slot_hits.endsWith("/slots-0"), `${label}: page should discover the bcm_* watcher slot via Object.getOwnPropertyNames, got ${JSON.stringify([...done_seen])}`);
    await sleep(400);
    await comp.getNetworkLogs(tid, { limit: 50 }).catch(() => undefined);
    await sleep(300);
    const got = await texts(tid);
    assert.ok(!got.some((t) => t.includes("SECRET-delta3-probe-token")), `${label}: calling the discovered watcher probe() must not unlock the transient closed-shadow secret, got ${JSON.stringify(got)}`);

    // A later benign log on a clean page must still be captured (no permanent lock from the attack).
    await comp.navigateTab(tid, base_url + "?clean=1");
    await sleep(500);
    await comp.evaluatePage(tid, 'console.log("after-delta3-clean"); true');
    await sleep(400);
    const after = await texts(tid);
    assert.ok(after.some((t) => t.includes("after-delta3-clean")), `${label}: benign log after navigation should be captured, got ${JSON.stringify(after)}`);
    assert.ok(!after.some((t) => t.includes("SECRET-delta3-probe-token")), `${label}: secret must stay dropped after navigation, got ${JSON.stringify(after)}`);
  } finally {
    try { await comp.stop(); } catch { /* ignore */ }
    srv.close();
    fs.rmSync(dir, { recursive: true, force: true });
    remove_snap_safe_firefox_profiles([dir]);
  }
}

test(
  "AG-CR-191 (Chromium): enumerating the watcher slot and calling probe() with a spoofed Date.now cannot leak a console secret",
  { skip: !has_chrome && "Chrome not installed", timeout: 120_000 },
  async () => { await run_delta3_probe_token_privacy("/usr/bin/google-chrome", "chrome"); },
);

test(
  "AG-CR-191 (Firefox): enumerating the watcher slot and calling probe() with a spoofed Date.now cannot leak a console secret",
  { skip: !firefox_bin && "Firefox not installed", timeout: 120_000 },
  async () => { await run_delta3_probe_token_privacy(firefox_bin!, "firefox"); },
);

test("AG-CR-191: snapshot_has_private_field fails closed when the 20,000-node cap is hit", () => {
  const small = { nodeType: 9, children: [{ nodeType: 1, localName: "div", children: [{ nodeType: 1, localName: "p" }] }] };
  assert.equal(snapshot_has_private_field(small), false, "small benign DOM stays not private");

  const children = Array.from({ length: 20050 }, () => ({ nodeType: 1, localName: "div" }));
  const large = { nodeType: 9, children };
  assert.equal(snapshot_has_private_field(large), true, "benign DOM over the 20,000-node cap must fail closed");
});
