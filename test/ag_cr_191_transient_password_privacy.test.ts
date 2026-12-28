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
import { PRIVACY_WATCH_SCRIPT } from "../src/privacy.js";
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

    // 5. Subsequent clean log after the transient field is gone MUST be captured normally.
    await comp.evaluatePage(tid, 'console.log("after-transient-clean-191"); true');
    await sleep(300);
    const clean_logs = (await comp.getConsoleLogs(tid, { limit: 100 })) as { entries?: Array<{ text?: string }> };
    const clean_texts = (clean_logs.entries ?? []).map((e) => String(e.text ?? ""));
    assert.ok(
      clean_texts.some((t) => t.includes("after-transient-clean-191")),
      `${label}: clean log after transient password window must be captured, got ${JSON.stringify(clean_texts)}`,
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