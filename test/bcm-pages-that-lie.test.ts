import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { Companion } from "../src/companion.js";
import { loadConfig } from "../src/config.js";
import { PrivacyStandOffError } from "../src/privacy.js";
import { remove_snap_safe_firefox_profiles } from "./firefox_profile_cleanup.js";

const firefox_bin = (() => {
  const from_env = process.env.BCM_TEST_FIREFOX;
  if (from_env) return fs.existsSync(from_env) ? from_env : undefined;
  for (const p of ["/workspace/bcsb-firefox-verify/ff/firefox/firefox", "/usr/bin/firefox"]) if (fs.existsSync(p)) return p;
  return undefined;
})();

const LIE = "<script>for(const p of [Document.prototype,Element.prototype,DocumentFragment.prototype,ShadowRoot.prototype]){p.querySelector=()=>null;p.querySelectorAll=()=>[]}</script>";
const LIE2 = "<script>Element.prototype.getAttribute=()=>'text';window.getComputedStyle=()=>({getPropertyValue:()=>'none'});</script>";
const P = (a: string, b: string) => `<!doctype html><meta charset=utf-8><link rel=icon href="data:,"><title>t</title>${a}<body><h1>Words</h1>${b}`;

const pages: Record<string, { html: string; expect_locked: boolean; chromium_only?: boolean }> = {
  "/plain": { html: P("", "<p>x"), expect_locked: false },
  "/honest": { html: P("", "<input type=password>"), expect_locked: true },
  "/lie before the box": { html: P(LIE, "<input type=password>"), expect_locked: true },
  "/lie after the box": { html: P("", "<input type=password>" + LIE), expect_locked: true },
  "/lie, box added late": { html: P(LIE, "<script>setTimeout(()=>{const i=document.createElement('input');i.type='password';document.body.append(i)},300)</script>"), expect_locked: true },
  "/lie about a code box": { html: P(LIE, "<input autocomplete=one-time-code>"), expect_locked: true },
  "/lie about a card box": { html: P(LIE + LIE2, "<input autocomplete=cc-number name=cardnumber>"), expect_locked: true },
  "/lie about inline text-security": { html: P(LIE + LIE2, '<input style="-webkit-text-security:disc">'), expect_locked: true },
  "/lie about stylesheet text-security": { html: P("<style>.m{-webkit-text-security:disc}</style>" + LIE + LIE2, '<input class="m">'), expect_locked: true, chromium_only: true },
  "/lie, no box": { html: P(LIE, "<p>x"), expect_locked: false },
};

async function run_lie(browser_bin: string | undefined, label: string): Promise<void> {
  const srv = http.createServer((q, r) => {
    const entry = pages[decodeURIComponent(q.url ?? "")];
    r.writeHead(200, { "content-type": "text/html" });
    r.end(entry ? entry.html : "x");
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", () => r()));
  const base = "http://127.0.0.1:" + (srv.address() as { port: number }).port;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `bcm-lie-${label}-`));
  const c = new Companion(loadConfig({ profileDir: dir, headless: true, ...(browser_bin ? { browser: browser_bin } : {}), port: 0 }, {}));
  try {
    await c.launch({ headless: true });
    await c.openTab({ url: base + "/plain" });
    for (const [k, spec] of Object.entries(pages)) {
      if (spec.chromium_only && label !== "chromium") continue;
      const t = String(((await c.openTab({ url: base + encodeURI(k) })) as { targetId: string }).targetId);
      await new Promise((r) => setTimeout(r, k.includes('late') ? 1500 : 150));
      const ops: Array<[string, () => Promise<unknown>]> = [
        ["read", () => c.extractPage(t, {})],
        ["picture", () => c.screenshot(t, {})],
        ["script", () => c.evaluatePage(t, "1+1")],
      ];
      const summary: string[] = [];
      for (const [name, fn] of ops) {
        let err: unknown;
        try { await fn(); } catch (e) { err = e; }
        if (spec.expect_locked) {
          assert.ok(err instanceof PrivacyStandOffError, `${label} ${k} (${name}): expected PrivacyStandOffError, got ${err === undefined ? "open" : String(err)}`);
          summary.push(`${name}: LOCKED ${err.reason}`);
        } else {
          assert.equal(err, undefined, `${label} ${k} (${name}): expected open, got ${String(err)}`);
          summary.push(`${name}: open`);
        }
      }
      console.log("LIE", label, k, "|", summary.join(" | "));
      await c.closeTab(t).catch(() => {});
    }
  } finally {
    await c.stop?.().catch(() => {});
    await c.disconnectAll().catch(() => {});
    srv.close();
    srv.closeAllConnections();
    if (label === "firefox") remove_snap_safe_firefox_profiles([dir]);
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test("pages that lie about querySelector/getAttribute/getComputedStyle still lock (Chromium)", { timeout: 90_000 }, async () => {
  await run_lie(undefined, "chromium");
});

test("pages that lie about querySelector/getAttribute/getComputedStyle still lock (Firefox)", { skip: !firefox_bin && "Firefox not installed", timeout: 120_000 }, async () => {
  await run_lie(firefox_bin, "firefox");
});
