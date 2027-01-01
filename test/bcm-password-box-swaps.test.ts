import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import type { AddressInfo } from "node:net";
import os from "node:os";
import path from "node:path";
import { describe, test } from "node:test";
import { Companion } from "../src/companion.js";
import { loadConfig } from "../src/config.js";

const CHROME = process.env.BCM_TEST_CHROME ?? "/usr/bin/google-chrome";
const FIREFOX = process.env.BCM_TEST_FIREFOX ?? "";

const P = (b: string) => `<!doctype html><meta charset=utf-8><link rel=icon href="data:,"><title>t</title><body>${b}`;
const pages: Record<string, string> = {
  "/plain": P(`<input id=b>`),
  "/was-password": P(`<input id=b type=password><script>setTimeout(()=>{b.type='text'},300)</script>`),
  "/swapped": P(`<div id=w><input id=a type=password></div><script>setTimeout(()=>{const v=a.value;w.innerHTML='<input id=b>';b.value=v},300)</script>`),
  "/cloned": P(`<input id=a type=password><script>setTimeout(()=>{const c=a.cloneNode();c.type='text';c.id='b';a.replaceWith(c)},300)</script>`),
  "/dots-by-style": P(`<input id=b style="-webkit-text-security:disc">`),
  "/moved-from-a-frame": P(`<iframe id=f srcdoc="<input id=a type=password>"></iframe><script>f.onload=()=>setTimeout(()=>{const a=f.contentDocument.getElementById('a');a.type='text';a.id='b';document.body.append(a)},300)</script>`),
};

function run_swap_suite(label: string, browser_path: string, firefox: boolean) {
  const skip = browser_path && fs.existsSync(browser_path) ? false : `${label} not installed`;
  describe(`password box swaps (${label})`, () => {
    test("all five password-box swaps and -webkit-text-security stay hidden while /plain records normally", { skip, timeout: 90_000 }, async () => {
      const srv = http.createServer((q, r) => {
        r.writeHead(200, { "content-type": "text/html" });
        r.end(pages[q.url!] ?? "x");
      });
      await new Promise<void>((r) => srv.listen(0, "127.0.0.1", () => r()));
      const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-sw-"));
      const c = new Companion(loadConfig({
        profileDir: dir,
        headless: true,
        browser: browser_path,
        port: 0,
        ...(firefox ? { allowedBrowsers: ["firefox"] } : {}),
      }, {}));
      try {
        await c.launch({ headless: true, ...(firefox ? { browser: "firefox" } : {}) });
        await c.openTab({ url: base + "/plain", ...(firefox ? { browser: "firefox" } : {}) });
        for (const k of Object.keys(pages)) {
          const t = String(((await c.openTab({ url: base + k, ...(firefox ? { browser: "firefox" } : {}) })) as any).targetId);
          await new Promise((r) => setTimeout(r, 1300));
          let start_err = "";
          try {
            await c.record_script(t, { action: "start", keep_typed_text: true });
          } catch (e: any) {
            start_err = String(e?.message ?? e);
          }
          let say = "";
          try {
            say = JSON.stringify(await c.typeText(t, { selector: "#b", text: "Zebra915347" }));
          } catch (e: any) {
            say = "ERR " + String(e?.message ?? e);
          }
          let fill = "";
          try {
            fill = JSON.stringify(await c.fillForm(t, [{ selector: "#b", value: "Zebra915347" }]));
          } catch (e: any) {
            fill = "ERR " + String(e?.message ?? e);
          }
          let sv = "";
          try {
            const stopped = await c.record_script(t, { action: "stop", save_path: `sw-${k.slice(1)}.json` });
            sv = JSON.stringify(stopped) + (stopped?.saved_to ? fs.readFileSync(String(stopped.saved_to), "utf8") : "");
          } catch (e: any) {
            sv = "ERR " + String(e?.message ?? e);
          }
          if (k === "/plain") {
            assert.equal(start_err, "", `/plain should not lock: ${start_err}`);
            assert.equal(sv.includes("Zebra915347"), true, `/plain should record text: ${sv}`);
          } else {
            assert.equal(sv.includes("Zebra915347"), false, `${k} leaked into recording: ${sv}`);
            assert.equal(say.includes("Zebra915347"), false, `${k} leaked into typeText answer: ${say}`);
            assert.equal(fill.includes("Zebra915347"), false, `${k} leaked into fillForm answer: ${fill}`);
          }
          await c.closeTab(t).catch(() => undefined);
        }
        // Post-lock-release check: start on a real password page (lock engages), then navigate
        // to each swap page on the same tab so the lock releases and verify none leak.
        const locked_tab = String(((await c.openTab({ url: base + "/dots-by-style", ...(firefox ? { browser: "firefox" } : {}) })) as any).targetId);
        for (const k of ["/was-password", "/swapped", "/cloned", "/moved-from-a-frame"]) {
          await c.navigateTab(locked_tab, base + k);
          await new Promise((r) => setTimeout(r, 1300));
          try { await c.record_script(locked_tab, { action: "start", keep_typed_text: true }); } catch {}
          let say = "";
          try { say = JSON.stringify(await c.typeText(locked_tab, { selector: "#b", text: "PostLock915347" })); } catch (e: any) { say = "ERR " + String(e?.message ?? e); }
          let fill = "";
          try { fill = JSON.stringify(await c.fillForm(locked_tab, [{ selector: "#b", value: "PostLock915347" }])); } catch (e: any) { fill = "ERR " + String(e?.message ?? e); }
          let sv = "";
          try {
            const stopped = await c.record_script(locked_tab, { action: "stop", save_path: `postlock-${k.slice(1)}.json` });
            sv = JSON.stringify(stopped) + (stopped?.saved_to ? fs.readFileSync(String(stopped.saved_to), "utf8") : "");
          } catch (e: any) { sv = "ERR " + String(e?.message ?? e); }
          assert.equal(sv.includes("PostLock915347"), false, `post-lock ${k} leaked into recording: ${sv}`);
          assert.equal(say.includes("PostLock915347"), false, `post-lock ${k} leaked into typeText: ${say}`);
          assert.equal(fill.includes("PostLock915347"), false, `post-lock ${k} leaked into fillForm: ${fill}`);
        }
        await c.closeTab(locked_tab).catch(() => undefined);
      } finally {
        await c.stop().catch(() => undefined);
        await c.disconnectAll().catch(() => undefined);
        srv.close();
        srv.closeAllConnections();
        fs.rmSync(dir, { recursive: true, force: true });
      }
    });
  });
}

run_swap_suite("Chromium", CHROME, false);
run_swap_suite("Firefox", FIREFOX, true);
