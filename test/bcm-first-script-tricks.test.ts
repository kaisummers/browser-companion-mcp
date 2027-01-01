import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { Companion } from "../src/companion.js";
import { loadConfig } from "../src/config.js";

// Client team's regression cases for the browser's own script before the page's first tag.
const box = '<input id="b" type="text">';
const late = (s: string) => `<script>${s}</script>`;
const mk = "const i=document.createElement('input');i.id='b';document.addEventListener('DOMContentLoaded',()=>document.body.append(i))";
const pages: Record<string, [string, string, boolean]> = {
  "/plain": ["text/html", `<!doctype html><title>t</title><body>${box}`, false],
  "/script first": ["text/html", `<script>${mk}</script><title>t</title><body>`, true],
  "/script right after html tag": ["text/html", `<!doctype html><html>${late("x=1")}<head><title>t</title></head><body>${box}`, true],
  "/moves its script under html": ["text/html", `<!doctype html><html><head><script>document.documentElement.insertBefore(document.createElement('script'),document.head)</script></head><body>${box}`, true],
  "/xhtml script under html": ["application/xhtml+xml", `<html xmlns="http://www.w3.org/1999/xhtml"><script>x=1</script><body><input id="b" type="text"/></body></html>`, true],
  "/no html tag, comment first": ["text/html", `<!-- hi -->${late("x=1")}${box}`, true],
};

const selected_browser = process.env.WB ?? process.env.BCM_TEST_CHROME;
const browsers = selected_browser
  ? [selected_browser]
  : ["/usr/bin/google-chrome", "/usr/bin/brave-browser"].filter((browser) => fs.existsSync(browser));

for (const browser of browsers) {
  test(`first scripts stay private except the browser's own pre-content script (${path.basename(browser)})`, { timeout: 55_000 }, async () => {
    const srv = http.createServer((q, r) => {
      const p = pages[decodeURIComponent(q.url!)];
      r.writeHead(200, { "content-type": p?.[0] ?? "text/html" });
      r.end(p?.[1] ?? "x");
    });
    await new Promise<void>((resolve) => srv.listen(0, "127.0.0.1", () => resolve()));
    const base = "http://127.0.0.1:" + (srv.address() as import("node:net").AddressInfo).port;
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-fs-"));
    const c = new Companion(loadConfig({ profileDir: dir, headless: true, browser, port: 0 }, {})) as any;
    const failures: string[] = [];
    try {
      await c.launch({ headless: true });
      for (const k of Object.keys(pages)) {
        const t = String((await c.openTab({ url: base + encodeURI(k) })).targetId);
        await new Promise((resolve) => setTimeout(resolve, 400));
        let is_private: unknown = "";
        try {
          is_private = (await c.fillForm(t, [{ selector: "#b", value: "zz" }])).fields[0].sensitive;
        } catch (e: any) {
          is_private = "ERR " + e.message.slice(0, 100);
        }
        const expected = pages[k][2];
        console.log("FS", path.basename(browser), is_private === expected ? "as it should" : "WRONG", k, "| private:", is_private);
        if (is_private !== expected) failures.push(`${k}: expected private=${expected}, got ${String(is_private)}`);
      }
    } finally {
      await c.stop?.().catch(() => {});
      await c.disconnectAll().catch(() => {});
      srv.close();
      srv.closeAllConnections();
      fs.rmSync(dir, { recursive: true, force: true });
    }
    assert.deepEqual(failures, []);
  });
}

if (browsers.length === 0) {
  test("first scripts stay private except the browser's own pre-content script", { skip: "Chrome and Brave not installed" }, () => {});
}
