import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import type { AddressInfo } from "node:net";
import os from "node:os";
import path from "node:path";
import { after, before, test } from "node:test";
import { Companion } from "../src/companion.js";
import { loadConfig } from "../src/config.js";

// AG-CR-112: what a recording must not write to disk. These fail today; they show the gap.
const CHROME = process.env.BCM_TEST_CHROME ?? "/usr/bin/google-chrome";
const skip = fs.existsSync(CHROME) ? false : "Chrome not installed";
let shop = "";
let other = "";
let pressed: string[] = [];
const servers: http.Server[] = [];
let dir = "";
let comp: Companion;

async function site(name: string, redirect_to?: () => string): Promise<string> {
  const srv = http.createServer((req, res) => {
    if (req.url?.startsWith("/pressed")) { pressed.push(name + " " + decodeURIComponent(req.url.split("?")[1] ?? "")); res.end("ok"); return; }
    if (req.url === "/away" && redirect_to) { res.writeHead(302, { Location: redirect_to() }); res.end(); return; }
    res.writeHead(200, { "Content-Type": "text/html" });
    res.end(`<title>${name}</title><input id="note"><button id="go" onclick="fetch('/pressed?'+encodeURIComponent(note.value))">Go</button><a id="next" href="${redirect_to ? "/away" : "#"}">Next</a>`);
  });
  await new Promise<void>((done) => srv.listen(0, "127.0.0.1", done));
  servers.push(srv);
  return `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
}

before(async () => {
  if (skip) return;
  other = await site("other");
  shop = await site("shop", () => other + "/");
  dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-recorded-words-"));
  comp = new Companion(loadConfig({ profileDir: dir, headless: true, browser: CHROME, port: 0 }, {}));
  await comp.launch({ headless: true });
});
after(async () => {
  if (skip) return;
  await comp.stop().catch(() => undefined);
  await comp.disconnectAll().catch(() => undefined);
  for (const s of servers) s.close();
  fs.rmSync(dir, { recursive: true, force: true });
});

test("a key in url_contains is not saved", { skip }, async () => {
  const tab = String((await comp.openTab({ url: shop + "/?access_token=abc123SECRET" })).targetId);
  await comp.record_script(tab, { action: "start" });
  await comp.waitFor(tab, { urlContains: "access_token=abc123SECRET" }).catch(() => undefined);
  const saved = await comp.record_script(tab, { action: "stop", save_path: "key.json" });
  assert.ok(!fs.readFileSync(String((saved as { saved_to: string }).saved_to), "utf8").includes("abc123SECRET"), "the key is not in the file");
});

for (const [name, label] of [["code", "Enter the 6-digit code we sent you"], ["memorable", "Memorable word"], ["backup", "Backup code"], ["recovery", "Recovery key"], ["cod", "Cod diogelwch"], ["clave", "Contrase\u00f1a"]]) {
  test("a private box is not saved: " + label, { skip }, async () => {
    const tab = String((await comp.openTab({ url: shop + "/" })).targetId);
    await comp.evaluatePage(tab, `document.body.insertAdjacentHTML("beforeend", '<label>${label} <input id="x1" name="${name}"></label>')`);
    await comp.record_script(tab, { action: "start" });
    await comp.typeText(tab, { selector: "#x1", text: "915347" }).catch(() => undefined);
    const saved = await comp.record_script(tab, { action: "stop" });
    assert.ok(!JSON.stringify(saved).includes("915347"), label + " is saved as plain text");
  });
}
