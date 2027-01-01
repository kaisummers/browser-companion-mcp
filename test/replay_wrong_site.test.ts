import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import type { AddressInfo } from "node:net";
import os from "node:os";
import path from "node:path";
import { after, before, test } from "node:test";
import { Companion } from "../src/companion.js";
import { loadConfig } from "../src/config.js";

// AG-CR-112: a script must only act on the sites it was made for. Two local sites stand in for a shop and for
// another site that happens to have the same boxes and buttons.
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
  dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-wrong-site-"));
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

const steps = [{ action: "type_text", selector: "#note", text: "my address" }, { action: "click", selector: "#go" }];
const settle = () => new Promise((done) => setTimeout(done, 400));

test("replay does nothing when the tab is on another site than the script was made for", { skip }, async () => {
  pressed = [];
  const tab = String((await comp.openTab({ url: other + "/" })).targetId);
  const res = await comp.replay_script(tab, { script: { schema_version: 1, start_url: shop + "/", steps } });
  await settle();
  assert.deepEqual(pressed, [], "nothing was typed or pressed on the other site");
  assert.equal(res.ok, false);
});

test("replay stops when the page sends the tab to another site, even with stop_on_error off", { skip }, async () => {
  pressed = [];
  const tab = String((await comp.openTab({ url: shop + "/" })).targetId);
  const res = await comp.replay_script(tab, { stop_on_error: false, script: { schema_version: 1, start_url: shop + "/", steps: [{ action: "navigate_tab", url: shop + "/away" }, { action: "wait_for", selector: "#go" }, ...steps] } });
  await settle();
  assert.deepEqual(pressed, [], "nothing was typed or pressed on the other site");
  assert.equal(res.ok, false);
});

test("a script still works on its own site, and without a start address on the page it starts on", { skip }, async () => {
  pressed = [];
  const tab = String((await comp.openTab({ url: shop + "/" })).targetId);
  const named = await comp.replay_script(tab, { script: { schema_version: 1, start_url: shop + "/", steps } });
  assert.equal(named.ok, true, named.message);
  const bare = await comp.replay_script(tab, { script: { schema_version: 1, steps: [{ action: "click", selector: "#go" }] } });
  assert.equal(bare.ok, true, bare.message);
  await settle();
  assert.equal(pressed.length, 2);
});

test("a recording that really moved to a second site can be replayed there", { skip }, async () => {
  const tab = String((await comp.openTab({ url: shop + "/" })).targetId);
  await comp.record_script(tab, { action: "start", keep_typed_text: true, name: "two sites" });
  await comp.click(tab, { selector: "#next" });
  await comp.waitFor(tab, { urlContains: other });
  await comp.click(tab, { selector: "#go" });
  const saved = await comp.record_script(tab, { action: "stop", save_path: "two.json" });
  await comp.navigateTab(tab, shop + "/");
  const res = await comp.replay_script(tab, { script_path: "two.json" });
  assert.equal(res.ok, true, res.message + " " + JSON.stringify((saved as { script: unknown }).script));
});
