import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { test, type TestContext } from "node:test";
import { Companion } from "../src/companion.js";
import { loadConfig } from "../src/config.js";
import { PrivacyStandOffError } from "../src/privacy.js";
import { remove_snap_safe_firefox_profiles } from "./firefox_profile_cleanup.js";

const chrome = process.env.BCM_TEST_CHROME ?? "/usr/bin/google-chrome";
const brave = process.env.BCM_TEST_BRAVE ?? "/usr/bin/brave-browser";
const firefox = process.env.BCM_TEST_FIREFOX ?? "";
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));


const canary = "SYNC-SECRET-7391";

const page = (head: string, body: string) =>
  '<!doctype html><html><head><link rel="icon" href="data:,"><title>t</title>' + head + "</head><body><p>Readable page text.</p>" + body + "</body></html>";

const instant = (mode: "open" | "closed") => '(() => {' +
  'const host = document.getElementById("host");' +
  'const root = host.attachShadow({mode:"' + mode + '"});' +
  'const input = document.createElement("input"); input.type = "password"; input.value = "' + canary + '"; input.setAttribute("value", "' + canary + '");' +
  'root.appendChild(input); input.type = "text"; document.body.appendChild(input);' +
  'document.documentElement.setAttribute("data-case-done", "yes");' +
  '})()';

const stay = (mode: "open" | "closed") => instant(mode).replace("document.body.appendChild(input);", "");

async function run(browser: string, label: string, parent: TestContext) {
  const pages: Record<string, string> = {};
  pages["/ordinary"] = page("", '<input id="ordinary" type="text" value="ordinary value">');
  pages["/dynamic"] = page("", '<script>const i=document.createElement("input");i.type="text";i.value="dynamic value";document.body.appendChild(i);' +
    'const h=document.createElement("div");document.body.appendChild(h);const r=h.attachShadow({mode:"open"});' +
    'const j=document.createElement("input");j.value="component value";r.appendChild(j);<\/script>');
  const reads: string[] = [];
  for (const mode of ["open", "closed"] as const) {
    for (const timing of ["loading", "late"]) {
      const route = "/" + mode + "-" + timing;
      pages[route] = page("", '<div id="host"></div>' + (timing === "loading" ? "<script>" + instant(mode) + "<\/script>" : ""));
      reads.push(route);
    }
    const route = "/" + mode + "-late-stay";
    pages[route] = page("", '<div id="host"></div>');
    pages["/frame-" + mode] = page("", '<iframe src="/' + mode + '-loading"></iframe>');
  }
  reads.push("/open-late-stay");
  const srv = http.createServer((req, res) => {
    const url = new URL(req.url ?? "/", "http://localhost");
    res.writeHead(200, { "content-type": "text/html" });
    res.end(pages[url.pathname] ?? page("", ""));
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", () => r()));
  const base = "http://127.0.0.1:" + (srv.address() as { port: number }).port;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-sync-" + label + "-"));
  const ff = label === "firefox";
  const c: any = new Companion(loadConfig({
    profileDir: dir, headless: true, browser, port: 0,
    ...(ff ? { allowedBrowsers: ["firefox"] } : {}),
  }, {}));
  const opts = ff ? { browser: "firefox" } : {};
  let seq = 0;
  const url = (route: string) => base + route + "?n=" + (++seq);
  try {
    await c.launch({ headless: true, ...opts });
    const initial = await c.openTab({ url: url("/ordinary"), ...opts });
    const main_tab = String(initial.targetId);
    const exec = async (tab: string, code: string) => {
      const h = (await c.getRunningInstances())[0].handle;
      return await c.evaluate(h, c.sessions.get(tab), code);
    };
    const wait_done = async (tab: string) => {
      const end = Date.now() + 5000;
      while (Date.now() < end) {
        if (await exec(tab, 'location.pathname + ":" + document.readyState + ":" + document.documentElement.getAttribute("data-case-done")').then((v: string) => v.endsWith(":complete:yes")).catch(() => false)) return;
        await sleep(50);
      }
      throw new Error(label + ": fixture did not finish");
    };
    const trigger = async (tab: string, route: string) => {
      if (!route.includes("-late")) { await wait_done(tab); return; }
      const end = Date.now() + 5000;
      while (Date.now() < end) {
        const ready = await exec(tab, 'location.pathname === ' + JSON.stringify(route) + ' && document.readyState === "complete" && !!document.getElementById("host")').catch(() => false);
        if (ready) break;
        await sleep(50);
      }
      const mode = route.startsWith("/closed") ? "closed" : "open";
      await exec(tab, (route.endsWith("-stay") ? stay(mode) : instant(mode)) + "; true");
    };
    const assert_hidden = async (tab: string, name: string) => {
      const data = await c.extractPage(tab, {});
      const json = JSON.stringify(data);
      assert.equal(json.includes(canary), false, name + ": extract_page exposed a field value");
      assert.equal(json.includes("[hidden]"), true, name + ": extract_page must return [hidden]; got " + json.slice(0, 1500));
      assert.equal(json.includes("Readable page text."), true, name + ": page must remain readable");
      const found = await c.findElement(tab, { description: "text input", maxResults: 20 });
      assert.equal(JSON.stringify(found).includes(canary), false, name + ": find_element exposed a field value");
      assert.notEqual(c.privacyLocks.get(tab)?.locked, true, name + ": unknown history alone must not lock the page");
    };

    await parent.test("ordinary parsed fields remain readable", async () => {
      const data = await c.extractPage(main_tab, {});
      assert.equal((data.formFields as any[])[0].value, "ordinary value");
      await c.navigateTab(main_tab, url("/dynamic"), { force: true });
      const dynamic = await c.extractPage(main_tab, {});
      assert.equal((dynamic.formFields as any[])[0].value, "[hidden]");
      assert.equal((dynamic.shadowHosts as any[])[0].formFields[0].value, "[hidden]");
      assert.notEqual(c.privacyLocks.get(main_tab)?.locked, true);
    });

    for (const route of reads) {
      for (const entry of ["navigate", "open"] as const) {
        await parent.test(route.slice(1) + " same-task value hidden (" + entry + ")", async () => {
          let tab = main_tab;
          if (entry === "navigate") await c.navigateTab(tab, url(route), { force: true });
          else tab = String((await c.openTab({ url: url(route), ...opts })).targetId);
          try {
            await trigger(tab, route);
            await assert_hidden(tab, label + " " + route + " " + entry);
          } finally {
            if (entry === "open") await c.closeTab(tab).catch(() => undefined);
          }
        });
      }
    }

    for (const mode of ["open", "closed"]) {
      await parent.test(mode + " frame same-task value hidden", async () => {
        await c.navigateTab(main_tab, url("/frame-" + mode), { force: true });
        await sleep(300);
        await assert_hidden(main_tab, label + " frame " + mode);
      });
    }

    await parent.test("textarea and editable content with unknown history are hidden", async () => {
      await c.navigateTab(main_tab, url("/ordinary"), { force: true });
      await exec(main_tab, '(() => { const t=document.createElement("textarea"); t.textContent="' + canary + '-textarea"; document.body.appendChild(t);' +
        'const d=document.createElement("div"); d.setAttribute("contenteditable","true"); d.textContent="' + canary + '-editable"; document.body.appendChild(d);' +
        'const h=document.createElement("div"); document.body.appendChild(h); const r=h.attachShadow({mode:"open"});' +
        'const x=document.createElement("textarea"); x.textContent="' + canary + '-shadow"; r.appendChild(x); return true; })()');
      await assert_hidden(main_tab, label + " text content");
    });

    await parent.test("editable content cut off by output limits is hidden", async () => {
      await c.navigateTab(main_tab, url("/ordinary"), { force: true });
      const code = '(() => { const value = ' + JSON.stringify(canary) + ';' +
        'const editable = (text, parent) => { const d=document.createElement("div"); d.setAttribute("contenteditable","true"); d.textContent=text; parent.appendChild(d); return d; };' +
        'editable(value, document.body);' +
        'const gap=document.createElement("p"); gap.textContent="x".repeat(150); document.body.appendChild(gap);' +
        'editable(value, document.body).setAttribute("role","status");' +
        'const h=document.createElement("div"); document.body.appendChild(h); const r=h.attachShadow({mode:"open"});' +
        'const g=document.createElement("p"); g.textContent="y".repeat(190) + " "; r.appendChild(g); editable(value, r); return true; })()';
      await exec(main_tab, code);
      const boundary = await exec(main_tab, 'document.body.innerText.trim().slice(0, 200)');
      assert.equal(boundary.includes(canary), true);
      assert.equal(boundary.lastIndexOf("SYNC-") > boundary.indexOf(canary), true, "fixture must cut through the second occurrence");
      const data = await c.extractPage(main_tab, { maxTextChars: 200 });
      const shadow = (data.shadowHosts as any[])[0];
      assert.equal(JSON.stringify(data).includes(canary.slice(0, 5)), false, "truncated extraction exposed part of a field value");
      assert.ok(String(data.text).includes("[hidden]"), "truncated page text must contain [hidden]");
      assert.ok(String(shadow.text).includes("[hidden]"), "truncated shadow text must contain [hidden]");
    });

    for (const mode of ["open", "closed"] as const) {
      for (const variant of ["initial", "existing root", "document.open"] as const) {
        await parent.test(mode + " human-time show-password toggle locks (" + variant + ")", async () => {
          await c.navigateTab(main_tab, url("/ordinary"), { force: true });
          await exec(main_tab, '(() => {' +
            (variant === "document.open" ? 'document.open(); document.write("<!doctype html><html><body><p>Rewritten page</p></body></html>"); document.close();' : '') +
            'const h=document.createElement("div"); document.body.appendChild(h);' +
            'window.test_root=h.attachShadow({mode:"' + mode + '"}); return true; })()');
          if (variant === "existing root") await sleep(500);
          await exec(main_tab, '(() => { const i=document.createElement("input"); i.type="password"; i.value="' + canary + '";' +
            'window.test_input=i; window.test_root.appendChild(i); return true; })()');

          // Do not call a read method: only the background change-triggered snapshot may lock here.
          const end = Date.now() + 5000;
          while (Date.now() < end && c.privacyLocks.get(main_tab)?.locked !== true) await sleep(100);
          const background_locked = c.privacyLocks.get(main_tab)?.locked === true;
          await exec(main_tab, 'window.test_input.type="text"; true');
          assert.equal(background_locked, true, label + ": background snapshot did not lock");
          await assert.rejects(c.screenshot(main_tab, {}), PrivacyStandOffError);
          await assert.rejects(c.extractPage(main_tab, {}), PrivacyStandOffError);
          await c.navigateTab(main_tab, url("/ordinary"), { force: true });
          const fresh = await c.extractPage(main_tab, {});
          assert.equal((fresh.formFields as any[])[0].value, "ordinary value", "a new document releases the lock");
        });
      }
    }

    await parent.test("known limit: screenshot after a same-task change is not refused", async () => {
      // KNOWN LIMIT: documented for the beta.1 release decision. Read operations still hide the value.
      await c.navigateTab(main_tab, url("/closed-late"), { force: true });
      await exec(main_tab, instant("closed") + "; true");
      await sleep(600);
      await assert_hidden(main_tab, label + " residual");
      const shot = await c.screenshot(main_tab, {});
      assert.ok(typeof shot.base64 === "string" && shot.base64.length > 0);
    });
  } finally {
    await c.stop().catch(() => undefined);
    srv.close();
    srv.closeAllConnections();
    if (ff) remove_snap_safe_firefox_profiles([dir]);
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

for (const [label, binary] of [["chrome", chrome], ["brave", brave], ["firefox", firefox]]) {
  test(label + ": field values and background privacy checks", {
    skip: !(binary && fs.existsSync(binary)) && (label + " not installed"),
    timeout: 180_000,
  }, (t) => run(binary, label, t));
}
