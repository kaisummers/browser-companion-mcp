import "./stub_launch_identity_gate.js";
import { fileURLToPath as stub_file_url } from "node:url";
process.env.NODE_OPTIONS = [process.env.NODE_OPTIONS, "--import=" + stub_file_url(new URL("./stub_launch_identity_gate.js", import.meta.url))].filter(Boolean).join(" ");
/**
 * AG-INC-050: Live Firefox regression tests covering:
 * 1. set_emulation location grants geolocation permission via BiDi permissions.setPermission and resolves getCurrentPosition.
 * 2. Early initial-load console.log + console.warn + console.error emitted in the same millisecond are all captured.
 * 3. set_viewport iphone-se completes cleanly without a 30s BiDi timeout.
 * 4. Closing the last owned Firefox tab stops the empty companion Firefox (stoppedEmptyBrowsers populated, running=false).
 */
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { Companion } from "../src/companion.js";
import { loadConfig } from "../src/config.js";
import { remove_snap_safe_firefox_profiles } from "./firefox_profile_cleanup.js";

function find_firefox(): string | null {
  const env_bin = process.env.BCM_TEST_FIREFOX;
  if (env_bin && fs.existsSync(env_bin)) return env_bin;
  for (const cand of [
    "/workspace/bcsb-firefox-verify/ff/firefox/firefox",
    "/usr/bin/firefox",
    "/snap/bin/firefox",
  ]) {
    if (fs.existsSync(cand)) return cand;
  }
  return null;
}

test("AG-INC-050 (Firefox): geolocation emulation, early console.warn, iphone-se viewport, and empty-browser shutdown", async (t) => {
  const ff = find_firefox();
  if (!ff) {
    t.skip("Firefox binary not available (set BCM_TEST_FIREFOX)");
    return;
  }

  const prof = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-ag-inc-050-ff-"));
  const srv = http.createServer((_req, res) => {
    res.writeHead(200, { "content-type": "text/html" });
    res.end(`<!doctype html><title>AG-INC-050 FF</title><script>
      console.log("early-log-050");
      console.warn("early-warn-050");
      console.error("early-error-050");
    </script><h1>AG-INC-050</h1>`);
  });
  await new Promise<void>((resolve) => srv.listen(0, "127.0.0.1", () => resolve()));
  const addr = srv.address() as { port: number };
  const url = `http://127.0.0.1:${addr.port}/`;

  const comp = new Companion(loadConfig({ browser: ff, profileDir: prof, headless: true, port: 0 }));

  try {
    await comp.launch();
    const opened = await comp.openTab({ url, focus: false });
    const tid = opened.targetId as string;

    // 1. Navigate to verify initial-load console.log + console.warn + console.error are ALL captured
    // even when BiDi emits them in the exact same millisecond.
    await comp.navigateTab(tid, url + "?reload=1");
    await new Promise((r) => setTimeout(r, 350));
    const logs = (await comp.getConsoleLogs(tid)) as { entries: Array<{ level: string; text: string }> };
    assert.ok(logs.entries.some((e) => e.level === "log" && e.text.includes("early-log-050")), "missing early console.log");
    assert.ok(logs.entries.some((e) => e.level === "warn" && e.text.includes("early-warn-050")), "missing early console.warn");
    assert.ok(logs.entries.some((e) => e.level === "error" && e.text.includes("early-error-050")), "missing early console.error");

    // 2. setViewport iphone-se succeeds quickly without a 30s timeout.
    const t0 = Date.now();
    const vp = (await comp.setViewport(tid, { preset: "iphone-se" })) as { viewport: { width: number; height: number } };
    assert.ok(Date.now() - t0 < 15_000, "setViewport iphone-se must not hit 30s timeout");
    assert.equal(vp.viewport.width, 375);

    // 3. set_emulation location grants geolocation permission and resolves getCurrentPosition.
    const em = (await comp.set_emulation(tid, {
      location: { latitude: 51.5074, longitude: -0.1278, accuracy: 20 },
    })) as { applied: { location?: { status: string } } };
    assert.equal(em.applied.location?.status, "applied");

    const handle = await comp.browser.connect();
    const geo = await (comp as unknown as {
      evaluate: <T>(h: unknown, sid: string, expr: string) => Promise<T>;
    }).evaluate<{ perm: string; lat: number; lon: number }>(
      handle,
      tid,
      `(async () => {
        const perm = await navigator.permissions.query({ name: "geolocation" }).then((p) => p.state);
        const pos = await new Promise((resolve, reject) => {
          navigator.geolocation.getCurrentPosition(
            (p) => resolve({ lat: p.coords.latitude, lon: p.coords.longitude }),
            (e) => reject(new Error(e.message)),
            { timeout: 4000 }
          );
        });
        return { perm, ...pos };
      })()`,
    );
    assert.equal(geo.perm, "granted");
    assert.ok(Math.abs(geo.lat - 51.5074) < 0.01, `expected lat ~51.5074, got ${geo.lat}`);
    assert.ok(Math.abs(geo.lon - -0.1278) < 0.01, `expected lon ~-0.1278, got ${geo.lon}`);

    // 4. Closing the last owned Firefox tab stops the empty companion Firefox.
    const closed = (await comp.closeTab(tid)) as { stoppedEmptyBrowsers?: Array<{ browser: string; stopped: boolean }> };
    assert.ok(Array.isArray(closed.stoppedEmptyBrowsers) && closed.stoppedEmptyBrowsers.length === 1, "expected stoppedEmptyBrowsers");
    assert.equal(closed.stoppedEmptyBrowsers![0].stopped, true);
    const st = (await comp.status()) as { running: boolean; runningBrowsers: string[] };
    assert.equal(st.running, false);
    assert.deepEqual(st.runningBrowsers, []);
  } finally {
    await comp.stop().catch(() => {});
    await comp.disconnectAll().catch(() => {});
    srv.close();
    fs.rmSync(prof, { recursive: true, force: true });
    // AG-INC-044: remove the snap-safe Firefox profile mapped under ~/browser-companion-mcp/firefox-profiles.
    remove_snap_safe_firefox_profiles([prof]);
  }
});
