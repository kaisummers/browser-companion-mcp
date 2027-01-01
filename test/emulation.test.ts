import "./stub_launch_identity_gate.js";
import { fileURLToPath as stub_file_url } from "node:url";
process.env.NODE_OPTIONS = [process.env.NODE_OPTIONS, "--import=" + stub_file_url(new URL("./stub_launch_identity_gate.js", import.meta.url))].filter(Boolean).join(" ");
import { after, before, beforeEach, describe, test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import type { AddressInfo } from "node:net";
import os from "node:os";
import path from "node:path";
import { pathToFileURL } from "node:url";
import {
  apply_emulation,
  parse_emulation_input,
  validate_color_scheme,
  validate_language,
  validate_location,
  validate_offline,
  validate_reduced_motion,
  validate_timezone,
  type EmulationState,
  type EmulationTransport,
} from "../src/emulation.js";
import { loadConfig } from "../src/config.js";
import { Companion } from "../src/companion.js";
import { PrivacyStandOffError } from "../src/privacy.js";
import { remove_snap_safe_firefox_profiles } from "./firefox_profile_cleanup.js";

describe("AG-CR-115 emulation unit validation & state", () => {
  test("validate_location enforces coordinate and accuracy bounds", () => {
    assert.deepEqual(validate_location({ latitude: 51.5074, longitude: -0.1278 }), {
      latitude: 51.5074,
      longitude: -0.1278,
      accuracy: 10,
    });
    assert.deepEqual(validate_location({ latitude: -90, longitude: 180, accuracy: 25 }), {
      latitude: -90,
      longitude: 180,
      accuracy: 25,
    });
    assert.equal(validate_location(null), null);
    assert.throws(() => validate_location({ latitude: 91, longitude: 0 }), /latitude/);
    assert.throws(() => validate_location({ latitude: -90.1, longitude: 0 }), /latitude/);
    assert.throws(() => validate_location({ latitude: 0, longitude: 181 }), /longitude/);
    assert.throws(() => validate_location({ latitude: Number.NaN, longitude: 0 }), /latitude/);
    assert.throws(() => validate_location({ latitude: 0, longitude: 0, accuracy: 0 }), /accuracy/);
    assert.throws(() => validate_location({ latitude: 0, longitude: 0, accuracy: -5 }), /accuracy/);
    assert.throws(() => validate_location("51.5,-0.1"), /location must be an object/);
  });

  test("validate_timezone checks IANA identifiers", () => {
    assert.equal(validate_timezone("Europe/London"), "Europe/London");
    assert.equal(validate_timezone("Asia/Tokyo"), "Asia/Tokyo");
    assert.equal(validate_timezone("UTC"), "UTC");
    assert.equal(validate_timezone(null), null);
    assert.throws(() => validate_timezone(""), /non-empty/);
    assert.throws(() => validate_timezone("Europe / London"), /without spaces/);
    assert.throws(() => validate_timezone("Mars/Olympus_Mons"), /Invalid IANA time zone/);
    assert.equal(validate_timezone("Etc/GMT+5"), "Etc/GMT+5");
    for (const offset of ["+01:00", "-05:00", "+0100", "-05", "+01"]) {
      assert.throws(() => validate_timezone(offset), /Invalid IANA time zone/, offset);
    }
  });

  test("validate_language checks and canonicalizes BCP-47 tags", () => {
    assert.equal(validate_language("en-gb"), "en-GB");
    assert.equal(validate_language("fr-FR"), "fr-FR");
    assert.equal(validate_language("ja-JP"), "ja-JP");
    assert.equal(validate_language("zh-hans-cn"), "zh-Hans-CN");
    assert.equal(validate_language(null), null);
    assert.throws(() => validate_language(""), /Invalid BCP-47/);
    assert.throws(() => validate_language("en-GB\r\nX-Injected: 1"), /Invalid BCP-47/);
    assert.throws(() => validate_language("123-456"), /Invalid BCP-47/);
  });

  test("validate_color_scheme, validate_reduced_motion, validate_offline", () => {
    assert.equal(validate_color_scheme("dark"), "dark");
    assert.equal(validate_color_scheme("light"), "light");
    assert.equal(validate_color_scheme("no-preference"), "no-preference");
    assert.equal(validate_color_scheme("system"), null);
    assert.equal(validate_color_scheme(null), null);
    assert.throws(() => validate_color_scheme("sepia"), /color_scheme/);

    assert.equal(validate_reduced_motion("reduce"), "reduce");
    assert.equal(validate_reduced_motion("no-preference"), "no-preference");
    assert.equal(validate_reduced_motion("system"), null);
    assert.equal(validate_reduced_motion(null), null);
    assert.throws(() => validate_reduced_motion("fast"), /reduced_motion/);

    assert.equal(validate_offline(true), true);
    assert.equal(validate_offline(false), false);
    assert.equal(validate_offline(null), false);
    assert.throws(() => validate_offline("yes"), /offline/);
  });

  test("parse_emulation_input requires at least one setting or reset and validates atomically", () => {
    assert.throws(() => parse_emulation_input({}), /requires at least one setting/);
    assert.throws(
      () => parse_emulation_input({ color_scheme: "dark", timezone: "Not/A_Zone" }),
      /Invalid IANA time zone/,
    );
  });

  test("apply_emulation merges Chromium media features and restores UA on language reset", async () => {
    const calls: Array<{ method: string; params: Record<string, unknown> | undefined }> = [];
    const transport: EmulationTransport = {
      is_bidi: false,
      send: async (method, params) => {
        calls.push({ method, params });
        return {};
      },
      evaluate_string: async () => "MockBrowser/1.0",
    };
    const state: EmulationState = {};

    const r1 = await apply_emulation("tab-1", transport, state, { color_scheme: "dark", language: "fr-fr" });
    assert.equal(r1.applied.color_scheme.status, "applied");
    assert.equal(r1.applied.language.status, "applied");
    assert.equal(r1.active.language, "fr-FR");
    assert.equal(r1.active.color_scheme, "dark");

    const r2 = await apply_emulation("tab-1", transport, state, { reduced_motion: "reduce" });
    assert.deepEqual(r2.active, { language: "fr-FR", color_scheme: "dark", reduced_motion: "reduce" });
    const last_media = calls.filter((c) => c.method === "Emulation.setEmulatedMedia").at(-1);
    assert.deepEqual(last_media?.params?.features, [
      { name: "prefers-color-scheme", value: "dark" },
      { name: "prefers-reduced-motion", value: "reduce" },
    ]);

    const r3 = await apply_emulation("tab-1", transport, state, { color_scheme: "system" });
    assert.equal(r3.applied.color_scheme.status, "reset");
    assert.deepEqual(r3.active, { language: "fr-FR", reduced_motion: "reduce" });

    const r4 = await apply_emulation("tab-1", transport, state, { reset: true });
    assert.equal(r4.reset, true);
    assert.deepEqual(r4.active, {});
    const ua_reset = calls.filter((c) => c.method === "Emulation.setUserAgentOverride").at(-1);
    assert.deepEqual(ua_reset?.params, { userAgent: "MockBrowser/1.0", acceptLanguage: "" });
  });

  test("apply_emulation reports unsupported BiDi settings without mutating active state", async () => {
    const transport: EmulationTransport = {
      is_bidi: true,
      send: async (method) => {
        if (method === "Emulation.setEmulatedMedia") {
          return { unsupported: true, reason: "Not supported on Firefox BiDi." };
        }
        return {};
      },
      evaluate_string: async () => "Firefox/162.0",
    };
    const state: EmulationState = {};
    const res = await apply_emulation("ff-1", transport, state, {
      timezone: "Asia/Tokyo",
      color_scheme: "dark",
      reduced_motion: "reduce",
    });
    assert.equal(res.applied.timezone.status, "applied");
    assert.equal(res.applied.color_scheme.status, "unsupported");
    assert.equal(res.applied.reduced_motion.status, "unsupported");
    assert.deepEqual(res.unsupported.sort(), ["color_scheme", "reduced_motion"]);
    assert.deepEqual(res.active, { timezone: "Asia/Tokyo" });
  });
});

function create_test_server(): Promise<{ server: http.Server; base_url: string }> {
  const html = `<!doctype html>
<html>
<head><meta charset="utf-8"><title>Emulation Test</title></head>
<body>
  <h1 id="status">Emulation Test Page</h1>
  <script>
    window.read_env = () => ({
      timezone: Intl.DateTimeFormat().resolvedOptions().timeZone,
      intl_locale: Intl.DateTimeFormat().resolvedOptions().locale,
      language: navigator.language,
      dark: window.matchMedia("(prefers-color-scheme: dark)").matches,
      light: window.matchMedia("(prefers-color-scheme: light)").matches,
      reduced_motion: window.matchMedia("(prefers-reduced-motion: reduce)").matches,
    });
    window.read_geo = () => new Promise((resolve) => {
      if (!navigator.geolocation) return resolve({ ok: false, error: "missing" });
      navigator.geolocation.getCurrentPosition(
        (pos) => resolve({ ok: true, latitude: pos.coords.latitude, longitude: pos.coords.longitude, accuracy: pos.coords.accuracy }),
        (err) => resolve({ ok: false, code: err.code, message: err.message }),
        { timeout: 4000, maximumAge: 0 }
      );
    });
    window.read_geo_permission = () => navigator.permissions.query({ name: "geolocation" }).then((p) => p.state, () => "unknown");
    window.ping_server = async () => {
      try {
        const res = await fetch("/ping", { cache: "no-store" });
        return { ok: res.ok, status: res.status };
      } catch (err) {
        return { ok: false, error: String(err) };
      }
    };
  </script>
</body>
</html>`;

  const server = http.createServer((req, res) => {
    if (req.url === "/ping") {
      res.writeHead(200, { "content-type": "application/json", "cache-control": "no-store" });
      res.end(JSON.stringify({ ok: true, accept_language: req.headers["accept-language"] ?? "" }));
      return;
    }
    if (req.url === "/pw-page") {
      res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
      res.end("<html><head><title>Login</title></head><body><form><input type='password' value='secret'></form></body></html>");
      return;
    }
    res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
    res.end(html);
  });

  return new Promise((resolve) => {
    server.listen(0, () => {
      const addr = server.address() as AddressInfo;
      resolve({ server, base_url: `http://127.0.0.1:${addr.port}` });
    });
  });
}

describe("AG-CR-115 live Chromium emulation", () => {
  let server: http.Server;
  let base_url = "";
  let profile_dir = "";
  let companion: Companion;

  before(async () => {
    const started = await create_test_server();
    server = started.server;
    base_url = started.base_url;
    profile_dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-emu-cr-"));
    const cfg = loadConfig({}, {
      BROWSER_COMPANION_PROFILE_DIR: profile_dir,
      BROWSER_COMPANION_HEADLESS: "true",
      BCM_TRANSPORT: "port",
    });
    companion = new Companion(cfg);
    await companion.launch();
  });

  after(async () => {
    try { await companion.stop(); } catch {}
    server.close();
    try { fs.rmSync(profile_dir, { recursive: true, force: true }); } catch {}
  });

  test("applies location, timezone, language, color_scheme, reduced_motion, offline on one tab only, then resets", async () => {
    const tab_a = await companion.openTab({ url: base_url });
    const tab_b = await companion.openTab({ url: base_url });
    const id_a = String(tab_a.targetId);
    const id_b = String(tab_b.targetId);

    const baseline_a = (await companion.evaluatePage(id_a, "window.read_env()")).value as Record<string, unknown>;
    const baseline_b = (await companion.evaluatePage(id_b, "window.read_env()")).value as Record<string, unknown>;

    // Apply all 6 emulation settings on tab_a.
    const emu_res = await companion.set_emulation(id_a, {
      location: { latitude: 35.6762, longitude: 139.6503, accuracy: 15 },
      timezone: "Asia/Tokyo",
      language: "ja-JP",
      color_scheme: "dark",
      reduced_motion: "reduce",
      offline: true,
    });
    assert.deepEqual(emu_res.unsupported, []);
    assert.equal(emu_res.applied.location.status, "applied");
    assert.equal(emu_res.applied.timezone.status, "applied");
    assert.equal(emu_res.applied.language.status, "applied");
    assert.equal(emu_res.applied.color_scheme.status, "applied");
    assert.equal(emu_res.applied.reduced_motion.status, "applied");
    assert.equal(emu_res.applied.offline.status, "applied");

    const env_a = (await companion.evaluatePage(id_a, "window.read_env()")).value as Record<string, unknown>;
    assert.equal(env_a.timezone, "Asia/Tokyo");
    assert.equal(env_a.language, "ja-JP");
    assert.equal(env_a.dark, true);
    assert.equal(env_a.reduced_motion, true);

    await companion.focusTab(id_a);
    const geo_a = (await companion.evaluatePage(id_a, "window.read_geo()")).value as Record<string, unknown>;
    assert.equal(geo_a.ok, true, JSON.stringify(geo_a));
    assert.ok(Math.abs(Number(geo_a.latitude) - 35.6762) < 0.001);
    assert.ok(Math.abs(Number(geo_a.longitude) - 139.6503) < 0.001);

    const ping_a_offline = (await companion.evaluatePage(id_a, "window.ping_server()")).value as Record<string, unknown>;
    assert.equal(ping_a_offline.ok, false, "fetch should fail while tab_a is offline");

    // Verify per-tab isolation: tab_b must be completely unaffected.
    const env_b = (await companion.evaluatePage(id_b, "window.read_env()")).value as Record<string, unknown>;
    assert.equal(env_b.timezone, baseline_b.timezone);
    assert.equal(env_b.language, baseline_b.language);
    assert.equal(env_b.dark, baseline_b.dark);
    assert.equal(env_b.reduced_motion, baseline_b.reduced_motion);
    const ping_b_online = (await companion.evaluatePage(id_b, "window.ping_server()")).value as Record<string, unknown>;
    assert.equal(ping_b_online.ok, true, "tab_b must stay online while tab_a is offline");

    // Switch color_scheme to light while keeping reduced_motion active.
    const light_res = await companion.set_emulation(id_a, { color_scheme: "light" });
    assert.equal(light_res.active.color_scheme, "light");
    assert.equal(light_res.active.reduced_motion, "reduce");
    const env_a_light = (await companion.evaluatePage(id_a, "window.read_env()")).value as Record<string, unknown>;
    assert.equal(env_a_light.light, true);
    assert.equal(env_a_light.dark, false);
    assert.equal(env_a_light.reduced_motion, true);

    // Reset all overrides on tab_a.
    const reset_res = await companion.set_emulation(id_a, { reset: true });
    assert.equal(reset_res.reset, true);
    assert.deepEqual(reset_res.active, {});

    const env_a_reset = (await companion.evaluatePage(id_a, "window.read_env()")).value as Record<string, unknown>;
    assert.equal(env_a_reset.timezone, baseline_a.timezone);
    assert.equal(env_a_reset.language, baseline_a.language);
    assert.equal(env_a_reset.dark, baseline_a.dark);
    assert.equal(env_a_reset.reduced_motion, baseline_a.reduced_motion);

    const ping_a_reset = (await companion.evaluatePage(id_a, "window.ping_server()")).value as Record<string, unknown>;
    assert.equal(ping_a_reset.ok, true, "fetch should succeed after reset");

    await companion.closeTab(id_a);
  });


  test("AG-CR-115 restores geolocation permission to prompt after location clear, reset, and tab close", async () => {
    const perm = async (id: string) => (await companion.evaluatePage(id, "window.read_geo_permission()")).value;
    const tab = await companion.openTab({ url: base_url });
    const id = String(tab.targetId);
    assert.equal(await perm(id), "prompt");

    await companion.set_emulation(id, { location: { latitude: 51.5, longitude: -0.12 } });
    assert.equal(await perm(id), "granted");
    await companion.set_emulation(id, { location: null });
    assert.equal(await perm(id), "prompt", "location: null must restore geolocation to prompt");

    await companion.set_emulation(id, { location: { latitude: 51.5, longitude: -0.12 } });
    assert.equal(await perm(id), "granted");
    await companion.set_emulation(id, { reset: true });
    assert.equal(await perm(id), "prompt", "reset: true must restore geolocation to prompt");

    // A new tab on the same origin must not inherit a grant.
    await companion.set_emulation(id, { location: { latitude: 1, longitude: 2 } });
    assert.equal(await perm(id), "granted");
    await companion.set_emulation(id, { reset: true });
    const fresh = await companion.openTab({ url: base_url });
    const fresh_id = String(fresh.targetId);
    assert.equal(await perm(fresh_id), "prompt", "new tab on same origin must see prompt");

    // Closing an emulating tab releases its grant.
    await companion.set_emulation(fresh_id, { location: { latitude: 1, longitude: 2 } });
    assert.equal(await perm(fresh_id), "granted");
    await companion.closeTab(fresh_id);
    await new Promise((r) => setTimeout(r, 300));
    assert.equal(await perm(id), "prompt", "closing the emulating tab must restore prompt");
    await companion.closeTab(id);
  });

  test("AG-CR-115 keeps a shared geolocation grant until the last owned tab on that origin clears it", async () => {
    const perm = async (id: string) => (await companion.evaluatePage(id, "window.read_geo_permission()")).value;
    const tab_a = await companion.openTab({ url: base_url });
    const tab_b = await companion.openTab({ url: base_url });
    const id_a = String(tab_a.targetId);
    const id_b = String(tab_b.targetId);
    await companion.set_emulation(id_a, { location: { latitude: 10, longitude: 10 } });
    await companion.set_emulation(id_b, { location: { latitude: 20, longitude: 20 } });
    assert.equal(await perm(id_a), "granted");

    await companion.set_emulation(id_a, { location: null });
    assert.equal(await perm(id_b), "granted", "tab_b still emulates location on this origin");
    await companion.focusTab(id_b);
    const geo_b = (await companion.evaluatePage(id_b, "window.read_geo()")).value as Record<string, unknown>;
    assert.equal(geo_b.ok, true, JSON.stringify(geo_b));

    await companion.closeTab(id_b);
    await new Promise((r) => setTimeout(r, 300));
    assert.equal(await perm(id_a), "prompt", "last holder closed, permission restored");
    await companion.closeTab(id_a);
  });

  test("AG-CR-115 releases the geolocation grant when the emulating tab navigates to another origin", async () => {
    const perm = async (id: string) => (await companion.evaluatePage(id, "window.read_geo_permission()")).value;
    const tab = await companion.openTab({ url: base_url });
    const id = String(tab.targetId);
    await companion.set_emulation(id, { location: { latitude: 3, longitude: 4 } });
    assert.equal(await perm(id), "granted");
    const other_origin = base_url.replace("127.0.0.1", "localhost");
    await companion.navigateTab(id, other_origin + "/");
    await new Promise((r) => setTimeout(r, 500));
    // Navigation must not grant geolocation on the new origin, and must release the origin left behind.
    assert.equal(await perm(id), "prompt", "new origin must not be auto-granted by navigation");
    await companion.navigateTab(id, base_url + "/");
    await new Promise((r) => setTimeout(r, 500));
    assert.equal(await perm(id), "prompt", "origin left while emulating must not stay granted");
    await companion.set_emulation(id, { location: null });
    assert.equal(await perm(id), "prompt");
    await companion.closeTab(id);
  });

  test("AG-CR-115 rejects offset timezones up front without applying location", async () => {
    const perm = async (id: string) => (await companion.evaluatePage(id, "window.read_geo_permission()")).value;
    const tab = await companion.openTab({ url: base_url });
    const id = String(tab.targetId);
    for (const timezone of ["+01:00", "-05:00"]) {
      await assert.rejects(
        () => companion.set_emulation(id, { location: { latitude: 48.85, longitude: 2.35 }, timezone }),
        /Invalid IANA time zone/,
      );
      assert.equal(await perm(id), "prompt", `${timezone} must not grant geolocation`);
      // A prompt permission means set_emulation did not grant geolocation; do not call
      // getCurrentPosition here, because an unanswered prompt never settles in headless Chromium.
      const tz = (await companion.evaluatePage(id, "Intl.DateTimeFormat().resolvedOptions().timeZone")).value;
      assert.notEqual(tz, "+01:00");
      assert.notEqual(tz, "-05:00");
    }
    const ok = await companion.set_emulation(id, { timezone: "Etc/GMT+5" });
    assert.equal(ok.applied.timezone.status, "applied");
    await companion.set_emulation(id, { reset: true });
    await companion.closeTab(id);
  });

  test("AG-CR-115 revokes geolocation grants when the companion disconnects without stop_browser", async () => {
    const perm = async (c: Companion, id: string) => (await c.evaluatePage(id, "window.read_geo_permission()")).value;
    const tab = await companion.openTab({ url: base_url });
    const id = String(tab.targetId);
    await companion.set_emulation(id, { location: { latitude: 51.5, longitude: -0.12 } });
    assert.equal(await perm(companion, id), "granted");

    await companion.disconnectAll();

    const cfg = loadConfig({}, {
      BROWSER_COMPANION_PROFILE_DIR: profile_dir,
      BROWSER_COMPANION_HEADLESS: "true",
      BCM_TRANSPORT: "port",
    });
    const reconnected = new Companion(cfg);
    try {
      await reconnected.launch();
      assert.equal(await perm(reconnected, id), "prompt", "disconnectAll must restore geolocation to prompt before detaching");
      await reconnected.closeTab(id);
    } finally {
      try { await reconnected.disconnectAll(); } catch {}
      companion = reconnected;
    }
  });


  test("AG-CR-115 revokes persisted geolocation grants after the companion is killed and reconnects", async () => {
    const child_src = `
      import { loadConfig } from ${JSON.stringify(pathToFileURL(path.resolve("dist/src/config.js")).href)};
      import { Companion } from ${JSON.stringify(pathToFileURL(path.resolve("dist/src/companion.js")).href)};
      const cfg = loadConfig({}, { BROWSER_COMPANION_PROFILE_DIR: process.env.BROWSER_COMPANION_PROFILE_DIR, BROWSER_COMPANION_HEADLESS: "true", BCM_TRANSPORT: "port" });
      const companion = new Companion(cfg);
      await companion.launch();
      const tab = await companion.openTab({ url: process.env.BCM_TEST_URL });
      await companion.set_emulation(String(tab.targetId), { location: { latitude: 51.5, longitude: -0.12 } });
      process.stdout.write(JSON.stringify({ id: String(tab.targetId) }) + "\\n");
      setInterval(() => {}, 1000);
    `;
    const child = spawn(process.execPath, ["--input-type=module", "-e", child_src], {
      env: { ...process.env, BROWSER_COMPANION_PROFILE_DIR: profile_dir, BCM_TEST_URL: base_url },
      stdio: ["ignore", "pipe", "pipe"],
    });
    const id = await new Promise<string>((resolve, reject) => {
      let out = "";
      const timer = setTimeout(() => reject(new Error("child companion did not report a tab")), 20000);
      child.stdout.on("data", (chunk) => {
        out += String(chunk);
        const line = out.split("\\n").find((l) => l.startsWith("{"));
        if (!line) return;
        clearTimeout(timer);
        resolve(String(JSON.parse(line).id));
      });
      child.on("exit", (code) => {
        clearTimeout(timer);
        reject(new Error("child companion exited early: " + String(code)));
      });
    });
    child.kill("SIGKILL");
    await new Promise((resolve) => child.on("exit", resolve));

    const cfg = loadConfig({}, {
      BROWSER_COMPANION_PROFILE_DIR: profile_dir,
      BROWSER_COMPANION_HEADLESS: "true",
      BCM_TRANSPORT: "port",
    });
    const reconnected = new Companion(cfg);
    try {
      await reconnected.launch();
      await new Promise((r) => setTimeout(r, 500));
      const state = (await reconnected.evaluatePage(id, "window.read_geo_permission()")).value;
      assert.equal(state, "prompt", "reconnect after a killed companion must restore persisted geolocation grants to prompt");
      await reconnected.closeTab(id);
    } finally {
      try { await reconnected.disconnectAll(); } catch {}
      companion = reconnected;
    }
  });

  test("AG-CR-115 does not resurrect a released shared-origin holder when launch_browser runs again", async () => {
    const perm = async (id: string) => (await companion.evaluatePage(id, "window.read_geo_permission()")).value;
    const tab_a = await companion.openTab({ url: base_url });
    const tab_b = await companion.openTab({ url: base_url });
    const id_a = String(tab_a.targetId);
    const id_b = String(tab_b.targetId);
    await companion.set_emulation(id_a, { location: { latitude: 10, longitude: 10 } });
    await companion.set_emulation(id_b, { location: { latitude: 20, longitude: 20 } });
    assert.equal(await perm(id_b), "granted");

    // Partial release: tab_a stops holding the shared origin while tab_b still does.
    await companion.set_emulation(id_a, { location: null });
    assert.equal(await perm(id_b), "granted", "tab_b still emulates location on this origin");

    await companion.launch();

    await companion.set_emulation(id_b, { location: null });
    assert.equal(await perm(id_b), "prompt", "last live holder cleared after launch_browser, permission must return to prompt");
    await companion.closeTab(id_a);
    await companion.closeTab(id_b);
  });

  test("refuses unowned tabs and privacy-locked tabs", async () => {
    await assert.rejects(
      () => companion.set_emulation("not-an-owned-tab-id", { color_scheme: "dark" }),
      /not owned|No owned tab/i,
    );

    const pw_tab = await companion.openTab({ url: `${base_url}/pw-page` });
    const pw_id = String(pw_tab.targetId);
    await assert.rejects(
      () => companion.set_emulation(pw_id, { color_scheme: "dark" }),
      (err: unknown) => err instanceof PrivacyStandOffError,
    );
    await companion.closeTab(pw_id);
  });
});

const firefox_binary = process.env.BCM_TEST_FIREFOX;

describe("AG-CR-115 live Firefox BiDi emulation", { skip: !firefox_binary }, () => {
  let server: http.Server;
  let base_url = "";
  let profile_dir = "";
  let companion: Companion;

  before(async () => {
    const started = await create_test_server();
    server = started.server;
    base_url = started.base_url;
    profile_dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-emu-ff-"));
    const cfg = loadConfig({ browser: firefox_binary, headless: true, profileDir: profile_dir }, {
      BCM_ALLOWED_BROWSERS: "firefox",
      BCM_TRANSPORT: "port",
    });
    companion = new Companion(cfg);
    await companion.launch();
  });

  // Closing the last Firefox tab stops the empty browser (AG-INC-050). Relaunch on the same
  // profile before each later subtest; an already running browser is reused.
  beforeEach(async () => {
    await companion.launch();
  });

  after(async () => {
    try { await companion.stop(); } catch {}
    server.close();
    try { fs.rmSync(profile_dir, { recursive: true, force: true }); } catch {}
    remove_snap_safe_firefox_profiles([profile_dir]);
  });

  test("applies supported BiDi overrides (location, timezone, language, offline), reports unsupported media features, isolates tabs, and resets", async () => {
    const tab_a = await companion.openTab({ url: base_url });
    const tab_b = await companion.openTab({ url: base_url });
    const id_a = String(tab_a.targetId);
    const id_b = String(tab_b.targetId);

    const baseline_a = (await companion.evaluatePage(id_a, "window.read_env()")).value as Record<string, unknown>;
    const baseline_b = (await companion.evaluatePage(id_b, "window.read_env()")).value as Record<string, unknown>;

    const emu_res = await companion.set_emulation(id_a, {
      location: { latitude: 51.5074, longitude: -0.1278, accuracy: 20 },
      timezone: "America/New_York",
      language: "fr-FR",
      color_scheme: "dark",
      reduced_motion: "reduce",
      offline: true,
    });

    assert.equal(emu_res.applied.location.status, "applied");
    assert.equal(emu_res.applied.timezone.status, "applied");
    assert.equal(emu_res.applied.language.status, "applied");
    assert.equal(emu_res.applied.offline.status, "applied");
    assert.equal(emu_res.applied.color_scheme.status, "unsupported");
    assert.equal(emu_res.applied.reduced_motion.status, "unsupported");
    assert.deepEqual(emu_res.unsupported.sort(), ["color_scheme", "reduced_motion"]);

    const env_a = (await companion.evaluatePage(id_a, "window.read_env()")).value as Record<string, unknown>;
    assert.equal(env_a.timezone, "America/New_York");
    assert.equal(env_a.language, "fr-FR");

    const ping_a_offline = (await companion.evaluatePage(id_a, "window.ping_server()")).value as Record<string, unknown>;
    assert.equal(ping_a_offline.ok, false, "fetch should fail while Firefox tab_a is offline");

    // Per-tab isolation on Firefox
    const env_b = (await companion.evaluatePage(id_b, "window.read_env()")).value as Record<string, unknown>;
    assert.equal(env_b.timezone, baseline_b.timezone);
    assert.equal(env_b.language, baseline_b.language);
    const ping_b_online = (await companion.evaluatePage(id_b, "window.ping_server()")).value as Record<string, unknown>;
    assert.equal(ping_b_online.ok, true, "Firefox tab_b must stay online");

    // Reset all overrides on tab_a
    const reset_res = await companion.set_emulation(id_a, { reset: true });
    assert.equal(reset_res.reset, true);
    assert.deepEqual(reset_res.active, {});

    const env_a_reset = (await companion.evaluatePage(id_a, "window.read_env()")).value as Record<string, unknown>;
    assert.equal(env_a_reset.timezone, baseline_a.timezone);
    assert.equal(env_a_reset.language, baseline_a.language);
    const ping_a_reset = (await companion.evaluatePage(id_a, "window.ping_server()")).value as Record<string, unknown>;
    assert.equal(ping_a_reset.ok, true, "Firefox fetch should succeed after reset");

    await companion.closeTab(id_a);
    await companion.closeTab(id_b);
  });


  test("Firefox: geolocation permission is not left granted after location emulation is cleared", async () => {
    const perm = async (id: string) => (await companion.evaluatePage(id, "window.read_geo_permission()")).value;
    const tab = await companion.openTab({ url: base_url });
    const id = String(tab.targetId);
    const before_perm = await perm(id);
    await companion.set_emulation(id, { location: { latitude: 51.5, longitude: -0.12 } });
    const during_perm = await perm(id);
    await companion.set_emulation(id, { location: null });
    const after_clear = await perm(id);
    await companion.set_emulation(id, { location: { latitude: 51.5, longitude: -0.12 } });
    await companion.set_emulation(id, { reset: true });
    const after_reset = await perm(id);
    assert.notEqual(after_clear, "granted", `Firefox permission after location: null (before=${before_perm}, during=${during_perm})`);
    assert.notEqual(after_reset, "granted", `Firefox permission after reset (before=${before_perm}, during=${during_perm})`);

    for (const timezone of ["+01:00", "-05:00"]) {
      await assert.rejects(
        () => companion.set_emulation(id, { location: { latitude: 48.85, longitude: 2.35 }, timezone }),
        /Invalid IANA time zone/,
      );
    }
    await companion.closeTab(id);
  });

  test("Firefox: disconnectAll without stop_browser does not leave geolocation granted", async () => {
    const perm = async (c: Companion, id: string) => (await c.evaluatePage(id, "window.read_geo_permission()")).value;
    const tab = await companion.openTab({ url: base_url });
    const id = String(tab.targetId);
    await companion.set_emulation(id, { location: { latitude: 51.5, longitude: -0.12 } });
    await companion.disconnectAll();

    const cfg = loadConfig({ browser: firefox_binary, headless: true, profileDir: profile_dir }, {
      BCM_ALLOWED_BROWSERS: "firefox",
      BCM_TRANSPORT: "port",
    });
    const reconnected = new Companion(cfg);
    try {
      await reconnected.launch();
      assert.notEqual(await perm(reconnected, id), "granted", "Firefox geolocation must not stay granted after disconnectAll");
      await reconnected.closeTab(id);
    } finally {
      try { await reconnected.disconnectAll(); } catch {}
      companion = reconnected;
    }
  });
});
