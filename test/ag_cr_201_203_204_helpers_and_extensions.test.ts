/**
 * Automated verification for:
 * - AG-CR-201: GNOME Focus Helper v6 runtime version check & upgrade warning in browser_status and open_tab.
 * - AG-CR-203: Headless focus_tab never calls OS window-raise and always returns windowRaised: false.
 * - AG-CR-204: Bundled extension version reporting, host-vs-extension version-match check, pinned ID preservation,
 *   and scripts/pack-extensions.mjs bundle verification.
 */
import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { PassThrough } from "node:stream";
import { Companion } from "../src/companion.js";
import { loadConfig } from "../src/config.js";
import { bundled_gnome_helper_version, check_gnome_helper_status } from "../src/gnome-helper.js";
import {
  NativeIpcServer,
  NativeMessagingHost,
  derive_chromium_extension_id_from_key,
  encode_native_message,
} from "../src/native_messaging_host.js";
import { UserBrowserSessionManager } from "../src/user_browser_session.js";

const EXPECTED_PINNED_USB_ID = "phphcmpmnkimbbbcagdljajjfmmhanfp";

test("AG-CR-201: check_gnome_helper_status detects outdated (< bundled), current (== bundled), unavailable (0), and non-Wayland", async () => {
  const bundled = bundled_gnome_helper_version();
  assert.ok(bundled >= 6, `expected bundled GNOME helper >= 6, got ${bundled}`);

  const wayland_env = { XDG_SESSION_TYPE: "wayland", WAYLAND_DISPLAY: "wayland-0" };

  // Outdated (v3 < v6)
  const outdated = await check_gnome_helper_status({
    platform: "linux",
    env: wayland_env,
    get_version: async () => 3,
  });
  assert.equal(outdated.applicable, true);
  assert.equal(outdated.installed_version, 3);
  assert.equal(outdated.bundled_version, bundled);
  assert.equal(outdated.up_to_date, false);
  assert.ok(outdated.upgrade_warning?.includes("install-gnome-helper"));
  assert.ok(outdated.upgrade_warning?.includes("log out and back in"));

  // Current (v6 == v6)
  const current = await check_gnome_helper_status({
    platform: "linux",
    env: wayland_env,
    get_version: async () => bundled,
  });
  assert.equal(current.applicable, true);
  assert.equal(current.up_to_date, true);
  assert.equal(current.upgrade_warning, undefined);

  // Unavailable (0)
  const missing = await check_gnome_helper_status({
    platform: "linux",
    env: wayland_env,
    get_version: async () => 0,
  });
  assert.equal(missing.applicable, true);
  assert.equal(missing.installed_version, 0);
  assert.equal(missing.up_to_date, false);
  assert.ok(missing.upgrade_warning?.includes("install-gnome-helper"));

  // Non-Wayland (macOS / X11)
  const non_wayland = await check_gnome_helper_status({
    platform: "darwin",
    env: {},
    get_version: async () => 0,
  });
  assert.equal(non_wayland.applicable, false);
  assert.equal(non_wayland.up_to_date, true);
});

test("AG-CR-201 + AG-CR-203: browser_status/open_tab surface outdated GNOME helper warning and headless focus_tab never calls OS window-raise", async (t) => {
  const chrome = ["/usr/bin/google-chrome", "/usr/bin/chromium", "/usr/bin/chromium-browser"].find((p) => fs.existsSync(p));
  if (!chrome) {
    t.skip("Chromium binary not found");
    return;
  }

  const prof = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-ag-cr-201-203-"));
  const srv = http.createServer((_req, res) => {
    res.writeHead(200, { "content-type": "text/html" });
    res.end("<!doctype html><title>Headless Focus</title><h1>OK</h1>");
  });
  await new Promise<void>((resolve) => srv.listen(0, "127.0.0.1", () => resolve()));
  const url = `http://127.0.0.1:${(srv.address() as { port: number }).port}/`;

  let os_raise_calls = 0;
  const wayland_env = { ...process.env, XDG_SESSION_TYPE: "wayland", WAYLAND_DISPLAY: "wayland-0" };
  const comp = new Companion(loadConfig({ browser: chrome, profileDir: prof, headless: true, port: 0 }), {
    platform: "linux",
    env: wayland_env,
    getGnomeHelperVersionOs: async () => 3,
    raiseWindowOs: async () => {
      os_raise_calls += 1;
      return { attempted: true, raised: true, method: "gnome-shell-dbus" };
    },
  });

  try {
    await comp.launch();
    const st = (await comp.status()) as {
      gnome_helper: { installed_version: number; up_to_date: boolean; upgrade_warning?: string };
      extensions: { tab_groups: { bundled_version: string }; gnome_focus_helper: { installed_version: number } };
    };
    assert.equal(st.gnome_helper.installed_version, 3);
    assert.equal(st.gnome_helper.up_to_date, false);
    assert.ok(st.gnome_helper.upgrade_warning?.includes("install-gnome-helper"));
    assert.equal(st.extensions.tab_groups.bundled_version, "0.5.0");
    assert.equal(st.extensions.gnome_focus_helper.installed_version, 3);

    const opened = (await comp.openTab({ url, focus: false })) as { targetId: string; gnome_helper_warning?: string };
    assert.ok(opened.gnome_helper_warning?.includes("install-gnome-helper"), "open_tab must warn on outdated GNOME helper");

    // AG-CR-203: headless focus_tab MUST NOT invoke raiseWindowOs and MUST return windowRaised: false.
    const focused = (await comp.focusTab(opened.targetId)) as {
      focused: boolean;
      windowRaised: boolean;
      raiseMethod: string;
    };
    assert.equal(os_raise_calls, 0, "headless focus_tab must never call OS window-raise");
    assert.equal(focused.focused, true);
    assert.equal(focused.windowRaised, false);
    assert.equal(focused.raiseMethod, "headless");
  } finally {
    await comp.stop().catch(() => {});
    await comp.disconnectAll().catch(() => {});
    srv.close();
    fs.rmSync(prof, { recursive: true, force: true });
  }
});

test("AG-CR-204: User Session Bridge keeps pinned ID, reports extension-vs-host version match/mismatch, and pack-extensions builds verified bundles", async () => {
  // 1. Pinned extension ID check
  const usb_manifest = JSON.parse(
    fs.readFileSync(path.resolve("extension/user-session-bridge/manifest.json"), "utf8"),
  ) as { key: string; version: string };
  assert.equal(derive_chromium_extension_id_from_key(usb_manifest.key), EXPECTED_PINNED_USB_ID);

  // 2. Native host version-match and version-mismatch reporting
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-ag-cr-204-"));
  const prof = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-ag-cr-204-prof-"));
  const ext_in = new PassThrough();
  const ext_out = new PassThrough();
  const manager = new UserBrowserSessionManager({ deny_sites: [] });
  const host = new NativeMessagingHost({ input: ext_in, output: ext_out, manager, host_version: "0.5.0" });
  host.start();
  host.configure_deny_sites([]);
  const ipc = new NativeIpcServer(tmp, "default");
  await ipc.start((msg, auth_ctx) => host.handle_mcp_ipc_request(msg, auth_ctx));
  const comp = new Companion(loadConfig({ profileDir: prof }), {
    env: { ...process.env, BCM_USER_SESSION_IPC_DIR: tmp },
  });

  try {
    // Send mismatched extension version in host_hello
    ext_in.write(encode_native_message({ type: "host_hello", extension_version: "0.1.0" }));
    await new Promise((r) => setTimeout(r, 25));
    const mismatch = await comp.get_user_browser_session_status();
    assert.equal(mismatch.host_version, "0.5.0");
    assert.equal(mismatch.extension_version, "0.1.0");
    assert.equal(mismatch.version_match, false);
    assert.ok(mismatch.version_warning?.includes("0.1.0"));

    // Send matching extension version in host_hello
    ext_in.write(encode_native_message({ type: "host_hello", extension_version: "0.5.0" }));
    await new Promise((r) => setTimeout(r, 25));
    const matched = await comp.get_user_browser_session_status();
    assert.equal(matched.version_match, true);
    assert.equal(matched.version_warning, undefined);

    // 3. Run scripts/pack-extensions.mjs into a temp dir and verify outputs + manifest
    const out_dir = path.join(tmp, "packed");
    execFileSync(process.execPath, [path.resolve("scripts/pack-extensions.mjs"), "--out-dir", out_dir]);
    const summary = JSON.parse(fs.readFileSync(path.join(out_dir, "extensions-manifest.json"), "utf8")) as {
      extensions: Array<{ name: string; version: string; pinned_extension_id?: string; file: string; sha256: string }>;
    };
    assert.equal(summary.extensions.length, 3);
    const usb = summary.extensions.find((e) => e.name === "user-session-bridge");
    assert.equal(usb?.pinned_extension_id, EXPECTED_PINNED_USB_ID);
    for (const ext of summary.extensions) {
      assert.equal(fs.existsSync(path.join(out_dir, ext.file)), true, `missing packed file ${ext.file}`);
      assert.match(ext.sha256, /^[0-9a-f]{64}$/);
    }
  } finally {
    await comp.disconnectAll();
    await ipc.stop();
    await host.close();
    fs.rmSync(tmp, { recursive: true, force: true });
    fs.rmSync(prof, { recursive: true, force: true });
  }
});
