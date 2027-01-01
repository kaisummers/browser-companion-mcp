import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { loadConfig } from "../src/config.js";
import { Companion } from "../src/companion.js";
import {
  get_gnome_helper_version_os,
  parse_set_window_stack_reply,
  set_window_stack_os,
  type OsStackOptions,
} from "../src/window-focus.js";

const WAYLAND_ENV = { XDG_SESSION_TYPE: "wayland", WAYLAND_DISPLAY: "wayland-0" };

function build_mock_companion(opts: {
  platform?: NodeJS.Platform;
  env?: NodeJS.ProcessEnv;
  keep_windows_behind_os?: (pid: number | undefined, ms: number) => Promise<boolean>;
  set_window_stack_os?: (stack_opts: OsStackOptions) => Promise<any>;
  shared_personal_tab?: boolean;
}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-stack-"));
  const set_bounds_calls: Array<{ windowId: number; state?: string }> = [];
  const targets: Array<{ targetId: string; type: string; title: string; url: string }> = [
    { targetId: "PERSONAL-1", type: "page", title: "Personal Tab", url: "https://example.org/" },
  ];
  const win_of: Record<string, number> = { "PERSONAL-1": 100 };
  const win_states: Record<number, string> = { 100: "normal", 200: "normal" };
  let next_seq = 1;

  const client = {
    protocol: "cdp" as const,
    on() {},
    onEvent() {},
    async send(method: string, params: Record<string, any> = {}) {
      if (method === "DOM.getDocument") return { root: { nodeType: 9, localName: "#document", childNodeCount: 0, children: [] } };
      if (method === "Page.getFrameTree") return { frameTree: { frame: { id: "mock-frame", url: "https://example.com/" }, childFrames: [] } };
      if (method === "Target.getTargets") return { targetInfos: targets };
      if (method === "Target.createTarget") {
        const id = "OWNED-" + next_seq++;
        const win_id = opts.shared_personal_tab ? 100 : 200 + next_seq;
        targets.push({ targetId: id, type: "page", title: "Agent Page " + id, url: params.url ?? "about:blank" });
        win_of[id] = win_id;
        win_states[win_id] = "normal";
        return { targetId: id };
      }
      if (method === "Target.attachToTarget") return { sessionId: "S-" + params.targetId };
      if (method === "Browser.getWindowForTarget") {
        const w = win_of[params.targetId];
        return { windowId: w, bounds: { windowState: win_states[w] ?? "normal" } };
      }
      if (method === "Browser.getWindowBounds") {
        return { bounds: { windowState: win_states[params.windowId] ?? "normal" } };
      }
      if (method === "Browser.setWindowBounds") {
        set_bounds_calls.push({ windowId: params.windowId, state: params.bounds?.windowState });
        if (params.bounds?.windowState) win_states[params.windowId] = params.bounds.windowState;
        return {};
      }
      if (method === "Runtime.evaluate") {
        const expr = String(params.expression ?? "");
        if (expr.includes("document.readyState")) {
          return { result: { value: { ready: "complete", href: "https://example.com/" } } };
        }
        if (expr.includes("__bcmTitleGuard")) {
          return { result: { value: expr.includes("document_id: typeof performance") ? { value: "[Agent] Example", document_id: 1 } : "[Agent] Example" } };
        }
        return { result: { value: { reason: null } } };
      }
      return {};
    },
    close() {},
  };

  const handle = { port: 9222, pid: 43210, browser: "Chrome/159", client, attached: false, protocol: "cdp" as const };
  const mgr = {
    profileDir: dir,
    readMarker: () => ({
      port: 9222,
      pid: 43210,
      profileDir: dir,
      startedAt: new Date().toISOString(),
      browserBin: "/usr/bin/brave-browser",
      protocol: "cdp" as const,
    }),
    findRunning: async () => ({
      port: 9222,
      pid: 43210,
      profileDir: dir,
      startedAt: new Date().toISOString(),
      browserBin: "/usr/bin/brave-browser",
      protocol: "cdp" as const,
    }),
    connect: async () => handle,
    getStarterTargetIds: () => [],
    clearStarterTargetIds: () => {},
  } as any;

  const companion = new Companion(loadConfig({ profileDir: dir, port: 0, tabGroups: false }), {
    primaryManager: mgr,
    primaryBrowserKey: "brave",
    platform: opts.platform ?? "linux",
    env: opts.env ?? WAYLAND_ENV,
    keep_windows_behind_os: opts.keep_windows_behind_os,
    set_window_stack_os: opts.set_window_stack_os,
  });

  return {
    companion,
    dir,
    targets,
    win_of,
    win_states,
    set_bounds_calls,
    cleanup: () => fs.rmSync(dir, { recursive: true, force: true }),
  };
}

test("parse_set_window_stack_reply parses GVariant tuples cleanly", () => {
  assert.deepEqual(parse_set_window_stack_reply("(true, 2, 5, 'My Window')"), {
    applied: true,
    position: 2,
    total: 5,
    matched_title: "My Window",
  });
  assert.deepEqual(parse_set_window_stack_reply("(true, int32 0, int32 3, 'Kai\\'s Tab')"), {
    applied: true,
    position: 0,
    total: 3,
    matched_title: "Kai's Tab",
  });
  assert.deepEqual(parse_set_window_stack_reply("(false, -1, 0, '')"), {
    applied: false,
    position: -1,
    total: 0,
    matched_title: "",
  });
  assert.equal(parse_set_window_stack_reply("garbage"), null);
});

test("get_gnome_helper_version_os parses version on Linux Wayland and returns 0 elsewhere", async () => {
  const ok_exec = async () => ({ stdout: "('3',)", stderr: "" });
  assert.equal(await get_gnome_helper_version_os({ platform: "linux", env: WAYLAND_ENV, exec: ok_exec }), 3);
  assert.equal(await get_gnome_helper_version_os({ platform: "linux", env: { XDG_SESSION_TYPE: "x11" }, exec: ok_exec }), 0);
  assert.equal(await get_gnome_helper_version_os({ platform: "darwin", env: {}, exec: ok_exec }), 0);
  const fail_exec = async () => { throw new Error("no helper"); };
  assert.equal(await get_gnome_helper_version_os({ platform: "linux", env: WAYLAND_ENV, exec: fail_exec }), 0);
});

test("set_window_stack_os calls SetWindowStack over D-Bus, respects privacy lock, and handles fallbacks", async () => {
  const calls: string[][] = [];
  const exec_reply = (reply: string | Error) => async (_file: string, args: string[]) => {
    calls.push(args);
    if (reply instanceof Error) throw reply;
    return { stdout: reply, stderr: "" };
  };

  const bottom_res = await set_window_stack_os({
    pid: 4242,
    title: "Agent Page",
    depth: "bottom",
    platform: "linux",
    env: WAYLAND_ENV,
    exec: exec_reply("(true, 3, 4, 'Agent Page')"),
  });
  assert.equal(bottom_res.supported, true);
  assert.equal(bottom_res.applied, true);
  assert.equal(bottom_res.stack_position, 3);
  assert.equal(bottom_res.stack_total, 4);
  assert.equal(bottom_res.pinned_bottom, true);
  assert.deepEqual(calls[0].slice(-4), [
    "org.gnome.Shell.Extensions.BrowserCompanionFocus.SetWindowStack",
    "4242",
    "''",
    "'bottom'",
  ]);

  // Privacy lock must suppress title hint
  await set_window_stack_os({
    pid: 4242,
    title: "Secret Bank Login",
    depth: 1,
    privacy_locked: true,
    platform: "linux",
    env: WAYLAND_ENV,
    exec: exec_reply("(true, 1, 4, '')"),
  });
  assert.deepEqual(calls[1].slice(-4), [
    "org.gnome.Shell.Extensions.BrowserCompanionFocus.SetWindowStack",
    "4242",
    "''",
    "'1'",
  ]);

  // Missing / old helper returns unsupported
  const missing = await set_window_stack_os({
    pid: 4242,
    depth: "bottom",
    platform: "linux",
    env: WAYLAND_ENV,
    exec: exec_reply(new Error("UnknownMethod")),
  });
  assert.equal(missing.supported, false);
  assert.equal(missing.applied, false);
  assert.equal(missing.reason, "os_helper_unavailable");

  // Off Wayland never invokes gdbus
  const count_before = calls.length;
  const x11_res = await set_window_stack_os({
    pid: 4242,
    depth: "top",
    platform: "linux",
    env: { XDG_SESSION_TYPE: "x11" },
    exec: exec_reply("(true, 0, 2, '')"),
  });
  assert.equal(x11_res.supported, false);
  assert.equal(x11_res.reason, "not_gnome_wayland");
  assert.equal(calls.length, count_before);

  // Invalid depth rejected cleanly
  const bad = await set_window_stack_os({
    pid: 4242,
    depth: -1,
    platform: "linux",
    env: WAYLAND_ENV,
    exec: exec_reply("(true, 0, 2, '')"),
  });
  assert.equal(bad.applied, false);
  assert.equal(bad.reason, "invalid_depth");
});

test("openTab background places window at bottom_of_stack without minimising when GNOME helper is active", async () => {
  const behind_calls: Array<{ pid: number | undefined; ms: number }> = [];
  const ctx = build_mock_companion({
    platform: "linux",
    env: WAYLAND_ENV,
    keep_windows_behind_os: async (pid, ms) => {
      behind_calls.push({ pid, ms });
      return true;
    },
  });
  try {
    const tab = (await ctx.companion.openTab({
      url: "https://example.com/",
      newWindow: true,
      focusMode: "background",
    })) as any;

    assert.equal(tab.focusMode, "background");
    assert.equal(tab.window_placement, "bottom_of_stack");
    assert.equal(tab.background_fallback, false);
    assert.equal(tab.background_fallback_reason, undefined);
    assert.equal(ctx.set_bounds_calls.length, 0, "must not minimize when bottom-of-stack helper is active");
    assert.deepEqual(behind_calls, [
      { pid: 43210, ms: 10_000 },
      { pid: 43210, ms: 0 },
    ]);
  } finally {
    ctx.cleanup();
  }
});

test("openTab background falls back to minimising and reports it when GNOME helper is unavailable", async () => {
  const ctx_wayland = build_mock_companion({
    platform: "linux",
    env: WAYLAND_ENV,
    keep_windows_behind_os: async () => false,
  });
  try {
    const tab = (await ctx_wayland.companion.openTab({
      url: "https://example.com/",
      newWindow: true,
      focusMode: "background",
    })) as any;

    assert.equal(tab.window_placement, "minimized_fallback");
    assert.equal(tab.background_fallback, true);
    assert.equal(tab.background_fallback_reason, "gnome_helper_unavailable");
    assert.ok(ctx_wayland.set_bounds_calls.some((c) => c.state === "minimized"));
  } finally {
    ctx_wayland.cleanup();
  }

  const ctx_mac = build_mock_companion({
    platform: "darwin",
    env: {},
    keep_windows_behind_os: async () => false,
  });
  try {
    const tab = (await ctx_mac.companion.openTab({
      url: "https://example.com/",
      newWindow: true,
      focusMode: "background",
    })) as any;

    assert.equal(tab.window_placement, "minimized_fallback");
    assert.equal(tab.background_fallback, true);
    assert.equal(tab.background_fallback_reason, "not_gnome_wayland");
  } finally {
    ctx_mac.cleanup();
  }
});

test("set_window_stack sets arbitrary depth on owned windows, enforces ownership, and falls back for bottom", async () => {
  const stack_calls: OsStackOptions[] = [];
  const ctx = build_mock_companion({
    keep_windows_behind_os: async () => true,
    set_window_stack_os: async (opts) => {
      stack_calls.push(opts);
      const pos = opts.depth === "top" ? 0 : opts.depth === "bottom" ? 3 : Number(opts.depth);
      return {
        supported: true,
        applied: true,
        method: "gnome-shell-dbus",
        stack_position: pos,
        stack_total: 4,
        pinned_bottom: opts.depth === "bottom",
        matched_title: opts.title ?? "",
      };
    },
  });
  try {
    const tab = (await ctx.companion.openTab({ url: "https://example.com/", newWindow: true })) as any;

    const top_res = (await ctx.companion.set_window_stack(tab.targetId, { depth: "top" })) as any;
    assert.equal(top_res.applied, true);
    assert.equal(top_res.stack_position, 0);
    assert.equal(top_res.pinned_bottom, false);
    assert.equal(top_res.window_placement, "top_of_stack");

    const mid_res = (await ctx.companion.set_window_stack(tab.targetId, { depth: 2 })) as any;
    assert.equal(mid_res.applied, true);
    assert.equal(mid_res.stack_position, 2);
    assert.equal(mid_res.stack_total, 4);
    assert.equal(mid_res.window_placement, "stacked");

    const bot_res = (await ctx.companion.set_window_stack(tab.targetId, { depth: "bottom" })) as any;
    assert.equal(bot_res.applied, true);
    assert.equal(bot_res.stack_position, 3);
    assert.equal(bot_res.pinned_bottom, true);
    assert.equal(bot_res.window_placement, "bottom_of_stack");

    // Refuses unowned tab
    await assert.rejects(() => ctx.companion.set_window_stack("PERSONAL-1", { depth: "top" }), /not owned/i);

    // Refuses invalid depth
    await assert.rejects(() => ctx.companion.set_window_stack(tab.targetId, { depth: -1 as any }), /depth must be/i);
  } finally {
    ctx.cleanup();
  }

  // Refuses a window that also holds an unowned/personal tab (same ownership rule as setWindowBounds)
  const shared_ctx = build_mock_companion({
    shared_personal_tab: true,
    keep_windows_behind_os: async () => true,
    set_window_stack_os: async () => ({
      supported: true,
      applied: true,
      method: "gnome-shell-dbus",
      stack_position: 0,
      stack_total: 2,
      pinned_bottom: false,
    }),
  });
  try {
    const shared_tab = (await shared_ctx.companion.openTab({ url: "https://example.com/", newWindow: true })) as any;
    await assert.rejects(
      () => shared_ctx.companion.set_window_stack(shared_tab.targetId, { depth: "bottom" }),
      /also holds a tab the companion does not own/i,
    );
  } finally {
    shared_ctx.cleanup();
  }

  // Fallback when OS helper is unavailable: "bottom" minimizes, numeric depth reports unsupported without minimizing
  const fallback_ctx = build_mock_companion({
    keep_windows_behind_os: async () => true,
    set_window_stack_os: async () => ({
      supported: false,
      applied: false,
      method: "gnome-shell-dbus",
      stack_position: null,
      stack_total: null,
      pinned_bottom: false,
      reason: "os_helper_unavailable",
    }),
  });
  try {
    const tab = (await fallback_ctx.companion.openTab({ url: "https://example.com/", newWindow: true })) as any;

    const mid_res = (await fallback_ctx.companion.set_window_stack(tab.targetId, { depth: 1 })) as any;
    assert.equal(mid_res.applied, false);
    assert.equal(mid_res.supported, false);
    assert.equal(fallback_ctx.set_bounds_calls.length, 0);

    const bot_res = (await fallback_ctx.companion.set_window_stack(tab.targetId, { depth: "bottom" })) as any;
    assert.equal(bot_res.applied, true);
    assert.equal(bot_res.supported, false);
    assert.equal(bot_res.window_placement, "minimized_fallback");
    assert.equal(bot_res.background_fallback, true);
    assert.ok(fallback_ctx.set_bounds_calls.some((c) => c.state === "minimized"));
  } finally {
    fallback_ctx.cleanup();
  }
});

test("bundled GNOME helper metadata and extension.js expose v4 PID-only matching, unpin-on-focus, and SetWindowStack", () => {
  const ext_dir = path.join(process.cwd(), "gnome-extension", "browser-companion-focus@ksdm");
  const meta = JSON.parse(fs.readFileSync(path.join(ext_dir, "metadata.json"), "utf8"));
  const src = fs.readFileSync(path.join(ext_dir, "extension.js"), "utf8");

  assert.equal(meta.version, 7);
  assert.ok(src.includes("Ping() {\n    return '7';\n  }"));
  assert.ok(src.includes("_on_focus_changed"), "AG-INC-021: unpins window when user focuses it");
  assert.ok(src.includes("GLib.idle_add"), "AG-INC-021: defers restack check on idle");
  assert.ok(src.includes("_consume_arm"), "AG-INC-021: disarms KeepBehind after catching companion window");
  assert.ok(!src.includes("Title hint substring match (attached browsers"), "AG-INC-020: title-only fallback removed");
  assert.match(src, /<method name="SetWindowStack">/);
  assert.ok(src.includes("SetWindowStack(pid, titleHint, depth)"));
  assert.ok(src.includes("connect('restacked'"));
  assert.match(src, /_pinned_bottom/);
  assert.match(src, /_enforce_pinned_bottom/);
  assert.match(src, /sort_windows_by_stacking/);
});
