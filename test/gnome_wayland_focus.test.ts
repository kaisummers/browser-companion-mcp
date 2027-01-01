// AG-INC-047: on GNOME Wayland, foreground open_tab and focus_tab must ask the GNOME Shell Focus Helper
// to activate the browser window; background opens must never do so. Helper v6 falls back to the browser
// WM_CLASS for ActivateWindow only when pid is 0 and the hint is an exact allowlisted lowercase browser
// token, never by title or substring, never after a non-zero pid misses, and never returns a window title.
// SetWindowStack stays PID-only.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { Companion } from "../src/companion.js";
import { loadConfig } from "../src/config.js";
import { raiseBrowserWindowOs } from "../src/window-focus.js";

const wayland_env = { XDG_SESSION_TYPE: "wayland", WAYLAND_DISPLAY: "wayland-0" };
const activate_method = "org.gnome.Shell.Extensions.BrowserCompanionFocus.ActivateWindow";

type gdbus_call = { file: string; args: string[] };

function make_tmp_dir(): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), "bcm-gnome-focus-"));
}

/** Records gdbus calls; ActivateWindow replies with the given outcome, notifications succeed. */
function make_exec(calls: gdbus_call[], activate_reply: (args: string[]) => string) {
  return async (file: string, args: string[]) => {
    calls.push({ file, args });
    if (args.includes(activate_method)) return { stdout: activate_reply(args), stderr: "" };
    return { stdout: "(uint32 1,)\n", stderr: "" };
  };
}

function activate_calls(calls: gdbus_call[]): gdbus_call[] {
  return calls.filter((c) => c.args.includes(activate_method));
}

/** (pid, hint) pair passed to ActivateWindow. */
function activate_args(call: gdbus_call): { pid: string; hint: string } {
  const i = call.args.indexOf(activate_method);
  return { pid: call.args[i + 1], hint: call.args[i + 2] };
}

interface mock_browser {
  comp: Companion;
  dir: string;
  targets: Array<{ targetId: string; type: string; title: string; url: string }>;
}

function make_mock_companion(opts: {
  browser_key: "brave" | "chrome" | "chromium" | "firefox";
  pid?: number;
  calls: gdbus_call[];
  activate_reply?: (args: string[]) => string;
  tack?: boolean;
}): mock_browser {
  const dir = make_tmp_dir();
  const bin = { brave: "/usr/bin/brave-browser", chrome: "/usr/bin/google-chrome", chromium: "/usr/bin/chromium", firefox: "/usr/bin/firefox" }[opts.browser_key];
  const targets: mock_browser["targets"] = [];
  const win_of = new Map<string, number>();
  let next_window = 500;
  let counter = 0;
  const client = {
    protocol: "cdp" as const,
    isClosed: false,
    onEvent: () => () => {},
    async send(method: string, params: any = {}) {
      if (method === "Target.getTargets") return { targetInfos: targets.map((t) => ({ ...t })) };
      if (method === "Target.createTarget") {
        counter++;
        const id = "T-" + counter;
        targets.push({ targetId: id, type: "page", title: "Example Domain", url: params.url });
        if (params.newWindow || win_of.size === 0) next_window++;
        win_of.set(id, params.newWindow ? next_window : ([...win_of.values()][0] ?? next_window));
        return { targetId: id };
      }
      if (method === "Target.attachToTarget") return { sessionId: "S-" + params.targetId };
      if (method === "Browser.getWindowForTarget") {
        const w = win_of.get(params.targetId) ?? 500;
        return { windowId: w, bounds: { windowState: "normal" } };
      }
      if (method === "Browser.getWindowBounds") return { bounds: { windowState: "normal" } };
      if (method === "Runtime.evaluate") {
        const expr = String(params.expression ?? "");
        if (expr.includes("document.readyState")) return { result: { value: { ready: "complete", href: "https://example.com/" } } };
        if (expr.includes("__bcmTitleGuard")) return { result: { value: "Example Domain" } };
        if (expr.includes("visibilityState")) return { result: { value: { visibilityState: "visible", hasFocus: true } } };
        return { result: { value: { reason: null } } };
      }
      return {};
    },
    close() {},
  };
  const marker = () => ({ port: 9222, ...(opts.pid !== undefined ? { pid: opts.pid } : {}), profileDir: dir, startedAt: new Date().toISOString(), browserBin: bin, protocol: "cdp" as const });
  const handle = { port: 9222, ...(opts.pid !== undefined ? { pid: opts.pid } : {}), browser: "Chrome/159", client, attached: false, protocol: "cdp" as const };
  const mgr = {
    profileDir: dir,
    readMarker: marker,
    findRunning: async () => marker(),
    connect: async () => handle,
    launch: async () => handle,
    getStarterTargetIds: () => [],
    clearStarterTargetIds: () => {},
  } as any;
  const exec = make_exec(opts.calls, opts.activate_reply ?? (() => "(true, 'Example Domain')\n"));
  const comp = new Companion(loadConfig({ profileDir: dir, port: 0, tabGroups: false, ...(opts.tack ? { tack: true } : {}) }), {
    primaryManager: mgr,
    primaryBrowserKey: opts.browser_key,
    platform: "linux",
    env: wayland_env,
    keep_windows_behind_os: async () => true,
    raiseWindowOs: (raise_opts) => raiseBrowserWindowOs({ ...raise_opts, exec: exec as any }),
  });
  return { comp, dir, targets };
}

test("gnome_wayland_focus: foreground open_tab of a new window calls ActivateWindow with the browser pid", async () => {
  const calls: gdbus_call[] = [];
  const { comp, dir } = make_mock_companion({ browser_key: "brave", pid: 4101, calls });
  try {
    const opened = (await comp.openTab({ url: "https://example.com/", newWindow: true, focusMode: "foreground" })) as any;
    const acts = activate_calls(calls);
    assert.ok(acts.length >= 1, "foreground new window must call ActivateWindow");
    assert.equal(activate_args(acts[0]).pid, "4101");
    assert.equal(acts[0].file, "/usr/bin/gdbus");
    assert.equal(opened.window_raised, true);
    assert.equal(opened.raise_method, "gnome-shell-dbus");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("gnome_wayland_focus: foreground open_tab of a new tab in an existing window calls ActivateWindow", async () => {
  const calls: gdbus_call[] = [];
  const { comp, dir } = make_mock_companion({ browser_key: "brave", pid: 4102, calls, tack: true });
  try {
    await comp.openTab({ url: "https://example.com/first", focusMode: "background" });
    calls.length = 0;
    const opened = (await comp.openTab({ url: "https://example.com/second", focusMode: "foreground" })) as any;
    assert.equal(opened.newWindow, false, "tack keeps the new tab in the existing window");
    const acts = activate_calls(calls);
    assert.ok(acts.length >= 1, "foreground tab in an existing window must call ActivateWindow");
    assert.equal(activate_args(acts[0]).pid, "4102");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("gnome_wayland_focus: focus_tab calls ActivateWindow", async () => {
  const calls: gdbus_call[] = [];
  const { comp, dir } = make_mock_companion({ browser_key: "brave", pid: 4103, calls });
  try {
    const opened = (await comp.openTab({ url: "https://example.com/", newWindow: true, focusMode: "background" })) as any;
    calls.length = 0;
    const focused = (await comp.focusTab(opened.targetId)) as any;
    const acts = activate_calls(calls);
    assert.ok(acts.length >= 1, "focus_tab must call ActivateWindow");
    assert.equal(activate_args(acts[0]).pid, "4103");
    assert.equal(focused.windowRaised, true);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("gnome_wayland_focus: background open_tab never calls ActivateWindow", async () => {
  const calls: gdbus_call[] = [];
  const { comp, dir } = make_mock_companion({ browser_key: "brave", pid: 4104, calls, tack: true });
  try {
    await comp.openTab({ url: "https://example.com/", newWindow: true, focusMode: "background" });
    await comp.openTab({ url: "https://example.com/bg", focusMode: "background" });
    await comp.openTab({ url: "https://example.com/default" });
    assert.equal(activate_calls(calls).length, 0, "background opens must never activate a window");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

for (const browser_key of ["brave", "chrome", "chromium", "firefox"] as const) {
  test("gnome_wayland_focus: unknown pid (0) sends pid 0 with only the exact " + browser_key + " token", async () => {
    const calls: gdbus_call[] = [];
    const exec = make_exec(calls, () => "(true, 'token')\n");
    const res = await raiseBrowserWindowOs({ browserKey: browser_key, title: "Example Domain", platform: "linux", env: wayland_env, exec: exec as any });
    assert.equal(res.raised, true);
    const acts = activate_calls(calls).map(activate_args);
    assert.ok(acts.length >= 1);
    for (const a of acts) assert.deepEqual(a, { pid: "0", hint: "'" + browser_key + "'" });
  });

  test("gnome_wayland_focus: unmatched pid " + browser_key + " never retries with pid 0 and never sends the page title", async () => {
    const calls: gdbus_call[] = [];
    const exec = make_exec(calls, () => "(false, '')\n");
    const res = await raiseBrowserWindowOs({ pid: 999999, browserKey: browser_key, title: "Chrome Firefox download", platform: "linux", env: wayland_env, exec: exec as any, skipNotify: true });
    assert.equal(res.raised, false);
    const acts = activate_calls(calls).map(activate_args);
    assert.ok(acts.length >= 1);
    for (const a of acts) assert.deepEqual(a, { pid: "999999", hint: "'" + browser_key + "'" }, "only the owned pid and exact token are sent");
    assert.equal(JSON.stringify(calls).includes("download"), false, "page title never sent to the helper");
  });
}

test("gnome_wayland_focus: unknown pid with no allowlisted browser token never calls ActivateWindow", async () => {
  for (const browser_key of [undefined, "custom"] as const) {
    const calls: gdbus_call[] = [];
    const exec = make_exec(calls, () => "(true, 'token')\n");
    const res = await raiseBrowserWindowOs({ browserKey: browser_key as any, title: "Firefox download", platform: "linux", env: wayland_env, exec: exec as any, skipNotify: true });
    assert.equal(res.raised, false);
    assert.equal(activate_calls(calls).length, 0, "no pid and no allowlisted token: helper not called");
  }
});

test("gnome_wayland_focus: foreground open_tab never passes the page title to ActivateWindow", async () => {
  const calls: gdbus_call[] = [];
  const { comp, dir } = make_mock_companion({ browser_key: "brave", pid: 4105, calls });
  try {
    await comp.openTab({ url: "https://example.com/", newWindow: true, focusMode: "foreground" });
    const acts = activate_calls(calls).map(activate_args);
    assert.ok(acts.length >= 1);
    for (const a of acts) {
      assert.ok(["'brave'", "''"].includes(a.hint), "hint is the exact token or empty: " + a.hint);
      assert.notEqual(a.pid, "0");
    }
    assert.equal(JSON.stringify(activate_calls(calls)).includes("Example Domain"), false, "page title never sent");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("gnome_wayland_focus: foreground open_tab with no known pid still activates via the Brave hint", async () => {
  const calls: gdbus_call[] = [];
  const { comp, dir } = make_mock_companion({
    browser_key: "brave",
    calls,
    activate_reply: (args) => (activate_args({ file: "", args }).hint === "'brave'" ? "(true, 'token')\n" : "(false, '')\n"),
  });
  try {
    const opened = (await comp.openTab({ url: "https://example.com/", newWindow: true, focusMode: "foreground" })) as any;
    const acts = activate_calls(calls).map(activate_args);
    assert.ok(acts.some((a) => a.pid === "0" && a.hint === "'brave'"), "pid 0 fallback with exact brave token: " + JSON.stringify(acts));
    assert.equal(opened.window_raised, true);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// ---------- GNOME helper v6 runtime behaviour ----------

function load_helper(windows: any[]) {
  const src = fs.readFileSync(path.join(process.cwd(), "gnome-extension", "browser-companion-focus@ksdm", "extension.js"), "utf8");
  const body = src
    .replace(/^import .*$/gm, "")
    .replace("export default class BrowserCompanionFocusExtension extends Extension", "class BrowserCompanionFocusExtension")
    .replace(/^const BROWSER_WM_CLASSES/m, "var BROWSER_WM_CLASSES");
  const activated: any[] = [];
  const factory = new Function("Gio", "GLib", "Meta", "Main", "global", body + "; return new BrowserCompanionFocusExtension();");
  const ext = factory(
    { DBus: { session: {} }, DBusExportedObject: { wrapJSObject: (_i: any, obj: any) => ({ export() {}, unexport() {}, obj }) } },
    {
      PRIORITY_DEFAULT: 0,
      PRIORITY_DEFAULT_IDLE: 200,
      SOURCE_REMOVE: false,
      get_monotonic_time: () => 1_000_000,
      file_get_contents: () => { throw new Error("no proc"); },
      idle_add: () => 42,
      timeout_add: () => 43,
      source_remove: () => {},
    },
    { WindowType: { NORMAL: 0, DESKTOP: 1 } },
    { activateWindow: (w: any) => { activated.push(w); } },
    {
      display: {
        focus_window: null,
        connect: () => 1,
        disconnect: () => {},
        sort_windows_by_stacking: (list: any[]) => [...list],
      },
      workspace_manager: { get_active_workspace: () => ({ id: 1 }) },
      get_window_actors: () => windows.map((meta_window) => ({ meta_window })),
      get_current_time: () => 0,
    },
  );
  ext.enable();
  return { ext, activated };
}

function make_window(opts: { pid: number; title: string; wm_class: string; demanding?: boolean }) {
  let lowered = 0;
  return {
    minimized: false,
    get lowered() { return lowered; },
    get_pid: () => opts.pid,
    get_title: () => opts.title,
    get_wm_class: () => opts.wm_class,
    get_wm_class_instance: () => opts.wm_class.toLowerCase(),
    is_demanding_attention: () => Boolean(opts.demanding),
    get_window_type: () => 0,
    is_override_redirect: () => false,
    is_on_all_workspaces: () => false,
    get_workspace: () => ({ id: 1 }),
    lower: () => { lowered++; },
    raise: () => {},
    unminimize: () => {},
    focus: () => {},
    connect: () => 1,
    disconnect: () => {},
  };
}

test("gnome_wayland_focus: helper v6 ActivateWindow matches exact WM_CLASS for pid 0 with an exact token only", () => {
  for (const [token, wm_class] of [["brave", "Brave-browser"], ["chrome", "Google-chrome"], ["chromium", "Chromium-browser"], ["firefox", "firefox"], ["edge", "Microsoft-edge"], ["vivaldi", "vivaldi-stable"], ["opera", "Opera"]] as const) {
    const other_app = make_window({ pid: 10, title: token + " notes", wm_class: "gedit" });
    const browser_window = make_window({ pid: 20, title: "Example Domain", wm_class });
    const { ext, activated } = load_helper([other_app, browser_window]);
    assert.equal(ext.Ping(), "7");
    assert.deepEqual(ext.ActivateWindow(0, token), [true, "token"], token + " pid 0 matches exact WM_CLASS");
    assert.equal(activated.at(-1), browser_window, token + " must not activate a non-browser window whose title mentions it");
    const before = activated.length;
    assert.deepEqual(ext.ActivateWindow(777, token), [false, ""], token + " non-zero unmatched pid never falls back to WM_CLASS");
    assert.equal(activated.length, before);
  }
});

test("gnome_wayland_focus: helper v6 rejects ActivateWindow(0, 'Chrome Firefox download') and other non-exact tokens", () => {
  const firefox_window = make_window({ pid: 20, title: "Downloads", wm_class: "firefox", demanding: true });
  const chrome_window = make_window({ pid: 21, title: "Example Domain", wm_class: "Google-chrome" });
  const { ext, activated } = load_helper([firefox_window, chrome_window]);
  for (const bad of ["Chrome Firefox download", "firefox download", "Brave", "Chrome", "Firefox", "chrome firefox", " brave", "brave ", "", "google-chrome", "__proto__", "constructor", "toString"]) {
    assert.deepEqual(ext.ActivateWindow(0, bad), [false, ""], JSON.stringify(bad) + " must be rejected");
  }
  assert.equal(activated.length, 0, "no window is activated by a non-allowlisted hint");
});

test("gnome_wayland_focus: helper v6 exact token never substring-matches a lookalike WM_CLASS", () => {
  const lookalike = make_window({ pid: 30, title: "Brave", wm_class: "brave-browser-helper-notes" });
  const chromium = make_window({ pid: 31, title: "Chromium", wm_class: "Chromium-browser" });
  const { ext, activated } = load_helper([lookalike, chromium]);
  assert.deepEqual(ext.ActivateWindow(0, "brave"), [false, ""], "lookalike WM_CLASS containing brave is not Brave");
  assert.deepEqual(ext.ActivateWindow(0, "chrome"), [false, ""], "chromium is not chrome");
  assert.equal(activated.length, 0);
});

test("gnome_wayland_focus: helper v6 pid 0 refuses when matching windows belong to more than one process", () => {
  const owned_brave = make_window({ pid: 20, title: "Companion", wm_class: "Brave-browser", demanding: true });
  const personal_brave = make_window({ pid: 40, title: "Personal", wm_class: "Brave-browser" });
  const { ext, activated } = load_helper([owned_brave, personal_brave]);
  assert.deepEqual(ext.ActivateWindow(0, "brave"), [false, ""], "ambiguous owner: refuse rather than raise a possibly unowned window");
  assert.equal(activated.length, 0);
  assert.deepEqual(ext.ActivateWindow(40, "brave"), [true, "pid"], "known pid still matches its own window");
  assert.equal(activated.at(-1), personal_brave);
});

test("gnome_wayland_focus: helper v6 fallback prefers the window demanding attention and never matches by title alone", () => {
  const top_brave = make_window({ pid: 20, title: "Personal", wm_class: "Brave-browser" });
  const demanding_brave = make_window({ pid: 20, title: "Companion", wm_class: "Brave-browser", demanding: true });
  const { ext, activated } = load_helper([demanding_brave, top_brave]);
  assert.equal(ext.ActivateWindow(0, "brave")[0], true);
  assert.equal(activated.at(-1), demanding_brave, "prefers the window asking for attention");

  const title_only = make_window({ pid: 30, title: "brave", wm_class: "gedit" });
  const second = load_helper([title_only]);
  assert.deepEqual(second.ext.ActivateWindow(0, "brave"), [false, ""], "title alone never matches");
  assert.deepEqual(second.ext.ActivateWindow(0, "Secret Page Title"), [false, ""], "hint without a browser token never matches");
  assert.equal(second.activated.length, 0);
});

test("gnome_wayland_focus: helper v6 never returns a window title from ActivateWindow or SetWindowStack", () => {
  const brave_window = make_window({ pid: 20, title: "SUPER SECRET BANK OTP 123456", wm_class: "Brave-browser" });
  const { ext } = load_helper([brave_window]);
  const by_pid = ext.ActivateWindow(20, "SUPER SECRET BANK OTP 123456");
  assert.deepEqual(by_pid, [true, "pid"]);
  const by_token = ext.ActivateWindow(0, "brave");
  assert.deepEqual(by_token, [true, "token"]);
  const stacked = ext.SetWindowStack(20, "SUPER SECRET BANK OTP 123456", "bottom");
  assert.equal(stacked[0], true);
  for (const reply of [by_pid, by_token, stacked]) {
    assert.equal(JSON.stringify(reply).includes("SECRET"), false, "reply never carries the window title");
  }
  const src = fs.readFileSync(path.join(process.cwd(), "gnome-extension", "browser-companion-focus@ksdm", "extension.js"), "utf8");
  const activate_body = src.slice(src.indexOf("  ActivateWindow(pid, browserToken) {"), src.indexOf("  SetWindowStack(pid, titleHint, depth) {"));
  assert.equal(activate_body.includes("get_title"), false, "ActivateWindow never reads the window title");
});

test("gnome_wayland_focus: helper v6 SetWindowStack stays PID-only", () => {
  const brave_window = make_window({ pid: 20, title: "Example Domain", wm_class: "Brave-browser", demanding: true });
  const { ext } = load_helper([brave_window]);
  assert.deepEqual(ext.SetWindowStack(0, "brave", "bottom"), [false, -1, 0, ""]);
  assert.deepEqual(ext.SetWindowStack(999, "brave", "top"), [false, -1, 0, ""]);
  assert.equal(brave_window.lowered, 0);
  assert.equal(ext.SetWindowStack(20, "", "bottom")[0], true, "pid match still works");
});

test("gnome_wayland_focus: helper v6 non-zero unmatched pid with another browser name in the title does not activate it", () => {
  const firefox_window = make_window({ pid: 20, title: "Downloads", wm_class: "firefox", demanding: true });
  const brave_window = make_window({ pid: 21, title: "Example Domain", wm_class: "Brave-browser" });
  const { ext, activated } = load_helper([firefox_window, brave_window]);
  assert.deepEqual(ext.ActivateWindow(99999, "firefox"), [false, ""]);
  assert.deepEqual(ext.ActivateWindow(99999, "Firefox download page"), [false, ""]);
  assert.equal(activated.length, 0, "Firefox must not be activated by a title on a non-zero unmatched pid");
  assert.equal(ext.ActivateWindow(0, "brave")[0], true);
  assert.equal(activated.at(-1), brave_window, "pid 0 with brave token still activates Brave via exact WM_CLASS");
});

test("gnome_wayland_focus: helper v7 ActivateWindow(pid) prefers demanding-attention priority window over pinned-bottom background window", () => {
  const bg_window = make_window({ pid: 20, title: "Background", wm_class: "Brave-browser", demanding: false });
  const priority_window = make_window({ pid: 20, title: "Priority", wm_class: "Brave-browser", demanding: true });
  const { ext, activated } = load_helper([bg_window, priority_window]);
  assert.equal(ext.Ping(), "7");
  // Pin the older background window at bottom of stack (as KeepBehind does).
  assert.equal(ext.SetWindowStack(20, "Background", "bottom")[0], true);
  assert.deepEqual(ext.ActivateWindow(20, "brave"), [true, "pid"]);
  assert.equal(activated.at(-1), priority_window, "must activate the demanding-attention priority window, not the older background window");
});

test("gnome_wayland_focus: helper v7 ActivateWindow(pid) prefers non-pinned top-most window over pinned-bottom background window", () => {
  const bg_window = make_window({ pid: 20, title: "Background", wm_class: "Brave-browser" });
  const fg_window = make_window({ pid: 20, title: "Foreground", wm_class: "Brave-browser" });
  const { ext, activated } = load_helper([bg_window, fg_window]);
  assert.equal(ext.SetWindowStack(20, "Background", "bottom")[0], true);
  assert.deepEqual(ext.ActivateWindow(20, "brave"), [true, "pid"]);
  assert.equal(activated.at(-1), fg_window, "must prefer non-pinned foreground window over pinned-bottom background window");
});

test("gnome_wayland_focus: helper v7 _find_window_for_activation never reads window titles", () => {
  const src = fs.readFileSync(path.join(process.cwd(), "gnome-extension", "browser-companion-focus@ksdm", "extension.js"), "utf8");
  const fn_body = src.slice(src.indexOf("  _find_window_for_activation(target_pid) {"), src.indexOf("  ActivateWindow(pid, browserToken) {"));
  assert.equal(fn_body.includes("get_title"), false, "_find_window_for_activation never reads window titles");
});

test("gnome_wayland_focus: headless foreground open_tab never calls ActivateWindow", async () => {
  const calls: gdbus_call[] = [];
  const { comp, dir } = make_mock_companion({ browser_key: "brave", pid: 4105, calls });
  // Mark the mock handle headless to mirror AG-CR-203.
  const h = await (comp as any).browser.connect();
  h.headless = true;
  try {
    await comp.openTab({ url: "https://example.com/", newWindow: true, focusMode: "foreground" });
    assert.equal(activate_calls(calls).length, 0, "headless foreground open_tab must not call ActivateWindow");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
