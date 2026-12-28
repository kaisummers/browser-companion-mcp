import { spawnSync } from "node:child_process";
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  assert_loopback_cdp_url,
  build_macos_app_focus_command,
  build_macos_focus_command,
  build_windows_netstat_command,
  build_windows_process_parents_command,
  build_windows_teardown_command,
  describe_transport,
  devtools_ws_url,
  find_on_path,
  is_loopback_host,
  is_safe_browser_path,
  is_valid_pid,
  parse_devtools_active_port,
  parse_netstat_listener_pids,
  parse_process_parents,
  verify_windows_listener_owner,
  version_matches_browser_path,
  read_devtools_active_port,
  terminate_process_for_platform,
  use_windows_ephemeral_port,
  windows_system_binary,
} from "../src/platform_parity.js";
import { candidateBinaries, resolveBrowserBinary } from "../src/discovery.js";
import { BrowserManager, resolve_browser_transport } from "../src/browser.js";
import { loadConfig } from "../src/config.js";
import { assertDedicatedProfileDir, defaultProfileDir } from "../src/config.js";
import { raiseBrowserWindowOs } from "../src/window-focus.js";

const UUID = "3f2a9c1e-7b44-4d0e-9a51-0c6e8f1d2b77";

test("AG-CR-109: DevToolsActivePort parses LF and CRLF two-line files", () => {
  assert.deepEqual(parse_devtools_active_port(`45123\n/devtools/browser/${UUID}\n`), { port: 45123, browser_path: `/devtools/browser/${UUID}` });
  assert.deepEqual(parse_devtools_active_port(`45123\r\n/devtools/browser/${UUID}\r\n`), { port: 45123, browser_path: `/devtools/browser/${UUID}` });
  assert.deepEqual(parse_devtools_active_port(`1\n/devtools/browser/abc`), { port: 1, browser_path: "/devtools/browser/abc" });
  assert.equal(devtools_ws_url(parse_devtools_active_port(`65535\r\n/devtools/browser/${UUID}`)), `ws://127.0.0.1:65535/devtools/browser/${UUID}`);
});

test("AG-CR-109: DevToolsActivePort rejects malformed, traversal, and non-loopback content", () => {
  const bad = [
    "",
    "45123",
    `45123\n/devtools/browser/${UUID}\nextra\n`,
    `0\n/devtools/browser/${UUID}\n`,
    `65536\n/devtools/browser/${UUID}\n`,
    `-1\n/devtools/browser/${UUID}\n`,
    `45 123\n/devtools/browser/${UUID}\n`,
    `0x10\n/devtools/browser/${UUID}\n`,
    `45123\n/devtools/browser/../../etc/passwd\n`,
    `45123\n/devtools/page/${UUID}\n`,
    `45123\nws://evil.example/devtools/browser/${UUID}\n`,
    `45123\n/devtools/browser/${UUID}?x=1\n`,
    `45123\n/devtools/browser/\n`,
    `45123\0\n/devtools/browser/${UUID}\n`,
    `45123\r/devtools/browser/${UUID}\n`,
  ];
  for (const raw of bad) assert.throws(() => parse_devtools_active_port(raw), /DevToolsActivePort/, JSON.stringify(raw));
});

test("AG-CR-109: DevToolsActivePort reader handles missing file, CRLF on disk, and refuses symlinks", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-109-dtap-"));
  try {
    assert.equal(read_devtools_active_port(dir), undefined);
    fs.writeFileSync(path.join(dir, "DevToolsActivePort"), `39221\r\n/devtools/browser/${UUID}\r\n`);
    assert.equal(read_devtools_active_port(dir)?.port, 39221);
    if (process.platform !== "win32") {
      const link_dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-109-link-"));
      fs.symlinkSync(path.join(dir, "DevToolsActivePort"), path.join(link_dir, "DevToolsActivePort"));
      assert.throws(() => read_devtools_active_port(link_dir), /regular file/);
      fs.rmSync(link_dir, { recursive: true, force: true });
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("AG-CR-109: loopback-only CDP URL validation", () => {
  for (const ok of ["ws://127.0.0.1:9222/devtools/browser/x", "http://localhost:9222/json/version", "ws://[::1]:1234/devtools/browser/x"]) {
    assert.doesNotThrow(() => assert_loopback_cdp_url(ok), ok);
  }
  for (const bad of [
    "ws://0.0.0.0:9222/devtools/browser/x",
    "ws://192.168.1.10:9222/devtools/browser/x",
    "ws://[::]:9222/devtools/browser/x",
    "http://example.com/",
    "ws://127.0.0.1.evil.example:9222/",
    "file:///etc/passwd",
    "ws://user:pw@127.0.0.1:9222/",
    "not a url",
  ]) {
    assert.throws(() => assert_loopback_cdp_url(bad), Error, bad);
  }
  assert.equal(is_loopback_host("[::1]"), true);
  assert.equal(is_loopback_host("0.0.0.0"), false);
  assert.equal(is_loopback_host("::"), false);
});

test("AG-CR-109: Windows and macOS browser discovery covers Chromium family, Firefox, Vivaldi, Opera", () => {
  const win_env = { PROGRAMFILES: "C:\\Program Files", "PROGRAMFILES(X86)": "C:\\Program Files (x86)", LOCALAPPDATA: "C:\\Users\\u\\AppData\\Local" };
  const win = candidateBinaries(win_env, "win32");
  for (const needle of [
    "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
    "C:\\Program Files\\BraveSoftware\\Brave-Browser\\Application\\brave.exe",
    "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
    "C:\\Program Files\\Chromium\\Application\\chrome.exe",
    "C:\\Program Files\\Mozilla Firefox\\firefox.exe",
    "C:\\Users\\u\\AppData\\Local\\Vivaldi\\Application\\vivaldi.exe",
    "C:\\Users\\u\\AppData\\Local\\Programs\\Opera\\opera.exe",
  ]) assert.ok(win.includes(needle), needle);
  assert.ok(win.every((p) => is_safe_browser_path(p, "win32")));
  // Relative or traversal install roots are ignored.
  const poisoned = candidateBinaries({ PROGRAMFILES: "relative\\dir", LOCALAPPDATA: "C:\\x\\..\\y" }, "win32");
  assert.equal(poisoned.length, 0);

  const mac = candidateBinaries({}, "darwin");
  for (const needle of [
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
    "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
    "/Applications/Chromium.app/Contents/MacOS/Chromium",
    "/Applications/Firefox.app/Contents/MacOS/firefox",
    "/Applications/Vivaldi.app/Contents/MacOS/Vivaldi",
    "/Applications/Opera.app/Contents/MacOS/Opera",
  ]) assert.ok(mac.includes(needle), needle);
  assert.ok(mac.some((p) => p.startsWith(path.posix.join(os.homedir(), "Applications")) && p.endsWith("Opera")));

  // Discovery refuses non-.exe and relative Windows executables even when the executable check passes.
  const only = (target: string) => (p: string) => p === target;
  assert.throws(() => resolveBrowserBinary("C:\\tmp\\evil.bat", { env: win_env, platform: "win32", isExecutable: () => true, detectDefault: () => undefined }), /not found/);
  assert.throws(() => resolveBrowserBinary("chrome.exe\\..\\x.cmd", { env: win_env, platform: "win32", isExecutable: () => true, detectDefault: () => undefined }), /not found/);
  const vivaldi = resolveBrowserBinary(undefined, {
    env: win_env, platform: "win32", detectDefault: () => undefined,
    isExecutable: only("C:\\Users\\u\\AppData\\Local\\Vivaldi\\Application\\vivaldi.exe"),
  });
  assert.equal(vivaldi.path, "C:\\Users\\u\\AppData\\Local\\Vivaldi\\Application\\vivaldi.exe");
});

test("AG-CR-109: PATH lookup skips relative entries and non-.exe files on Windows", () => {
  const present = new Set(["C:\\Tools\\chrome.exe", "/opt/bin/chrome", "./chrome"]);
  const is_exec = (p: string) => present.has(p);
  assert.equal(find_on_path("chrome", { PATH: ".;C:\\Tools" }, "win32", is_exec), "C:\\Tools\\chrome.exe");
  assert.equal(find_on_path("chrome", { PATH: "." }, "win32", is_exec), undefined);
  assert.equal(find_on_path("chrome", { PATH: ".:/opt/bin" }, "darwin", is_exec), "/opt/bin/chrome");
  assert.equal(find_on_path("../chrome", { PATH: "/opt/bin" }, "darwin", is_exec), undefined);
  assert.equal(find_on_path("chrome.bat", { PATH: "C:\\Tools" }, "win32", () => true), undefined);
});

test("AG-CR-109: Windows never selects --remote-debugging-pipe and reports why", () => {
  assert.deepEqual(resolve_browser_transport({ is_firefox: false, platform: "win32" }), { use_pipe: false, transport: "websocket" });
  const win = describe_transport({ platform: "win32", is_firefox: false, use_pipe: false });
  assert.equal(win.transport, "websocket");
  assert.match(win.reason, /Windows/);
  assert.match(win.reason, /127\.0\.0\.1/);
  assert.equal(describe_transport({ platform: "darwin", is_firefox: false, use_pipe: true }).transport, "pipe");

  const base = { is_firefox: false, use_pipe: false, requested_port: 9222, default_port: 9222 };
  assert.equal(use_windows_ephemeral_port({ ...base, platform: "win32" }), true);
  assert.equal(use_windows_ephemeral_port({ ...base, platform: "win32", requested_port: 0 }), true);
  assert.equal(use_windows_ephemeral_port({ ...base, platform: "win32", requested_port: 9333 }), false);
  assert.equal(use_windows_ephemeral_port({ ...base, platform: "win32", cdp_port: 9222 }), false);
  assert.equal(use_windows_ephemeral_port({ ...base, platform: "darwin" }), false);
  assert.equal(use_windows_ephemeral_port({ ...base, platform: "linux" }), false);
  assert.equal(use_windows_ephemeral_port({ ...base, platform: "win32", is_firefox: true }), false);
});

test("AG-CR-109: Windows teardown command is taskkill argv with shell false and strict PID validation", async () => {
  const cmd = build_windows_teardown_command(4321, false, { SystemRoot: "C:\\Windows" });
  assert.equal(cmd.file, "C:\\Windows\\System32\\taskkill.exe");
  assert.deepEqual(cmd.args, ["/PID", "4321", "/T"]);
  assert.equal(cmd.shell, false);
  assert.deepEqual(build_windows_teardown_command(4321, true, {}).args, ["/PID", "4321", "/T", "/F"]);
  assert.equal(windows_system_binary("taskkill.exe", { SystemRoot: "..\\evil" }), "C:\\Windows\\System32\\taskkill.exe");
  for (const bad of [0, -5, 1.5, Number.NaN, "12; calc" as unknown as number, Infinity]) {
    assert.throws(() => build_windows_teardown_command(bad as number, true), /invalid PID/);
    assert.equal(is_valid_pid(bad), false);
  }
  const calls: { file: string; args: string[]; shell: boolean }[] = [];
  const ok = await terminate_process_for_platform(4321, {
    platform: "win32", force: true, env: { SystemRoot: "C:\\Windows" },
    exec_file: async (file, args, options) => { calls.push({ file, args, shell: options.shell }); },
  });
  assert.equal(ok, true);
  assert.deepEqual(calls, [{ file: "C:\\Windows\\System32\\taskkill.exe", args: ["/PID", "4321", "/T", "/F"], shell: false }]);
  assert.equal(await terminate_process_for_platform(-1, { platform: "win32", force: true, exec_file: async () => { throw new Error("must not run"); } }), false);
});

test("AG-CR-109: macOS focus passes PID and app name as osascript argv, never interpolated", async () => {
  const pid_cmd = build_macos_focus_command(777);
  assert.equal(pid_cmd.file, "/usr/bin/osascript");
  assert.equal(pid_cmd.shell, false);
  assert.deepEqual(pid_cmd.args.slice(-2), ["--", "777"]);
  assert.ok(pid_cmd.args.slice(0, -2).every((a) => !a.includes("777")), "PID is not in the script source");
  assert.throws(() => build_macos_focus_command(1.5), /invalid PID/);
  assert.throws(() => build_macos_focus_command(-3), /invalid PID/);

  const app_cmd = build_macos_app_focus_command("Google Chrome");
  assert.deepEqual(app_cmd.args.slice(-2), ["--", "Google Chrome"]);
  assert.throws(() => build_macos_app_focus_command('Safari" to quit & do shell script "id'), /unknown application/);

  const seen: { file: string; args: string[] }[] = [];
  const exec = async (file: string, args: string[]) => { seen.push({ file, args }); return { stdout: "", stderr: "" }; };
  const r = await raiseBrowserWindowOs({ pid: 777, browserKey: "chrome", title: 'evil" & do shell script "id', platform: "darwin", exec });
  assert.equal(r.method, "osascript-pid");
  assert.equal(seen.length, 1);
  assert.ok(seen[0]!.args.every((a) => !a.includes("do shell script")), "title never reaches AppleScript");
  assert.deepEqual(seen[0]!.args.slice(-2), ["--", "777"]);

  const fallback: { file: string; args: string[] }[] = [];
  const failing = async (file: string, args: string[]) => {
    fallback.push({ file, args });
    if (args.includes("777")) throw new Error("no such process");
    return { stdout: "", stderr: "" };
  };
  const r2 = await raiseBrowserWindowOs({ pid: 777, browserKey: "edge", platform: "darwin", exec: failing });
  assert.equal(r2.method, "osascript-app");
  assert.deepEqual(fallback[1]!.args.slice(-2), ["--", "Microsoft Edge"]);

  // Invalid PID with no known app: nothing is executed.
  let ran = 0;
  const r3 = await raiseBrowserWindowOs({ pid: -9, platform: "darwin", exec: async () => { ran++; return { stdout: "", stderr: "" }; } });
  assert.equal(ran, 0);
  assert.equal(r3.attempted, false);
});

test("AG-CR-109: default profile dir uses OS-native roots on Windows and macOS, XDG on Linux", () => {
  const home = os.homedir();
  assert.equal(defaultProfileDir({}, "linux"), path.join(home, ".local", "share", "browser-companion-mcp", "profile"));
  const win = defaultProfileDir({ LOCALAPPDATA: "C:\\Users\\u\\AppData\\Local" }, "win32");
  const mac = defaultProfileDir({}, "darwin");
  if (process.platform !== "win32") {
    // Legacy fallback only applies on the real platform, so simulated results are deterministic here.
    assert.equal(win, path.win32.join("C:\\Users\\u\\AppData\\Local", "browser-companion-mcp", "profile"));
    assert.equal(mac, path.posix.join(home, "Library", "Application Support", "browser-companion-mcp", "profile"));
  }
  assert.equal(defaultProfileDir({ LOCALAPPDATA: "relative" }, "win32").includes("relative"), false);
});

test("AG-CR-109: launch args never allow remote origins or non-loopback debugging", () => {
  const root = path.resolve(path.dirname(new URL(import.meta.url).pathname), "..", "..", "src");
  for (const f of fs.readdirSync(root).filter((n) => n.endsWith(".ts"))) {
    const src = fs.readFileSync(path.join(root, f), "utf8");
    for (const m of src.matchAll(/--remote-allow-origins/g)) {
      const line = src.slice(src.lastIndexOf("\n", m.index) + 1, src.indexOf("\n", m.index));
      assert.match(line, /may not override/, f + " must only mention --remote-allow-origins to reject it");
    }
    assert.equal(/shell:\s*true/.test(src), false, f + " must not use shell: true");
    for (const m of src.matchAll(/--remote-debugging-address=([^`"\s]*)/g)) {
      assert.equal(m[1], "${LOOPBACK}", f + " must bind CDP to loopback");
    }
  }
});

const NETSTAT_HEADER = [
  "",
  "Active Connections",
  "",
  "  Proto  Local Address          Foreign Address        State           PID",
].join("\r\n");

function netstat_rows(...rows: string[]): string {
  return NETSTAT_HEADER + "\r\n" + rows.join("\r\n") + "\r\n";
}

test("AG-CR-109: Windows DevTools listener owned by the launched PID passes", async () => {
  const calls: string[] = [];
  const ok = await verify_windows_listener_owner(45123, 4000, {
    env: { SystemRoot: "C:\\Windows" },
    exec_capture: async (file, args, options) => {
      calls.push(file);
      assert.equal(options.shell, false);
      if (file.toLowerCase().endsWith("netstat.exe")) {
        assert.deepEqual(args, ["-ano", "-p", "tcp"]);
        return netstat_rows(
          "  TCP    0.0.0.0:135            0.0.0.0:0              LISTENING       900",
          "  TCP    127.0.0.1:45123        0.0.0.0:0              LISTENING       4000",
          "  TCP    127.0.0.1:45123        127.0.0.1:51000        ESTABLISHED     7777",
        );
      }
      throw new Error("parent lookup should not be needed when the listener is the launched PID");
    },
  });
  assert.equal(ok, true);
  assert.equal(calls.length, 1);
  assert.match(calls[0]!, /^C:\\Windows\\System32\\netstat\.exe$/i);
});

test("AG-CR-109: Windows DevTools listener owned by a descendant PID passes, including [::1]", async () => {
  const files: string[] = [];
  const ok = await verify_windows_listener_owner(45123, 4000, {
    env: { SystemRoot: "C:\\Windows" },
    exec_capture: async (file) => {
      files.push(file);
      if (file.toLowerCase().endsWith("netstat.exe")) {
        return netstat_rows("  TCP    [::1]:45123            [::]:0                 ABHÖREN         4100");
      }
      return "4000 800\r\n4100 4050\r\n4050 4000\r\n7777 1\r\n";
    },
  });
  assert.equal(ok, true);
  assert.equal(files.length, 2);
  assert.match(files[1]!, /\\Windows\\System32\\WindowsPowerShell\\v1\.0\\powershell\.exe$/i);
  const parents_cmd = build_windows_process_parents_command({ SystemRoot: "C:\\Windows" });
  assert.equal(parents_cmd.shell, false);
  assert.equal(parents_cmd.args.includes("-Command"), true);
  assert.equal(parents_cmd.args.join(" ").includes("4000"), false);
});

test("AG-CR-109: Windows DevTools listener owned by an unrelated PID fails closed", async () => {
  const ok = await verify_windows_listener_owner(45123, 4000, {
    exec_capture: async (file) => {
      if (file.toLowerCase().endsWith("netstat.exe")) {
        return netstat_rows("  TCP    127.0.0.1:45123        0.0.0.0:0              LISTENING       9999");
      }
      return "4000 800\r\n4100 4000\r\n9999 800\r\n";
    },
  });
  assert.equal(ok, false);

  const mixed = await verify_windows_listener_owner(45123, 4000, {
    exec_capture: async (file) => {
      if (file.toLowerCase().endsWith("netstat.exe")) {
        return netstat_rows(
          "  TCP    127.0.0.1:45123        0.0.0.0:0              LISTENING       4000",
          "  TCP    [::1]:45123            [::]:0                 LISTENING       9999",
        );
      }
      return "4000 800\r\n9999 800\r\n";
    },
  });
  assert.equal(mixed, false);
});

test("AG-CR-109: missing or unparseable netstat output fails closed", async () => {
  assert.equal(parse_netstat_listener_pids("", 45123), undefined);
  assert.equal(parse_netstat_listener_pids("not netstat output", 45123), undefined);
  assert.equal(parse_netstat_listener_pids(undefined, 45123), undefined);
  assert.deepEqual(parse_netstat_listener_pids(netstat_rows("  TCP    127.0.0.1:9            0.0.0.0:0              LISTENING       1"), 45123), []);

  for (const output of ["", "garbage", netstat_rows("  TCP    127.0.0.1:45123        0.0.0.0:0              LISTENING")]) {
    const ok = await verify_windows_listener_owner(45123, 4000, { exec_capture: async () => output });
    assert.equal(ok, false, JSON.stringify(output));
  }
  const threw = await verify_windows_listener_owner(45123, 4000, {
    exec_capture: async () => { throw new Error("netstat missing"); },
  });
  assert.equal(threw, false);
  const no_parents = await verify_windows_listener_owner(45123, 4000, {
    exec_capture: async (file) => file.toLowerCase().endsWith("netstat.exe")
      ? netstat_rows("  TCP    127.0.0.1:45123        0.0.0.0:0              LISTENING       4100")
      : "",
  });
  assert.equal(no_parents, false);
  assert.equal(parse_process_parents(""), undefined);
  assert.equal(await verify_windows_listener_owner(0, 4000, { exec_capture: async () => "" }), false);
  assert.equal(await verify_windows_listener_owner(45123, -1, { exec_capture: async () => "" }), false);
  assert.match(build_windows_netstat_command({ SystemRoot: "D:\\Windows" }).file, /^D:\\Windows\\System32\\netstat\.exe$/i);
});

test("AG-CR-109: mismatched /json/version browser id fails closed and ws URL is exact", () => {
  const info = parse_devtools_active_port(`45123\n/devtools/browser/${UUID}\n`);
  assert.equal(devtools_ws_url(info), `ws://127.0.0.1:45123/devtools/browser/${UUID}`);
  assert.equal(version_matches_browser_path(`ws://127.0.0.1:45123/devtools/browser/${UUID}`, info), true);
  assert.equal(version_matches_browser_path(`ws://localhost:45123/devtools/browser/${UUID}`, info), true);
  assert.equal(version_matches_browser_path(`ws://[::1]:45123/devtools/browser/${UUID}`, info), true);
  for (const bad of [
    "ws://127.0.0.1:45123/devtools/browser/00000000-0000-0000-0000-000000000000",
    `ws://127.0.0.1:45124/devtools/browser/${UUID}`,
    `ws://127.0.0.1:45123/devtools/browser/${UUID}/extra`,
    `ws://127.0.0.1:45123/devtools/browser/${UUID}?x=1`,
    `ws://10.0.0.5:45123/devtools/browser/${UUID}`,
    `http://127.0.0.1:45123/devtools/browser/${UUID}`,
    `ws://127.0.0.1:45123/devtools/page/${UUID}`,
    undefined,
  ]) {
    assert.equal(version_matches_browser_path(bad, info), false, String(bad));
  }
  const browser_src = fs.readFileSync(path.resolve(path.dirname(new URL(import.meta.url).pathname), "..", "..", "src", "browser.ts"), "utf8");
  assert.match(browser_src, /verify_listener_owner_fn\(verified_devtools\.port, m\.pid\)/);
  assert.match(browser_src, /verify_windows_listener_owner\(port, launched_pid\)/);
  assert.match(browser_src, /version_matches_browser_path\(v\.webSocketDebuggerUrl, verified_devtools\)/);
  assert.match(browser_src, /ws_url = devtools_ws_url\(verified_devtools\)/);
  assert.match(browser_src, /CdpClient\.connect\(ws_url\)/);
});

test("AG-CR-109: UNC and device browser paths are rejected", () => {
  const bs = String.fromCharCode(92);
  const bad = [
    bs + bs + "server" + bs + bs + "share" + bs + bs + "chrome.exe",
    "//server/share/chrome.exe",
    bs + bs + "?" + bs + bs + "UNC" + bs + bs + "server" + bs + bs + "share" + bs + bs + "chrome.exe",
    bs + bs + "." + bs + bs + "C:" + bs + bs + "chrome.exe",
    bs + bs + "/server/share/chrome.exe",
    "/" + bs + bs + "server" + bs + bs + "share" + bs + bs + "chrome.exe",
  ];
  for (const pth of bad) assert.equal(is_safe_browser_path(pth, "win32"), false, JSON.stringify(pth));
  assert.equal(is_safe_browser_path("C:" + bs + bs + "Program Files" + bs + bs + "BraveSoftware" + bs + bs + "Brave-Browser" + bs + bs + "Application" + bs + bs + "brave.exe", "win32"), true);
});

test("AG-CR-109: Vivaldi and Opera personal profiles are refused", () => {
  const home = os.homedir();
  const cases: Array<[string, NodeJS.Platform]> = [
    [path.join(home, ".config", "vivaldi"), "linux"],
    [path.join(home, ".config", "vivaldi", "Default"), "linux"],
    [path.join(home, ".config", "opera"), "linux"],
    [path.join(home, ".config", "opera", "Default"), "linux"],
    [path.join(home, "Library", "Application Support", "Vivaldi"), "darwin"],
    [path.join(home, "Library", "Application Support", "com.operasoftware.Opera"), "darwin"],
  ];
  cases.push(
    [path.join(home, "AppData", "Local", "Vivaldi", "User Data"), "win32"],
    [path.join(home, "AppData", "Local", "Vivaldi", "User Data", "Default"), "win32"],
    [path.join(home, "AppData", "Roaming", "Opera Software", "Opera Stable"), "win32"],
  );
  for (const [dir, platform] of cases) {
    assert.throws(() => assertDedicatedProfileDir(dir, { LOCALAPPDATA: path.join(home, "AppData", "Local"), APPDATA: path.join(home, "AppData", "Roaming") }, platform), /personal browser profile/, dir);
  }
});

test("AG-CR-109: PowerShell and osascript are invoked by absolute system paths", async () => {
  assert.equal(windows_system_binary("powershell.exe", { SystemRoot: "C:\\Windows" }), "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe");
  assert.equal(build_macos_focus_command(42).file, "/usr/bin/osascript");
  assert.equal(build_macos_app_focus_command("Firefox").file, "/usr/bin/osascript");
  const seen: string[] = [];
  const exec = async (file: string) => { seen.push(file); return { stdout: "", stderr: "" }; };
  await raiseBrowserWindowOs({ pid: 4242, browserKey: "brave", platform: "darwin", exec });
  await raiseBrowserWindowOs({ pid: 5151, browserKey: "chrome", platform: "win32", exec });
  assert.equal(seen[0], "/usr/bin/osascript");
  assert.equal(seen[1], windows_system_binary("powershell.exe"));
  assert.equal(path.win32.isAbsolute(seen[1]!), true);
  const root = path.resolve(path.dirname(new URL(import.meta.url).pathname), "..", "..", "src");
  for (const f of ["companion-identity.ts", "owned-state.ts", "window-focus.ts", "platform_parity.ts"]) {
    const src = fs.readFileSync(path.join(root, f), "utf8");
    assert.equal(/(?:execFileSync|execFile|exec)\(\s*["']powershell\.exe["']/.test(src), false, f + " must not invoke bare powershell.exe");
    assert.equal(/file:\s*"osascript"/.test(src), false, f + " must not invoke bare osascript");
  }
});


test("AG-CR-109: Windows Firefox BiDi attach() refuses a foreign-owned loopback listener", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-109-bidi-"));
  const profile_dir = path.join(dir, "profile");
  fs.mkdirSync(profile_dir, { recursive: true });
  try {
    const cfg = loadConfig({ profileDir: profile_dir, browser: "/usr/bin/firefox" }, {});
    let checked: { port: number; pid: number } | undefined;
    const mgr = new BrowserManager(cfg, {
      platform: "win32",
      verify_listener_owner: async (port, launched_pid) => {
        checked = { port, pid: launched_pid };
        return false;
      },
    });
    const marker = {
      pid: 4242,
      port: 9,
      profileDir: profile_dir,
      browserBin: "/usr/bin/firefox",
      headless: true,
      startedAt: new Date().toISOString(),
      protocol: "bidi" as const,
      transport: "websocket" as const,
    };
    await assert.rejects(
      () => (mgr as unknown as { attach: (m: typeof marker) => Promise<unknown> }).attach(marker),
      /listener is not owned by the launched browser/,
    );
    assert.deepEqual(checked, { port: 9, pid: 4242 });
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("AG-CR-109: symlinked DevToolsActivePort is rejected without following the link", () => {
  if (process.platform === "win32") return;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-109-nofollow-"));
  try {
    const real = path.join(dir, "real-port");
    fs.writeFileSync(real, `39221\n/devtools/browser/${UUID}\n`);
    fs.symlinkSync(real, path.join(dir, "DevToolsActivePort"));
    assert.throws(() => read_devtools_active_port(dir), /regular file|ELOOP/);
    const big = path.join(dir, "big");
    fs.mkdirSync(big);
    fs.writeFileSync(path.join(big, "DevToolsActivePort"), "1\n/devtools/browser/" + UUID + "\n" + "x".repeat(5000));
    assert.throws(() => read_devtools_active_port(big), /too large/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("AG-CR-109: FIFO at DevToolsActivePort is rejected immediately without hanging", () => {
  if (process.platform === "win32") return;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-109-fifo-"));
  try {
    const fifo = path.join(dir, "DevToolsActivePort");
    const made = spawnSync("mkfifo", [fifo], { encoding: "utf8" });
    assert.equal(made.status, 0, made.stderr || "mkfifo failed");
    const started = Date.now();
    assert.throws(() => read_devtools_active_port(dir), /regular file/);
    assert.ok(Date.now() - started < 1000, "FIFO open must not hang");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
