import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { loadConfig, parseArgs } from "../src/config.js";
import { Companion } from "../src/companion.js";
import { createServer } from "../src/server.js";
import {
  resolve_default_upload_dir,
  validate_upload_dir_config,
  validate_upload_file_paths,
  upload_file_tool_description,
  cleanup_upload_staging,
  upload_staging_root,
} from "../src/upload_guard.js";

function tmp(): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), "bcm-upload-guard-"));
}

function refused(fn: () => unknown, dir: string, reason: RegExp): void {
  assert.throws(fn, (err: unknown) => {
    const message = (err as Error).message;
    assert.match(message, /^upload_file refused:/);
    assert.match(message, reason);
    assert.ok(message.includes(dir), "rejection names the active upload directory: " + message);
    assert.match(message, /Place files inside the allowed upload directory \(/);
    return true;
  });
}

test("OS default upload directory mapping", () => {
  const home = "/home/example";
  assert.equal(
    resolve_default_upload_dir({ XDG_DATA_HOME: "/xdg/data" }, "linux", home),
    path.join("/xdg/data", "browser-companion-mcp", "uploads"),
  );
  assert.equal(
    resolve_default_upload_dir({}, "linux", home),
    path.join(home, ".local", "share", "browser-companion-mcp", "uploads"),
  );
  assert.equal(
    resolve_default_upload_dir({ XDG_DATA_HOME: "relative" }, "linux", home),
    path.join(home, ".local", "share", "browser-companion-mcp", "uploads"),
  );
  assert.equal(
    resolve_default_upload_dir({}, "darwin", home),
    path.posix.join(home, "Library", "Application Support", "browser-companion-mcp", "uploads"),
  );
  assert.equal(
    resolve_default_upload_dir({ LOCALAPPDATA: "C:\\Users\\example\\AppData\\Local" }, "win32", "C:\\Users\\example"),
    path.win32.join("C:\\Users\\example\\AppData\\Local", "browser-companion-mcp", "uploads"),
  );
  assert.equal(
    resolve_default_upload_dir({}, "win32", "C:\\Users\\example"),
    path.win32.join("C:\\Users\\example", "AppData", "Local", "browser-companion-mcp", "uploads"),
  );
});

test("default upload directory is created with mode 0700", () => {
  const root = tmp();
  const env = { XDG_DATA_HOME: root };
  const expected = path.join(root, "browser-companion-mcp", "uploads");
  const checked = validate_upload_dir_config(undefined, { env, platform: "linux", homedir: root, create_default: true });
  assert.equal(checked.upload_dir, expected);
  assert.equal(checked.upload_dir_is_default, true);
  const st = fs.statSync(expected);
  assert.equal(st.isDirectory(), true);
  assert.equal(st.mode & 0o777, 0o700);
  fs.rmSync(root, { recursive: true, force: true });
});

test("default upload directory symlink escaping elsewhere is refused", () => {
  const root = tmp();
  const outside = tmp();
  const parent = path.join(root, "browser-companion-mcp");
  fs.mkdirSync(parent, { recursive: true });
  fs.symlinkSync(outside, path.join(parent, "uploads"));
  assert.throws(
    () => validate_upload_dir_config(undefined, { env: { XDG_DATA_HOME: root }, platform: "linux", homedir: root, create_default: true }),
    /symbolic link that escapes elsewhere/,
  );
  fs.rmSync(root, { recursive: true, force: true });
  fs.rmSync(outside, { recursive: true, force: true });
});

test("regular flat files inside the allowlisted directory are staged as owner-only copies", () => {
  const root = tmp();
  const upload = path.join(root, "uploads");
  fs.mkdirSync(upload, { recursive: true });
  const file = path.join(upload, "inside.txt");
  fs.writeFileSync(file, "ok");
  fs.chmodSync(file, 0o664);
  const staged_abs = validate_upload_file_paths(file, upload);
  const staged_rel = validate_upload_file_paths("inside.txt", upload);
  for (const staged of [...staged_abs, ...staged_rel]) {
    assert.equal(path.basename(staged), "inside.txt");
    assert.notEqual(staged, fs.realpathSync(file));
    assert.equal(fs.readFileSync(staged, "utf8"), "ok");
    assert.equal(fs.statSync(staged).mode & 0o777, 0o600);
    const staged_dir = path.dirname(staged);
    assert.equal(fs.statSync(staged_dir).mode & 0o777, 0o700);
    assert.equal(path.dirname(staged_dir), upload_staging_root());
    assert.equal(fs.statSync(upload_staging_root()).mode & 0o777, 0o700);
  }
  cleanup_upload_staging();
  for (const staged of [...staged_abs, ...staged_rel]) assert.equal(fs.existsSync(staged), false);
  fs.rmSync(root, { recursive: true, force: true });
});

test("subdirectory paths inside the upload directory are refused", () => {
  const root = tmp();
  const upload = path.join(root, "uploads");
  fs.mkdirSync(path.join(upload, "nested"), { recursive: true });
  fs.writeFileSync(path.join(upload, "nested", "deep.txt"), "deep");
  const active = fs.realpathSync(upload);
  refused(() => validate_upload_file_paths("nested/deep.txt", upload), active, /subdirectory/);
  refused(() => validate_upload_file_paths(path.join(upload, "nested", "deep.txt"), upload), active, /place the file directly inside/);
  fs.rmSync(root, { recursive: true, force: true });
});

test("path traversal and absolute outside paths are refused", () => {
  const root = tmp();
  const upload = path.join(root, "uploads");
  fs.mkdirSync(upload);
  fs.writeFileSync(path.join(root, "outside.txt"), "no");
  const active = fs.realpathSync(upload);
  refused(() => validate_upload_file_paths("../outside.txt", upload), active, /outside the allowed upload directory/);
  refused(() => validate_upload_file_paths("nested/../../outside.txt", upload), active, /outside the allowed upload directory/);
  refused(() => validate_upload_file_paths("/etc/passwd", upload), active, /outside the allowed upload directory/);
  fs.rmSync(root, { recursive: true, force: true });
});

test("sibling prefix-collision directory is refused", () => {
  const root = tmp();
  const upload = path.join(root, "uploads");
  const evil = path.join(root, "uploads-evil");
  fs.mkdirSync(upload);
  fs.mkdirSync(evil);
  const evil_file = path.join(evil, "file.txt");
  fs.writeFileSync(evil_file, "evil");
  refused(() => validate_upload_file_paths(evil_file, upload), fs.realpathSync(upload), /outside the allowed upload directory/);
  fs.rmSync(root, { recursive: true, force: true });
});

test("symlink escapes and internal leaf symlinks are refused", () => {
  const root = tmp();
  const upload = path.join(root, "uploads");
  const outside = path.join(root, "outside");
  fs.mkdirSync(upload);
  fs.mkdirSync(outside);
  const outside_file = path.join(outside, "secret.txt");
  const inside_file = path.join(upload, "inside.txt");
  fs.writeFileSync(outside_file, "secret");
  fs.writeFileSync(inside_file, "inside");
  fs.symlinkSync(outside_file, path.join(upload, "leaf-out"));
  fs.symlinkSync(outside, path.join(upload, "dir-out"));
  fs.symlinkSync(inside_file, path.join(upload, "leaf-in"));
  const active = fs.realpathSync(upload);
  refused(() => validate_upload_file_paths(path.join(upload, "leaf-out"), upload), active, /symbolic links are not allowed/);
  refused(() => validate_upload_file_paths(path.join(upload, "dir-out", "secret.txt"), upload), active, /subdirectory/);
  refused(() => validate_upload_file_paths(path.join(upload, "leaf-in"), upload), active, /symbolic links are not allowed/);
  fs.rmSync(root, { recursive: true, force: true });
});

test("non-regular files inside the allowlisted directory are refused", () => {
  const root = tmp();
  const upload = path.join(root, "uploads");
  fs.mkdirSync(path.join(upload, "subdir"), { recursive: true });
  const fifo = path.join(upload, "pipe");
  execFileSync("mkfifo", [fifo]);
  fs.symlinkSync("/dev/null", path.join(upload, "null-link"));
  const active = fs.realpathSync(upload);
  refused(() => validate_upload_file_paths(path.join(upload, "subdir"), upload), active, /not a regular file|outside the allowed upload directory/);
  refused(() => validate_upload_file_paths(fifo, upload), active, /not a regular file/);
  refused(() => validate_upload_file_paths(path.join(upload, "null-link"), upload), active, /symbolic links are not allowed/);
  fs.rmSync(root, { recursive: true, force: true });
});

test("null bytes, missing upload dir, and missing files are refused", () => {
  const root = tmp();
  const upload = path.join(root, "uploads");
  fs.mkdirSync(upload);
  const active = fs.realpathSync(upload);
  refused(() => validate_upload_file_paths("inside\0.txt", upload), active, /invalid/);
  refused(() => validate_upload_file_paths("missing.txt", upload), active, /file not found/);
  const missing = path.join(root, "missing-uploads");
  refused(() => validate_upload_file_paths("inside.txt", missing), path.resolve(missing), /missing or not a directory/);
  fs.rmSync(root, { recursive: true, force: true });
});

test("filesystem root and unsafe --upload-dir values are refused", () => {
  assert.throws(() => validate_upload_dir_config("/", { create_default: false }), /filesystem root/);
  assert.throws(() => validate_upload_dir_config("   ", { create_default: false }), /empty/);
  assert.throws(() => validate_upload_dir_config("bad\0dir", { create_default: false }), /null byte/);
  assert.throws(() => validate_upload_dir_config("//server/share", { create_default: false }), /UNC/);
  assert.throws(() => validate_upload_dir_config("C:\\", { platform: "win32", create_default: false }), /filesystem root/);
  const root = tmp();
  const file = path.join(root, "not-a-dir");
  fs.writeFileSync(file, "x");
  assert.throws(() => validate_upload_dir_config(file, { create_default: false }), /not a directory/);
  const missing = path.join(root, "later");
  const checked = validate_upload_dir_config(missing, { create_default: false });
  assert.equal(checked.upload_dir, path.resolve(missing));
  assert.equal(fs.existsSync(missing), false);
  fs.rmSync(root, { recursive: true, force: true });
});


test("symlink --upload-dir pointing at filesystem root is refused", () => {
  const root = tmp();
  const link = path.join(root, "root-link");
  fs.symlinkSync("/", link);
  assert.throws(() => validate_upload_dir_config(link, { create_default: false }), /filesystem root/);
  fs.rmSync(root, { recursive: true, force: true });
});

test("upload directory replaced by a symlink to filesystem root after startup is refused", () => {
  const root = tmp();
  const later = path.join(root, "later-uploads");
  const checked = validate_upload_dir_config(later, { create_default: false });
  assert.equal(checked.upload_dir, path.resolve(later));
  assert.equal(fs.existsSync(later), false);
  fs.symlinkSync("/", later);
  refused(
    () => validate_upload_file_paths("etc/passwd", later),
    "/",
    /filesystem root/,
  );
  fs.rmSync(root, { recursive: true, force: true });
});

test("default uploads symlink pointing to its parent is refused", () => {
  const root = tmp();
  const parent = path.join(root, "browser-companion-mcp");
  fs.mkdirSync(parent, { recursive: true });
  fs.symlinkSync("..", path.join(parent, "uploads"));
  assert.throws(
    () => validate_upload_dir_config(undefined, { env: { XDG_DATA_HOME: root }, platform: "linux", homedir: root, create_default: true }),
    /symbolic link that escapes elsewhere/,
  );
  fs.rmSync(root, { recursive: true, force: true });
});

test("UNC and null-byte data-home environment values fall back to homedir", () => {
  const home = "/home/example";
  const linux_fallback = path.join(home, ".local", "share", "browser-companion-mcp", "uploads");
  assert.equal(resolve_default_upload_dir({ XDG_DATA_HOME: "//server/share" }, "linux", home), linux_fallback);
  assert.equal(resolve_default_upload_dir({ XDG_DATA_HOME: "\\\\server\\share" }, "linux", home), linux_fallback);
  assert.equal(resolve_default_upload_dir({ XDG_DATA_HOME: "/xdg\0data" }, "linux", home), linux_fallback);

  const win_home = "C:\\Users\\example";
  const win_fallback = path.win32.join(win_home, "AppData", "Local", "browser-companion-mcp", "uploads");
  assert.equal(resolve_default_upload_dir({ LOCALAPPDATA: "//server/share" }, "win32", win_home), win_fallback);
  assert.equal(resolve_default_upload_dir({ LOCALAPPDATA: "\\\\server\\share" }, "win32", win_home), win_fallback);
  assert.equal(resolve_default_upload_dir({ LOCALAPPDATA: "C:\\Users\\example\\AppData\0Local" }, "win32", win_home), win_fallback);
});

test("CLI --upload-dir and default when unset", () => {
  const root = tmp();
  const explicit = path.join(root, "chosen");
  fs.mkdirSync(explicit);
  const parsed = parseArgs(["--upload-dir", explicit]);
  assert.equal(parsed.upload_dir, explicit);
  const loaded = loadConfig(parsed, { XDG_DATA_HOME: root });
  assert.equal(loaded.upload_dir, path.resolve(explicit));
  assert.equal(loaded.upload_dir_is_default, false);

  const unset = loadConfig({}, { XDG_DATA_HOME: root });
  assert.equal(unset.upload_dir, path.join(root, "browser-companion-mcp", "uploads"));
  assert.equal(unset.upload_dir_is_default, true);

  const from_env = loadConfig({}, { XDG_DATA_HOME: root, BCM_UPLOAD_DIR: explicit });
  assert.equal(from_env.upload_dir, path.resolve(explicit));
  assert.equal(from_env.upload_dir_is_default, false);
  fs.rmSync(root, { recursive: true, force: true });
});

test("tool description names the active upload directory", () => {
  const root = tmp();
  const upload = path.join(root, "uploads");
  fs.mkdirSync(upload);
  const active = fs.realpathSync(upload);
  const description = upload_file_tool_description(upload);
  assert.ok(description.includes(active), description);
  const profile = path.join(root, "profile");
  const companion = new Companion(loadConfig({ profileDir: profile, upload_dir: upload }, {}));
  assert.equal(companion.active_upload_dir(), active);
  const { server } = createServer(loadConfig({ profileDir: profile, upload_dir: upload }, {}), companion);
  void server;
  fs.rmSync(root, { recursive: true, force: true });
});

async function listen(server: http.Server): Promise<string> {
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
  const addr = server.address();
  if (!addr || typeof addr === "string") throw new Error("no port");
  return "http://127.0.0.1:" + addr.port;
}

async function exercise_upload(browser: string | undefined, label: string): Promise<void> {
  const root = tmp();
  const upload = path.join(root, "uploads");
  const profile = path.join(root, "profile");
  fs.mkdirSync(upload);
  const allowed = path.join(upload, "allowed.txt");
  fs.writeFileSync(allowed, "allowed");
  const outside = path.join(root, "outside.txt");
  fs.writeFileSync(outside, "outside");

  const page = http.createServer((_req, res) => {
    res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
    res.end("<!doctype html><title>Upload</title><input id=\"f\" type=\"file\">");
  });
  const base = await listen(page);
  const config = loadConfig({
    profileDir: profile,
    port: 0,
    headless: true,
    upload_dir: upload,
    allowedBrowsers: "all",
    ...(browser ? { browser } : {}),
  }, { ...process.env, BCM_CDP_PORT: "0" });
  const companion = new Companion(config, { env: { ...process.env, BCM_CDP_PORT: "0" } });
  try {
    await companion.launch({ headless: true, ...(browser ? { browser } : {}) });
    const tab = await companion.openTab({ url: base + "/", focusMode: "background" }) as { targetId: string };
    const ok = await companion.uploadFile(tab.targetId, { selector: "#f", files: [allowed] }) as { accepted?: boolean; files?: string[] };
    assert.equal(ok.accepted, true, label + " allowed upload");
    assert.deepEqual(ok.files, ["allowed.txt"]);

    await assert.rejects(
      () => companion.uploadFile(tab.targetId, { selector: "#f", files: [outside] }),
      (err: unknown) => {
        const message = (err as Error).message;
        assert.match(message, /upload_file refused: path is outside the allowed upload directory/);
        assert.ok(message.includes(fs.realpathSync(upload)), message);
        return true;
      },
    );
    const still = await companion.evaluatePage(tab.targetId, "document.querySelector('#f').files[0] && document.querySelector('#f').files[0].name") as { value?: unknown; result?: unknown };
    const name = (still as { value?: unknown }).value ?? (still as { result?: unknown }).result;
    if (typeof name === "string") assert.equal(name, "allowed.txt");
  } finally {
    await companion.stop({ force: true }).catch(() => undefined);
    page.close();
    fs.rmSync(root, { recursive: true, force: true });
  }
}

test("end-to-end upload_file on Chromium accepts an allowlisted file and refuses an outside file", async () => {
  await exercise_upload(undefined, "chromium");
});

const firefox_bin = process.env.BCM_TEST_FIREFOX && fs.existsSync(process.env.BCM_TEST_FIREFOX)
  ? process.env.BCM_TEST_FIREFOX
  : undefined;

test("end-to-end upload_file on Firefox accepts an allowlisted file and refuses an outside file", { skip: !firefox_bin && "Firefox not installed" }, async () => {
  await exercise_upload(firefox_bin, "firefox");
});
