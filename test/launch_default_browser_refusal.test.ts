import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { BrowserManager } from "../src/browser.js";
import { loadConfig } from "../src/config.js";

for (const kind of ["script", "symlink"] as const) {
  test("default browser refusal names the unsafe brave-browser " + kind + " on PATH and the reason", { skip: process.platform !== "linux" && "Linux only" }, async (t) => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-default-refusal-"));
    const old_path = process.env.PATH;
    const old_browser = process.env.BROWSER_COMPANION_BIN;
    t.after(() => {
      if (old_path === undefined) delete process.env.PATH; else process.env.PATH = old_path;
      if (old_browser === undefined) delete process.env.BROWSER_COMPANION_BIN; else process.env.BROWSER_COMPANION_BIN = old_browser;
      fs.rmSync(dir, { recursive: true, force: true });
    });
    const browser = path.join(dir, "brave-browser");
    if (kind === "script") fs.writeFileSync(browser, "#!/bin/sh" + String.fromCharCode(10) + "exit 0" + String.fromCharCode(10), { mode: 0o755 });
    else fs.symlinkSync("/bin/sleep", browser);
    process.env.PATH = [dir, "/usr/bin", "/bin"].join(path.delimiter);
    delete process.env.BROWSER_COMPANION_BIN;
    const manager = new BrowserManager(loadConfig({ profileDir: path.join(dir, "profile"), headless: true, port: 0 }));
    try {
      await assert.rejects(manager.launch({ headless: true }), (err: Error) => {
        return err.message.includes("The default browser file " + browser + " was refused") &&
          err.message.includes(kind === "script" ? "can be modified by this user" : "is a symlink this user can replace");
      });
    } finally {
      await manager.stop().catch(() => {});
    }
  });
}
