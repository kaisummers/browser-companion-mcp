#!/usr/bin/env node
/**
 * Living repeatable staging verification playbook for browser-companion-mcp.
 * Runs pre-flight helper/extension checks and all core staging regression suites.
 */
import { execFileSync } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const SUITES = [
  "dist/test/ag_inc_049_ag_cr_202_user_session_isolation.test.js",
  "dist/test/user_browser_session.test.js",
  "dist/test/user_browser_session_reaudit.test.js",
  "dist/test/ag_inc_050_firefox_fixes.test.js",
  "dist/test/ag_cr_201_203_204_helpers_and_extensions.test.js",
];

console.log("[playbook] Step 1/3: Building TypeScript...");
execFileSync("npm", ["run", "build"], { cwd: ROOT, stdio: "inherit" });

console.log("[playbook] Step 2/3: Running staging verification test suites...");
execFileSync(process.execPath, ["--import", "./scripts/test_writable_browser.mjs", "--test", ...SUITES], { cwd: ROOT, stdio: "inherit" });

console.log("[playbook] Step 3/3: All staging playbook checks PASSED.");
