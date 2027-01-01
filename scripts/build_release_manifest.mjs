#!/usr/bin/env node
// Release manifest (AG-CR-259): facts for docs, metadata and MCP instructions, read from the built server.
// Runs after tsc in "npm run build". Starts dist/src/index.js over stdio and calls tools/list.
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const pkg = JSON.parse(fs.readFileSync(path.join(root, "package.json"), "utf8"));

export function npm_dist_tag(version, env = process.env, publish_config = pkg.publishConfig) {
  const from_env = (env.BCM_NPM_DIST_TAG ?? "").trim();
  if (from_env) return from_env;
  const from_pkg = typeof publish_config?.tag === "string" ? publish_config.tag.trim() : "";
  if (from_pkg) return from_pkg;
  return /-/.test(version) ? "beta" : "latest";
}

function list_tools_over_stdio() {
  return new Promise((resolve, reject) => {
    const home = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-manifest-"));
    const child = spawn(process.execPath, [path.join(root, "dist", "src", "index.js")], {
      cwd: root,
      env: {
        ...process.env,
        HOME: home,
        USERPROFILE: home,
        XDG_DATA_HOME: path.join(home, "data"),
        XDG_CONFIG_HOME: path.join(home, "config"),
        XDG_RUNTIME_DIR: path.join(home, "run"),
        BROWSER_COMPANION_PROFILE_DIR: path.join(home, "profile"),
      },
      stdio: ["pipe", "pipe", "pipe"],
    });
    let buf = "";
    const timer = setTimeout(() => { child.kill(); reject(new Error("tools/list timed out")); }, 20000);
    child.stdout.on("data", (chunk) => {
      buf += chunk.toString("utf8");
      let nl;
      while ((nl = buf.indexOf("\n")) >= 0) {
        const line = buf.slice(0, nl).trim();
        buf = buf.slice(nl + 1);
        if (!line) continue;
        let msg;
        try { msg = JSON.parse(line); } catch { continue; }
        if (msg.id === 2) {
          clearTimeout(timer);
          child.stdin.end();
          child.kill();
          fs.rmSync(home, { recursive: true, force: true });
          if (msg.error) reject(new Error("tools/list failed: " + JSON.stringify(msg.error)));
          else resolve(msg.result.tools.map((t) => t.name));
        }
      }
    });
    child.on("error", reject);
    const send = (m) => child.stdin.write(JSON.stringify(m) + "\n");
    send({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "bcm-release-manifest", version: "0" } } });
    send({ jsonrpc: "2.0", method: "notifications/initialized" });
    send({ jsonrpc: "2.0", id: 2, method: "tools/list" });
  });
}

async function http_bearer_required_on_loopback() {
  // Ask the built HTTP server itself: start it on loopback with no token and see whether it refuses.
  const http = await import(pathToFileURL(path.join(root, "dist", "src", "http.js")).href);
  const { loadConfig } = await import(pathToFileURL(path.join(root, "dist", "src", "config.js")).href);
  const home = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-manifest-http-"));
  try {
    const config = loadConfig({ profileDir: path.join(home, "profile") }, { ...process.env, HOME: home });
    const handle = await http.startHttpServer(config, { host: "127.0.0.1", port: 0 });
    await handle.close?.();
    return false;
  } catch (e) {
    if (/requires an auth token/i.test(String(e?.message ?? e))) return true;
    throw e;
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
}

async function tool_groups(tool_names) {
  // Tool groups (AG-CR-111) are optional: if the built server has no groups module, every listed tool is in one default group.
  for (const candidate of ["tool-groups.js", "tool_groups.js"]) {
    const file = path.join(root, "dist", "src", candidate);
    if (!fs.existsSync(file)) continue;
    const mod = await import(pathToFileURL(file).href);
    const describe = mod.describe_tool_groups ?? mod.tool_groups_manifest ?? mod.describeToolGroups;
    if (typeof describe === "function") {
      const got = await describe(tool_names);
      return { available: true, ...got };
    }
  }
  return { available: false, groups: [{ name: "default", tools: tool_names, hidden_by_default: false }], hidden_by_default: [] };
}

function gnome_helper_version() {
  const dir = path.join(root, "gnome-extension");
  for (const name of fs.readdirSync(dir)) {
    const meta = path.join(dir, name, "metadata.json");
    if (fs.existsSync(meta)) {
      const v = JSON.parse(fs.readFileSync(meta, "utf8")).version;
      if (Number.isInteger(v)) return v;
    }
  }
  return null;
}

async function main() {
  const config = await import(pathToFileURL(path.join(root, "dist", "src", "config.js")).href);
  const discovery_src = fs.readFileSync(path.join(root, "src", "discovery.ts"), "utf8");
  const tool_names = await list_tools_over_stdio();
  const families = [...config.BROWSER_FAMILIES];
  const auto_detected = families.filter((f) => f !== "firefox");
  // Firefox is in the fallback candidate list, but an OS-default Firefox is ignored (systemDefaultChromiumBinary).
  const firefox_default_ignored = /if \(family === "firefox"\) return undefined;/.test(discovery_src);
  const version = pkg.version;
  const manifest = {
    schema: "bcm-release-manifest/1",
    name: pkg.name,
    version,
    npm_dist_tag: npm_dist_tag(version),
    npm_install_spec: pkg.name + "@" + npm_dist_tag(version),
    tools: { count: tool_names.length, names: tool_names },
    tool_groups: await tool_groups(tool_names),
    browsers: {
      known_keys: [...config.BROWSER_KEYS],
      auto_detected,
      default_allowed: config.parseAllowedBrowsers(undefined),
      firefox: { protocol: "bidi", os_default_ignored: firefox_default_ignored, selection: "explicit --browser firefox, or fallback only when no Chromium-family browser is installed" },
      custom_browser_flag: "--browser <path>",
    },
    flags: {
      http_bearer_required_on_loopback: await http_bearer_required_on_loopback(),
      http_bearer_min_length: config.MIN_AUTH_TOKEN_LENGTH,
      allowed_browsers_flag: "--allowed-browsers",
    },
    gnome_helper_version: gnome_helper_version(),
    support_table: [
      { browser: "Google Chrome", engine: "Chromium (CDP)", linux: "Auto-detected", macos: "Auto-detected", windows: "Auto-detected" },
      { browser: "Brave", engine: "Chromium (CDP)", linux: "Auto-detected", macos: "Auto-detected", windows: "Auto-detected" },
      { browser: "Microsoft Edge", engine: "Chromium (CDP)", linux: "Auto-detected", macos: "Auto-detected", windows: "Auto-detected" },
      { browser: "Chromium", engine: "Chromium (CDP)", linux: "Auto-detected", macos: "Auto-detected", windows: "Auto-detected" },
      { browser: "Firefox (standard, ESR, Developer Edition, Nightly)", engine: "WebDriver BiDi", linux: "Explicit selection", macos: "Explicit selection", windows: "Explicit selection" },
      { browser: "Vivaldi", engine: "Chromium (CDP)", linux: "Untested (custom --browser path)", macos: "Untested (custom --browser path)", windows: "Untested (custom --browser path)" },
      { browser: "Opera", engine: "Chromium (CDP)", linux: "Untested (custom --browser path)", macos: "Untested (custom --browser path)", windows: "Untested (custom --browser path)" },
      { browser: "Safari", engine: "WebKit", linux: "Not supported", macos: "Not supported", windows: "Not supported" },
    ],
  };
  fs.mkdirSync(path.join(root, "dist"), { recursive: true });
  fs.writeFileSync(path.join(root, "dist", "release-manifest.json"), JSON.stringify(manifest, null, 2) + "\n");
  console.log("release manifest: " + manifest.version + " (" + manifest.npm_dist_tag + "), " + manifest.tools.count + " tools");
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch((e) => { console.error(e); process.exit(1); });
}
