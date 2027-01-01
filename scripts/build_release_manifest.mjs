#!/usr/bin/env node
// Release manifest (AG-CR-259): facts for docs, metadata and MCP instructions, read from the built server.
// Runs after tsc in "npm run build". Starts dist/src/index.js over stdio and calls tools/list.
import { spawn, execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";



function manifest_commit(env = process.env) {
  const from_ci = (env.CI_COMMIT_SHA ?? "").trim();
  if (/^[0-9a-f]{7,40}$/i.test(from_ci)) return from_ci.toLowerCase();
  try {
    const sha = execFileSync("git", ["rev-parse", "HEAD"], { cwd: root, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim();
    if (/^[0-9a-f]{7,40}$/i.test(sha)) return sha.toLowerCase();
  } catch { /* not a git checkout */ }
  return "unknown";
}

function probe_env() {
  return {
    PATH: "",
    PROGRAMFILES: "C:\\Program Files",
    "PROGRAMFILES(X86)": "C:\\Program Files (x86)",
    LOCALAPPDATA: "C:\\Users\\u\\AppData\\Local",
  };
}

function candidate_names(discovery, platform) {
  return discovery.candidateBinaries(probe_env(), platform).map((p) => p.split(/[\\/]/).pop() ?? "");
}

function has_family(discovery, platform, family) {
  return discovery.candidateBinaries(probe_env(), platform).some((p) => discovery.familyOfBinary(p) === family);
}

function has_custom_name(discovery, platform, name_re) {
  return discovery.candidateBinaries(probe_env(), platform).some((p) => {
    const base = p.split(/[\\/]/).pop() ?? "";
    return !discovery.familyOfBinary(p) && name_re.test(base);
  });
}

function firefox_os_default_ignored(discovery) {
  const ids = {
    linux: "firefox.desktop",
    darwin: "org.mozilla.firefox",
    win32: "FirefoxURL",
  };
  return Object.entries(ids).every(([platform, id]) => {
    const chosen = discovery.systemDefaultChromiumBinary({
      platform,
      env: probe_env(),
      detectDefault: () => id,
      isExecutable: () => true,
    });
    return chosen === undefined;
  });
}

function cell(status, source, tested_on) {
  const out = { status, source };
  if (tested_on) out.tested_on = tested_on;
  return out;
}

function chromium_cell(discovery, platform, family) {
  if (has_family(discovery, platform, family)) return cell("Auto-detected", "build");
  return cell("Not in the detection candidates", "build");
}

function firefox_cell(discovery, platform, ignored) {
  if (!has_family(discovery, platform, "firefox")) return cell("Not in the detection candidates", "build");
  if (ignored) return cell("Explicit selection", "build");
  return cell("Detected", "build");
}

function custom_cell(discovery, platform, name_re) {
  if (has_custom_name(discovery, platform, name_re)) {
    return cell("Listed as a custom candidate, untested", "build");
  }
  return cell("Untested (custom --browser path)", "not_tested");
}

function safari_cell(discovery, platform) {
  const listed = discovery.candidateBinaries(probe_env(), platform).some((p) => /safari/i.test(p));
  if (listed) return cell("Listed in detection candidates", "build");
  return cell("Not supported", "build");
}

function build_support_table(discovery) {
  const ignored = firefox_os_default_ignored(discovery);
  const platforms = [["linux", "linux"], ["macos", "darwin"], ["windows", "win32"]];
  const row = (browser, engine, make) => {
    const out = { browser, engine };
    for (const [key, platform] of platforms) out[key] = make(platform);
    return out;
  };
  return [
    row("Google Chrome", "Chromium (CDP)", (platform) => chromium_cell(discovery, platform, "chrome")),
    row("Brave", "Chromium (CDP)", (platform) => chromium_cell(discovery, platform, "brave")),
    row("Microsoft Edge", "Chromium (CDP)", (platform) => chromium_cell(discovery, platform, "edge")),
    row("Chromium", "Chromium (CDP)", (platform) => chromium_cell(discovery, platform, "chromium")),
    row("Firefox (standard, ESR, Developer Edition, Nightly)", "WebDriver BiDi", (platform) => firefox_cell(discovery, platform, ignored)),
    row("Vivaldi", "Chromium (CDP)", (platform) => custom_cell(discovery, platform, /^vivaldi(\.exe)?$/i)),
    row("Opera", "Chromium (CDP)", (platform) => custom_cell(discovery, platform, /^opera(\.exe)?$/i)),
    row("Safari", "WebKit", (platform) => safari_cell(discovery, platform)),
  ];
}

async function validate_manifest(manifest) {
  const Ajv2020 = (await import("ajv/dist/2020.js")).default;
  const schema = JSON.parse(fs.readFileSync(path.join(root, "schemas", "release-manifest.schema.json"), "utf8"));
  const ajv = new Ajv2020({ strict: true, allErrors: true });
  const validate = ajv.compile(schema);
  if (!validate(manifest)) {
    throw new Error("release manifest failed schema validation: " + JSON.stringify(validate.errors));
  }
}

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const pkg = JSON.parse(fs.readFileSync(path.join(root, "package.json"), "utf8"));

export function npm_dist_tag(version, env = process.env, publish_config = pkg.publishConfig) {
  const from_env = (env.BCM_NPM_DIST_TAG ?? "").trim();
  if (from_env) return from_env;
  const from_pkg = typeof publish_config?.tag === "string" ? publish_config.tag.trim() : "";
  if (from_pkg) return from_pkg;
  return /-/.test(version) ? "beta" : "latest";
}

function path_override(name, fallback) {
  const prefix = "--" + name + "=";
  if (process.env.CI && process.argv.slice(2).some((a) => a === "--" + name || a.startsWith(prefix))) {
    throw new Error("--" + name + " is not allowed when CI is set");
  }
  const arg = process.argv.slice(2).find((a) => a.startsWith(prefix));
  if (arg === undefined) return fallback;
  const value = arg.slice(prefix.length);
  if (!value) throw new Error("--" + name + " requires a path");
  return path.resolve(value);
}

function child_server_env(home) {
  // Minimal env for the stdio tools/list probe: do not pass tokens or the rest of process.env.
  const env = {
    HOME: home,
    USERPROFILE: home,
    XDG_DATA_HOME: path.join(home, "data"),
    XDG_CONFIG_HOME: path.join(home, "config"),
    XDG_RUNTIME_DIR: path.join(home, "run"),
    BROWSER_COMPANION_PROFILE_DIR: path.join(home, "profile"),
  };
  for (const key of ["PATH", "NODE_ENV", "LANG", "LC_ALL", "LC_CTYPE", "TZ"]) {
    if (process.env[key]) env[key] = process.env[key];
  }
  return env;
}

function list_tools_over_stdio(server_entry, selected_groups) {
  return new Promise((resolve, reject) => {
    const home = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-manifest-"));
    const child = spawn(process.execPath, [server_entry], {
      cwd: root,
      env: { ...child_server_env(home), ...(selected_groups ? { BCM_TOOLS: selected_groups } : {}) },
      stdio: ["pipe", "pipe", "pipe"],
    });
    let buf = "";
    let done = false;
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
          done = true;
          clearTimeout(timer);
          child.stdin.end();
          child.kill();
          fs.rmSync(home, { recursive: true, force: true });
          if (msg.error) reject(new Error("tools/list failed: " + JSON.stringify(msg.error)));
          else resolve(msg.result.tools);
        }
      }
    });
    child.on("error", reject);
    child.stdin.on("error", () => { /* closed child is handled below */ });
    child.on("close", (code, signal) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      fs.rmSync(home, { recursive: true, force: true });
      reject(new Error("server " + server_entry + " exited before tools/list (" + (code ?? signal) + ")"));
    });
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

function tool_summary(definitions, mod) {
  return { count: definitions.length, approximate_tokens: mod.approximate_tokens(definitions) };
}

async function load_tool_groups_module() {
  for (const candidate of ["tool-groups.js", "tool_groups.js"]) {
    const file = path.join(root, "dist", "src", candidate);
    if (fs.existsSync(file)) return import(pathToFileURL(file).href);
  }
  return null;
}

function tool_groups(definitions, mod) {
  const tool_names = definitions.map((t) => t.name);
  if (mod?.TOOL_GROUPS) {
    const is_default = (name) => mod.is_tool_loaded(name, mod.DEFAULT_TOOL_GROUPS);
    const groups = mod.TOOL_GROUPS.map((name) => {
      const members = definitions.filter((t) => Object.hasOwn(mod.TOOL_GROUP_BY_TOOL, t.name) && mod.TOOL_GROUP_BY_TOOL[t.name] === name);
      return {
        name,
        tools: members.map((t) => t.name),
        hidden_by_default: mod.RESTRICTED_TOOL_GROUPS.includes(name),
        approximate_tokens: mod.approximate_tokens(members),
      };
    });
    const unmapped = definitions.filter((t) => !Object.hasOwn(mod.TOOL_GROUP_BY_TOOL, t.name));
    if (unmapped.length) {
      groups.push({ name: "unmapped", tools: unmapped.map((t) => t.name), hidden_by_default: true, approximate_tokens: mod.approximate_tokens(unmapped) });
    }
    return {
      available: true,
      groups,
      hidden_by_default: tool_names.filter((name) => !is_default(name)),
      standard: tool_summary(definitions.filter((t) => is_default(t.name)), mod),
      every_group: tool_summary(definitions, mod),
    };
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
  const server_entry = path_override("server-entry", path.join(root, "dist", "src", "index.js"));
  const output = path_override("output", path.join(root, "dist", "release-manifest.json"));
  const config = await import(pathToFileURL(path.join(root, "dist", "src", "config.js")).href);
  const discovery = await import(pathToFileURL(path.join(root, "dist", "src", "discovery.js")).href);
  const groups_module = await load_tool_groups_module();
  // Describe every tool in this release. This read-only probe does not change the default selection for users.
  const selected_groups = groups_module?.TOOL_GROUPS?.join(",");
  const tool_definitions = await list_tools_over_stdio(server_entry, selected_groups);
  const tool_names = tool_definitions.map((t) => t.name);
  const families = [...config.BROWSER_FAMILIES];
  const auto_detected = families.filter((f) => f !== "firefox");
  // Firefox is in the fallback candidate list, but an OS-default Firefox is ignored (systemDefaultChromiumBinary).
  const firefox_default_ignored = firefox_os_default_ignored(discovery);
  const version = pkg.version;
  const manifest = {
    schema: "bcm-release-manifest/1",
    generated_at: new Date().toISOString(),
    commit: manifest_commit(),
    name: pkg.name,
    version,
    npm_dist_tag: npm_dist_tag(version),
    npm_install_spec: pkg.name + "@" + npm_dist_tag(version),
    tools: { count: tool_names.length, names: tool_names },
    tool_groups: tool_groups(tool_definitions, groups_module),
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
    support_table: build_support_table(discovery),
  };
  await validate_manifest(manifest);
  fs.mkdirSync(path.dirname(output), { recursive: true });
  fs.writeFileSync(output, JSON.stringify(manifest, null, 2) + "\n");
  console.log("release manifest: " + manifest.version + " (" + manifest.npm_dist_tag + "), " + manifest.tools.count + " tools");
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch((e) => { console.error(e); process.exit(1); });
}
