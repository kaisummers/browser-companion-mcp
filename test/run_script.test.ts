import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { after, before, describe, test } from "node:test";
import { Companion } from "../src/companion.js";
import { loadConfig } from "../src/config.js";
import { PrivacyStandOffError } from "../src/privacy.js";
import {
  PERSON_ENTERS_NOTE,
  RUN_SCRIPT_SCHEMA_VERSION,
  default_script_dir,
  build_sensitive_target_check_script,
  is_sensitive_field_hint,
  list_run_scripts,
  load_run_script,
  resolve_safe_script_path,
  save_run_script,
  validate_run_script,
  type RunScript,
} from "../src/run_script.js";
import { remove_snap_safe_firefox_profiles } from "./firefox_profile_cleanup.js";

function make_temp_dir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

describe("AG-CR-112 run_script unit tests", () => {
  const dirs: string[] = [];
  after(() => {
    for (const d of dirs) fs.rmSync(d, { recursive: true, force: true });
  });

  test("default_script_dir uses <profile>/scripts or BCM_SCRIPT_DIR override", () => {
    const profile = "/tmp/bcm-example-profile";
    assert.equal(default_script_dir(profile, {}), path.join(path.resolve(profile), "scripts"));
    assert.equal(
      default_script_dir(profile, { BCM_SCRIPT_DIR: "/tmp/custom-scripts" }),
      path.resolve("/tmp/custom-scripts"),
    );
  });

  test("resolve_safe_script_path confines saves/loads and blocks traversal & symlinks", () => {
    const root = make_temp_dir("bcm-script-root-");
    const outside = make_temp_dir("bcm-script-out-");
    dirs.push(root, outside);
    const scripts_dir = path.join(root, "scripts");

    const ok = resolve_safe_script_path("flow.json", scripts_dir);
    assert.equal(ok, path.join(fs.realpathSync.native(scripts_dir), "flow.json"));

    assert.throws(() => resolve_safe_script_path("../escape.json", scripts_dir), /Refusing to access script outside/);
    assert.throws(
      () => resolve_safe_script_path(path.join(outside, "escape.json"), scripts_dir),
      /Refusing to access script outside/,
    );
    assert.throws(() => resolve_safe_script_path("bad\0name.json", scripts_dir), /Invalid script path/);

    if (process.platform !== "win32") {
      const outside_file = path.join(outside, "target.json");
      fs.writeFileSync(outside_file, "{}", "utf8");
      const sym_file = path.join(scripts_dir, "link.json");
      fs.symlinkSync(outside_file, sym_file);
      assert.throws(() => resolve_safe_script_path("link.json", scripts_dir), /escapes scripts directory|symbolic link/);

      const sym_dir = path.join(scripts_dir, "sublink");
      fs.symlinkSync(outside, sym_dir);
      assert.throws(() => resolve_safe_script_path("sublink/escape.json", scripts_dir), /escapes scripts directory|symbolic link/);
    }
  });

  test("save_run_script, load_run_script, and list_run_scripts round-trip with 0600 permissions", () => {
    const root = make_temp_dir("bcm-script-io-");
    dirs.push(root);
    const scripts_dir = path.join(root, "scripts");
    const script: RunScript = {
      schema_version: RUN_SCRIPT_SCHEMA_VERSION,
      name: "demo",
      recorded_at: "2026-12-26T00:00:00.000Z",
      start_url: "http://127.0.0.1:8080/start",
      steps: [
        { step: 1, action: "type_text", selector: "#q", text: "hello" },
        { step: 2, action: "click", selector: "#go" },
      ],
    };

    const saved = save_run_script(script, "demo.json", scripts_dir);
    assert.ok(fs.existsSync(saved.saved_to));
    if (process.platform !== "win32") {
      const mode = fs.statSync(saved.saved_to).mode & 0o777;
      assert.equal(mode, 0o600, `expected mode 0600, got ${mode.toString(8)}`);
    }

    const loaded = load_run_script("demo.json", scripts_dir);
    assert.equal(loaded.script.name, "demo");
    assert.equal(loaded.script.steps.length, 2);

    const listed = list_run_scripts(scripts_dir);
    assert.equal(listed.length, 1);
    assert.equal(listed[0].name, "demo.json");
  });


  test("generated sensitivity script splits autocomplete on whitespace and classifies secret fields", () => {
    const generated = build_sensitive_target_check_script("#field");
    assert.equal(generated.includes("ac.split(/\\s+/)"), true, "generated JS must split on whitespace");
    assert.equal(generated.includes("ac.split(/s+/)"), false, "template literal must not drop the backslash");

    const classify = (attrs: Record<string, string>) => {
      const el = {
        tagName: "INPUT",
        getAttribute(name: string) { return attrs[name] ?? null; },
      };
      const document = {
        body: {},
        documentElement: {},
        activeElement: el,
        querySelector() { return el; },
      };
      const bcmFind = () => ({ el });
      return new Function("document", "bcmFind", `return ${generated};`)(document, bcmFind) as { sensitive: boolean; reason: string | null };
    };

    for (const ac of ["current-password", "new-password", "section-login current-password"]) {
      const got = classify({ type: "text", autocomplete: ac });
      assert.equal(got.sensitive, true, ac);
      assert.equal(got.reason, "password-field", ac);
    }
    assert.equal(classify({ type: "text", autocomplete: "one-time-code" }).sensitive, true);
    assert.equal(classify({ type: "text", autocomplete: "cc-number" }).sensitive, true);
    assert.equal(classify({ type: "password" }).sensitive, true);
    assert.equal(classify({ type: "text", name: "user_password" }).sensitive, true);
    assert.equal(classify({ type: "text", name: "nickname" }).sensitive, false);
  });

  test("save and load refuse symlink and hard-link script files", () => {
    if (process.platform === "win32") return;
    const root = make_temp_dir("bcm-script-link-");
    const outside = make_temp_dir("bcm-script-link-out-");
    dirs.push(root, outside);
    const scripts_dir = path.join(root, "scripts");
    const script: RunScript = {
      schema_version: RUN_SCRIPT_SCHEMA_VERSION,
      recorded_at: "2026-12-26T00:00:00.000Z",
      steps: [{ step: 1, action: "click", selector: "#go" }],
    };
    save_run_script(script, "plain.json", scripts_dir);
    const outside_file = path.join(outside, "outside.json");
    fs.writeFileSync(outside_file, JSON.stringify(script), "utf8");
    const sym = path.join(scripts_dir, "sym.json");
    fs.symlinkSync(outside_file, sym);
    assert.throws(() => save_run_script(script, "sym.json", scripts_dir), /symbolic link|escapes scripts directory/);
    assert.throws(() => load_run_script("sym.json", scripts_dir), /symbolic link|escapes scripts directory/);
    assert.equal(fs.readFileSync(outside_file, "utf8"), JSON.stringify(script));

    const hard = path.join(scripts_dir, "hard.json");
    fs.linkSync(path.join(scripts_dir, "plain.json"), hard);
    assert.throws(() => save_run_script(script, "hard.json", scripts_dir), /single-link/);
    assert.throws(() => load_run_script("hard.json", scripts_dir), /single-link/);
    assert.throws(() => load_run_script("plain.json", scripts_dir), /single-link/);
  });

  test("validate_run_script rejects unsafe URLs, unknown actions, and malformed steps", () => {
    assert.throws(() => validate_run_script({ schema_version: 2, steps: [] }), /schema_version/);
    assert.throws(
      () => validate_run_script({ schema_version: 1, steps: [{ action: "evaluate_page", expression: "alert(1)" }] }),
      /unsupported action/,
    );
    assert.throws(
      () => validate_run_script({ schema_version: 1, steps: [{ action: "navigate_tab", url: "javascript:alert(1)" }] }),
      /not allowed/,
    );
    assert.throws(
      () => validate_run_script({ schema_version: 1, steps: [{ action: "navigate_tab", url: "file:///etc/passwd" }] }),
      /not allowed/,
    );
    assert.throws(
      () => validate_run_script({ schema_version: 1, steps: [{ action: "click" }] }),
      /requires selector or both x and y/,
    );
  });

  test("is_sensitive_field_hint detects password/OTP/card/secret hints without false positives", () => {
    assert.equal(is_sensitive_field_hint("#password"), true);
    assert.equal(is_sensitive_field_hint(undefined, "One-time code"), true);
    assert.equal(is_sensitive_field_hint("input[name=cvv]"), true);
    assert.equal(is_sensitive_field_hint("#api_secret"), true);
    assert.equal(is_sensitive_field_hint("#full_name", "Full name"), false);
    assert.equal(is_sensitive_field_hint("#search_box", "Search"), false);
  });
});

function start_fixture_server(): Promise<{ server: http.Server; base_url: string }> {
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      const url = new URL(req.url ?? "/", "http://127.0.0.1");
      res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
      if (url.pathname === "/flow") {
        const version = url.searchParams.get("v") ?? "1";
        const btn_html =
          version === "1"
            ? `<button id="apply-btn" type="button" onclick="document.getElementById('result').textContent = 'Applied: ' + document.getElementById('name').value;">Apply</button>`
            : `<button id="renamed-btn" type="button">Apply (renamed)</button>`;
        res.end(`<!doctype html><html><head><title>Flow v${version}</title></head><body>
          <label for="name">Name</label>
          <input id="name" name="name" type="text" />
          ${btn_html}
          <div id="result">Waiting</div>
          <label for="api_secret">API Secret</label>
          <input id="api_secret" name="api_secret" type="text" />
        </body></html>`);
        return;
      }
      if (url.pathname === "/login") {
        res.end(`<!doctype html><html><head><title>Sign in</title></head><body>
          <form>
            <input id="user" name="user" type="text" />
            <input id="pw" name="password" type="password" />
            <button id="login-btn" type="submit">Sign in</button>
          </form>
        </body></html>`);
        return;
      }

      if (url.pathname === "/shown") {
        res.end(`<!doctype html><html><head><title>Profile</title></head><body>
          <label for="shown">Shown password</label>
          <input id="shown" type="text" autocomplete="current-password" />
          <label for="named">Named password</label>
          <input id="named" name="user_password" type="text" />
          <label for="nick">Nickname</label>
          <input id="nick" name="nickname" type="text" />
        </body></html>`);
        return;
      }
      res.end("<!doctype html><html><head><title>Home</title></head><body><p>OK</p></body></html>");
    });
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address() as { port: number };
      resolve({ server, base_url: `http://127.0.0.1:${addr.port}` });
    });
  });
}


async function assert_secret_fields_are_not_recorded_or_replayed(
  companion: Companion,
  base_url: string,
  browser?: "firefox",
): Promise<void> {
  const opened = await companion.openTab({ url: `${base_url}/shown`, ...(browser ? { browser } : {}), tag: "secret-fields" });
  const tab_id = String(opened.targetId);
  const secrets = ["ShownSecret-AAA", "NamedSecret-BBB", "PressSecretQ", "FillShown-CCC", "FillNamed-DDD"];

  await companion.record_script(tab_id, { action: "start", name: "secret-fields" });
  const typed_shown = await companion.typeText(tab_id, { selector: "#shown", text: "ShownSecret-AAA", clear: true });
  const typed_named = await companion.typeText(tab_id, { selector: "#named", text: "NamedSecret-BBB", clear: true });
  await companion.click(tab_id, { selector: "#shown" });
  const pressed = await companion.pressKey(tab_id, "Q");
  const filled = await companion.fillForm(tab_id, [
    { selector: "#shown", value: "FillShown-CCC" },
    { selector: "#named", value: "FillNamed-DDD" },
    { selector: "#nick", value: "plain-nick" },
  ]);
  const stopped = await companion.record_script(tab_id, { action: "stop", save_path: "secret-fields.json" });
  const saved = fs.readFileSync(String(stopped.saved_to), "utf8");
  const responses = JSON.stringify({ typed_shown, typed_named, pressed, filled, stopped });
  for (const secret of secrets) {
    assert.equal(saved.includes(secret), false, `saved script leaked ${secret}`);
    assert.equal(responses.includes(secret), false, `MCP response leaked ${secret}`);
  }
  const parsed = JSON.parse(saved) as RunScript;
  const actions = parsed.steps.map((step) => step.action);
  assert.ok(actions.includes("type_text"));
  assert.ok(actions.includes("press_key"));
  assert.ok(actions.includes("fill_form"));
  for (const step of parsed.steps) {
    if (step.action === "type_text" || step.action === "press_key" || step.action === "fill_form") {
      if (step.action === "fill_form") {
        const fields = step.fields ?? [];
        const nick = fields.find((f) => f.selector === "#nick");
        if (nick) assert.equal(nick.value, "plain-nick");
        for (const field of fields) {
          if (field.selector === "#shown" || field.selector === "#named") {
            assert.equal(field.person_enters, true);
            assert.equal(field.value, undefined);
          }
        }
      } else {
        assert.equal("person_enters" in step && step.person_enters === true, true, `${step.action} must be person enters`);
        assert.equal("text" in step ? step.text : undefined, undefined);
        assert.equal("key" in step ? step.key : undefined, undefined);
      }
    }
  }

  const replay_type = await companion.replay_script(tab_id, {
    script: {
      schema_version: 1,
      recorded_at: new Date().toISOString(),
      steps: [{ step: 1, action: "type_text", selector: "#shown", text: "ReplayShown-EEE" }],
    },
  });
  assert.equal(replay_type.status, "paused_for_person", replay_type.message);
  assert.notEqual(replay_type.status, "completed");

  const replay_named = await companion.replay_script(tab_id, {
    script: {
      schema_version: 1,
      recorded_at: new Date().toISOString(),
      steps: [{ step: 1, action: "type_text", selector: "#named", text: "ReplayNamed-FFF" }],
    },
  });
  assert.equal(replay_named.status, "paused_for_person", replay_named.message);

  await companion.click(tab_id, { selector: "#named" });
  const replay_press = await companion.replay_script(tab_id, {
    script: {
      schema_version: 1,
      recorded_at: new Date().toISOString(),
      steps: [{ step: 1, action: "press_key", key: "Z" }],
    },
  });
  assert.equal(replay_press.status, "paused_for_person", replay_press.message);

  const replay_fill = await companion.replay_script(tab_id, {
    script: {
      schema_version: 1,
      recorded_at: new Date().toISOString(),
      steps: [{
        step: 1,
        action: "fill_form",
        fields: [
          { selector: "#shown", value: "ReplayFillShown-GGG" },
          { selector: "#named", value: "ReplayFillNamed-HHH" },
        ],
      }],
    },
  });
  assert.equal(replay_fill.status, "paused_for_person", replay_fill.message);
  assert.equal(JSON.stringify(replay_fill).includes("ReplayFillShown-GGG"), false);

  await companion.closeTab(tab_id);
}

describe("AG-CR-112 live browser record_script & replay_script (Chromium)", () => {
  let server: http.Server;
  let base_url = "";
  let profile_dir = "";
  let companion: Companion;

  before(async () => {
    ({ server, base_url } = await start_fixture_server());
    profile_dir = make_temp_dir("bcm-run-script-");
    const config = loadConfig({ profileDir: profile_dir, headless: true });
    companion = new Companion(config);
    await companion.launch({ headless: true });
  });

  after(async () => {
    try { await companion?.stop({ force: true }); } catch {}
    try { server?.close(); } catch {}
    if (profile_dir) fs.rmSync(profile_dir, { recursive: true, force: true });
  });

  test("records a three-step flow, replays it cleanly, and stops at step 2 when page changes", async () => {
    const opened = await companion.openTab({ url: `${base_url}/flow?v=1`, tag: "script-test" });
    const tab_id = String(opened.targetId);

    const started = await companion.record_script(tab_id, { action: "start", name: "three-step" });
    assert.equal(started.recording, true);

    // Step 1: type name
    await companion.typeText(tab_id, { selector: "#name", text: "Ada Lovelace", clear: true });
    // Step 2: click apply
    await companion.click(tab_id, { selector: "#apply-btn" });
    // Step 3: wait for result text
    const waited = await companion.waitFor(tab_id, { selector: "#result", text: "Applied: Ada Lovelace", timeoutMs: 3000 });
    assert.equal(waited.met, true);

    const stopped = await companion.record_script(tab_id, { action: "stop", save_path: "three-step.json" });
    assert.equal(stopped.recording, false);
    assert.equal(stopped.step_count, 3);
    assert.equal(stopped.person_enters_steps, 0);
    const saved_to = String(stopped.saved_to);
    assert.ok(saved_to.startsWith(fs.realpathSync.native(path.join(profile_dir, "scripts"))));

    const raw_json = JSON.parse(fs.readFileSync(saved_to, "utf8")) as RunScript;
    assert.equal(raw_json.schema_version, 1);
    assert.equal(raw_json.steps.length, 3);
    assert.equal(raw_json.steps[0].action, "type_text");
    assert.equal(raw_json.steps[1].action, "click");
    assert.equal(raw_json.steps[2].action, "wait_for");

    // Reset page to clean v=1 state and replay without AI
    await companion.navigateTab(tab_id, `${base_url}/flow?v=1`, { force: true });
    const replay_ok = await companion.replay_script(tab_id, { script_path: "three-step.json" });
    assert.equal(replay_ok.ok, true, replay_ok.message);
    assert.equal(replay_ok.status, "completed");
    assert.equal(replay_ok.completed_steps, 3);
    assert.equal(replay_ok.total_steps, 3);

    const extracted = await companion.extractPage(tab_id);
    assert.ok(String(extracted.text ?? "").includes("Applied: Ada Lovelace"));

    // Change page so step 2 (#apply-btn) no longer matches -> replay must stop cleanly at step 2
    await companion.navigateTab(tab_id, `${base_url}/flow?v=2`, { force: true });
    const replay_fail = await companion.replay_script(tab_id, { script_path: "three-step.json" });
    assert.equal(replay_fail.ok, false);
    assert.equal(replay_fail.status, "failed");
    assert.equal(replay_fail.completed_steps, 1);
    assert.equal(replay_fail.failed_step, 2);
    assert.equal(replay_fail.failed_action, "click");
    assert.equal(replay_fail.failed_selector, "#apply-btn");
    assert.match(replay_fail.message, /step 2/i);

    await companion.closeTab(tab_id);
  });

  test("honours privacy lock, never saves password/sensitive values, and marks them as 'person enters this'", async () => {
    const opened = await companion.openTab({ url: `${base_url}/flow?v=1`, tag: "privacy-script-test" });
    const tab_id = String(opened.targetId);

    await companion.record_script(tab_id, { action: "start", name: "sensitive-flow" });

    // Sensitive-named text input on non-locked page must still never save its value
    await companion.typeText(tab_id, { selector: "#api_secret", text: "top-secret-token-xyz" });

    // Navigate to privacy-locked login page with a password field
    const nav = await companion.navigateTab(tab_id, `${base_url}/login`, { force: true });
    assert.equal(nav.privacyLocked, true);

    // Attempting to type or fill on the locked page must throw PrivacyStandOffError
    await assert.rejects(
      () => companion.typeText(tab_id, { selector: "#pw", text: "MyRealPassword!42" }),
      (err: unknown) => err instanceof PrivacyStandOffError,
    );
    await assert.rejects(
      () => companion.fillForm(tab_id, [{ selector: "#pw", value: "SecondSecret!99" }]),
      (err: unknown) => err instanceof PrivacyStandOffError,
    );

    // Replaying on a privacy-locked tab must be refused
    await assert.rejects(
      () => companion.replay_script(tab_id, { script: { schema_version: 1, recorded_at: new Date().toISOString(), steps: [{ step: 1, action: "click", selector: "#login-btn" }] } }),
      (err: unknown) => err instanceof PrivacyStandOffError,
    );

    const stopped = await companion.record_script(tab_id, { action: "stop", save_path: "sensitive.json" });
    const raw_text = fs.readFileSync(String(stopped.saved_to), "utf8");
    assert.equal(raw_text.includes("top-secret-token-xyz"), false, "sensitive field text must never be saved");
    assert.equal(raw_text.includes("MyRealPassword!42"), false, "password text must never be saved");
    assert.equal(raw_text.includes("SecondSecret!99"), false, "fill_form password must never be saved");

    const parsed = JSON.parse(raw_text) as RunScript;
    const person_steps = parsed.steps.filter((s) => "person_enters" in s && s.person_enters === true);
    assert.equal(person_steps.length, 3, "expected 3 'person enters this' steps");
    for (const s of person_steps) {
      assert.equal("note" in s ? s.note : undefined, PERSON_ENTERS_NOTE);
    }

    // Starting a new recording while privacy-locked must also be refused
    await assert.rejects(
      () => companion.record_script(tab_id, { action: "start" }),
      (err: unknown) => err instanceof PrivacyStandOffError,
    );

    // Navigate back to a normal page and replay the script containing person_enters -> stops cleanly at step 1
    await companion.navigateTab(tab_id, `${base_url}/flow?v=1`, { force: true });
    const paused = await companion.replay_script(tab_id, { script_path: "sensitive.json" });
    assert.equal(paused.ok, false);
    assert.equal(paused.status, "paused_for_person");
    assert.equal(paused.failed_step, 1);
    assert.match(paused.message, /person enters this/i);

    await companion.closeTab(tab_id);
  });

  test("never records or replays shown-password and password-named text fields", async () => {
    await assert_secret_fields_are_not_recorded_or_replayed(companion, base_url);
  });

  test("refuses non-owned tab IDs for record_script and replay_script", async () => {
    await assert.rejects(() => companion.record_script("NOT-OWNED-TAB", { action: "start" }), /not owned|owned/i);
    await assert.rejects(
      () => companion.replay_script("NOT-OWNED-TAB", { script: { schema_version: 1, recorded_at: new Date().toISOString(), steps: [] } }),
      /not owned|owned/i,
    );
  });
});

const ff_bin = process.env.BCM_TEST_FIREFOX;
describe("AG-CR-112 live browser record_script & replay_script (Firefox)", { skip: !ff_bin }, () => {
  let server: http.Server;
  let base_url = "";
  let profile_dir = "";
  let companion: Companion;

  before(async () => {
    ({ server, base_url } = await start_fixture_server());
    profile_dir = make_temp_dir("bcm-run-script-ff-");
    const config = loadConfig({ profileDir: profile_dir, headless: true, browser: ff_bin, allowedBrowsers: ["firefox"] });
    companion = new Companion(config);
    await companion.launch({ headless: true, browser: "firefox" });
  });

  after(async () => {
    try { await companion?.stop({ force: true }); } catch {}
    try { server?.close(); } catch {}
    if (profile_dir) { remove_snap_safe_firefox_profiles([profile_dir]); fs.rmSync(profile_dir, { recursive: true, force: true }); }
  });

  test("never records or replays shown-password and password-named text fields on Firefox", async () => {
    await assert_secret_fields_are_not_recorded_or_replayed(companion, base_url, "firefox");
  });

  test("records and replays a three-step flow on Firefox and stops cleanly when step 2 fails", async () => {
    const opened = await companion.openTab({ url: `${base_url}/flow?v=1`, browser: "firefox", tag: "ff-script" });
    const tab_id = String(opened.targetId);

    await companion.record_script(tab_id, { action: "start", name: "ff-three-step" });
    await companion.typeText(tab_id, { selector: "#name", text: "Grace Hopper", clear: true });
    await companion.click(tab_id, { selector: "#apply-btn" });
    await companion.waitFor(tab_id, { selector: "#result", text: "Applied: Grace Hopper", timeoutMs: 3000 });
    await companion.record_script(tab_id, { action: "stop", save_path: "ff-flow.json" });

    await companion.navigateTab(tab_id, `${base_url}/flow?v=1`, { force: true });
    const ok = await companion.replay_script(tab_id, { script_path: "ff-flow.json" });
    assert.equal(ok.ok, true, ok.message);
    assert.equal(ok.completed_steps, 3);

    await companion.navigateTab(tab_id, `${base_url}/flow?v=2`, { force: true });
    const fail = await companion.replay_script(tab_id, { script_path: "ff-flow.json" });
    assert.equal(fail.ok, false);
    assert.equal(fail.failed_step, 2);
    assert.equal(fail.failed_selector, "#apply-btn");

    await companion.closeTab(tab_id);
  });
});
