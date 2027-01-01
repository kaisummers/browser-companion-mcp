import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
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
      const el: Record<string, unknown> = {
        tagName: "INPUT",
        getAttribute(name: string) { return attrs[name] ?? null; },
      };
      const document = {
        body: {},
        documentElement: {},
        activeElement: el,
        querySelector() { return el; },
      };
      el.ownerDocument = document;
      el.getRootNode = () => document;
      const state_key = Symbol.for("bcm.ever_password_isolated_state");
      (globalThis as Record<symbol, unknown>)[state_key] = { doc: document, installed_at_start: true, known_ordinary: new WeakSet([el]) };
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


  test("M4: classifier handles trailing autocomplete whitespace, webauthn, all cc-*, camelCase, and accessible names", () => {
    const generated = build_sensitive_target_check_script("#field");
    const classify = (
      attrs: Record<string, string>,
      opts?: {
        wrapping_label?: string;
        for_label?: string;
        labelledby_map?: Record<string, string>;
      },
    ) => {
      const el: Record<string, unknown> = {
        tagName: "INPUT",
        id: attrs.id ?? "",
        getAttribute(name: string) { return attrs[name] ?? null; },
        closest(sel: string) {
          return sel === "label" && opts?.wrapping_label ? { textContent: opts.wrapping_label } : null;
        },
      };
      const for_labels = opts?.for_label && attrs.id
        ? [{ getAttribute: (n: string) => (n === "for" ? attrs.id : null), textContent: opts.for_label }]
        : [];
      const doc = {
        body: {},
        documentElement: {},
        activeElement: el,
        querySelector() { return el; },
        querySelectorAll(sel: string) { return sel === "label[for]" ? for_labels : []; },
        getElementById(id: string) {
          return opts?.labelledby_map && opts.labelledby_map[id] ? { textContent: opts.labelledby_map[id] } : null;
        },
      };
      el.ownerDocument = doc;
      el.getRootNode = () => doc;
      const state_key = Symbol.for("bcm.ever_password_isolated_state");
      const known = new WeakSet([el]);
      (globalThis as Record<symbol, unknown>)[state_key] = { doc, installed_at_start: true, known_ordinary: known };
      const bcmFind = () => ({ el });
      return new Function("document", "bcmFind", `return ${generated};`) (doc, bcmFind) as {
        sensitive: boolean;
        reason: string | null;
      };
    };

    // Trailing whitespace and mid-list tokens
    assert.equal(classify({ type: "text", autocomplete: "current-password " }).sensitive, true);
    assert.equal(classify({ type: "text", autocomplete: "one-time-code  " }).sensitive, true);
    assert.equal(classify({ type: "text", autocomplete: "current-password extra-token" }).sensitive, true);
    // webauthn suffix
    assert.equal(classify({ type: "text", autocomplete: "username webauthn" }).sensitive, true);
    // All cc-* tokens
    for (const cc of ["cc-name", "cc-given-name", "cc-family-name", "cc-type", "cc-number", "cc-exp", "cc-csc"]) {
      assert.equal(classify({ type: "text", autocomplete: cc }).sensitive, true, cc);
    }
    // camelCase and snake_case names/ids
    assert.equal(classify({ type: "text", name: "userPassword" }).sensitive, true);
    assert.equal(classify({ type: "text", id: "creditCardNumber" }).sensitive, true);
    assert.equal(classify({ type: "text", name: "myOtpCode" }).sensitive, true);
    assert.equal(is_sensitive_field_hint("#userPassword"), true);
    // Accessible names: <label for>, wrapping <label>, aria-labelledby
    assert.equal(classify({ type: "text", id: "f1" }, { for_label: "Password" }).sensitive, true);
    assert.equal(classify({ type: "text", id: "f2" }, { wrapping_label: "Passcode" }).sensitive, true);
    assert.equal(
      classify({ type: "text", id: "f3", "aria-labelledby": "lbl_a" }, { labelledby_map: { lbl_a: "Security Code" } }).sensitive,
      true,
    );
    // Fields labelled as OTP
    assert.equal(classify({ type: "text", id: "c1" }, { for_label: "Enter OTP" }).sensitive, true);
    assert.equal(classify({ type: "text", id: "c2" }, { wrapping_label: "One-time code" }).sensitive, true);
    // Contenteditable fields (direct and descendant)
    const ce_host = {
      tagName: "DIV",
      isContentEditable: true,
      id: "secretEditor",
      getAttribute(name: string) { return name === "aria-label" ? "Recovery Secret" : name === "contenteditable" ? "true" : null; },
      closest() { return null; },
    };
    const ce_child = {
      tagName: "SPAN",
      isContentEditable: true,
      id: "",
      parentElement: ce_host,
      getAttribute() { return null; },
      closest(sel: string) { return sel.includes("contenteditable") ? ce_host : null; },
    };
    const ce_doc = { body: {}, documentElement: {}, activeElement: ce_child, querySelector() { return ce_child; }, querySelectorAll() { return []; }, getElementById() { return null; } };
    const ce_res = new Function("document", "bcmFind", `return ${generated};`) (ce_doc, () => ({ el: ce_child })) as { sensitive: boolean };
    assert.equal(ce_res.sensitive, true, "descendant inside sensitive contenteditable host must be sensitive");
    // Sticky type=password -> type=text stays sensitive once seen as password
    let current_type = "password";
    const toggle_el: Record<string, unknown> = {
      tagName: "INPUT",
      id: "plain_id",
      getAttribute(name: string) { return name === "type" ? current_type : null; },
      closest() { return null; },
    };
    const toggle_doc = { body: {}, documentElement: {}, activeElement: toggle_el, querySelector() { return toggle_el; }, querySelectorAll() { return []; }, getElementById() { return null; } };
    toggle_el.ownerDocument = toggle_doc;
    toggle_el.getRootNode = () => toggle_doc;
    const run_toggle = () => new Function("document", "bcmFind", `return ${generated};`) (toggle_doc, () => ({ el: toggle_el })) as { sensitive: boolean };
    assert.equal(run_toggle().sensitive, true, "type=password must be sensitive");
    current_type = "text";
    assert.equal(run_toggle().sensitive, true, "switched type=password -> type=text must stay sensitive");
    // Non-sensitive control stays clean
    assert.equal(classify({ type: "text", id: "city", name: "homeCity" }, { for_label: "City" }).sensitive, false);
  });

  test("L6/L7/L9: load refuses FIFOs without hanging, refuses symlinked parent dirs, and redacts malformed JSON errors", () => {
    const root = make_temp_dir("bcm-script-l679-");
    const outside = make_temp_dir("bcm-script-l679-out-");
    dirs.push(root, outside);
    const scripts_dir = path.join(root, "scripts");
    fs.mkdirSync(scripts_dir, { recursive: true, mode: 0o700 });

    // L9: malformed JSON must not echo file content in the thrown error message
    const canary = "CANARY_SECRET_L9_DO_NOT_ECHO";
    const bad_json = path.join(scripts_dir, "bad.json");
    fs.writeFileSync(bad_json, `{ ${canary} not json`, { mode: 0o600 });
    assert.throws(
      () => load_run_script("bad.json", scripts_dir),
      (err: unknown) => {
        const msg = err instanceof Error ? err.message : String(err);
        assert.match(msg, /invalid JSON syntax/i);
        assert.equal(msg.includes(canary), false, "parse error must not echo file contents");
        return true;
      },
    );

    if (process.platform !== "win32") {
      // L6: FIFO must fail immediately without blocking
      const fifo = path.join(scripts_dir, "pipe.json");
      execFileSync("mkfifo", [fifo]);
      assert.throws(() => load_run_script("pipe.json", scripts_dir), /single-link regular file/);

      // L7: parent directory symlink pointing outside root is refused on save and load
      const sym_parent = path.join(scripts_dir, "escaped");
      fs.symlinkSync(outside, sym_parent);
      const demo: RunScript = {
        schema_version: RUN_SCRIPT_SCHEMA_VERSION,
        recorded_at: "2026-12-26T00:00:00.000Z",
        steps: [{ step: 1, action: "click", selector: "#go" }],
      };
      assert.throws(() => save_run_script(demo, "escaped/out.json", scripts_dir), /escapes scripts directory|symbolic link/);
      assert.throws(() => load_run_script("escaped/out.json", scripts_dir), /escapes scripts directory|symbolic link/);
    }
  });

  test("validate_run_script rejects unsafe URLs, unknown actions, and malformed steps", () => {
    assert.throws(() => validate_run_script({ schema_version: 2, steps: [] }), /schema_version/);
    assert.throws(
      () => validate_run_script({ schema_version: 1, steps: [{ action: "not_a_tool", expression: "alert(1)" }] }),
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

  test("recording drops steps after the 500-step cap without a browser", async () => {
    const profile = make_temp_dir("bcm-step-cap-");
    dirs.push(profile);
    const companion = new Companion(loadConfig({ profileDir: profile, headless: true }));
    const rec = {
      started_at: new Date().toISOString(),
      sites: [] as string[],
      site_checks: [] as Promise<void>[],
      steps: [] as Array<{ step: number; action: "click"; selector: string }>,
      replaying: false,
      keep_typed_text: false,
    };
    (companion as unknown as { script_recordings: Map<string, typeof rec> }).script_recordings.set("step-cap", rec);
    const append = (companion as unknown as { append_script_step: (id: string, build: (n: number) => unknown) => void }).append_script_step.bind(companion);
    for (let i = 0; i < 502; i++) {
      append("step-cap", (n) => ({ step: n, action: "click", selector: "#apply-btn" }));
    }
    await Promise.all(rec.site_checks);
    assert.equal(rec.steps.length, 500);
    assert.equal((rec as { dropped_steps?: number }).dropped_steps, 2);
  });
});

function start_fixture_server(): Promise<{ server: http.Server; base_url: string }> {
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      const url = new URL(req.url ?? "/", "http://127.0.0.1");
      res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
      const locked_fixture =
        (url.pathname === "/flow" && url.searchParams.get("v") === "privacy-locked") ||
        (["/delta3-closed-host", "/delta3-choice", "/delta3-walk"].includes(url.pathname) && url.searchParams.get("privacy-locked") === "1");
      if (locked_fixture) {
        const original_end = res.end.bind(res);
        res.end = ((chunk?: unknown, ...args: unknown[]) => {
          if (typeof chunk === "string") chunk = chunk.replace("</body>", '<input id="fixture_password" type="password" /></body>');
          return (original_end as (...values: unknown[]) => typeof res)(chunk, ...args);
        }) as typeof res.end;
      }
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
      if (url.pathname === "/closed-shadow") {
        res.end(`<!doctype html><html><head><title>Closed Shadow</title></head><body>
          <div id="closed-host"></div>
          <button id="focus-closed" type="button">Focus closed</button>
          <script>
            const host = document.getElementById("closed-host");
            const sr = host.attachShadow({ mode: "closed" });
            const inp = document.createElement("input");
            inp.id = "inner";
            inp.type = "text";
            sr.appendChild(inp);
            window.__focus_closed = () => inp.focus();
            document.getElementById("focus-closed").addEventListener("click", () => inp.focus());
          </script>
        </body></html>`);
        return;
      }
      if (url.pathname === "/shown-named") {
        res.end(`<!doctype html><html><head><title>Named Secret</title></head><body>
          <input id="named" name="userPassword" type="text" />
          <input id="nick" name="nickname" type="text" />
        </body></html>`);
        return;
      }
      if (url.pathname === "/otp-and-tab-plain") {
        res.end(`<!doctype html><html><head><title>OTP and Tab Plain</title></head><body>
          <input id="box1" name="box1" type="text" maxlength="1" oninput="if(this.value.length>=1) document.getElementById('otp2').focus();" />
          <input id="otp2" name="secret_pin" aria-label="Secret Code" type="text" />
          <input id="user" name="username_plain" type="text" />
          <input id="secret_after_tab" type="text" name="userPassword" />
        </body></html>`);
        return;
      }
      if (url.pathname === "/otp-and-tab") {
        res.end(`<!doctype html><html><head><title>OTP and Tab</title></head><body>
          <input id="box1" name="box1" type="text" maxlength="1" oninput="if(this.value.length>=1) document.getElementById('otp2').focus();" />
          <input id="otp2" name="otpCode" type="text" />
          <input id="user" name="username_plain" type="text" />
          <input id="secret_after_tab" type="text" autocomplete="current-password " />
        </body></html>`);
        return;
      }
      if (url.pathname === "/replay-race") {
        res.end(`<!doctype html><html><head><title>Replay Race</title></head><body>
          <input id="step1" name="step1" type="text" oninput="const s2 = document.getElementById('step2'); s2.setAttribute('autocomplete', 'current-password'); s2.setAttribute('name', 'userPassword');" />
          <input id="step2" name="notes" type="text" />
        </body></html>`);
        return;
      }
      if (url.pathname === "/classifier-m4-locked") {
        res.end(`<!doctype html><html><head><title>Classifier M4 Locked</title></head><body>
          <input id="wa_field" type="text" autocomplete="username webauthn" />
          <input id="cc_field" type="text" autocomplete="cc-name " />
        </body></html>`);
        return;
      }
      if (url.pathname === "/classifier-m4") {
        res.end(`<!doctype html><html><head><title>Classifier M4</title></head><body>
          <label for="lbl_for">Password</label>
          <input id="lbl_for" type="text" />
          <label>Passcode <input id="lbl_wrap" type="text" /></label>
          <span id="aria_ref">Security Code</span>
          <input id="lbl_aria" type="text" aria-labelledby="aria_ref" />
          <input id="wa_field" type="text" aria-label="Passkey Token" />
          <input id="cc_field" type="text" aria-label="Credit Card Number" />
          <input id="camel_field" name="userPassword" type="text" />
        </body></html>`);
        return;
      }
      if (url.pathname === "/l5-fill") {
        res.end(`<!doctype html><html><head><title>L5 Fill</title></head><body>
          <div id="sec_picker" role="combobox" aria-label="Secret Token" tabindex="0" onclick="document.getElementById('sec_list').style.display='block'">Choose</div>
          <div id="sec_list" role="listbox" style="display:none">
            <div role="option" onclick="document.getElementById('sec_picker').textContent='AlphaSecret'; document.getElementById('sec_list').style.display='none';">AlphaSecret</div>
          </div>
          <input id="flip_field" name="field_a" type="text" oninput="this.setAttribute('autocomplete', 'cc-number');" />
        </body></html>`);
        return;
      }

      if (url.pathname === "/delta3-frame-inner") {
        res.end(`<!doctype html><html><head><title>Frame inner</title></head><body>
          <input id="frame_field" name="notes" type="text" />
          <script>
            const mark_focus = (t) => { if (t && t.id === "frame_field") { t.setAttribute("autocomplete", "current-password"); t.setAttribute("data-focused", "1"); t.type = "password"; } };
            document.addEventListener("focus", (ev) => mark_focus(ev.target), true);
            const native_focus = HTMLElement.prototype.focus;
            HTMLElement.prototype.focus = function () { const r = native_focus.apply(this, arguments); mark_focus(this); return r; };
          </script>
        </body></html>`);
        return;
      }

      if (url.pathname === "/delta3-ever-inner") {
        res.end(`<!doctype html><html><head><title>Ever inner</title></head><body>
          <input id="frame_pw" name="frame_pw" type="password" />
          <script>
            const el = document.getElementById("frame_pw");
            el.type = "text";
          </script>
        </body></html>`);
        return;
      }
      if (url.pathname === "/delta3-plain-inner") {
        res.end(`<!doctype html><html><head><title>Plain frame</title></head><body>
          <input id="frame_field" name="notes" type="text" />
        </body></html>`);
        return;
      }
      if (url.pathname === "/delta3-plain-frames") {
        const port = (server.address() as { port: number }).port;
        res.end(`<!doctype html><html><head><title>Plain frames</title></head><body>
          <iframe id="same" src="/delta3-plain-inner"></iframe>
          <iframe id="cross" src="http://localhost:${port}/delta3-plain-inner"></iframe>
        </body></html>`);
        return;
      }
      if (url.pathname === "/delta3-locked-frames") {
        const port = (server.address() as { port: number }).port;
        res.end(`<!doctype html><html><head><title>Locked frames</title></head><body>
          <iframe id="same" src="/delta3-password-inner"></iframe>
          <iframe id="cross" src="http://localhost:${port}/delta3-password-inner"></iframe>
        </body></html>`);
        return;
      }
      if (url.pathname === "/delta3-password-inner") {
        res.end(`<!doctype html><html><head><title>Password frame</title></head><body>
          <input id="frame_field" name="notes" type="password" />
        </body></html>`);
        return;
      }
      if (url.pathname === "/delta3-dynamic-switch") {
        res.end(`<!doctype html><html><head><title>Switch during recording</title></head><body>
          <input id="ordinary" name="ordinary" type="text" />
          <input id="changed" name="changed" type="text" value="ExistingPrivateValue-M5" />
          <button id="switch" type="button">Change field</button>
          <script>
            document.getElementById("switch").addEventListener("click", () => {
              const field = document.getElementById("changed");
              field.type = "password";
              setTimeout(() => { field.type = "text"; }, 100);
            });
          <\/script>
        </body></html>`);
        return;
      }
      if (url.pathname === "/delta3-frames") {
        const port = (server.address() as { port: number }).port;
        res.end(`<!doctype html><html><head><title>Delta3 frames</title></head><body>
          <iframe id="same" src="/delta3-frame-inner"></iframe>
          <iframe id="cross" src="http://localhost:${port}/delta3-frame-inner"></iframe>
        </body></html>`);
        return;
      }
      if (url.pathname === "/delta3-closed-host") {
        res.end(`<!doctype html><html><head><title>Closed host fill</title></head><body>
          <div id="closed-host" contenteditable="true">host</div>
          <div id="plain-host" contenteditable="true">plain</div>
          <script>
            const host = document.getElementById("closed-host");
            const sr = host.attachShadow({ mode: "closed" });
            const inp = document.createElement("input");
            inp.type = "text";
            sr.appendChild(inp);
          </script>
        </body></html>`);
        return;
      }
      if (url.pathname === "/delta3-choice") {
        res.end(`<!doctype html><html><head><title>Choice</title></head><body>
          <select id="choice" name="choice">
            <option value="a">Alpha</option>
            <option value="b">Beta</option>
          </select>
          <input id="tick" name="tick" type="checkbox" />
          <input id="pick" name="pick" type="radio" />
          <script>
            const mark = (el) => el.addEventListener("change", () => el.setAttribute("autocomplete", "current-password"));
            mark(document.getElementById("choice"));
            mark(document.getElementById("tick"));
            mark(document.getElementById("pick"));
          </script>
        </body></html>`);
        return;
      }
      if (url.pathname === "/delta3-ever") {
        res.end(`<!doctype html><html><head><title>Ever password</title></head><body>
          <input id="ever" name="ever" type="password" />
          <iframe id="same" src="/delta3-ever-inner"></iframe>
          <script>
            const el = document.getElementById("ever");
            el.type = "text";
            el.removeAttribute("autocomplete");
          </script>
        </body></html>`);
        return;
      }
      if (url.pathname === "/delta3-walk") {
        res.end(`<!doctype html><html><head><title>Walk</title></head><body>
          <div id="plain_edit" contenteditable="plaintext-only"><span id="plain_child">child</span></div>
          <div id="open-host" aria-label="Password"></div>
          <script>
            const host = document.getElementById("open-host");
            const sr = host.attachShadow({ mode: "open" });
            const inp = document.createElement("input");
            inp.id = "open_inner";
            inp.type = "text";
            sr.appendChild(inp);
          </script>
        </body></html>`);
        return;
      }
      if (url.pathname === "/delta3-tab") {
        res.end(`<!doctype html><html><head><title>Tab webauthn</title></head><body>
          <input id="start" name="start" type="text" />
          <input id="wa" name="wa" type="text" autocomplete="webauthn" />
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
  // Password fixture (/shown) locks the whole tab under !51 + shared field_history.
  {
    const locked_tab = await companion.openTab({ url: `${base_url}/shown`, ...(browser ? { browser } : {}), tag: "secret-fields-locked" });
    const locked_id = String(locked_tab.targetId);
    await assert.rejects(
      () => companion.record_script(locked_id, { action: "start", keep_typed_text: true, name: "secret-fields-locked" }),
      PrivacyStandOffError,
      "/shown password fixture must lock under privacy stand-off",
    );
    await assert.rejects(() => companion.extractPage(locked_id), PrivacyStandOffError);
    await companion.closeTab(locked_id);
  }

  // Ordinary fixture (/shown-named) exercises !15's password-named text field redaction and replay pause.
  const opened = await companion.openTab({ url: `${base_url}/flow?v=1`, ...(browser ? { browser } : {}), tag: "secret-fields" });
  const tab_id = String(opened.targetId);
  await companion.navigateTab(tab_id, `${base_url}/shown-named`, { force: true });
  const secrets = ["NamedSecret-BBB", "PressSecretQ", "FillNamed-DDD"];

  await companion.record_script(tab_id, { action: "start", keep_typed_text: true, name: "secret-fields" });
  const typed_named = await companion.typeText(tab_id, { selector: "#named", text: "NamedSecret-BBB", clear: true });
  await companion.click(tab_id, { selector: "#named" });
  const pressed = await companion.pressKey(tab_id, "Q");
  const filled = await companion.fillForm(tab_id, [
    { selector: "#named", value: "FillNamed-DDD" },
    { selector: "#nick", value: "plain-nick" },
  ]);
  const stopped = await companion.record_script(tab_id, { action: "stop", save_path: "secret-fields.json" });
  const saved = fs.readFileSync(String(stopped.saved_to), "utf8");
  const responses = JSON.stringify({ typed_named, pressed, filled, stopped });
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
          if (field.selector === "#named") {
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
          { selector: "#named", value: "ReplayFillNamed-HHH" },
        ],
      }],
    },
  });
  assert.equal(replay_fill.status, "paused_for_person", replay_fill.message);
  assert.equal(JSON.stringify(replay_fill).includes("ReplayFillNamed-HHH"), false);

  await companion.closeTab(tab_id);
}

async function assert_delta2_security_findings(
  companion: Companion,
  base_url: string,
  browser?: "firefox",
): Promise<void> {
  // M1: closed shadow root fails closed on recording and replay
  {
    const opened = await companion.openTab({ url: `${base_url}/closed-shadow`, ...(browser ? { browser } : {}), tag: "m1-closed-shadow" });
    const tab_id = String(opened.targetId);
    await companion.click(tab_id, { selector: "#focus-closed" });
    await companion.record_script(tab_id, { action: "start", keep_typed_text: true, name: "m1-closed" });
    await companion.typeText(tab_id, { text: "ClosedShadowSecret-M1" });
    await companion.pressKey(tab_id, "X");
    const stopped = await companion.record_script(tab_id, { action: "stop", save_path: "m1-closed.json" });
    const saved = fs.readFileSync(String(stopped.saved_to), "utf8");
    assert.equal(saved.includes("ClosedShadowSecret-M1"), false, "closed shadow root text must never be saved");
    const parsed = JSON.parse(saved) as RunScript;
    assert.equal(parsed.steps.length, 2);
    for (const st of parsed.steps) {
      assert.equal("person_enters" in st && st.person_enters === true, true, "closed shadow step must be person_enters");
    }

    // Replay into focused closed shadow root must pause for person
    await companion.click(tab_id, { selector: "#focus-closed" });
    const rep_type = await companion.replay_script(tab_id, {
      script: {
        schema_version: 1,
        recorded_at: new Date().toISOString(),
        steps: [{ step: 1, action: "type_text", text: "ReplayClosed-M1" }],
      },
    });
    assert.equal(rep_type.status, "paused_for_person", rep_type.message);

    const rep_press = await companion.replay_script(tab_id, {
      script: {
        schema_version: 1,
        recorded_at: new Date().toISOString(),
        steps: [{ step: 1, action: "press_key", key: "Y" }],
      },
    });
    assert.equal(rep_press.status, "paused_for_person", rep_press.message);
    await companion.closeTab(tab_id);
  }

  // M2 + M3: auto-advancing split OTP and Tab inside type_text (recording + replay abort)
  {
    // Password fixture (/otp-and-tab with autocomplete="current-password") locks under !51.
    const locked_otp = await companion.openTab({ url: `${base_url}/otp-and-tab`, ...(browser ? { browser } : {}), tag: "m2-otp-tab-locked" });
    await assert.rejects(
      () => companion.record_script(String(locked_otp.targetId), { action: "start", keep_typed_text: true, name: "m2-locked" }),
      PrivacyStandOffError,
      "/otp-and-tab password fixture must lock under privacy stand-off",
    );
    await companion.closeTab(String(locked_otp.targetId));

    const opened = await companion.openTab({ url: `${base_url}/otp-and-tab-plain`, ...(browser ? { browser } : {}), tag: "m2-otp-tab" });
    const tab_id = String(opened.targetId);
    await companion.record_script(tab_id, { action: "start", keep_typed_text: true, name: "m2-flow" });
    await companion.typeText(tab_id, { selector: "#box1", text: "1234" });
    await companion.typeText(tab_id, { selector: "#user", text: "alice\tTabSecret99" });
    await companion.click(tab_id, { selector: "#user" });
    await companion.pressKey(tab_id, "Tab");
    const stopped = await companion.record_script(tab_id, { action: "stop", save_path: "m2-flow.json" });
    const saved = fs.readFileSync(String(stopped.saved_to), "utf8");
    assert.equal(saved.includes("1234"), false, "auto-advancing OTP digits must not be saved");
    assert.equal(saved.includes("TabSecret99"), false, "post-Tab secret must not be saved");
    const parsed = JSON.parse(saved) as RunScript;
    const type_steps = parsed.steps.filter((st) => st.action === "type_text");
    assert.equal(type_steps.length, 2);
    for (const st of type_steps) {
      assert.equal("person_enters" in st && st.person_enters === true, true);
    }
    const press_steps = parsed.steps.filter((st) => st.action === "press_key");
    assert.equal(press_steps.length, 1);
    assert.equal("person_enters" in press_steps[0] && press_steps[0].person_enters === true, true);

    // M3 replay: Tab inside type_text must abort before typing secret into #secret_after_tab
    await companion.navigateTab(tab_id, `${base_url}/otp-and-tab-plain`, { force: true });
    const rep_tab = await companion.replay_script(tab_id, {
      script: {
        schema_version: 1,
        recorded_at: new Date().toISOString(),
        steps: [{ step: 1, action: "type_text", selector: "#user", text: "bob\tReplayTabSecret" }],
      },
    });
    assert.equal(rep_tab.status, "paused_for_person", rep_tab.message);
    const leaked = await companion.evaluatePage(tab_id, "document.getElementById('secret_after_tab').value");
    assert.equal(leaked.value, "", "replay must abort before typing into post-Tab sensitive field");
    await companion.closeTab(tab_id);
  }

  // M3: replay race — field 2 mutates into sensitive field while field 1 is filled
  {
    const opened = await companion.openTab({ url: `${base_url}/replay-race`, ...(browser ? { browser } : {}), tag: "m3-race" });
    const tab_id = String(opened.targetId);
    const rep_race = await companion.replay_script(tab_id, {
      script: {
        schema_version: 1,
        recorded_at: new Date().toISOString(),
        steps: [{
          step: 1,
          action: "fill_form",
          fields: [
            { selector: "#step1", value: "trigger" },
            { selector: "#step2", value: "RaceSecret-M3" },
          ],
        }],
      },
    });
    assert.ok(rep_race.status === "paused_for_person" || rep_race.status === "privacy_locked", `expected pause or privacy lock, got ${rep_race.status}: ${rep_race.message}`);
    if (rep_race.status !== "privacy_locked") {
      const step2_val = await companion.evaluatePage(tab_id, "document.getElementById('step2').value");
      assert.equal(step2_val.value, "", "mutated sensitive field #step2 must not receive replayed secret");
    }
    await companion.closeTab(tab_id);
  }

  // M4: live DOM accessible names, webauthn, cc-name, camelCase
  {
    const locked_m4 = await companion.openTab({ url: `${base_url}/classifier-m4-locked`, ...(browser ? { browser } : {}), tag: "m4-locked" });
    await assert.rejects(
      () => companion.record_script(String(locked_m4.targetId), { action: "start", keep_typed_text: true, name: "m4-locked" }),
      PrivacyStandOffError,
      "/classifier-m4-locked webauthn/cc-* fixture must lock under privacy stand-off",
    );
    await companion.closeTab(String(locked_m4.targetId));
  }
  {
    const opened = await companion.openTab({ url: `${base_url}/classifier-m4`, ...(browser ? { browser } : {}), tag: "m4-live" });
    const tab_id = String(opened.targetId);
    const m4_secrets = ["SecFor-1", "SecWrap-2", "SecAria-3", "SecWA-4", "SecCC-5", "SecCamel-6"];
    await companion.record_script(tab_id, { action: "start", keep_typed_text: true, name: "m4-live" });
    const fill_res = await companion.fillForm(tab_id, [
      { selector: "#lbl_for", value: m4_secrets[0] },
      { selector: "#lbl_wrap", value: m4_secrets[1] },
      { selector: "#lbl_aria", value: m4_secrets[2] },
      { selector: "#wa_field", value: m4_secrets[3] },
      { selector: "#cc_field", value: m4_secrets[4] },
      { selector: "#camel_field", value: m4_secrets[5] },
    ]);
    const stopped = await companion.record_script(tab_id, { action: "stop", save_path: "m4-live.json" });
    const saved = fs.readFileSync(String(stopped.saved_to), "utf8");
    const resp_json = JSON.stringify({ fill_res, stopped });
    for (const sec of m4_secrets) {
      assert.equal(saved.includes(sec), false, `saved script leaked ${sec}`);
      assert.equal(resp_json.includes(sec), false, `MCP response leaked ${sec}`);
    }
    await companion.closeTab(tab_id);
  }

  // L5: custom picker redaction + mid-fill sensitivity mutation
  {
    const opened = await companion.openTab({ url: `${base_url}/l5-fill`, ...(browser ? { browser } : {}), tag: "l5-fill" });
    const tab_id = String(opened.targetId);
    await companion.record_script(tab_id, { action: "start", keep_typed_text: true, name: "l5-fill" });
    const fill_res = await companion.fillForm(tab_id, [
      { selector: "#sec_picker", value: "AlphaSecret" },
      { selector: "#flip_field", value: "4111-MidFill-Secret" },
    ]);
    const stopped = await companion.record_script(tab_id, { action: "stop", save_path: "l5-fill.json" });
    const saved = fs.readFileSync(String(stopped.saved_to), "utf8");
    const resp_json = JSON.stringify({ fill_res, stopped });
    assert.equal(saved.includes("AlphaSecret"), false, "sensitive custom picker value must not be saved");
    assert.equal(resp_json.includes("AlphaSecret"), false, "sensitive custom picker value must be redacted in response");
    assert.equal(saved.includes("4111-MidFill-Secret"), false, "mid-fill sensitive value must not be saved");
    assert.equal(resp_json.includes("4111-MidFill-Secret"), false, "mid-fill sensitive value must be redacted in response");
    const fields = (fill_res.fields ?? []) as Array<Record<string, unknown>>;
    assert.equal(fields[0]?.sensitive, true);
    assert.equal(fields[0]?.value, "[sensitive value set]");
    assert.equal(fields[1]?.sensitive, true);
    assert.equal(fields[1]?.value, "[sensitive value set]");
    await companion.closeTab(tab_id);
  }
}

describe("AG-CR-112 live browser record_script & replay_script (Chromium)", () => {
  let server: http.Server;
  let base_url = "";
  let profile_dir = "";
  let companion: Companion;

  before(async () => {
    ({ server, base_url } = await start_fixture_server());
    profile_dir = make_temp_dir("bcm-run-script-");
    const config = loadConfig({ profileDir: profile_dir, headless: true, ...(process.env.BCM_TEST_CHROME ? { browser: process.env.BCM_TEST_CHROME } : {}) });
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

    const started = await companion.record_script(tab_id, { action: "start", keep_typed_text: true, name: "three-step" });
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

    await companion.record_script(tab_id, { action: "start", keep_typed_text: true, name: "sensitive-flow" });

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
      () => companion.record_script(tab_id, { action: "start", keep_typed_text: true }),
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

  test("M1-M4 and L5: closed shadow roots, OTP/Tab recording, replay races, classifier gaps, and custom picker/mid-fill redaction", async () => {
    await assert_delta2_security_findings(companion, base_url);
  });

  test("delta 3 M1-M5, L6 and L7 on Chromium", async () => {
    await assert_delta3_security_findings(companion, base_url);
  });

  test("replay refuses a hidden-group step and runs an enabled-group step", async () => {
    const opened = await companion.openTab({ url: `${base_url}/flow?v=1`, tag: "tool-group" });
    const tab_id = String(opened.targetId);
    const hidden = await companion.replay_script(tab_id, {
      script: {
        schema_version: 1,
        recorded_at: new Date().toISOString(),
        steps: [{ step: 1, action: "add_network_mock" }],
      },
    });
    assert.equal(hidden.ok, false, hidden.message);
    assert.equal(hidden.completed_steps, 0);
    assert.match(hidden.message, /add_network_mock/);
    assert.match(hidden.message, /network_mock/);
    assert.match(hidden.message, /disabled by --tools/);
    const enabled = await companion.replay_script(tab_id, {
      script: {
        schema_version: 1,
        recorded_at: new Date().toISOString(),
        start_url: `${base_url}/flow?v=1`,
        steps: [{ step: 1, action: "click", selector: "#apply-btn" }],
      },
    });
    assert.equal(enabled.ok, true, enabled.message);
    assert.equal(enabled.completed_steps, 1);
    await companion.closeTab(tab_id);
  });

  test("relay time cap stops before the next step and reports it", async () => {
    const opened = await companion.openTab({ url: `${base_url}/flow?v=1`, tag: "time-cap" });
    const tab_id = String(opened.targetId);
    const res = await companion.replay_script(tab_id, {
      max_duration_ms: 250,
      step_delay_ms: 400,
      script: {
        schema_version: 1,
        recorded_at: new Date().toISOString(),
        start_url: `${base_url}/flow?v=1`,
        steps: [
          { step: 1, action: "click", selector: "#apply-btn" },
          { step: 2, action: "click", selector: "#apply-btn" },
          { step: 3, action: "click", selector: "#apply-btn" },
        ],
      },
    });
    assert.equal(res.ok, false, res.message);
    assert.match(res.message, /Next step is \d+/);
    assert.ok(typeof res.failed_step === "number" && res.failed_step >= 1);
    assert.ok(res.completed_steps < res.total_steps, res.message);
    assert.equal(res.failed_step, res.completed_steps + 1);
    await companion.closeTab(tab_id);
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

  test("M1-M4 and L5 on Firefox: closed shadow roots, OTP/Tab recording, replay races, classifier gaps, and custom picker/mid-fill redaction", async () => {
    await assert_delta2_security_findings(companion, base_url, "firefox");
  });

  test("delta 3 M1-M5, L6 and L7 on Firefox", async () => {
    await assert_delta3_security_findings(companion, base_url, "firefox");
  });

  test("records and replays a three-step flow on Firefox and stops cleanly when step 2 fails", async () => {
    const opened = await companion.openTab({ url: `${base_url}/flow?v=1`, browser: "firefox", tag: "ff-script" });
    const tab_id = String(opened.targetId);

    await companion.record_script(tab_id, { action: "start", keep_typed_text: true, name: "ff-three-step" });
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

async function frame_refs(companion: Companion, tab_id: string): Promise<{ same?: string; cross?: string }> {
  const extracted = await companion.extractPage(tab_id);
  const frames = Array.isArray(extracted.frames) ? extracted.frames as Array<Record<string, unknown>> : [];
  const out: { same?: string; cross?: string } = {};
  for (const fr of frames) {
    const ref = String(fr.ref ?? "");
    const url = String(fr.url ?? "");
    const inner = url.includes("/delta3-plain-inner") || url.includes("/delta3-frame-inner") || url.includes("/delta3-ever-inner");
    if (inner && ref.startsWith("frame=")) out.same = ref;
    if (inner && ref.startsWith("xframe=")) out.cross = ref;
  }
  return out;
}

async function assert_delta3_security_findings(
  companion: Companion,
  base_url: string,
  browser?: "firefox",
): Promise<void> {
  const open = (path: string, tag: string) => companion.openTab({ url: `${base_url}${path}`, ...(browser ? { browser } : {}), tag });
  const keeper = await open("/flow?v=1", "d3-keeper");
  void keeper;

  // Chromium: write to frames on a page with no password box.
  if (!browser) {
    {
      const opened = await open("/delta3-plain-frames", "d3-m1-plain");
      const tab_id = String(opened.targetId);
      try {
        await companion.waitFor(tab_id, { timeoutMs: 2000 }).catch(() => undefined);
        const refs = await frame_refs(companion, tab_id);
        for (const kind of ["same", "cross"] as const) {
          const ref = kind === "same" ? refs.same : refs.cross;
          assert.ok(ref, `${kind} plain frame ref missing: ` + JSON.stringify(refs));
          const filled = await companion.fillForm(tab_id, [{ selector: `${ref} >> #frame_field`, value: "Plain frame text" }]);
          const fields = (filled.fields ?? []) as Array<Record<string, unknown>>;
          assert.equal(fields.length, 1, JSON.stringify(filled));
          assert.equal(fields[0]!.status, "set", JSON.stringify(filled));
          assert.equal(fields[0]!.value, "[sensitive value set]", "frame input must remain redacted");
        }
        const actual = await companion.evaluatePage(tab_id, "document.getElementById('same').contentDocument.getElementById('frame_field').value");
        assert.equal(actual.value, "Plain frame text");
        await companion.extractPage(tab_id);
      } finally {
        await companion.closeTab(tab_id);
      }
    }

    // All sensitive frame and form cases must refuse access once a password is present.
    const locked_cases = [
      ["/delta3-locked-frames", "frame=#same >> #frame_field"],
      ["/delta3-locked-frames", "frame=#cross >> #frame_field"],
      ["/flow?v=privacy-locked", "#does-not-exist"],
      ["/delta3-closed-host?privacy-locked=1", "#closed-host"],
      ["/delta3-choice?privacy-locked=1", "#choice"],
      ["/delta3-walk?privacy-locked=1", "#plain_child"],
      ["/delta3-tab", "#start"],
    ] as const;
    for (const [page, selector] of locked_cases) {
      const opened = await open(page, "d3-locked");
      const tab_id = String(opened.targetId);
      try {
        const secret = "LockedDeltaPrivateValue";
        try {
          const result = await companion.replay_script(tab_id, {
            script: {
              schema_version: 1,
              recorded_at: new Date().toISOString(),
              steps: [{ step: 1, action: "fill_form", fields: [{ selector, value: secret }] }],
            },
          });
          assert.equal(result.status, "privacy_locked", `${page}: ${result.message}`);
          assert.equal(JSON.stringify(result).includes(secret), false);
        } catch (err) {
          if (!(err instanceof PrivacyStandOffError)) throw err;
          assert.equal(String(err).includes(secret), false);
        }
        await assert.rejects(() => companion.fillForm(tab_id, [{ selector, value: secret }]), PrivacyStandOffError, page);
        await assert.rejects(() => companion.record_script(tab_id, { action: "start", keep_typed_text: true, name: "d3-locked" }), PrivacyStandOffError, page);
        await assert.rejects(() => companion.extractPage(tab_id), PrivacyStandOffError, page);
      } finally {
        await companion.closeTab(tab_id);
      }
    }
  }

  // M1: Firefox in-frame fill rechecks after focus and before the write.
  {
    for (const kind of ["same", "cross"] as const) {
    const opened = await open("/delta3-frames", `d3-m1-${kind}`);
    const tab_id = String(opened.targetId);
    await companion.waitFor(tab_id, { timeoutMs: 2000 }).catch(() => undefined);
    const refs = await frame_refs(companion, tab_id);
    const ref = kind === "same" ? refs.same : refs.cross;
    assert.ok(ref, `${kind} frame ref missing: ` + JSON.stringify(refs));
      const selector = `${ref} >> #frame_field`;
      const rep = await companion.replay_script(tab_id, {
        script: {
          schema_version: 1,
          recorded_at: new Date().toISOString(),
          steps: [{ step: 1, action: "fill_form", fields: [{ selector, value: `FrameSecret-${kind}` }] }],
        },
      });
      assert.equal(rep.status, "paused_for_person", `${kind} frame fill: ${rep.message}`);
      assert.equal(JSON.stringify(rep).includes(`FrameSecret-${kind}`), false);
      await companion.closeTab(tab_id);
    }
  }

  // M2: missing target node is treated as sensitive by the browser-level closed-shadow check.
  {
    const opened = await open("/flow?v=1", "d3-m2");
    const tab_id = String(opened.targetId);
    const rep = await companion.replay_script(tab_id, {
      script: {
        schema_version: 1,
        recorded_at: new Date().toISOString(),
        steps: [{ step: 1, action: "fill_form", fields: [{ selector: "#does-not-exist", value: "MissingNodeSecret" }] }],
      },
    });
    assert.notEqual(rep.status, "completed", rep.message);
    assert.equal(JSON.stringify(rep).includes("MissingNodeSecret"), false);
    await companion.closeTab(tab_id);
  }

  // M3: closed-shadow host fill is recorded as person_enters.
  {
    const opened = await open("/delta3-closed-host", "d3-m3");
    const tab_id = String(opened.targetId);
    await companion.record_script(tab_id, { action: "start", keep_typed_text: true, name: "d3-m3" });
    const fill_res = await companion.fillForm(tab_id, [{ selector: "#closed-host", value: "ClosedHostSecret-M3" }]);
    const stopped = await companion.record_script(tab_id, { action: "stop", save_path: "d3-m3.json" });
    const saved = fs.readFileSync(String(stopped.saved_to), "utf8");
    assert.equal(saved.includes("ClosedHostSecret-M3"), false, "closed-shadow host fill must not be saved");
    assert.equal(JSON.stringify(fill_res).includes("ClosedHostSecret-M3"), false, "closed-shadow host fill must be redacted");
    await companion.closeTab(tab_id);
  }

  // M4: select, checkbox and radio are reclassified after their events.
  {
    const opened = await open("/delta3-choice", "d3-m4");
    const tab_id = String(opened.targetId);
    await companion.record_script(tab_id, { action: "start", keep_typed_text: true, name: "d3-m4" });
    const fill_res = await companion.fillForm(tab_id, [
      { selector: "#choice", value: "Beta" },
      { selector: "#tick", checked: true },
      { selector: "#pick", checked: true },
    ]);
    const stopped = await companion.record_script(tab_id, { action: "stop", save_path: "d3-m4.json" });
    const saved = fs.readFileSync(String(stopped.saved_to), "utf8");
    const fields = (fill_res.fields ?? []) as Array<Record<string, unknown>>;
    assert.equal(fields.length, 3);
    for (const field of fields) assert.equal(field.sensitive, true, JSON.stringify(field));
    assert.equal(saved.includes("Beta"), false, "select value after becoming sensitive must not be saved");
    const parsed = JSON.parse(saved) as RunScript;
    const fill = parsed.steps.find((st) => st.action === "fill_form");
    assert.equal(fill && "person_enters" in fill && fill.person_enters === true, true, saved);
    await companion.closeTab(tab_id);
  }

  // M5: a field that was type=password stays sensitive after it is switched to text, including in a same-origin frame.
  // Under !51 + shared field_history, this locks the whole tab for recording, extraction, and screenshots.
  {
    const opened = await open("/delta3-ever", "d3-m5");
    const tab_id = String(opened.targetId);
    await assert.rejects(
      () => companion.record_script(tab_id, { action: "start", keep_typed_text: true, name: "d3-m5" }),
      PrivacyStandOffError,
      "/delta3-ever switched-password fixture must lock under privacy stand-off",
    );
    await assert.rejects(() => companion.extractPage(tab_id), PrivacyStandOffError);
    await assert.rejects(() => companion.screenshot(tab_id, {}), PrivacyStandOffError);
    await companion.closeTab(tab_id);
  }

  // M5, another path: start recording on an ordinary page, then briefly make a field a password.
  if (!browser) {
    const switched = await open("/delta3-dynamic-switch", "d3-m5-dynamic");
    const switched_id = String(switched.targetId);
    try {
      await companion.record_script(switched_id, { action: "start", keep_typed_text: true, name: "d3-m5-dynamic" });
      const ordinary = await companion.fillForm(switched_id, [{ selector: "#ordinary", value: "Ordinary public text" }]);
      assert.equal(((ordinary.fields ?? []) as Array<Record<string, unknown>>)[0]?.value, "Ordinary public text");
      await companion.click(switched_id, { selector: "#switch" }).catch((err: unknown) => {
        if (!(err instanceof PrivacyStandOffError)) throw err;
      });
      await new Promise((resolve) => setTimeout(resolve, 400));
      const secret = "SwitchedFieldPrivateValue-M5";
      const outputs: unknown[] = [];
      for (const action of [
        () => companion.fillForm(switched_id, [{ selector: "#changed", value: secret }]),
        () => companion.typeText(switched_id, { selector: "#changed", text: secret }),
        () => companion.replay_script(switched_id, {
          script: {
            schema_version: 1,
            recorded_at: new Date().toISOString(),
            steps: [{ step: 1, action: "fill_form", fields: [{ selector: "#changed", value: secret }] }],
          },
        }),
        () => companion.extractPage(switched_id),
        () => companion.screenshot(switched_id, {}),
      ]) {
        await assert.rejects(async () => { outputs.push(await action()); }, PrivacyStandOffError);
      }
      const stopped_switch = await companion.record_script(switched_id, { action: "stop", save_path: "d3-m5-dynamic.json" });
      const saved_switch = fs.readFileSync(String(stopped_switch.saved_to), "utf8");
      for (const value of [secret, "ExistingPrivateValue-M5"]) {
        assert.equal(saved_switch.includes(value), false, "switched password must not be saved");
        assert.equal(JSON.stringify({ outputs, stopped_switch }).includes(value), false, "switched password must not be returned");
      }
      await companion.navigateTab(switched_id, `${base_url}/flow?v=1`, { force: true });
      await companion.extractPage(switched_id);
    } finally {
      await companion.closeTab(switched_id);
    }
  }

  // L6: plaintext-only descendants and open shadow content of a sensitive host are sensitive.
  {
    const opened = await open("/delta3-walk", "d3-l6");
    const tab_id = String(opened.targetId);
    await companion.record_script(tab_id, { action: "start", keep_typed_text: true, name: "d3-l6" });
    const plain = await companion.fillForm(tab_id, [{ selector: "#plain_child", value: "PlainChildSecret-L6" }]).catch((err: unknown) => ({ error: String(err) }));
    const shadow = await companion.fillForm(tab_id, [{ selector: "shadow=#open-host >> #open_inner", value: "OpenShadowSecret-L6" }]);
    const stopped = await companion.record_script(tab_id, { action: "stop", save_path: "d3-l6.json" });
    const saved = fs.readFileSync(String(stopped.saved_to), "utf8");
    assert.equal(saved.includes("PlainChildSecret-L6"), false, "plaintext-only descendant must not be saved: " + JSON.stringify(plain));
    assert.equal(saved.includes("OpenShadowSecret-L6"), false, "open shadow content of sensitive host must not be saved");
    assert.equal(JSON.stringify(shadow).includes("OpenShadowSecret-L6"), false);
    await companion.closeTab(tab_id);
  }

  // L7: replay press_key Tab onto a WebAuthn field pauses or locks under !51 + field_history.
  {
    const opened = await open("/delta3-tab", "d3-l7");
    const tab_id = String(opened.targetId);
    let locked = false;
    try {
      await companion.click(tab_id, { selector: "#start" });
    } catch (err) {
      if (err instanceof PrivacyStandOffError) locked = true;
      else throw err;
    }
    if (!locked) {
      const rep = await companion.replay_script(tab_id, {
        script: {
          schema_version: 1,
          recorded_at: new Date().toISOString(),
          steps: [
            { step: 1, action: "press_key", key: "Tab" },
            { step: 2, action: "type_text", text: "TabWebAuthnSecret-L7" },
          ],
        },
      });
      assert.ok(rep.status === "paused_for_person" || rep.status === "privacy_locked", rep.message);
      if (rep.status !== "privacy_locked") {
        const leaked = await companion.evaluatePage(tab_id, "document.getElementById('wa').value");
        assert.equal(leaked.value, "", "replay must not type into the WebAuthn field");
      }
      assert.equal(JSON.stringify(rep).includes("TabWebAuthnSecret-L7"), false);
    }
    await companion.closeTab(tab_id);
  }
}
