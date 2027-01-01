import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import { spawnSync } from "node:child_process";
import path from "node:path";
import vm from "node:vm";
import { createRequire } from "node:module";
import { UserBrowserSessionManager, is_site_denied, parse_deny_sites_list } from "../src/user_browser_session.js";

function load_extension() {
  const storage: Record<string, any> = {};
  const sent: any[] = [];
  const listeners: Record<string, (...args: any[]) => any> = {};
  let receive: (msg: any) => void = () => {};
  const tabs: Record<number, { id: number; url: string }> = { 1: { id: 1, url: "https://other.test/" } };
  const event = (name: string) => ({ addListener(fn: (...args: any[]) => any) { listeners[name] = fn; } });
  const chrome = {
    runtime: {
      id: "extid",
      connectNative: () => ({ onMessage: { addListener(fn: typeof receive) { receive = fn; } }, onDisconnect: event("disconnect"), postMessage(msg: any) { sent.push(msg); } }),
      onMessage: event("message"),
    },
    storage: { session: {
      get: async () => structuredClone(storage),
      set: async (value: Record<string, any>) => { Object.assign(storage, structuredClone(value)); },
    } },
    tabs: {
      onUpdated: event("updated"), onRemoved: event("removed"), onReplaced: event("replaced"),
      get: async (id: number) => tabs[id], query: async () => Object.values(tabs),
    },
    debugger: {
      onDetach: event("detach"), getTargets: async () => [{ tabId: 1, attached: true }],
      attach: async () => {}, detach: async () => {}, sendCommand: async () => ({}),
    },
    alarms: { onAlarm: event("alarm"), create() {}, clear: async () => true },
    action: { setBadgeText() {}, setBadgeBackgroundColor() {}, openPopup: async () => {} },
  };
  const context: any = vm.createContext({ chrome, console, URL, Date, setTimeout, clearTimeout, Map, Set, structuredClone });
  vm.runInContext(fs.readFileSync(path.join(process.cwd(), "extension/user-session-bridge/background.js"), "utf8"), context);
  const tick = async () => { for (let i = 0; i < 4; i++) await new Promise(resolve => setTimeout(resolve, 5)); };
  return {
    context, storage, sent, tabs,
    check(url: string, rules: string[]): boolean {
      context.__rules = rules; context.__url = url;
      return vm.runInContext("deny_sites = __rules; is_site_denied(__url)", context) as boolean;
    },
    async configure(rules: string[]) {
      receive({ type: "configure", deny_sites: rules, policy_loaded: true });
      await tick();
    },
    async navigate(url: string) {
      tabs[1].url = url;
      listeners.updated(1, { url });
      await tick();
    },
  };
}

function extract(text: string, name: string): string {
  const start = text.indexOf("function " + name);
  assert.ok(start >= 0, name);
  return text.slice(start, text.indexOf("\n}\n", start) + 3);
}

test("BCM-CR-043 L1: companion and extension apply the same deny-sites rules", async () => {
  const ext = load_extension();
  const matching: Array<[string, string, boolean]> = [
    ["bank.test", "https://bank.test/", true],
    ["bank.test", "https://bank.test./", true],
    ["*.bank.test", "https://www.bank.test./", true],
    ["https://bank.test/", "https://bank.test./", true],
    ["bank.test", "https://evilbank.test/", false],
    ["bank.test", "https://bank.test.evil.test/", false],
    ["bank.test", "https://other.test/a..b?x=..", false],
    ["bank.test", "http://[::1]/", false],
    ["bank.test", "http://[::ffff:192.0.2.1]/", false],
    ["bücher.test", "https://xn--bcher-kva.test/", true],
    ["*.bücher.test", "https://www.bücher.test./", true],
    ["bank。test", "https://bank.test/", true],
    ["bank．test", "https://bank.test/", true],
    ["bank｡test", "https://bank.test/", true],
    ["b%61nk.test", "https://bank.test/", true],
    ["https://bank%2etest/", "https://bank.test/", true],
    ["https://bücher.test/", "https://xn--bcher-kva.test/pay", true],
    ["https://bank.test:443/pay", "https://bank.test/pay", true],
    ["http://bank.test:80/", "http://bank.test/", true],
    ["https://bank.test:8443/", "https://bank.test:8443/pay", true],
    ["https://bank.test:8443/", "https://bank.test/", false],
    ["https://bank.test/", "https://user:example@bank.test/", true],
    ["https://bank.test/", "https://user:example@other.test/", false],
    ["https://bank.test/a%20b", "https://bank.test/a%20b", true],
    ["https://[0:0:0:0:0:0:0:1]:443/", "https://[::1]/", true],
    ["bank.test", "invalid url", true],
  ];
  for (const rule of ["bank.test", "*.bank.test", "https://bank.test/"]) {
    for (const host of ["bank.test..", "bank.test...", "bank..test", ".bank.test", "other..test", "bank%2e%2etest", "other。."]) {
      matching.push([rule, "https://" + host + "/", true]);
    }
  }
  for (const [rule, url, denied] of matching) {
    assert.equal(is_site_denied(url, [rule]), denied, "companion: " + rule + " / " + url);
    assert.equal(ext.check(url, [rule]), denied, "extension: " + rule + " / " + url);
  }

  const config: Array<[string, string | null]> = [
    [" BANK.test. ", "bank.test"],
    ["*.bank.test", "*.bank.test"],
    ["bücher.test", "xn--bcher-kva.test"],
    ["*.bücher.test", "*.xn--bcher-kva.test"],
    ["xn--bcher-kva.test", "xn--bcher-kva.test"],
    ["bank。test", "bank.test"],
    ["bank%2etest", "bank.test"],
    ["https://bücher.test:443/pay", "https://xn--bcher-kva.test/pay"],
    ["http://bank.test:80/", "http://bank.test/"],
    ["https://bank.test:8443/", "https://bank.test:8443/"],
    ["https://bank.test/a%20b", "https://bank.test/a%20b"],
    ["[::1]", "[::1]"],
    ["https://user:example@bank.test/", null],
    ["user%40bank.test", null],
    ["bank%zz.test", null],
    ["bank%2ftest", null],
    ["bank%00.test", null],
    ["bank..test", null],
    ["*.bank..test", null],
    ["https://bank.test../", null],
    ["https://bank.test:99999/", null],
    ["ftp://bank.test", null],
  ];
  for (const [input, expected] of config) {
    await ext.configure([input]);
    const ack = [...ext.sent].reverse().find(msg => msg.type === "configure_ack");
    if (expected === null) {
      assert.throws(() => parse_deny_sites_list([input]), /Invalid --deny-sites rule:/, input);
      assert.throws(() => new UserBrowserSessionManager({ deny_sites: [input] }), /Invalid --deny-sites rule:/, input);
      assert.throws(() => ext.context.canonical_deny_rule(input), /Invalid --deny-sites rule:/, input);
      assert.equal(ext.storage.deny_sites_configured, false, input);
      assert.match(String(ack?.error), /Invalid --deny-sites rule:/, input);
      assert.equal(String(ack?.error).includes(":example@"), false, "error must not echo credentials");
    } else {
      assert.deepEqual(parse_deny_sites_list([input]), [expected], input);
      assert.deepEqual(new UserBrowserSessionManager({ deny_sites: [input] }).get_deny_sites(), [expected], input);
      assert.equal(ext.context.canonical_deny_rule(input), expected, input);
      assert.deepEqual(ext.storage.deny_sites, [expected], input);
      assert.equal(ext.storage.deny_sites_configured, true, input);
    }
  }

  for (const host of ["bank.test..", "other..test", ".other.test", "other.test"]) {
    const url = "https://" + host + "/";
    const denied = host !== "other.test";
    const manager = new UserBrowserSessionManager({ deny_sites: ["bank.test"] });
    try {
      const request = await manager.request_user_browser_session({ scope: "active_tab" });
      const grant = await manager.approve_challenge_from_extension({
        request_id: request.request_id!, confirmation_code: request.confirmation_code!,
        tabs: [{ tab_id: 1, url }], user_clicked_accept: true,
      });
      assert.equal(grant.ok, !denied, "grant " + url);
      if (denied) assert.equal(grant.error, "site_denied_by_policy");

      const nav_manager = new UserBrowserSessionManager({ deny_sites: ["bank.test"] });
      try {
        const nav_request = await nav_manager.request_user_browser_session({ scope: "active_tab" });
        const approved = await nav_manager.approve_challenge_from_extension({
          request_id: nav_request.request_id!, confirmation_code: nav_request.confirmation_code!,
          tabs: [{ tab_id: 1, url: "https://other.test/" }], user_clicked_accept: true,
        });
        assert.equal(approved.ok, true);
        const navigation = nav_manager.handle_tab_navigation(1, url);
        assert.equal(navigation.allowed, !denied, "navigation " + url);
        if (denied) assert.equal(navigation.reason, "site_denied_by_policy");
      } finally { await nav_manager.end_user_browser_session(); }
    } finally { await manager.end_user_browser_session(); }

    const browser_ext = load_extension();
    await browser_ext.configure(["bank.test"]);
    browser_ext.storage.granted_tabs = [{ tab_id: 1, grant_id: "g1", agent_id: "Agent", granted_origin: "https://other.test", expires_at: Date.now() + 600_000 }];
    await browser_ext.navigate(url);
    assert.equal(browser_ext.storage.granted_tabs.length, denied ? 0 : 1, "extension navigation " + url);
    browser_ext.tabs[1].url = url;
    assert.equal(browser_ext.context.is_site_denied(url), denied, "extension grant " + url);
  }

  const ts = createRequire(path.join(process.cwd(), "package.json"))("typescript");
  const companion = fs.readFileSync(path.join(process.cwd(), "src/user_browser_session.ts"), "utf8");
  const extension = fs.readFileSync(path.join(process.cwd(), "extension/user-session-bridge/background.js"), "utf8");
  for (const name of ["canonical_deny_rule", "is_site_denied"]) {
    const normalise = (text: string) => ts.transpileModule(extract(text, name), { compilerOptions: { target: ts.ScriptTarget.ES2023 } }).outputText
      .replace(/^export /gm, "")
      .replace("function is_site_denied(raw_url, deny_sites)", "function is_site_denied(raw_url)")
      .trim();
    assert.equal(normalise(companion), normalise(extension), name + " must be identical");
  }
});

test("deny-sites errors name the rejected rule and the reason in both copies", () => {
  const ext = load_extension();
  const cases: Array<[string, string, string]> = [
    [" BANK.test/login ", "BANK.test/login", "host contains a path"],
    ["bank.test:443", "bank.test:443", "host rules cannot include a port"],
    ["*://bank.test/*", "*://bank.test/*", "unsupported URL scheme"],
    ["user@bank.test", "bank.test", "rules must not contain user information"],
    ["https://user:secret@bank.test/", "bank.test/", "URL rules must not contain user information"],
    ["bank..test", "bank..test", "host contains an empty label"],
    ["https://bank.test:99999/", "https://bank.test:99999/", "invalid port"],
  ];
  for (const [input, shown, reason] of cases) {
    const check = (error: unknown): boolean => {
      assert.ok(error instanceof Error || (error && typeof error === "object" && "message" in error));
      const message = String((error as Error).message);
      assert.ok(message.startsWith("Invalid --deny-sites rule: " + JSON.stringify(shown) + ": "), message);
      assert.ok(message.includes(reason), message);
      assert.equal(message.includes("secret"), false, message);
      if (input.includes("@")) {
        assert.ok(message.includes("remove the userinfo@ part and keep the host, for example change https://***@bank.com/ to https://bank.com/"), message);
      }
      return true;
    };
    assert.throws(() => parse_deny_sites_list(["other.test", input]), check, input);
    assert.throws(() => ext.context.canonical_deny_rule(input), check, input);
  }
});

test("deny-sites errors and stderr redact the entire userinfo", async (t) => {
  const ext = load_extension();
  const cases: Array<[string, string, string[]]> = [
    ["https://ghp_xxxx@bank.com/", "bank.com/", ["ghp_xxxx"]],
    ["https://apikey@host.test/", "host.test/", ["apikey"]],
    ["https://user%3Apass@host.test/", "host.test/", ["user%3Apass", "pass"]],
    ["https://user:pass@host.test/", "host.test/", ["user:pass", "pass"]],
    ["joe%3Asecret@", "", ["joe", "secret"]],
    ["secret@", "", ["secret"]],
    ["joe:secret%2540bank.com", "bank.com", ["joe", "secret"]],
    ["bank.test/login?token=secret", "bank.test/login", ["secret", "token="]],
    ["joe:secret@bank.test/login?token=secret", "bank.test/login", ["joe", "secret", "token="]],
  ];
  let captured = "";
  t.mock.method(process.stderr, "write", (chunk: any): boolean => { captured += String(chunk); return true; });
  const mock_console = (chunk: any): void => { captured += String(chunk); };
  t.mock.method(console, "error", mock_console);
  for (const [input, shown, secrets] of cases) {
    const outputs: string[] = [];
    for (const run of [() => parse_deny_sites_list([input]), () => ext.context.canonical_deny_rule(input)]) {
      try {
        run();
        assert.fail("expected rejection");
      } catch (error) {
        const message = String((error as Error).message);
        assert.ok(message.startsWith("Invalid --deny-sites rule: " + JSON.stringify(shown) + ": "), message);
        if (input.includes("@")) assert.ok(message.includes("remove the userinfo@ part and keep the host"), message);
        outputs.push(message);
      }
    }
    await ext.configure([input]);
    const ack = [...ext.sent].reverse().find(msg => msg.type === "configure_ack");
    assert.ok(String(ack?.error).includes("Invalid --deny-sites rule: " + JSON.stringify(shown) + ": "), String(ack?.error));
    outputs.push(JSON.stringify(ack));

    const home = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-redact-"));
    try {
      const result = spawnSync(process.execPath, [path.join(process.cwd(), "dist/src/index.js"), "--native-host"], {
        cwd: home,
        env: { PATH: process.env.PATH, HOME: home, XDG_RUNTIME_DIR: home, XDG_CONFIG_HOME: path.join(home, ".config"), XDG_DATA_HOME: path.join(home, ".local", "share"), BCM_DENY_SITES: input },
        encoding: "utf8",
        input: "",
        timeout: 10000,
      });
      assert.equal(result.status, 1, result.stderr);
      assert.ok(result.stderr.includes("Invalid --deny-sites rule: " + JSON.stringify(shown) + ": "), result.stderr);
      outputs.push(result.stderr, result.stdout);
    } finally {
      fs.rmSync(home, { recursive: true, force: true });
    }
    for (const secret of secrets) {
      for (const output of [...outputs, captured]) assert.equal(output.includes(secret), false, "secret appeared for " + shown);
    }
  }
});
