import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { is_site_denied } from "../src/user_browser_session.js";

/** The extension is plain JavaScript with no exports, so its own copy of the check is lifted out and run. */
function extension_check(): (url: string, rules: string[]) => boolean {
  const text = fs.readFileSync(path.join(process.cwd(), "extension/user-session-bridge/background.js"), "utf8");
  const start = text.indexOf("function canonical_deny_rule");
  const end = text.indexOf("\n}\n", text.indexOf("function is_site_denied")) + 3;
  assert.ok(start >= 0 && end > start, "the extension's check must be found");
  const run = new Function("deny_sites", "raw_url", text.slice(start, end) + "; return is_site_denied(raw_url);");
  return (url, rules) => run(rules, url) as boolean;
}

test("a site on the never list stays blocked with a dot on the end of its name, in the companion and the extension", () => {
  const blocked: Array<[string, string]> = [
    ["bank.test", "https://bank.test/"],
    ["bank.test", "https://bank.test./"],
    ["bank.test", "https://www.bank.test./pay"],
    ["*.bank.test", "https://www.bank.test./"],
    ["https://bank.test/", "https://bank.test./"],
    ["https://bank.test/pay", "https://bank.test./pay/now"],
    ["https://bank.test./", "https://bank.test./"],
    ["bank.test.", "https://bank.test/"],
    ["bank.test", "https://BANK.test.:8443/"],
    ["bank.test", "https://bank.test/"],
    ["*.bank.test", "https://www.bank.test/"],
    ["*.bank.test", "https://bank.test/"],
    ["https://bank.test/", "https://bank.test/"],
    ["bank.test", "https://bank.test./"],
    ["*.bank.test", "https://www.bank.test./"],
    ["*.bank.test", "https://bank.test./"],
    ["https://bank.test/", "https://bank.test./"],
    ["bank.test.", "https://bank.test/"],
    ["*.bank.test.", "https://www.bank.test/"],
    ["*.bank.test.", "https://bank.test/"],
    ["https://bank.test./", "https://bank.test/"],
    ["bank.test.", "https://bank.test./"],
    ["*.bank.test.", "https://www.bank.test./"],
    ["*.bank.test.", "https://bank.test./"],
    ["https://bank.test./", "https://bank.test./"],
    ["https://bank.test.:8443/pay", "https://bank.test:8443/pay"],
    ["https://bank.test:8443/pay", "https://bank.test.:8443/pay"],
    ["http://bank.test.", "http://bank.test/"],
    ["https://bank.test./pay.", "https://bank.test/pay."],
    ["bank.test", "https://bank.test../"],
    ["bank.test", "https://www.bank.test../"],
    ["*.bank.test", "https://bank.test../"],
    ["*.bank.test", "https://www.bank.test../"],
    ["https://bank.test/", "https://bank.test../"],
    ["https://bank.test/", "https://www.bank.test../"],
    ["bank.test.", "https://bank.test../"],
    ["bank.test.", "https://www.bank.test../"],
    ["*.bank.test.", "https://bank.test../"],
    ["*.bank.test.", "https://www.bank.test../"],
    ["https://bank.test./", "https://bank.test../"],
    ["https://bank.test./", "https://www.bank.test../"],
    ["bank.test..", "https://bank.test/"],
    ["*.bank.test..", "https://bank.test/"],
    ["https://bank.test../", "https://bank.test/"],
    ["bank.test..", "https://bank.test./"],
    ["*.bank.test..", "https://bank.test./"],
    ["https://bank.test../", "https://bank.test./"],
    ["https://bank.test.:8443/pay", "https://bank.test..:8443/pay"],
  ];
  const allowed: Array<[string, string]> = [
    ["bank.test", "https://notbank.test./"],
    ["bank.test", "https://bank.test.evil.test/"],
    ["https://bank.test/pay", "https://bank.test./help"],
    ["bank.test", "https://evilbank.test./"],
    ["bank.test", "https://evilbank.test/"],
    ["*.bank.test", "https://evilbank.test./"],
    ["*.bank.test", "https://evilbank.test/"],
    ["https://bank.test/", "https://evilbank.test./"],
    ["https://bank.test/", "https://evilbank.test/"],
    ["bank.test.", "https://evilbank.test./"],
    ["bank.test.", "https://evilbank.test/"],
    ["*.bank.test.", "https://evilbank.test./"],
    ["*.bank.test.", "https://evilbank.test/"],
    ["https://bank.test./", "https://evilbank.test./"],
    ["https://bank.test./", "https://evilbank.test/"],
    ["https://bank.test/pay.", "https://bank.test./pay"],
  ];
  const in_extension = extension_check();
  for (const [rule, url] of blocked) {
    assert.equal(is_site_denied(url, [rule]), true, `companion: ${rule} should block ${url}`);
    assert.equal(in_extension(url, [rule]), true, `extension: ${rule} should block ${url}`);
  }
  for (const [rule, url] of allowed) {
    assert.equal(is_site_denied(url, [rule]), false, `companion: ${rule} should allow ${url}`);
    assert.equal(in_extension(url, [rule]), false, `extension: ${rule} should allow ${url}`);
  }
});
