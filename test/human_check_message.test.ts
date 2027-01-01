import { test } from "node:test";
import assert from "node:assert/strict";
import { human_check_message, PrivacyStandOffError } from "../src/privacy.js";

const expected = "This check often refuses a browser that a program controls. Open this address in your own browser.";

test("human-check message includes only the origin and pathname", () => {
  const url = "https://person:secret@example.com:8443/check/page?token=private#fragment";
  const message = expected + " https://example.com:8443/check/page";
  assert.equal(human_check_message("turnstile", url), message);
  assert.equal(human_check_message("captcha", url), message);
  assert.equal(
    new PrivacyStandOffError("tab", "turnstile", "extract page", url).message,
    "Privacy stand-off active on tab tab (reason: turnstile): refusing to extract page. " + message,
  );
});

test("human-check message omits invalid addresses and leaves other privacy errors unchanged", () => {
  assert.equal(human_check_message("turnstile", "not a url?private=1#fragment"), expected);
  assert.equal(human_check_message("captcha", "data:text/plain,private"), expected);
  assert.equal(human_check_message("turnstile", undefined), expected);
  assert.equal(human_check_message("password-field", "https://example.com/login"), undefined);
  assert.match(new PrivacyStandOffError("tab", "password-field", "extract page", "https://example.com/login").message, /completes sign-in\/verification/);
});
