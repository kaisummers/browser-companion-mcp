import { test } from "node:test";
import assert from "node:assert/strict";
import { human_check_message, PrivacyStandOffError, type PrivacyReason } from "../src/privacy.js";
import { UserBrowserSessionManager, type TabGrantEntry } from "../src/user_browser_session.js";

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

const own_browser = "This check is for a person. Complete it yourself, then ask me to carry on.";
const frame_url = "https://challenges.cloudflare.com/cdn-cgi/challenge-platform/h/b/turnstile/SECRETTOKEN123/frame";

async function bridge_error(
  current_url: string | undefined,
  granted_origin: string,
  privacy: { reason: PrivacyReason | null; crossOriginFrames: string[] } = { reason: null, crossOriginFrames: [frame_url] },
): Promise<PrivacyStandOffError> {
  const manager = new UserBrowserSessionManager({
    bridge: {
      transport: "native_messaging",
      async get_tab_url() { return current_url; },
      async send_cdp_command() { return { ok: true }; },
      async run_named_operation() { return privacy; },
      detach_tab() {},
    },
  });
  const grant: TabGrantEntry = {
    grant_id: "grant",
    agent_id: "",
    tab_id: 1,
    tab_handle: "handle",
    granted_origin,
    scope: "active_tab",
    transport: "native_messaging",
    created_at: Date.now(),
    expires_at: Date.now() + 60000,
  };
  const internal = manager as unknown as { tab_grants: Map<number, TabGrantEntry> };
  internal.tab_grants.set(1, grant);
  try {
    await manager.check_privacy_lock_for_granted_tab(1, "extract page");
  } catch (error) {
    assert.ok(error instanceof PrivacyStandOffError, String(error));
    return error;
  }
  throw new Error("Expected the user-browser tab to remain privacy locked");
}

function bridge_message(reason: PrivacyReason): string {
  return "Privacy stand-off active on tab user-tab-1 (reason: " + reason + "): refusing to extract page. " + own_browser;
}

test("human checks in the person's own browser ask them to complete the check without an address", async () => {
  const checks: Array<{ reason: PrivacyReason; url: string; origin: string }> = [
    { reason: "turnstile", url: frame_url, origin: "https://challenges.cloudflare.com" },
    { reason: "captcha", url: "https://www.google.com/recaptcha/api2/demo?token=private#fragment", origin: "https://www.google.com" },
  ];
  for (const check of checks) {
    const from_url = await bridge_error(check.url, check.origin, { reason: null, crossOriginFrames: [] });
    assert.equal(from_url.reason, check.reason);
    assert.equal(from_url.message, bridge_message(check.reason));

    for (const current_url of ["https://top.example.com/check/page?token=private#fragment", undefined]) {
      const from_dom = await bridge_error(current_url, "https://top.example.com", { reason: check.reason, crossOriginFrames: [] });
      assert.equal(from_dom.reason, check.reason);
      assert.equal(from_dom.message, bridge_message(check.reason));

      const embedded = check.reason === "turnstile" ? frame_url : "https://hcaptcha.com/captcha/SECRETTOKEN123";
      const from_frame = await bridge_error(current_url, "https://top.example.com", { reason: null, crossOriginFrames: [embedded] });
      assert.equal(from_frame.reason, check.reason);
      assert.equal(from_frame.message, bridge_message(check.reason));
    }
  }
});

test("user-browser human checks never expose a cross-origin frame or top-page address", async () => {
  for (const current_url of [undefined, "https://top.example.com:8443/check/page?token=private#fragment"]) {
    for (const granted_origin of ["https://top.example.com:8443", ...(current_url ? [] : [""])]) {
      const error = await bridge_error(current_url, granted_origin);
      assert.equal(error.reason, "turnstile");
      assert.equal(error.message, bridge_message("turnstile"));
      for (const hidden of ["challenges.cloudflare.com", "/cdn-cgi/challenge-platform", "SECRETTOKEN123", "top.example.com", "private"]) {
        assert.ok(!error.message.includes(hidden), error.message);
        assert.ok(!String(error.stack).includes(hidden), String(error.stack));
      }
    }
  }
});

test("other privacy errors in the person's own browser are unchanged", async () => {
  const error = await bridge_error("https://top.example.com/page", "https://top.example.com", { reason: "password-field", crossOriginFrames: [] });
  assert.equal(error.reason, "password-field");
  assert.equal(error.message, new PrivacyStandOffError("user-tab-1", "password-field", "extract page").message);
});
