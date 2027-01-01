import { test } from "node:test";
import assert from "node:assert/strict";
import { human_check_message, PrivacyStandOffError } from "../src/privacy.js";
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

async function frame_error(current_url: string | undefined, granted_origin: string): Promise<PrivacyStandOffError> {
  const manager = new UserBrowserSessionManager({
    bridge: {
      transport: "native_messaging",
      async get_tab_url() { return current_url; },
      async send_cdp_command() { return { ok: true }; },
      async run_named_operation() {
        return {
          reason: null,
          crossOriginFrames: ["https://challenges.cloudflare.com/cdn-cgi/challenge-platform/h/b/turnstile/SECRETTOKEN123/frame"],
        };
      },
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
    assert.equal(error.reason, "turnstile");
    return error;
  }
  throw new Error("Expected the cross-origin frame to keep the privacy lock");
}

test("missing top-page URL never exposes a cross-origin human-check frame", async () => {
  const prefix = "Privacy stand-off active on tab user-tab-1 (reason: turnstile): refusing to extract page. " + expected;
  for (const current_url of [undefined]) {
    const with_origin = await frame_error(current_url, "https://top.example.com:8443");
    assert.equal(with_origin.message, prefix + " https://top.example.com:8443");
    const messages = [with_origin.message];
    for (const granted_origin of ["", "not a url", "null"]) {
      const without_origin = await frame_error(current_url, granted_origin);
      assert.equal(without_origin.message, prefix);
      messages.push(without_origin.message);
    }
    const path_origin = await frame_error(current_url, "https://top.example.com:8443/private-path?token=private#fragment");
    assert.equal(path_origin.message, prefix + " https://top.example.com:8443");
    messages.push(path_origin.message);
    for (const message of messages) {
      for (const hidden of ["challenges.cloudflare.com", "/cdn-cgi/challenge-platform", "SECRETTOKEN123"]) {
        assert.ok(!message.includes(hidden), message);
      }
    }
  }
});

test("present top-page URL keeps its origin and path for a human-check frame", async () => {
  const error = await frame_error("https://top.example.com/check/page?token=private#fragment", "https://top.example.com");
  assert.equal(
    error.message,
    "Privacy stand-off active on tab user-tab-1 (reason: turnstile): refusing to extract page. " +
      expected + " https://top.example.com/check/page",
  );
});
