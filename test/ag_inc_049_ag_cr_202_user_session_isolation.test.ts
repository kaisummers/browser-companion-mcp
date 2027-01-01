/**
 * Repeatable automated verification playbook for:
 * - AG-INC-049 (BCM-UBS-1): Per-companion IPC authentication, caller-bound grants, and opaque tab handles.
 * - AG-CR-202 (BCM-UBS-2 & BCM-UBS-3) + AG-CR-204 alignment: Live native-host browser_status / wait-for-approval
 *   grant & handle delivery, 0755 wrapper install-native-host on umask-002 (0775) npm installs, and uninstall-native-host.
 */
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { PassThrough } from "node:stream";
import { Companion } from "../src/companion.js";
import { loadConfig } from "../src/config.js";
import {
  NativeIpcClient,
  NativeIpcServer,
  NativeMessageFrameReader,
  NativeMessagingHost,
  encode_native_message,
  install_native_host_manifest,
  uninstall_native_host_manifest,
  derive_companion_id,
  get_native_host_manifest_paths,
  get_native_host_wrapper_path,
  is_user_private_group,
  write_native_host_wrapper,
} from "../src/native_messaging_host.js";
import {
  UserBrowserSessionError,
  UserBrowserSessionManager,
  is_opaque_tab_handle,
} from "../src/user_browser_session.js";

const tick = (ms = 25) => new Promise((r) => setTimeout(r, ms));

function start_mock_extension_host(ipc_dir: string) {
  const manager = new UserBrowserSessionManager({ deny_sites: ["bank.example"] });
  const ext_in = new PassThrough();
  const ext_out = new PassThrough();
  const reader = new NativeMessageFrameReader();
  const to_ext: Array<Record<string, unknown>> = [];
  ext_out.on("data", (c: Buffer) => {
    for (const f of reader.push(c)) to_ext.push(f as Record<string, unknown>);
  });

  const host = new NativeMessagingHost({ input: ext_in, output: ext_out, manager });
  host.start();
  host.configure_deny_sites(["bank.example"]);

  const responder = setInterval(() => {
    for (const m of to_ext.splice(0)) {
      if (m.type === "named_operation" || m.type === "cdp_command" || m.type === "get_tab_url") {
        const result =
          m.type === "get_tab_url"
            ? { url: "https://example.com/dashboard" }
            : m.operation === "privacy_check"
              ? { reason: null, crossOriginFrames: [] }
              : m.type === "cdp_command"
                ? { data: "iVBORw0KGgo=" }
                : { title: "Example Dashboard" };
        ext_in.write(encode_native_message({ type: "rpc_response", id: m.id, ok: true, result }));
      }
    }
  }, 5);

  const ipc = new NativeIpcServer(ipc_dir, "default");
  return {
    manager,
    host,
    ipc,
    ext_in,
    async start() {
      await ipc.start((msg, auth_ctx) => host.handle_mcp_ipc_request(msg, auth_ctx));
    },
    async stop() {
      clearInterval(responder);
      await ipc.stop();
      await host.close();
    },
  };
}

test("AG-INC-049 (BCM-UBS-1): two companions on the same IPC host cannot hijack, inspect, or revoke each other's grants", async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-ag-inc-049-"));
  const profile_a = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-comp-a-"));
  const profile_b = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-comp-b-"));
  const env_a = { ...process.env, BCM_USER_SESSION_IPC_DIR: tmp };
  const env_b = { ...process.env, BCM_USER_SESSION_IPC_DIR: tmp };

  const harness = start_mock_extension_host(tmp);
  const comp_a = new Companion(loadConfig({ profileDir: profile_a, agentName: "Agent-A" }), { env: env_a });
  const comp_b = new Companion(loadConfig({ profileDir: profile_b, agentName: "Agent-B" }), { env: env_b });

  try {
    await harness.start();
    assert.notEqual(comp_a.companion_id, comp_b.companion_id);

    // 1. Companion A requests a session; Companion B must not see A's pending request.
    const req_a = await comp_a.request_user_browser_session({ reason: "Inspect page for A", scope: "active_tab" });
    assert.equal(req_a.ok, true);
    assert.equal(req_a.status, "pending_user_approval");
    assert.ok(req_a.request_id && req_a.confirmation_code);

    const status_a_pending = await comp_a.get_user_browser_session_status();
    assert.equal(status_a_pending.native_host_connected, true);
    assert.equal(status_a_pending.pending_request_id, req_a.request_id);

    const status_b_pending = await comp_b.get_user_browser_session_status();
    assert.equal(status_b_pending.native_host_connected, true);
    assert.equal(status_b_pending.pending_request_id, null);
    assert.equal(status_b_pending.active, false);

    // 2. User approves Companion A's request for browser tab 42.
    harness.ext_in.write(
      encode_native_message({
        type: "approve_session",
        request_id: req_a.request_id,
        confirmation_code: req_a.confirmation_code,
        tabs: [{ tab_id: 42, url: "https://example.com/dashboard" }],
        user_clicked_accept: true,
      }),
    );
    await tick();

    // 3. Companion A learns its grant_id and opaque tab_handle (never raw sequential tab_id 42).
    const status_a = await comp_a.status();
    const ubs_a = status_a.user_browser_session as Record<string, unknown>;
    assert.equal(ubs_a.active, true);
    assert.equal(ubs_a.native_host_connected, true);
    assert.equal(typeof ubs_a.grant_id, "string");
    assert.deepEqual(ubs_a.granted_tab_ids, []);
    const handles_a = ubs_a.granted_tab_handles as string[];
    assert.equal(handles_a.length, 1);
    assert.ok(is_opaque_tab_handle(handles_a[0]));
    const handle_a = handles_a[0];
    const grant_id_a = ubs_a.grant_id as string;

    // 4. Companion A can run allowed named read & CDP method using its opaque handle.
    const read_res = await comp_a.user_browser_tab_action({ tab_handle: handle_a, operation: "read_page_summary" });
    assert.deepEqual(read_res, { title: "Example Dashboard" });
    const cdp_res = await comp_a.user_browser_tab_action({ tab_handle: handle_a, method: "Page.captureScreenshot" });
    assert.deepEqual(cdp_res, { data: "iVBORw0KGgo=" });

    // 5. Raw numeric tab_id is refused even for Companion A.
    await assert.rejects(
      () => comp_a.user_browser_tab_action({ tab_id: 42, operation: "read_page_summary" }),
      (err: unknown) => err instanceof UserBrowserSessionError && err.code === "opaque_tab_handle_required",
    );

    // 6. Companion B sees ZERO active grants/handles from Companion A.
    const status_b = await comp_b.status();
    const ubs_b = status_b.user_browser_session as Record<string, unknown>;
    assert.equal(ubs_b.active, false);
    assert.equal(ubs_b.grant_id, null);
    assert.deepEqual(ubs_b.granted_tab_handles, []);

    // 7. Companion B attempting to use Companion A's opaque handle is REFUSED.
    await assert.rejects(
      () => comp_b.user_browser_tab_action({ tab_handle: handle_a, operation: "read_page_summary" }),
      (err: unknown) => err instanceof UserBrowserSessionError && err.code === "grant_owner_mismatch",
    );
    await assert.rejects(
      () => comp_b.user_browser_tab_action({ tab_handle: handle_a, method: "Page.captureScreenshot" }),
      (err: unknown) => err instanceof UserBrowserSessionError && err.code === "grant_owner_mismatch",
    );

    // 8. Companion B attempting to use raw numeric tab_id is REFUSED.
    await assert.rejects(
      () => comp_b.user_browser_tab_action({ tab_id: 42, operation: "read_page_summary" }),
      (err: unknown) => err instanceof UserBrowserSessionError && err.code === "opaque_tab_handle_required",
    );

    // 9. Companion B attempting to revoke Companion A's grant (by ID or globally) is REFUSED / isolated.
    const bad_revoke = await comp_b.end_user_browser_session(grant_id_a);
    assert.equal(bad_revoke.ok, false);
    assert.equal(bad_revoke.error, "grant_owner_mismatch");

    const scoped_revoke = await comp_b.end_user_browser_session();
    assert.equal(scoped_revoke.ok, true);
    assert.deepEqual(scoped_revoke.revoked_grant_ids, []);

    // Companion A's grant is still alive and usable!
    const still_ok = await comp_a.user_browser_tab_action({ tab_handle: handle_a, operation: "read_page_summary" });
    assert.deepEqual(still_ok, { title: "Example Dashboard" });

    // 10. Different agent_id on the same companion is also refused.
    await assert.rejects(
      () => comp_a.user_browser_tab_action({ tab_handle: handle_a, operation: "read_page_summary", agent_id: "Impostor-Agent" }),
      (err: unknown) => err instanceof UserBrowserSessionError && err.code === "grant_owner_mismatch",
    );

    // 11. Spoofing Companion A's companion_id with a wrong companion_secret is rejected at IPC auth!
    const spoof_client = new NativeIpcClient({
      runtime_dir: tmp,
      session_id: "default",
      companion_id: comp_a.companion_id,
      companion_secret: "f".repeat(64),
    });
    await assert.rejects(
      () => spoof_client.request({ op: "user_tab_action", tab_handle: handle_a, operation: "read_page_summary" }),
      /companion_auth_failed/,
    );

    // 12. Raw socket claiming companion_id without a valid 64-hex companion_secret is rejected!
    const { socket_path, token_path } = harness.ipc.get_endpoint();
    const host_token = fs.readFileSync(token_path, "utf8").trim();
    const missing_secret_reply = await new Promise<string>((resolve, reject) => {
      const s = net.createConnection(socket_path, () => {
        s.write(JSON.stringify({ type: "auth", token: host_token, companion_id: comp_a.companion_id }) + "\n");
      });
      let out = "";
      s.on("data", (c) => (out += c.toString("utf8")));
      s.on("end", () => resolve(out.trim()));
      s.on("error", reject);
    });
    assert.ok(missing_secret_reply.includes("companion_auth_failed"), missing_secret_reply);

    // 13. Companion B cannot call wait_for_user_browser_session on Companion A's request_id.
    await assert.rejects(
      () => comp_b.wait_for_user_browser_session(req_a.request_id!, 500),
      (err: unknown) => err instanceof UserBrowserSessionError && err.code === "grant_owner_mismatch",
    );

    // 14. Companion A can cleanly revoke its own grant.
    const own_revoke = await comp_a.end_user_browser_session(grant_id_a);
    assert.equal(own_revoke.ok, true);
    assert.deepEqual(own_revoke.revoked_grant_ids, [grant_id_a]);
    assert.deepEqual(own_revoke.detached_tab_handles, [handle_a]);
    assert.equal(own_revoke.detached_tab_count, 1);
    assert.equal("detached_tab_ids" in own_revoke, false, "end_user_browser_session must never leak raw detached_tab_ids");
    await assert.rejects(
      () => comp_a.user_browser_tab_action({ tab_handle: handle_a, operation: "read_page_summary" }),
      (err: unknown) => err instanceof UserBrowserSessionError && err.code === "tab_not_granted",
    );
  } finally {
    await comp_a.disconnectAll();
    await comp_b.disconnectAll();
    await harness.stop();
    fs.rmSync(tmp, { recursive: true, force: true });
    fs.rmSync(profile_a, { recursive: true, force: true });
    fs.rmSync(profile_b, { recursive: true, force: true });
  }
});

test("AG-CR-202 (BCM-UBS-2): wait_for_approval returns grant_id and opaque tab_handles immediately on approval", async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-ubs-2-"));
  const profile = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-ubs-2-prof-"));
  const env = { ...process.env, BCM_USER_SESSION_IPC_DIR: tmp };
  const harness = start_mock_extension_host(tmp);
  const comp = new Companion(loadConfig({ profileDir: profile, agentName: "Waiter-Agent" }), { env });

  try {
    await harness.start();
    const req = await comp.request_user_browser_session({ reason: "Wait test" });
    assert.equal(req.status, "pending_user_approval");
    assert.ok(req.request_id && req.confirmation_code);

    // Start waiting in parallel, then approve from extension 40ms later.
    const wait_promise = comp.wait_for_user_browser_session(req.request_id, 5_000);
    setTimeout(() => {
      harness.ext_in.write(
        encode_native_message({
          type: "approve_session",
          request_id: req.request_id,
          confirmation_code: req.confirmation_code,
          tabs: [{ tab_id: 77, url: "https://example.com/dashboard" }],
          user_clicked_accept: true,
        }),
      );
    }, 40);

    const waited = await wait_promise;
    assert.equal(waited.ok, true);
    assert.equal(waited.status, "approved");
    assert.equal(typeof waited.grant_id, "string");
    assert.equal(waited.granted_tab_handles?.length, 1);
    assert.ok(is_opaque_tab_handle(waited.granted_tab_handles![0]));
    assert.deepEqual(waited.granted_tabs, [
      { tab_handle: waited.granted_tab_handles![0], origin: "https://example.com" },
    ]);

    // Immediately usable without any extra status lookup!
    const read_res = await comp.user_browser_tab_action({
      tab_handle: waited.granted_tab_handles![0],
      operation: "read_page_summary",
    });
    assert.deepEqual(read_res, { title: "Example Dashboard" });
  } finally {
    await comp.disconnectAll();
    await harness.stop();
    fs.rmSync(tmp, { recursive: true, force: true });
    fs.rmSync(profile, { recursive: true, force: true });
  }
});

test("AG-CR-202 (BCM-UBS-3) + AG-CR-204: install-native-host wraps 0775 npm binaries into a 0755 wrapper, rejects world-writable targets with chmod hints, and uninstalls cleanly", () => {
  if (process.platform === "win32") return;
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-ubs-3-"));
  try {
    const ext_id = "p".repeat(32);
    const pkg_dir = path.join(tmp, "npm-pkg");
    const dist_dir = path.join(pkg_dir, "dist", "src");
    const bin_dir = path.join(pkg_dir, "bin");
    fs.mkdirSync(dist_dir, { recursive: true, mode: 0o755 });
    fs.mkdirSync(bin_dir, { recursive: true, mode: 0o755 });
    fs.chmodSync(pkg_dir, 0o755);
    fs.chmodSync(path.join(pkg_dir, "dist"), 0o755);
    fs.chmodSync(dist_dir, 0o755);
    fs.chmodSync(bin_dir, 0o755);

    const real_entry = path.join(dist_dir, "index.js");
    fs.writeFileSync(real_entry, "#!/usr/bin/env node\nconsole.log('ok');\n", { mode: 0o775 });
    fs.chmodSync(real_entry, 0o775);

    const npm_bin_link = path.join(bin_dir, "browser-companion-mcp");
    fs.symlinkSync(real_entry, npm_bin_link);

    // 1. Standard npm umask-002 (0775) install succeeds with write_wrapper: true and writes a 0755 wrapper!
    const installed = install_native_host_manifest({
      host_path: npm_bin_link,
      extension_ids: [ext_id],
      browsers: ["chrome", "brave"],
      platform: "linux",
      home_dir: tmp,
      write_wrapper: true,
      is_private_group_fn: () => true,
    });
    assert.equal(installed.written.length, 2);
    assert.ok(installed.wrapper_path, "wrapper_path returned");
    assert.equal(installed.manifest.path, installed.wrapper_path);
    assert.equal(fs.statSync(installed.wrapper_path!).mode & 0o777, 0o755);
    assert.equal(fs.statSync(path.dirname(installed.wrapper_path!)).mode & 0o777, 0o700);
    const wrapper_body = fs.readFileSync(installed.wrapper_path!, "utf8");
    assert.ok(wrapper_body.includes(fs.realpathSync(real_entry)));
    for (const mf of installed.written) {
      assert.equal(fs.statSync(mf).mode & 0o777, 0o600);
      const parsed = JSON.parse(fs.readFileSync(mf, "utf8")) as { path: string };
      assert.equal(parsed.path, installed.wrapper_path);
    }

    // 2. Partial uninstall (--browser brave) removes only Brave manifest and keeps wrapper for Chrome.
    const partial = uninstall_native_host_manifest({ browsers: ["brave"], platform: "linux", home_dir: tmp });
    assert.equal(partial.removed.length, 1);
    assert.equal(partial.wrapper_removed, null);
    assert.equal(fs.existsSync(installed.wrapper_path!), true);

    // 3. Full uninstall (--browser all) removes remaining Chrome manifest AND removes wrapper.
    const full = uninstall_native_host_manifest({ browsers: ["chrome", "brave", "edge", "chromium"], platform: "linux", home_dir: tmp });
    assert.equal(full.removed.length, 1);
    assert.equal(full.wrapper_removed, installed.wrapper_path);
    assert.equal(fs.existsSync(installed.wrapper_path!), false);

    // 4. World-writable target (0777) is REFUSED even with write_wrapper: true, with actionable chmod hint.
    fs.chmodSync(real_entry, 0o777);
    assert.throws(
      () =>
        install_native_host_manifest({
          host_path: npm_bin_link,
          extension_ids: [ext_id],
          browsers: ["chrome"],
          platform: "linux",
          home_dir: tmp,
          write_wrapper: true,
        }),
      /world-writable.*chmod 755/s,
    );
    fs.chmodSync(real_entry, 0o755);

    // 5. World-writable non-sticky parent directory is REFUSED with actionable chmod o-w hint.
    fs.chmodSync(dist_dir, 0o777);
    assert.throws(
      () =>
        install_native_host_manifest({
          host_path: npm_bin_link,
          extension_ids: [ext_id],
          browsers: ["chrome"],
          platform: "linux",
          home_dir: tmp,
          write_wrapper: true,
        }),
      /world-writable directory.*chmod o-w/s,
    );
    fs.chmodSync(dist_dir, 0o755);

    // 6. Broken symlink is REFUSED cleanly.
    const broken_link = path.join(bin_dir, "broken-host");
    fs.symlinkSync(path.join(tmp, "does-not-exist"), broken_link);
    assert.throws(
      () =>
        install_native_host_manifest({
          host_path: broken_link,
          extension_ids: [ext_id],
          browsers: ["chrome"],
          platform: "linux",
          home_dir: tmp,
          write_wrapper: true,
        }),
      /broken symlink|does not exist/i,
    );
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});


test("MR !34 delta [Findings 1-3]: restart rebind succeeds, squat is refused, and claimed vs unclaimed probe responses are uniform", async () => {
  const ipc_dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-delta-auth-"));
  const shared_profile = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-delta-prof-"));
  const ext_in = new PassThrough();
  const ext_out = new PassThrough();
  const manager = new UserBrowserSessionManager({ deny_sites: [] });
  const host = new NativeMessagingHost({ input: ext_in, output: ext_out, manager });
  host.start();
  host.configure_deny_sites([]);
  const ipc = new NativeIpcServer(ipc_dir, "default");
  await ipc.start((msg, auth_ctx) => host.handle_mcp_ipc_request(msg, auth_ctx));

  const env = { ...process.env, BCM_USER_SESSION_IPC_DIR: ipc_dir };
  const host_token = fs.readFileSync(ipc.get_endpoint().token_path, "utf8").trim();
  const socket_path = ipc.get_endpoint().socket_path;

  const raw_auth = (payload: Record<string, unknown>): Promise<string> =>
    new Promise((resolve, reject) => {
      const s = net.createConnection(socket_path, () => {
        s.write(JSON.stringify(payload) + "\n");
      });
      let out = "";
      s.on("data", (c) => (out += c.toString("utf8")));
      s.on("close", () => resolve(out.trim()));
      s.on("error", reject);
    });

  // 1. Companion A connects and gets an approved grant.
  const comp_a1 = new Companion(loadConfig({ profileDir: shared_profile, agentName: "AgentA" }), { env });
  const req_a = await comp_a1.request_user_browser_session({ reason: "restart test" });
  const tok_a = manager.get_challenge_token_internal(req_a.request_id!)!;
  const approved = await manager.approve_challenge_from_extension({
    request_id: req_a.request_id!,
    confirmation_code: req_a.confirmation_code!,
    session_token: tok_a,
    user_clicked_accept: true,
    tabs: [{ tab_id: 55, url: "https://example.org/a" }],
  });
  assert.equal(approved.ok, true);
  const st_a1 = await comp_a1.get_user_browser_session_status();
  assert.equal(st_a1.active, true);
  const claimed_id = derive_companion_id("1".repeat(64));
  const unclaimed_id = derive_companion_id("2".repeat(64));

  // Establish claimed_id with its real secret first.
  const legitimate = new NativeIpcClient({
    runtime_dir: ipc_dir,
    session_id: "default",
    companion_secret: "1".repeat(64),
  });
  assert.equal(legitimate.companion_id, claimed_id);
  assert.equal((await legitimate.request({ op: "get_status" })).ok, true);

  // 2. Uniform probe response (Finding 3): wrong secret for claimed ID vs unclaimed ID returns IDENTICAL error
  //    and does NOT claim/mutate the unclaimed ID.
  const probe_claimed = await raw_auth({
    type: "auth",
    token: host_token,
    companion_id: claimed_id,
    companion_secret: "9".repeat(64),
  });
  const probe_unclaimed = await raw_auth({
    type: "auth",
    token: host_token,
    companion_id: unclaimed_id,
    companion_secret: "9".repeat(64),
  });
  assert.equal(probe_claimed, probe_unclaimed, "claimed vs unclaimed wrong-secret probe must be byte-identical");
  assert.ok(probe_claimed.includes("companion_auth_failed"), probe_claimed);

  // Legitimate owner of unclaimed_id can still connect cleanly afterwards (probe did not squat it!).
  const owner_unclaimed = new NativeIpcClient({
    runtime_dir: ipc_dir,
    session_id: "default",
    companion_secret: "2".repeat(64),
  });
  assert.equal((await owner_unclaimed.request({ op: "get_status" })).ok, true);

  // 3. Squat refusal (Finding 2): attacker reading persistent browser-companion-id.json cannot squat Companion A.
  const persistent_id = comp_a1.companion_id;
  const squat_reply = await raw_auth({
    type: "auth",
    token: host_token,
    companion_id: persistent_id,
    companion_secret: "8".repeat(64),
  });
  assert.ok(squat_reply.includes("companion_auth_failed"), squat_reply);

  // 4. Restart rebind (Finding 1): Companion A restarts on the SAME profileDir (same browser-companion-id.json)
  //    -> gets a fresh 256-bit secret and fresh derived IPC companion_id -> connects cleanly with ZERO lockout!
  await comp_a1.disconnectAll();
  const comp_a2 = new Companion(loadConfig({ profileDir: shared_profile, agentName: "AgentA" }), { env });
  assert.equal(comp_a2.companion_id, persistent_id, "same persistent browser-companion-id.json");
  const st_a2 = await comp_a2.get_user_browser_session_status();
  assert.equal(st_a2.native_host_connected, true, "restarted companion must connect cleanly with no lockout");
  assert.equal(st_a2.active, false, "restarted companion with new secret does not inherit old process grants");

  // Same client reconnecting with the same in-memory secret keeps its grants cleanly.
  assert.equal((await legitimate.request({ op: "get_status" })).ok, true);

  await comp_a2.disconnectAll();
  await ipc.stop();
  await host.close();
  fs.rmSync(ipc_dir, { recursive: true, force: true });
  fs.rmSync(shared_profile, { recursive: true, force: true });
});

test("MR !34 delta [Findings 4 & 5]: omitted agent_id is denied on grants with agent_id, and end_user_browser_session returns opaque handles only", async () => {
  const manager = new UserBrowserSessionManager({ deny_sites: [] });
  const req = await manager.request_user_browser_session({
    reason: "agent enforcement",
    agent_id: "AgentStrict",
    companion_id: "cmp_" + "a".repeat(32),
  });
  const tok = manager.get_challenge_token_internal(req.request_id!)!;
  const approved = await manager.approve_challenge_from_extension({
    request_id: req.request_id!,
    confirmation_code: req.confirmation_code!,
    session_token: tok,
    user_clicked_accept: true,
    tabs: [{ tab_id: 77, url: "https://example.org/strict" }],
  });
  assert.equal(approved.ok, true);
  const handle = approved.grant!.tab_handles[0];
  const cid = "cmp_" + "a".repeat(32);

  // Finding 4: omitting agent_id MUST be denied!
  assert.throws(
    () => manager.resolve_tab_handle(handle, { companion_id: cid }),
    (err: unknown) => (err as { code?: string }).code === "grant_owner_mismatch",
    "omitted agent_id must be denied when grant has agent_id",
  );
  assert.throws(
    () => manager.resolve_tab_handle(handle, { companion_id: cid, agent_id: "WrongAgent" }),
    (err: unknown) => (err as { code?: string }).code === "grant_owner_mismatch",
  );
  assert.throws(
    () => manager.resolve_tab_handle(handle),
    (err: unknown) => (err as { code?: string }).code === "grant_owner_mismatch",
  );
  // Matching agent_id succeeds.
  assert.equal(manager.resolve_tab_handle(handle, { companion_id: cid, agent_id: "AgentStrict" }).tab_id, 77);

  // wait_for_approval with omitted/wrong agent_id is denied.
  await assert.rejects(
    () => manager.wait_for_approval(req.request_id!, { companion_id: cid }),
    (err: unknown) => (err as { code?: string }).code === "grant_owner_mismatch",
  );

  // end_user_browser_session with omitted agent_id on specific grant_id is denied.
  await assert.rejects(
    () => manager.end_user_browser_session(approved.grant!.grant_id, { companion_id: cid }),
    (err: unknown) => (err as { code?: string }).code === "grant_owner_mismatch",
  );

  // Finding 5: end_user_browser_session with matching caller returns detached_tab_handles + detached_tab_count and NO detached_tab_ids.
  const ended = await manager.end_user_browser_session(approved.grant!.grant_id, {
    companion_id: cid,
    agent_id: "AgentStrict",
  });
  assert.equal(ended.ok, true);
  assert.deepEqual(ended.detached_tab_handles, [handle]);
  assert.equal(ended.detached_tab_count, 1);
  assert.equal("detached_tab_ids" in ended, false);
});

test("MR !34 delta [Findings 6, 7 & 8]: symlink wrapper refused, group-writable parent & shared-group target refused, uninstall skips foreign manifests", () => {
  if (process.platform === "win32") return;
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-delta-fs-"));
  try {
    const ext_id = "p".repeat(32);

    // Finding 7a: is_user_private_group unit checks (private vs shared group).
    assert.equal(
      is_user_private_group(1000, 1000, {
        etc_passwd: "alice:x:1000:1000::/home/alice:/bin/bash\n",
        etc_group: "alice:x:1000:\n",
        username: "alice",
      }),
      true,
    );
    assert.equal(
      is_user_private_group(1000, 1000, {
        etc_passwd: "alice:x:1000:1000::/home/alice:/bin/bash\n",
        etc_group: "alice:x:1000:bob\n",
        username: "alice",
      }),
      false,
      "group with another member must NOT be treated as private user group",
    );

    // Finding 7b: group-writable parent directory is refused unconditionally.
    const gw_parent = path.join(tmp, "gw-parent");
    fs.mkdirSync(gw_parent, { recursive: true, mode: 0o775 });
    fs.chmodSync(gw_parent, 0o775);
    const target_in_gw = path.join(gw_parent, "index.js");
    fs.writeFileSync(target_in_gw, "#!/usr/bin/env node\n", { mode: 0o755 });
    fs.chmodSync(target_in_gw, 0o755);
    assert.throws(
      () =>
        install_native_host_manifest({
          host_path: target_in_gw,
          extension_ids: [ext_id],
          browsers: ["chrome"],
          platform: "linux",
          home_dir: tmp,
          write_wrapper: true,
          is_private_group_fn: () => true,
        }),
      /group-writable directory/,
    );

    // Finding 7c: group-writable target binary outside a private user group is refused!
    const safe_dir = path.join(tmp, "safe-parent");
    fs.mkdirSync(safe_dir, { recursive: true, mode: 0o755 });
    fs.chmodSync(safe_dir, 0o755);
    const shared_target = path.join(safe_dir, "index.js");
    fs.writeFileSync(shared_target, "#!/usr/bin/env node\n", { mode: 0o775 });
    fs.chmodSync(shared_target, 0o775);
    assert.throws(
      () =>
        install_native_host_manifest({
          host_path: shared_target,
          extension_ids: [ext_id],
          browsers: ["chrome"],
          platform: "linux",
          home_dir: tmp,
          write_wrapper: true,
          is_private_group_fn: () => false,
        }),
      /outside a private user group/,
    );

    // Finding 6: symlink at wrapper path or wrapper dir is REFUSED (never followed or silently overwritten).
    const sym_home = path.join(tmp, "sym-home");
    fs.mkdirSync(sym_home, { recursive: true, mode: 0o700 });
    const wrapper_path = get_native_host_wrapper_path("linux", sym_home);
    fs.mkdirSync(path.dirname(wrapper_path), { recursive: true, mode: 0o700 });
    const decoy = path.join(tmp, "decoy.txt");
    fs.writeFileSync(decoy, "DO_NOT_OVERWRITE", "utf8");
    fs.symlinkSync(decoy, wrapper_path);
    const clean_target = path.join(safe_dir, "clean.js");
    fs.writeFileSync(clean_target, "#!/usr/bin/env node\n", { mode: 0o755 });
    fs.chmodSync(clean_target, 0o755);
    assert.throws(
      () => write_native_host_wrapper({ target_path: clean_target, platform: "linux", home_dir: sym_home }),
      /Refusing symlink/,
    );
    assert.equal(fs.readFileSync(decoy, "utf8"), "DO_NOT_OVERWRITE", "symlink target must remain untouched");

    // Finding 8: uninstall refuses to delete a foreign manifest (wrong name or foreign path).
    const foreign_home = path.join(tmp, "foreign-home");
    const chrome_manifest_path = get_native_host_manifest_paths("linux", ["chrome"], foreign_home)[0].manifest_path;
    fs.mkdirSync(path.dirname(chrome_manifest_path), { recursive: true, mode: 0o700 });
    fs.writeFileSync(
      chrome_manifest_path,
      JSON.stringify({ name: "com.other.app", path: "/usr/local/bin/other-host", type: "stdio", allowed_origins: [] }),
      "utf8",
    );
    const un = uninstall_native_host_manifest({ browsers: ["chrome"], platform: "linux", home_dir: foreign_home });
    assert.equal(un.removed.length, 0);
    assert.deepEqual(un.skipped_foreign, [chrome_manifest_path]);
    assert.equal(fs.existsSync(chrome_manifest_path), true, "foreign manifest must not be unlinked");
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
