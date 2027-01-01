// AG-CR-243: relay mode always uses E2EE with a pinned client key. Local mode is unchanged.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { loadTransportConfig, parseArgs } from "../src/config.js";
import {
  E2eeSession,
  E2EE_V2_VERSION,
  build_e2ee_v2_aad,
  e2ee_public_key_fingerprint,
} from "../src/e2ee.js";
import { startRelayClient } from "../src/relay.js";
import { loadConfig } from "../src/config.js";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const cli = fileURLToPath(new URL("../src/index.js", import.meta.url));

test("AG-CR-243: --relay without --e2ee is encrypted when the client pin is present", () => {
  const pin = new E2eeSession().publicKeyBase64Url;
  const cfg = loadTransportConfig(parseArgs(["--relay", "wss://relay.example/connect", "--e2ee-peer-pubkey", pin]), {});
  assert.equal(cfg.mode, "relay");
  assert.equal(cfg.e2ee, true);
  assert.equal(cfg.e2eePeerPubKey, pin);
  const implied = loadTransportConfig({ relay: "wss://relay.example/connect" }, {});
  assert.equal(implied.e2ee, true);
});

test("AG-CR-243: relay mode refuses BCM_E2EE=0 instead of turning encryption off", () => {
  assert.throws(
    () => loadTransportConfig({ relay: "wss://relay.example/connect" }, { BCM_E2EE: "0" }),
    /always uses end-to-end encryption.*BCM_E2EE=0/,
  );
  for (const value of ["false", "no", "off"]) {
    assert.throws(
      () => loadTransportConfig({ relay: "wss://relay.example/connect" }, { BCM_E2EE: value }),
      /tries to turn it off/,
      value,
    );
  }
});

test("AG-CR-243: local stdio keeps the previous --e2ee and BCM_E2EE behaviour", () => {
  assert.equal(loadTransportConfig({}, {}).mode, "stdio");
  assert.equal(loadTransportConfig({}, {}).e2ee, false);
  assert.equal(loadTransportConfig(parseArgs(["--e2ee"]), {}).e2ee, true);
  assert.equal(loadTransportConfig({}, { BCM_E2EE: "0" }).e2ee, false);
  assert.equal(loadTransportConfig({}, { BCM_E2EE: "1" }).e2ee, true);
  assert.throws(() => parseArgs(["--no-e2ee"]), /Unknown argument: --no-e2ee/);
});

test("AG-CR-243: relay startup without a pin is refused, including when --e2ee is omitted", async () => {
  const profileDir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-ag-cr-243-"));
  const cfg = loadConfig({ profileDir, port: 0, headless: true }, {});
  try {
    await assert.rejects(
      startRelayClient(cfg, { relayUrl: "ws://127.0.0.1:9/relay", token: "local-test-key", pingIntervalMs: 0, log: () => {} }),
      /requires the client's pinned public key/,
    );
    await assert.rejects(
      startRelayClient(cfg, { relayUrl: "ws://127.0.0.1:9/relay", token: "local-test-key", e2ee: false, e2eePeerPubKey: new E2eeSession().publicKeyBase64Url, pingIntervalMs: 0, log: () => {} }),
      /tried to turn encryption off/,
    );
  } finally {
    fs.rmSync(profileDir, { recursive: true, force: true });
  }
});

test("AG-CR-243: CLI --relay without a pin, BCM_E2EE=0, and --no-e2ee are refused", () => {
  const env = { ...process.env } as Record<string, string>;
  for (const k of Object.keys(env)) if (/^(BCM_|BROWSER_COMPANION)/.test(k)) delete env[k];
  const noPin = spawnSync(process.execPath, [cli, "--relay", "wss://relay.example/connect", "--relay-token", "test-only-key"], { env, encoding: "utf8", timeout: 20000 });
  assert.equal(noPin.status, 1);
  assert.match(noPin.stderr, /requires the client's pinned public key/);

  const off = spawnSync(process.execPath, [cli, "--relay", "wss://relay.example/connect", "--relay-token", "test-only-key"], {
    env: { ...env, BCM_E2EE: "0", BCM_E2EE_PEER_PUBKEY: new E2eeSession().publicKeyBase64Url },
    encoding: "utf8",
    timeout: 20000,
  });
  assert.equal(off.status, 1);
  assert.match(off.stderr, /BCM_E2EE=0/);

  const noFlag = spawnSync(process.execPath, [cli, "--relay", "wss://relay.example/connect", "--relay-token", "test-only-key", "--no-e2ee"], { env, encoding: "utf8", timeout: 20000 });
  assert.equal(noFlag.status, 1);
  assert.match(noFlag.stderr, /Unknown argument: --no-e2ee/);
});

test("AG-CR-243: companion public key fingerprint is a local grouped SHA-256", () => {
  const session = new E2eeSession();
  const fp = e2ee_public_key_fingerprint(session.publicKeyBase64Url);
  assert.match(fp, /^[0-9a-f]{4}( [0-9a-f]{4}){15}$/);
  assert.equal(fp, e2ee_public_key_fingerprint(session.publicKeyBase64Url));
});

test("AG-CR-243: e2ee_v1 and e2ee_v2 refuse a replayed frame and an earlier frame after key exchange is repeated", () => {
  for (const version of ["e2ee_v1", E2EE_V2_VERSION] as const) {
    const companion = new E2eeSession({ role: "companion", version: version === "e2ee_v1" ? undefined : E2EE_V2_VERSION });
    const client = new E2eeSession({ role: "client", version: version === "e2ee_v1" ? undefined : E2EE_V2_VERSION });
    companion.setPeerPublicKey(client.publicKeyBase64Url);
    client.setPeerPublicKey(companion.publicKeyBase64Url);
    const aad = version === E2EE_V2_VERSION ? build_e2ee_v2_aad("c2s", "mcp_request", "replay-1") : "replay-1";
    const env = version === E2EE_V2_VERSION
      ? client.encrypt("command", aad, E2EE_V2_VERSION)
      : client.encrypt("command", aad);
    assert.equal(companion.decrypt(env, aad), "command", version);
    assert.throws(() => companion.decrypt(env, aad), /Replayed/, `${version} replay within the session`);

    companion.setPeerPublicKey(client.publicKeyBase64Url);
    companion.setPeerPublicKey(client.publicKeyBase64Url, "c2FsdC1i");
    companion.setPeerPublicKey(client.publicKeyBase64Url);
    assert.throws(() => companion.decrypt(env, aad), /Replayed/, `${version} replay after repeated key exchange`);

    const nextAad = version === E2EE_V2_VERSION ? build_e2ee_v2_aad("c2s", "mcp_request", "replay-2") : "replay-2";
    const fresh = version === E2EE_V2_VERSION
      ? client.encrypt("next", nextAad, E2EE_V2_VERSION)
      : client.encrypt("next", nextAad);
    assert.equal(companion.decrypt(fresh, nextAad), "next", version);
  }
});

test("AG-CR-243: a pinned companion refuses a substituted client key", () => {
  const client = new E2eeSession();
  const substitute = new E2eeSession();
  const companion = new E2eeSession({ pinnedPeerPubKey: client.publicKeyBase64Url, role: "companion" });
  assert.throws(() => companion.setPeerPublicKey(substitute.publicKeyBase64Url), /does not match pinned/);
});
