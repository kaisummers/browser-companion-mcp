/**
 * AG-CR-115: Firefox keeps its BiDi session across disconnects, so tracked geolocation grants
 * must be restored to "prompt" on disconnect and after an unclean restart, as on Chromium.
 */
import test from "node:test";
import assert from "node:assert/strict";
import { Companion } from "../src/companion.js";
import { GeoGrantTracker } from "../src/emulation.js";

const first_origin = "http://127.0.0.1:41001";
const second_origin = "http://127.0.0.1:41002";

for (const protocol of ["bidi", "cdp"]) {
  for (const mode of ["disconnect", "restart"] as const) {
    test(`AG-CR-115 ${protocol}: ${mode} restores tracked geolocation grants and keeps failed revocations`, async () => {
      const tracker = new GeoGrantTracker();
      const scope = protocol === "bidi" ? "firefox" : "chrome";
      tracker.note_grant(scope, "tab_a", first_origin);
      tracker.note_grant(scope, "tab_b", first_origin);
      tracker.note_grant(scope, "tab_c", second_origin);

      const calls: Array<{ method: string; params: any }> = [];
      let fail_second = true;
      const handle = {
        client: {
          protocol,
          send: async (method: string, params: any) => {
            calls.push({ method, params });
            if (fail_second && params.origin === second_origin) throw new Error("simulated permission error");
            return {};
          },
        },
      };
      const companion: any = Object.create(Companion.prototype);
      Object.assign(companion, {
        geo_grants: tracker,
        stale_geo_reconcile: Promise.resolve(),
        stale_geo_grants: new Set<string>(),
        isBidi: () => protocol === "bidi",
        getManagerForKey: () => ({ connect: async () => handle }),
      });
      if (mode === "restart") {
        for (const record of tracker.records()) {
          for (const tab_id of record.tab_ids) {
            companion.stale_geo_grants.add(companion.geo_grant_key(scope, record.origin, tab_id));
          }
        }
      }
      const revoke = () => mode === "disconnect"
        ? companion.revoke_tracked_geo_grants_before_detach()
        : companion.reconcile_stale_geo_grants(handle, scope);
      const expected = (origin: string) => ({
        method: "Browser.setPermission",
        params: { origin, permission: { name: "geolocation" }, setting: "prompt" },
      });

      await revoke();
      assert.deepEqual(calls, [expected(first_origin), expected(second_origin)]);
      assert.deepEqual(tracker.records(), [{ scope, origin: second_origin, tab_ids: ["tab_c"] }]);

      fail_second = false;
      calls.length = 0;
      await revoke();
      assert.deepEqual(calls, [expected(second_origin)]);
      assert.deepEqual(tracker.records(), []);
      assert.equal(companion.stale_geo_grants.size, 0);
    });
  }
}
