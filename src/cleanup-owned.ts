/**
 * AG-CR-060 (c) foundation: clean up companion-launched browsers without the relay or a running companion.
 * Lists (default) or stops (--stop) only browsers recorded in this profile's owned-browsers.json whose live
 * command line still names the dedicated companion profile. Never matches the user's own browser.
 */
import { OwnedBrowserStore, ownedBrowsersStatePath, terminateVerifiedOwnedProcess, type OwnedBrowserRecord } from "./owned-state.js";

export interface CleanupResult {
  profileDir: string;
  stateFile: string;
  action: "list" | "stop";
  browsers: Array<{ browser: string; pid: number; profileDir: string; startedAt: string; stopped?: boolean; message?: string }>;
}

export async function cleanupOwned(opts: { profileDir: string; stop?: boolean; force?: boolean; browser?: string }): Promise<CleanupResult> {
  const stateFile = ownedBrowsersStatePath(opts.profileDir);
  const store = new OwnedBrowserStore(stateFile);
  const records: OwnedBrowserRecord[] = store.listVerified().filter((r) => !opts.browser || r.browser === opts.browser);
  const out: CleanupResult = { profileDir: opts.profileDir, stateFile, action: opts.stop ? "stop" : "list", browsers: [] };
  for (const rec of records) {
    const row: CleanupResult["browsers"][number] = { browser: rec.browser, pid: rec.pid, profileDir: rec.profileDir, startedAt: rec.startedAt };
    if (opts.stop) {
      const r = await terminateVerifiedOwnedProcess(rec, { force: opts.force, onConfirmedDead: () => store.remove(rec.browser) });
      row.stopped = r.stopped;
      row.message = r.message;
    }
    out.browsers.push(row);
  }
  return out;
}
