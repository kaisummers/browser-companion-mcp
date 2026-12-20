import fs from "node:fs";
import path from "node:path";
import { type BrowserKey, STATE_FILE } from "./config.js";

export interface OwnedTab {
  targetId: string;
  tag?: string;
  url?: string;
  openedAt: string;
  /** Canonical browser key owning this tab (e.g. "brave", "chrome", "chromium", "edge", "custom"). */
  browser?: BrowserKey;
  /** Calling agent (brand label) that opened this tab, when known. Other agents' windows are not reused by default. */
  owner?: string;
  /** True when this tab was opened as a new browser window (the window is then owned by the opening agent). */
  windowRoot?: boolean;
}

interface StateFile {
  version: 1;
  owned: OwnedTab[];
}

export class NotOwnedError extends Error {
  constructor(targetId: string, action: string) {
    super(`Refusing to ${action} tab ${targetId}: it is not owned by this companion (only tabs opened via open_tab are controllable).`);
  }
}

/** Persisted registry of tabs opened by this MCP server. */
export class OwnershipStore {
  readonly file: string;
  private owned = new Map<string, OwnedTab>();

  constructor(profileDir: string) {
    this.file = path.join(profileDir, STATE_FILE);
    this.reload();
  }

  /** Re-read from disk so concurrent/restarted servers see the latest ownership. */
  reload(): void {
    this.owned.clear();
    try {
      const parsed = JSON.parse(fs.readFileSync(this.file, "utf8")) as StateFile;
      if (parsed && Array.isArray(parsed.owned)) {
        for (const t of parsed.owned) {
          if (t && typeof t.targetId === "string") this.owned.set(t.targetId, t);
        }
      }
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== "ENOENT") {
        // Corrupt state: fail closed (own nothing) rather than guessing.
        this.owned.clear();
      }
    }
  }

  private persist(): void {
    fs.mkdirSync(path.dirname(this.file), { recursive: true, mode: 0o700 });
    const data: StateFile = { version: 1, owned: [...this.owned.values()] };
    const tmp = `${this.file}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(data, null, 2), { mode: 0o600 });
    fs.renameSync(tmp, this.file);
  }

  list(): OwnedTab[] {
    this.reload();
    return [...this.owned.values()];
  }

  get(targetId: string): OwnedTab | undefined {
    this.reload();
    return this.owned.get(targetId);
  }

  isOwned(targetId: string): boolean {
    this.reload();
    return this.owned.has(targetId);
  }

  /** Throws NotOwnedError unless the tab was opened by this companion. */
  assertOwned(targetId: string, action: string): OwnedTab {
    const t = this.get(targetId);
    if (!t) throw new NotOwnedError(targetId, action);
    return t;
  }

  add(tab: OwnedTab): void {
    this.reload();
    this.owned.set(tab.targetId, tab);
    this.persist();
  }

  update(targetId: string, patch: Partial<OwnedTab>): void {
    this.reload();
    const cur = this.owned.get(targetId);
    if (!cur) return;
    this.owned.set(targetId, { ...cur, ...patch });
    this.persist();
  }

  remove(targetIds: string[]): void {
    this.reload();
    let changed = false;
    for (const id of targetIds) changed = this.owned.delete(id) || changed;
    if (changed) this.persist();
  }

  byTag(tag: string): OwnedTab[] {
    return this.list().filter((t) => t.tag === tag);
  }
}
