import fs from "node:fs";
import path from "node:path";
import { STATE_FILE, type BrowserKey } from "./config.js";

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
  companionId?: string;
  owned: OwnedTab[];
}

export class NotOwnedError extends Error {
  constructor(targetId: string, action: string) {
    super(`Refusing to ${action} tab ${targetId}: it is not owned by this companion (only tabs opened via open_tab are controllable).`);
  }
}

/**
 * Persists the exact set of CDP targetIds created by this companion inside the dedicated profile dir.
 * Every read/write reloads from disk so multiple calls or server restarts remain consistent and
 * personal/manual tabs are never added unless created via open_tab.
 */
export class OwnershipStore {
  private _file: string;
  private owned = new Map<string, OwnedTab>();
  private readonly companion_id?: string;

  constructor(profileDir: string, opts: { companionId?: string } = {}) {
    this._file = path.join(profileDir, STATE_FILE);
    this.companion_id = opts.companionId;
    this.reload();
  }

  get file(): string {
    return this._file;
  }

  /**
   * AG-INC-022 + AG-INC-032: move tab-ownership state into the chosen profile slot directory,
   * carrying any live entries already owned by this companion (including secondary-browser tabs
   * and tabs opened before the slot sync) into the new slot's file while still enforcing the
   * companionId check on whatever is loaded from disk.
   */
  setProfileDir(profileDir: string): void {
    const next = path.join(path.resolve(profileDir), STATE_FILE);
    if (next === this._file) return;
    const prev_entries = this.list();
    this._file = next;
    this.reload();
    if (prev_entries.length > 0) {
      let merged = false;
      for (const entry of prev_entries) {
        if (!this.owned.has(entry.targetId)) {
          this.owned.set(entry.targetId, entry);
          merged = true;
        }
      }
      if (merged) {
        try { this.persist(); } catch { /* ignore */ }
      }
    }
  }

  private reload(): void {
    this.owned.clear();
    try {
      const parsed = JSON.parse(fs.readFileSync(this._file, "utf8")) as StateFile;
      if (parsed && Array.isArray(parsed.owned)) {
        // Note: an owned-tabs file written by 0.4.x has no companionId field and is
        // intentionally treated as belonging to this companion for seamless in-place upgrades;
        // once persisted again, our companionId is recorded. A file carrying a different
        // companionId belongs to another companion and fails closed.
        if (this.companion_id && parsed.companionId && parsed.companionId !== this.companion_id) {
          return;
        }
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
    fs.mkdirSync(path.dirname(this._file), { recursive: true, mode: 0o700 });
    const data: StateFile = {
      version: 1,
      ...(this.companion_id ? { companionId: this.companion_id } : {}),
      owned: [...this.owned.values()],
    };
    const tmp = `${this._file}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(data, null, 2), { mode: 0o600 });
    fs.renameSync(tmp, this._file);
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
