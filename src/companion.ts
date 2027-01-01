import { FIELD_HISTORY_IN_PAGE_API_JS, FIELD_HISTORY_REDACT_EXTRACT_JS, FieldHistoryStore, type FieldVerdict } from "./field_history.js";
import crypto from "node:crypto";
import type { BrowserLaunchIdentity } from "./browser_launch_identity.js";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { collect_candidates, rank_candidates } from "./find_element.js";
import { DEFAULT_TOOL_GROUPS, check_replay_step_tool_group } from "./tool_groups.js";
import { scale_png } from "./png_scale.js";
import {
  BROWSER_KEYS,
  type BrowserKey,
  CompanionConfig,
  DEFAULT_LABEL,
  MARKER_FILE,
  normalizeBrowserKey,
  resolveAllowedBrowsers,
  secondaryProfileDir,
} from "./config.js";
import { active_upload_dir_path, validate_upload_dir_config, validate_upload_file_paths } from "./upload_guard.js";
import { BrowserManager, BrowserHandle, type browser_launch_options, bundledExtensionDir, clearStaleFirefoxProfileLock, readFirefoxLockPid } from "./browser.js";
import {
  BrowserConnectionError,
  OwnedBrowserStore,
  buildConnectionErrorPayload,
  classifyConnectionError,
  ownedBrowsersStatePath,
  terminateVerifiedOwnedProcess,
  verifyPidMatchesCompanionProfile,
  type ConnectionErrorPayload,
  type OwnedBrowserRecord,
} from "./owned-state.js";
import {
  type InstalledBrowserInfo,
  authorize_browser_path,
  browserKeyFromBinary,
  detectInstalledBrowsers,
  resolvePrimaryBrowserKey,
} from "./discovery.js";
import { OwnershipStore, OwnedTab } from "./ownership.js";
import { get_process_start_time } from "./companion-identity.js";
import { default_screenshot_dir, resolve_safe_screenshot_path } from "./screenshot-path.js";
import { apply_emulation, GeoGrantTracker, release_tab_geo_grants, sync_tab_geo_origin, type EmulationInput, type EmulationResult, type EmulationTransport, type GeoGrantRecord } from "./emulation.js";
import {
  MAX_SCRIPT_STEPS,
  PERSON_ENTERS_NOTE,
  RUN_SCRIPT_SCHEMA_VERSION,
  EVER_PASSWORD_WATCH_SCRIPT,
  EVER_PASSWORD_WORLD,
  SENSITIVE_ELEMENT_CLASSIFIER_JS,
  SensitiveTargetError,
  build_sensitive_target_check_script,
  build_target_element_locator_script,
  default_script_dir,
  default_script_filename,
  is_sensitive_field_hint,
  list_run_scripts,
  load_run_script,
  make_person_enters_fill_step,
  make_person_enters_press_key_step,
  make_person_enters_type_step,
  sanitize_script_url,
  sanitize_url_contains,
  KEEP_TYPED_TEXT_DEFAULT,
  save_run_script,
  validate_run_script,
  allowed_script_origins,
  script_origin,
  type ActiveScriptRecording,
  type ReplayScriptResult,
  type ReplayStepResult,
  type RunScript,
  type RunScriptFormField,
  type RunScriptStep,
} from "./run_script.js";
import { validateUrl } from "./urls.js";
import {
  applyCompanionPrefix,
  formatGroupTitle,
  privacy_cleanup_script,
  document_bound_script,
  document_bound_cleanup_script,
  privacy_skip_result,
  type DocumentBoundResult,
  type PageLabelResult,
  stripCompanionPrefix,
  titlePrefixGuardScript,
  workingIndicatorStartScript,
  workingIndicatorStopScript,
} from "./labels.js";
import { ensureBotCursorScript } from "./cursor.js";
import { DEFAULT_AGENT_LABEL, agentCallStore, pickAgentLabel, resolveAgentBrand } from "./agent-brand.js";
import { agent_icon_script, agent_icon_status, load_agent_icon_override, resolve_agent_icon, type agent_icon_override } from "./agent_icon.js";
import { ensureActiveBorderScript } from "./border.js";
import {
  isLinuxWayland,
  keepNewWindowsBehindOs,
  raiseBrowserWindowOs,
  set_window_stack_os,
  type ExecFileFn,
  type OsRaiseOptions,
  type OsRaiseResult,
  type OsStackOptions,
  type OsStackResult,
  type StackDepth,
} from "./window-focus.js";
import { get_gnome_helper_version_os } from "./window-focus.js";
import { check_gnome_helper_status, type GnomeHelperVersionStatus } from "./gnome-helper.js";
import {
  detectSensitiveUrl,
  PRIVACY_BOOLEAN_CHECK_SCRIPT,
  PRIVACY_TITLE_BLOCKED_SCRIPT,
  privacy_watch_script,
  snapshot_has_private_field,
  PRIVACY_WATCH_SCRIPT,
  scan_privacy_snapshot,
  inspect_privacy_snapshot,
  resolve_frame_snapshots,
  type SnapshotInspection,
  dom_mutation_may_be_sensitive,
  PrivacyReason,
  human_check_message,
  PrivacyStandOffError,
  PrivacyState,
} from "./privacy.js";
import {
  UserBrowserSessionManager,
  UserBrowserSessionError,
  is_opaque_tab_handle,
  type EndUserBrowserSessionResult,
  type RequestUserBrowserSessionInput,
  type RequestUserBrowserSessionResult,
  type UserBrowserSessionStatus,
  type WaitForApprovalResult,
} from "./user_browser_session.js";
import {
  NativeIpcClient,
  default_user_session_ipc_dir,
  user_session_ipc_id,
  write_deny_sites_for_native_host,
} from "./native_messaging_host.js";
import { resolve_configured_deny_sites } from "./user_browser_session.js";
import { jsString, withHelpers } from "./page-helpers.js";
import {
  consoleArgsText,
  newObservation,
  pushConsole,
  pushNetwork,
  sanitizeText,
  sanitizeUrl,
  type DialogInfo,
  type NetworkEntry,
  type RecordingState,
  type TabObservation,
} from "./observe.js";
import {
  http_status_phrase,
  NetworkMockRegistry,
  summarize_mock_rule,
  type NetworkMockInput,
} from "./network_mock.js";

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

const STARTER_URLS = new Set([
  "",
  "about:blank",
  "about:home",
  "about:newtab",
  "about:welcome",
  "about:firefoxview",
  "about:sessionrestore",
  "about:privatebrowsing",
  "chrome://newtab/",
  "brave://newtab/",
]);

function is_starter_url(raw_url: string | undefined): boolean {
  const u = (raw_url ?? "").trim();
  if (STARTER_URLS.has(u)) return true;
  return u.startsWith("about:blank#") || u.startsWith("about:blank?");
}

export interface CompanionOptions {
  /** Injectable browser detector (tests). */
  detectBrowsers?: () => InstalledBrowserInfo[];
  /** Injectable primary BrowserManager (tests). */
  primaryManager?: BrowserManager;
  /** Injectable secondary BrowserManager factory (tests). */
  createSecondaryManager?: (key: BrowserKey, binPath: string, profileDir: string) => BrowserManager;
  /** Injectable primary browser key override (tests). */
  primaryBrowserKey?: BrowserKey;
  /** Injectable OS platform override (tests). */
  platform?: NodeJS.Platform;
  /** Injectable environment override (tests). */
  env?: NodeJS.ProcessEnv;
  /** Injectable OS-level window raise helper (tests). */
  raiseWindowOs?: (opts: OsRaiseOptions) => Promise<OsRaiseResult>;
  getGnomeHelperVersionOs?: (opts: { platform?: NodeJS.Platform; env?: NodeJS.ProcessEnv }) => Promise<number>;
  /** Injectable owned-browser PID state store (tests). */
  ownedBrowsers?: OwnedBrowserStore;
  /** Injectable companion-owned PID termination helper (tests). */
  terminateOwnedProcess?: typeof terminateVerifiedOwnedProcess;
  /** Injectable OS keep-behind / bottom-stacking helper (tests). */
  keep_windows_behind_os?: (
    pid: number | undefined,
    ms: number,
    opts?: { platform?: NodeJS.Platform; env?: NodeJS.ProcessEnv; exec?: ExecFileFn },
  ) => Promise<boolean>;
  /** Injectable OS window stack depth helper (tests). */
  set_window_stack_os?: (opts: OsStackOptions) => Promise<OsStackResult>;
}

// US keyboard layout: the character each digit or punctuation key types while Shift is held.
const SHIFT_ONLY_MASK = 8;
const shifted_us: Record<string, string> = {
  "1": "!", "2": "@", "3": "#", "4": "$", "5": "%", "6": "^", "7": "&", "8": "*", "9": "(", "0": ")",
  "`": "~", "-": "_", "=": "+", "[": "{", "]": "}", "\\": "|", ";": ":", "'": "\"", ",": "<", ".": ">", "/": "?",
};

// Character a single-character key types while only Shift is held: letters become uppercase,
// digits and punctuation become their shifted US symbol, and any other character is typed as given.
function shifted_char(key: string): string {
  if (/^[a-z]$/i.test(key)) return key.toUpperCase();
  return shifted_us[key] ?? key;
}

const VALID_MODIFIER_BITS: Record<string, number> = {
  alt: 1,
  control: 2,
  ctrl: 2,
  meta: 4,
  cmd: 4,
  command: 4,
  shift: 8,
};

const SPECIAL_KEYS: Record<string, { code: string; vk: number; text?: string }> = {
  Enter: { code: "Enter", vk: 13, text: "\r" },
  Tab: { code: "Tab", vk: 9 },
  Escape: { code: "Escape", vk: 27 },
  Backspace: { code: "Backspace", vk: 8 },
  Delete: { code: "Delete", vk: 46 },
  Insert: { code: "Insert", vk: 45 },
  Space: { code: "Space", vk: 32, text: " " },
  ArrowUp: { code: "ArrowUp", vk: 38 },
  ArrowDown: { code: "ArrowDown", vk: 40 },
  ArrowLeft: { code: "ArrowLeft", vk: 37 },
  ArrowRight: { code: "ArrowRight", vk: 39 },
  Home: { code: "Home", vk: 36 },
  End: { code: "End", vk: 35 },
  PageUp: { code: "PageUp", vk: 33 },
  PageDown: { code: "PageDown", vk: 34 },
  F1: { code: "F1", vk: 112 },
  F2: { code: "F2", vk: 113 },
  F3: { code: "F3", vk: 114 },
  F4: { code: "F4", vk: 115 },
  F5: { code: "F5", vk: 116 },
  F6: { code: "F6", vk: 117 },
  F7: { code: "F7", vk: 118 },
  F8: { code: "F8", vk: 119 },
  F9: { code: "F9", vk: 120 },
  F10: { code: "F10", vk: 121 },
  F11: { code: "F11", vk: 122 },
  F12: { code: "F12", vk: 123 },
};

const SPECIAL_KEYS_BY_LOWER: Record<string, string> = Object.fromEntries(
  Object.keys(SPECIAL_KEYS).map((k) => [k.toLowerCase(), k]),
);
SPECIAL_KEYS_BY_LOWER.esc = "Escape";

export interface ParsedPressKey {
  key: string;
  code?: string;
  vk: number;
  mod_mask: number;
  modifiers: string[];
  text?: string;
}

function modifier_names_from_mask(mask: number): string[] {
  const out: string[] = [];
  if (mask & 1) out.push("Alt");
  if (mask & 2) out.push("Control");
  if (mask & 4) out.push("Meta");
  if (mask & 8) out.push("Shift");
  return out;
}

/**
 * AG-INC-026 (0.5.0): Parse and strictly validate press_key inputs.
 * Supports combined forms ("Shift+k", "Ctrl+A", "Control+Shift+Z", "Alt+F4", "Ctrl++"),
 * literal "+", F1-F12, standard named keys, and single printable characters.
 * Rejects unknown key names and unknown modifiers with a clear error.
 */
export function parse_press_key(raw_key: string, explicit_modifiers: string[] = []): ParsedPressKey {
  if (typeof raw_key !== "string" || raw_key.length === 0) {
    throw new Error("press_key requires a non-empty key name.");
  }

  let base_part: string;
  let combo_mods: string[] = [];
  if (raw_key === "+") {
    base_part = "+";
  } else if (raw_key.includes("+")) {
    if (raw_key.endsWith("++")) {
      const prefix = raw_key.slice(0, -2);
      combo_mods = prefix.split("+");
      base_part = "+";
    } else {
      const parts = raw_key.split("+");
      combo_mods = parts.slice(0, -1);
      base_part = parts[parts.length - 1];
    }
    if (!base_part || combo_mods.some((m) => !m.trim())) {
      throw new Error(
        `Invalid key combination "${raw_key}". Use modifier combos like "Shift+k", "Ctrl+A", "Alt+F4", or "+" for a literal plus.`,
      );
    }
  } else {
    base_part = raw_key;
  }

  let mod_mask = 0;
  for (const mod of [...combo_mods, ...explicit_modifiers]) {
    const norm = String(mod).trim().toLowerCase();
    const bit = VALID_MODIFIER_BITS[norm];
    if (!bit) {
      throw new Error(
        `Unknown modifier "${mod}". Accepted modifiers: Alt, Control (Ctrl), Meta (Cmd, Command), Shift.`,
      );
    }
    mod_mask |= bit;
  }

  const canonical = SPECIAL_KEYS_BY_LOWER[base_part.toLowerCase()];
  if (canonical) {
    const spec = SPECIAL_KEYS[canonical];
    return {
      key: canonical === "Space" ? " " : canonical,
      code: spec.code,
      vk: spec.vk,
      mod_mask,
      modifiers: modifier_names_from_mask(mod_mask),
      ...(spec.text ? { text: spec.text } : {}),
    };
  }

  const chars = [...base_part];
  if (chars.length === 1) {
    const ch = chars[0];
    const cp = ch.codePointAt(0) ?? 0;
    if (cp < 0x20 || cp === 0x7f) {
      throw new Error(`Control character key "${raw_key}" is not supported; use a named key such as Enter, Tab, Escape, or Backspace.`);
    }
    // When Ctrl/Alt/Meta is held without Shift (e.g. "Ctrl+A"), normalize uppercase ASCII letter to lowercase
    // so shortcuts match consistently across Chromium CDP and Firefox BiDi.
    const key = /^[A-Z]$/.test(ch) && mod_mask !== 0 && (mod_mask & SHIFT_ONLY_MASK) === 0 ? ch.toLowerCase() : ch;
    const vk = ch.toUpperCase().charCodeAt(0);
    const text = mod_mask === 0 ? ch : mod_mask === SHIFT_ONLY_MASK ? shifted_char(ch) : undefined;
    const code = /^[a-z]$/i.test(ch) ? `Key${ch.toUpperCase()}` : /^[0-9]$/.test(ch) ? `Digit${ch}` : undefined;
    return { key, code, vk, mod_mask, modifiers: modifier_names_from_mask(mod_mask), ...(text ? { text } : {}) };
  }

  throw new Error(
    `Unknown key "${raw_key}". Accepted keys: single printable characters, named keys (Enter, Tab, Escape, Backspace, Delete, Insert, Space, ArrowUp, ArrowDown, ArrowLeft, ArrowRight, Home, End, PageUp, PageDown, F1-F12), or modifier combos such as "Shift+k", "Ctrl+A", "Alt+F4".`,
  );
}

interface label_document_binding {
  documents: Set<number>;
  unknown: boolean;
  navigation: number;
}

/** High-level operations exposed as MCP tools. Every tab operation enforces ownership and privacy stand-off. */
export class Companion {
  readonly browser: BrowserManager;
  readonly companion_id: string;
  readonly ownership: OwnershipStore;
  readonly ownedBrowsers: OwnedBrowserStore;
  readonly user_browser_session: UserBrowserSessionManager;
  private readonly user_session_ipc: NativeIpcClient;
  private readonly custom_owned_browsers: boolean;
  private readonly terminateOwnedProcessFn: typeof terminateVerifiedOwnedProcess;
  private readonly detectBrowsersFn: () => InstalledBrowserInfo[];
  private readonly createSecondaryManagerFn?: (key: BrowserKey, binPath: string, profileDir: string) => BrowserManager;
  private readonly platform: NodeJS.Platform;
  private readonly env: NodeJS.ProcessEnv;
  private readonly raiseWindowOsFn: (opts: OsRaiseOptions) => Promise<OsRaiseResult>;
  private readonly get_gnome_helper_version_fn: (opts: { platform?: NodeJS.Platform; env?: NodeJS.ProcessEnv }) => Promise<number>;
  private readonly keep_windows_behind_os_fn: (
    pid: number | undefined,
    ms: number,
    opts?: { platform?: NodeJS.Platform; env?: NodeJS.ProcessEnv; exec?: ExecFileFn },
  ) => Promise<boolean>;
  private readonly set_window_stack_os_fn: (opts: OsStackOptions) => Promise<OsStackResult>;
  private primaryKeyCache?: BrowserKey;
  private secondaryManagers = new Map<BrowserKey, BrowserManager>();
  private launchingBrowsers = new Map<BrowserKey, Promise<{ manager: BrowserManager; handle: BrowserHandle; browserKey: BrowserKey }>>();
  private sessions = new Map<string, string>();
  private sessionToTarget = new Map<string, string>();
  private extWorkerSessions = new Map<BrowserKey, { targetId: string; sessionId: string }>();
  private workingTabs = new Set<string>();
  private privacyLocks = new Map<string, PrivacyState>();
  private network_mocks = new NetworkMockRegistry();
  private nav_privacy_pending = new Map<string, { url?: string; started_at: number }>();
  /** Top-level navigations in flight, until their load has been reconciled. */
  private top_nav_loading = new Set<string>();
  /** Child frames whose document has started but whose load has not yet been reconciled. tab -> frame -> url. */
  private unchecked_frames = new Map<string, Map<string, string>>();
  /** Last known child-frame document URLs (URL metadata only). tab -> frame -> url. */
  private child_frame_urls = new Map<string, Map<string, string>>();
  private script_recordings = new Map<string, ActiveScriptRecording>();
  private script_suppress_depth = new Map<string, number>();
  private privacyCheckedUrl = new Map<string, string>();
  /** AG-INC-048: main-frame navigation generation. A DOM privacy check records the generation it started in. */
  private privacy_doc_seq = new Map<string, number>();
  /** M2: committed top-level cross-document navigation counter. Same-document hash/pushState/replaceState never increments this. */
  private committed_doc_seq = new Map<string, number>();
  private privacy_checked_seq = new Map<string, number>();
  /** AG-INC-048: Chromium browser-side DOM baseline for dialog privacy (CDP DOM domain, never page script). */
  private dom_baseline = new Map<string, { verified: boolean; dirty: boolean; gen: number }>();
  private dom_tracking_sessions = new Set<string>();
  private css_tracking_sessions = new Set<string>();
  /** AG-INC-048: fresh privacy result for the dialog currently open (clean only when verified while it is open). */
  private dialog_fresh = new Map<string, "clean" | "sensitive" | "unverified">();
  /** AG-INC-048: original dialog text, kept so a dialog redacted at capture can be shown once freshly verified clean. */
  private dialog_original = new Map<string, DialogInfo>();
  /** Firefox reports an <object>/<embed> load as a navigation of the top context itself. tab -> embedded URLs in flight. */
  private embedded_top_loads = new Map<string, Set<string>>();
  private hookedClients = new WeakSet<object>();
  /** Per-tab cursor label override set via open_tab agentName (raw value). */
  private tabAgentNames = new Map<string, string>();
  /** Every companion label ever applied to a tab title in this process (so brand changes never stack prefixes). */
  private appliedTitleLabels = new Set<string>();
  /** AG-INC-046: tabs whose current document carries BCM main-world label/indicator injections. */
  private main_world_labelled = new Set<string>();
  /** Number of privacy locks engaged per tab, to detect a lock while a title label is in flight. */
  private title_lock_epochs = new Map<string, number>();
  /** AG-INC-046: tabs on which CDP Runtime.enable is currently active (console capture is lazy). */
  private runtime_console_enabled = new Set<string>();
  /** AG-INC-046: CDP timestamps of console entries already stored, so replays after Runtime re-enable never duplicate. */
  private console_seen_stamps = new Map<string, Set<string>>();
  /**
   * AG-CR-191: epoch ms through which console entries on a tab may have been emitted while a private
   * field was showing. Lazy Chromium Runtime.enable replays earlier console messages after an
   * intervening privacy probe has already consumed the sticky seen flag, so replayed entries at or
   * before this time are dropped even when the later probe reports seen=false.
   */
  private private_until_ms = new Map<string, number>();
  /** AG-CR-191 delta #2: per-session random slot/brand for the main-world privacy watcher (never Symbol.for). */
  private readonly privacy_watch_slot = "bcm_" + crypto.randomBytes(16).toString("hex");
  private readonly privacy_watch_brand = "bcm_" + crypto.randomBytes(16).toString("hex");
  /** AG-CR-191 delta #3: per-session read token for probe(); closed over by the watcher, never stored on window. */
  private readonly privacy_watch_read_token = crypto.randomBytes(16).toString("hex");
  /** Top-level targets whose current document has already installed the main-world watcher. */
  private privacy_watch_installed = new Set<string>();
  /** Browser handles that already have the document-start privacy watcher preload. */
  private privacy_preload_handles = new WeakSet<object>();
  private privacy_preload_sessions = new Set<string>();
  /** Emission timestamps for pending console entries (not returned to callers). */
  private log_emitted_at_ms = new WeakMap<object, number>();
  /** AG-CR-119: optional validated local PNG icon for the configured in-house agent (monogram otherwise). */
  private readonly agent_icon_override: agent_icon_override;

  constructor(readonly config: CompanionConfig, opts: CompanionOptions = {}) {
    this.agent_icon_override = load_agent_icon_override(config.agent_icon, config.agent_icon_sha256);
    if (this.agent_icon_override.state === "rejected") {
      process.stderr.write("browser-companion-mcp: --agent-icon ignored, using the monogram: " + this.agent_icon_override.reason + "\n");
    }
    this.browser = opts.primaryManager ?? new BrowserManager(config);
    this.companion_id = this.browser.companionId;
    fs.mkdirSync(this.browser.profileDir, { recursive: true, mode: 0o700 });
    this.ownership = new OwnershipStore(this.browser.profileDir, { companionId: this.companion_id });
    this.geo_grants.on_change = () => this.persist_geo_grants();
    this.load_persisted_geo_grants();
    this.custom_owned_browsers = Boolean(opts.ownedBrowsers);
    this.ownedBrowsers =
      opts.ownedBrowsers ??
      new OwnedBrowserStore(ownedBrowsersStatePath(this.browser.profileDir), { companionId: this.companion_id });
    this.terminateOwnedProcessFn = opts.terminateOwnedProcess ?? terminateVerifiedOwnedProcess;
    this.detectBrowsersFn = opts.detectBrowsers ?? (() => detectInstalledBrowsers(this.config.browserBin));
    this.createSecondaryManagerFn = opts.createSecondaryManager;
    this.primaryKeyCache = opts.primaryBrowserKey;
    this.platform = opts.platform ?? process.platform;
    this.env = opts.env ?? process.env;
    // AG-CR-140: create the default upload directory at companion startup when --upload-dir is unset.
    if (this.config.upload_dir_is_default || (!this.config.upload_dir && !(this.env.BCM_UPLOAD_DIR && this.env.BCM_UPLOAD_DIR !== ""))) {
      validate_upload_dir_config(undefined, { env: this.env, platform: this.platform, create_default: true });
    }
    this.raiseWindowOsFn = opts.raiseWindowOs ?? raiseBrowserWindowOs;
    this.get_gnome_helper_version_fn = opts.getGnomeHelperVersionOs ?? get_gnome_helper_version_os;
    this.keep_windows_behind_os_fn = opts.keep_windows_behind_os ?? keepNewWindowsBehindOs;
    this.set_window_stack_os_fn = opts.set_window_stack_os ?? set_window_stack_os;
    // H5: pass configured --deny-sites into the MCP-side manager and publish them for --native-host.
    const deny_sites = resolve_configured_deny_sites(process.argv.slice(2), this.env);
    this.user_browser_session = new UserBrowserSessionManager({ deny_sites });
    this.user_session_ipc = new NativeIpcClient({
      runtime_dir: default_user_session_ipc_dir(this.env),
      session_id: user_session_ipc_id(this.env),
    });
    try {
      write_deny_sites_for_native_host(default_user_session_ipc_dir(this.env), user_session_ipc_id(this.env), deny_sites);
    } catch {
      // Publishing deny-sites is best effort; the native host also reads env/argv.
    }
  }

  private tryPrimaryBrowserKey(): BrowserKey | undefined {
    if (this.primaryKeyCache) return this.primaryKeyCache;
    const marker = this.browser.readMarker();
    if (marker?.browserBin) {
      this.primaryKeyCache = browserKeyFromBinary(marker.browserBin);
      return this.primaryKeyCache;
    }
    const resolved = resolvePrimaryBrowserKey(this.config.browserBin);
    if (resolved) {
      this.primaryKeyCache = resolved;
      return resolved;
    }
    const firstInstalled = this.detectBrowsersFn().find((b) => b.installed);
    if (firstInstalled) {
      this.primaryKeyCache = firstInstalled.browser;
      return firstInstalled.browser;
    }
    return undefined;
  }

  private getAllowedBrowsers(): BrowserKey[] {
    const installed = this.detectBrowsersFn();
    const hasCustom = installed.some((b) => b.browser === "custom" && b.installed);
    return resolveAllowedBrowsers(this.config.allowedBrowsers, this.tryPrimaryBrowserKey(), hasCustom);
  }

  /** Re-discover any secondary companion browser instances already running under <profileDir>/browsers/*. */
  private discoverExistingSecondaryManagers(): void {
    const browsersRoot = path.join(this.browser.profileDir, "browsers");
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(browsersRoot, { withFileTypes: true });
    } catch {
      return;
    }
    const primaryKey = this.tryPrimaryBrowserKey();
    for (const ent of entries) {
      if (!ent.isDirectory()) continue;
      let key: BrowserKey;
      try {
        key = normalizeBrowserKey(ent.name);
      } catch {
        continue;
      }
      if (key === primaryKey || this.secondaryManagers.has(key)) continue;
      let dir = secondaryProfileDir(this.browser.profileDir, key);
      let binPath: string | undefined;
      const readBin = (d: string): string | undefined => {
        try {
          const m = JSON.parse(fs.readFileSync(path.join(d, MARKER_FILE), "utf8")) as { browserBin?: string };
          return m.browserBin;
        } catch {
          return undefined;
        }
      };
      if (fs.existsSync(path.join(dir, MARKER_FILE))) {
        binPath = readBin(dir);
      } else if (key === "firefox") {
        const snapDir = path.join(os.homedir(), "browser-companion-mcp", "firefox-profile");
        if (!fs.existsSync(path.join(snapDir, MARKER_FILE))) continue;
        dir = snapDir;
        binPath = readBin(snapDir);
      } else {
        continue;
      }
      const mgr = this.createSecondaryManagerFn
        ? this.createSecondaryManagerFn(key, binPath ?? "", dir)
        : new BrowserManager({ ...this.config, browserBin: binPath, profileDir: dir, port: 0, companionId: this.companion_id });
      this.secondaryManagers.set(key, mgr);
    }
  }

  private getOrCreateSecondaryManager(key: BrowserKey, binPath: string): BrowserManager {
    const existing = this.secondaryManagers.get(key);
    if (existing) return existing;
    const dir = secondaryProfileDir(this.browser.profileDir, key);
    const mgr = this.createSecondaryManagerFn
      ? this.createSecondaryManagerFn(key, binPath, dir)
      : new BrowserManager({ ...this.config, browserBin: binPath, profileDir: dir, port: 0, companionId: this.companion_id });
    this.secondaryManagers.set(key, mgr);
    return mgr;
  }

  private getManagerForKey(key: BrowserKey | undefined): BrowserManager | undefined {
    const primaryKey = this.tryPrimaryBrowserKey();
    if (!key || key === primaryKey) return this.browser;
    this.discoverExistingSecondaryManagers();
    return this.secondaryManagers.get(key);
  }

  private async getRunningInstances(): Promise<Array<{ browserKey: BrowserKey; manager: BrowserManager; handle: BrowserHandle }>> {
    this.discoverExistingSecondaryManagers();
    const out: Array<{ browserKey: BrowserKey; manager: BrowserManager; handle: BrowserHandle }> = [];
    const primaryKey = this.tryPrimaryBrowserKey() ?? "custom";
    try {
      const h = await this.browser.connect();
      this.ensureClientEventHooks(h, primaryKey);
      out.push({ browserKey: primaryKey, manager: this.browser, handle: h });
    } catch { /* primary not running */ }
    for (const [key, mgr] of this.secondaryManagers.entries()) {
      if (key === primaryKey) continue;
      try {
        const h = await mgr.connect();
        this.ensureClientEventHooks(h, key);
        out.push({ browserKey: key, manager: mgr, handle: h });
      } catch { /* secondary not running */ }
    }
    return out;
  }

  /** Disconnect CDP sockets for primary and all secondary browser instances without killing detached browsers. */
  /** AG-CR-021/027: remove handover banners and recording indicators, stop recordings and timers. */
  private async clearAllSignals(): Promise<void> {
    // Restore geolocation permissions granted by set_emulation before the browsers go away,
    // because Chromium persists granted permissions in the profile.
    await this.stale_geo_reconcile.catch(() => undefined);
    for (const scope of this.geo_grants.scopes()) {
      const mgr = this.getManagerForKey(scope as BrowserKey);
      if (!mgr) continue;
      const h = await mgr.connect().catch(() => undefined);
      if (!h) continue;
      for (const tid of this.geo_grants.tabs_in_scope(scope)) {
        await this.release_geo_grants_for_tab(h, scope, tid);
      }
    }
    for (const [tid, o] of this.observations) {
      if (o.recording?.timer) clearInterval(o.recording.timer);
      o.recording = undefined;
      const sid = this.sessions.get(tid);
      if (sid && !this.privacyLocks.get(tid)?.locked) {
        const key = this.ownership.get(tid)?.browser ?? this.tryPrimaryBrowserKey() ?? "custom";
        const mgr = this.getManagerForKey(key);
        if (mgr) await mgr.connect().then((h) => h.client.send("Runtime.evaluate", { expression: REC_CLEAR_JS, returnByValue: true }, sid, 2000)).catch(() => undefined);
      }
    }
    for (const id of Array.from(this.handoverTabs)) {
      const sid = this.sessions.get(id);
      const key = this.ownership.get(id)?.browser ?? this.tryPrimaryBrowserKey() ?? "custom";
      const mgr = this.getManagerForKey(key);
      if (sid && mgr) await mgr.connect().then((h) => h.client.send("Runtime.evaluate", { expression: HANDOVER_CLEAR_JS, returnByValue: true }, sid, 2000)).catch(() => undefined);
    }
    this.handoverTabs.clear();
    if (this.handoverTimer) { clearInterval(this.handoverTimer); this.handoverTimer = undefined; }
  }

  async disconnectAll(): Promise<void> {
    for (const tid of Array.from(this.background_privacy.keys())) this.clear_background_privacy(tid);
    // AG-CR-115: the browser keeps running for reconnect, so restore geolocation grants made by
    // set_emulation before detaching; otherwise the restarted server has an empty tracker and
    // can never revoke them. Best-effort and bounded so one broken session cannot block detach.
    await this.revoke_tracked_geo_grants_before_detach();
    for (const o of this.observations.values()) if (o.recording?.timer) clearInterval(o.recording.timer);
    if (this.handoverTimer) { clearInterval(this.handoverTimer); this.handoverTimer = undefined; }
    void this.user_browser_session.end_user_browser_session().catch(() => {});
    this.browser.disconnect();
    for (const mgr of this.secondaryManagers.values()) {
      mgr.disconnect();
    }
  }

  // ---------- lifecycle ----------

  async status(): Promise<Record<string, unknown>> {
    const s = await this.browser.status();
    const instances = await this.getRunningInstances();
    const live = new Set<string>();
    for (const inst of instances) {
      try {
        for (const t of await this.liveTargets(inst.handle)) {
          if (t.type === "page") live.add(t.targetId);
        }
      } catch { /* ignore */ }
    }
    const owned = this.ownership.list();
    const lockedCount = [...this.privacyLocks.entries()].filter(([id, st]) => st.locked && live.has(id)).length;
    const anyRunning = Boolean(s.running) || instances.length > 0;
    const [ubs_status, gnome_helper] = await Promise.all([
      this.get_user_browser_session_status(),
      this.get_gnome_helper_status(),
    ]);
    return {
      ...s,
      primaryBrowser: this.tryPrimaryBrowserKey() ?? null,
      allowedBrowsers: this.getAllowedBrowsers(),
      runningBrowsers: instances.map((i) => i.browserKey),
      ownedTabs: owned.filter((t) => live.has(t.targetId)).length,
      staleOwnedTabs: anyRunning ? owned.filter((t) => !live.has(t.targetId)).length : 0,
      privacyLockedTabs: lockedCount,
      agent_icon: agent_icon_status(this.agent_icon_override),
      totalPageTabs: live.size,
      ownershipStateFile: this.ownership.file,
      browsersRunningWithNoTabs: await this.browsersRunningWithNoTabs(),
      user_browser_session: ubs_status,
      gnome_helper,
      extensions: {
        user_session_bridge: {
          connected: Boolean(ubs_status.native_host_connected),
          host_version: ubs_status.host_version ?? null,
          extension_version: ubs_status.extension_version ?? null,
          version_match: ubs_status.version_match ?? null,
          ...(ubs_status.version_warning ? { warning: ubs_status.version_warning } : {}),
        },
        tab_groups: await this.get_tab_groups_extension_status(instances),
        gnome_focus_helper: gnome_helper,
      },
    };
  }

  /** AG-CR-201: Check running GNOME Focus Helper version via Ping() vs bundled metadata.json. */
  async get_gnome_helper_status(): Promise<GnomeHelperVersionStatus> {
    return check_gnome_helper_status({
      platform: this.platform,
      env: this.env,
      get_version: this.get_gnome_helper_version_fn,
    });
  }

  /** AG-CR-204: Report bundled vs runtime loaded Tab Groups MV3 helper version. */
  private async get_tab_groups_extension_status(
    instances: Array<{ browserKey: BrowserKey; handle: BrowserHandle }>,
  ): Promise<Record<string, unknown>> {
    let bundled_version = "0.6.0-beta.1";
    try {
      const dir = bundledExtensionDir();
      if (dir) {
        const raw = fs.readFileSync(path.join(dir, "manifest.json"), "utf8");
        const parsed = JSON.parse(raw) as { version?: unknown };
        if (typeof parsed.version === "string" && parsed.version.trim()) {
          bundled_version = parsed.version.trim();
        }
      }
    } catch { /* fallback */ }

    let loaded_version: string | null = null;
    for (const inst of instances) {
      if (this.isBidi(inst.handle)) continue;
      try {
        const sw = await this.extensionWorkerSession(inst.handle, inst.browserKey);
        if (!sw) continue;
        const ver = await this.evaluate<string>(inst.handle, sw, "globalThis.__browserCompanion?.version ?? ''");
        if (typeof ver === "string" && ver.trim()) {
          loaded_version = ver.trim();
          break;
        }
      } catch { /* best-effort */ }
    }
    const version_match = loaded_version === null ? null : loaded_version === bundled_version;
    return {
      bundled_version,
      loaded_version,
      loaded: loaded_version !== null,
      version_match,
      ...(version_match === false
        ? { warning: `Tab Groups helper v${loaded_version} does not match bundled v${bundled_version}. Restart the companion browser to load the updated extension.` }
        : {}),
    };
  }

  /** BCM-UBS-2 + AG-INC-049: Query live user-browser session status from the native host (scoped to this companion). */
  async get_user_browser_session_status(): Promise<UserBrowserSessionStatus> {
    try {
      const reply = await this.user_session_ipc.request({ op: "get_status" }, 2_000);
      if (reply.ok === true && reply.result && typeof reply.result === "object") {
        return {
          ...(reply.result as UserBrowserSessionStatus),
          native_host_connected: true,
        };
      }
    } catch {
      // Fall through to local status with native_host_connected: false on IPC errors/unavailability.
    }
    return {
      ...this.user_browser_session.get_status({ companion_id: this.user_session_ipc.companion_id }, { include_raw_tab_ids: false }),
      native_host_connected: false,
    };
  }

  /** BCM-UBS-2: Wait for the user to approve or deny a pending user-browser session request. */
  async wait_for_user_browser_session(request_id: string, timeout_ms = 90_000): Promise<WaitForApprovalResult> {
    const call_ctx = agentCallStore.getStore();
    const active_agent = pickAgentLabel({
      paramName: call_ctx?.paramName ?? call_ctx?.sessionParamName,
      headerName: call_ctx?.headerName,
      clientInfoName: call_ctx?.clientInfoName,
      configName: this.config.agentName,
      fallback: DEFAULT_AGENT_LABEL,
    });
    const clamped = Math.min(Math.max(Math.floor(timeout_ms), 50), 95_000);
    try {
      const reply = await this.user_session_ipc.request(
        { op: "wait_for_approval", request_id, agent_id: active_agent, timeout_ms: clamped },
        clamped + 5_000,
      );
      if (reply.ok === true && reply.result) return reply.result as WaitForApprovalResult;
      throw new UserBrowserSessionError(
        String(reply.error ?? "wait_for_approval_failed"),
        String(reply.message ?? reply.error ?? "wait_for_approval_failed"),
      );
    } catch (err) {
      if ((err as Error).message !== "native_host_unavailable") throw err;
    }
    return this.user_browser_session.wait_for_approval(
      request_id,
      { companion_id: this.user_session_ipc.companion_id, agent_id: active_agent },
      clamped,
    );
  }

  /** AG-CR-131: Request explicit user approval to join selected tab(s) in the user's running browser. */
  async request_user_browser_session(
    input: RequestUserBrowserSessionInput = {},
  ): Promise<RequestUserBrowserSessionResult> {
    const call_ctx = agentCallStore.getStore();
    const active_agent =
      input.agent_id ??
      pickAgentLabel({
        paramName: call_ctx?.paramName ?? call_ctx?.sessionParamName,
        headerName: call_ctx?.headerName,
        clientInfoName: call_ctx?.clientInfoName,
        configName: this.config.agentName,
        fallback: DEFAULT_AGENT_LABEL,
      });
    if ((input.browser ?? "chromium") === "firefox") {
      return this.user_browser_session.request_user_browser_session({ ...input, agent_id: active_agent });
    }
    // H5: forward to the --native-host process over the authenticated local IPC so the request reaches the extension.
    try {
      const reply = await this.user_session_ipc.request({
        op: "request_user_browser_session",
        ...input,
        agent_id: active_agent,
      });
      if (reply.ok === true && reply.result) {
        const req_result = reply.result as RequestUserBrowserSessionResult;
        if (input.wait_for_approval && req_result.status === "pending_user_approval" && req_result.request_id) {
          const wait_ms = (input.wait_timeout_seconds ?? 90) * 1000;
          const waited = await this.wait_for_user_browser_session(req_result.request_id, wait_ms);
          if (waited.status === "approved") {
            return {
              ...req_result,
              ok: true,
              status: "approved",
              grant_id: waited.grant_id,
              expires_at: waited.expires_at,
              granted_tab_handles: waited.granted_tab_handles,
              granted_tabs: waited.granted_tabs,
              message: "User approved the browser session. Use the returned opaque tab_handle values with user_browser_tab_action.",
            };
          }
          if (waited.status === "denied" || waited.status === "expired") {
            return {
              ...req_result,
              ok: false,
              status: waited.status,
              message: waited.status === "denied" ? "User denied the browser session request." : "Browser session approval request expired.",
            };
          }
        }
        return req_result;
      }
      throw new Error(String(reply.error ?? "native_host_request_failed"));
    } catch (err) {
      if ((err as Error).message !== "native_host_unavailable") throw err;
    }
    // H5: fail closed — without the native host the request can never reach the extension.
    return {
      ok: false,
      supported: true,
      browser: "chromium",
      status: "unsupported",
      message:
        "User Session Bridge native host is not running. Install it with `browser-companion-mcp install-native-host --extension-id <id>` and enable the User Session Bridge extension.",
    };
  }

  /**
   * AG-CR-131: Run a user-tab action (named read operation or allowlisted CDP method) on a granted tab.
   * Always routed through the native host's execute_on_granted_tab / run_named_read_on_granted_tab gate.
   */
  async user_browser_tab_action(input: {
    tab_handle?: string;
    tab_id?: number;
    operation?: string;
    method?: string;
    params?: Record<string, unknown>;
    extra_args?: Record<string, unknown>;
    grant_id?: string;
    agent_id?: string;
  }): Promise<unknown> {
    if (!is_opaque_tab_handle(input.tab_handle)) {
      throw new UserBrowserSessionError(
        "opaque_tab_handle_required",
        "Refusing user_browser_tab_action: an opaque tab_handle (utab_...) from browser_status or approval is required; raw numeric tab_id is not accepted.",
      );
    }
    const call_ctx = agentCallStore.getStore();
    const active_agent =
      input.agent_id ??
      pickAgentLabel({
        paramName: call_ctx?.paramName ?? call_ctx?.sessionParamName,
        headerName: call_ctx?.headerName,
        clientInfoName: call_ctx?.clientInfoName,
        configName: this.config.agentName,
        fallback: DEFAULT_AGENT_LABEL,
      });
    try {
      const reply = await this.user_session_ipc.request({
        op: "user_tab_action",
        tab_handle: input.tab_handle,
        operation: input.operation,
        method: input.method,
        params: input.params,
        extra_args: input.extra_args,
        grant_id: input.grant_id,
        agent_id: active_agent,
      });
      if (reply.ok === true) return reply.result;
      throw new UserBrowserSessionError(
        String(reply.error ?? "user_tab_action_failed"),
        String(reply.message ?? reply.error ?? "user_tab_action_failed"),
      );
    } catch (err) {
      if ((err as Error).message !== "native_host_unavailable") throw err;
    }
    const caller = { companion_id: this.user_session_ipc.companion_id, agent_id: active_agent, grant_id: input.grant_id };
    if (input.operation !== undefined) {
      return this.user_browser_session.run_named_read_on_granted_handle(input.tab_handle, input.operation, input.extra_args, caller);
    }
    return this.user_browser_session.execute_on_granted_handle(
      input.tab_handle,
      `mcp:${input.method ?? ""}`,
      input.method ?? "",
      input.params,
      caller,
    );
  }

  /** AG-CR-131 + AG-INC-049: Immediately revoke this companion's active user-browser session grant (or all of its own grants). */
  async end_user_browser_session(grant_id?: string): Promise<EndUserBrowserSessionResult> {
    const call_ctx = agentCallStore.getStore();
    const active_agent = pickAgentLabel({
      paramName: call_ctx?.paramName ?? call_ctx?.sessionParamName,
      headerName: call_ctx?.headerName,
      clientInfoName: call_ctx?.clientInfoName,
      configName: this.config.agentName,
      fallback: DEFAULT_AGENT_LABEL,
    });
    try {
      const reply = await this.user_session_ipc.request({ op: "end_user_browser_session", grant_id, agent_id: active_agent });
      if (reply.ok === true && reply.result) return reply.result as EndUserBrowserSessionResult;
      // Low: a running native host that replied ok:false (or an unusable reply) is a failure, not a fallback.
      return {
        ok: false,
        error: typeof reply.error === "string" ? reply.error : "end_user_browser_session_failed",
        revoked_grant_ids: [],
        detached_tab_handles: [],
        detached_tab_count: 0,
        cleared_pending_requests: 0,
      };
    } catch (err) {
      // Low: fall back to the local manager only when the native host is actually unavailable.
      if ((err as Error).message !== "native_host_unavailable") {
        return {
          ok: false,
          error: (err as Error).message,
          revoked_grant_ids: [],
          detached_tab_handles: [],
          detached_tab_count: 0,
          cleared_pending_requests: 0,
        };
      }
    }
    return this.user_browser_session.end_user_browser_session(grant_id, {
      companion_id: this.user_session_ipc.companion_id,
      agent_id: active_agent,
    });
  }

  async listBrowsers(): Promise<Record<string, unknown>> {
    this.discoverExistingSecondaryManagers();
    const installed = this.detectBrowsersFn();
    const primaryKey = this.tryPrimaryBrowserKey() ?? null;
    const allowedBrowsers = this.getAllowedBrowsers();
    const allowedSet = new Set<BrowserKey>(allowedBrowsers);
    const owned = this.ownership.list();

    const browsers: Array<{
      browser: BrowserKey;
      protocol: "cdp" | "bidi";
      installed: boolean;
      executablePath: string | null;
      allowed: boolean;
      primary: boolean;
      running: boolean;
      cdpPort: number | null;
      tabCount: number;
    }> = [];

    for (const entry of installed) {
      const isPrimary = entry.browser === primaryKey;
      const mgr = isPrimary ? this.browser : this.secondaryManagers.get(entry.browser);
      const marker = mgr ? await mgr.findRunning() : undefined;
      const running = Boolean(marker);
      let tabCount = 0;
      if (running && mgr) {
        const ownedForBrowser = owned.filter((t) => (t.browser ?? primaryKey) === entry.browser);
        try {
          const h = await mgr.connect();
          const liveIds = new Set((await this.liveTargets(h)).filter((t) => t.type === "page").map((t) => t.targetId));
          tabCount = ownedForBrowser.filter((t) => liveIds.has(t.targetId)).length;
        } catch {
          tabCount = ownedForBrowser.length;
        }
      }
      browsers.push({
        browser: entry.browser,
        protocol: entry.browser === "firefox" ? "bidi" : "cdp",
        installed: entry.installed,
        executablePath: entry.executablePath,
        allowed: allowedSet.has(entry.browser),
        primary: isPrimary,
        running,
        cdpPort: marker?.port ?? null,
        tabCount,
      });
    }

    return {
      primaryBrowser: primaryKey,
      allowedBrowsers,
      browsers,
    };
  }

  /**
   * AG-INC-032: single function that starts the primary browser and moves/syncs state stores
   * (ownership + owned-browsers), used by EVERY path that launches the primary browser.
   */
  private async launchPrimaryBrowser(
    opts: browser_launch_options = {},
  ): Promise<{ handle: BrowserHandle & { reused: boolean }; browserKey: BrowserKey }> {
    const h = await this.browser.launch(opts);
    // AG-INC-022 + AG-INC-032: keep tab-ownership and owned-browsers state inside the chosen profile slot,
    // carrying any live entries (including secondary-browser tabs) into the new slot's store.
    this.syncStateStoresToProfileDir(this.browser.profileDir);
    const marker = this.browser.readMarker();
    if (marker?.browserBin) {
      this.primaryKeyCache = browserKeyFromBinary(marker.browserBin);
    }
    const primaryKey = this.tryPrimaryBrowserKey() ?? "custom";
    this.ensureClientEventHooks(h, primaryKey);
    const primaryPid = h.pid ?? marker?.pid;
    if (typeof primaryPid === "number" && primaryPid > 0) {
      this.ownedBrowsers.record({
        browser: primaryKey,
        pid: primaryPid,
        profileDir: this.browser.profileDir,
        port: h.port,
        protocol: h.protocol ?? h.client.protocol ?? "cdp",
        companionId: this.companion_id,
        processStartTime: marker?.processStartTime ?? get_process_start_time(primaryPid) ?? undefined,
        startedAt: marker?.startedAt ?? new Date().toISOString(),
      });
    }
    return { handle: h, browserKey: primaryKey };
  }

  async launch(opts: { headless?: boolean; browser?: string; restoreSession?: boolean; useNewSlot?: boolean } = {}): Promise<Record<string, unknown>> {
    const requested = opts.browser?.trim().toLowerCase();
    const knownKey = requested && (BROWSER_KEYS as readonly string[]).includes(requested) ? (requested as BrowserKey) : undefined;
    const primaryBefore = this.tryPrimaryBrowserKey();
    if (knownKey && knownKey !== primaryBefore) {
      const { manager, handle } = await this.ensureBrowserForOpenTab(knownKey, { useNewSlot: opts.useNewSlot });
      const marker = manager.readMarker();
      const pid = handle.pid ?? marker?.pid;
      const protocol = handle.protocol ?? marker?.protocol ?? (knownKey === "firefox" ? "bidi" : "cdp");
      const sec_transport = handle.transport ?? handle.client.transport ?? marker?.transport ?? "websocket";
      if (typeof pid === "number" && pid > 0) {
        this.ownedBrowsers.record({
          browser: knownKey,
          pid,
          profileDir: manager.profileDir,
          port: handle.port,
          protocol,
          companionId: this.companion_id,
          processStartTime: marker?.processStartTime ?? get_process_start_time(pid) ?? undefined,
          startedAt: marker?.startedAt ?? new Date().toISOString(),
        });
      }
      return {
        launched: !handle.attached,
        reused: handle.attached,
        companionId: this.companion_id,
        transport: sec_transport,
        port: handle.port,
        pid: handle.pid ?? marker?.pid,
        browser: handle.browser,
        browserKey: knownKey,
        protocol,
        cdpHost: sec_transport === "pipe" ? null : "127.0.0.1",
        profileDir: manager.profileDir,
      };
    }
    let browser_identity: BrowserLaunchIdentity | undefined;
    const authorized_path = !knownKey && opts.browser !== undefined
      ? authorize_browser_path(opts.browser, this.config.browserBin, this.getAllowedBrowsers(), this.detectBrowsersFn(), (identity) => { browser_identity = identity; })
      : undefined;
    const { handle: h, browserKey: primaryKey } = await this.launchPrimaryBrowser({
      headless: opts.headless,
      browserBin: authorized_path,
      ...(browser_identity ? { browser_identity } : {}),
      ...(knownKey ? { browser_key: knownKey } : {}),
      restoreSession: opts.restoreSession,
      useNewSlot: opts.useNewSlot,
    });
    const marker = this.browser.readMarker();
    const primary_transport = h.transport ?? h.client.transport ?? marker?.transport ?? "websocket";
    return {
      launched: !h.reused,
      reused: h.reused,
      companionId: this.companion_id,
      transport: primary_transport,
      port: h.port,
      pid: h.pid,
      browser: h.browser,
      browserKey: primaryKey,
      protocol: h.protocol ?? h.client.protocol ?? "cdp",
      cdpHost: primary_transport === "pipe" ? null : "127.0.0.1",
      profileDir: this.browser.profileDir,
    };
  }

  private syncStateStoresToProfileDir(profileDir: string): void {
    const prev_geo_file = this.geo_grants_file();
    this.ownership.setProfileDir(profileDir);
    const next_geo_file = this.geo_grants_file();
    if (prev_geo_file !== next_geo_file && fs.existsSync(prev_geo_file)) {
      try {
        if (fs.existsSync(next_geo_file)) fs.rmSync(prev_geo_file, { force: true });
        else fs.renameSync(prev_geo_file, next_geo_file);
      } catch { /* keep going; load below is best-effort */ }
    }
    if (this.geo_grants_loaded_path !== next_geo_file) this.load_persisted_geo_grants();
    if (!this.custom_owned_browsers) {
      this.ownedBrowsers.setFilePath(ownedBrowsersStatePath(profileDir));
    }
  }

  private lookupVerifiedOwnedRecord(key: BrowserKey): OwnedBrowserRecord | null {
    const stored = this.ownedBrowsers.getVerified(key);
    if (stored) return stored;
    // AG-INC-019 / AG-PRB-008: only trust a marker that explicitly carries THIS companion's companionId
    // AND passes PID + processStartTime + profileDir verification. Missing or foreign companionId = NOT MINE.
    const mgr = this.getManagerForKey(key);
    const marker = mgr?.readMarker();
    if (
      mgr &&
      marker &&
      marker.companionId === this.companion_id &&
      typeof marker.pid === "number" &&
      marker.pid > 0 &&
      verifyPidMatchesCompanionProfile(marker.pid, mgr.profileDir, {
        expectedStartTime: marker.processStartTime,
      })
    ) {
      return {
        browser: key,
        pid: marker.pid,
        profileDir: mgr.profileDir,
        port: marker.port,
        protocol: marker.protocol ?? (key === "firefox" ? "bidi" : "cdp"),
        companionId: marker.companionId,
        processStartTime: marker.processStartTime,
        startedAt: marker.startedAt,
      };
    }
    // AG-INC-019: shared ~/browser-companion-mcp/firefox-profile fallback is DROPPED.
    // Only inspect this companion's own manager/secondary Firefox profile, requiring our companionId
    // (unless --control-unopened-windows is explicitly enabled AND no foreign companionId marker exists).
    if (key === "firefox") {
      const candidates = [
        ...(mgr ? [mgr.profileDir] : []),
        secondaryProfileDir(this.browser.profileDir, "firefox"),
      ];
      const seen = new Set<string>();
      for (const dir of candidates) {
        const resolved = path.resolve(dir);
        if (seen.has(resolved)) continue;
        seen.add(resolved);
        const lockPid = readFirefoxLockPid(resolved);
        if (!lockPid) continue;
        let dirMarker: { pid?: number; port?: number; companionId?: string; processStartTime?: string; startedAt?: string } | undefined;
        try {
          dirMarker = JSON.parse(fs.readFileSync(path.join(resolved, MARKER_FILE), "utf8"));
        } catch {
          dirMarker = undefined;
        }
        const foreign_marker = Boolean(dirMarker?.companionId && dirMarker.companionId !== this.companion_id);
        if (foreign_marker) continue;
        const launched_by_this_companion = Boolean(
          dirMarker &&
          dirMarker.pid === lockPid &&
          dirMarker.companionId === this.companion_id,
        );
        if (
          (launched_by_this_companion || this.config.control_unopened_windows) &&
          verifyPidMatchesCompanionProfile(lockPid, resolved, {
            expectedStartTime: launched_by_this_companion ? dirMarker?.processStartTime : undefined,
          })
        ) {
          return {
            browser: "firefox",
            pid: lockPid,
            profileDir: resolved,
            port: typeof dirMarker?.port === "number" && dirMarker.port > 0 ? dirMarker.port : (marker?.port ?? 0),
            protocol: "bidi",
            companionId: launched_by_this_companion ? this.companion_id : undefined,
            processStartTime: launched_by_this_companion ? dirMarker?.processStartTime : undefined,
            startedAt: dirMarker?.startedAt ?? marker?.startedAt ?? new Date().toISOString(),
          };
        }
      }
    }
    return null;
  }

  private syncOwnedTargetsToState(key: BrowserKey, primaryKey: BrowserKey): void {
    const existing = this.ownedBrowsers.getRaw(key);
    if (!existing) return;
    const ownedIds = this.ownership
      .list()
      .filter((t) => (t.browser ?? primaryKey) === key)
      .map((t) => t.targetId);
    this.ownedBrowsers.record({ ...existing, ownedTargets: ownedIds });
  }

  /**
   * Check whether a connected browser handle contains any non-companion (personal) tabs.
   * If so, we MUST NEVER terminate the browser process — only close companion-owned tabs!
   */
  private async hasPersonalTabs(h: BrowserHandle): Promise<boolean> {
    try {
      const targets = await this.liveTargets(h);
      return targets.some(
        (t) => t.type === "page" && !this.ownership.isOwned(t.targetId) && !STARTER_URLS.has((t.url ?? "").trim()),
      );
    } catch {
      return false;
    }
  }

  /** Close only companion-owned tabs on an attached browser, leaving personal tabs 100% untouched. */
  private async cleanupAttachedOwnedTabs(
    h: BrowserHandle,
    key: BrowserKey,
    primaryKey: BrowserKey,
  ): Promise<{ browser: BrowserKey; stopped: boolean; closedTabs: number; method: string; message: string }> {
    const ownedForBrowser = this.ownership.list().filter((t) => (t.browser ?? primaryKey) === key);
    let closedTabs = 0;
    for (const tab of ownedForBrowser) {
      try {
        await h.client.send("Target.closeTarget", { targetId: tab.targetId });
        closedTabs += 1;
      } catch {
        // tab may already be closed
      }
      this.ownership.remove([tab.targetId]);
    }
    this.clearTabRuntimeState(key, primaryKey);
    this.syncOwnedTargetsToState(key, primaryKey);
    return {
      browser: key,
      stopped: true,
      closedTabs,
      method: "attached-cleanup",
      message: `Closed ${closedTabs} companion-owned tab(s) in attached ${key}; personal tabs left untouched.`,
    };
  }

  private clearTabRuntimeState(key: BrowserKey, primaryKey: BrowserKey): void {
    for (const t of this.ownership.list()) {
      if ((t.browser ?? primaryKey) !== key) continue;
      this.sessions.delete(t.targetId);
      this.privacyLocks.delete(t.targetId);
      this.privacyCheckedUrl.delete(t.targetId);
      this.clear_nav_privacy_state(t.targetId);
      this.workingTabs.delete(t.targetId);
    }
  }

  private async recoverStaleOwnedBrowser(
    key: BrowserKey,
    force: boolean,
  ): Promise<{ browser: BrowserKey; stopped: boolean; pid?: number; method?: string; processRecoveryEnabled?: boolean; message: string } | null> {
    const rec = this.lookupVerifiedOwnedRecord(key);
    if (!rec) return null;
    if (!this.config.processRecoveryEnabled) {
      return {
        browser: key,
        stopped: false,
        pid: rec.pid,
        processRecoveryEnabled: false,
        message: `Process recovery is disabled (--no-process-recovery / BCM_PROCESS_RECOVERY=0); refusing to terminate stale companion ${key} process (PID ${rec.pid}).`,
      };
    }
    const term = await this.terminateOwnedProcessFn(rec, {
      force,
      onConfirmedDead: () => {
        if (rec.protocol === "bidi") clearStaleFirefoxProfileLock(rec.profileDir);
        try { fs.rmSync(path.join(rec.profileDir, MARKER_FILE), { force: true }); } catch { /* ignore */ }
      },
    });
    if (term.stopped) {
      this.ownedBrowsers.remove(key);
    }
    return {
      browser: key,
      stopped: term.stopped,
      pid: rec.pid,
      method: "owned-state-recovery",
      message: term.message,
    };
  }

  /**
   * Convert any CDP/BiDi connection failure into the structured ConnectionErrorPayload
   * (with verified companion-only ownedPid and 1-retry-then-stand-down recoveryAction).
   * Returns null for non-connection errors so they remain ordinary error strings.
   */
  formatToolError(err: unknown, context?: { browser?: string; targetId?: string }): ConnectionErrorPayload | null {
    if (err instanceof BrowserConnectionError && err.payload) {
      return err.payload;
    }
    const code = classifyConnectionError(err);
    if (!code) return null;

    const rawMessage = err instanceof Error ? err.message : String(err);
    const primaryKey = this.tryPrimaryBrowserKey() ?? "custom";
    let browserKey: BrowserKey = primaryKey;
    const rawBrowser =
      (err instanceof BrowserConnectionError ? err.browser : undefined) ??
      context?.browser ??
      (context?.targetId ? this.ownership.get(context.targetId)?.browser : undefined) ??
      (code === "STALE_BIDI_SESSION" ? "firefox" : undefined);
    if (rawBrowser) {
      try {
        browserKey = normalizeBrowserKey(rawBrowser);
      } catch {
        browserKey = code === "STALE_BIDI_SESSION" ? "firefox" : primaryKey;
      }
    }

    const verified = this.lookupVerifiedOwnedRecord(browserKey);
    const mgr = this.getManagerForKey(browserKey);
    const marker = mgr?.readMarker();
    const portFromMsgMatch = rawMessage.match(/(?:port\s+|127\.0\.0\.1:)(\d{2,5})/i);
    const portFromMsg = portFromMsgMatch ? Number(portFromMsgMatch[1]) : null;
    const port: number | null =
      (err instanceof BrowserConnectionError && err.port !== null ? err.port : null) ??
      (portFromMsg && Number.isInteger(portFromMsg) ? portFromMsg : null) ??
      verified?.port ??
      marker?.port ??
      null;

    return buildConnectionErrorPayload({
      code,
      message: rawMessage,
      browser: browserKey,
      port,
      ownedPid: verified?.pid ?? null,
      processRecoveryEnabled: this.config.processRecoveryEnabled,
    });
  }

  private async stopSingleManager(
    key: BrowserKey,
    mgr: BrowserManager | undefined,
    primaryKey: BrowserKey,
    force: boolean,
  ): Promise<{ browser: BrowserKey; stopped: boolean; pid?: number; closedTabs?: number; method?: string; processRecoveryEnabled?: boolean; message: string }> {
    // Safety first: if connected and the browser has personal/unowned tabs (e.g. attached primary Brave),
    // NEVER terminate the browser process — close only companion-owned tabs!
    if (mgr) {
      try {
        const h = await mgr.connect();
        if (h.attached && (await this.hasPersonalTabs(h))) {
          // "Attached" also covers a companion-launched browser that this server reconnected to (e.g. after
          // an MCP restart). If that browser is verified as companion-owned (its process runs on the
          // dedicated companion profile), stop it even when it holds a tab the companion does not own.
          // A browser the companion did not launch is never terminated here.
          const verifiedOwned = this.lookupVerifiedOwnedRecord(key);
          const samePid = !verifiedOwned || typeof h.pid !== "number" || h.pid === verifiedOwned.pid;
          if (!verifiedOwned || !samePid) return await this.cleanupAttachedOwnedTabs(h, key, primaryKey);
        }
      } catch {
        // not connectable -> proceed to normal stop / stale-PID recovery
      }
    }

    if (force && !this.config.processRecoveryEnabled) {
      const rec = this.lookupVerifiedOwnedRecord(key);
      if (!mgr || rec) {
        return {
          browser: key,
          stopped: false,
          ...(rec ? { pid: rec.pid } : {}),
          processRecoveryEnabled: false,
          message: `Process recovery is disabled (--no-process-recovery / BCM_PROCESS_RECOVERY=0); refusing forced termination for ${key}.`,
        };
      }
    }

    const r = mgr ? await mgr.stop() : { stopped: false, message: "Companion browser is not running." };
    if (r.stopped) {
      // Remove owned tabs & state only when confirmed stopped
      for (const t of this.ownership.list()) {
        if ((t.browser ?? primaryKey) === key) this.ownership.remove([t.targetId]);
      }
      this.ownedBrowsers.remove(key);
      this.clearTabRuntimeState(key, primaryKey);
      return { browser: key, ...r, method: "managed" };
    }

    if (force || this.config.processRecoveryEnabled) {
      const recovered = await this.recoverStaleOwnedBrowser(key, force);
      if (recovered) {
        if (recovered.stopped) {
          for (const t of this.ownership.list()) {
            if ((t.browser ?? primaryKey) === key) this.ownership.remove([t.targetId]);
          }
          this.clearTabRuntimeState(key, primaryKey);
        }
        return recovered;
      }
    }

    this.clearTabRuntimeState(key, primaryKey);
    return { browser: key, ...r };
  }

  async stop(opts: { browser?: string; force?: boolean; legacy?: boolean } = {}): Promise<Record<string, unknown>> {
    const force = Boolean(opts.force);
    // AG-INC-034: one-off verified legacy stop for a 0.4.x browser holding the profile (never attaches).
    if (opts.legacy) {
      this.discoverExistingSecondaryManagers();
      const primaryKey = this.tryPrimaryBrowserKey() ?? "custom";
      if (opts.browser) {
        const key = normalizeBrowserKey(opts.browser);
        const mgr = key === primaryKey ? this.browser : this.secondaryManagers.get(key);
        if (!mgr) {
          return { stopped: false, legacy: true, browser: key, message: `No profile manager found for legacy browser "${key}".` };
        }
        return { browser: key, ...(await mgr.stopLegacyBrowser({ force })) };
      }
      return await this.browser.stopLegacyBrowser({ force });
    }

    await this.clearAllSignals();

    this.discoverExistingSecondaryManagers();
    const primaryKey = this.tryPrimaryBrowserKey() ?? "custom";

    if (opts.browser) {
      const key = normalizeBrowserKey(opts.browser);
      const mgr = key === primaryKey ? this.browser : this.secondaryManagers.get(key);
      return await this.stopSingleManager(key, mgr, primaryKey, force);
    }

    const primaryRes = await this.stopSingleManager(primaryKey, this.browser, primaryKey, force);
    const instances: Array<{ browser: BrowserKey; stopped: boolean; pid?: number; closedTabs?: number; method?: string; message: string }> = [
      primaryRes,
    ];
    for (const [key, mgr] of this.secondaryManagers.entries()) {
      if (key === primaryKey) continue;
      instances.push(await this.stopSingleManager(key, mgr, primaryKey, force));
    }

    // Also recover any remaining verified stale companion browsers from persisted state or Firefox lock symlink
    if (this.config.processRecoveryEnabled) {
      const candidateKeys = new Set<BrowserKey>(this.ownedBrowsers.listVerified().map((r) => r.browser));
      candidateKeys.add("firefox");
      for (const key of candidateKeys) {
        if (instances.some((i) => i.browser === key && i.stopped)) continue;
        const recovered = await this.recoverStaleOwnedBrowser(key, force);
        if (recovered) instances.push(recovered);
      }
    }

    this.sessions.clear();
    this.sessionToTarget.clear();
    this.extWorkerSessions.clear();
    this.workingTabs.clear();
    this.privacyLocks.clear();
    this.script_recordings.clear();
    this.script_suppress_depth.clear();
    this.committed_doc_seq.clear();
    this.snapshot_document_updates.clear();
    this.closed_shadow_lock_cache.clear();
    this.privacyCheckedUrl.clear();
    this.nav_privacy_pending.clear();
    this.top_nav_loading.clear();
    this.unchecked_frames.clear();
    this.child_frame_urls.clear();
    this.network_mocks.clear_all();
    this.launchingBrowsers.clear();

    const stoppedAny = instances.some((i) => i.stopped);
    const failed = instances.filter((i) => !i.stopped && !i.message.includes("not running"));
    if (instances.length === 1) {
      return { ...primaryRes, instances };
    }
    return {
      stopped: failed.length === 0 && stoppedAny,
      pid: primaryRes.pid,
      message:
        failed.length > 0
          ? "Some companion browsers did not exit: " + failed.map((f) => f.browser).join(", ") + "."
          : stoppedAny
            ? "Stopped " + instances.filter((i) => i.stopped).length + " companion browser instance(s)."
            : "Companion browser is not running.",
      instances,
    };
  }
  private async conn(): Promise<BrowserHandle> {
    const h = await this.browser.connect();
    this.ensureClientEventHooks(h, this.tryPrimaryBrowserKey() ?? "custom");
    return h;
  }

  private ensureClientEventHooks(h: BrowserHandle, browserKey: BrowserKey): void {
    if (this.hookedClients.has(h.client)) return;
    this.queue_stale_geo_reconcile(h, browserKey);
    this.hookedClients.add(h.client);
    // Clear any stale cached sessions belonging to an earlier ProtocolClient for this browser.
    const prefix = browserKey + ":";
    for (const [k, tid] of Array.from(this.sessionToTarget.entries())) {
      if (k.startsWith(prefix)) {
        this.sessionToTarget.delete(k);
        this.sessions.delete(tid);
      }
    }
    this.extWorkerSessions.delete(browserKey);
    h.client.onEvent((method, params, sessionId) => {
      if (method === "Fetch.requestPaused") {
        void this.handle_fetch_request_paused(h, browserKey, params, sessionId);
        return;
      }
      if (method.startsWith("DOM.") && sessionId) {
        const dom_tid = this.sessionToTarget.get(browserKey + ":" + sessionId);
        if (dom_tid) this.note_dom_mutation(dom_tid, method, params);
      }
      if (sessionId) this.note_background_privacy_event(h, browserKey, method, params, sessionId);
      if (method === "Target.targetDestroyed" && typeof params?.targetId === "string") {
        this.clear_background_privacy(params.targetId);
      }
      try { this.handleObservationEvent(h, browserKey, method, params, sessionId); } catch { /* observers never break privacy handling */ }
      if (method === "Page.frameNavigated" && !params?.frame?.parentId && sessionId) {
        const navTid = this.sessionToTarget.get(browserKey + ":" + sessionId);
        if (navTid) {
          this.handoverTabs.delete(navTid); // AG-CR-021: the banner goes with the old document
          const same_document = Boolean(params?.sameDocument || params?.frame?.sameDocument);
          const loader_id = typeof params?.frame?.loaderId === "string" ? params.frame.loaderId : undefined;
          this.field_history.on_navigation(navTid, { document_id: loader_id, same_document });
        }
      }
      if (method === "Target.targetDestroyed" && typeof params?.targetId === "string") {
        void this.release_geo_grants_for_tab(h, browserKey, params.targetId);
        this.observations.delete(params.targetId);
        this.script_recordings.delete(params.targetId);
        this.script_suppress_depth.delete(params.targetId);
        this.handoverTabs.delete(params.targetId);
        this.network_mocks.clear_tab(params.targetId);
        this.clear_nav_privacy_state(params.targetId);
        this.field_history.delete_tab(params.targetId);
      }
      if (method === "Target.targetInfoChanged" && params?.targetInfo?.type === "page") {
        const tid = params.targetInfo.targetId as string | undefined;
        if (tid && this.ownership.isOwned(tid)) {
          const url = typeof params.targetInfo.url === "string" ? params.targetInfo.url : undefined;
          if (this.geo_grants.origins_of_tab(browserKey, tid).length > 0 || this.observations.get(tid)?.emulation?.location) {
            void sync_tab_geo_origin(this.geo_transport(h, browserKey, tid), tid, this.observations.get(tid)?.emulation, url).catch(() => undefined);
          }
          const prev = this.privacyLocks.get(tid);
          const urlReason = detectSensitiveUrl(url);
          if (urlReason && (!prev?.locked || prev.reason !== urlReason || prev.lockedUrl !== url)) {
            this.session(h, browserKey, tid).then((sid) => this.engagePrivacyLock(h, tid, sid, urlReason, url)).catch(() => undefined);
          } else if (prev?.locked && !urlReason && !this.is_locked_on_current_document(tid, prev, url)) {
            this.session(h, browserKey, tid).then((sid) => this.reconcilePrivacy(h, tid, sid, { forceDomCheck: true })).catch(() => undefined);
          }
        }
      } else if (
        method === "Page.frameStartedNavigating" ||
        method === "Page.frameStartedLoading"
      ) {
        const tid = sessionId ? this.sessionToTarget.get(browserKey + ":" + sessionId) : undefined;
        const frame_id = typeof params?.frameId === "string" ? params.frameId : undefined;
        const is_child = Boolean(params?.parentId) || Boolean(frame_id && tid && frame_id !== tid);
        if (tid && this.ownership.isOwned(tid)) {
          const nav_url = typeof params?.url === "string" && params.url ? params.url : undefined;
          if (is_child && frame_id) {
            this.mark_child_frame_unchecked(tid, frame_id, nav_url);
          } else if (!is_child && this.is_embedded_top_load(tid, nav_url)) {
            // Phantom top-context event for an <object>/<embed> load already tracked by its request.
          } else if (!is_child) {
            // A new top-level document drops the previous document's child frames.
            this.unchecked_frames.delete(tid);
            this.child_frame_urls.delete(tid);
            this.embedded_top_loads.delete(tid);
            this.top_nav_loading.add(tid);
            this.forget_privacy_dom_check(tid);
            this.mark_nav_privacy_pending(tid, nav_url);
          }
        }
      } else if (
        method === "Page.frameNavigated" ||
        method === "Page.domContentEventFired" ||
        method === "Page.loadEventFired" ||
        method === "Page.frameStoppedLoading" ||
        method === "Page.frameDetached" ||
        method === "Page.navigationFailed" ||
        method === "Page.downloadWillBegin"
      ) {
        const tid = sessionId ? this.sessionToTarget.get(browserKey + ":" + sessionId) : undefined;
        if (tid && sessionId && this.ownership.isOwned(tid)) {
          const frame_id = typeof params?.frameId === "string" ? params.frameId
            : typeof params?.frame?.id === "string" ? params.frame.id : undefined;
          const is_child = Boolean(params?.parentId) || Boolean(params?.frame?.parentId) || Boolean(frame_id && frame_id !== tid);
          const frameUrl = typeof params?.frame?.url === "string" ? params.frame.url : undefined;
          if (is_child && frame_id && frameUrl) this.remember_child_frame_url(tid, frame_id, frameUrl);
          const phantom_embedded_top = !is_child && this.is_embedded_top_load(tid, frameUrl);
          if (!is_child && !phantom_embedded_top && frameUrl && frameUrl !== "about:blank" && method === "Page.frameNavigated") {
            this.ownership.update(tid, { url: frameUrl });
          }
          const is_same_document = Boolean(params?.sameDocument || params?.frame?.sameDocument);
          const is_commit = method === "Page.frameNavigated" && !is_same_document;
          if (is_child && is_commit && frame_id) {
            // Child document committed; keep it unchecked until its load is reconciled.
            this.mark_child_frame_unchecked(tid, frame_id, frameUrl);
          } else if (!is_child && is_commit && !phantom_embedded_top) {
            this.top_nav_loading.add(tid);
            this.note_committed_document(tid);
            this.forget_privacy_dom_check(tid);
            this.mark_nav_privacy_pending(tid, frameUrl);
          }
          const child_done = is_child && (
            method === "Page.domContentEventFired" ||
            method === "Page.loadEventFired" ||
            method === "Page.frameStoppedLoading" ||
            method === "Page.frameDetached" ||
            method === "Page.navigationFailed"
          );
          const top_done = !is_child && !phantom_embedded_top && (
            method === "Page.domContentEventFired" ||
            method === "Page.loadEventFired" ||
            method === "Page.frameStoppedLoading" ||
            method === "Page.navigationFailed" ||
            method === "Page.downloadWillBegin"
          );
          if (child_done || top_done || (!is_child && is_commit)) {
            const pending_before = this.nav_privacy_pending.get(tid);
            this.reconcilePrivacy(h, tid, sessionId, { forceDomCheck: true, navComplete: child_done || top_done })
              .then((privacy) => {
                if (child_done && frame_id) this.unchecked_frames.get(tid)?.delete(frame_id);
                if (method === "Page.frameDetached" && frame_id) {
                  const detached_url = this.child_frame_urls.get(tid)?.get(frame_id);
                  this.child_frame_urls.get(tid)?.delete(frame_id);
                  if (detached_url) this.embedded_top_loads.get(tid)?.delete(detached_url);
                }
                if (top_done) this.top_nav_loading.delete(tid);
                if ((child_done || top_done) && !privacy.locked) {
                  const still_unchecked = (this.unchecked_frames.get(tid)?.size ?? 0) > 0;
                  if (
                    pending_before &&
                    this.nav_privacy_pending.get(tid) === pending_before &&
                    !still_unchecked &&
                    !this.top_nav_loading.has(tid)
                  ) {
                    this.nav_privacy_pending.delete(tid);
                  }
                }
                if (!privacy.locked) {
                  const owned = this.ownership.get(tid);
                  return this.setTabTitle(h, sessionId, owned?.tag, this.workingTabs.has(tid), { browserKey, targetId: tid });
                }
                return undefined;
              })
              .catch(() => undefined);
          }
        }
      } else if (method === "Browser.downloadWillBegin") {
        const frame_id = typeof params?.frameId === "string" ? params.frameId : undefined;
        const tid = frame_id && this.ownership.isOwned(frame_id)
          ? frame_id
          : (sessionId ? this.sessionToTarget.get(browserKey + ":" + sessionId) : undefined);
        const sid = tid ? this.sessions.get(tid) : undefined;
        if (tid && sid && this.ownership.isOwned(tid) && (this.nav_privacy_pending.has(tid) || this.top_nav_loading.has(tid))) {
          const pending_before = this.nav_privacy_pending.get(tid);
          this.reconcilePrivacy(h, tid, sid, { forceDomCheck: true, navComplete: true })
            .then((privacy) => {
              this.top_nav_loading.delete(tid);
              if (
                !privacy.locked &&
                pending_before &&
                this.nav_privacy_pending.get(tid) === pending_before &&
                (this.unchecked_frames.get(tid)?.size ?? 0) === 0
              ) {
                this.nav_privacy_pending.delete(tid);
              }
              return undefined;
            })
            .catch(() => undefined);
        }
      } else if (method === "Target.detachedFromTarget" && typeof params?.sessionId === "string") {
        const detachedSid = params.sessionId as string;
        const tid = this.sessionToTarget.get(browserKey + ":" + detachedSid);
        this.sessionToTarget.delete(browserKey + ":" + detachedSid);
        if (tid && this.sessions.get(tid) === detachedSid) this.sessions.delete(tid);
      } else if (method === "Target.targetDestroyed" && typeof params?.targetId === "string") {
        const tid = params.targetId as string;
        const sid = this.sessions.get(tid);
        if (sid) this.sessionToTarget.delete(browserKey + ":" + sid);
        this.sessions.delete(tid);
        this.workingTabs.delete(tid);
        this.privacyLocks.delete(tid);
        this.privacyCheckedUrl.delete(tid);
        this.committed_doc_seq.delete(tid);
        this.snapshot_document_updates.delete(tid);
        this.closed_shadow_lock_cache.delete(tid);
      }
    });
  }

  // ---------- tabs & visual indicators ----------

  /**
   * Firefox BiDi browsingContext.getTree carries no title, so read document.title for tabs that are
   * not privacy-locked. Locked tabs are never scripted and keep an empty title.
   */
  private async fillMissingTitle(
    h: BrowserHandle,
    browserKey: BrowserKey,
    info: { targetId: string; title: string; url: string } | undefined,
    privacyLocked: boolean,
  ): Promise<string> {
    if (!info) return "";
    if (info.title || privacyLocked || (h.protocol ?? h.client.protocol) !== "bidi") return info.title ?? "";
    try {
      const sid = await this.session(h, browserKey, info.targetId);
      const t = await this.evaluate<string>(h, sid, 'document.title || ""');
      return typeof t === "string" ? t : "";
    } catch {
      return "";
    }
  }

  private async liveTargets(h: BrowserHandle) {
    const { targetInfos } = await h.client.send<{ targetInfos: { targetId: string; type: string; title: string; url: string }[] }>("Target.getTargets");
    return targetInfos;
  }

  private async getTargetUrl(h: BrowserHandle, targetId: string): Promise<string | undefined> {
    try {
      const r = await h.client.send<{ targetInfo?: { url?: string } }>("Target.getTargetInfo", { targetId });
      if (r.targetInfo?.url) return r.targetInfo.url;
    } catch { /* fallback below */ }
    const found = (await this.liveTargets(h)).find((t) => t.targetId === targetId);
    return found?.url;
  }

  /**
   * Run a non-fatal visual-overlay script with single-retry recovery for stale/detached CDP sessions
   * or transient navigation context swaps (e.g. chrome.windows.create -> cross-origin commit).
   */
  private async evaluateOverlay<T>(
    h: BrowserHandle,
    sessionId: string,
    expression: string,
    ctx?: { browserKey: BrowserKey; targetId: string },
  ): Promise<T | undefined> {
    try {
      return await this.evaluate<T>(h, sessionId, expression);
    } catch (err) {
      if (!ctx) return undefined;
      const msg = err instanceof Error ? err.message : String(err);
      const sessionLost = /session.*not found|target closed|detached|invalid session/i.test(msg);
      if (sessionLost) {
        const oldSid = this.sessions.get(ctx.targetId);
        if (oldSid) this.sessionToTarget.delete(ctx.browserKey + ":" + oldSid);
        this.sessions.delete(ctx.targetId);
      } else {
        await sleep(50);
      }
      try {
        const freshSid = sessionLost ? await this.session(h, ctx.browserKey, ctx.targetId) : sessionId;
        return await this.evaluate<T>(h, freshSid, expression);
      } catch {
        return undefined;
      }
    }
  }

  /** Apply or clear the active-working indicator on an owned tab's document.title and install title guard. Never throws. */
  private async setTabTitle(
    h: BrowserHandle,
    sessionId: string,
    tag: string | undefined,
    working: boolean,
    ctx?: { browserKey: BrowserKey; targetId: string },
  ): Promise<string | undefined> {
    // AG-INC-046: never label a privacy-locked / verification page (a late label from an earlier
    // about:blank or load event must not mutate the locked document).
    if (ctx?.targetId && (this.is_privacy_sensitive(ctx.targetId) || Boolean(detectSensitiveUrl(await this.getTargetUrl(h, ctx.targetId).catch(() => undefined))))) {
      return undefined;
    }
    const target_id = ctx?.targetId;
    // The URL lookup above yields; a privacy lock may have engaged in the meantime.
    if (target_id && this.is_privacy_sensitive(target_id)) return undefined;
    const titleLabel = this.tabLabel(target_id);
    this.appliedTitleLabels.add(titleLabel);
    if (target_id) this.main_world_labelled.add(target_id);
    const lock_epoch = target_id ? this.title_lock_epochs.get(target_id) ?? 0 : 0;
    const title_script = titlePrefixGuardScript({
      label: titleLabel,
      tag,
      working,
      previousLabels: this.previousTitleLabels(titleLabel),
      ...(target_id ? { privacy_check: PRIVACY_TITLE_BLOCKED_SCRIPT } : {}),
    });
    const locked_now = () => Boolean(target_id && (
      this.is_privacy_sensitive(target_id) || (this.title_lock_epochs.get(target_id) ?? 0) !== lock_epoch
    ));
    const binding: label_document_binding = {
      documents: new Set<number>(),
      unknown: false,
      navigation: this.navigation_seq(target_id),
    };
    const remember = (reply: DocumentBoundResult | undefined): PageLabelResult => {
      if (!reply || typeof reply !== "object") {
        binding.unknown = true;
        return undefined;
      }
      if (typeof reply.document_id === "number") binding.documents.add(reply.document_id);
      else binding.unknown = true;
      return reply.value;
    };
    try {
      let guarded: PageLabelResult;
      if (target_id) {
        guarded = remember(await this.evaluateOverlay<DocumentBoundResult>(h, sessionId, document_bound_script(title_script), ctx));
      } else {
        guarded = await this.evaluateOverlay<PageLabelResult>(h, sessionId, title_script, ctx);
      }
      if (target_id && this.record_privacy_skip(target_id, guarded, binding.navigation)) return undefined;
      if (locked_now()) return undefined;
      if (typeof guarded === "string" && guarded.length > 0) return guarded;
      try {
        const cur = await this.evaluate<string>(h, sessionId, 'document.title || ""');
        if (locked_now()) return undefined;
        if (target_id) {
          // The same guarded script handles an empty title, so the fallback cannot bypass privacy checks.
          let fallback: PageLabelResult;
          try {
            fallback = remember(await this.evaluate<DocumentBoundResult>(h, this.sessions.get(target_id) ?? sessionId, document_bound_script(title_script)));
          } catch (err) {
            binding.unknown = true;
            throw err;
          }
          if (this.record_privacy_skip(target_id, fallback, binding.navigation)) return undefined;
          if (typeof fallback === "string") return fallback;
          return undefined;
        }
        const next = applyCompanionPrefix(cur, { label: titleLabel, tag, working, previousLabels: this.previousTitleLabels(titleLabel) });
        await this.evaluate(h, sessionId, 'document.title = ' + JSON.stringify(next));
        return next;
      } catch {
        return undefined;
      }
    } finally {
      // A lock may have cleaned up before this label reached the page.
      if (target_id && locked_now()) {
        await this.cleanup_bound_labels(h, sessionId, target_id, binding);
      }
    }
  }

  private navigation_seq(target_id?: string): number {
    return target_id ? this.privacy_doc_seq?.get(target_id) ?? 0 : 0;
  }

  private record_privacy_skip(target_id: string, value: unknown, navigation: number): boolean {
    if (!privacy_skip_result(value)) return false;
    if (value.cleaned === true) {
      // Do not clear the flag of a newer document that may have been labelled meanwhile.
      if (this.navigation_seq(target_id) === navigation) this.main_world_labelled.delete(target_id);
    } else if (this.navigation_seq(target_id) === navigation) {
      this.main_world_labelled.add(target_id);
    }
    return true;
  }

  /** Remove labels only from the document that received them. */
  private async cleanup_bound_labels(h: BrowserHandle, session_id: string, target_id: string, binding: label_document_binding): Promise<void> {
    if (this.dialogBlocking(session_id, target_id)) {
      if (this.navigation_seq(target_id) === binding.navigation) this.main_world_labelled.add(target_id);
      return;
    }
    const label = this.titleLabelFor(target_id);
    const previous = this.previousTitleLabels(label);
    let cleaned = false;
    let failed = false;
    for (const document_id of binding.documents) {
      const before = this.navigation_seq(target_id);
      try {
        const result = await this.evaluate<boolean>(
          h, this.sessions.get(target_id) ?? session_id,
          document_bound_cleanup_script(label, previous, document_id),
        );
        if (result === true) {
          cleaned = true;
          if (this.navigation_seq(target_id) === before) this.main_world_labelled.delete(target_id);
        }
      } catch { failed = true; }
    }
    if (binding.unknown && !cleaned && this.navigation_seq(target_id) === binding.navigation) {
      const before = this.navigation_seq(target_id);
      try {
        await this.evaluate(h, this.sessions.get(target_id) ?? session_id, privacy_cleanup_script(label, previous));
        if (this.navigation_seq(target_id) === before) this.main_world_labelled.delete(target_id);
      } catch { failed = true; }
    }
    if (failed && this.navigation_seq(target_id) === binding.navigation) this.main_world_labelled.add(target_id);
  }

  /** Start or stop the animated flipping hourglass favicon + title indicator on an owned tab. Never throws. */
  private async setWorkingIndicator(h: BrowserHandle, sessionId: string, tag: string | undefined, active: boolean, targetId?: string): Promise<void> {
    try {
      const label = this.tabLabel(targetId);
      this.appliedTitleLabels.add(label);
      const lock_epoch = targetId ? this.title_lock_epochs?.get(targetId) ?? 0 : 0;
      const locked_now = () => Boolean(targetId && (
        this.is_privacy_sensitive(targetId) || (this.title_lock_epochs?.get(targetId) ?? 0) !== lock_epoch
      ));
      const binding: label_document_binding = {
        documents: new Set<number>(),
        unknown: false,
        navigation: this.navigation_seq(targetId),
      };
      // AG-INC-046: synchronous lock check for both start and stop, so stopping never yields across a navigation.
      if (targetId && this.is_privacy_sensitive(targetId)) {
        // A locked tab that was labelled earlier still needs its BCM artefacts removed; a clean locked page stays untouched.
        if (!active && this.main_world_labelled.delete(targetId)) {
          const cleanup_label = this.titleLabelFor(targetId);
          await this.evaluate(h, sessionId, privacy_cleanup_script(cleanup_label, this.previousTitleLabels(cleanup_label))).catch(() => undefined);
        }
        return;
      }
      // Live URL check on both start and stop. The stored ownership URL can lag a script-driven navigation.
      if (targetId) {
        const live_url = await this.getTargetUrl(h, targetId).catch(() => undefined);
        const live_sensitive = detectSensitiveUrl(live_url);
        if (live_sensitive || locked_now()) {
          if (!active && this.main_world_labelled.has(targetId)) {
            binding.unknown = true;
            await this.cleanup_bound_labels(h, sessionId, targetId, binding);
          }
          return;
        }
      }
      // The start script writes the companion title prefix. The stop script restores it only when this document already has one.
      if (active && targetId && !this.is_privacy_sensitive(targetId)) this.main_world_labelled.add(targetId);
      const prev = this.previousTitleLabels(label);
      const privacy_check = targetId ? PRIVACY_TITLE_BLOCKED_SCRIPT : undefined;
      const script = active
        ? workingIndicatorStartScript(label, tag, prev, privacy_check)
        : workingIndicatorStopScript(label, tag, prev, privacy_check);
      if (!targetId) {
        await this.evaluate(h, sessionId, script);
        return;
      }
      binding.navigation = this.navigation_seq(targetId);
      try {
        const reply = await this.evaluate<DocumentBoundResult>(h, sessionId, document_bound_script(script));
        if (reply && typeof reply === "object" && typeof reply.document_id === "number") binding.documents.add(reply.document_id);
        else binding.unknown = true;
        this.record_privacy_skip(targetId, reply?.value, binding.navigation);
      } catch {
        binding.unknown = true;
      } finally {
        // Covers locks that the page itself cannot see, such as a cross-origin child frame.
        if (locked_now()) await this.cleanup_bound_labels(h, sessionId, targetId, binding);
      }
    } catch { /* ignore */ }
  }

  /** Pulse the active-action fading viewport border (fades in smoothly, fades out after graceMs). Never throws. */
  private async borderPulse(
    h: BrowserHandle,
    sessionId: string,
    graceMs = 450,
    ctx?: { browserKey: BrowserKey; targetId: string },
  ): Promise<void> {
    const ms = Math.max(50, Math.round(graceMs));
    const script = `(() => { (${ensureActiveBorderScript(this.config.groupColor)}); return Boolean(window.__bcmBorder && (window.__bcmBorder.pulse(${ms}), true)); })()`;
    await this.evaluateOverlay(h, sessionId, script, ctx);
  }

  /** Hold the active-action viewport border visible (e.g. during set_tab_working or drag) or fade it out immediately. */
  private async borderHold(
    h: BrowserHandle,
    sessionId: string,
    active: boolean,
    ctx?: { browserKey: BrowserKey; targetId: string },
  ): Promise<void> {
    const script = `(() => { (${ensureActiveBorderScript(this.config.groupColor)}); return Boolean(window.__bcmBorder && (window.__bcmBorder.hold(${active ? "true" : "false"}), true)); })()`;
    await this.evaluateOverlay(h, sessionId, script, ctx);
  }

  /** Immediately fade out the active-action viewport border. */
  private async borderHideNow(
    h: BrowserHandle,
    sessionId: string,
    ctx?: { browserKey: BrowserKey; targetId: string },
  ): Promise<void> {
    await this.evaluateOverlay(h, sessionId, "window.__bcmBorder && window.__bcmBorder.hideNow()", ctx);
  }

  // ---------- privacy stand-off ----------

  private async engagePrivacyLock(h: BrowserHandle, targetId: string, sessionId: string, reason: PrivacyReason, url?: string, committed_seq?: number, confirmed = true): Promise<PrivacyState> {
    const state: PrivacyState = {
      locked: true,
      reason,
      lockedUrl: url,
      lockedAt: new Date().toISOString(),
      locked_doc_seq: committed_seq ?? (this.committed_doc_seq.get(targetId) ?? 0),
      locked_confirmed: confirmed,
    };
    this.privacyLocks.set(targetId, state);
    this.title_lock_epochs.set(targetId, (this.title_lock_epochs.get(targetId) ?? 0) + 1);
    {
      // AG-CR-024: entries captured on the sensitive page are never kept.
      const o = this.observations.get(targetId);
      if (o) { o.pendConsole = []; o.pendNetwork = []; }
    }
    this.redact_stored_dialog(targetId, true);
    this.workingTabs.delete(targetId);
    // AG-INC-046: Runtime.enable must never be active on a privacy-locked / verification page.
    await this.disable_runtime_console(h, targetId, sessionId);
    // AG-INC-046: no padlock badge, title prefix, or observer is injected while locked. If this
    // document was labelled earlier, remove those BCM artefacts so the page is left as rendered.
    if (this.main_world_labelled.delete(targetId)) {
      const label = this.titleLabelFor(targetId);
      try {
        await this.evaluate(h, sessionId, privacy_cleanup_script(label, this.previousTitleLabels(label)));
      } catch { /* page may be mid-navigation */ }
    }
    return state;
  }

  private async releasePrivacyLock(h: BrowserHandle, targetId: string, sessionId: string): Promise<PrivacyState> {
    this.privacyLocks.delete(targetId);
    // AG-INC-046: the lock no longer injects a padlock, so releasing it does not script the page either.
    // The normal title label is re-applied by the next navigation/load handler or tool call.
    return { locked: false };
  }

  /**
   * Check whether an owned tab is on a sensitive screen (URL metadata first, then strictly boolean-only DOM check).
   * When already locked on the same URL, stays locked with ZERO Runtime.evaluate calls on the page.
   */
  private mark_nav_privacy_pending(tid: string, url?: string): void {
    const prev = this.nav_privacy_pending.get(tid);
    this.nav_privacy_pending.set(tid, { url: url || prev?.url, started_at: Date.now() });
  }

  private remember_child_frame_url(tid: string, frame_id: string, url?: string): void {
    if (!url) return;
    let urls = this.child_frame_urls.get(tid);
    if (!urls) {
      urls = new Map();
      this.child_frame_urls.set(tid, urls);
    }
    urls.set(frame_id, url);
  }

  /** A child-frame document navigation started: pause mocking on the owning tab until it is reconciled. */
  private mark_child_frame_unchecked(tid: string, frame_id: string, url?: string): void {
    let frames = this.unchecked_frames.get(tid);
    if (!frames) {
      frames = new Map();
      this.unchecked_frames.set(tid, frames);
    }
    frames.set(frame_id, url || frames.get(frame_id) || "");
    this.remember_child_frame_url(tid, frame_id, url);
    this.mark_nav_privacy_pending(tid, url);
  }

  /** M2: record a committed top-level cross-document navigation. */
  private note_committed_document(tid: string): void {
    this.committed_doc_seq.set(tid, (this.committed_doc_seq.get(tid) ?? 0) + 1);
  }

  /** M2: true while the tab is still on the same committed document that engaged the lock. */
  private is_locked_on_current_document(tid: string, lock: PrivacyState | undefined, current_url?: string): boolean {
    if (!lock?.locked) return false;
    if (lock.locked_confirmed === false) return false;
    if (lock.locked_doc_seq !== undefined) {
      return lock.locked_doc_seq === (this.committed_doc_seq.get(tid) ?? 0);
    }
    return Boolean(current_url && lock.lockedUrl === current_url);
  }

  /** AG-INC-048: a new main-frame document has not passed a DOM privacy check yet. */
  private forget_privacy_dom_check(tid: string): void {
    this.privacyCheckedUrl.delete(tid);
    this.privacy_checked_seq.delete(tid);
    this.privacy_doc_seq.set(tid, (this.privacy_doc_seq.get(tid) ?? 0) + 1);
  }

  private clear_nav_privacy_state(tid: string): void {
    this.nav_privacy_pending.delete(tid);
    this.top_nav_loading.delete(tid);
    this.unchecked_frames.delete(tid);
    this.child_frame_urls.delete(tid);
    this.embedded_top_loads.delete(tid);
  }

  private is_embedded_top_load(tid: string, url: string | undefined): boolean {
    if (!url) return false;
    return this.embedded_top_loads.get(tid)?.has(url) ?? false;
  }

  /**
   * Firefox BiDi attributes an <object>/<embed> navigation to the top-level context, and the
   * intercepted request's frameId is that top context too. Undo that phantom top navigation so
   * the real child context's load/detach can reconcile and release the mock pause.
   */
  private note_embedded_load_on_top(tid: string, url: string): void {
    let urls = this.embedded_top_loads.get(tid);
    if (!urls) {
      urls = new Set();
      this.embedded_top_loads.set(tid, urls);
    }
    urls.add(url);
    const unchecked = this.unchecked_frames.get(tid);
    if (unchecked && unchecked.get(tid) === url) unchecked.delete(tid);
    const pending = this.nav_privacy_pending.get(tid);
    if (this.top_nav_loading.has(tid) && pending?.url === url) this.top_nav_loading.delete(tid);
    this.mark_nav_privacy_pending(tid, url);
  }

  /** AG-INC-048: true only when a real DOM privacy check finished for this tab's current document and URL. */
  private privacy_dom_checked(target_id: string, current_url: string | undefined): boolean {
    // AG-INC-048: a child frame that has not been reconciled leaves the tab unverified.
    if ((this.unchecked_frames.get(target_id)?.size ?? 0) > 0) return false;
    const checked_url = this.privacyCheckedUrl.get(target_id);
    if (!checked_url) return false;
    if ((this.privacy_checked_seq.get(target_id) ?? 0) !== (this.privacy_doc_seq.get(target_id) ?? 0)) return false;
    // Capture-time callers may not know the URL yet; a recorded check for this document is enough then.
    if (!current_url) return true;
    return checked_url === current_url;
  }

  private note_privacy_dom_check(target_id: string, url: string, doc_seq_at_start: number): void {
    // A navigation that started while the check ran means the result belongs to the previous document.
    if ((this.privacy_doc_seq.get(target_id) ?? 0) !== doc_seq_at_start) return;
    this.privacyCheckedUrl.set(target_id, url);
    this.privacy_checked_seq.set(target_id, doc_seq_at_start);
  }

  /** AG-INC-048: hide dialog text whenever the tab is locked, or a dialog is open on a document with no clean DOM check. */
  private async dialog_text_hidden(h: BrowserHandle, target_id: string): Promise<boolean> {
    if (this.privacyLocks.get(target_id)?.locked) return true;
    const url = await this.getTargetUrl(h, target_id);
    if (detectSensitiveUrl(url)) return true;
    if (this.observations.get(target_id)?.dialog) {
      // AG-INC-048: show dialog text only when this document already passed a clean DOM check (no unchecked
      // child frames) AND the fresh dialog-time check is clean. A fresh result never overrides an unverified document.
      if (this.privacy_dom_checked(target_id, url) && this.dialog_fresh.get(target_id) === "clean") return false;
      return true;
    }
    return false;
  }

  private redact_dialog_info(dialog: DialogInfo, hidden: boolean): DialogInfo {
    if (!hidden) return { ...dialog };
    return { type: dialog.type, message: "[hidden while privacy lock is on]", openedAt: dialog.openedAt };
  }

  private redact_stored_dialog(target_id: string, hidden: boolean): void {
    const o = this.observations.get(target_id);
    if (!o?.dialog) return;
    if (hidden) {
      o.dialog = this.redact_dialog_info(o.dialog, true);
      return;
    }
    const original = this.dialog_original.get(target_id);
    if (original) o.dialog = { ...original };
  }

  /**
   * AG-INC-048: fresh boolean-only privacy result for the dialog currently open.
   * Firefox BiDi still answers script evaluation while a dialog is open, run in a BiDi sandbox the page
   * cannot tamper with, plus a browser-side closed-shadow snapshot. Chromium blocks DOM commands while a
   * dialog is open, so it relies on the CDP DOM baseline and mutation tracking recorded before it opened.
   */
  private async fresh_dialog_privacy(h: BrowserHandle, target_id: string, session_id: string): Promise<"clean" | "sensitive" | "unverified"> {
    if (!this.observations.get(target_id)?.dialog) return "unverified";
    if (this.isBidi(h)) {
      const live = await this.live_dialog_dom_check(h, target_id, session_id);
      this.dialog_fresh.set(target_id, live);
      return live;
    }
    return this.dialog_fresh.get(target_id) ?? "unverified";
  }

  private async live_dialog_dom_check(h: BrowserHandle, target_id: string, session_id: string): Promise<"clean" | "sensitive" | "unverified"> {
    const timeout_ms = 1500;
    try {
      const r = await h.client.send<{ result?: { value?: { reason?: PrivacyReason | null; crossOriginFrames?: string[] } }; exceptionDetails?: unknown }>(
        "Runtime.evaluate",
        { expression: PRIVACY_BOOLEAN_CHECK_SCRIPT, sandbox: "bcm_privacy", returnByValue: true },
        session_id,
        timeout_ms,
      );
      if (r.exceptionDetails || !r.result?.value) return "unverified";
      const res = r.result.value;
      if (res.reason) return "sensitive";
      const shadow = await this.bidi_closed_shadow_privacy(h, session_id, session_id, timeout_ms);
      if (shadow !== "clean") return shadow;
      const tree = await this.frameTree(h, session_id).catch(() => null);
      if (!tree) return "unverified";
      for (const f of tree) {
        if (f.depth > 0 && detectSensitiveUrl(f.url)) return "sensitive";
      }
      const children = tree.filter((n) => n.depth > 0);
      if ((res.crossOriginFrames?.length ?? 0) > 0 || children.length > 0) {
        for (const f of children) {
          const fr = await this.evalInFrame<{ reason?: PrivacyReason | null }>(h, session_id, f.frameId, PRIVACY_BOOLEAN_CHECK_SCRIPT, timeout_ms, "bcm_privacy").catch(() => null);
          if (!fr) return "unverified";
          if (fr.reason) return "sensitive";
          const child_shadow = await this.bidi_closed_shadow_privacy(h, session_id, f.frameId, timeout_ms);
          if (child_shadow !== "clean") return child_shadow;
        }
      }
      return "clean";
    } catch {
      return "unverified";
    }
  }

  /** AG-INC-048: browser-side Firefox view of closed shadow roots in one browsing context. Errors fail closed. */
  private async bidi_closed_shadow_privacy(h: BrowserHandle, session_id: string, frame_id: string, timeout_ms: number): Promise<"clean" | "sensitive" | "unverified"> {
    const hit = await h.client.send<{ tree?: unknown }>("BCM.closedShadowPrivate", { frameId: frame_id }, session_id, timeout_ms).catch(() => null);
    if (!hit || hit.tree === undefined || hit.tree === null) return "unverified";
    return scan_privacy_snapshot(hit.tree);
  }

  private async reconcilePrivacy(
    h: BrowserHandle,
    targetId: string,
    sessionId: string,
    opts: { forceDomCheck?: boolean; navComplete?: boolean } = {},
  ): Promise<PrivacyState> {
    // AG-CR-025: never run page scripts while a dialog blocks the page.
    if (this.observations.get(targetId)?.dialog) {
      const dialog_existing = this.privacyLocks.get(targetId);
      if (dialog_existing?.locked) {
        this.redact_stored_dialog(targetId, true);
        return dialog_existing;
      }
      // AG-INC-048: the URL is metadata, so a sensitive URL still locks the tab while a dialog is open.
      const dialog_url = await this.getTargetUrl(h, targetId);
      const dialog_url_reason = detectSensitiveUrl(dialog_url);
      if (dialog_url_reason) {
        const state: PrivacyState = { locked: true, reason: dialog_url_reason, lockedUrl: dialog_url, lockedAt: new Date().toISOString(), locked_doc_seq: this.committed_doc_seq.get(targetId) ?? 0 };
        this.privacyLocks.set(targetId, state);
        this.title_lock_epochs.set(targetId, (this.title_lock_epochs.get(targetId) ?? 0) + 1);
        const o = this.observations.get(targetId);
        if (o) { o.pendConsole = []; o.pendNetwork = []; }
        this.redact_stored_dialog(targetId, true);
        this.workingTabs.delete(targetId);
        await this.disable_runtime_console(h, targetId, sessionId);
        return state;
      }
      // AG-INC-048: a blocking dialog stops later DOM checks on Chromium, so verify freshly for this dialog:
      // Firefox can still run the boolean check; Chromium uses the document-start hook's pre-dialog report.
      // Anything not freshly verified clean fails closed. The stand-off is not stored, so the tab is usable
      // again once the dialog is gone and the DOM check runs.
      const fresh = await this.fresh_dialog_privacy(h, targetId, sessionId);
      if (fresh !== "clean" || !this.privacy_dom_checked(targetId, dialog_url)) {
        this.redact_stored_dialog(targetId, true);
        return { locked: true, reason: fresh === "sensitive" ? "password-field" : "auth-url", lockedUrl: dialog_url, lockedAt: new Date().toISOString() };
      }
      this.redact_stored_dialog(targetId, false);
      return dialog_existing ?? { locked: false };
    }
    const pending_at_start = this.nav_privacy_pending.get(targetId);
    const clear_nav_pending = (force = false) => {
      if (!pending_at_start || this.nav_privacy_pending.get(targetId) !== pending_at_start) return;
      // A newer navigation or an unchecked child frame keeps mocking paused, unless the tab is locked.
      if (!force && this.top_nav_loading.has(targetId)) return;
      if (!force && (this.unchecked_frames.get(targetId)?.size ?? 0) > 0) return;
      this.nav_privacy_pending.delete(targetId);
    };
    const url = await this.getTargetUrl(h, targetId);
    const doc_seq_at_start = this.privacy_doc_seq.get(targetId) ?? 0;
    const committed_seq_at_start = this.committed_doc_seq.get(targetId) ?? 0;
    const urlReason = detectSensitiveUrl(url);
    const existing = this.privacyLocks.get(targetId);

    if (urlReason) {
      clear_nav_pending(true);
      if (!existing?.locked || existing.reason !== urlReason || existing.lockedUrl !== url || existing.locked_doc_seq !== committed_seq_at_start) {
        return this.engagePrivacyLock(h, targetId, sessionId, urlReason, url, committed_seq_at_start);
      }
      return existing;
    }

    // M2: While still on the locked document with a confirmed sensitive lock, stay locked without executing any page script.
    // A same-document hash, pushState, or replaceState change never releases the lock.
    // A transient unverified-snapshot lock (locked_confirmed === false) is re-checked once the page finishes loading.
    if (existing?.locked && existing.locked_confirmed !== false) {
      if (existing.locked_doc_seq !== undefined) {
        if (existing.locked_doc_seq === committed_seq_at_start) return existing;
      } else if (existing.lockedUrl === url && !opts.forceDomCheck) {
        return existing;
      }
    }

    // M1: Consult the shared per-document field_history store (browser-side pierced snapshots
    // + isolated-world watcher). Lock on state === "password"; never lock on "unknown" alone.
    const doc_id = this.field_history.current_document_id(targetId);
    let domReason: PrivacyReason | null = null;
    let lock_confirmed = true;
    const hist_before = this.field_history.document_has_sensitive_field(doc_id);
    if (hist_before.state === "password") {
      domReason = "password-field";
    }

    // Strictly boolean-only DOM/frame check (never reads .value, innerText, innerHTML, or screenshots).
    // Probe the document-start privacy watcher too so late open/closed shadow password fields
    // that were switched to type="text" before this check are recorded in field_history.
    if (!domReason) try {
      const watch_script = privacy_watch_script(this.privacy_watch_slot, this.privacy_watch_brand, false, this.privacy_watch_read_token);
      const res = await this.evaluate<{ reason?: PrivacyReason | null; crossOriginFrames?: string[]; seen?: boolean; private_until_ms?: number | null }>(h, sessionId, watch_script);
      domReason = res?.reason ?? ((res?.seen || (typeof res?.private_until_ms === "number" && res.private_until_ms > 0)) ? "password-field" : null);
      // AG-CR-026: a sensitive cross-origin frame locks the whole tab (URL metadata only).
      if (!domReason && res?.crossOriginFrames?.length) {
        for (const src of res.crossOriginFrames) {
          const r = detectSensitiveUrl(src);
          if (r) { domReason = r; break; }
        }
        // AG-CR-026: inspect cross-site frames themselves (boolean-only) so card/password fields inside them lock the tab.
        if (!domReason && !this.isBidi(h)) {
          try {
            const tree = await this.frameTree(h, sessionId);
            // Same-process child frames are included too: Chromium <embed> documents are not readable from the parent.
            for (const f of tree.filter((n) => n.oopif || n.depth > 0)) {
              const fr = await this.evalInFrame<{ reason?: PrivacyReason | null }>(h, sessionId, f.frameId, PRIVACY_BOOLEAN_CHECK_SCRIPT, 5000).catch(() => null);
              if (fr?.reason) { domReason = fr.reason; break; }
            }
          } catch { /* ignore */ }
        } else if (!domReason && this.isBidi(h)) {
          try {
            const tree = await this.frameTree(h, sessionId);
            for (const f of tree.filter((n) => n.depth > 0)) {
              const fr = await this.evalInFrame<{ reason?: PrivacyReason | null }>(h, sessionId, f.frameId, PRIVACY_BOOLEAN_CHECK_SCRIPT, 5000).catch(() => null);
              if (fr?.reason) { domReason = fr.reason; break; }
            }
          } catch { /* ignore */ }
        }
      }
    } catch {
      // If page is mid-transition and was already locked, fail closed (stay locked).
      if (existing?.locked) return existing;
    }

    if (!domReason) {
      try {
        const tree = await this.frameTree(h, sessionId);
        for (const f of tree) {
          if (f.depth > 0 && detectSensitiveUrl(f.url)) {
            domReason = detectSensitiveUrl(f.url) ?? null;
            break;
          }
        }
      } catch { /* frame tree unavailable */ }
    }

    if (domReason === "password-field") {
      this.field_history.record_document_sensitive(doc_id, "password-field", "password");
    }

    // M1: Check the isolated-world field_history watcher (captured prototypes, immune to page
    // DOM overrides). Locks only on confirmed state === "password", never on "unknown" alone.
    if (!domReason) {
      const in_page_verdict = await this.read_field_history_in_page_verdict(h, sessionId);
      if (in_page_verdict) {
        const merged = this.field_history.document_has_sensitive_field(doc_id, in_page_verdict);
        if (merged.state === "password") {
          domReason = "password-field";
        }
      }
    }

    // F1: page script cannot see a password that exists only in a closed shadow root,
    // and the page can remove the attachShadow hook. The browser-side pierced snapshot can.
    // A missing, failed, or timed-out snapshot locks the tab.
    if (!domReason) {
      const snap = await this.browser_snapshot_privacy(h, targetId, sessionId, url, doc_seq_at_start);
      if (snap !== "clean") {
        domReason = "password-field";
        lock_confirmed = snap === "sensitive";
      }
    }

    if (domReason) {
      clear_nav_pending(true);
      if (url) this.note_privacy_dom_check(targetId, url, doc_seq_at_start);
      if (
        !existing?.locked ||
        existing.reason !== domReason ||
        existing.lockedUrl !== url ||
        existing.locked_doc_seq !== committed_seq_at_start ||
        (lock_confirmed && existing.locked_confirmed === false)
      ) {
        return this.engagePrivacyLock(h, targetId, sessionId, domReason, url, committed_seq_at_start, lock_confirmed);
      }
      return existing;
    }

    if (url) this.note_privacy_dom_check(targetId, url, doc_seq_at_start);
    if (opts.navComplete) clear_nav_pending();
    // AG-INC-048: refresh the Chromium browser-side DOM baseline while no dialog blocks DOM commands.
    if (!this.isBidi(h)) await this.refresh_dom_baseline(h, targetId, sessionId);
    if (existing?.locked) {
      if (existing.locked_confirmed !== false && existing.locked_doc_seq !== undefined && existing.locked_doc_seq === (this.committed_doc_seq.get(targetId) ?? 0)) {
        return existing;
      }
      return this.releasePrivacyLock(h, targetId, sessionId);
    }
    return { locked: false };
  }


  private closed_shadow_lock_cache = new Map<string, { url: string; doc_seq: number; gen: number }>();
  // Number of DOM document replacements per tab. Unlike a benign DOM mutation, this invalidates every rescan.
  private snapshot_document_updates = new Map<string, number>();

  /**
   * F1: browser-side view of closed shadow roots before content tools run.
   * Chromium: CDP DOM.getDocument with pierce. Firefox: BiDi serialization with includeShadowTree "all".
   * "sensitive" and "unverified" both lock. Chromium results are reused only while DOM tracking
   * shows no mutation and the document sequence is unchanged. Firefox does not emit DOM mutations,
   * so its snapshot is taken on every check.
   */
  private async browser_snapshot_privacy(
    h: BrowserHandle,
    targetId: string,
    sessionId: string,
    url: string | undefined,
    initial_doc_seq?: number,
  ): Promise<"clean" | "sensitive" | "unverified"> {
    // C2: A single look at a page that is still loading (large DOM or blocked frame) can return an
    // incomplete/unverified snapshot. Retry within a fixed budget (4 attempts, 2 s total) while the
    // same document stays loaded, then fail closed.
    // L1: Never accept a raced snapshot at the retry limit; the final read must be stable.
    // A "sensitive" result always locks immediately with zero retries.
    const max_attempts = 4;
    const max_wait_ms = 2000;
    const started_at = Date.now();
    const doc_seq = initial_doc_seq ?? (this.privacy_doc_seq.get(targetId) ?? 0);
    const document_updates = this.snapshot_document_updates.get(targetId) ?? 0;
    const same_document = () =>
      (this.privacy_doc_seq.get(targetId) ?? 0) === doc_seq &&
      (this.snapshot_document_updates.get(targetId) ?? 0) === document_updates;
    const fail = (): "unverified" => {
      this.closed_shadow_lock_cache.delete(targetId);
      return "unverified";
    };

    for (let attempt = 0; attempt < max_attempts; attempt++) {
      let gen_at_start = 0;
      if (!this.isBidi(h)) {
        if (!same_document()) return fail();
        await this.enable_dom_tracking(h, sessionId);
        if (!same_document()) return fail();
        if (!this.dom_baseline.has(targetId)) {
          this.dom_baseline.set(targetId, { verified: false, dirty: true, gen: 0 });
        }
        const baseline = this.dom_baseline.get(targetId);
        gen_at_start = baseline?.gen ?? 0;
        // Always take a fresh browser snapshot: Chromium DOM.* events do not report
        // mutations inside closed shadow roots or same-origin/OOPIF child frames.
      }

      let result: "clean" | "sensitive" | "unverified" = "unverified";
      try {
        result = await this.read_browser_snapshot_privacy(h, targetId, sessionId);
      } catch {
        result = "unverified";
      }

      if (result === "sensitive") {
        this.closed_shadow_lock_cache.delete(targetId);
        return "sensitive";
      }
      if (!same_document()) return fail();

      if (result === "clean") {
        if (this.isBidi(h)) return "clean";
        const baseline = this.dom_baseline.get(targetId);
        if (!baseline || !this.dom_tracking_sessions.has(sessionId)) return fail();
        if (baseline.gen === gen_at_start) {
          this.closed_shadow_lock_cache.set(targetId, { url: url ?? "", doc_seq, gen: baseline.gen });
          return "clean";
        }
        this.closed_shadow_lock_cache.delete(targetId);
      } else {
        this.closed_shadow_lock_cache.delete(targetId);
      }

      // Bounded retry for transient loading / incomplete snapshot (C2) or benign DOM race (L1).
      const remaining_ms = max_wait_ms - (Date.now() - started_at);
      if (attempt + 1 >= max_attempts || remaining_ms <= 0) break;
      const delay_ms = Math.min(result === "clean" ? 25 : 150, remaining_ms);
      await new Promise((resolve) => setTimeout(resolve, delay_ms));
    }

    // L1 + C2: Fail closed when the retry budget is exhausted without a stable clean snapshot.
    return fail();
  }

  private async read_field_history_in_page_verdict(
    h: BrowserHandle,
    sessionId: string,
  ): Promise<FieldVerdict | null> {
    const expr = `(() => { ${FIELD_HISTORY_IN_PAGE_API_JS}\n return document_has_sensitive_field(); })()`;
    try {
      const top = await this.evaluate_in_ever_password_world<FieldVerdict>(h, sessionId, expr);
      if (top && top.state === "password") return top;
      const tree = await this.frameTree(h, sessionId).catch(() => []);
      for (const f of tree) {
        if (f.depth === 0 && !f.oopif) continue;
        const fr = f.oopif
          ? await this.oopifSession(h, f.frameId)
              .then((fsid) => (fsid ? this.evaluate_in_ever_password_world<FieldVerdict>(h, fsid, expr) : null))
              .catch(() => null)
          : await this.evalInFrame<FieldVerdict>(h, sessionId, f.frameId, expr, 5000, EVER_PASSWORD_WORLD).catch(() => null);
        if (fr && fr.state === "password") return fr;
      }
      return top ?? null;
    } catch {
      return null;
    }
  }

  private async read_browser_snapshot_privacy(
    h: BrowserHandle,
    targetId: string,
    sessionId: string,
  ): Promise<"clean" | "sensitive" | "unverified"> {
    const timeout_ms = 5000;
    const doc_id = this.field_history.current_document_id(targetId);
    const tree = await this.frameTree(h, sessionId).catch(() => null);
    if (!tree) return "unverified";
    const frames = tree.length ? tree : [{ frameId: sessionId, depth: 0 }];
    const inspections = new Map<string, SnapshotInspection>();

    if (this.isBidi(h)) {
      for (const frame of frames) {
        const hit = await h.client.send<{ tree?: unknown }>("BCM.closedShadowPrivate", { frameId: frame.frameId }, sessionId, timeout_ms).catch(() => null);
        if (!hit || hit.tree === undefined || hit.tree === null) return "unverified";
        this.field_history.record_pierced_snapshot(doc_id, hit.tree, frame.frameId);
        const inspected = inspect_privacy_snapshot(hit.tree);
        if (inspected.status === "sensitive" || this.field_history.document_has_sensitive_field(doc_id).state === "password") {
          this.field_history.record_document_sensitive(doc_id, "password-field", "password");
          return "sensitive";
        }
        inspections.set(frame.frameId, inspected);
      }
      return resolve_frame_snapshots(frames.map((f) => ({ frame_id: f.frameId, parent_id: "parentId" in f ? f.parentId : undefined, depth: f.depth })), inspections);
    }

    if (!this.dom_tracking_sessions.has(sessionId)) return "unverified";
    const doc = await h.client.send<{ root?: unknown }>("DOM.getDocument", { depth: -1, pierce: true }, sessionId, timeout_ms);
    if (!doc || doc.root === undefined || doc.root === null) return "unverified";
    const top = frames.find((f) => f.depth === 0) ?? frames[0];
    this.field_history.record_pierced_snapshot(doc_id, doc.root, top.frameId);
    const top_inspected = inspect_privacy_snapshot(doc.root);
    if (
      top_inspected.status === "sensitive" ||
      this.field_history.document_has_sensitive_field(doc_id).state === "password" ||
      await this.snapshot_has_css_text_security(h, sessionId, top_inspected, timeout_ms)
    ) {
      this.field_history.record_document_sensitive(doc_id, "password-field", "password");
      return "sensitive";
    }
    inspections.set(top.frameId, top_inspected);

    for (const f of tree) {
      if (!f.oopif) continue;
      const fsid = await this.oopifSession(h, f.frameId).catch(() => undefined);
      if (!fsid) return "unverified";
      const child = await h.client.send<{ root?: unknown }>("DOM.getDocument", { depth: -1, pierce: true }, fsid, timeout_ms).catch(() => null);
      if (!child || child.root === undefined || child.root === null) return "unverified";
      this.field_history.record_pierced_snapshot(doc_id, child.root, f.frameId);
      const inspected = inspect_privacy_snapshot(child.root);
      if (
        inspected.status === "sensitive" ||
        this.field_history.document_has_sensitive_field(doc_id).state === "password" ||
        await this.snapshot_has_css_text_security(h, fsid, inspected, timeout_ms)
      ) {
        this.field_history.record_document_sensitive(doc_id, "password-field", "password");
        return "sensitive";
      }
      inspections.set(f.frameId, inspected);
    }
    // Chromium DOM.getDocument({ pierce: true }) already inlines non-OOPIF same-origin child frames
    // into top; only top and OOPIF frames are separately snapshotted and resolved here.
    const cdp_frames = frames.filter((f) => f.frameId === top.frameId || ("oopif" in f && f.oopif));
    return resolve_frame_snapshots(cdp_frames.map((f) => ({ frame_id: f.frameId, parent_id: "parentId" in f && typeof f.parentId === "string" ? f.parentId : undefined, depth: f.depth })), inspections);
  }

  /** Browser-side CDP CSS check for -webkit-text-security so lying page JS cannot hide stylesheet-masked inputs. */
  private async snapshot_has_css_text_security(
    h: BrowserHandle,
    sessionId: string,
    inspected: SnapshotInspection,
    timeout_ms: number,
  ): Promise<boolean> {
    if (!inspected.has_stylesheet || !inspected.text_input_node_ids?.length) return false;
    try {
      if (!this.css_tracking_sessions.has(sessionId)) {
        await h.client.send("CSS.enable", {}, sessionId, timeout_ms);
        this.css_tracking_sessions.add(sessionId);
      }
      for (const nodeId of inspected.text_input_node_ids) {
        const res = await h.client.send<{ computedStyle?: Array<{ name: string; value: string }> }>(
          "CSS.getComputedStyleForNode",
          { nodeId },
          sessionId,
          timeout_ms,
        );
        const prop = res?.computedStyle?.find((p) => p.name === "-webkit-text-security");
        const val = (prop?.value ?? "").trim().toLowerCase();
        if (val && val !== "none") return true;
      }
    } catch {
      // If CSS domain is unavailable on a mock or restricted session, fall back to the DOM snapshot result.
    }
    return false;
  }

  private async enable_dom_tracking(h: BrowserHandle, sessionId: string): Promise<void> {
    if (this.dom_tracking_sessions.has(sessionId)) return;
    try {
      await h.client.send("DOM.enable", {}, sessionId);
      this.dom_tracking_sessions.add(sessionId);
    } catch {
      // Without DOM events a later baseline cannot be trusted; dialogs then fail closed.
    }
  }

  private background_privacy = new Map<string, {
    h: BrowserHandle;
    timer?: ReturnType<typeof setTimeout>;
    first_change: number;
    last_started: number;
    min_interval: number;
    running: boolean;
    again: boolean;
  }>();
  private background_frame_owners = new WeakMap<object, Map<string, string>>();
  private background_session_owners = new WeakMap<object, Map<string, string>>();
  private firefox_change_notifications = new WeakSet<object>();

  private clear_background_privacy(tid: string): void {
    const state = this.background_privacy.get(tid);
    if (state?.timer) clearTimeout(state.timer);
    this.background_privacy.delete(tid);
  }

  private note_background_privacy_event(h: BrowserHandle, browserKey: BrowserKey, method: string, params: any, sessionId: string): void {
    let relevant = method === "DOM.shadowRootPushed" || method === "DOM.childNodeInserted" ||
      method === "DOM.childNodeCountUpdated" || method === "DOM.documentUpdated" ||
      method === "Page.domContentEventFired" || method === "Page.loadEventFired" || method === "BCM.pageChanged";
    if (method === "DOM.attributeModified") {
      const name = String(params?.name ?? "").toLowerCase();
      relevant = name === "type" || name === "autocomplete" || name === "style" || name === "class" || name === "disabled";
    } else if (method === "DOM.attributeRemoved") {
      const name = String(params?.name ?? "").toLowerCase();
      relevant = name === "type" || name === "disabled" || name === "style";
    }
    if (!relevant) return;
    if (method === "DOM.childNodeInserted" && params?.node && ![1, 9, 11].includes(Number(params.node.nodeType))) return;
    const tid = this.sessionToTarget.get(browserKey + ":" + sessionId) ??
      this.background_session_owners.get(h.client)?.get(sessionId);
    if (tid && this.ownership.isOwned(tid)) this.schedule_background_privacy(h, tid);
  }

  /** BCM-CR-042: inspect changed pages before the AI asks, without starving continuously changing pages. */
  private schedule_background_privacy(h: BrowserHandle, tid: string): void {
    let state = this.background_privacy.get(tid);
    if (!state) {
      state = { h, first_change: 0, last_started: 0, min_interval: 300, running: false, again: false };
      this.background_privacy.set(tid, state);
    }
    const st = state;
    st.h = h;
    const current_lock = this.privacyLocks.get(tid);
    if (this.is_locked_on_current_document(tid, current_lock)) return;
    if (st.running) {
      st.again = true;
      return;
    }
    const now = Date.now();
    if (!st.timer) st.first_change = now;
    else clearTimeout(st.timer);
    const at = Math.max(Math.min(now + 150, st.first_change + 1000), st.last_started + st.min_interval);
    st.timer = setTimeout(() => {
      st.timer = undefined;
      void this.run_background_privacy(tid, st);
    }, Math.max(0, at - now));
    st.timer.unref?.();
  }

  private async run_background_privacy(
    tid: string,
    st: NonNullable<ReturnType<typeof this.background_privacy.get>>,
  ): Promise<void> {
    const h = st.h;
    const sessionId = this.sessions.get(tid);
    if (!sessionId || this.background_privacy.get(tid) !== st) {
      if (this.background_privacy.get(tid) === st) this.clear_background_privacy(tid);
      return;
    }
    const o = this.observations.get(tid);
    if (o?.dialog || o?.crashed) return;
    st.running = true;
    st.again = false;
    st.last_started = Date.now();
    const doc_id = this.field_history.current_document_id(tid);
    const committed = this.committed_doc_seq.get(tid) ?? 0;
    try {
      if (!this.isBidi(h)) await this.enable_dom_tracking(h, sessionId);
      const result = await this.read_browser_snapshot_privacy(h, tid, sessionId);
      if (result === "sensitive" && this.sessions.get(tid) === sessionId &&
          this.field_history.current_document_id(tid) === doc_id &&
          (this.committed_doc_seq.get(tid) ?? 0) === committed) {
        const url = await this.getTargetUrl(h, tid).catch(() => undefined);
        if (this.field_history.current_document_id(tid) === doc_id &&
            (this.committed_doc_seq.get(tid) ?? 0) === committed &&
            !this.is_locked_on_current_document(tid, this.privacyLocks.get(tid))) {
          await this.engagePrivacyLock(h, tid, sessionId, "password-field", url, committed, true);
        }
      }
    } catch {
      // The next change or on-demand privacy check retries; on-demand checks fail closed.
    } finally {
      st.running = false;
      // Give large pages time proportional to the cost of their snapshot.
      st.min_interval = Math.max(300, (Date.now() - st.last_started) * 4);
      if (st.again && this.background_privacy.get(tid) === st) {
        st.again = false;
        this.schedule_background_privacy(h, tid);
      }
    }
  }

  private async ensure_firefox_change_notifications(h: BrowserHandle, sessionId: string): Promise<void> {
    if (this.firefox_change_notifications.has(h)) return;
    await h.client.send("BCM.firefoxChangeNotifications", {}, sessionId);
    this.firefox_change_notifications.add(h);
  }

  /** AG-INC-048: a CDP DOM event after the clean baseline invalidates it when it could add a sensitive field. */
  private note_dom_mutation(tid: string, method: string, params: any): void {
    if (method === "DOM.documentUpdated") {
      this.snapshot_document_updates.set(tid, (this.snapshot_document_updates.get(tid) ?? 0) + 1);
    }
    const baseline = this.dom_baseline.get(tid);
    if (!baseline) return;
    baseline.gen += 1;
    if (method === "DOM.documentUpdated") {
      baseline.verified = false;
      baseline.dirty = true;
      return;
    }
    if (dom_mutation_may_be_sensitive(method, params)) baseline.dirty = true;
  }

  private chromium_dialog_baseline_clean(tid: string): boolean {
    const baseline = this.dom_baseline.get(tid);
    return Boolean(baseline?.verified) && !baseline?.dirty;
  }

  /**
   * AG-INC-048: take a browser-side CDP DOM snapshot (pierce includes open and closed shadow roots and
   * same-origin child documents) and mark it as the clean baseline only if it is clean, no child frame is
   * unchecked or out of process, and no mutation arrived while the snapshot was taken.
   */
  private async refresh_dom_baseline(h: BrowserHandle, tid: string, sessionId: string): Promise<void> {
    if (this.observations.get(tid)?.dialog) return;
    await this.enable_dom_tracking(h, sessionId);
    const baseline = this.dom_baseline.get(tid) ?? { verified: false, dirty: true, gen: 0 };
    this.dom_baseline.set(tid, baseline);
    const gen_at_start = baseline.gen;
    let result: "clean" | "sensitive" | "unverified" = "unverified";
    try {
      if (!this.dom_tracking_sessions.has(sessionId)) throw new Error("dom tracking unavailable");
      const doc = await h.client.send<{ root?: unknown }>("DOM.getDocument", { depth: -1, pierce: true }, sessionId, 5000);
      result = scan_privacy_snapshot(doc?.root);
      if (result === "clean") {
        const tree = await this.frameTree(h, sessionId);
        if (!tree.length) result = "unverified";
        // Out-of-process frames report mutations on their own session after the dialog event; fail closed.
        if (tree.some((f) => f.oopif)) result = "unverified";
        if ((this.unchecked_frames.get(tid)?.size ?? 0) > 0) result = "unverified";
      }
    } catch {
      result = "unverified";
    }
    if (baseline.gen !== gen_at_start && result === "clean") {
      // A mutation landed while snapshotting; keep the previous state unless it was already dirty.
      if (!baseline.verified) baseline.dirty = true;
      return;
    }
    baseline.verified = result === "clean";
    baseline.dirty = result !== "clean";
  }

  /** Enforce both tab ownership and privacy stand-off before any content-reading or input tool runs. */
  private async requireInteractiveOwned(
    targetId: string | undefined,
    action: string,
  ): Promise<{ h: BrowserHandle; targetId: string; sessionId: string; browserKey: BrowserKey }> {
    const ctx = await this.requireOwned(targetId, action);
    // AG-CR-023: a crashed renderer never answers page commands; fail fast with a clear report.
    if (this.observations.get(ctx.targetId)?.crashed) throw new TabCrashedError(ctx.targetId, action);
    const p = await this.reconcilePrivacy(ctx.h, ctx.targetId, ctx.sessionId);
    if (p.locked) {
      throw new PrivacyStandOffError(ctx.targetId, p.reason ?? "auth-url", action, p.lockedUrl ?? this.ownership.get(ctx.targetId)?.url);
    }
    return ctx;
  }

  /** Wait for the user to finish signing in / passing Turnstile and navigate away from a sensitive page. */
  async waitForPrivacyRelease(
    targetId?: string,
    opts: { timeoutMs?: number; pollMs?: number } = {},
  ): Promise<Record<string, unknown>> {
    const { h, targetId: id, sessionId, browserKey } = await this.requireOwned(targetId, "wait for privacy release on");
    const timeoutMs = Math.max(1000, Math.min(opts.timeoutMs ?? 240_000, 600_000));
    const pollMs = Math.max(100, Math.min(opts.pollMs ?? 500, 5000));
    const started = Date.now();

    let state = await this.reconcilePrivacy(h, id, sessionId);
    if (!state.locked) {
      const info = (await this.liveTargets(h)).find((t) => t.targetId === id);
      return {
        targetId: id,
        released: true,
        wasLocked: false,
        url: info?.url,
        title: stripCompanionPrefix(info?.title ?? "", this.stripLabels(this.tabLabel(id))),
        waitedMs: 0,
      };
    }

    const deadline = started + timeoutMs;
    while (Date.now() < deadline) {
      await sleep(pollMs);
      const curUrl = await this.getTargetUrl(h, id);
      // M2: Poll ONLY safe document/URL metadata while still on the locked document or on a sensitive URL.
      if (this.is_locked_on_current_document(id, state, curUrl) || detectSensitiveUrl(curUrl)) {
        continue;
      }
      // URL changed to a non-sensitive URL — wait briefly for load, then run boolean-only DOM verification.
      await this.waitForLoad(h, browserKey, id, 5000, curUrl).catch(() => undefined);
      state = await this.reconcilePrivacy(h, id, sessionId, { forceDomCheck: true });
      if (!state.locked) {
        const info = (await this.liveTargets(h)).find((t) => t.targetId === id);
        if (info?.url) this.ownership.update(id, { url: info.url });
        return {
          targetId: id,
          released: true,
          wasLocked: true,
          url: info?.url ?? curUrl,
          title: stripCompanionPrefix(info?.title ?? "", this.stripLabels(this.tabLabel(id))),
          waitedMs: Date.now() - started,
        };
      }
    }

    return {
      targetId: id,
      released: false,
      timedOut: true,
      privacyLocked: true,
      privacyReason: state.reason,
      ...(human_check_message(state.reason, state.lockedUrl ?? this.ownership.get(id)?.url)
        ? { privacy_message: human_check_message(state.reason, state.lockedUrl ?? this.ownership.get(id)?.url) }
        : {}),
      waitedMs: Date.now() - started,
    };
  }

  /** Explicitly start/stop a persistent animated working session on an owned tab (no flicker across rapid actions). */
  async setTabWorking(targetId: string | undefined, active: boolean): Promise<Record<string, unknown>> {
    if (active) {
      const { h, targetId: id, sessionId } = await this.requireInteractiveOwned(targetId, "mark as working");
      const tag = this.ownership.get(id)?.tag;
      this.workingTabs.add(id);
      await this.setWorkingIndicator(h, sessionId, tag, true, id);
      await this.borderHold(h, sessionId, true);
      return { targetId: id, working: true };
    }
    const { h, targetId: id, sessionId } = await this.requireOwned(targetId, "clear working state on");
    this.workingTabs.delete(id);
    const locked = this.privacyLocks.get(id)?.locked;
    if (!locked) {
      const tag = this.ownership.get(id)?.tag;
      await this.setWorkingIndicator(h, sessionId, tag, false, id);
      await this.borderHold(h, sessionId, false);
    } else {
      await this.borderHideNow(h, sessionId);
    }
    return { targetId: id, working: false, privacyLocked: Boolean(locked) };
  }

  /** Wrap an active operation with the animated hourglass working indicator unless already persistently working. */
  private async withWorkingTitle<T>(h: BrowserHandle, targetId: string, sessionId: string, fn: () => Promise<T>): Promise<T> {
    const tag = this.ownership.get(targetId)?.tag;
    const persistent = this.workingTabs.has(targetId);
    if (!persistent && !this.dialogBlocking(sessionId, targetId)) await this.setWorkingIndicator(h, sessionId, tag, true, targetId);
    try {
      return await fn();
    } finally {
      // AG-INC-046: always run the stop path (unless persistent / dialog). setWorkingIndicator checks the
      // live URL and lock, and the stop script never adds a prefix to a document BCM did not label.
      if (!persistent && !this.dialogBlocking(sessionId, targetId)) {
        await this.setWorkingIndicator(h, sessionId, tag, false, targetId);
      }
    }
  }

  // ---------- visible bot mouse cursor ----------

  /**
   * Cursor badge label for the current call:
   * per-call agentName > per-tab agentName (open_tab) > launch_browser session agentName >
   * X-Agent-Name header > MCP clientInfo.name > --agent-name / BCM_AGENT_NAME > custom --label > "Agent".
   */
  cursorLabel(targetId?: string): string {
    const call = agentCallStore.getStore();
    const tabName = targetId ? this.tabAgentNames.get(targetId) : undefined;
    return pickAgentLabel({
      paramName: call?.paramName ?? tabName ?? call?.sessionParamName,
      headerName: call?.headerName,
      clientInfoName: call?.clientInfoName,
      configName: this.config.agentName,
      fallback: this.config.label !== DEFAULT_LABEL ? this.config.label : DEFAULT_AGENT_LABEL,
    });
  }

  /**
   * Tab title / Tab Group label: an explicitly configured --label / BROWSER_COMPANION_LABEL always wins;
   * otherwise the resolved calling-agent brand (falling back to "Agent").
   */
  tabLabel(targetId?: string): string {
    if (this.config.labelExplicit) return this.config.label;
    return this.cursorLabel(targetId);
  }

  /**
   * AG-CR-119: icon for a resolved agent label. The custom PNG applies only to the configured --agent-name
   * brand, or, when no agent name is configured, to the fallback label ("Agent" or a custom --label).
   */
  private agent_icon_for(label: string) {
    const configured = resolveAgentBrand(this.config.agentName);
    const fallback = this.config.label !== DEFAULT_LABEL ? this.config.label : DEFAULT_AGENT_LABEL;
    return resolve_agent_icon(label, this.agent_icon_override, configured ?? fallback);
  }

  /** Labels whose leading title prefix must be stripped: the current one, the configured one, and any applied earlier. */
  private stripLabels(current: string): string[] {
    return [...new Set([current, this.config.label, ...this.appliedTitleLabels])];
  }

  private titleLabelFor(targetId: string): string {
    const label = this.tabLabel(targetId);
    this.appliedTitleLabels.add(label);
    return label;
  }

  private previousTitleLabels(current: string): string[] {
    return this.stripLabels(current).filter((l) => l !== current);
  }

  /** Remember a per-tab cursor label override (open_tab agentName). Ignored if it resolves to nothing. */
  setTabAgentName(targetId: string, raw: string | undefined): void {
    if (raw !== undefined && resolveAgentBrand(raw)) this.tabAgentNames.set(targetId, raw);
  }

  private async cursorMove(
    h: BrowserHandle,
    sessionId: string,
    x: number,
    y: number,
    autoFade = true,
    ctx?: { browserKey: BrowserKey; targetId: string },
  ): Promise<void> {
    if (this.dialogBlocking(sessionId, ctx?.targetId)) return;
    const label = this.cursorLabel(ctx?.targetId);
    const script = `(() => { (${ensureBotCursorScript(label)}); (${agent_icon_script(this.agent_icon_for(label), "cursor")}); return Boolean(window.__bcmCursor && (window.__bcmCursor.move(${x}, ${y}, ${autoFade ? "true" : "false"}), true)); })()`;
    await this.evaluateOverlay(h, sessionId, script, ctx);
  }

  private async cursorPress(
    h: BrowserHandle,
    sessionId: string,
    x: number,
    y: number,
    down: boolean,
    ctx?: { browserKey: BrowserKey; targetId: string },
  ): Promise<void> {
    const label = this.cursorLabel(ctx?.targetId);
    const script = `(() => { (${ensureBotCursorScript(label)}); (${agent_icon_script(this.agent_icon_for(label), "cursor")}); return Boolean(window.__bcmCursor && (window.__bcmCursor.press(${x}, ${y}, ${down ? "true" : "false"}), true)); })()`;
    if (this.dialogBlocking(sessionId, ctx?.targetId)) return;
    await this.evaluateOverlay(h, sessionId, script, ctx);
  }

  /** AG-CR-025: while a JavaScript dialog is open, page scripts hang until it is handled. */
  private dialogBlocking(sessionId?: string, targetId?: string): boolean {
    if (targetId && this.observations.get(targetId)?.dialog) return true;
    if (sessionId) {
      for (const [tid, sid] of this.sessions) if (sid === sessionId && this.observations.get(tid)?.dialog) return true;
    }
    return false;
  }

  private async cursorHide(
    h: BrowserHandle,
    sessionId: string,
    ctx?: { browserKey: BrowserKey; targetId: string },
  ): Promise<void> {
    await this.evaluateOverlay(h, sessionId, "window.__bcmCursor && window.__bcmCursor.hide()", ctx);
  }

  async hideCursor(targetId?: string): Promise<Record<string, unknown>> {
    const { h, targetId: id, sessionId } = await this.requireOwned(targetId, "hide cursor in");
    await this.cursorHide(h, sessionId);
    return { targetId: id, cursorHidden: true };
  }

  // ---------- bundled MV3 Tab Groups extension ----------

  private readonly extensionLoadTried = new WeakSet<object>();

  /**
   * Load the bundled helper extension over CDP when it is not running. Google Chrome ignores the
   * --load-extension switch, so this is how the helper gets into the dedicated companion profile.
   */
  private async loadBundledExtension(h: BrowserHandle): Promise<void> {
    if (this.extensionLoadTried.has(h.client)) return;
    this.extensionLoadTried.add(h.client);
    const dir = bundledExtensionDir();
    if (!dir) return;
    try {
      await h.client.send("Extensions.loadUnpacked", { path: dir });
    } catch {
      // Not supported by this browser: callers fall back as before.
    }
  }

  private async extensionWorkerSession(h: BrowserHandle, browserKey: BrowserKey): Promise<string | undefined> {
    if (!this.config.tabGroups || h.protocol === "bidi" || h.client.protocol === "bidi") return undefined;
    const found = await this.findExtensionWorkerSession(h, browserKey);
    if (found) return found;
    await this.loadBundledExtension(h);
    return this.findExtensionWorkerSession(h, browserKey);
  }

  private async findExtensionWorkerSession(h: BrowserHandle, browserKey: BrowserKey): Promise<string | undefined> {
    const cached = this.extWorkerSessions.get(browserKey);
    if (cached) {
      const live = await this.liveTargets(h);
      if (live.some((t) => t.targetId === cached.targetId)) {
        return cached.sessionId;
      }
      this.extWorkerSessions.delete(browserKey);
    }
    const deadline = Date.now() + 2000;
    while (Date.now() < deadline) {
      const live = await this.liveTargets(h);
      // Several extensions can have a background.js worker; check each one for the companion marker.
      const workers = live.filter((t) => t.type === "service_worker" && t.url.startsWith("chrome-extension://") && t.url.endsWith("/background.js"));
      for (const sw of workers) {
        try {
          const { sessionId } = await h.client.send<{ sessionId: string }>("Target.attachToTarget", { targetId: sw.targetId, flatten: true });
          const ok = await this.evaluate<boolean>(h, sessionId, 'typeof globalThis.__browserCompanion === "object"');
          if (ok) {
            this.extWorkerSessions.set(browserKey, { targetId: sw.targetId, sessionId });
            return sessionId;
          }
        } catch { /* retry briefly */ }
      }
      await sleep(100);
    }
    return undefined;
  }

  private async assignTabGroup(
    h: BrowserHandle,
    browserKey: BrowserKey,
    opts: { tabId?: number; url: string; title?: string; tag?: string; targetId?: string },
  ): Promise<{ grouped: boolean; tabId?: number; windowId?: number; groupId?: number; title?: string; color?: string; reason?: string }> {
    if (!this.config.tabGroups) return { grouped: false, reason: "disabled" };
    if (h.protocol === "bidi" || h.client.protocol === "bidi") return { grouped: false, reason: "unsupported-browser" };
    const swSession = await this.extensionWorkerSession(h, browserKey);
    if (!swSession) return { grouped: false, reason: "extension-not-loaded" };
    const payload = {
      tabId: opts.tabId,
      url: opts.url,
      title: opts.title,
      groupTitle: formatGroupTitle(this.tabLabel(opts.targetId), opts.tag),
      color: this.config.groupColor,
    };
    try {
      return await this.evaluate(
        h,
        swSession,
        "globalThis.__browserCompanion.assignTabToGroup(" + JSON.stringify(payload) + ")",
      );
    } catch {
      this.extWorkerSessions.delete(browserKey);
      return { grouped: false, reason: "extension-error" };
    }
  }

  /** Close any unclaimed initial starter about:blank target created by fresh browser launch. */
  private async cleanupStarterWindows(mgr: BrowserManager, h: BrowserHandle, excludeTargetId: string): Promise<string[]> {
    const starterIds = mgr.getStarterTargetIds();
    if (!starterIds.length) return [];
    const live = await this.liveTargets(h);
    const closed: string[] = [];
    const toForget: string[] = [];
    for (const sid of starterIds) {
      if (sid === excludeTargetId) { toForget.push(sid); continue; }
      if (this.ownership.isOwned(sid)) { toForget.push(sid); continue; }
      const info = live.find((t) => t.targetId === sid && t.type === "page");
      if (!info) { toForget.push(sid); continue; }
      if (STARTER_URLS.has(info.url || "")) {
        try {
          await h.client.send("Target.closeTarget", { targetId: sid });
          closed.push(sid);
        } catch { /* ignore */ }
      }
      toForget.push(sid);
    }
    if (toForget.length) mgr.clearStarterTargetIds(toForget);
    return closed;
  }

  /** Calling agent label for window ownership (same resolution as the cursor badge, without a per-tab override). */
  private callingAgentLabel(paramName?: string): string {
    const call = agentCallStore.getStore();
    return pickAgentLabel({
      paramName: paramName ?? call?.paramName ?? call?.sessionParamName,
      headerName: call?.headerName,
      clientInfoName: call?.clientInfoName,
      configName: this.config.agentName,
      fallback: this.config.label !== DEFAULT_LABEL ? this.config.label : DEFAULT_AGENT_LABEL,
    });
  }

  /**
   * windowTargetId: the named tab must be owned, and its window must be a window the calling agent opened
   * (a windowRoot tab recorded for that owner), and must hold no tab that the companion does not own.
   */
  private async assertOwnedWindowOfCaller(h: BrowserHandle, windowTargetId: string, owner: string): Promise<void> {
    this.ownership.assertOwned(windowTargetId, "open a tab in its window");
    const winId = await this.windowIdOf(h, windowTargetId).catch(() => undefined);
    if (winId === undefined) throw new Error(`Cannot resolve the window of owned tab ${windowTargetId}.`);
    const live = (await this.liveTargets(h)).filter((t) => t.type === "page");
    const inWindow: string[] = [];
    for (const t of live) {
      const w = await this.windowIdOf(h, t.targetId).catch(() => undefined);
      if (w !== undefined && String(w) === String(winId)) inWindow.push(t.targetId);
    }
    const unowned = inWindow.filter((id) => !this.ownership.isOwned(id));
    if (unowned.length) {
      throw new Error(`Refusing to add a tab to the window of ${windowTargetId}: it holds tab(s) the companion does not own.`);
    }
    const roots = inWindow.map((id) => this.ownership.get(id)).filter((t) => t?.windowRoot);
    const root = roots.find((t) => t?.targetId === windowTargetId) ?? roots[0];
    if (!root) {
      throw new Error(`Refusing to add a tab to the window of ${windowTargetId}: it is not a window opened by open_tab as a new window.`);
    }
    if ((root.owner ?? owner) !== owner) {
      throw new Error(`Refusing to add a tab to the window of ${windowTargetId}: that window is owned by another agent (${root.owner}).`);
    }
  }

  /** Create a tab inside the owned window holding joinTargetId, via the bundled extension (Chromium only). */
  private async createTabInOwnedWindow(h: BrowserHandle, joinTargetId: string, url: string, wantForeground: boolean): Promise<string> {
    const browserKey = this.tryPrimaryBrowserKey() ?? "custom";
    const winId = await this.windowIdOf(h, joinTargetId);
    const sw = await this.extensionWorkerSession(h, browserKey).catch(() => undefined);
    if (!sw || typeof winId !== "number") {
      throw new Error("Adding a tab to an owned window needs the bundled Chromium helper extension, which is not available here. Open a new window instead.");
    }
    // The extension addresses windows by its own ids; map through the tab URL/window match.
    const before = new Set((await this.liveTargets(h)).filter((t) => t.type === "page").map((t) => t.targetId));
    const joinInfo = (await this.liveTargets(h)).find((t) => t.targetId === joinTargetId);
    const extWin = await this.evaluate<number | undefined>(
      h, sw,
      "chrome.tabs.query({}).then(ts => { const m = ts.find(t => (t.url || t.pendingUrl || '') === " + JSON.stringify(joinInfo?.url ?? "") + "); return m ? m.windowId : undefined; })",
    ).catch(() => undefined);
    if (typeof extWin !== "number") throw new Error(`Could not find the window of owned tab ${joinTargetId} in the helper extension.`);
    await this.evaluate(
      h, sw,
      "globalThis.__browserCompanion.createTabInWindow(" + JSON.stringify({ windowId: extWin, url, active: wantForeground }) + ")",
    );
    const deadline = Date.now() + 5000;
    while (Date.now() < deadline) {
      const pages = (await this.liveTargets(h)).filter((t) => t.type === "page" && !before.has(t.targetId));
      for (const p of pages) {
        const w = await this.windowIdOf(h, p.targetId).catch(() => undefined);
        if (w !== undefined && String(w) === String(winId)) return p.targetId;
      }
      await sleep(50);
    }
    throw new Error(`The new tab did not appear in the owned window of ${joinTargetId}.`);
  }

  /**
   * Confirm that the tab (and, for a new window, its window) really exists before reporting success.
   * A result is only `opened: true` when the target is live and its window id could be read.
   */
  private async confirmOpened(
    h: BrowserHandle,
    targetId: string,
    newWindow: boolean,
    beforeIds: Set<string>,
  ): Promise<{ opened: boolean; status: "opened" | "not_confirmed"; windowConfirmed: boolean; windowCreated: boolean; confirmedWindowId?: number | string; notConfirmedReason?: string }> {
    const live = (await this.liveTargets(h).catch(() => [])).find((t) => t.type === "page" && t.targetId === targetId);
    const winId = live ? await this.windowIdOf(h, targetId).catch(() => undefined) : undefined;
    if (!live) return { opened: false, status: "not_confirmed", windowConfirmed: false, windowCreated: false, notConfirmedReason: "target not found after open" };
    if (winId === undefined) return { opened: false, status: "not_confirmed", windowConfirmed: false, windowCreated: false, notConfirmedReason: "window id could not be read" };
    let windowCreated = false;
    if (newWindow) {
      windowCreated = true;
      for (const t of (await this.liveTargets(h)).filter((t) => t.type === "page" && beforeIds.has(t.targetId))) {
        const w = await this.windowIdOf(h, t.targetId).catch(() => undefined);
        if (w !== undefined && String(w) === String(winId)) { windowCreated = false; break; }
      }
      if (!windowCreated) {
        return { opened: false, status: "not_confirmed", windowConfirmed: true, windowCreated: false, confirmedWindowId: winId, notConfirmedReason: "new window landed in an already open window" };
      }
    }
    return { opened: true, status: "opened", windowConfirmed: true, windowCreated, confirmedWindowId: winId };
  }

  /**
   * Resolve the browser instance to open a tab in.
   * When requestedBrowser is omitted, connects to the already-running primary browser.
   * When specified, validates allowlist + installation and launches on demand with an in-flight lock.
   */
  private async ensureBrowserForOpenTab(
    requestedBrowser?: string,
    opts: { useNewSlot?: boolean } = {},
  ): Promise<{ manager: BrowserManager; handle: BrowserHandle; browserKey: BrowserKey }> {
    if (!requestedBrowser) {
      if (opts.useNewSlot) {
        const { handle, browserKey } = await this.launchPrimaryBrowser({ useNewSlot: true });
        return { manager: this.browser, handle, browserKey };
      }
      const h = await this.conn();
      const browserKey = this.tryPrimaryBrowserKey() ?? "custom";
      return { manager: this.browser, handle: h, browserKey };
    }

    const key = normalizeBrowserKey(requestedBrowser);
    const allowed = this.getAllowedBrowsers();
    if (!allowed.includes(key)) {
      throw new Error(
        'Browser "' + key + '" is not allowed. Allowed browsers: ' + (allowed.join(", ") || "none") +
        ". Opt in with --allowed-browsers " + key + " (or --allowed-browsers all / BCM_ALLOWED_BROWSERS).",
      );
    }

    const inflight = this.launchingBrowsers.get(key);
    if (inflight) return inflight;

    const task = (async (): Promise<{ manager: BrowserManager; handle: BrowserHandle; browserKey: BrowserKey }> => {
      const primaryKey = this.tryPrimaryBrowserKey();
      if (key === primaryKey) {
        const { handle, browserKey } = await this.launchPrimaryBrowser({ useNewSlot: opts.useNewSlot, browser_key: key });
        return { manager: this.browser, handle, browserKey };
      }
      const info = this.detectBrowsersFn().find((b) => b.browser === key);
      if (!info?.installed || !info.executablePath) {
        throw new Error('Browser "' + key + '" is not installed on this machine. Run list_browsers to see installed browsers.');
      }
      const mgr = this.getOrCreateSecondaryManager(key, info.executablePath);
      const h = await mgr.launch({ useNewSlot: opts.useNewSlot, browser_key: key });
      this.ensureClientEventHooks(h, key);
      return { manager: mgr, handle: h, browserKey: key };
    })();

    this.launchingBrowsers.set(key, task);
    try {
      return await task;
    } finally {
      this.launchingBrowsers.delete(key);
    }
  }

  async openTab(opts: {
    url?: string;
    tag?: string;
    focus?: boolean;
    newWindow?: boolean;
    focusMode?: "foreground" | "background";
    browser?: string;
    /** Open as a tab inside the window that holds this owned tab (must be owned by the calling agent). */
    windowTargetId?: string;
    /** Per-call --tack opt-in: allow a plain tab in an already open window. */
    tack?: boolean;
    /** Calling agent label, used for window ownership. */
    agentName?: string;
    /** AG-REQ-005: optional window size/state applied to the opened tab's window. */
    width?: number;
    height?: number;
    windowState?: string;
    /** AG-INC-034: bypass verified 0.4.x legacy browser stop and launch on the next free profile slot. */
    useNewSlot?: boolean;
  }): Promise<Record<string, unknown>> {
    const url = opts.url === undefined || opts.url === "" ? "about:blank" : validateUrl(opts.url, this.config.allowUnsafeUrls);
    const { manager, handle: h, browserKey } = await this.ensureBrowserForOpenTab(opts.browser, { useNewSlot: opts.useNewSlot });
    const tack = Boolean(this.config.tack) || opts.tack === true;
    const owner = this.callingAgentLabel(opts.agentName);
    let joinTargetId: string | undefined;
    let newWindow: boolean;
    if (opts.windowTargetId) {
      // Join an existing window only when that window belongs to the calling agent.
      await this.assertOwnedWindowOfCaller(h, opts.windowTargetId, owner);
      joinTargetId = opts.windowTargetId;
      newWindow = false;
    } else if (opts.newWindow === true) {
      newWindow = true;
    } else if (tack) {
      // --tack opt-in keeps the legacy behaviour: a tab in the existing window unless newWindow was asked for.
      newWindow = false;
    } else {
      // Default isolation: never add a tab to a window that is already open; open a new window instead.
      // newWindow: false without --tack or windowTargetId is treated the same way.
      newWindow = true;
    }
    opts = { ...opts, newWindow };
    const focusMode: "foreground" | "background" = opts.focusMode ?? (opts.focus ? "foreground" : "background");
    const wantForeground = focusMode === "foreground";
    let targetId: string | undefined;
    let extWindowId: number | undefined;
    let extTabId: number | undefined;
    let cdpWindowId: number | string | undefined;
    let beforeIdsForWindow = new Set<string>();
    // Preferred: place new background windows at the bottom of the stack and keep them there.
    // Fallback when the OS helper cannot control stacking: minimise the window.
    const behind = (await this.keep_windows_behind_os_fn(h.pid, wantForeground ? 0 : 10_000, { platform: this.platform, env: this.env })) && !wantForeground;

    // AG-INC-027: create on about:blank first, attach session + Runtime/Log capture, and THEN
    // navigate to the target URL so console messages logged during initial page load are captured.
    const initialUrl = "about:blank";
    if (opts.newWindow) {
      beforeIdsForWindow = new Set((await this.liveTargets(h)).filter((t) => t.type === "page").map((t) => t.targetId));
      const swSession = await this.extensionWorkerSession(h, browserKey);
      if (swSession) {
        try {
          const created = await this.evaluate<{ windowId?: number; tabId?: number }>(
            h, swSession, "globalThis.__browserCompanion.createWindow(" + JSON.stringify({ url: initialUrl, focused: wantForeground }) + ")"
          );
          extWindowId = created?.windowId;
          extTabId = created?.tabId;
          const deadline = Date.now() + 5000;
          while (Date.now() < deadline && !targetId) {
            const pages = (await this.liveTargets(h)).filter((t) => t.type === "page" && !beforeIdsForWindow.has(t.targetId));
            if (pages.length) {
              const exact = pages.find((p) => p.url === initialUrl || p.url.startsWith(initialUrl));
              targetId = (exact ?? pages[pages.length - 1]).targetId;
              break;
            }
            await sleep(50);
          }
        } catch { /* fall back to CDP Target.createTarget */ }
      }
      if (!targetId) {
        const r = await h.client.send<{ targetId: string }>("Target.createTarget", { url: initialUrl, newWindow: true, background: !wantForeground });
        targetId = r.targetId;
        if (!wantForeground && !behind) {
          cdpWindowId = await this.minimizeTargetWindow(h, targetId, beforeIdsForWindow);
        }
      } else if (!wantForeground && !behind) {
        // Extension-created background window: apply the same Wayland-safe minimize.
        cdpWindowId = await this.minimizeTargetWindow(h, targetId, beforeIdsForWindow);
      }
    } else if (joinTargetId) {
      targetId = await this.createTabInOwnedWindow(h, joinTargetId, initialUrl, wantForeground);
    } else {
      const r = await h.client.send<{ targetId: string }>("Target.createTarget", { url: initialUrl, background: !wantForeground });
      targetId = r.targetId;
    }

    // AG-INC-047: on GNOME Wayland, activate a newly created foreground window immediately rather
    // than waiting for page load (up to 15s), which otherwise leaves "Window is ready" + dock shake.
    if (wantForeground && opts.newWindow && !h.headless && isLinuxWayland(this.platform, this.env)) {
      await this.raiseWindowOsFn({
        pid: h.pid,
        browserKey,
        privacyLocked: false,
        skipNotify: true,
        platform: this.platform,
        env: this.env,
      }).catch(() => undefined);
    }

    const tab: OwnedTab = { targetId, tag: opts.tag, url, openedAt: new Date().toISOString(), browser: browserKey, owner, ...(newWindow ? { windowRoot: true } : {}) };
    this.ownership.add(tab);
    this.syncOwnedTargetsToState(browserKey, this.tryPrimaryBrowserKey() ?? "custom");

    // Attach and enable Runtime/Network/BiDi observation BEFORE navigating to the target URL.
    let sessionId: string | undefined;
    let navWarning: string | undefined;
    let navTimedOut = false;
    let didStarterCleanup = false;
    let didReminimize = false;
    let didReleaseBehind = false;
    let didPrivacyAndLabel = false;
    let privacy: PrivacyState = { locked: false };
    let labeledTitle: string | undefined;

    try {
      sessionId = await this.session(h, browserKey, targetId);
      if (url !== "about:blank") {
        try {
          // AG-INC-031: bound Page.navigate at ~5s and catch ONLY that timeout so slow sites
          // don't trip CDP_UNREACHABLE or skip clean-up. Closed connections still throw.
          const navRes = await h.client.send<{ errorText?: string }>("Page.navigate", { url }, sessionId, 5_000);
          if (navRes?.errorText && navRes.errorText !== "net::ERR_ABORTED") {
            navWarning = `Navigation warning: ${navRes.errorText}`;
          }
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          const isNavTimeout = /(?:CDP|BiDi)\s+Page\.navigate\s+timed out/i.test(msg);
          if (isNavTimeout && !h.client.isClosed) {
            navTimedOut = true;
          } else {
            throw err;
          }
        }
      }

      // Clean up any initial empty starter about:blank window now that our real tab/window exists.
      didStarterCleanup = true;
      await this.cleanupStarterWindows(manager, h, targetId).catch(() => undefined);

      await this.waitForLoad(h, browserKey, targetId, 15_000, url).catch(() => undefined);

      if (opts.newWindow && !wantForeground && cdpWindowId !== undefined) {
        didReminimize = true;
        await this.reminimizeBackgroundWindow(h, targetId, cdpWindowId, beforeIdsForWindow).catch(() => undefined);
      }
      if (wantForeground) {
        await h.client.send("Target.activateTarget", { targetId }).catch(() => undefined);
        await h.client.send("Page.bringToFront", {}, sessionId).catch(() => undefined);
      }

      if (behind) {
        didReleaseBehind = true;
        await this.keep_windows_behind_os_fn(h.pid, 0, { platform: this.platform, env: this.env }).catch(() => undefined);
      }

      // Check privacy stand-off immediately after load before returning.
      didPrivacyAndLabel = true;
      privacy = await this.reconcilePrivacy(h, targetId, sessionId, { forceDomCheck: true, navComplete: true });
      if (!privacy.locked) {
        labeledTitle = await this.setTabTitle(h, sessionId, opts.tag, false, { browserKey, targetId });
      }
    } finally {
      // AG-INC-031: mandatory clean-up always runs; each step catches its own errors so
      // clean-up can never mask an original connection error.
      if (!didStarterCleanup) {
        await this.cleanupStarterWindows(manager, h, targetId).catch(() => undefined);
      }
      if (!didReminimize && opts.newWindow && !wantForeground && cdpWindowId !== undefined) {
        await this.reminimizeBackgroundWindow(h, targetId, cdpWindowId, beforeIdsForWindow).catch(() => undefined);
      }
      if (!didReleaseBehind && behind) {
        await this.keep_windows_behind_os_fn(h.pid, 0, { platform: this.platform, env: this.env }).catch(() => undefined);
      }
      if (!didPrivacyAndLabel && sessionId && !h.client.isClosed) {
        try {
          privacy = await this.reconcilePrivacy(h, targetId, sessionId, { forceDomCheck: true, navComplete: true });
          if (!privacy.locked) {
            labeledTitle = await this.setTabTitle(h, sessionId, opts.tag, false, { browserKey, targetId });
          }
        } catch { /* ignore */ }
      }
    }

    const info = (await this.liveTargets(h)).find((t) => t.targetId === targetId);
    const liveUrl = info?.url;
    // AG-INC-031: if the page has not committed yet (still about:blank), preserve the requested URL in ownership.
    const uncommitted = url !== "about:blank" && (!liveUrl || liveUrl === "about:blank");
    const finalUrl = uncommitted ? url : (liveUrl ?? url);
    if (info && !uncommitted) this.ownership.update(targetId, { url: finalUrl });
    const tabGroup = await this.assignTabGroup(h, browserKey, { tabId: extTabId, url: finalUrl, title: labeledTitle ?? info?.title, tag: opts.tag, targetId });
    const cleanTitle = stripCompanionPrefix(labeledTitle ?? info?.title ?? "", this.stripLabels(this.tabLabel(targetId)));
    // AG-INC-047: on GNOME Wayland the browser's own activation request (Target.activateTarget /
    // Page.bringToFront) is refused by focus-stealing prevention ("Window is ready" + dock shake),
    // so a foreground open asks the GNOME helper to activate the window. Background opens never do.
    let foreground_raise: OsRaiseResult | undefined;
    if (wantForeground && !h.headless && isLinuxWayland(this.platform, this.env)) {
      const is_locked = Boolean(privacy.locked);
      foreground_raise = await this.raiseWindowOsFn({
        pid: h.pid,
        browserKey,
        title: is_locked ? undefined : (labeledTitle ?? info?.title ?? undefined),
        privacyLocked: is_locked,
        skipNotify: true,
        platform: this.platform,
        env: this.env,
      }).catch((): OsRaiseResult => ({ attempted: false, raised: false, method: "protocol" }));
    }
    const confirmation = await this.confirmOpened(h, targetId, Boolean(newWindow), beforeIdsForWindow);
    let windowBounds: Record<string, unknown> | undefined;
    if (opts.width !== undefined || opts.height !== undefined || opts.windowState !== undefined) {
      try {
        windowBounds = await this.setWindowBounds(targetId, { width: opts.width, height: opts.height, windowState: opts.windowState });
      } catch (err) {
        windowBounds = { applied: false, error: (err as Error).message };
      }
    }
    let window_placement: "foreground" | "bottom_of_stack" | "minimized_fallback" | "existing_window";
    let background_fallback = false;
    const gnome_helper_status = isLinuxWayland(this.platform, this.env)
      ? await this.get_gnome_helper_status().catch(() => null)
      : null;
    const gnome_helper_warning =
      gnome_helper_status && gnome_helper_status.applicable && !gnome_helper_status.up_to_date && gnome_helper_status.installed_version > 0
        ? gnome_helper_status.upgrade_warning
        : undefined;
    let background_fallback_reason: string | undefined;
    if (!opts.newWindow) {
      window_placement = "existing_window";
    } else if (wantForeground) {
      window_placement = "foreground";
    } else if (behind) {
      window_placement = "bottom_of_stack";
    } else {
      window_placement = "minimized_fallback";
      background_fallback = true;
      background_fallback_reason = isLinuxWayland(this.platform, this.env)
        ? "gnome_helper_unavailable"
        : "not_gnome_wayland";
    }
    return {
      targetId,
      ...confirmation,
      ...(windowBounds ? { windowBounds } : {}),
      owner,
      isolation: tack ? "tack" : "isolated",
      tack,
      browser: browserKey,
      tag: opts.tag,
      url: finalUrl,
      title: cleanTitle,
      labeledTitle: labeledTitle ?? info?.title ?? "",
      newWindow: Boolean(opts.newWindow),
      focusMode,
      window_placement,
      ...(foreground_raise ? { window_raised: foreground_raise.raised, raise_method: foreground_raise.method } : {}),
      ...(!wantForeground && Boolean(opts.newWindow) ? { background_fallback } : {}),
      ...(background_fallback_reason ? { background_fallback_reason } : {}),
      windowId: extWindowId ?? cdpWindowId ?? tabGroup.windowId,
      tabGroup,
      privacyLocked: privacy.locked,
      ...(privacy.reason ? { privacyReason: privacy.reason } : {}),
      ...(privacy.locked && human_check_message(privacy.reason, finalUrl) ? { privacy_message: human_check_message(privacy.reason, finalUrl) } : {}),
      ...(navWarning ? { warning: navWarning } : {}),
      ...(navTimedOut ? { loadPending: true } : {}),
      ...(gnome_helper_warning ? { gnome_helper_warning } : {}),
    };
  }

  async listOwnedTabs(opts: { browser?: string } = {}): Promise<Record<string, unknown>> {
    const filterKey = opts.browser ? normalizeBrowserKey(opts.browser) : undefined;
    const instances = await this.getRunningInstances();
    if (instances.length === 0) {
      throw new Error("Companion browser is not running. Call launch_browser first (or start it with browser-companion-launch).");
    }

    const primaryKey = this.tryPrimaryBrowserKey() ?? "custom";
    const instanceMap = new Map(instances.map((i) => [i.browserKey, i]));
    const liveByBrowser = new Map<BrowserKey, Map<string, { targetId: string; type: string; title: string; url: string }>>();
    for (const inst of instances) {
      const targets = await this.liveTargets(inst.handle);
      liveByBrowser.set(inst.browserKey, new Map(targets.filter((t) => t.type === "page").map((t) => [t.targetId, t])));
    }

    const owned = this.ownership.list();
    const tabs: Record<string, unknown>[] = [];
    const stale: string[] = [];

    for (const o of owned) {
      const tabBrowser: BrowserKey = o.browser ?? primaryKey;
      if (filterKey && tabBrowser !== filterKey) continue;
      const inst = instanceMap.get(tabBrowser);
      if (!inst) {
        continue;
      }
      const h = inst.handle;
      const live = liveByBrowser.get(tabBrowser)!;
      const info = live.get(o.targetId);
      if (info) {
        let lock = this.privacyLocks.get(o.targetId);
        const urlReason = detectSensitiveUrl(info.url);
        if (urlReason && (!lock?.locked || lock.lockedUrl !== info.url)) {
          try {
            const sid = await this.session(h, tabBrowser, o.targetId);
            lock = await this.engagePrivacyLock(h, o.targetId, sid, urlReason, info.url);
          } catch { /* metadata fallback below */ }
        } else if (!lock?.locked && info.url && info.url !== "about:blank" && this.privacyCheckedUrl.get(o.targetId) !== info.url) {
          try {
            const sid = await this.session(h, tabBrowser, o.targetId);
            lock = await this.reconcilePrivacy(h, o.targetId, sid);
          } catch { /* ignore */ }
        } else if (lock?.locked && !urlReason && !this.is_locked_on_current_document(o.targetId, lock, info.url)) {
          try {
            const sid = await this.session(h, tabBrowser, o.targetId);
            lock = await this.reconcilePrivacy(h, o.targetId, sid, { forceDomCheck: true });
          } catch { /* ignore */ }
        }
        const refreshedInfo = (await this.liveTargets(h)).find((t) => t.targetId === o.targetId) ?? info;
        const privacyLocked = Boolean(lock?.locked || urlReason);
        refreshedInfo.title = await this.fillMissingTitle(h, tabBrowser, refreshedInfo, privacyLocked);
        const privacyReason = lock?.reason ?? urlReason;
        tabs.push({
          targetId: o.targetId,
          browser: tabBrowser,
          tag: o.tag,
          url: info.url,
          title: stripCompanionPrefix(refreshedInfo.title, this.stripLabels(this.tabLabel(o.targetId))),
          labeledTitle: refreshedInfo.title,
          openedAt: o.openedAt,
          privacyLocked,
          ...(privacyReason ? { privacyReason } : {}),
        });
      } else {
        stale.push(o.targetId);
      }
    }

    if (stale.length) {
      this.ownership.remove(stale);
      for (const s of stale) {
        const sid = this.sessions.get(s);
        if (sid) {
          for (const key of instanceMap.keys()) this.sessionToTarget.delete(key + ":" + sid);
        }
        this.sessions.delete(s);
        this.workingTabs.delete(s);
        this.privacyLocks.delete(s);
        this.privacyCheckedUrl.delete(s);
      }
    }
    return { tabs, count: tabs.length };
  }

  private async requireOwned(
    targetId: string | undefined,
    action: string,
  ): Promise<{ h: BrowserHandle; targetId: string; sessionId: string; browserKey: BrowserKey }> {
    const primaryKey = this.tryPrimaryBrowserKey() ?? "custom";
    if (targetId) {
      const owned = this.ownership.assertOwned(targetId, action);
      const tabBrowser: BrowserKey = owned.browser ?? primaryKey;
      const mgr = this.getManagerForKey(tabBrowser);
      if (!mgr) {
        throw new Error("Companion browser (" + tabBrowser + ") is not running. Call launch_browser or open_tab first.");
      }
      const h = await mgr.connect();
      this.ensureClientEventHooks(h, tabBrowser);
      const live = new Set((await this.liveTargets(h)).filter((t) => t.type === "page").map((t) => t.targetId));
      if (!live.has(targetId)) {
        this.ownership.remove([targetId]);
        const sid = this.sessions.get(targetId);
        if (sid) this.sessionToTarget.delete(tabBrowser + ":" + sid);
        this.sessions.delete(targetId);
        this.privacyLocks.delete(targetId);
        throw new Error("Owned tab " + targetId + " is no longer open.");
      }
      return { h, targetId, sessionId: await this.session(h, tabBrowser, targetId), browserKey: tabBrowser };
    }

    const instances = await this.getRunningInstances();
    if (instances.length === 0) {
      throw new Error("Companion browser is not running. Call launch_browser first (or start it with browser-companion-launch).");
    }
    const owned = this.ownership.list();
    const liveMatches: Array<{ targetId: string; browserKey: BrowserKey; handle: BrowserHandle }> = [];
    for (const inst of instances) {
      const liveIds = new Set((await this.liveTargets(inst.handle)).filter((t) => t.type === "page").map((t) => t.targetId));
      for (const o of owned) {
        if ((o.browser ?? primaryKey) === inst.browserKey && liveIds.has(o.targetId)) {
          liveMatches.push({ targetId: o.targetId, browserKey: inst.browserKey, handle: inst.handle });
        }
      }
    }
    if (liveMatches.length === 0) throw new Error("No owned tabs are open. Call open_tab first.");
    if (liveMatches.length > 1) throw new Error("Multiple owned tabs are open; pass targetId (see list_owned_tabs).");
    const only = liveMatches[0];
    return {
      h: only.handle,
      targetId: only.targetId,
      sessionId: await this.session(only.handle, only.browserKey, only.targetId),
      browserKey: only.browserKey,
    };
  }

  private async session(h: BrowserHandle, browserKey: BrowserKey, targetId: string): Promise<string> {
    const existing = this.sessions.get(targetId);
    if (existing) return existing;
    const { sessionId } = await h.client.send<{ sessionId: string }>("Target.attachToTarget", { targetId, flatten: true });
    this.sessions.set(targetId, sessionId);
    // AG-INC-027: map sessionToTarget BEFORE Page.enable / Runtime.enable so early console or
    // network events arriving during observer setup are never dropped by handleObservationEvent.
    this.sessionToTarget.set(browserKey + ":" + sessionId, targetId);
    await h.client.send("Page.enable", {}, sessionId).catch(() => undefined);
    await this.ensure_privacy_preload(h, sessionId).catch(() => undefined);
    await this.ensure_ever_password_preload(h, sessionId).catch(() => undefined);
    // AG-INC-048: Chromium cannot inspect the DOM while a JavaScript dialog is open, so track browser-side
    // DOM mutations from a clean CDP snapshot taken before any dialog opens. No page script is trusted.
    if (!this.isBidi(h)) {
      await this.enable_dom_tracking(h, sessionId);
      this.schedule_background_privacy(h, targetId);
    } else {
      await this.ensure_firefox_change_notifications(h, sessionId).catch(() => undefined);
      this.schedule_background_privacy(h, targetId);
    }
    this.obs(targetId).enabled = false;
    // A fresh session starts with every CDP domain disabled.
    this.runtime_console_enabled.delete(targetId);
    await this.enableObservers(h, browserKey, targetId, sessionId).catch(() => undefined);
    return sessionId;
  }

  /**
   * Minimize a newly created background window (CDP or BiDi) so compositors like GNOME Wayland do not raise
   * raw Target.createTarget({ newWindow: true, background: true }) windows over foreground apps.
   */
  private async windowIdOf(h: BrowserHandle, targetId: string): Promise<number | string | undefined> {
    const win = await h.client.send<{ windowId?: number | string }>("Browser.getWindowForTarget", { targetId });
    if (typeof win?.windowId === "number" || (typeof win?.windowId === "string" && win.windowId.length > 0)) return win.windowId;
    return undefined;
  }

  /** Current windowState of a window; falls back to Browser.getWindowForTarget when Browser.getWindowBounds is unsupported (e.g. BiDi adapter). */
  private async windowStateOf(h: BrowserHandle, windowId: number | string, targetId: string): Promise<string | undefined> {
    try {
      const r = await h.client.send<{ bounds?: { windowState?: string } }>("Browser.getWindowBounds", { windowId });
      if (r?.bounds?.windowState) return r.bounds.windowState;
    } catch { /* fall through */ }
    try {
      const r = await h.client.send<{ bounds?: { windowState?: string } }>("Browser.getWindowForTarget", { targetId });
      return r?.bounds?.windowState;
    } catch {
      return undefined;
    }
  }

  /**
   * SAFETY GUARD (attached browsers such as Kai's primary Brave): the window of a newly created
   * newWindow target must be brand new and hold no pre-existing tab. If any other live page target
   * shares the window, it is NOT ours to minimize (it may hold the user's personal tabs).
   */
  private async isExclusiveNewWindow(h: BrowserHandle, targetId: string, windowId: number | string, beforeIds: Set<string>): Promise<boolean> {
    let targets: Array<{ targetId: string; type: string }>;
    try {
      targets = await this.liveTargets(h);
    } catch {
      return false;
    }
    for (const t of targets) {
      if (t.type !== "page" || t.targetId === targetId) continue;
      let other: number | string | undefined;
      try { other = await this.windowIdOf(h, t.targetId); } catch { continue; }
      if (other === undefined || String(other) !== String(windowId)) continue;
      // Shared window: refuse if the other tab existed before, or is not companion-owned.
      if (beforeIds.has(t.targetId) || !this.ownership.isOwned(t.targetId)) return false;
    }
    return true;
  }

  /**
   * Minimize a newly created background window (CDP or BiDi) so compositors like GNOME Wayland do not raise
   * raw Target.createTarget({ newWindow: true, background: true }) windows over foreground apps.
   * Verifies the result and retries (Wayland map race: an early set_minimized can be ignored before the
   * xdg_toplevel is mapped). Never minimizes a window that also holds pre-existing/personal tabs.
   */
  private async minimizeTargetWindow(
    h: BrowserHandle,
    targetId: string,
    beforeIds: Set<string> = new Set(),
    attempts = 3,
  ): Promise<number | string | undefined> {
    let windowId: number | string | undefined;
    try {
      windowId = await this.windowIdOf(h, targetId);
    } catch { /* unsupported on older/mock servers */ }
    if (windowId === undefined) return undefined;
    if (!(await this.isExclusiveNewWindow(h, targetId, windowId, beforeIds))) return undefined;

    for (let i = 0; i < attempts; i++) {
      await h.client.send("Browser.setWindowBounds", { windowId, bounds: { windowState: "minimized" } }).catch(() => undefined);
      await sleep(160);
      const state = await this.windowStateOf(h, windowId, targetId);
      if (state === undefined || state === "minimized") break; // unknown state: don't loop blindly
    }
    return windowId;
  }

  /** After load, re-minimize a background newWindow if it popped back to normal (only if still exclusive to companion tabs). */
  private async reminimizeBackgroundWindow(h: BrowserHandle, targetId: string, windowId: number | string, beforeIds: Set<string>): Promise<void> {
    const state = await this.windowStateOf(h, windowId, targetId);
    if (state === undefined || state === "minimized") return;
    await this.minimizeTargetWindow(h, targetId, beforeIds, 2);
  }

  /** Restore a minimized window (CDP or BiDi) back to normal state before focusing its tab. */
  private async restoreWindowIfMinimized(h: BrowserHandle, targetId: string): Promise<boolean> {
    try {
      const win = await h.client.send<{ windowId?: number | string; bounds?: { windowState?: string } }>("Browser.getWindowForTarget", { targetId });
      if (
        (typeof win?.windowId === "number" || (typeof win?.windowId === "string" && win.windowId.length > 0)) &&
        win.bounds?.windowState === "minimized"
      ) {
        await h.client.send("Browser.setWindowBounds", { windowId: win.windowId, bounds: { windowState: "normal" } });
        return true;
      }
    } catch { /* ignore if unsupported */ }
    return false;
  }

  /**
   * Minimize ONLY windows of a companion browser where every page tab in the window is companion-owned.
   * Never touches windows containing personal/unowned tabs.
   */
  private async minimizeOwnedWindows(h: BrowserHandle): Promise<number> {
    let targets: Array<{ targetId: string; type: string; url: string }>;
    try {
      targets = await this.liveTargets(h);
    } catch {
      return 0;
    }
    const windowTabs = new Map<string, { windowId: number | string; state: string; hasPersonal: boolean }>();
    for (const t of targets) {
      if (t.type !== "page") continue;
      try {
        const win = await h.client.send<{ windowId?: number | string; bounds?: { windowState?: string } }>(
          "Browser.getWindowForTarget",
          { targetId: t.targetId },
        );
        if (win?.windowId === undefined || win.windowId === null || win.windowId === "") continue;
        const key = String(win.windowId);
        const entry = windowTabs.get(key) ?? {
          windowId: win.windowId,
          state: win.bounds?.windowState ?? "normal",
          hasPersonal: false,
        };
        if (!this.ownership.isOwned(t.targetId) && !STARTER_URLS.has((t.url ?? "").trim())) {
          entry.hasPersonal = true;
        }
        windowTabs.set(key, entry);
      } catch {
        // ignore unsupported targets/windows
      }
    }
    let minimized = 0;
    for (const entry of windowTabs.values()) {
      if (entry.hasPersonal || entry.state === "minimized") continue;
      try {
        await h.client.send("Browser.setWindowBounds", {
          windowId: entry.windowId,
          bounds: { windowState: "minimized" },
        });
        minimized += 1;
      } catch {
        // ignore
      }
    }
    return minimized;
  }
  private async waitForLoad(h: BrowserHandle, browserKey: BrowserKey, targetId: string, timeoutMs: number, expectedUrl?: string): Promise<void> {
    let sessionId = await this.session(h, browserKey, targetId);
    const expectNavigation = !!expectedUrl && expectedUrl !== "about:blank";
    const end = Date.now() + timeoutMs;
    while (Date.now() < end) {
      try {
        const r = await h.client.send<{ result: { value?: { ready: string; href: string } } }>(
          "Runtime.evaluate", { expression: "({ ready: document.readyState, href: location.href })", returnByValue: true }, sessionId);
        const v = r.result.value;
        const href = v?.href ?? "";
        const isPlaceholder =
          !href ||
          href === "about:blank" ||
          href === "about:newtab" ||
          href.startsWith("chrome://newtab") ||
          href.startsWith("brave://newtab") ||
          href.startsWith("edge://newtab");
        if (v && v.ready === "complete" && (!expectNavigation || !isPlaceholder)) return;
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        if (/session.*not found|detached|invalid session/i.test(msg)) {
          const oldSid = this.sessions.get(targetId);
          if (oldSid) this.sessionToTarget.delete(browserKey + ":" + oldSid);
          this.sessions.delete(targetId);
          sessionId = await this.session(h, browserKey, targetId);
        }
      }
      await sleep(100);
    }
  }

  async focusTab(targetId?: string): Promise<Record<string, unknown>> {
    const { h, targetId: id, sessionId, browserKey } = await this.requireOwned(targetId, "focus");
    const protocol = h.protocol ?? h.client.protocol;
    const onWayland = isLinuxWayland(this.platform, this.env);
    const helperReady = await this.keep_windows_behind_os_fn(h.pid, 0, { platform: this.platform, env: this.env });

    // 1. Restore ONLY the window containing targetId if it was minimized (CDP & BiDi).
    //    NOTE: On native Linux Wayland, xdg-shell has set_minimized and NO unset_minimized request —
    //    so we never minimize other companion browsers' active windows on Wayland (which would trap
    //    them minimized) and we track whether this target window started minimized.
    const wasMinimized = await this.restoreWindowIfMinimized(h, id);

    // 2. Protocol-level activation (deduplicated on BiDi so browsingContext.activate runs once).
    await h.client.send("Target.activateTarget", { targetId: id });
    let extFocused = false;
    let extReparented = false;
    let infoUrl = this.ownership.get(id)?.url ?? "";
    let infoTitle = "";
    if (protocol !== "bidi") {
      await h.client.send("Page.bringToFront", {}, sessionId).catch(() => undefined);
      const swSession = await this.extensionWorkerSession(h, browserKey).catch(() => undefined);
      if (swSession) {
        const info = (await this.liveTargets(h).catch(() => [])).find((t) => t.targetId === id);
        if (info?.url) infoUrl = info.url;
        if (info?.title) infoTitle = info.title;
        // Re-creating the window makes GNOME lift the browser's other windows, so only do it without the helper.
        const r = await this.evaluate<{ focused?: boolean; reparented?: boolean }>(
          h,
          swSession,
          "globalThis.__browserCompanion.focusTab(" +
            JSON.stringify({ url: infoUrl, title: infoTitle, reparentWindow: onWayland && !helperReady }) +
            ")",
        ).catch(() => undefined);
        extFocused = Boolean(r?.focused);
        extReparented = Boolean(r?.reparented);
      }
    }

    // 3. Best-effort OS-level window raise (macOS osascript, Windows PowerShell, Linux X11 wmctrl/xdotool,
    //    Linux GNOME Wayland Option A D-Bus helper + Option B desktop notification fallback).
    //    Privacy guard: NEVER leak a privacy-locked tab's title to D-Bus or notifications!
    const isLocked = Boolean(this.privacyLocks.get(id)?.locked);
    if (!isLocked && !infoTitle) {
      const info = (await this.liveTargets(h).catch(() => [])).find((t) => t.targetId === id);
      if (info?.title) {
        infoTitle = info.title;
      } else if (protocol === "bidi") {
        const dt = await this.evaluate<string>(h, sessionId, "document.title").catch(() => "");
        if (typeof dt === "string" && dt.trim()) infoTitle = dt.trim();
      }
    }
    // AG-CR-203: A headless browser has no OS window — never invoke OS window-raise (risk of raising an unrelated window).
    const is_headless = Boolean(h.headless);
    const osRaise: OsRaiseResult = is_headless
      ? { attempted: false, raised: false, method: "protocol" }
      : await this.raiseWindowOsFn({
          pid: h.pid,
          browserKey,
          title: isLocked ? "" : infoTitle || undefined,
          privacyLocked: isLocked,
          skipNotify: extReparented,
          platform: this.platform,
          env: this.env,
        }).catch((): OsRaiseResult => ({ attempted: false, raised: false, method: "protocol" }));

    if (extReparented || osRaise.raised) {
      await sleep(50);
    }

    // 4. Honest visibility/focus inspection (never script privacy-locked tabs!).
    let visibilityState: "visible" | "hidden" | "unknown" = "unknown";
    let hasFocus: boolean | null = null;
    if (!isLocked) {
      try {
        const st = await this.evaluate<{ visibilityState?: string; hasFocus?: boolean }>(
          h,
          sessionId,
          "({ visibilityState: document.visibilityState, hasFocus: document.hasFocus() })",
        );
        if (st?.visibilityState === "visible" || st?.visibilityState === "hidden") {
          visibilityState = st.visibilityState;
        }
        if (typeof st?.hasFocus === "boolean") {
          hasFocus = st.hasFocus;
        }
      } catch {
        // leave unknown/null if target does not support evaluation
      }
    }

    const runningCount = onWayland ? (await this.getRunningInstances().catch(() => [])).length : 1;
    const raiseMethod = is_headless
      ? "headless"
      : osRaise.raised
        ? osRaise.method
        : extReparented
          ? "extension-reparent"
          : extFocused
            ? "extension"
            : "protocol";

    let windowRaised: boolean;
    let caveat: string | undefined;
    if (is_headless) {
      windowRaised = false;
      caveat = "Browser is running in headless mode; there is no OS window to raise.";
    } else if (osRaise.raised || extReparented) {
      windowRaised = visibilityState !== "hidden";
    } else if (onWayland && wasMinimized) {
      windowRaised = false;
      caveat = "Wayland xdg-shell has no unset_minimized; a minimized window cannot be unminimized programmatically without the companion extension or user click.";
    } else if (onWayland && runningCount > 1) {
      windowRaised = false;
      caveat = "GNOME Wayland xdg-activation prevents background native-Wayland apps from stealing OS focus without an activation token.";
    } else {
      windowRaised = visibilityState === "visible" && hasFocus === true;
    }

    return {
      targetId: id,
      focused: true,
      visibilityState,
      hasFocus,
      windowRaised,
      raiseMethod,
      ...(typeof osRaise.notified === "boolean" ? { notified: osRaise.notified } : {}),
      ...(caveat ? { caveat } : {}),
    };
  }
  async navigateTab(targetId: string | undefined, url: string, opts: { force?: boolean } = {}): Promise<Record<string, unknown>> {
    const safe = validateUrl(url, this.config.allowUnsafeUrls);
    const { h, targetId: id, sessionId, browserKey } = await this.requireOwned(targetId, "navigate");
    await this.enableObservers(h, browserKey, id, sessionId);
    const warn = await this.guardUnsaved(h, id, sessionId, "navigate_tab", opts.force);
    if (warn) return warn;
    const before = this.privacyLocks.get(id)?.locked ? undefined : await this.pageSnapshot(h, id, sessionId);
    const targetIsSensitive = Boolean(detectSensitiveUrl(safe));
    const wasLocked = Boolean(this.privacyLocks.get(id)?.locked);

    this.unchecked_frames.delete(id);
    this.child_frame_urls.delete(id);
    this.top_nav_loading.add(id);
    this.forget_privacy_dom_check(id);
    this.mark_nav_privacy_pending(id, safe);
    const doNav = async () => {
      const r = await h.client.send<{ errorText?: string }>("Page.navigate", { url: safe }, sessionId);
      if (r.errorText) throw new Error("Navigation failed: " + r.errorText);
      await this.waitForLoad(h, browserKey, id, 20_000, safe).catch(() => undefined);
    };

    if (!wasLocked && !targetIsSensitive) {
      await this.withWorkingTitle(h, id, sessionId, doNav);
    } else {
      await doNav();
    }

    this.top_nav_loading.delete(id);
    if (this.isBidi(h)) {
      const prev_base = (before?.url ?? "").split("#")[0];
      const next_base = safe.split("#")[0];
      const is_hash_only = Boolean(prev_base && prev_base === next_base && safe.includes("#"));
      if (!is_hash_only) {
        this.committed_doc_seq.set(id, (this.committed_doc_seq.get(id) ?? 0) + 1);
        this.field_history.on_navigation(id, { same_document: false });
      }
    }
    const privacy = await this.reconcilePrivacy(h, id, sessionId, { forceDomCheck: true, navComplete: true });
    if (!privacy.locked) {
      const tag = this.ownership.get(id)?.tag;
      await this.setTabTitle(h, sessionId, tag, this.workingTabs.has(id), { browserKey, targetId: id });
    }
    const info = (await this.liveTargets(h)).find((t) => t.targetId === id);
    this.ownership.update(id, { url: info?.url ?? safe });
    const rawTitle = info ? await this.fillMissingTitle(h, browserKey, info, privacy.locked) : "";
    this.append_script_step(id, (n) => ({
      step: n,
      action: "navigate_tab",
      url: sanitize_script_url(safe) ?? safe,
    }));
    return {
      targetId: id,
      url: info?.url ?? safe,
      title: stripCompanionPrefix(rawTitle, this.stripLabels(this.tabLabel(id))),
      labeledTitle: rawTitle,
      privacyLocked: privacy.locked,
      ...(privacy.reason ? { privacyReason: privacy.reason } : {}),
      ...(privacy.locked && human_check_message(privacy.reason, info?.url ?? safe) ? { privacy_message: human_check_message(privacy.reason, info?.url ?? safe) } : {}),
      pageStatus: await this.buildPageStatus(h, browserKey, id, sessionId, before),
    };
  }

  private browserKeysOf(ids: string[]): BrowserKey[] {
    const primaryKey = this.tryPrimaryBrowserKey() ?? "custom";
    return ids.map((id) => this.ownership.get(id)?.browser ?? primaryKey);
  }

  private async closeIds(ids: string[]): Promise<string[]> {
    if (ids.length === 0) return [];
    const primaryKey = this.tryPrimaryBrowserKey() ?? "custom";
    const byBrowser = new Map<BrowserKey, string[]>();
    for (const id of ids) {
      const owned = this.ownership.assertOwned(id, "close");
      const key: BrowserKey = owned.browser ?? primaryKey;
      const list = byBrowser.get(key) ?? [];
      list.push(id);
      byBrowser.set(key, list);
    }
    const closed: string[] = [];
    for (const [key, groupIds] of byBrowser.entries()) {
      const mgr = this.getManagerForKey(key);
      if (!mgr) throw new Error("Companion browser (" + key + ") is not running.");
      const h = await mgr.connect();
      this.ensureClientEventHooks(h, key);
      for (const id of groupIds) {
        this.ownership.assertOwned(id, "close");
        const sid = this.sessions.get(id);
        if (this.network_mocks.has_rules(id) || this.network_mocks.is_enabled(id)) {
          this.network_mocks.clear_tab(id);
          if (sid) {
            try { await h.client.send("Fetch.disable", {}, sid); } catch { /* ignore */ }
          }
        }
        try {
          await h.client.send("Target.closeTarget", { targetId: id });
          closed.push(id);
        } catch { /* already gone */ }
        await this.release_geo_grants_for_tab(h, key, id);
        if (sid) this.sessionToTarget.delete(key + ":" + sid);
        this.sessions.delete(id);
        this.workingTabs.delete(id);
        this.privacyLocks.delete(id);
        this.privacyCheckedUrl.delete(id);
        this.clear_nav_privacy_state(id);
        const tab_obs = this.observations.get(id);
        if (tab_obs) tab_obs.emulation = undefined;
      }
    }
    this.ownership.remove(ids);
    return closed;
  }

  /**
   * AG-REQ-005: maximise, minimise, restore, resize (width/height, optional position) or fullscreen an owned tab's window.
   * Only a window whose every page tab is owned by this companion is changed, so a window shared with the
   * user's own tabs (for example with --tack) is never resized. Works over CDP (Browser.setWindowBounds) and
   * Firefox WebDriver BiDi (browser.setClientWindowState through the BiDi adapter).
   */
  async setWindowBounds(
    targetId: string | undefined,
    opts: { width?: number; height?: number; left?: number; top?: number; windowState?: string },
  ): Promise<Record<string, unknown>> {
    const states = ["normal", "maximized", "minimized", "fullscreen"];
    if (opts.windowState !== undefined && !states.includes(opts.windowState)) {
      throw new Error(`windowState must be one of ${states.join(", ")}.`);
    }
    const sizeGiven = opts.width !== undefined || opts.height !== undefined || opts.left !== undefined || opts.top !== undefined;
    if (!sizeGiven && opts.windowState === undefined) throw new Error("Provide width and/or height, or windowState.");
    if ((opts.width !== undefined) !== (opts.height !== undefined)) throw new Error("Provide both width and height.");
    for (const [k, v] of Object.entries({ width: opts.width, height: opts.height })) {
      if (v !== undefined && (!Number.isInteger(v) || v < 100 || v > 16384)) throw new Error(`${k} must be an integer between 100 and 16384.`);
    }
    for (const [k, v] of Object.entries({ left: opts.left, top: opts.top })) {
      if (v !== undefined && (!Number.isInteger(v) || v < -16384 || v > 16384)) throw new Error(`${k} must be an integer.`);
    }
    if (sizeGiven && opts.windowState !== undefined && opts.windowState !== "normal") {
      throw new Error("width/height can only be set together with windowState \"normal\" (or no windowState).");
    }
    const { h, targetId: id } = await this.requireInteractiveOwned(targetId, "resize the window of");
    const windowId = await this.windowIdOf(h, id);
    if (windowId === undefined) throw new Error("Could not find the window of this tab.");
    for (const t of await this.liveTargets(h)) {
      if (t.type !== "page" || t.targetId === id) continue;
      let other: number | string | undefined;
      try { other = await this.windowIdOf(h, t.targetId); } catch { other = undefined; }
      if (other === undefined || String(other) !== String(windowId)) continue;
      if (!this.ownership.isOwned(t.targetId)) {
        throw new Error("This window also holds a tab the companion does not own; refusing to change its size or state.");
      }
    }
    type Bounds = { windowState?: string; left?: number; top?: number; width?: number; height?: number };
    const readBounds = async (): Promise<Bounds> => {
      try {
        const r = await h.client.send<{ bounds?: Bounds }>("Browser.getWindowBounds", { windowId });
        if (r?.bounds) return r.bounds;
      } catch { /* BiDi adapter has no Browser.getWindowBounds */ }
      const r = await h.client.send<{ bounds?: Bounds }>("Browser.getWindowForTarget", { targetId: id });
      return r?.bounds ?? {};
    };
    const before = await readBounds();
    if (sizeGiven) {
      // CDP refuses size changes unless the window is normal; restore it first.
      if (before.windowState && before.windowState !== "normal") {
        await h.client.send("Browser.setWindowBounds", { windowId, bounds: { windowState: "normal" } });
        await sleep(150);
      }
      const bounds: Bounds = {};
      if (opts.width !== undefined) { bounds.width = opts.width; bounds.height = opts.height; }
      if (opts.left !== undefined) bounds.left = opts.left;
      if (opts.top !== undefined) bounds.top = opts.top;
      await h.client.send("Browser.setWindowBounds", { windowId, bounds });
    } else if (opts.windowState !== undefined) {
      await h.client.send("Browser.setWindowBounds", { windowId, bounds: { windowState: opts.windowState } });
    }
    await sleep(250);
    const after = await readBounds();
    const result: Record<string, unknown> = {
      targetId: id,
      windowId,
      protocol: h.protocol ?? h.client.protocol ?? "cdp",
      requested: { ...(opts.windowState !== undefined ? { windowState: opts.windowState } : {}), ...(sizeGiven ? { width: opts.width, height: opts.height, left: opts.left, top: opts.top } : {}) },
      bounds: after,
    };
    if (opts.windowState !== undefined && !sizeGiven && after.windowState && after.windowState !== opts.windowState) {
      result.applied = false;
      result.note = `The browser reports windowState "${after.windowState}" instead of "${opts.windowState}"; the window manager or browser may not allow it.`;
    } else {
      result.applied = true;
    }
    return result;
  }

  /**
   * Place an owned window at a specific depth in the desktop window stack.
   * depth: "top" or 0 = front, "bottom" = last in stack (kept at bottom), or a 0-based integer from top.
   * Refuses any window that also holds a tab not owned by this companion (same ownership rules as setWindowBounds).
   * Falls back to minimising the window when depth is "bottom" and the OS stacking helper is unavailable.
   */
  async set_window_stack(
    targetId: string | undefined,
    opts: { depth: StackDepth },
  ): Promise<Record<string, unknown>> {
    const { depth } = opts;
    const is_valid_depth =
      depth === "top" ||
      depth === "bottom" ||
      (typeof depth === "number" && Number.isInteger(depth) && depth >= 0);
    if (!is_valid_depth) {
      throw new Error('depth must be "top", "bottom", or a non-negative integer (0 = top).');
    }

    const { h, targetId: id, sessionId, browserKey } = await this.requireInteractiveOwned(targetId, "change the stack depth of");
    const windowId = await this.windowIdOf(h, id);
    if (windowId === undefined) throw new Error("Could not find the window of this tab.");
    for (const t of await this.liveTargets(h)) {
      if (t.type !== "page" || t.targetId === id) continue;
      let other: number | string | undefined;
      try { other = await this.windowIdOf(h, t.targetId); } catch { other = undefined; }
      if (other === undefined || String(other) !== String(windowId)) continue;
      if (!this.ownership.isOwned(t.targetId)) {
        throw new Error("This window also holds a tab the companion does not own; refusing to change its stack depth.");
      }
    }

    // Privacy guard: never leak a privacy-locked tab title to D-Bus.
    const is_locked = Boolean(this.privacyLocks.get(id)?.locked);
    let title_hint = "";
    if (!is_locked) {
      const info = (await this.liveTargets(h).catch(() => [])).find((t) => t.targetId === id);
      if (info?.title) {
        title_hint = info.title;
      } else if ((h.protocol ?? h.client.protocol) === "bidi") {
        const dt = await this.evaluate<string>(h, sessionId, "document.title").catch(() => "");
        if (typeof dt === "string" && dt.trim()) title_hint = dt.trim();
      }
    }

    const stack_res = await this.set_window_stack_os_fn({
      pid: h.pid,
      title: title_hint || undefined,
      depth,
      privacy_locked: is_locked,
      platform: this.platform,
      env: this.env,
    });

    if (stack_res.applied) {
      return {
        targetId: id,
        windowId,
        browser: browserKey,
        requested_depth: depth,
        applied: true,
        supported: true,
        method: stack_res.method,
        stack_position: stack_res.stack_position,
        stack_total: stack_res.stack_total,
        pinned_bottom: stack_res.pinned_bottom,
        window_placement:
          depth === "bottom"
            ? "bottom_of_stack"
            : depth === "top" || depth === 0
              ? "top_of_stack"
              : "stacked",
      };
    }

    if (!stack_res.supported && depth === "bottom") {
      await h.client.send("Browser.setWindowBounds", { windowId, bounds: { windowState: "minimized" } }).catch(() => undefined);
      return {
        targetId: id,
        windowId,
        browser: browserKey,
        requested_depth: depth,
        applied: true,
        supported: false,
        method: "minimize_fallback",
        stack_position: null,
        stack_total: null,
        pinned_bottom: false,
        window_placement: "minimized_fallback",
        background_fallback: true,
        background_fallback_reason: stack_res.reason ?? "os_helper_unavailable",
        note: "GNOME Shell Focus Helper v3+ is not active in this session; fell back to minimising the owned window.",
      };
    }

    return {
      targetId: id,
      windowId,
      browser: browserKey,
      requested_depth: depth,
      applied: false,
      supported: stack_res.supported,
      method: stack_res.method,
      stack_position: null,
      stack_total: stack_res.stack_total,
      pinned_bottom: false,
      reason: stack_res.reason ?? "stack_change_failed",
      note: stack_res.supported
        ? "Could not match the owned window in GNOME Shell to change its stack depth."
        : "Setting arbitrary window stack depth requires GNOME Shell Focus Helper v3+ on Linux Wayland.",
    };
  }

  /**
   * Leftover-window fix: after owned tabs are closed, stop a browser that the companion launched and still
   * verifiably owns when it has no page left (or only its own starter blank pages). A browser the companion
   * did not launch (an attached browser, such as the user's own) is never stopped here, and neither is a
   * browser that still holds any other page.
   */
  private async stopEmptyLaunchedBrowsers(
    keys: Iterable<BrowserKey>,
    just_closed_ids: Iterable<string> = [],
  ): Promise<Array<Record<string, unknown>>> {
    const just_closed = new Set(just_closed_ids);
    const out: Array<Record<string, unknown>> = [];
    const primaryKey = this.tryPrimaryBrowserKey() ?? "custom";
    for (const key of new Set(keys)) {
      const mgr = this.getManagerForKey(key);
      if (!mgr) continue;
      const running = await mgr.findRunning().catch(() => undefined);
      if (!running) continue;
      const verified = this.lookupVerifiedOwnedRecord(key);
      const same_companion = Boolean(verified && (
        verified.pid === running.pid ||
        (verified.companionId && running.companionId && verified.companionId === running.companionId)
      ));
      if (!same_companion) continue;
      const owned_on_key = this.ownership.list().filter((t) => (t.browser ?? primaryKey) === key);
      let h: BrowserHandle | undefined;
      try { h = await mgr.connect(); } catch { h = undefined; }
      let pages: Array<{ targetId: string; type: string; url: string }> = [];
      if (h) {
        try {
          pages = (await this.liveTargets(h)).filter((t) => t.type === "page");
        } catch {
          // AG-INC-050: Closing the last Firefox BiDi tab can close the last window so getTree fails while
          // the BiDi holder/browser process is still alive. If no owned tabs remain on this browser, treat as empty.
          if (owned_on_key.length > 0) continue;
          pages = [];
        }
        // Give the browser a moment to finish closing targets.
        if (pages.length > 0) {
          await sleep(300);
          try {
            pages = (await this.liveTargets(h)).filter((t) => t.type === "page");
          } catch {
            if (owned_on_key.length > 0) continue;
            pages = [];
          }
        }
      } else if (owned_on_key.length > 0) {
        continue;
      }
      const starters = new Set(mgr.getStarterTargetIds());
      // AG-INC-050: Firefox WebDriver BiDi refuses to close the last browsingContext in a browser, leaving
      // that just-closed owned tab in getTree(). Treat targets we just closed as leftover when 0 owned tabs remain.
      const leftover_only = pages.every(
        (t) =>
          !this.ownership.isOwned(t.targetId) &&
          (just_closed.has(t.targetId) || starters.has(t.targetId) || is_starter_url(t.url)),
      );
      if (!leftover_only) continue;
      const r = await mgr.stop();
      if (r.stopped) {
        for (const t of this.ownership.list()) {
          if ((t.browser ?? primaryKey) === key) this.ownership.remove([t.targetId]);
        }
        this.ownedBrowsers.remove(key);
        this.clearTabRuntimeState(key, primaryKey);
      }
      out.push({ browser: key, pid: running.pid, stopped: r.stopped, reason: "no pages left after close", message: r.message });
    }
    return out;
  }

  /** Browsers that are running but have no page tab at all (reported by browser_status). */
  private async browsersRunningWithNoTabs(): Promise<Array<Record<string, unknown>>> {
    const out: Array<Record<string, unknown>> = [];
    for (const inst of await this.getRunningInstances()) {
      try {
        const pages = (await this.liveTargets(inst.handle)).filter((t) => t.type === "page");
        if (pages.length === 0) {
          const verified = this.lookupVerifiedOwnedRecord(inst.browserKey);
          out.push({
            browser: inst.browserKey,
            pid: inst.handle.pid ?? null,
            companionLaunched: Boolean(verified && verified.pid === inst.handle.pid),
          });
        }
      } catch { /* ignore */ }
    }
    return out;
  }

  async closeTab(targetId: string, opts: { force?: boolean } = {}): Promise<Record<string, unknown>> {
    if (!targetId) throw new Error("targetId is required");
    this.ownership.assertOwned(targetId, "close");
    if (!opts.force) {
      const ctx = await this.requireOwned(targetId, "close").catch(() => undefined);
      if (ctx) {
        const warn = await this.guardUnsaved(ctx.h, targetId, ctx.sessionId, "close_tab", false);
        if (warn) return warn;
      }
    }
    const keys = this.browserKeysOf( [targetId]);
    const closed = await this.closeIds([targetId]);
    const stoppedEmptyBrowsers = await this.stopEmptyLaunchedBrowsers(keys, closed);
    return { closed, count: closed.length, ...(stoppedEmptyBrowsers.length ? { stoppedEmptyBrowsers } : {}) };
  }

  async closeTabsByTag(tag: string): Promise<Record<string, unknown>> {
    const ids = this.ownership.byTag(tag).map((t) => t.targetId);
    const keys = this.browserKeysOf(ids);
    const closed = await this.closeIds(ids);
    const stoppedEmptyBrowsers = await this.stopEmptyLaunchedBrowsers(keys, closed);
    return { tag, closed, count: closed.length, ...(stoppedEmptyBrowsers.length ? { stoppedEmptyBrowsers } : {}) };
  }

  async closeAllOwnedTabs(): Promise<Record<string, unknown>> {
    const ids = this.ownership.list().map((t) => t.targetId);
    const keys = this.browserKeysOf(ids);
    const closed = await this.closeIds(ids);
    const stoppedEmptyBrowsers = await this.stopEmptyLaunchedBrowsers(keys, closed);
    return { closed, count: closed.length, ...(stoppedEmptyBrowsers.length ? { stoppedEmptyBrowsers } : {}) };
  }

  async allPageTargetIds(): Promise<string[]> {
    const instances = await this.getRunningInstances();
    if (instances.length === 0) {
      const h = await this.conn();
      return (await this.liveTargets(h)).filter((t) => t.type === "page").map((t) => t.targetId);
    }
    const ids: string[] = [];
    for (const inst of instances) {
      for (const t of await this.liveTargets(inst.handle)) {
        if (t.type === "page") ids.push(t.targetId);
      }
    }
    return ids;
  }

  // ---------- tab-scoped virtual input ----------


  /** Evaluate in the companion isolated world that holds the ever-password WeakSet. */
  private async evaluate_in_ever_password_world<T>(h: BrowserHandle, sessionId: string, expression: string): Promise<T> {
    if (this.isBidi(h)) {
      return this.evaluate_with_sandbox<T>(h, sessionId, expression, EVER_PASSWORD_WORLD);
    }
    const tree = await h.client.send<{ frameTree: { frame: { id: string } } }>("Page.getFrameTree", {}, sessionId);
    const frame_id = tree.frameTree.frame.id;
    const world = await h.client.send<{ executionContextId: number }>(
      "Page.createIsolatedWorld",
      { frameId: frame_id, worldName: EVER_PASSWORD_WORLD, grantUniveralAccess: false },
      sessionId,
    );
    const r = await h.client.send<{ result: { value?: T }; exceptionDetails?: { text?: string; exception?: { description?: string } } }>(
      "Runtime.evaluate",
      { expression, returnByValue: true, awaitPromise: true, contextId: world.executionContextId },
      sessionId,
    );
    if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description ?? r.exceptionDetails.text ?? "Page script error");
    return r.result.value as T;
  }

  private async evaluate_with_sandbox<T>(h: BrowserHandle, sessionId: string, expression: string, sandbox: string): Promise<T> {
    const r = await h.client.send<{ result: { value?: T }; exceptionDetails?: { text?: string; exception?: { description?: string } } }>(
      "Runtime.evaluate",
      { expression, returnByValue: true, awaitPromise: true, sandbox },
      sessionId,
    );
    if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description ?? r.exceptionDetails.text ?? "Page script error");
    return r.result.value as T;
  }

  private async evaluate<T>(h: BrowserHandle, sessionId: string, expression: string): Promise<T> {
    const r = await h.client.send<{ result: { value?: T }; exceptionDetails?: { text?: string; exception?: { description?: string } } }>(
      "Runtime.evaluate", { expression, returnByValue: true, awaitPromise: true }, sessionId);
    if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description ?? r.exceptionDetails.text ?? "Page script error");
    return r.result.value as T;
  }

  private async resolveSelector(h: BrowserHandle, sessionId: string, selector: string): Promise<{ x: number; y: number }> {
    const loc = await this.locateRef(h, sessionId, selector);
    if (!loc.found || typeof loc.x !== "number" || typeof loc.y !== "number") throw new Error(`Element not found or has zero size: ${selector}`);
    return { x: loc.x, y: loc.y };
  }

  private async point(h: BrowserHandle, sessionId: string, p: { x?: number; y?: number; selector?: string }): Promise<{ x: number; y: number }> {
    if (p.selector) return this.resolveSelector(h, sessionId, p.selector);
    if (typeof p.x === "number" && typeof p.y === "number" && p.x >= 0 && p.y >= 0) return { x: p.x, y: p.y };
    throw new Error("Provide either selector or non-negative x and y coordinates");
  }

  async moveMouse(targetId: string | undefined, p: { x?: number; y?: number; selector?: string }): Promise<Record<string, unknown>> {
    const { h, targetId: id, sessionId, browserKey } = await this.requireInteractiveOwned(targetId, "move mouse in");
    const ctx = { browserKey, targetId: id };
    await this.borderPulse(h, sessionId, 450, ctx);
    const activeSid = this.sessions.get(id) ?? sessionId;
    const pt = await this.point(h, activeSid, p);
    await this.cursorMove(h, activeSid, pt.x, pt.y, true, ctx);
    const finalSid = this.sessions.get(id) ?? activeSid;
    await h.client.send("Input.dispatchMouseEvent", { type: "mouseMoved", x: pt.x, y: pt.y }, finalSid);
    this.append_script_step(id, (n) => ({
      step: n,
      action: "move_mouse",
      ...(p.selector ? { selector: p.selector } : { x: p.x ?? pt.x, y: p.y ?? pt.y }),
    }));
    return { targetId: id, ...pt };
  }

  async click(targetId: string | undefined, p: { x?: number; y?: number; selector?: string; button?: "left" | "right" | "middle"; clickCount?: number }): Promise<Record<string, unknown>> {
    const { h, targetId: id, sessionId, browserKey } = await this.requireInteractiveOwned(targetId, "click in");
    const ctx = { browserKey, targetId: id };
    await this.enableObservers(h, browserKey, id, sessionId);
    const before = await this.pageSnapshot(h, id, sessionId);
    const res = await this.withWorkingTitle(h, id, sessionId, async () => {
    await this.borderPulse(h, sessionId, 450, ctx);
      const activeSid = this.sessions.get(id) ?? sessionId;
      const pt = await this.point(h, activeSid, p);
      const button = p.button ?? "left";
      const clickCount = p.clickCount ?? 1;
      await this.cursorMove(h, activeSid, pt.x, pt.y, false, ctx);
      const finalSid = this.sessions.get(id) ?? activeSid;
      // Firefox does not deliver synthetic pointer clicks into cross-site frames, so activate
      // those elements with a scripted click inside their frame instead.
      // Firefox does not deliver synthetic clicks into cross-site frames; Chromium does not deliver them
      // into cross-site frames of hidden (later / background) tabs. Activate the element inside its frame.
      const xm = p.selector && button === "left" ? /^xframe=([^\s]+) >> ([\s\S]+)$/.exec(p.selector) : null;
      if (xm) {
        await this.cursorMove(h, activeSid, pt.x, pt.y, false, ctx);
        const ok = await this.evalInFrame<boolean>(h, this.sessions.get(id) ?? sessionId, xm[1], withHelpers(`
  let f; try { f = bcmFind(${jsString(xm[2])}); } catch { f = null; }
  if (!f) return false;
  for (let i = 0; i < ${Math.max(1, Math.min(p.clickCount ?? 1, 3))}; i++) f.el.click();
  return true;`));
        if (!ok) throw new Error(`Element not found: ${p.selector}`);
        return { targetId: id, ...pt, button, clickCount, method: "script" };
      }
      await h.client.send("Input.dispatchMouseEvent", { type: "mouseMoved", x: pt.x, y: pt.y }, finalSid);
      await this.cursorPress(h, finalSid, pt.x, pt.y, true, ctx);
      // AG-CR-025: a click that opens alert/confirm/prompt blocks the input command until the dialog is handled.
      const dialogOpened = () => Boolean(this.obs(id).dialog);
      const untilDialog = async (p: Promise<unknown>) => {
        let done = false;
        const guarded = p.then(() => { done = true; }, () => { done = true; });
        while (!done && !dialogOpened()) await Promise.race([guarded, sleep(50)]);
      };
      await untilDialog(h.client.send("Input.dispatchMouseEvent", { type: "mousePressed", x: pt.x, y: pt.y, button, clickCount }, finalSid, 30_000));
      if (!dialogOpened()) {
        await sleep(70);
        await untilDialog(h.client.send("Input.dispatchMouseEvent", { type: "mouseReleased", x: pt.x, y: pt.y, button, clickCount }, finalSid, 30_000));
      }
      await this.cursorPress(h, finalSid, pt.x, pt.y, false, ctx);
      return { targetId: id, ...pt, button, clickCount };
    });
    this.append_script_step(id, (n) => ({
      step: n,
      action: "click",
      ...(p.selector ? { selector: p.selector } : { x: p.x ?? Number(res.x), y: p.y ?? Number(res.y) }),
      ...(res.button && res.button !== "left" ? { button: res.button as "left" | "right" | "middle" } : {}),
      ...(typeof res.clickCount === "number" && res.clickCount !== 1 ? { click_count: res.clickCount } : {}),
    }));
    return { ...res, pageStatus: await this.buildPageStatus(h, browserKey, id, sessionId, before) };
  }

  async drag(
    targetId: string | undefined,
    p: { fromX: number; fromY: number; toX: number; toY: number; steps?: number; durationMs?: number; mode?: "mouse" | "touch" },
  ): Promise<Record<string, unknown>> {
    const { h, targetId: id, sessionId, browserKey } = await this.requireInteractiveOwned(targetId, "drag in");
    const ctx = { browserKey, targetId: id };
    return this.withWorkingTitle(h, id, sessionId, async () => {
      const steps = Math.max(2, Math.min(p.steps ?? 14, 60));
      const durationMs = Math.max(40, Math.min(p.durationMs ?? 280, 3000));
      const mode = p.mode ?? "mouse";
      const stepDelay = Math.max(8, Math.round(durationMs / steps));
      await this.borderHold(h, sessionId, true);
      try {
        await this.cursorMove(h, sessionId, p.fromX, p.fromY, false, ctx);
        if (mode === "touch") {
          await this.cursorPress(h, sessionId, p.fromX, p.fromY, true, ctx);
          await h.client.send("Input.dispatchTouchEvent", {
            type: "touchStart",
            touchPoints: [{ x: Math.round(p.fromX), y: Math.round(p.fromY), radiusX: 4, radiusY: 4, force: 1, id: 1 }],
          }, sessionId);
          for (let i = 1; i <= steps; i++) {
            const x = p.fromX + ((p.toX - p.fromX) * i) / steps;
            const y = p.fromY + ((p.toY - p.fromY) * i) / steps;
            await this.cursorMove(h, sessionId, x, y, false, ctx);
            await h.client.send("Input.dispatchTouchEvent", {
              type: "touchMove",
              touchPoints: [{ x: Math.round(x), y: Math.round(y), radiusX: 4, radiusY: 4, force: 1, id: 1 }],
            }, sessionId);
            await sleep(stepDelay);
          }
          await h.client.send("Input.dispatchTouchEvent", { type: "touchEnd", touchPoints: [] }, sessionId);
          await this.cursorPress(h, sessionId, p.toX, p.toY, false, ctx);
        } else {
          await h.client.send("Input.dispatchMouseEvent", { type: "mouseMoved", x: p.fromX, y: p.fromY }, sessionId);
          await this.cursorPress(h, sessionId, p.fromX, p.fromY, true, ctx);
          await h.client.send("Input.dispatchMouseEvent", { type: "mousePressed", x: p.fromX, y: p.fromY, button: "left", buttons: 1, clickCount: 1 }, sessionId);
          for (let i = 1; i <= steps; i++) {
            const x = p.fromX + ((p.toX - p.fromX) * i) / steps;
            const y = p.fromY + ((p.toY - p.fromY) * i) / steps;
            await this.cursorMove(h, sessionId, x, y, false, ctx);
            await h.client.send("Input.dispatchMouseEvent", { type: "mouseMoved", x, y, button: "left", buttons: 1 }, sessionId);
            await sleep(stepDelay);
          }
          await h.client.send("Input.dispatchMouseEvent", { type: "mouseReleased", x: p.toX, y: p.toY, button: "left", buttons: 0, clickCount: 1 }, sessionId);
          await this.cursorPress(h, sessionId, p.toX, p.toY, false, ctx);
        }
        this.append_script_step(id, (n) => ({
          step: n,
          action: "drag",
          from_x: p.fromX,
          from_y: p.fromY,
          to_x: p.toX,
          to_y: p.toY,
          ...(p.steps !== undefined ? { steps: p.steps } : {}),
        }));
        return { targetId: id, fromX: p.fromX, fromY: p.fromY, toX: p.toX, toY: p.toY, steps, durationMs, mode };
      } finally {
        if (!this.workingTabs.has(id) && !this.privacyLocks.get(id)?.locked) {
          await this.borderHold(h, sessionId, false);
          await this.borderPulse(h, sessionId, 450);
        }
      }
    });
  }

  async scroll(targetId: string | undefined, p: { deltaX?: number; deltaY?: number; x?: number; y?: number; selector?: string }): Promise<Record<string, unknown>> {
    const { h, targetId: id, sessionId } = await this.requireInteractiveOwned(targetId, "scroll");
    return this.withWorkingTitle(h, id, sessionId, async () => {
      await this.borderPulse(h, sessionId, 450);
      let pt = { x: p.x ?? 400, y: p.y ?? 300 };
      if (p.selector) pt = await this.resolveSelector(h, sessionId, p.selector);
      else if (p.x === undefined && p.y === undefined) {
        const vp = await this.evaluate<{ w: number; h: number }>(h, sessionId, "({ w: innerWidth, h: innerHeight })");
        pt = { x: Math.round(vp.w / 2), y: Math.round(vp.h / 2) };
      }
      const deltaX = p.deltaX ?? 0;
      const deltaY = p.deltaY ?? 600;
      await h.client.send("Input.dispatchMouseEvent", { type: "mouseWheel", x: pt.x, y: pt.y, deltaX, deltaY }, sessionId);
      await sleep(150);
      let scroll = await this.evaluate<{ x: number; y: number }>(h, sessionId, "({ x: scrollX, y: scrollY })");
      let method = "wheel";
      // Firefox ignores wheel actions on background (hidden) tabs, so fall back to a scripted scroll there.
      if ((h.protocol ?? h.client.protocol) === "bidi" && (deltaX !== 0 || deltaY !== 0)) {
        const before = scroll;
        const hidden = await this.evaluate<boolean>(h, sessionId, "document.visibilityState !== 'visible'").catch(() => false);
        if (hidden) {
          scroll = await this.evaluate<{ x: number; y: number }>(
            h, sessionId,
            `(() => { window.scrollBy({ left: ${deltaX}, top: ${deltaY}, behavior: "instant" }); return { x: scrollX, y: scrollY }; })()`,
          );
          method = "script";
        }
      }
      this.append_script_step(id, (n) => ({
        step: n,
        action: "scroll",
        ...(p.selector ? { selector: p.selector } : p.x !== undefined && p.y !== undefined ? { x: p.x, y: p.y } : {}),
        ...(p.deltaX !== undefined ? { delta_x: p.deltaX } : {}),
        ...(p.deltaY !== undefined ? { delta_y: p.deltaY } : {}),
      }));
      return { targetId: id, at: pt, deltaX, deltaY, scroll, method };
    });
  }

  async typeText(
    targetId: string | undefined,
    p: { text: string; selector?: string; clear?: boolean; submit?: boolean },
    opts?: { abort_if_sensitive?: boolean },
  ): Promise<Record<string, unknown>> {
    let owned: { h: BrowserHandle; targetId: string; sessionId: string; browserKey: BrowserKey };
    try {
      owned = await this.requireInteractiveOwned(targetId, "type text into");
    } catch (err) {
      if (err instanceof PrivacyStandOffError) {
        this.append_script_step(err.targetId, (n) => make_person_enters_type_step(n, p.selector, err.reason));
      }
      throw err;
    }
    const { h, targetId: id, sessionId, browserKey } = owned;
    await this.enableObservers(h, browserKey, id, sessionId);
    const before = await this.pageSnapshot(h, id, sessionId);
    const recording = this.is_recording_script(id);
    const abort_if_sensitive = Boolean(opts?.abort_if_sensitive);
    const guard_keys = recording || abort_if_sensitive;
    let recorded_sensitive = false;
    let recorded_reason = "";
    const check_now = async (sel?: string, frame_id?: string): Promise<void> => {
      if (!guard_keys) return;
      if (!abort_if_sensitive && recorded_sensitive) return;
      const cur_sid = this.sessions.get(id) ?? sessionId;
      const effective_sel = sel ?? (frame_id ? `xframe=${frame_id} >> ` : undefined);
      const sens = frame_id && !sel
        ? await this.check_frame_active_sensitivity(h, cur_sid, id, frame_id)
        : await this.check_target_sensitivity(h, cur_sid, id, effective_sel);
      if (sens.sensitive) {
        if (abort_if_sensitive) throw new SensitiveTargetError(sens.reason);
        recorded_sensitive = true;
        recorded_reason = sens.reason;
      }
    };
    const res = await this.withWorkingTitle(h, id, sessionId, async () => {
      await this.borderPulse(h, sessionId, 450);
      if (p.selector) await check_now(p.selector);
      const txm = p.selector && !this.isBidi(h) ? /^xframe=([^\s]+) >> ([\s\S]+)$/.exec(p.selector) : null;
      const tFrame = txm && (await this.isOopif(h, sessionId, txm[1])) ? txm : null;
      if (tFrame) {
        // AG-CR-026: in Chromium, key events sent to the tab session never reach a cross-site frame of a
        // hidden tab. Focus the field inside its frame and send the keys on the frame's own session.
        const fsid = await this.oopifSession(h, tFrame[1]);
        const ok = await this.evalInFrame<boolean>(h, sessionId, tFrame[1], withHelpers(`
  let f; try { f = bcmFind(${jsString(tFrame[2])}); } catch { f = null; }
  if (!f) return false;
  f.el.focus();
  const root = f.el.getRootNode(); return root.activeElement === f.el || f.el.contains(root.activeElement);`));
        if (!ok) throw new Error(`Could not focus element for typing: ${p.selector}`);
        await check_now(undefined, tFrame[1]);
        if (p.clear) {
          await this.evalInFrame(h, sessionId, tFrame[1], withHelpers(`
  const f = bcmFind(${jsString(tFrame[2])});
  if (f && typeof f.el.select === "function") f.el.select();
  return true;`));
          await this.pressKeyOn(h, fsid, "Delete");
        }
        const chars = Array.from(p.text);
        for (let idx = 0; idx < chars.length; idx++) {
          if (idx > 0) await check_now(undefined, tFrame[1]);
          const ch = chars[idx];
          if (ch === "\n") { await this.pressKeyOn(h, fsid, "Enter"); continue; }
          if (ch === "\t") { await this.pressKeyOn(h, fsid, "Tab"); await check_now(undefined, tFrame[1]); continue; }
          const vk = /[a-zA-Z0-9]/.test(ch) ? ch.toUpperCase().charCodeAt(0) : 0;
          await h.client.send("Input.dispatchKeyEvent", { type: "keyDown", text: ch, unmodifiedText: ch, key: ch, windowsVirtualKeyCode: vk }, fsid);
          await h.client.send("Input.dispatchKeyEvent", { type: "keyUp", key: ch, windowsVirtualKeyCode: vk }, fsid);
        }
        await check_now(undefined, tFrame[1]);
        if (p.submit) await this.pressKeyOn(h, fsid, "Enter");
        return { targetId: id, typedChars: chars.length, submitted: !!p.submit };
      }
      if (p.selector) {
        const pt = await this.point(h, sessionId, { selector: p.selector });
        await h.client.send("Input.dispatchMouseEvent", { type: "mouseMoved", x: pt.x, y: pt.y }, sessionId);
        await h.client.send("Input.dispatchMouseEvent", { type: "mousePressed", x: pt.x, y: pt.y, button: "left", clickCount: 1 }, sessionId);
        await h.client.send("Input.dispatchMouseEvent", { type: "mouseReleased", x: pt.x, y: pt.y, button: "left", clickCount: 1 }, sessionId);
        await sleep(30);
      }
      await this.cursorHide(h, sessionId);
      await check_now();
      if (p.clear) {
        await this.evaluate(h, sessionId, '(() => { const a = document.activeElement; if (a && typeof a.select === "function") a.select(); })()');
        await this.pressKeyOn(h, sessionId, "Delete");
      }
      const chars = Array.from(p.text);
      for (let idx = 0; idx < chars.length; idx++) {
        if (idx > 0) await check_now();
        const ch = chars[idx];
        if (ch === "\n") { await this.pressKeyOn(h, sessionId, "Enter"); continue; }
        if (ch === "\t") { await this.pressKeyOn(h, sessionId, "Tab"); await check_now(); continue; }
        const vk = /[a-zA-Z0-9]/.test(ch) ? ch.toUpperCase().charCodeAt(0) : 0;
        await h.client.send("Input.dispatchKeyEvent", { type: "keyDown", text: ch, unmodifiedText: ch, key: ch, windowsVirtualKeyCode: vk }, sessionId);
        await h.client.send("Input.dispatchKeyEvent", { type: "keyUp", key: ch, windowsVirtualKeyCode: vk }, sessionId);
      }
      await check_now();
      if (p.submit) await this.pressKeyOn(h, sessionId, "Enter");
      await this.borderPulse(h, sessionId, 450);
      return { targetId: id, typedChars: chars.length, submitted: !!p.submit };
    });
    if (this.is_recording_script(id)) {
      if (recorded_sensitive) {
        this.append_script_step(id, (n) => make_person_enters_type_step(n, p.selector, recorded_reason));
      } else if (this.script_recordings.get(id)?.keep_typed_text !== true) {
        this.append_script_step(id, (n) => make_person_enters_type_step(n, p.selector, "typed-text-not-kept"));
      } else {
        this.append_script_step(id, (n) => ({
          step: n,
          action: "type_text",
          ...(p.selector ? { selector: p.selector } : {}),
          text: p.text,
          ...(p.clear ? { clear: true } : {}),
          ...(p.submit ? { submit: true } : {}),
        }));
      }
    }
    return { ...res, pageStatus: await this.buildPageStatus(h, browserKey, id, sessionId, before) };
  }

  async pressKey(
    targetId: string | undefined,
    key: string,
    modifiers: string[] = [],
    opts?: { abort_if_sensitive?: boolean },
  ): Promise<Record<string, unknown>> {
    let owned: { h: BrowserHandle; targetId: string; sessionId: string; browserKey: BrowserKey };
    try {
      owned = await this.requireInteractiveOwned(targetId, "send key to");
    } catch (err) {
      if (err instanceof PrivacyStandOffError) {
        this.append_script_step(err.targetId, (n) => make_person_enters_press_key_step(n, err.reason));
      }
      throw err;
    }
    const { h, targetId: id, sessionId, browserKey } = owned;
    await this.enableObservers(h, browserKey, id, sessionId);
    const before = await this.pageSnapshot(h, id, sessionId);
    const recording = this.is_recording_script(id);
    const abort_if_sensitive = Boolean(opts?.abort_if_sensitive);
    let recorded_sensitive = false;
    let recorded_reason = "";
    const res = await this.withWorkingTitle(h, id, sessionId, async () => {
      await this.borderPulse(h, sessionId, 450);
      await this.cursorHide(h, sessionId);
      if (recording || abort_if_sensitive) {
        const pre_sens = await this.check_target_sensitivity(h, this.sessions.get(id) ?? sessionId, id);
        if (pre_sens.sensitive) {
          if (abort_if_sensitive) throw new SensitiveTargetError(pre_sens.reason);
          recorded_sensitive = true;
          recorded_reason = pre_sens.reason;
        }
      }
      const parsed = parse_press_key(key, modifiers);
      await this.pressKeyOn(h, sessionId, key, modifiers);
      if ((recording || abort_if_sensitive) && !recorded_sensitive) {
        const post_sens = await this.check_target_sensitivity(h, this.sessions.get(id) ?? sessionId, id);
        if (post_sens.sensitive) {
          if (abort_if_sensitive) throw new SensitiveTargetError(post_sens.reason);
          recorded_sensitive = true;
          recorded_reason = post_sens.reason;
        }
      }
      return { targetId: id, key: parsed.key, modifiers: parsed.modifiers };
    });
    if (this.is_recording_script(id)) {
      if (recorded_sensitive) {
        this.append_script_step(id, (n) => make_person_enters_press_key_step(n, recorded_reason));
      } else if (this.script_recordings.get(id)?.keep_typed_text !== true && Array.from(String(res.key)).length === 1
        && !(Array.isArray(res.modifiers) && res.modifiers.some((m) => m !== "Shift"))) {
        this.append_script_step(id, (n) => make_person_enters_press_key_step(n, "typed-text-not-kept"));
      } else {
        this.append_script_step(id, (n) => ({
          step: n,
          action: "press_key",
          key: String(res.key),
          ...(Array.isArray(res.modifiers) && res.modifiers.length ? { modifiers: res.modifiers as string[] } : {}),
        }));
      }
    }
    return { ...res, pageStatus: await this.buildPageStatus(h, browserKey, id, sessionId, before) };
  }

  private async pressKeyOn(h: BrowserHandle, sessionId: string, key: string, modifiers: string[] = []): Promise<void> {
    const parsed = parse_press_key(key, modifiers);
    await h.client.send(
      "Input.dispatchKeyEvent",
      {
        type: "keyDown",
        key: parsed.key,
        code: parsed.code,
        windowsVirtualKeyCode: parsed.vk,
        modifiers: parsed.mod_mask,
        ...(parsed.text ? { text: parsed.text, unmodifiedText: parsed.text } : {}),
      },
      sessionId,
    );
    await h.client.send(
      "Input.dispatchKeyEvent",
      {
        type: "keyUp",
        key: parsed.key,
        code: parsed.code,
        windowsVirtualKeyCode: parsed.vk,
        modifiers: parsed.mod_mask,
      },
      sessionId,
    );
  }

  // ---------- DOM-first extraction & vision fallback ----------

  async evaluatePage(targetId: string | undefined, expression: string): Promise<Record<string, unknown>> {
    const { h, targetId: id, sessionId } = await this.requireInteractiveOwned(targetId, "evaluate script in");
    return this.withWorkingTitle(h, id, sessionId, async () => {
      const value = await this.evaluate<unknown>(h, sessionId, expression);
      return { targetId: id, value };
    });
  }

  /** AG-CR-075 (1): find elements by plain description from extract_page data. Local matching only; never returns field values. */
  async findElement(targetId: string | undefined, p: { description: string; maxResults?: number }): Promise<Record<string, unknown>> {
    const description = String(p.description ?? "").trim().slice(0, 300);
    if (!description) throw new Error("find_element needs a description.");
    const data = await this.extractPage(targetId, { maxElements: 300 });
    const matches = rank_candidates(description, collect_candidates(data), p.maxResults ?? 5);
    if (!matches.length) return { targetId: data.targetId, description, matched: false, matches: [], message: "Nothing on this page matches that description." };
    return { targetId: data.targetId, description, matched: true, matches };
  }

  async extractPage(targetId: string | undefined, opts: { maxTextChars?: number; maxElements?: number } = {}): Promise<Record<string, unknown>> {
    const { h, targetId: id, sessionId } = await this.requireInteractiveOwned(targetId, "extract content from");
    return this.withWorkingTitle(h, id, sessionId, async () => {
      const maxText = Math.max(200, Math.min(opts.maxTextChars ?? 6000, 50_000));
      const maxEls = Math.max(10, Math.min(opts.maxElements ?? 100, 500));
      const data = await this.evaluate_in_ever_password_world<Record<string, unknown>>(h, sessionId, extractScript(maxText, maxEls));
      if (typeof data.title === "string") data.title = stripCompanionPrefix(data.title, this.stripLabels(this.tabLabel(id)));
      const embedded = await this.extractEmbedded(h, sessionId, maxText, maxEls).catch(() => ({ frames: [], shadowHosts: [] }));
      return { targetId: id, ...data, frames: embedded.frames, shadowHosts: embedded.shadowHosts };
    });
  }

  async screenshot(targetId: string | undefined, opts: { format?: "png" | "webp"; fullPage?: boolean; savePath?: string; quality?: number; region?: { x: number; y: number; width: number; height: number }; scale?: number }): Promise<{ meta: Record<string, unknown>; base64: string; mimeType: string }> {
    const { h, targetId: id, sessionId } = await this.requireInteractiveOwned(targetId, "screenshot");
    return this.withWorkingTitle(h, id, sessionId, async () => {
      const format = opts.format ?? "png";
      const params: Record<string, unknown> = { format, captureBeyondViewport: !!opts.fullPage };
      if (format === "webp" && opts.quality !== undefined) params.quality = opts.quality;
      // AG-CR-075 (2): region zoom. Chromium renders the clip at the requested scale; Firefox BiDi clips only,
      // so its PNG clip is scaled locally afterwards (no external program).
      const region = opts.region;
      const scale = opts.scale ?? (region ? 2 : 1);
      if (region) {
        for (const k of ["x", "y", "width", "height"] as const) if (!Number.isFinite(region[k])) throw new Error("region needs numeric x, y, width and height in CSS pixels.");
        if (region.x < 0 || region.y < 0 || region.width <= 0 || region.height <= 0 || region.width > 10000 || region.height > 10000) throw new Error("region must have x, y >= 0 and width, height between 1 and 10000 CSS pixels.");
      }
      if (!Number.isFinite(scale) || scale < 0.1 || scale > 4) throw new Error("scale must be between 0.1 and 4.");
      if (region && region.width * region.height * scale * scale > 40_000_000) throw new Error("region times scale is too large (over 40 megapixels).");
      const bidi_zoom = !!region && this.isBidi(h) && scale !== 1;
      if (bidi_zoom && format === "webp") throw new Error("region zoom with scale on Firefox returns PNG only; use format png.");
      if (region) {
        params.clip = { x: region.x, y: region.y, width: region.width, height: region.height, scale };
        if (opts.fullPage) params.captureBeyondViewport = true;
      } else if (opts.scale !== undefined && scale !== 1) {
        throw new Error("scale needs a region.");
      }
      let data: string;
      let minimizedWinId: number | undefined;
      if ((h.protocol ?? h.client.protocol) !== "bidi") {
        try {
          const win = await h.client.send<{ windowId?: number; bounds?: { windowState?: string } }>("Browser.getWindowForTarget", { targetId: id });
          if (typeof win?.windowId === "number" && win.bounds?.windowState === "minimized") {
            minimizedWinId = win.windowId;
          }
        } catch { /* ignore */ }
      }
      if (minimizedWinId !== undefined) {
        try {
          ({ data } = await h.client.send<{ data: string }>("Page.captureScreenshot", params, sessionId, 1500));
        } catch {
          // Freshly minimized windows may not have produced a first compositor frame yet; restore briefly, capture, and re-minimize.
          await h.client.send("Browser.setWindowBounds", { windowId: minimizedWinId, bounds: { windowState: "normal" } }).catch(() => undefined);
          try {
            ({ data } = await h.client.send<{ data: string }>("Page.captureScreenshot", params, sessionId));
          } finally {
            await h.client.send("Browser.setWindowBounds", { windowId: minimizedWinId, bounds: { windowState: "minimized" } }).catch(() => undefined);
          }
        }
      } else {
        try {
          ({ data } = await h.client.send<{ data: string }>("Page.captureScreenshot", params, sessionId));
        } catch (err) {
          // Firefox BiDi clips only inside the viewport unless the origin is the document (fullPage).
          const message = (err as Error).message ?? "";
          if (region && !opts.fullPage && this.isBidi(h) && /dimensions of requested screenshot are incorrect|outside the viewport/i.test(message)) {
            throw new Error("Region is outside the current viewport on Firefox; pass fullPage: true or scroll the region into view.");
          }
          throw err;
        }
      }
      if (bidi_zoom) data = scale_png(Buffer.from(data, "base64"), scale).png.toString("base64");
      let savedTo: string | undefined;
      if (opts.savePath) {
        const screenshot_root = default_screenshot_dir(this.browser.profileDir, this.env);
        savedTo = resolve_safe_screenshot_path(opts.savePath, screenshot_root);
        fs.mkdirSync(path.dirname(savedTo), { recursive: true, mode: 0o700 });
        fs.writeFileSync(savedTo, Buffer.from(data, "base64"), { mode: 0o600 });
      }
      return {
        meta: { targetId: id, format, fullPage: !!opts.fullPage, ...(region ? { region, scale } : {}), bytes: Buffer.byteLength(data, "base64"), ...(savedTo ? { savedTo } : {}) },
        base64: data,
        mimeType: format === "webp" ? "image/webp" : "image/png",
      };
    });
  }

  // ============================================================================================
  // AG-CR-020..027: waiting, handover signal, form filling, page status, logs, dialogs, files,
  // frames / shadow DOM, phone-size viewports and recordings.
  // ============================================================================================

  private observations = new Map<string, TabObservation>();
  /** Geolocation permissions granted by set_emulation, refcounted per browser scope, origin and owned tab. */
  private readonly geo_grants = new GeoGrantTracker();
  /** Grants loaded from disk that a previous companion process left behind (crash/kill). */
  private readonly stale_geo_grants = new Set<string>();
  private stale_geo_reconcile: Promise<void> = Promise.resolve();
  private geo_grants_loading = false;
  /** Grants file already loaded by this process; a later launch_browser on the same profile must not reload it over live state. */
  private geo_grants_loaded_path: string | null = null;
  private downloadConfigured = new WeakSet<object>();
  private downloadDirs = new Map<string, string>();

  private isBidi(h: BrowserHandle): boolean {
    return (h.protocol ?? h.client.protocol) === "bidi";
  }

  private obs(targetId: string): TabObservation {
    let o = this.observations.get(targetId);
    if (!o) { o = newObservation(); this.observations.set(targetId, o); }
    return o;
  }

  private companionDir(name: string): string {
    const dir = path.join(this.browser.profileDir, "companion-" + name);
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    return dir;
  }

  /**
   * AG-INC-046: true when a tab is privacy-locked or sits on a sensitive (sign-in / verification) URL.
   * Such tabs never get CDP Runtime.enable and never get main-world label injections.
   */
  private is_privacy_sensitive(targetId: string): boolean {
    return Boolean(this.privacyLocks.get(targetId)?.locked) || Boolean(detectSensitiveUrl(this.ownership.get(targetId)?.url));
  }

  /**
   * AG-INC-046: switch CDP console capture on for one tab, only when console logs are explicitly
   * requested and the tab is not privacy-locked / on a verification page. Chromium replays console
   * messages logged before Runtime.enable, so early page-load messages are still captured.
   */
  private async enable_runtime_console(h: BrowserHandle, targetId: string, sessionId: string): Promise<void> {
    if (this.isBidi(h) || this.runtime_console_enabled.has(targetId)) return;
    if (this.is_privacy_sensitive(targetId)) return;
    this.runtime_console_enabled.add(targetId);
    await h.client.send("Runtime.enable", {}, sessionId).catch(() => this.runtime_console_enabled.delete(targetId));
  }

  /** AG-INC-046: switch CDP Runtime off again (privacy lock engaged, or console read finished). */
  private async disable_runtime_console(h: BrowserHandle, targetId: string, sessionId: string): Promise<void> {
    if (this.isBidi(h) || !this.runtime_console_enabled.has(targetId)) return;
    this.runtime_console_enabled.delete(targetId);
    await h.client.send("Runtime.disable", {}, sessionId).catch(() => undefined);
  }

  /** Enable observers (network, dialogs, crashes) on an owned tab session. Idempotent. */
  private async enableObservers(h: BrowserHandle, browserKey: BrowserKey, targetId: string, sessionId: string): Promise<void> {
    const o = this.obs(targetId);
    if (o.enabled) return;
    o.enabled = true;
    if (!this.isBidi(h)) {
      // AG-INC-046: never enable the Runtime domain eagerly. Runtime.enable makes Chromium serialise
      // console arguments (invoking getters / Error.stack), which human-verification widgets detect.
      // Console capture is switched on lazily by get_console_logs on non-locked tabs only.
      await h.client.send("Network.enable", {}, sessionId).catch(() => undefined);
      await h.client.send("Inspector.enable", {}, sessionId).catch(() => undefined);
      if (!this.downloadConfigured.has(h.client)) {
        this.downloadConfigured.add(h.client);
        const dir = this.companionDir("downloads");
        await h.client.send("Browser.setDownloadBehavior", { behavior: "allowAndName", downloadPath: dir, eventsEnabled: true }).catch(() => undefined);
      }
    }
    void browserKey;
  }

  private handleObservationEvent(h: BrowserHandle, browserKey: BrowserKey, method: string, params: any, sessionId?: string): void {
    // Browser-level download events (CDP) carry the frame id, which equals the tab target id for main frames.
    if (method === "Browser.downloadWillBegin" || method === "Browser.downloadProgress") {
      this.handleDownloadEvent(method, params);
      return;
    }
    const tid = sessionId ? this.sessionToTarget.get(browserKey + ":" + sessionId) : undefined;
    if (!tid || !this.ownership.isOwned(tid)) return;
    const o = this.obs(tid);
    const locked = Boolean(this.privacyLocks.get(tid)?.locked) || Boolean(detectSensitiveUrl(this.ownership.get(tid)?.url));
    if (method === "Page.javascriptDialogOpening") {
      const dialog_url = this.ownership.get(tid)?.url;
      // AG-INC-048: Chromium decides from the browser-side DOM baseline and the mutations delivered before
      // this event (Blink emits them synchronously). Firefox re-checks live in a BiDi sandbox while open.
      this.dialog_fresh.set(tid, this.isBidi(h) ? "unverified" : this.chromium_dialog_baseline_clean(tid) ? "clean" : "unverified");
      // AG-INC-048: keep the text only while it is unverified; output paths redact unless freshly verified clean.
      const original: DialogInfo = {
        type: String(params?.type ?? "alert"),
        message: sanitizeText(String(params?.message ?? ""), 500),
        ...(params?.defaultPrompt ? { defaultPrompt: sanitizeText(String(params.defaultPrompt), 200) } : {}),
        openedAt: new Date().toISOString(),
      };
      // Redact at capture unless the document had already passed a clean DOM check; never keep text of a locked tab.
      if (locked || detectSensitiveUrl(dialog_url)) {
        this.dialog_original.delete(tid);
        o.dialog = this.redact_dialog_info(original, true);
      } else {
        // Keep the original privately; store it in the clear only when already verified clean for this dialog.
        this.dialog_original.set(tid, original);
        const verified_clean = this.privacy_dom_checked(tid, dialog_url) && this.dialog_fresh.get(tid) === "clean";
        o.dialog = verified_clean ? { ...original } : this.redact_dialog_info(original, true);
      }
      return;
    }
    if (method === "Page.javascriptDialogClosed") {
      o.dialog = undefined;
      this.dialog_fresh.delete(tid);
      this.dialog_original.delete(tid);
      return;
    }
    if (method === "Inspector.targetCrashed" || method === "Target.targetCrashed") { o.crashed = true; return; }
    if (method === "Page.frameNavigated" && !params?.frame?.parentId) { o.crashed = false; this.main_world_labelled.delete(tid); }
    // AG-CR-024: nothing is captured while the privacy lock is on.
    if (locked) { o.pendConsole = []; o.pendNetwork = []; return; }
    if (method === "Page.frameNavigated" && !params?.frame?.parentId && !params?.sameDocument && !params?.frame?.sameDocument) {
      // A main-frame navigation: entries still waiting for their privacy check cannot be attributed safely.
      o.navSeq++;
      o.pendConsole = [];
      o.pendNetwork = [];
      // AG-CR-191: the previous document's private-interval cutoff does not carry into the new document.
      // Its pending entries were just dropped, and already-delivered console events are de-duplicated by stamp.
      // A same-document fragment navigation keeps the same document, so its cutoff and watcher stay.
      this.private_until_ms.delete(tid);
      this.privacy_watch_installed.delete(tid);
    }
    const isLog = method === "Runtime.consoleAPICalled" || method === "Runtime.exceptionThrown" || method === "Log.entryAdded" || method.startsWith("Network.");
    if (!isLog) return;
    if (method.startsWith("Network.") && method !== "Network.requestWillBeSent" && o.droppedRequests.has(String(params?.requestId ?? ""))) return;
    if ((method === "Runtime.consoleAPICalled" || method === "Runtime.exceptionThrown") && typeof params?.timestamp === "number") {
      // AG-INC-046 + AG-INC-050: Runtime.enable replays earlier console messages; include level + text so
      // distinct Firefox BiDi log.entryAdded events emitted in the same millisecond (e.g. console.log + console.warn)
      // are never dropped as duplicate replays.
      const detail = method === "Runtime.consoleAPICalled"
        ? String(params?.type ?? "log") + ":" + consoleArgsText(params?.args)
        : String(params?.exceptionDetails?.text ?? "");
      const stamp = method + ":" + params.timestamp + ":" + detail;
      let seen = this.console_seen_stamps.get(tid);
      if (!seen) { seen = new Set(); this.console_seen_stamps.set(tid, seen); }
      if (seen.has(stamp)) return;
      seen.add(stamp);
      if (seen.size > 4000) seen.delete(seen.values().next().value as string);
    }
    const note_console_time = (entry: object, ts: unknown) => {
      if (typeof ts === "number" && Number.isFinite(ts)) this.log_emitted_at_ms.set(entry, ts);
    };
    if (method === "Runtime.consoleAPICalled") {
      const entry = { at: new Date().toISOString(), level: String(params?.type ?? "log"), text: sanitizeText(consoleArgsText(params?.args)) };
      note_console_time(entry, params?.timestamp);
      o.pendConsole.push(entry);
    } else if (method === "Runtime.exceptionThrown") {
      const d = params?.exceptionDetails ?? {};
      const entry = {
        at: new Date().toISOString(), level: "pageerror",
        text: sanitizeText(String(d.exception?.description ?? d.text ?? "Uncaught error")),
        ...(d.url ? { url: sanitizeUrl(d.url) } : {}),
        ...(typeof d.lineNumber === "number" ? { line: d.lineNumber + 1 } : {}),
      };
      note_console_time(entry, params?.timestamp);
      o.pendConsole.push(entry);
    } else if (method === "Log.entryAdded") {
      const e = params?.entry ?? {};
      const entry = { at: new Date().toISOString(), level: String(e.level ?? "info"), text: sanitizeText(String(e.text ?? "")), ...(e.url ? { url: sanitizeUrl(e.url) } : {}) };
      note_console_time(entry, e.timestamp);
      o.pendConsole.push(entry);
    } else if (method === "Network.requestWillBeSent") {
      const entry = {
        id: String(params?.requestId ?? ""), at: new Date().toISOString(), startedAt: Date.now(),
        method: String(params?.request?.method ?? "GET"),
        url: sanitizeUrl(params?.request?.url),
        ...(params?.type ? { type: String(params.type) } : {}),
        ...(params?.redirectResponse ? { status: params.redirectResponse.status } : {}),
      };
      // CDP wallTime is epoch seconds; BiDi timestamp is epoch milliseconds.
      if (typeof params?.wallTime === "number" && Number.isFinite(params.wallTime)) this.log_emitted_at_ms.set(entry, params.wallTime * 1000);
      else if (typeof params?.timestamp === "number" && Number.isFinite(params.timestamp)) this.log_emitted_at_ms.set(entry, params.timestamp);
      o.pendNetwork.push(entry);
    } else {
      o.pendNetwork.push({ id: String(params?.requestId ?? ""), at: new Date().toISOString(), startedAt: Date.now(), method: "", url: "", failed: "__update__:" + method + ":" + JSON.stringify({ s: params?.response?.status, t: params?.type, e: params?.errorText }) });
    }
    if (o.pendConsole.length > 2000) o.pendConsole.splice(0, o.pendConsole.length - 2000);
    if (o.pendNetwork.length > 4000) o.pendNetwork.splice(0, o.pendNetwork.length - 4000);
    o.flushCtx = { h, browserKey };
    this.scheduleLogFlush(tid);
    void sessionId;
  }

  private scheduleLogFlush(tid: string): void {
    const o = this.obs(tid);
    if (o.flush) return;
    o.flush = (async () => {
      await sleep(150);
      await this.flushPendingLogs(tid);
    })().catch(() => undefined).then(() => { o.flush = undefined; if (o.pendConsole.length || o.pendNetwork.length) this.scheduleLogFlush(tid); });
  }

  /**
   * AG-CR-024: boolean-only privacy probe that also reports whether a private field was present at any
   * moment since the previous probe (sticky page watch), including cross-site frames.
   */
  private note_private_until(targetId: string, until: unknown): void {
    if (typeof until !== "number" || !Number.isFinite(until)) return;
    const prev = this.private_until_ms.get(targetId) ?? 0;
    if (until > prev) this.private_until_ms.set(targetId, until);
  }

  /**
   * AG-CR-191 review follow-up: the page can tamper with its own Date.now or the watcher state, so the
   * page-supplied private_until_ms is never trusted to zero, omit, or lower the cutoff.
   * - When the probe reports a private field now or seen since the last probe, the cutoff is at least the
   *   companion's own clock: page time can only extend it.
   * - A supplied value that is not a positive finite number is treated as tampering and fails closed to the
   *   companion clock, but only while no cutoff is stored yet, so later clean probes cannot keep advancing
   *   the cutoff and hide benign logs emitted after the private interval.
   * - A clean probe with a normal historical value only records that value (never the companion clock).
   */
  private record_private_until(
    targetId: string,
    res: { private_until_ms?: number | null } | null | undefined,
    seen_or_now: boolean,
  ): void {
    const companion_now = Date.now();
    const page_until = res?.private_until_ms;
    const supplied = page_until !== null && page_until !== undefined;
    const positive_finite = typeof page_until === "number" && Number.isFinite(page_until) && page_until > 0;
    // AG-CR-191 review follow-up: a page-supplied time is capped near the companion clock, so a page that
    // sets Date.now to a huge value cannot push the cutoff into the far future and blind capture.
    const capped_page_until = positive_finite ? Math.min(page_until, companion_now + MAX_PAGE_CLOCK_SKEW_MS) : null;
    if (seen_or_now) {
      this.note_private_until(targetId, capped_page_until !== null ? Math.max(companion_now, capped_page_until) : companion_now);
      return;
    }
    if (supplied && !positive_finite) {
      if (!this.private_until_ms.has(targetId)) this.note_private_until(targetId, companion_now);
      return;
    }
    // A clean probe never extends the cutoff into the future: otherwise repeated clean probes while the
    // page keeps a huge clock would keep pushing the cutoff forward.
    if (typeof page_until === "number" && capped_page_until !== null && page_until <= companion_now + MAX_PAGE_CLOCK_SKEW_MS) this.note_private_until(targetId, capped_page_until);
  }

  /** Evaluate PRIVACY_WATCH_SCRIPT outside the page's main world. Never enables the CDP Runtime domain. */
  private async eval_privacy_watch_isolated<T>(h: BrowserHandle, sessionId: string): Promise<T> {
    if (this.isBidi(h)) {
      const r = await h.client.send<{ result: { value?: T }; exceptionDetails?: { text?: string; exception?: { description?: string } } }>(
        "Runtime.evaluate", { expression: privacy_watch_script(this.privacy_watch_slot, this.privacy_watch_brand, false, this.privacy_watch_read_token), sandbox: "bcm_priv", returnByValue: true, awaitPromise: true }, sessionId);
      if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description ?? r.exceptionDetails.text ?? "Page script error");
      return r.result.value as T;
    }
    const tree = await h.client.send<{ frameTree: { frame: { id: string } } }>("Page.getFrameTree", {}, sessionId);
    const world = await h.client.send<{ executionContextId: number }>(
      "Page.createIsolatedWorld", { frameId: tree.frameTree.frame.id, worldName: "bcm_priv" }, sessionId);
    const r = await h.client.send<{ result: { value?: T }; exceptionDetails?: { text?: string; exception?: { description?: string } } }>(
      "Runtime.evaluate", { expression: privacy_watch_script(this.privacy_watch_slot, this.privacy_watch_brand, false, this.privacy_watch_read_token), contextId: world.executionContextId, returnByValue: true, awaitPromise: true }, sessionId);
    if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description ?? r.exceptionDetails.text ?? "Page script error");
    return r.result.value as T;
  }

  private async probePrivate(h: BrowserHandle, targetId: string, sessionId: string): Promise<{ now: boolean; seen: boolean; failed: boolean }> {
    if (this.privacyLocks.get(targetId)?.locked) {
      this.note_private_until(targetId, Date.now());
      return { now: true, seen: true, failed: false };
    }
    if (this.observations.get(targetId)?.dialog) return { now: false, seen: false, failed: true };
    const url = await this.getTargetUrl(h, targetId).catch(() => undefined);
    if (detectSensitiveUrl(url)) {
      this.note_private_until(targetId, Date.now());
      return { now: true, seen: true, failed: false };
    }
    let now = false, seen = false;
    try {
      type watch_result = { reason?: string | null; crossOriginFrames?: string[]; seen?: boolean; private_until_ms?: number | null };
      await this.ensure_privacy_preload(h, sessionId);
      const expect_installed = this.privacy_watch_installed.has(targetId);
      const res = await this.evaluate<watch_result>(h, sessionId, privacy_watch_script(this.privacy_watch_slot, this.privacy_watch_brand, expect_installed, this.privacy_watch_read_token));
      // AG-CR-191 delta #3: probe() returns null when the read token does not match; fail closed.
      if (!res || typeof res !== "object") throw new Error("privacy watch unavailable");
      this.privacy_watch_installed.add(targetId);
      // AG-CR-191: the same watcher also runs in an isolated world (Chromium) / BiDi sandbox (Firefox), whose
      // globals and Date the page cannot reach. It catches light-DOM transients even if the page deletes or
      // rewrites the main-world watcher state. The main-world watcher stays authoritative for late
      // attachShadow hooks, which an isolated realm cannot intercept.
      const iso = await this.eval_privacy_watch_isolated<watch_result>(h, sessionId).catch(() => null);
      now = Boolean(res?.reason) || Boolean(iso?.reason);
      seen = Boolean(res?.seen) || Boolean(iso?.seen) || now;
      this.record_private_until(targetId, res, Boolean(res?.reason) || Boolean(res?.seen));
      if (iso) this.record_private_until(targetId, iso, Boolean(iso.reason) || Boolean(iso.seen));
      const cross_origin_frames = [...(res?.crossOriginFrames ?? []), ...(iso?.crossOriginFrames ?? [])];
      if (cross_origin_frames.length) {
        for (const src of cross_origin_frames) if (detectSensitiveUrl(src)) { now = true; seen = true; this.note_private_until(targetId, Date.now()); }
        if (!now) {
          const tree = await this.frameTree(h, sessionId).catch(() => []);
          const kids = tree.filter((n) => n.depth > 0 || n.oopif);
          for (const f of kids) {
            const fr = await this.evalInFrame<{ reason?: string | null; seen?: boolean; private_until_ms?: number | null }>(h, sessionId, f.frameId, privacy_watch_script(this.privacy_watch_slot, this.privacy_watch_brand, false, this.privacy_watch_read_token), 5000).catch(() => null);
            if (fr?.reason) now = true;
            if (fr?.reason || fr?.seen) seen = true;
            if (fr) this.record_private_until(targetId, fr, Boolean(fr.reason || fr.seen));
          }
        }
      }
    } catch {
      return { now, seen, failed: true };
    }
    const snap = await this.closed_shadow_snapshot_private(h, sessionId).catch(() => true);
    if (snap) {
      now = true;
      seen = true;
      this.note_private_until(targetId, Date.now());
    }
    return { now, seen, failed: false };
  }

  private ever_password_preload_handles = new WeakSet<object>();
  private ever_password_preload_sessions = new Set<string>();
  /** Shared per-document field history (pierced snapshots + in-page watcher), shared by !15 and !51. */
  readonly field_history = new FieldHistoryStore();

  /** Install the ever-password marker at document start, including frames and shadow roots. */
  private async ensure_ever_password_preload(h: BrowserHandle, sessionId: string): Promise<void> {
    const source = EVER_PASSWORD_WATCH_SCRIPT;
    if (this.isBidi(h)) {
      if (!this.ever_password_preload_handles.has(h)) {
        await h.client.send("Page.addScriptToEvaluateOnNewDocument", { source, worldName: EVER_PASSWORD_WORLD, runImmediately: true }, sessionId);
        this.ever_password_preload_handles.add(h);
      }
    } else if (!this.ever_password_preload_sessions.has(sessionId)) {
      await h.client.send("Page.addScriptToEvaluateOnNewDocument", { source, worldName: EVER_PASSWORD_WORLD, runImmediately: true }, sessionId);
      this.ever_password_preload_sessions.add(sessionId);
    }
    // Also mark the current document and reachable child frames, for tabs attached after load.
    await this.evaluate_in_ever_password_world(h, sessionId, source).catch(() => undefined);
    const tree = await this.frameTree(h, sessionId).catch(() => []);
    for (const f of tree) {
      if (!f.oopif && f.depth === 0) continue;
      if (f.oopif) {
        const fsid = await this.oopifSession(h, f.frameId).catch(() => undefined);
        if (!fsid) continue;
        if (!this.isBidi(h) && !this.ever_password_preload_sessions.has(fsid)) {
          await h.client.send("Page.addScriptToEvaluateOnNewDocument", { source, worldName: EVER_PASSWORD_WORLD, runImmediately: true }, fsid).catch(() => undefined);
          this.ever_password_preload_sessions.add(fsid);
        }
        await this.evaluate_in_ever_password_world(h, fsid, source).catch(() => undefined);
      } else {
        await this.evalInFrame(h, sessionId, f.frameId, source, 15_000, EVER_PASSWORD_WORLD).catch(() => undefined);
      }
    }
  }

  /** Install the privacy watcher at document start so attachShadow is hooked before page scripts run. */
  private async ensure_privacy_preload(h: BrowserHandle, sessionId: string): Promise<void> {
    const source = privacy_watch_script(this.privacy_watch_slot, this.privacy_watch_brand, false, this.privacy_watch_read_token);
    // AG-CR-191 delta #3: mark registered only after registration succeeds, so a failed registration is retried.
    if (this.isBidi(h)) {
      if (this.privacy_preload_handles.has(h)) return;
      await h.client.send("Page.addScriptToEvaluateOnNewDocument", { source }, sessionId);
      this.privacy_preload_handles.add(h);
      return;
    }
    if (this.privacy_preload_sessions.has(sessionId)) return;
    await h.client.send("Page.addScriptToEvaluateOnNewDocument", { source }, sessionId);
    this.privacy_preload_sessions.add(sessionId);
  }

  /**
   * AG-CR-191 delta #2: browser-side view of closed shadow roots, including declarative
   * closed shadow roots and roots created by a pre-saved attachShadow.
   * Does not enable Runtime and does not run page JavaScript.
   */
  private async closed_shadow_snapshot_private(h: BrowserHandle, sessionId: string): Promise<boolean> {
    let tid: string | undefined;
    for (const [k, v] of this.sessionToTarget) {
      if (k.endsWith(":" + sessionId)) { tid = v; break; }
    }
    const doc_id = tid ? this.field_history.current_document_id(tid) : null;
    if (this.isBidi(h)) {
      const tree = await this.frameTree(h, sessionId).catch(() => []);
      const ids = tree.length ? tree.map((n) => n.frameId) : [sessionId];
      for (const frame_id of ids) {
        // AG-CR-191 delta #3: a scan error fails closed (private); a successful empty tree stays clean.
        const hit = await h.client.send<{ tree?: unknown }>("BCM.closedShadowPrivate", { frameId: frame_id }, sessionId).catch(() => null);
        if (!hit || hit.tree === undefined || hit.tree === null) {
          if (doc_id) this.field_history.record_document_sensitive(doc_id, "snapshot-unavailable");
          return true;
        }
        if (doc_id) this.field_history.record_pierced_snapshot(doc_id, hit.tree);
        if (snapshot_has_private_field(hit.tree)) return true;
      }
      return false;
    }
    const doc = await h.client.send<{ root?: unknown }>("DOM.getDocument", { depth: -1, pierce: true }, sessionId);
    if (!doc || doc.root === undefined || doc.root === null) {
      if (doc_id) this.field_history.record_document_sensitive(doc_id, "snapshot-unavailable");
      return true;
    }
    if (doc_id) this.field_history.record_pierced_snapshot(doc_id, doc.root);
    if (snapshot_has_private_field(doc.root)) return true;
    const tree = await this.frameTree(h, sessionId).catch(() => []);
    for (const f of tree) {
      if (!f.oopif) continue;
      const fsid = await this.oopifSession(h, f.frameId).catch(() => undefined);
      if (!fsid) {
        if (doc_id) this.field_history.record_document_sensitive(doc_id, "snapshot-unavailable");
        return true;
      }
      const child = await h.client.send<{ root?: unknown }>("DOM.getDocument", { depth: -1, pierce: true }, fsid).catch(() => null);
      if (!child || child.root === undefined || child.root === null) {
        if (doc_id) this.field_history.record_document_sensitive(doc_id, "snapshot-unavailable");
        return true;
      }
      if (doc_id) this.field_history.record_pierced_snapshot(doc_id, child.root);
      if (snapshot_has_private_field(child.root)) return true;
    }
    return false;
  }

  private async flushPendingLogs(tid: string, attempt = 0): Promise<void> {
    const o = this.observations.get(tid);
    if (!o || !o.flushCtx) return;
    if (!o.pendConsole.length && !o.pendNetwork.length) return;
    const h = o.flushCtx.h as BrowserHandle;
    const sid = this.sessions.get(tid);
    const pc = o.pendConsole; const pn = o.pendNetwork;
    o.pendConsole = []; o.pendNetwork = [];
    const nav = o.navSeq;
    const drop = () => { for (const n of pn) if (n.method !== "") o.droppedRequests.add(n.id); };
    if (!sid || !this.ownership.isOwned(tid)) { drop(); return; }
    if (this.privacyLocks.get(tid)?.locked) { drop(); return; }
    const pr = await this.probePrivate(h, tid, sid);
    if (o.navSeq !== nav) { drop(); return; } // navigated while checking: cannot prove these were captured on a safe page
    if (pr.failed && this.observations.get(tid)?.dialog) {
      // Dialog blocks page scripts; retry shortly, but never keep entries indefinitely.
      if (attempt < 20) { o.pendConsole = pc.concat(o.pendConsole); o.pendNetwork = pn.concat(o.pendNetwork); await sleep(250); return this.flushPendingLogs(tid, attempt + 1); }
      drop(); return;
    }
    if (pr.failed || pr.now || pr.seen) { drop(); return; }
    const private_until = this.private_until_ms.get(tid);
    for (const e of pc) {
      if (private_until !== undefined) {
        const emitted = this.log_emitted_at_ms.get(e);
        // Fail closed: a console entry with no emission time cannot be proven to be after the private interval.
        if (emitted === undefined || emitted <= private_until) continue;
      }
      pushConsole(o, e);
    }
    for (const n of pn) {
      if (n.method !== "" && private_until !== undefined) {
        const emitted = this.log_emitted_at_ms.get(n);
        // Fail closed: a request that may have started during a private interval is dropped even if
        // an earlier flush already consumed the sticky seen flag before this event arrived.
        if (emitted === undefined || emitted <= private_until) {
          o.droppedRequests.add(n.id);
          continue;
        }
      }
      if (n.method !== "") {
        const { failed, ...rest } = n;
        const existing = o.network.find((x) => x.id === n.id);
        if (existing && failed === undefined && n.status !== undefined && rest.status !== undefined && existing.status === undefined) existing.status = n.status;
        pushNetwork(o, rest as NetworkEntry);
        continue;
      }
      if (o.droppedRequests.has(n.id)) continue;
      const e = [...o.network].reverse().find((x) => x.id === n.id);
      if (!e) continue;
      const kind = String(n.failed).split(":")[1];
      const info = JSON.parse(String(n.failed).slice(String(n.failed).indexOf(":", String(n.failed).indexOf(":") + 1) + 1));
      if (kind === "Network.responseReceived") { e.status = info.s; if (info.t) e.type = String(info.t); }
      else if (kind === "Network.loadingFailed") { e.failed = sanitizeText(String(info.e ?? "failed"), 200); }
      e.durationMs = Date.now() - e.startedAt;
    }
  }

  /** Wait for pending log entries to be privacy-checked (bounded). */
  private async settleLogs(tid: string): Promise<void> {
    const o = this.obs(tid);
    for (let i = 0; i < 40 && (o.flush || o.pendConsole.length || o.pendNetwork.length); i++) {
      if (!o.flush && (o.pendConsole.length || o.pendNetwork.length)) await this.flushPendingLogs(tid);
      else await sleep(100);
    }
  }

  private handleDownloadEvent(method: string, params: any): void {
    const frameId = typeof params?.frameId === "string" ? params.frameId : undefined;
    const guid = String(params?.guid ?? "");
    if (method === "Browser.downloadWillBegin") {
      if (!frameId || !this.ownership.isOwned(frameId)) return; // owned tabs only
      if (this.privacyLocks.get(frameId)?.locked) return;
      const o = this.obs(frameId);
      o.downloads.push({
        id: guid, url: sanitizeUrl(params?.url), suggestedFilename: path.basename(String(params?.suggestedFilename ?? guid)),
        state: "inProgress", receivedBytes: 0, totalBytes: 0,
      });
      return;
    }
    for (const o of this.observations.values()) {
      const d = o.downloads.find((x) => x.id === guid);
      if (!d) continue;
      d.receivedBytes = Number(params?.receivedBytes ?? d.receivedBytes);
      d.totalBytes = Number(params?.totalBytes ?? d.totalBytes);
      const st = String(params?.state ?? "");
      if (st === "completed" || st === "canceled") {
        d.state = st;
        if (st === "completed") d.path = typeof params?.filePath === "string" ? params.filePath : path.join(this.companionDir("downloads"), guid);
      if (st === "completed") {
        try { const stt = fs.statSync(d.path!); d.receivedBytes = stt.size; d.totalBytes = stt.size; } catch { /* file may be elsewhere */ }
      }
      }
    }
  }

  // ---------- frames (AG-CR-026) ----------

  /** Sessions attached to out-of-process iframe targets (CDP), keyed by iframe target id. */
  private oopifSessions = new Map<string, string>();

  private async frameTree(h: BrowserHandle, sessionId: string): Promise<FrameNode[]> {
    const out: FrameNode[] = [];
    try {
      const r = await h.client.send<{ frameTree: any }>("Page.getFrameTree", {}, sessionId);
      const walk = (n: any, parentId: string | undefined, depth: number) => {
        out.push({ frameId: String(n.frame.id), parentId, url: String(n.frame.url ?? ""), depth });
        for (const c of n.childFrames ?? []) walk(c, String(n.frame.id), depth + 1);
      };
      if (r?.frameTree) walk(r.frameTree, undefined, 0);
    } catch { /* frame tree unavailable */ }
    // CDP: cross-site (out-of-process) iframes are separate targets and missing from Page.getFrameTree.
    // An iframe target belongs to this tab when the tab session can resolve its frame owner element.
    if (out.length && !this.isBidi(h)) {
      const rootId = out[0].frameId;
      const known = new Set(out.map((f) => f.frameId));
      try {
        const t = await h.client.send<{ targetInfos: Array<{ targetId: string; type: string; url: string }> }>("Target.getTargets", {});
        for (const ti of t.targetInfos ?? []) {
          if (ti.type !== "iframe" || known.has(ti.targetId)) continue;
          try {
            await h.client.send("DOM.getFrameOwner", { frameId: ti.targetId }, sessionId);
            let frame_owner: string | undefined;
            for (const [tid, sid] of this.sessions) if (sid === sessionId) { frame_owner = tid; break; }
            frame_owner ??= this.background_session_owners.get(h.client)?.get(sessionId);
            if (frame_owner) {
              let owners = this.background_frame_owners.get(h.client);
              if (!owners) { owners = new Map(); this.background_frame_owners.set(h.client, owners); }
              owners.set(ti.targetId, frame_owner);
              const existing_child = this.oopifSessions.get(ti.targetId);
              if (existing_child) {
                let sessions = this.background_session_owners.get(h.client);
                if (!sessions) { sessions = new Map(); this.background_session_owners.set(h.client, sessions); }
                sessions.set(existing_child, frame_owner);
                await this.enable_dom_tracking(h, existing_child);
              }
            }
            out.push({ frameId: ti.targetId, parentId: rootId, url: ti.url ?? "", depth: 1, oopif: true });
          } catch { /* belongs to another tab */ }
        }
      } catch { /* ignore */ }
    }
    return out;
  }

  private async oopifSession(h: BrowserHandle, frameId: string): Promise<string> {
    const existing = this.oopifSessions.get(frameId);
    if (existing) return existing;
    const { sessionId } = await h.client.send<{ sessionId: string }>("Target.attachToTarget", { targetId: frameId, flatten: true });
    this.oopifSessions.set(frameId, sessionId);
    if (!this.isBidi(h)) {
      const owner = this.background_frame_owners.get(h.client)?.get(frameId);
      if (owner) {
        let owners = this.background_session_owners.get(h.client);
        if (!owners) { owners = new Map(); this.background_session_owners.set(h.client, owners); }
        owners.set(sessionId, owner);
        await this.enable_dom_tracking(h, sessionId);
      }
    }
    if (!this.isBidi(h) && !this.ever_password_preload_sessions.has(sessionId)) {
      await h.client.send("Page.enable", {}, sessionId).catch(() => undefined);
      await h.client.send("Page.addScriptToEvaluateOnNewDocument", { source: EVER_PASSWORD_WATCH_SCRIPT, worldName: EVER_PASSWORD_WORLD, runImmediately: true }, sessionId).catch(() => undefined);
      this.ever_password_preload_sessions.add(sessionId);
      await this.evaluate_in_ever_password_world(h, sessionId, EVER_PASSWORD_WATCH_SCRIPT).catch(() => undefined);
    }
    return sessionId;
  }

  private async isOopif(h: BrowserHandle, sessionId: string, frameId: string): Promise<boolean> {
    if (this.isBidi(h)) return false;
    if (this.oopifSessions.has(frameId)) return true;
    return (await this.frameTree(h, sessionId)).some((f) => f.frameId === frameId && f.oopif);
  }


  /** Map a same-origin frame= ref to the child frame that owns the element, so classification reads that frame's isolated WeakSet. */
  private async same_origin_frame_target(
    h: BrowserHandle,
    sessionId: string,
    ref: string | undefined,
  ): Promise<{ frameId: string; inner: string } | null> {
    if (!ref || !/(?:^| >> )frame=/.test(ref)) return null;
    const parts = ref.split(" >> ");
    let current_frame: string | undefined;
    let current_session = sessionId;
    let i = 0;
    while (i < parts.length) {
      const part = parts[i];
      if (!part.startsWith("frame=")) break;
      const frame_sel = part.slice("frame=".length);
      const index = await this.evalInFrame<number>(h, current_session, current_frame, withHelpers(`
        const frames = Array.from(document.querySelectorAll("iframe, frame"));
        let found = null;
        try { found = bcmFind(${jsString(frame_sel)}); } catch { found = null; }
        const el = found && found.el ? found.el : null;
        return el ? frames.indexOf(el) : -1;
      `), 15_000, EVER_PASSWORD_WORLD).catch(() => -1);
      if (typeof index !== "number" || index < 0) return null;
      const tree = await this.frameTree(h, sessionId);
      const parent_id = current_frame ?? tree.find((f) => f.depth === 0)?.frameId;
      const children = tree.filter((f) => f.parentId === parent_id);
      const child = children[index];
      if (!child) return null;
      current_frame = child.frameId;
      if (child.oopif) current_session = await this.oopifSession(h, child.frameId).catch(() => current_session);
      i++;
      while (i < parts.length && parts[i].startsWith("shadow=")) i++;
    }
    if (!current_frame) return null;
    const inner = parts.slice(i).join(" >> ") || "*";
    return { frameId: current_frame, inner };
  }

  /** Evaluate in a frame. Top frame uses the tab session; child frames use isolated worlds (CDP) or the child context (BiDi). */
  private async evalInFrame<T>(h: BrowserHandle, sessionId: string, frameId: string | undefined, expression: string, timeoutMs = 15_000, sandbox?: string): Promise<T> {
    let contextId: number | string | undefined;
    let useBidiFrame = false;
    if (frameId && this.isBidi(h)) {
      useBidiFrame = frameId !== sessionId;
    } else if (frameId && await this.isOopif(h, sessionId, frameId)) {
      const fsid = await this.oopifSession(h, frameId);
      if (sandbox) {
        return this.evaluate_in_ever_password_world<T>(h, fsid, expression);
      }
      const rr = await h.client.send<any>("Runtime.evaluate", { expression, returnByValue: true, awaitPromise: true }, fsid, timeoutMs);
      if (rr.exceptionDetails) throw new Error(rr.exceptionDetails.exception?.description ?? rr.exceptionDetails.text ?? "Page script error");
      return rr.result?.value as T;
    } else if (frameId) {
      const w = await h.client.send<{ executionContextId: number }>("Page.createIsolatedWorld", { frameId, worldName: sandbox || "bcm", grantUniveralAccess: false }, sessionId);
      contextId = w.executionContextId;
    } else if (sandbox && !this.isBidi(h)) {
      const tree = await h.client.send<{ frameTree: { frame: { id: string } } }>("Page.getFrameTree", {}, sessionId);
      const w = await h.client.send<{ executionContextId: number }>("Page.createIsolatedWorld", { frameId: tree.frameTree.frame.id, worldName: sandbox, grantUniveralAccess: false }, sessionId);
      contextId = w.executionContextId;
    }
    const r = useBidiFrame
      ? await h.client.send<any>("BCM.evaluateInFrame", { frameId, expression, ...(sandbox ? { sandbox } : {}) }, undefined, timeoutMs)
      : await h.client.send<any>("Runtime.evaluate", { expression, returnByValue: true, awaitPromise: true, ...(contextId !== undefined ? { contextId } : {}), ...(sandbox && this.isBidi(h) ? { sandbox } : {}) }, sessionId, timeoutMs);
    if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description ?? r.exceptionDetails.text ?? "Page script error");
    return r.result?.value as T;
  }

  /**
   * Resolve an element ref (plain selector, shadow=/frame= chain, or xframe=<frameId> >> inner) to the
   * session/frame in which it lives and its centre point in top-level viewport coordinates.
   */
  private async locateRef(
    h: BrowserHandle,
    sessionId: string,
    ref: string,
    opts: { scroll?: boolean; point?: boolean } = {},
  ): Promise<{ found: boolean; frameId?: string; localRef: string; x?: number; y?: number; visible?: boolean; disabled?: boolean; crossOrigin?: boolean }> {
    let frameId: string | undefined;
    let localRef = ref;
    let offset = { x: 0, y: 0 };
    const m = /^xframe=([^\s]+) >> ([\s\S]+)$/.exec(ref);
    if (m) {
      frameId = m[1];
      localRef = m[2];
      offset = await this.frameOffset(h, sessionId, frameId);
    }
    const expr = withHelpers(`
  let f;
  try { f = bcmFind(${jsString(localRef)}); } catch (e) { return { found: false, error: String(e && e.message || e) }; }
  if (!f) return { found: false };
  const pt = ${opts.point === false ? "null" : "bcmPoint(f, " + (opts.scroll === false ? "false" : "true") + ")"};
  const el = f.el;
  return { found: true, x: pt ? pt.x : undefined, y: pt ? pt.y : undefined,
    visible: bcmVisible(el, f.win), disabled: !!(el.disabled || el.getAttribute("aria-disabled") === "true") };`);
    const res = await this.evalInFrame<any>(h, sessionId, frameId, expr);
    if (!res?.found) return { found: false, frameId, localRef, crossOrigin: Boolean(frameId) };
    return {
      found: true, frameId, localRef, crossOrigin: Boolean(frameId),
      ...(typeof res.x === "number" ? { x: res.x + offset.x, y: res.y + offset.y } : {}),
      visible: res.visible, disabled: res.disabled,
    };
  }

  /** Top-viewport offset of a (cross-origin) frame's content box, walking up through parent frames. */
  private async frameOffset(h: BrowserHandle, sessionId: string, frameId: string): Promise<{ x: number; y: number }> {
    const tree = await this.frameTree(h, sessionId);
    let cur = tree.find((f) => f.frameId === frameId);
    if (!cur) throw new Error("Frame " + frameId + " is not part of this tab (it may have navigated; re-run extract_page).");
    let x = 0, y = 0;
    while (cur && cur.parentId) {
      const parent: FrameNode = tree.find((f) => f.frameId === cur!.parentId)!;
      const off = await this.childFrameOffset(h, sessionId, parent, cur);
      x += off.x; y += off.y;
      cur = parent;
    }
    return { x, y };
  }

  private async childFrameOffset(h: BrowserHandle, sessionId: string, parent: FrameNode, child: FrameNode): Promise<{ x: number; y: number }> {
    if (!this.isBidi(h)) {
      try {
        const owner = await h.client.send<{ backendNodeId: number }>("DOM.getFrameOwner", { frameId: child.frameId }, sessionId);
        const bm = await h.client.send<{ model: { content: number[]; border: number[] } }>("DOM.getBoxModel", { backendNodeId: owner.backendNodeId }, sessionId);
        const c = bm.model.content;
        return { x: c[0], y: c[1] };
      } catch { /* fall through to script-based lookup */ }
    }
    // Script fallback: match the iframe in the parent document by src / order.
    const siblings = (await this.frameTree(h, sessionId)).filter((f) => f.parentId === parent.frameId);
    const idx = siblings.findIndex((f) => f.frameId === child.frameId);
    const expr = `(() => {
      const fs = Array.from(document.querySelectorAll("iframe, frame"));
      const want = ${jsString(child.url)};
      let el = fs.filter((f) => { try { return new URL(f.src, location.href).href === want; } catch { return false; } });
      const f = el.length === 1 ? el[0] : fs[${idx}];
      if (!f) return null;
      try { f.scrollIntoView({ block: "nearest", inline: "nearest", behavior: "instant" }); } catch {}
      const r = f.getBoundingClientRect();
      return { x: r.left + (f.clientLeft || 0), y: r.top + (f.clientTop || 0) };
    })()`;
    const off = await this.evalInFrame<{ x: number; y: number } | null>(h, sessionId, parent.depth === 0 ? undefined : parent.frameId, expr).catch(() => null);
    return off ?? { x: 0, y: 0 };
  }

  // ---------- AG-CR-023: page status ----------

  private async pageSnapshot(h: BrowserHandle, targetId: string, sessionId: string): Promise<PageSnapshot> {
    const o = this.obs(targetId);
    const url = (await this.getTargetUrl(h, targetId)) ?? "";
    if (o.crashed) return { url, crashed: true };
    if (o.dialog) return { url, dialog: o.dialog };
    try {
      const s = await this.evaluate_in_ever_password_world<any>(h, sessionId, withHelpers(`
  ${FIELD_HISTORY_REDACT_EXTRACT_JS}
  const txt = document.body ? (document.body.innerText || "") : "";
  let hash = 5381; for (let i = 0; i < txt.length; i++) hash = ((hash << 5) + hash + txt.charCodeAt(i)) | 0;
  let fields = 0, fv = 5381;
  const all = [];
  const collect = (root) => { for (const el of root.querySelectorAll("input, textarea, select")) all.push(el); for (const el of root.querySelectorAll("*")) if (el.shadowRoot) collect(el.shadowRoot); };
  collect(document);
  for (const el of all) { fields++; const v = el.type === "checkbox" || el.type === "radio" ? String(el.checked) : String(el.value ?? ""); for (let i = 0; i < v.length; i++) fv = ((fv << 5) + fv + v.charCodeAt(i)) | 0; }
  const vis = (el) => bcmVisible(el);
  const msgs = [];
  const push = (kind, el) => { const t = (el.innerText || "").trim().replace(/\\s+/g, " "); if (t && vis(el) && msgs.length < 8) msgs.push({ kind, text: bcm_redact_limit(t, 200) }); };
  for (const el of document.querySelectorAll('[role="alert"], [aria-invalid="true"], .error, .errors, .alert-danger, .invalid-feedback, [data-error]')) push("error", el);
  for (const el of document.querySelectorAll('[role="status"], .success, .alert-success, .notice-success')) push("success", el);
  let unsaved = false;
  for (const el of all) {
    if (el.disabled || el.readOnly) continue;
    const t = (el.type || "").toLowerCase();
    if (t === "hidden" || t === "submit" || t === "button") continue;
    if (el.tagName === "SELECT") { const def = Array.from(el.options).findIndex((op) => op.defaultSelected); if (el.selectedIndex !== (def < 0 ? 0 : def)) unsaved = true; }
    else if (t === "checkbox" || t === "radio") { if (el.checked !== el.defaultChecked) unsaved = true; }
    else if (String(el.value ?? "") !== String(el.defaultValue ?? "")) unsaved = true;
  }
  for (const el of document.querySelectorAll('[contenteditable="true"], [contenteditable=""]')) { if ((el.innerText || "").trim()) unsaved = true; }
  const blank = !document.body || (txt.trim() === "" && !document.body.querySelector("img, svg, canvas, video, input, button, iframe"));
  return { url: location.href, title: document.title, readyState: document.readyState, textHash: hash, textLength: txt.length, fieldHash: fv, fieldCount: fields, messages: bcm_redact_extracted(msgs), unsavedEdits: unsaved, blank };`));
      return { ...s, crashed: false };
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (/crash/i.test(msg)) { o.crashed = true; return { url, crashed: true }; }
      if (o.dialog) return { url, dialog: o.dialog };
      return { url, unavailable: msg.slice(0, 160) };
    }
  }

  private async buildPageStatus(
    h: BrowserHandle,
    browserKey: BrowserKey,
    targetId: string,
    sessionId: string,
    before: PageSnapshot | undefined,
  ): Promise<Record<string, unknown>> {
    await sleep(250);
    const o = this.obs(targetId);
    if (o.dialog) {
      const inf = (await this.liveTargets(h)).find((t) => t.targetId === targetId);
      const dialog_privacy = await this.reconcilePrivacy(h, targetId, this.sessions.get(targetId) ?? sessionId).catch(() => ({ locked: true } as PrivacyState));
      const hidden = Boolean(dialog_privacy.locked) || await this.dialog_text_hidden(h, targetId);
      this.redact_stored_dialog(targetId, hidden);
      return { url: inf?.url, dialogOpen: this.redact_dialog_info(o.dialog, hidden), privacyLocked: Boolean(dialog_privacy.locked) || Boolean(this.privacyLocks.get(targetId)?.locked), crashed: Boolean(o.crashed), note: "A JavaScript dialog is open; use handle_dialog to accept or dismiss it." };
    }
    const privacy = o.crashed ? { locked: false } as PrivacyState : await this.reconcilePrivacy(h, targetId, this.sessions.get(targetId) ?? sessionId, { forceDomCheck: true }).catch(() => ({ locked: Boolean(this.privacyLocks.get(targetId)?.locked) } as PrivacyState));
    const sid = this.sessions.get(targetId) ?? sessionId;
    const after = await this.pageSnapshot(h, targetId, sid);
    const info = (await this.liveTargets(h)).find((t) => t.targetId === targetId);
    const status: Record<string, unknown> = {
      url: info?.url ?? after.url,
      privacyLocked: Boolean(privacy.locked),
      ...(privacy.locked && privacy.reason ? { privacyReason: privacy.reason } : {}),
      crashed: Boolean(after.crashed),
    };
    if (o.dialog) {
      const hidden = Boolean(privacy.locked) || await this.dialog_text_hidden(h, targetId);
      this.redact_stored_dialog(targetId, hidden);
      status.dialogOpen = this.redact_dialog_info(o.dialog, hidden);
    }
    if (before) status.urlChanged = (before.url ?? "") !== (after.url ?? info?.url ?? "");
    if (privacy.locked) return status; // safe metadata only while locked
    if (after.crashed) return status;
    if (after.dialog) return status;
    if (after.unavailable) { status.unavailable = after.unavailable; return status; }
    status.title = stripCompanionPrefix(String(after.title ?? ""), this.stripLabels(this.tabLabel(targetId)));
    if (before && !before.unavailable) status.titleChanged = (before.title ?? "") !== (after.title ?? "");
    status.loading = after.readyState !== "complete";
    status.blank = Boolean(after.blank);
    status.messages = after.messages ?? [];
    status.unsavedEdits = Boolean(after.unsavedEdits);
    if (before && !before.unavailable && !before.dialog && !before.crashed) {
      const contentChanged = before.textHash !== after.textHash || before.fieldHash !== after.fieldHash;
      status.contentChanged = contentChanged;
      status.changed = Boolean(status.urlChanged) || Boolean(status.titleChanged) || contentChanged;
    }
    void browserKey;
    return status;
  }

  private async guardUnsaved(h: BrowserHandle, targetId: string, sessionId: string, action: string, force?: boolean): Promise<Record<string, unknown> | undefined> {
    if (force) return undefined;
    if (this.privacyLocks.get(targetId)?.locked) return undefined;
    const snap = await this.pageSnapshot(h, targetId, sessionId).catch(() => undefined);
    if (snap?.unsavedEdits) {
      return {
        targetId, blocked: true, unsavedEdits: true,
        message: "This tab has form fields that differ from their initial values (possible unsaved edits). Re-run " + action + " with force: true to proceed.",
      };
    }
    return undefined;
  }

  // ---------- AG-CR-020: wait_for ----------

  async waitFor(
    targetId: string | undefined,
    p: {
      selector?: string; state?: "visible" | "enabled" | "hidden" | "gone";
      text?: string; textGone?: boolean;
      urlContains?: string; urlChanged?: boolean;
      settled?: boolean; quietMs?: number;
      timeoutMs?: number;
    },
  ): Promise<Record<string, unknown>> {
    const ctx0 = await this.requireOwned(targetId, "wait in");
    const { h, targetId: id, browserKey } = ctx0;
    let sessionId = ctx0.sessionId;
    await this.enableObservers(h, browserKey, id, sessionId);
    const timeoutMs = Math.max(100, Math.min(p.timeoutMs ?? 15_000, 120_000));
    const quietMs = Math.max(100, Math.min(p.quietMs ?? 500, 5000));
    const conds: string[] = [];
    if (p.selector) conds.push("selector");
    if (p.text !== undefined) conds.push("text");
    if (p.urlContains !== undefined) conds.push("urlContains");
    if (p.urlChanged) conds.push("urlChanged");
    if (p.settled) conds.push("settled");
    if (conds.length === 0) throw new Error("wait_for needs at least one condition: selector, text, urlContains, urlChanged or settled.");
    const startUrl = (await this.getTargetUrl(h, id)) ?? "";
    const started = Date.now();
    const results: Record<string, boolean> = {};
    let lastMutation = Date.now();
    let privacyLockedOnce = false;

    const checkSelector = async (): Promise<boolean> => {
      const loc = await this.locateRef(h, this.sessions.get(id) ?? sessionId, p.selector!, { scroll: false, point: false });
      const state = p.state ?? "visible";
      if (state === "gone") return !loc.found;
      if (state === "hidden") return !loc.found || !loc.visible;
      if (!loc.found) return false;
      if (state === "enabled") return Boolean(loc.visible) && !loc.disabled;
      return Boolean(loc.visible);
    };

    while (true) {
      sessionId = this.sessions.get(id) ?? sessionId;
      const o = this.obs(id);
      const url = (await this.getTargetUrl(h, id)) ?? "";
      const privacy = await this.reconcilePrivacy(h, id, sessionId).catch(() => ({ locked: Boolean(this.privacyLocks.get(id)?.locked) } as PrivacyState));
      const locked = Boolean(privacy.locked);
      if (locked) privacyLockedOnce = true;
      // URL conditions use URL metadata only and are safe while locked.
      if (p.urlContains !== undefined) results.urlContains = url.includes(p.urlContains);
      if (p.urlChanged) results.urlChanged = url !== startUrl;
      if (locked) {
        // Content conditions are never evaluated while locked; report them as not checked.
        for (const c of ["selector", "text", "settled"]) if (conds.includes(c)) results[c] = false;
      } else if (o.dialog) {
        const hidden = locked || await this.dialog_text_hidden(h, id);
        this.redact_stored_dialog(id, hidden);
        return { targetId: id, met: false, dialogOpen: this.redact_dialog_info(o.dialog, hidden), waitedMs: Date.now() - started, message: "A JavaScript dialog is open; handle it with handle_dialog." };
      } else {
        try {
          if (p.selector) results.selector = await checkSelector();
          if (p.text !== undefined || p.settled) {
            const r = await this.evaluate<{ hasText: boolean; sinceMutation: number; ready: string }>(h, sessionId, `(() => {
              if (!window.__bcmMut) { window.__bcmMut = { t: Date.now() }; try { new MutationObserver(() => { window.__bcmMut.t = Date.now(); }).observe(document, { subtree: true, childList: true, attributes: true, characterData: true }); } catch {} }
              const want = ${jsString(p.text ?? "")};
              const has = want ? ((document.body && document.body.innerText) || "").includes(want) : false;
              return { hasText: has, sinceMutation: Date.now() - window.__bcmMut.t, ready: document.readyState };
            })()`);
            if (p.text !== undefined) results.text = p.textGone ? !r.hasText : r.hasText;
            if (p.settled) results.settled = r.ready === "complete" && r.sinceMutation >= quietMs;
            lastMutation = Date.now() - r.sinceMutation;
          }
        } catch {
          // mid-navigation: treat as not yet met
        }
      }
      const allMet = conds.every((c) => results[c]);
      const elapsed = Date.now() - started;
      if (allMet || elapsed >= timeoutMs) {
        const met = conds.filter((c) => results[c]);
        const unmet = conds.filter((c) => !results[c]);
        void lastMutation;
        if (allMet && (p.selector || p.text || p.urlContains)) {
          this.append_script_step(id, (n) => ({
            step: n,
            action: "wait_for",
            ...(p.selector ? { selector: p.selector } : {}),
            ...(p.text ? { text: p.text } : {}),
            ...(p.urlContains ? { url_contains: sanitize_url_contains(p.urlContains) } : {}),
            ...(p.timeoutMs !== undefined ? { timeout_ms: p.timeoutMs } : {}),
          }));
        }
        return {
          targetId: id,
          met: allMet,
          timedOut: !allMet,
          conditionsMet: met,
          conditionsUnmet: unmet,
          waitedMs: elapsed,
          ...(locked || privacyLockedOnce ? { privacyLocked: locked } : {}),
          ...(locked && unmet.some((c) => ["selector", "text", "settled"].includes(c))
            ? { note: "Privacy lock is on: page-content conditions (selector, text, settled) are not checked and reveal nothing while locked." }
            : {}),
          ...(p.urlChanged || p.urlContains !== undefined ? { url } : {}),
        };
      }
      await sleep(150);
    }
  }

  // ---------- AG-CR-021: handover signal ----------

  async setHandover(
    targetId: string | undefined,
    p: { state: "working" | "your_turn" | "clear"; message?: string },
  ): Promise<Record<string, unknown>> {
    if (p.state === "clear") {
      const { h, targetId: id, sessionId } = await this.requireOwned(targetId, "clear the handover signal on");
      this.handoverTabs.delete(id);
      await this.evaluate(h, this.sessions.get(id) ?? sessionId, HANDOVER_CLEAR_JS).catch(() => undefined);
      return { targetId: id, state: "clear" };
    }
    const { h, targetId: id, sessionId } = await this.requireInteractiveOwned(targetId, "show the handover signal on");
    const message = sanitizeText((p.message ?? (p.state === "working" ? "Please wait" : "Your turn")).trim(), 160);
    const label = this.tabLabel(id);
    await this.evaluate(h, sessionId, handoverShowScript(p.state, message, label));
    // AG-CR-119: the controlling agent icon beside the banner caption (closed shadow root, canvas only).
    await this.evaluate(h, sessionId, agent_icon_script(this.agent_icon_for(this.cursorLabel(id)), "handover")).catch(() => undefined);
    this.handoverTabs.add(id);
    this.ensureHandoverHeartbeat();
    return { targetId: id, state: p.state, message, advisoryOnly: true };
  }

  /** Heartbeat keeps handover banners alive; if the agent disconnects, banners remove themselves. */
  private handoverTabs = new Set<string>();
  private handoverTimer?: NodeJS.Timeout;

  private ensureHandoverHeartbeat(): void {
    if (this.handoverTimer) return;
    this.handoverTimer = setInterval(() => {
      if (this.handoverTabs.size === 0) return;
      for (const id of Array.from(this.handoverTabs)) {
        const sid = this.sessions.get(id);
        if (!sid || !this.ownership.isOwned(id)) { this.handoverTabs.delete(id); continue; }
        const key = this.ownership.get(id)?.browser ?? this.tryPrimaryBrowserKey() ?? "custom";
        const mgr = this.getManagerForKey(key);
        if (!mgr) continue;
        mgr.connect().then((h) => h.client.send("Runtime.evaluate", { expression: "window.__bcmHandover && window.__bcmHandover.beat()", returnByValue: true }, sid, 3000)).catch(() => undefined);
      }
    }, 2000);
    this.handoverTimer.unref?.();
  }

  private async clearHandoverOn(h: BrowserHandle, targetId: string): Promise<void> {
    if (!this.handoverTabs.has(targetId)) return;
    this.handoverTabs.delete(targetId);
    const sid = this.sessions.get(targetId);
    if (sid) await this.evaluate(h, sid, HANDOVER_CLEAR_JS).catch(() => undefined);
  }

  /** AG-CR-021: wait until the user acts on the page (navigation / URL change) — used for handovers. */
  async waitForUser(targetId: string | undefined, p: { timeoutMs?: number; urlContains?: string }): Promise<Record<string, unknown>> {
    const r = await this.waitFor(targetId, p.urlContains ? { urlContains: p.urlContains, timeoutMs: p.timeoutMs ?? 60_000 } : { urlChanged: true, timeoutMs: p.timeoutMs ?? 60_000 });
    return { ...r, userFinished: Boolean(r.met) };
  }

  // ---------- AG-CR-022: fill_form ----------

  async fillForm(
    targetId: string | undefined,
    fields: Array<{ selector?: string; label?: string; value?: string | boolean; checked?: boolean }>,
    opts?: { abort_if_sensitive?: boolean },
  ): Promise<Record<string, unknown>> {
    let owned: { h: BrowserHandle; targetId: string; sessionId: string; browserKey: BrowserKey };
    try {
      owned = await this.requireInteractiveOwned(targetId, "fill a form in");
    } catch (err) {
      if (err instanceof PrivacyStandOffError && Array.isArray(fields) && fields.length > 0) {
        this.append_script_step(err.targetId, (n) => make_person_enters_fill_step(n, fields, err.reason));
      }
      throw err;
    }
    const { h, targetId: id, sessionId } = owned;
    if (!Array.isArray(fields) || fields.length === 0) throw new Error("fill_form needs at least one field.");
    if (fields.length > 50) throw new Error("fill_form accepts at most 50 fields per call.");
    return this.withWorkingTitle(h, id, sessionId, async () => {
      const results: Record<string, unknown>[] = [];
      this.push_script_suppress(id);
      try {
        for (const f of fields) {
          const filled = await this.fillOneField(h, id, f, opts);
          if (filled.sensitive !== true) {
            const closed = await this.has_closed_shadow_root(
              h,
              this.sessions.get(id) ?? sessionId,
              typeof filled.ref === "string" ? filled.ref : f.selector,
              f.label,
            );
            if (closed) {
              filled.sensitive = true;
              if (typeof filled.value === "string" && filled.value && filled.value !== "[sensitive value set]") filled.value = "[sensitive value set]";
              if (opts?.abort_if_sensitive) {
                filled.status = "paused_for_person";
                filled.reason = "closed-shadow-root";
              }
            }
          }
          results.push(filled);
        }
      } finally {
        this.pop_script_suppress(id);
      }
      const privacy = await this.reconcilePrivacy(h, id, this.sessions.get(id) ?? sessionId, { forceDomCheck: true });
      if (this.is_recording_script(id)) {
        let any_person_enters = false;
        let first_reason: string | undefined;
        const script_fields: RunScriptFormField[] = fields.map((f, idx) => {
          const r = results[idx] ?? {};
          const is_sens =
            privacy.locked ||
            Boolean(this.privacyLocks.get(id)?.locked) ||
            r.sensitive === true ||
            is_sensitive_field_hint(f.selector, f.label);
          if (is_sens) {
            any_person_enters = true;
            const reason = privacy.reason ?? this.privacyLocks.get(id)?.reason ?? "sensitive-field";
            first_reason ??= reason;
            return {
              ...(f.selector ? { selector: f.selector } : {}),
              ...(f.label ? { label: f.label } : {}),
              person_enters: true as const,
              note: PERSON_ENTERS_NOTE,
              reason,
            };
          }
          if (typeof f.value === "string" && this.script_recordings.get(id)?.keep_typed_text !== true) {
            any_person_enters = true;
            first_reason ??= "typed-text-not-kept";
            return {
              ...(f.selector ? { selector: f.selector } : {}),
              ...(f.label ? { label: f.label } : {}),
              person_enters: true as const,
              note: PERSON_ENTERS_NOTE,
              reason: "typed-text-not-kept",
            };
          }
          return {
            ...(f.selector ? { selector: f.selector } : {}),
            ...(f.label ? { label: f.label } : {}),
            ...(f.value !== undefined ? { value: f.value } : {}),
            ...(f.checked !== undefined ? { checked: f.checked } : {}),
          };
        });
        this.append_script_step(id, (n) => ({
          step: n,
          action: "fill_form",
          fields: script_fields,
          ...(any_person_enters
            ? { person_enters: true as const, note: PERSON_ENTERS_NOTE, ...(first_reason ? { reason: first_reason } : {}) }
            : {}),
        }));
      }
      return {
        targetId: id,
        submitted: false,
        fields: results,
        allSet: results.every((r) => r.status === "set"),
        ...(privacy.locked ? { privacyLocked: true, privacyReason: privacy.reason } : {}),
      };
    });
  }

  private async fillOneField(
    h: BrowserHandle,
    id: string,
    f: { selector?: string; label?: string; value?: string | boolean; checked?: boolean },
    opts?: { abort_if_sensitive?: boolean },
  ): Promise<Record<string, unknown>> {
    const sid = () => this.sessions.get(id) ?? "";
    const who = { ...(f.selector ? { selector: f.selector } : {}), ...(f.label ? { label: f.label } : {}) };
    if (!f.selector && !f.label) return { ...who, status: "not found", reason: "Provide selector or label." };
    if (this.privacyLocks.get(id)?.locked) return { ...who, status: "rejected", reason: "Privacy lock is on." };
    const abort_if_sensitive = Boolean(opts?.abort_if_sensitive);
    const wanted = f.value;
    const wantChecked = f.checked ?? (typeof wanted === "boolean" ? wanted : undefined);
    // Step 1: inspect the field and perform script-safe sets (select, checkbox, radio, contenteditable) — never submits.
    const inspectExpr = withHelpers(`
${SENSITIVE_ELEMENT_CLASSIFIER_JS}
  const abort_if_sensitive = ${JSON.stringify(abort_if_sensitive)};
  const wantSel = ${jsString(f.selector ?? "")};
  const wantLabel = ${jsString((f.label ?? "").trim().toLowerCase())};
  const norm = (s) => String(s || "").trim().replace(/\\s+/g, " ").toLowerCase();
  let found = null;
  if (wantSel) { try { found = bcmFind(wantSel); } catch (e) { return { status: "not found", reason: String(e.message || e) }; } }
  else {
    const cands = [];
    const collect = (root, prefix, doc, win, ox, oy) => {
      for (const el of root.querySelectorAll("input, textarea, select, [contenteditable=true], [role=combobox], [role=listbox], [aria-haspopup=listbox]")) cands.push({ el, prefix, doc, win, ox, oy });
      for (const el of root.querySelectorAll("*")) if (el.shadowRoot) collect(el.shadowRoot, (prefix ? prefix + " >> " : "") + "shadow=" + bcmSelectorFor(el), doc, win, ox, oy);
    };
    collect(document, "", document, window, 0, 0);
    const frames = (prefix, doc, ox, oy) => {
      for (const fr of doc.querySelectorAll("iframe, frame")) {
        let cd = null; try { cd = fr.contentDocument; } catch {}
        if (!cd) continue;
        const r = fr.getBoundingClientRect();
        collect(cd, (prefix ? prefix + " >> " : "") + "frame=" + bcmSelectorFor(fr), cd, fr.contentWindow, ox + r.left, oy + r.top);
        frames((prefix ? prefix + " >> " : "") + "frame=" + bcmSelectorFor(fr), cd, ox + r.left, oy + r.top);
      }
    };
    frames("", document, 0, 0);
    const score = (c) => {
      const el = c.el;
      const lab = norm(bcmLabelText(el));
      if (lab === wantLabel) return 3;
      if (norm(el.getAttribute("placeholder")) === wantLabel || norm(el.getAttribute("name")) === wantLabel || norm(el.id) === wantLabel) return 2;
      if (lab && lab.includes(wantLabel)) return 1;
      return 0;
    };
    let best = 0;
    for (const c of cands) { const s = score(c); if (s > best) { best = s; found = { el: c.el, win: c.win, doc: c.doc, offsetX: c.ox, offsetY: c.oy, prefix: c.prefix }; } }
  }
  if (!found || !found.el) return { status: "not found" };
  const el = found.el;
  const win = found.win || window;
  const tag = el.tagName.toLowerCase();
  const type = (el.getAttribute("type") || (tag === "input" ? "text" : "")).toLowerCase();
  const sens_verdict = bcm_classify_sensitive_element(el);
  const sensitive = sens_verdict.sensitive;
  const out = { tag, type, sensitive, sensitive_reason: sens_verdict.reason, disabled: !!(el.disabled || el.readOnly), ref: found.prefix !== undefined ? ((found.prefix ? found.prefix + " >> " : "") + bcmSelectorFor(el)) : wantSel };
  if (abort_if_sensitive && sensitive) return { ...out, status: "paused_for_person", reason: sens_verdict.reason || "sensitive-field" };
  if (out.disabled) return { ...out, status: "rejected", reason: "Field is disabled or read-only." };
  const fire = (e, name) => e.dispatchEvent(new Event(name, { bubbles: true, composed: true }));
  const value = ${JSON.stringify(wanted ?? null)};
  const wantChecked = ${JSON.stringify(wantChecked ?? null)};
  if (tag === "select") {
    const want = norm(value);
    const op = Array.from(el.options).find((o) => norm(o.label || o.text) === want || norm(o.value) === want) || Array.from(el.options).find((o) => want && norm(o.label || o.text).includes(want));
    if (!op) return { ...out, status: "rejected", reason: "No option matches the requested value.", options: Array.from(el.options).slice(0, 30).map((o) => o.label || o.text) };
    if (op.disabled) return { ...out, status: "rejected", reason: "Option is disabled." };
    el.value = op.value;
    fire(el, "input"); fire(el, "change");
    const after_select = bcm_classify_sensitive_element(el);
    if (after_select.sensitive) { out.sensitive = true; out.sensitive_reason = after_select.reason; }
    if (abort_if_sensitive && out.sensitive) return { ...out, sensitive: true, status: "paused_for_person", reason: out.sensitive_reason || "sensitive-field" };
    const sel = el.options[el.selectedIndex];
    const ok = el.value === op.value;
    return { ...out, status: ok ? "set" : "rejected", value: sel ? (sel.label || sel.text) : el.value };
  }
  if (type === "checkbox" || type === "radio") {
    let want = wantChecked;
    if (want === null && typeof value === "string") want = /^(true|yes|on|1|checked)$/i.test(value) ? true : /^(false|no|off|0|unchecked)$/i.test(value) ? false : null;
    if (want === null) want = true;
    if (type === "radio" && want === false) return { ...out, status: "rejected", reason: "Radio buttons cannot be unchecked directly; select another option.", checked: el.checked };
    if (el.checked !== want) {
      try { el.scrollIntoView({ block: "center", behavior: "instant" }); } catch {}
      el.click();
    }
    const after_check = bcm_classify_sensitive_element(el);
    if (after_check.sensitive) { out.sensitive = true; out.sensitive_reason = after_check.reason; }
    if (abort_if_sensitive && out.sensitive) return { ...out, sensitive: true, status: "paused_for_person", reason: out.sensitive_reason || "sensitive-field" };
    return { ...out, status: el.checked === want ? "set" : "rejected", checked: el.checked };
  }
  if (type === "file") return { ...out, status: "rejected", reason: "Use upload_file for file inputs." };
  if (type === "submit" || type === "button" || type === "reset" || type === "image") return { ...out, status: "rejected", reason: "Refusing to act on a button (fill_form never submits)." };
  const role = (el.getAttribute("role") || "").toLowerCase();
  const custom = !(tag === "input" || tag === "textarea" || el.isContentEditable) && (role === "combobox" || role === "listbox" || el.hasAttribute("aria-haspopup"));
  if (custom || (role === "combobox" && tag !== "input")) {
    try { el.scrollIntoView({ block: "center", behavior: "instant" }); } catch {}
    const r = el.getBoundingClientRect();
    return { ...out, status: "custom", x: found.offsetX + r.left + r.width / 2, y: found.offsetY + r.top + r.height / 2 };
  }
  // Text-like: focus + select, then the companion types with real key events.
  try { el.scrollIntoView({ block: "center", behavior: "instant" }); } catch {}
  try { el.focus({ preventScroll: true }); } catch { el.focus(); }
  if (typeof el.select === "function" && type !== "date" && type !== "time" && type !== "datetime-local" && type !== "month" && type !== "week" && type !== "color") { try { el.select(); } catch {} }
  const r = el.getBoundingClientRect();
  const active = (found.doc || document).activeElement;
  const focused = active === el || (active && active.shadowRoot && active.shadowRoot.activeElement === el);
  return { ...out, status: "type", focused: !!focused, x: found.offsetX + r.left + r.width / 2, y: found.offsetY + r.top + r.height / 2, editable: el.isContentEditable };
`);
    let info: any;
    try {
      const xm = f.selector ? /^xframe=([^\s]+) >> ([\s\S]+)$/.exec(f.selector) : null;
      if (xm) {
        // Cross-site frame: run the same inspection inside that frame, and keep the xframe ref for read-back.
        const localExpr = inspectExpr.replace("const wantSel = " + jsString(f.selector ?? ""), "const wantSel = " + jsString(xm[2] ?? ""));
        info = await this.evalInFrame<any>(h, sid(), xm[1], localExpr, 15_000, EVER_PASSWORD_WORLD);
        if (info && typeof info === "object") info.ref = f.selector;
      } else {
        info = await this.evaluate_in_ever_password_world<any>(h, sid(), inspectExpr);
      }
      const frame_ref = typeof info?.ref === "string" ? info.ref : (f.selector ?? "");
      const same_frame = await this.same_origin_frame_target(h, sid(), frame_ref);
      if (same_frame && info && info.el !== null) {
        const inner_verdict = await this.evalInFrame<{ sensitive?: boolean; reason?: string | null }>(h, sid(), same_frame.frameId, withHelpers(`
${SENSITIVE_ELEMENT_CLASSIFIER_JS}
  let f; try { f = bcmFind(${jsString(same_frame.inner)}); } catch { f = null; }
  if (!f || !f.el) return { sensitive: true, reason: "target-not-found" };
  return bcm_classify_sensitive_element(f.el);
`), 15_000, EVER_PASSWORD_WORLD).catch(() => ({ sensitive: true, reason: "sensitivity-check-failed" }));
        if (inner_verdict?.sensitive) {
          info.sensitive = true;
          info.sensitive_reason = inner_verdict.reason || "password-field";
          if (abort_if_sensitive) info.status = "paused_for_person";
        }
      } else if (/(?:^| >> )frame=/.test(frame_ref) && info) {
        info.sensitive = true;
        info.sensitive_reason = "sensitivity-check-failed";
      }
    } catch (e) {
      return { ...who, status: "rejected", sensitive: true, reason: (e as Error).message.slice(0, 200) };
    }
    const base: Record<string, unknown> = { ...who, ...(info?.ref ? { ref: info.ref } : {}), sensitive: typeof info?.sensitive === "boolean" ? info.sensitive : true };
    if (!info || info.status === "not found") return { ...base, status: "not found" };
    if (info.status === "paused_for_person") return { ...base, sensitive: true, status: "paused_for_person", reason: info.reason ?? "sensitive-field" };
    if (info.status === "rejected") return { ...base, status: "rejected", reason: info.reason, ...(info.options ? { options: info.options } : {}), ...(info.checked !== undefined ? { checked: info.checked } : {}) };
    if (info.status === "set") {
      const set_sensitive = base.sensitive === true || info.sensitive === true;
      if (abort_if_sensitive && set_sensitive) return { ...base, sensitive: true, status: "paused_for_person", reason: info.sensitive_reason || "sensitive-field" };
      return { ...base, sensitive: set_sensitive, status: "set", ...(info.value !== undefined ? { value: set_sensitive ? (info.value ? "[sensitive value set]" : "") : info.value } : {}), ...(info.checked !== undefined ? { checked: info.checked } : {}) };
    }

    if (info.status === "custom") {
      return this.fillCustomPicker(h, id, base, info, String(wanted ?? ""));
    }

    // Text-like fields: select-all + type with real key events, then read back.
    const text = String(wanted ?? "");
    const xfill = typeof info.ref === "string" && this.isBidi(h) ? /^xframe=([^\s]+) >> /.exec(info.ref) : null;
    const same_site_direct = typeof info.ref === "string" && this.isBidi(h) && /^frame=/.test(info.ref);
    if (xfill || same_site_direct) {
      // Firefox in-frame fill: focus, classify, and write in one synchronous page turn.
      const same_frame_write = same_site_direct ? await this.same_origin_frame_target(h, sid(), String(info.ref)) : null;
      const frame_id = xfill ? xfill[1] : same_frame_write?.frameId;
      const local_ref = xfill ? String(info.ref).replace(/^xframe=[^\s]+ >> /, "") : (same_frame_write?.inner ?? String(info.ref ?? f.selector ?? ""));
      if (await this.has_closed_shadow_root(h, sid(), f.selector ?? String(info.ref ?? ""), f.label)) {
        if (abort_if_sensitive) throw new SensitiveTargetError("closed-shadow-root");
        base.sensitive = true;
      }
      const wrote = await this.evalInFrame<{ paused?: boolean; written?: boolean; reason?: string }>(h, sid(), frame_id, withHelpers(`
${SENSITIVE_ELEMENT_CLASSIFIER_JS}
  let f; try { f = bcmFind(${jsString(local_ref)}); } catch { f = null; }
  if (!f || !f.el) return { paused: true, reason: "target-not-found" };
  const el = f.el;
  try { el.focus(); } catch {}
  try { el.dispatchEvent(new FocusEvent("focus", { bubbles: false })); } catch {}
  const verdict = bcm_classify_sensitive_element(el);
  if (verdict.sensitive) return { paused: true, reason: verdict.reason || "password-field" };
  const v = ${jsString(text)};
  if (el.isContentEditable) { el.textContent = v; }
  else {
    const proto = el.tagName === "TEXTAREA" ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
    const setter = Object.getOwnPropertyDescriptor(proto, "value")?.set;
    if (setter) setter.call(el, v); else el.value = v;
  }
  el.dispatchEvent(new Event("input", { bubbles: true, composed: true }));
  el.dispatchEvent(new Event("change", { bubbles: true, composed: true }));
  return { written: true };`), 15_000, EVER_PASSWORD_WORLD);
      if (!wrote || wrote.paused) {
        if (abort_if_sensitive) throw new SensitiveTargetError(wrote?.reason || "sensitive-field");
        return { ...base, sensitive: true, status: "paused_for_person", reason: wrote?.reason || "sensitive-field" };
      }
      await sleep(80);
      const rb = await this.readBackField(h, id, info.ref).catch(() => undefined);
      if (!rb || !rb.found) return { ...base, status: "rejected", reason: "Field disappeared after setting." };
      const ok = rb.value === text;
      const is_sens_x = base.sensitive === true || rb.sensitive === true;
      return { ...base, sensitive: is_sens_x, status: ok ? "set" : "rejected", ...(is_sens_x ? { value: rb.value ? "[sensitive value set]" : "" } : { value: rb.value }), ...(!ok ? { reason: "The page did not accept the value (read-back differs)." } : {}) };
    }
    if (!info.focused && typeof info.x === "number") {
      await this.click(id, { x: info.x, y: info.y }).catch(() => undefined);
    }
    const same_site_frame = this.isBidi(h) && typeof info.ref === "string" && /^frame=/.test(info.ref);
    if (abort_if_sensitive || same_site_frame) {
      const live_sens = await this.check_target_sensitivity(
        h,
        sid(),
        id,
        same_site_frame ? String(info.ref) : undefined,
      );
      if (live_sens.sensitive) {
        if (abort_if_sensitive) throw new SensitiveTargetError(live_sens.reason);
        base.sensitive = true;
      }
    }
    if (same_site_frame && abort_if_sensitive) {
      const live_again = await this.check_target_sensitivity(h, sid(), id, String(info.ref));
      if (live_again.sensitive) throw new SensitiveTargetError(live_again.reason);
    }
    const mods = this.platform === "darwin" ? ["Meta"] : ["Control"];
    if (!info.editable) {
      await this.pressKeyOn(h, sid(), "a", mods).catch(() => undefined);
    }
    if (text === "") {
      await this.pressKeyOn(h, sid(), "Delete");
    } else {
      // Typing replaces the selection; for date-like inputs type digits directly.
      const chars = Array.from(text);
      for (let idx = 0; idx < chars.length; idx++) {
        if (abort_if_sensitive) {
          const live_sens = await this.check_target_sensitivity(h, sid(), id);
          if (live_sens.sensitive) throw new SensitiveTargetError(live_sens.reason);
        }
        const ch = chars[idx];
        if (ch === "\n") continue; // never press Enter: fill_form must not submit
        const vk = /[a-zA-Z0-9]/.test(ch) ? ch.toUpperCase().charCodeAt(0) : 0;
        await h.client.send("Input.dispatchKeyEvent", { type: "keyDown", text: ch, unmodifiedText: ch, key: ch, windowsVirtualKeyCode: vk }, sid());
        await h.client.send("Input.dispatchKeyEvent", { type: "keyUp", key: ch, windowsVirtualKeyCode: vk }, sid());
      }
    }
    await sleep(80);
    const rb = await this.readBackField(h, id, info.ref ?? f.selector ?? "").catch(() => undefined);
    if (!rb || !rb.found) return { ...base, status: "rejected", reason: "Field disappeared after typing." };
    const is_sens = base.sensitive === true || rb.sensitive === true;
    const ok = rb.value === text || (text === "" && rb.value === "");
    return {
      ...base,
      sensitive: is_sens,
      status: ok ? "set" : "rejected",
      ...(is_sens ? { value: rb.value ? "[sensitive value set]" : "" } : { value: rb.value }),
      ...(!ok ? { reason: "The page did not accept the value (read-back differs)." } : {}),
    };
  }

  private async readBackField(h: BrowserHandle, id: string, ref: string): Promise<{ found: boolean; value?: string; sensitive?: boolean; text?: string } | undefined> {
    let frameId: string | undefined;
    let local = ref;
    const m = /^xframe=([^\s]+) >> ([\s\S]+)$/.exec(ref);
    if (m) { frameId = m[1]; local = m[2]; }
    else {
      const same = await this.same_origin_frame_target(h, this.sessions.get(id) ?? "", ref);
      if (same) { frameId = same.frameId; local = same.inner; }
    }
    const expr = withHelpers(`
${SENSITIVE_ELEMENT_CLASSIFIER_JS}
  let f; try { f = bcmFind(${jsString(local)}); } catch { f = null; }
  if (!f) return { found: false };
  const el = f.el;
  const sensitive = bcm_classify_sensitive_element(el).sensitive;
  if (el.isContentEditable) return { found: true, value: el.innerText.replace(/\\n$/, ""), sensitive };
  return { found: true, value: String(el.value ?? ""), sensitive };`);
    const rb = await this.evalInFrame<{ found: boolean; value?: string; sensitive?: boolean; text?: string }>(h, this.sessions.get(id) ?? "", frameId, expr, 15_000, EVER_PASSWORD_WORLD);
    if (rb?.found && rb.sensitive !== true) {
      const closed = await this.has_closed_shadow_root(h, this.sessions.get(id) ?? "", ref);
      if (closed) rb.sensitive = true;
    }
    return rb;
  }

  private async fillCustomPicker(h: BrowserHandle, id: string, base: Record<string, unknown>, info: any, wanted: string): Promise<Record<string, unknown>> {
    const sid = () => this.sessions.get(id) ?? "";
    if (typeof info.x !== "number") return { ...base, status: "rejected", reason: "Custom picker is not visible." };
    await this.click(id, { x: info.x, y: info.y });
    await sleep(250);
    const optExpr = withHelpers(`
  const want = ${jsString(wanted.trim().toLowerCase())};
  const opts = bcmShadowDeep(document, '[role="option"], [role="menuitem"], [role="menuitemradio"], li[data-value], .select-option', []);
  const norm = (s) => String(s || "").trim().replace(/\\s+/g, " ").toLowerCase();
  const vis = opts.filter((o) => bcmVisible(o));
  const hit = vis.find((o) => norm(o.innerText || o.textContent) === want) || vis.find((o) => want && norm(o.innerText || o.textContent).includes(want));
  if (!hit) return { found: false, options: vis.slice(0, 30).map((o) => norm(o.innerText || o.textContent)) };
  try { hit.scrollIntoView({ block: "center", behavior: "instant" }); } catch {}
  const r = hit.getBoundingClientRect();
  return { found: true, x: r.left + r.width / 2, y: r.top + r.height / 2 };`);
    const opt = await this.evaluate<any>(h, sid(), optExpr).catch(() => ({ found: false }));
    if (!opt?.found) {
      await this.pressKeyOn(h, sid(), "Escape").catch(() => undefined);
      return { ...base, status: "rejected", reason: "Custom picker option not found.", ...(opt?.options ? { options: opt.options } : {}) };
    }
    await this.click(id, { x: opt.x, y: opt.y });
    await sleep(200);
    const ref = String(info.ref ?? "");
    const rb = await this.evalInFrame<any>(h, sid(), undefined, withHelpers(`
${SENSITIVE_ELEMENT_CLASSIFIER_JS}
  let f; try { f = bcmFind(${jsString(ref)}); } catch { f = null; }
  if (!f) return { found: false };
  const el = f.el;
  const sensitive = bcm_classify_sensitive_element(el).sensitive;
  const hidden = el.querySelector && el.querySelector("input[type=hidden]");
  const shown = (el.innerText || el.textContent || "").trim().replace(/\\s+/g, " ") || String(el.value ?? "") || (hidden ? hidden.value : "");
  return { found: true, sensitive, shown: shown.slice(0, 200), value: hidden ? hidden.value : undefined };`), 15_000, EVER_PASSWORD_WORLD).catch(() => undefined);
    const shown = String(rb?.shown ?? "");
    let is_sens = base.sensitive === true || rb?.sensitive === true;
    if (!is_sens) {
      const closed = await this.has_closed_shadow_root(h, sid(), ref || undefined);
      if (closed) is_sens = true;
    }
    const ok = Boolean(rb?.found) && (shown.toLowerCase().includes(wanted.trim().toLowerCase()) || String(rb?.value ?? "").toLowerCase() === wanted.trim().toLowerCase());
    return {
      ...base,
      sensitive: is_sens,
      status: ok ? "set" : "rejected",
      value: is_sens ? (shown ? "[sensitive value set]" : "") : shown,
      ...(ok ? {} : { reason: "The custom picker choice did not register (read-back differs)." }),
    };
  }

  // ---------- AG-CR-024: console & network logs ----------

  async getConsoleLogs(
    targetId: string | undefined,
    p: { level?: string; contains?: string; limit?: number; clear?: boolean } = {},
  ): Promise<Record<string, unknown>> {
    const { h, targetId: id, sessionId, browserKey } = await this.requireOwned(targetId, "read console logs of");
    await this.enableObservers(h, browserKey, id, sessionId);
    const privacy = await this.reconcilePrivacy(h, id, sessionId);
    // AG-INC-046: lazy console capture. Enable Runtime only for this explicit read on an unlocked tab,
    // then disable it again so the domain is not left active (a later read gets the replay).
    try {
      if (!privacy.locked) {
        await this.enable_runtime_console(h, id, sessionId);
        // Give Chromium's replay of earlier console messages time to arrive before settling.
        if (!this.isBidi(h)) await sleep(250);
      }
      await this.settleLogs(id);
    } finally {
      // Always switch Runtime off again, even if settling fails.
      await this.disable_runtime_console(h, id, sessionId);
    }
    if (privacy.locked) return { targetId: id, privacyLocked: true, privacyReason: privacy.reason, entries: [], note: "Console logs are not captured or returned while the privacy lock is on." };
    const o = this.obs(id);
    let entries = o.console;
    if (p.level) entries = entries.filter((e) => e.level === p.level);
    if (p.contains) entries = entries.filter((e) => e.text.includes(p.contains!));
    const limit = Math.max(1, Math.min(p.limit ?? 100, MAX_LOG_RETURN));
    const out = entries.slice(-limit);
    const total = entries.length;
    if (p.clear) o.console = [];
    return { targetId: id, total, returned: out.length, entries: out };
  }

  async getNetworkLogs(
    targetId: string | undefined,
    p: { urlContains?: string; method?: string; statusMin?: number; statusMax?: number; failedOnly?: boolean; limit?: number; clear?: boolean } = {},
  ): Promise<Record<string, unknown>> {
    const { h, targetId: id, sessionId, browserKey } = await this.requireOwned(targetId, "read network logs of");
    await this.enableObservers(h, browserKey, id, sessionId);
    const privacy = await this.reconcilePrivacy(h, id, sessionId);
    await this.settleLogs(id);
    if (privacy.locked) return { targetId: id, privacyLocked: true, privacyReason: privacy.reason, entries: [], note: "Network logs are not captured or returned while the privacy lock is on." };
    const o = this.obs(id);
    let entries = o.network;
    if (p.urlContains) entries = entries.filter((e) => e.url.includes(p.urlContains!));
    if (p.method) entries = entries.filter((e) => e.method.toUpperCase() === p.method!.toUpperCase());
    if (p.statusMin !== undefined) entries = entries.filter((e) => (e.status ?? 0) >= p.statusMin!);
    if (p.statusMax !== undefined) entries = entries.filter((e) => (e.status ?? 0) <= p.statusMax!);
    if (p.failedOnly) entries = entries.filter((e) => Boolean(e.failed) || (e.status ?? 0) >= 400);
    const limit = Math.max(1, Math.min(p.limit ?? 100, MAX_LOG_RETURN));
    const out = entries.slice(-limit).map(({ startedAt, ...e }) => { void startedAt; return e; });
    const total = entries.length;
    if (p.clear) o.network = [];
    return { targetId: id, total, returned: out.length, entries: out, note: "Headers, cookies and bodies are never captured." };
  }

  // ---------- AG-CR-116: per-tab network request mocking & blocking ----------

  private async handle_fetch_request_paused(
    h: BrowserHandle,
    browserKey: BrowserKey,
    params: any,
    sessionId?: string,
  ): Promise<void> {
    const request_id = typeof params?.requestId === "string" ? params.requestId : "";
    if (!request_id) return;
    const tid = sessionId ? this.sessionToTarget.get(browserKey + ":" + sessionId) : undefined;
    const req_url = typeof params?.request?.url === "string" ? params.request.url : "";
    const req_method = typeof params?.request?.method === "string" ? params.request.method : undefined;

    const continue_req = async (): Promise<void> => {
      try {
        await h.client.send("Fetch.continueRequest", { requestId: request_id }, sessionId);
      } catch { /* tab navigated or closed */ }
    };

    // Security: never intercept unowned tabs, document navigations, tabs mid-navigation
    // awaiting reconcilePrivacy, privacy-locked tabs, or sensitive auth/MFA/captcha URLs.
    if (!tid || !this.ownership.isOwned(tid)) {
      await continue_req();
      return;
    }

    const req_headers = (params?.request?.headers && typeof params.request.headers === "object")
      ? (params.request.headers as Record<string, unknown>)
      : undefined;
    const header_ci = (name: string): string | undefined => {
      if (!req_headers) return undefined;
      for (const [k, v] of Object.entries(req_headers)) {
        if (k.toLowerCase() === name && typeof v === "string") return v;
      }
      return undefined;
    };

    const resource_type = typeof params?.resourceType === "string" ? params.resourceType : "";
    const sec_fetch_dest = (header_ci("sec-fetch-dest") ?? "").toLowerCase();
    const is_document =
      resource_type === "Document" ||
      Boolean(params?.navigation) ||
      sec_fetch_dest === "document" ||
      sec_fetch_dest === "iframe" ||
      sec_fetch_dest === "object" ||
      sec_fetch_dest === "embed";
    // <object>/<embed> document loads are nested documents, never the top-level navigation.
    const is_embedded_document = sec_fetch_dest === "object" || sec_fetch_dest === "embed";
    const is_top_level_document =
      is_document &&
      !is_embedded_document &&
      sec_fetch_dest !== "iframe" &&
      (!params?.frameId || params.frameId === tid);

    const request_frame_id = typeof params?.frameId === "string" ? params.frameId : undefined;
    if (is_top_level_document) {
      this.unchecked_frames.delete(tid);
      this.child_frame_urls.delete(tid);
      this.embedded_top_loads.delete(tid);
      this.top_nav_loading.add(tid);
      this.mark_nav_privacy_pending(tid, req_url);
    } else if (is_document && is_embedded_document && (!request_frame_id || request_frame_id === tid)) {
      // Firefox reports the <object>/<embed> request against the top context, not the child context.
      this.note_embedded_load_on_top(tid, req_url);
    } else if (is_document) {
      // Child-frame document: pause mocking on the owning tab until that frame is reconciled.
      this.mark_child_frame_unchecked(tid, request_frame_id ?? "child-frame", req_url);
    }
    if (is_document) {
      await continue_req();
      return;
    }

    const referer_url = header_ci("referer");
    const origin_url = header_ci("origin");
    const document_url = typeof params?.documentURL === "string" ? params.documentURL : undefined;

    const should_pass_through = (): boolean => {
      if (!this.ownership.isOwned(tid)) return true;
      if (this.nav_privacy_pending.has(tid)) return true;
      if (this.top_nav_loading.has(tid)) return true;
      const unchecked = this.unchecked_frames.get(tid);
      if (unchecked && unchecked.size > 0) return true;
      if (request_frame_id && unchecked?.has(request_frame_id)) return true;
      const known_frames = this.child_frame_urls.get(tid);
      if (request_frame_id && known_frames?.has(request_frame_id) && detectSensitiveUrl(known_frames.get(request_frame_id))) return true;
      if (known_frames) {
        for (const frame_url of known_frames.values()) {
          if (detectSensitiveUrl(frame_url)) return true;
        }
      }
      if (this.privacyLocks.get(tid)?.locked) return true;
      if (detectSensitiveUrl(req_url)) return true;
      const checked_url = this.privacyCheckedUrl.get(tid);
      if (checked_url && detectSensitiveUrl(checked_url)) return true;
      const owned_url = this.ownership.get(tid)?.url;
      if (owned_url && detectSensitiveUrl(owned_url)) return true;
      if (referer_url && detectSensitiveUrl(referer_url)) return true;
      if (origin_url && detectSensitiveUrl(origin_url)) return true;
      if (document_url && detectSensitiveUrl(document_url)) return true;
      return false;
    };

    if (should_pass_through()) {
      await continue_req();
      return;
    }

    const rule = this.network_mocks.match_request(tid, req_url, req_method);
    if (!rule) {
      await continue_req();
      return;
    }

    if (rule.delay_ms > 0) {
      await sleep(rule.delay_ms);
      if (should_pass_through()) {
        await continue_req();
        return;
      }
    }

    try {
      if (rule.action === "block") {
        await h.client.send(
          "Fetch.failRequest",
          { requestId: request_id, errorReason: rule.error_reason },
          sessionId,
        );
      } else {
        await h.client.send(
          "Fetch.fulfillRequest",
          {
            requestId: request_id,
            responseCode: rule.status,
            responsePhrase: http_status_phrase(rule.status),
            responseHeaders: rule.response_headers,
            ...(rule.body_base64 ? { body: rule.body_base64 } : {}),
          },
          sessionId,
        );
      }
    } catch { /* tab navigated or closed mid-request */ }
  }

  async add_network_mock(
    targetId: string | undefined,
    input: NetworkMockInput,
  ): Promise<Record<string, unknown>> {
    const { h, targetId: id, sessionId } = await this.requireInteractiveOwned(targetId, "add a network mock rule on");
    const rule = this.network_mocks.add_rule(id, input);
    if (!this.network_mocks.is_enabled(id)) {
      try {
        await h.client.send(
          "Fetch.enable",
          { patterns: [{ urlPattern: "*", requestStage: "Request" }] },
          sessionId,
        );
        this.network_mocks.set_enabled(id, true);
      } catch (err) {
        this.network_mocks.remove_rule(id, rule.rule_id);
        throw err;
      }
    }
    const listed = this.network_mocks.list_rules(id);
    return {
      target_id: id,
      added: true,
      rule: summarize_mock_rule(rule),
      active_rules: listed.rules.length,
    };
  }

  async list_network_mocks(targetId: string | undefined): Promise<Record<string, unknown>> {
    const { targetId: id } = await this.requireInteractiveOwned(targetId, "list network mock rules on");
    const listed = this.network_mocks.list_rules(id);
    return {
      target_id: id,
      enabled: listed.enabled,
      count: listed.rules.length,
      rules: listed.rules,
    };
  }

  async clear_network_mocks(
    targetId: string | undefined,
    rule_id?: string,
  ): Promise<Record<string, unknown>> {
    const { h, targetId: id, sessionId } = await this.requireInteractiveOwned(targetId, "clear network mock rules on");
    if (rule_id !== undefined) {
      const res = this.network_mocks.remove_rule(id, rule_id);
      if (res.remaining === 0) {
        try { await h.client.send("Fetch.disable", {}, sessionId); } catch { /* ignore */ }
      }
      return {
        target_id: id,
        rule_id,
        removed: res.removed,
        remaining: res.remaining,
      };
    }
    const res = this.network_mocks.clear_tab(id);
    try { await h.client.send("Fetch.disable", {}, sessionId); } catch { /* ignore */ }
    return {
      target_id: id,
      cleared: res.cleared,
      remaining: 0,
    };
  }

  // ---------- AG-CR-025: dialogs, uploads, downloads ----------

  async handleDialog(
    targetId: string | undefined,
    p: { action?: "accept" | "dismiss"; promptText?: string } = {},
  ): Promise<Record<string, unknown>> {
    const { h, targetId: id, sessionId } = p.action
      ? await this.requireInteractiveOwned(targetId, "handle a dialog in")
      : await this.requireOwned(targetId, "handle a dialog in");
    const o = this.obs(id);
    if (!p.action) {
      const dialog = o.dialog ?? null;
      if (!dialog) return { targetId: id, dialogOpen: null };
      // AG-INC-048: metadata stays available while locked, but the dialog text never leaves a locked or unverified tab.
      const privacy = await this.reconcilePrivacy(h, id, sessionId);
      const hidden = Boolean(privacy.locked) || await this.dialog_text_hidden(h, id);
      this.redact_stored_dialog(id, hidden);
      if (hidden) {
        return {
          targetId: id,
          dialogOpen: this.redact_dialog_info(dialog, true),
          privacyLocked: true,
        };
      }
      // Use the stored dialog: a dialog redacted at capture is restored above once freshly verified clean.
      return { targetId: id, dialogOpen: this.redact_dialog_info(o.dialog ?? dialog, false) };
    }
    // AG-INC-050: Wait briefly for Page.javascriptDialogOpening if an action arrived right after triggering prompt/alert/confirm.
    if (!o.dialog) {
      for (let i = 0; i < 16 && !o.dialog; i++) {
        await sleep(25);
      }
    }
    if (!o.dialog) return { targetId: id, handled: false, dialogOpen: null, message: "No dialog is open on this tab." };
    const dialog = o.dialog;
    await h.client.send("Page.handleJavaScriptDialog", { accept: p.action === "accept", ...(p.promptText !== undefined ? { promptText: p.promptText } : {}) }, sessionId);
    o.dialog = undefined;
    return { targetId: id, handled: true, action: p.action, dialog };
  }

  /** AG-CR-140: the single directory upload_file may read from. */
  active_upload_dir(): string {
    const configured = this.config.upload_dir;
    if (configured) return active_upload_dir_path(configured);
    const checked = validate_upload_dir_config(
      this.env.BCM_UPLOAD_DIR !== undefined && this.env.BCM_UPLOAD_DIR !== "" ? this.env.BCM_UPLOAD_DIR : undefined,
      { env: this.env, platform: this.platform, create_default: false },
    );
    return active_upload_dir_path(checked.upload_dir);
  }

  private prepare_upload_dir(): string {
    if (this.config.upload_dir) {
      if (this.config.upload_dir_is_default) {
        validate_upload_dir_config(undefined, { env: this.env, platform: this.platform, create_default: true });
      }
      return this.config.upload_dir;
    }
    const raw = this.env.BCM_UPLOAD_DIR !== undefined && this.env.BCM_UPLOAD_DIR !== "" ? this.env.BCM_UPLOAD_DIR : undefined;
    const checked = validate_upload_dir_config(raw, { env: this.env, platform: this.platform, create_default: true });
    return checked.upload_dir;
  }

  async uploadFile(
    targetId: string | undefined,
    p: { selector: string; files: string[] },
  ): Promise<Record<string, unknown>> {
    if (!p.selector) throw new Error("upload_file needs the selector of a file input.");
    if (!Array.isArray(p.files) || p.files.length === 0) throw new Error("upload_file needs at least one file path.");
    const upload_dir = this.prepare_upload_dir();
    const resolved = validate_upload_file_paths(p.files, upload_dir);
    const { h, targetId: id, sessionId } = await this.requireInteractiveOwned(targetId, "upload a file in");
    let frameId: string | undefined;
    let local = p.selector;
    const m = /^xframe=([^\s]+) >> ([\s\S]+)$/.exec(p.selector);
    if (m) { frameId = m[1]; local = m[2]; }
    const findExpr = withHelpers(`
  let f; try { f = bcmFind(${jsString(local)}); } catch { f = null; }
  if (!f || (f.el.type || "").toLowerCase() !== "file") return null;
  return f.el;`);
    if (this.isBidi(h)) {
      await h.client.send("BCM.setFileInputFiles", { frameId: frameId ?? sessionId, findExpression: findExpr, files: resolved }, sessionId);
    } else {
      let contextId: number | undefined;
      if (frameId) contextId = (await h.client.send<{ executionContextId: number }>("Page.createIsolatedWorld", { frameId, worldName: "bcm" }, sessionId)).executionContextId;
      const r = await h.client.send<any>("Runtime.evaluate", { expression: findExpr, ...(contextId !== undefined ? { contextId } : {}) }, sessionId);
      if (!r.result?.objectId) throw new Error("File input not found: " + p.selector);
      await h.client.send("DOM.setFileInputFiles", { files: resolved, objectId: r.result.objectId }, sessionId);
    }
    await sleep(100);
    const names = await this.evalInFrame<string[] | null>(h, sessionId, frameId, withHelpers(`
  let f; try { f = bcmFind(${jsString(local)}); } catch { f = null; }
  return f && f.el.files ? Array.from(f.el.files).map((x) => x.name) : null;`)).catch(() => null);
    return { targetId: id, selector: p.selector, files: (names ?? resolved.map((f) => path.basename(f))), accepted: Array.isArray(names) && names.length === resolved.length };
  }

  async getDownloads(targetId: string | undefined): Promise<Record<string, unknown>> {
    const { h, targetId: id, sessionId, browserKey } = await this.requireOwned(targetId, "list downloads of");
    await this.enableObservers(h, browserKey, id, sessionId);
    const o = this.obs(id);
    const dir = this.companionDir("downloads");
    if (this.isBidi(h)) {
      // Firefox saves to the companion download folder; report files present there (metadata only).
      const files = fs.readdirSync(dir).filter((f) => !f.endsWith(".part")).map((f) => {
        const st = fs.statSync(path.join(dir, f));
        return { file: f, path: path.join(dir, f), bytes: st.size, modifiedAt: st.mtime.toISOString() };
      });
      return { targetId: id, downloadDir: dir, downloads: o.downloads, files, autoOpened: false };
    }
    return { targetId: id, downloadDir: dir, downloads: o.downloads, autoOpened: false };
  }

  // ---------- AG-CR-027: phone-size views & recordings ----------

  async setViewport(
    targetId: string | undefined,
    p: { preset?: string; width?: number; height?: number; deviceScaleFactor?: number; mobile?: boolean; touch?: boolean; orientation?: "portrait" | "landscape"; reset?: boolean },
  ): Promise<Record<string, unknown>> {
    const { h, targetId: id, sessionId } = await this.requireInteractiveOwned(targetId, "change the viewport of");
    const o = this.obs(id);
    if (p.reset) {
      await h.client.send("Emulation.clearDeviceMetricsOverride", {}, sessionId);
      if (!this.isBidi(h)) {
        await h.client.send("Emulation.setTouchEmulationEnabled", { enabled: false }, sessionId).catch(() => undefined);
        // AG-CR-027: hidden tabs (later tabs, background windows) do not apply a cleared override until
        // their next frame. Capturing a screenshot forces that frame without activating or raising the tab.
        await h.client.send("Page.captureScreenshot", { format: "png" }, this.sessions.get(id) ?? sessionId, 5000).catch(() => undefined);
      }
      o.viewport = undefined;
      const vp = await this.evaluate(h, sessionId, "({ width: innerWidth, height: innerHeight, devicePixelRatio })").catch(() => undefined);
      return { targetId: id, reset: true, viewport: vp };
    }
    const presets: Record<string, { width: number; height: number; dsf: number }> = {
      "iphone-se": { width: 375, height: 667, dsf: 2 },
      "iphone-14": { width: 390, height: 844, dsf: 3 },
      "pixel-7": { width: 412, height: 915, dsf: 2.625 },
      "ipad-mini": { width: 768, height: 1024, dsf: 2 },
    };
    const preset = p.preset ? presets[p.preset] : undefined;
    if (p.preset && !preset) throw new Error("Unknown preset. Use one of: " + Object.keys(presets).join(", "));
    let width = p.width ?? preset?.width;
    let height = p.height ?? preset?.height;
    if (!width || !height) throw new Error("set_viewport needs a preset or width and height.");
    if (p.orientation === "landscape" && height > width) [width, height] = [height, width];
    if (p.orientation === "portrait" && width > height) [width, height] = [height, width];
    width = Math.max(200, Math.min(Math.round(width), 4000));
    height = Math.max(200, Math.min(Math.round(height), 4000));
    const dsf = p.deviceScaleFactor ?? preset?.dsf ?? 1;
    const mobile = p.mobile ?? Boolean(preset);
    // Chrome lays out mobile emulation at 980px when the page has no mobile viewport meta tag.
    // Keep the layout viewport at the requested size; touch emulation is applied separately below.
    await h.client.send("Emulation.setDeviceMetricsOverride", { width, height, deviceScaleFactor: dsf, mobile: this.isBidi(h) ? mobile : false }, sessionId);
    const touch = p.touch ?? mobile;
    let touchApplied = false;
    if (!this.isBidi(h)) {
      const r = await h.client.send("Emulation.setTouchEmulationEnabled", { enabled: touch, maxTouchPoints: 5 }, sessionId).then(() => true).catch(() => false);
      touchApplied = r && touch;
    }
    o.viewport = { width, height, deviceScaleFactor: dsf, mobile, touch: touchApplied, ...(p.orientation ? { orientation: p.orientation } : {}) };
    const vp = await this.evaluate(h, sessionId, "({ width: innerWidth, height: innerHeight, devicePixelRatio, touchPoints: navigator.maxTouchPoints })").catch(() => undefined);
    return { targetId: id, requested: o.viewport, viewport: vp, ...(this.isBidi(h) && touch ? { note: "Touch emulation is not applied on Firefox." } : {}) };
  }



  private geo_grants_file(): string {
    return path.join(path.dirname(this.ownership.file), "browser-companion-geo-grants.json");
  }

  private geo_grant_key(scope: string, origin: string, tab_id: string): string {
    return scope + "\n" + origin + "\n" + tab_id;
  }

  private persist_geo_grants(): void {
    if (this.geo_grants_loading) return;
    const file = this.geo_grants_file();
    try {
      const records = this.geo_grants.records();
      if (records.length === 0) {
        fs.rmSync(file, { force: true });
        return;
      }
      fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
      const tmp = `${file}.${crypto.randomBytes(6).toString("hex")}.tmp`;
      const payload = { version: 1, companionId: this.companion_id, grants: records };
      // Unpredictable name plus O_EXCL | O_NOFOLLOW: never write through a pre-planted file or symlink.
      const fd = fs.openSync(tmp, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW, 0o600);
      try {
        fs.writeFileSync(fd, JSON.stringify(payload) + "\n");
      } finally {
        fs.closeSync(fd);
      }
      try {
        fs.renameSync(tmp, file);
      } catch (err) {
        fs.rmSync(tmp, { force: true });
        throw err;
      }
    } catch {
      /* persistence is best-effort; in-memory tracking still drives revocation */
    }
  }

  /** Load grants persisted by a previous process so a crash/kill cannot orphan them. */
  private load_persisted_geo_grants(): void {
    const file = this.geo_grants_file();
    this.geo_grants_loaded_path = file;
    let parsed: { companionId?: string; grants?: GeoGrantRecord[] } | undefined;
    let fd: number | undefined;
    try {
      if (!fs.lstatSync(file).isFile()) return; // refuse symlinks and non-regular files
      fd = fs.openSync(file, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
      parsed = JSON.parse(fs.readFileSync(fd, "utf8")) as { companionId?: string; grants?: GeoGrantRecord[] };
    } catch {
      return;
    } finally {
      if (fd !== undefined) fs.closeSync(fd);
    }
    if (!parsed || !Array.isArray(parsed.grants)) return;
    if (parsed.companionId && parsed.companionId !== this.companion_id) return;
    this.geo_grants_loading = true;
    try {
      for (const rec of parsed.grants) {
        if (!rec || typeof rec.scope !== "string" || typeof rec.origin !== "string" || !Array.isArray(rec.tab_ids)) continue;
        if (!/^https?:\/\/[^/\s]+$/.test(rec.origin) || rec.scope.length > 64 || rec.origin.length > 512) continue;
        for (const tab_id of rec.tab_ids) {
          if (typeof tab_id !== "string" || tab_id.length === 0 || tab_id.length > 128) continue;
          const key = this.geo_grant_key(rec.scope, rec.origin, tab_id);
          if (this.geo_grants.origins_of_tab(rec.scope, tab_id).includes(rec.origin)) continue;
          this.geo_grants.note_grant(rec.scope, tab_id, rec.origin);
          this.stale_geo_grants.add(key);
        }
      }
    } finally {
      this.geo_grants_loading = false;
    }
  }

  private queue_stale_geo_reconcile(h: BrowserHandle, browser_key: string): void {
    if (this.stale_geo_grants.size === 0) return;
    this.stale_geo_reconcile = this.stale_geo_reconcile
      .then(() => this.reconcile_stale_geo_grants(h, browser_key))
      .catch(() => undefined);
  }

  /**
   * A previous companion process died without disconnectAll(). Its persisted grants are restored
   * to "prompt" on reconnect, unless this process has since taken the same origin over again.
   */
  private async reconcile_stale_geo_grants(h: BrowserHandle, browser_key: string): Promise<void> {
    const stale_origins = new Set<string>();
    for (const key of this.stale_geo_grants) {
      const [scope, origin] = key.split("\n");
      if (scope === browser_key && origin) stale_origins.add(origin);
    }
    for (const origin of stale_origins) {
      const live_holder = this.geo_grants.records().some((rec) =>
        rec.scope === browser_key && rec.origin === origin && rec.tab_ids.some((tab_id) => !this.stale_geo_grants.has(this.geo_grant_key(browser_key, origin, tab_id))),
      );
      if (!live_holder) {
        const restored = await this.restore_geo_prompt_bounded(h, origin);
        if (!restored) continue; // keep the persisted record so a later reconnect can retry
      }
      for (const tab_id of this.geo_grants.tabs_in_scope(browser_key)) {
        const key = this.geo_grant_key(browser_key, origin, tab_id);
        if (!this.stale_geo_grants.has(key)) continue;
        this.stale_geo_grants.delete(key);
        this.geo_grants.drop(browser_key, tab_id, origin);
      }
    }
  }

  private async with_geo_timeout<T>(work: Promise<T>, timeout_ms = 2000): Promise<T | undefined> {
    let timer: NodeJS.Timeout | undefined;
    try {
      return await Promise.race([
        work.catch(() => undefined),
        new Promise<undefined>((resolve) => {
          timer = setTimeout(() => resolve(undefined), timeout_ms);
        }),
      ]);
    } finally {
      if (timer) clearTimeout(timer);
    }
  }

  /** Restore one origin's geolocation permission to "prompt". Returns false on error or timeout. */
  private async restore_geo_prompt_bounded(h: BrowserHandle, origin: string): Promise<boolean> {
    const failed = Symbol("failed");
    const result = await this.with_geo_timeout<unknown>(
      h.client.send("Browser.setPermission", { origin, permission: { name: "geolocation" }, setting: "prompt" }, undefined, 2000).catch(() => failed),
    );
    return result !== failed && result !== undefined;
  }

  /** Restore every tracked geolocation grant to "prompt" while CDP/BiDi sessions are still attached. */
  private async revoke_tracked_geo_grants_before_detach(): Promise<void> {
    await this.stale_geo_reconcile.catch(() => undefined);
    const scopes = this.geo_grants.scopes();
    if (scopes.length === 0) return;
    await Promise.all(scopes.map(async (scope) => {
      try {
        const mgr = this.getManagerForKey(scope as BrowserKey);
        if (!mgr) return;
        const h = await this.with_geo_timeout(mgr.connect());
        if (!h) return;
        const origins = new Set<string>();
        for (const tid of this.geo_grants.tabs_in_scope(scope)) {
          for (const origin of this.geo_grants.origins_of_tab(scope, tid)) origins.add(origin);
        }
        for (const origin of origins) {
          if (!(await this.restore_geo_prompt_bounded(h, origin))) continue;
          for (const tid of this.geo_grants.tabs_in_scope(scope)) this.geo_grants.drop(scope, tid, origin);
        }
      } catch {
        /* one broken browser must not block the others or the detach */
      }
    }));
  }

  /** Transport for geolocation-grant bookkeeping on a tab that may already be closing. */
  private geo_transport(h: BrowserHandle, browser_key: string, tab_id: string): EmulationTransport {
    const sid = this.sessions.get(tab_id);
    return {
      is_bidi: this.isBidi(h),
      send: (method, params) => h.client.send<Record<string, unknown>>(method, params ?? {}, sid),
      send_browser: (method, params) => h.client.send<Record<string, unknown>>(method, params ?? {}, undefined, 5000),
      evaluate_string: async (expression) => {
        if (!sid) return undefined;
        const val = await this.evaluate(h, sid, expression).catch(() => undefined);
        return typeof val === "string" ? val : undefined;
      },
      browser_scope: browser_key,
      geo_grants: this.geo_grants,
      tab_id,
    };
  }

  private async release_geo_grants_for_tab(h: BrowserHandle, browser_key: string, tab_id: string): Promise<void> {
    if (this.geo_grants.origins_of_tab(browser_key, tab_id).length === 0) return;
    await release_tab_geo_grants(this.geo_transport(h, browser_key, tab_id), tab_id).catch(() => undefined);
  }

  /** AG-CR-115: Per-tab emulation overrides (location, timezone, language, color_scheme, reduced_motion, offline). */
  async set_emulation(
    targetId: string | undefined,
    input: EmulationInput,
  ): Promise<EmulationResult> {
    const { h, targetId: id, sessionId } = await this.requireInteractiveOwned(targetId, "change emulation settings on");
    await this.stale_geo_reconcile;
    const tab_obs = this.obs(id);
    if (!tab_obs.emulation) tab_obs.emulation = {};
    const transport = {
      is_bidi: this.isBidi(h),
      send: (method: string, params?: Record<string, unknown>) =>
        h.client.send<Record<string, unknown>>(method, params ?? {}, sessionId),
      send_browser: (method: string, params?: Record<string, unknown>) =>
        h.client.send<Record<string, unknown>>(method, params ?? {}, undefined, 5000),
      evaluate_string: async (expression: string): Promise<string | undefined> => {
        const val = await this.evaluate(h, sessionId, expression);
        return typeof val === "string" ? val : undefined;
      },
      browser_scope: this.ownership.get(id)?.browser ?? this.tryPrimaryBrowserKey() ?? "custom",

      geo_grants: this.geo_grants,
      tab_id: id,
    };
    const result = await apply_emulation(id, transport, tab_obs.emulation, input);
    if (Object.keys(result.active).length === 0 && !tab_obs.emulation.original_user_agent) {
      tab_obs.emulation = undefined;
    }
    return result;
  }

  async recording(
    targetId: string | undefined,
    p: { action: "start" | "stop" | "status"; maxSeconds?: number; intervalMs?: number },
  ): Promise<Record<string, unknown>> {
    const { h, targetId: id, sessionId } = await this.requireOwned(targetId, "record");
    const o = this.obs(id);
    if (p.action === "status") return this.recordingStatus(id);
    if (p.action === "stop") {
      if (!o.recording) return { targetId: id, recording: false, message: "No recording is active on this tab." };
      const rec = o.recording;
      if (rec.timer) clearInterval(rec.timer);
      o.recording = undefined;
      const sid = this.sessions.get(id) ?? sessionId;
      if (!this.privacyLocks.get(id)?.locked) await this.evaluate(h, sid, REC_CLEAR_JS).catch(() => undefined);
      return { targetId: id, recording: false, dir: rec.dir, frames: rec.frames, durationMs: Date.now() - rec.startedAt, format: "png frames (frame-00001.png ...)" };
    }
    if (o.recording) return { ...this.recordingStatus(id), message: "A recording is already active on this tab." };
    await this.requireInteractiveOwned(id, "record");
    const maxMs = Math.max(5, Math.min(p.maxSeconds ?? 60, 300)) * 1000;
    const interval = Math.max(250, Math.min(p.intervalMs ?? 1000, 5000));
    const dir = path.join(this.companionDir("recordings"), new Date().toISOString().replace(/[:.]/g, "-") + "-" + id.slice(0, 8));
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    const rec: RecordingState = { dir, frames: 0, startedAt: Date.now(), maxMs, paused: false, format: "png" };
    let recBusy = false;
    o.recording = rec;
    const tick = async () => {
      if (o.recording !== rec) return;
      if (Date.now() - rec.startedAt >= rec.maxMs) {
        if (rec.timer) clearInterval(rec.timer);
        o.recording = undefined;
        const sid = this.sessions.get(id);
        if (sid && !this.privacyLocks.get(id)?.locked) await this.evaluate(h, sid, REC_CLEAR_JS).catch(() => undefined);
        return;
      }
      const sid = this.sessions.get(id);
      if (!sid) return;
      const url = await this.getTargetUrl(h, id).catch(() => undefined);
      const locked = Boolean(this.privacyLocks.get(id)?.locked) || Boolean(detectSensitiveUrl(url));
      if (locked) { rec.paused = true; return; } // paused while privacy-locked: no frames captured
      if (recBusy) return;
      recBusy = true;
      try {
        // AG-CR-027: check for private fields before each frame (also resets the sticky watch)...
        const before = await this.probePrivate(h, id, sid);
        if (before.now || before.failed || Boolean(this.privacyLocks.get(id)?.locked)) { rec.paused = true; return; }
        rec.paused = false;
        let data: string | undefined;
        try {
          await this.evaluate(h, sid, REC_SHOW_JS).catch(() => undefined);
          ({ data } = await h.client.send<{ data: string }>("Page.captureScreenshot", { format: "png" }, sid, 5000));
        } catch { return; /* skip frame */ }
        // ...and again after it was taken: discard the frame if a private field appeared meanwhile.
        const after = await this.probePrivate(h, id, this.sessions.get(id) ?? sid);
        if (after.now || after.seen || after.failed || Boolean(this.privacyLocks.get(id)?.locked) || o.recording !== rec) {
          rec.paused = after.now || Boolean(this.privacyLocks.get(id)?.locked);
          rec.discarded = (rec.discarded ?? 0) + 1;
          return;
        }
        if (!data) return;
        rec.frames++;
        fs.writeFileSync(path.join(dir, "frame-" + String(rec.frames).padStart(5, "0") + ".png"), Buffer.from(data, "base64"));
      } finally {
        recBusy = false;
      }
    };
    rec.timer = setInterval(() => { void tick(); }, interval);
    rec.timer.unref?.();
    void tick();
    return { targetId: id, recording: true, dir, maxSeconds: maxMs / 1000, intervalMs: interval, visibleIndicator: true };
  }

  private recordingStatus(id: string): Record<string, unknown> {
    const rec = this.obs(id).recording;
    if (!rec) return { targetId: id, recording: false };
    return { targetId: id, recording: true, paused: rec.paused, dir: rec.dir, frames: rec.frames, discardedFrames: rec.discarded ?? 0, elapsedMs: Date.now() - rec.startedAt, maxMs: rec.maxMs };
  }

  // ---------- AG-CR-112: replayable JSON run scripts ----------

  private script_dir(): string {
    return default_script_dir(this.browser.profileDir, this.env);
  }

  private push_script_suppress(target_id: string): void {
    this.script_suppress_depth.set(target_id, (this.script_suppress_depth.get(target_id) ?? 0) + 1);
  }

  private pop_script_suppress(target_id: string): void {
    const next = (this.script_suppress_depth.get(target_id) ?? 0) - 1;
    if (next <= 0) this.script_suppress_depth.delete(target_id);
    else this.script_suppress_depth.set(target_id, next);
  }

  private is_recording_script(target_id: string): boolean {
    const rec = this.script_recordings.get(target_id);
    return Boolean(rec && !rec.replaying && (this.script_suppress_depth.get(target_id) ?? 0) === 0);
  }

  private append_script_step(target_id: string, build_step: (step_num: number) => RunScriptStep): void {
    const rec = this.script_recordings.get(target_id);
    if (!rec || rec.replaying || (this.script_suppress_depth.get(target_id) ?? 0) > 0) return;
    if (rec.steps.length >= MAX_SCRIPT_STEPS) {
      rec.dropped_steps = (rec.dropped_steps ?? 0) + 1;
      return;
    }
    rec.steps.push(build_step(rec.steps.length + 1));
    rec.site_checks.push(this.note_script_site(target_id, rec));
  }

  /** Remember which site the tab is on, so that replay can refuse to act anywhere else. A missed note only makes replay stop sooner. */
  private async note_script_site(target_id: string, rec: ActiveScriptRecording): Promise<void> {
    try {
      const { h } = await this.requireOwned(target_id, "note the site of a recording on");
      const origin = script_origin(await this.getTargetUrl(h, target_id));
      if (origin && !rec.sites.includes(origin) && rec.sites.length < 50) rec.sites.push(origin);
    } catch { /* the tab closed or can't be read */ }
  }

  private async has_closed_shadow_root(
    h: BrowserHandle,
    session_id: string,
    selector?: string,
    label?: string,
    explicit_frame_id?: string,
  ): Promise<boolean> {
    const frame_match = selector ? /^xframe=([^\s]+) >> ([\s\S]+)$/.exec(selector) : null;
    const frame_id = explicit_frame_id ?? (frame_match ? frame_match[1] : undefined);
    const local_sel = frame_match ? frame_match[2] : selector;
    const expr = withHelpers(`return ${build_target_element_locator_script(local_sel, local_sel ? undefined : label)};`);
    try {
      if (this.isBidi(h)) {
        const res = await h.client.send<{ found?: boolean; has_shadow?: boolean; shadow_mode?: string | null }>(
          "BCM.inspectElementShadow",
          { frameId: frame_id ?? session_id, expression: expr },
          session_id,
          5000,
        );
        if (!res || res.found === false || (res as { unverified?: boolean }).unverified) return true;
        if (res.has_shadow && res.shadow_mode !== "open") return true;
        return false;
      }
      let target_sid = session_id;
      let context_id: number | undefined;
      if (frame_id && await this.isOopif(h, session_id, frame_id)) {
        target_sid = await this.oopifSession(h, frame_id);
      } else if (frame_id) {
        const world = await h.client.send<{ executionContextId: number }>(
          "Page.createIsolatedWorld",
          { frameId: frame_id, worldName: "bcm", grantUniveralAccess: false },
          session_id,
        );
        context_id = world.executionContextId;
      }
      const ev = await h.client.send<{ result?: { objectId?: string; subtype?: string }; exceptionDetails?: unknown }>(
        "Runtime.evaluate",
        { expression: expr, returnByValue: false, awaitPromise: false, ...(context_id !== undefined ? { contextId: context_id } : {}) },
        target_sid,
        5000,
      );
      if (ev.exceptionDetails) return true;
      const object_id = ev.result?.objectId;
      if (!object_id) return true;
      try {
        const desc = await h.client.send<{ node?: { shadowRoots?: Array<{ shadowRootType?: string }> } }>(
          "DOM.describeNode",
          { objectId: object_id, depth: 1, pierce: true },
          target_sid,
          5000,
        );
        if (!desc?.node) return true;
        const roots = desc.node.shadowRoots ?? [];
        // Chromium exposes the user-agent shadow tree of ordinary inputs. That is not a closed author root.
        return roots.some((sr) => sr.shadowRootType !== "open" && sr.shadowRootType !== "user-agent");
      } finally {
        await h.client.send("Runtime.releaseObject", { objectId: object_id }, target_sid, 2000).catch(() => undefined);
      }
    } catch {
      // Fail closed: if we cannot inspect whether the host has a closed shadow root, treat it as sensitive.
      return true;
    }
  }

  private async check_frame_active_sensitivity(
    h: BrowserHandle,
    session_id: string,
    target_id: string,
    frame_id: string,
  ): Promise<{ sensitive: boolean; reason: string }> {
    const lock = this.privacyLocks.get(target_id);
    if (lock?.locked) return { sensitive: true, reason: lock.reason ?? "privacy-lock" };
    try {
      const expression = withHelpers(`return ${build_sensitive_target_check_script()};`);
      const probe = await this.evalInFrame<{ sensitive?: boolean; reason?: string | null; may_have_closed_shadow?: boolean }>(
        h,
        session_id,
        frame_id,
        expression,
        15_000,
        EVER_PASSWORD_WORLD,
      );
      if (!probe || typeof probe.sensitive !== "boolean") return { sensitive: true, reason: "sensitivity-check-failed" };
      if (probe.sensitive) return { sensitive: true, reason: probe.reason ?? "sensitive-field" };
      if (probe.may_have_closed_shadow) {
        if (await this.has_closed_shadow_root(h, session_id, undefined, undefined, frame_id)) {
          return { sensitive: true, reason: "closed-shadow-root" };
        }
      }
    } catch {
      return { sensitive: true, reason: "sensitivity-check-failed" };
    }
    return { sensitive: false, reason: "" };
  }

  private async check_target_sensitivity(
    h: BrowserHandle,
    session_id: string,
    target_id: string,
    selector?: string,
    label?: string,
  ): Promise<{ sensitive: boolean; reason: string }> {
    const lock = this.privacyLocks.get(target_id);
    if (lock?.locked) return { sensitive: true, reason: lock.reason ?? "privacy-lock" };
    if (is_sensitive_field_hint(selector, label)) return { sensitive: true, reason: "sensitive-field" };
    try {
      const frame_match = selector ? /^xframe=([^\s]+) >> ([\s\S]+)$/.exec(selector) : null;
      const same_frame = frame_match ? null : await this.same_origin_frame_target(h, session_id, selector);
      const expression = withHelpers(`return ${build_sensitive_target_check_script(frame_match ? frame_match[2] : (same_frame ? same_frame.inner : selector), selector ? undefined : label)};`);
      const probe = frame_match
        ? await this.evalInFrame<{ sensitive?: boolean; reason?: string | null; may_have_closed_shadow?: boolean }>(h, session_id, frame_match[1], expression, 15_000, EVER_PASSWORD_WORLD)
        : same_frame
          ? await this.evalInFrame<{ sensitive?: boolean; reason?: string | null; may_have_closed_shadow?: boolean }>(h, session_id, same_frame.frameId, expression, 15_000, EVER_PASSWORD_WORLD)
          : await this.evaluate_in_ever_password_world<{ sensitive?: boolean; reason?: string | null; may_have_closed_shadow?: boolean }>(h, session_id, expression);
      if (!probe || typeof probe.sensitive !== "boolean") return { sensitive: true, reason: "sensitivity-check-failed" };
      if (probe.sensitive) return { sensitive: true, reason: probe.reason ?? "sensitive-field" };
      if (probe.may_have_closed_shadow) {
        if (await this.has_closed_shadow_root(h, session_id, selector, label)) {
          return { sensitive: true, reason: "closed-shadow-root" };
        }
      }
    } catch {
      // Fail closed: a probe that cannot inspect the target must not be treated as safe.
      return { sensitive: true, reason: "sensitivity-check-failed" };
    }
    return { sensitive: false, reason: "" };
  }

  async record_script(
    target_id: string | undefined,
    p: { action: "start" | "stop" | "status" | "save" | "list"; name?: string; save_path?: string; keep_typed_text?: boolean },
  ): Promise<Record<string, unknown>> {
    const dir = this.script_dir();
    if (p.action === "list") {
      return { scripts_dir: dir, scripts: list_run_scripts(dir) };
    }

    const { h, targetId: id } = await this.requireOwned(target_id, "record a script on");
    const rec = this.script_recordings.get(id);

    if (p.action === "status") {
      if (!rec) return { target_id: id, recording: false, scripts_dir: dir };
      const person_enters_steps = rec.steps.filter((s) => "person_enters" in s && s.person_enters === true).length;
      return {
        target_id: id,
        recording: true,
        ...(rec.name ? { name: rec.name } : {}),
        started_at: rec.started_at,
        ...(rec.start_url ? { start_url: rec.start_url } : {}),
        step_count: rec.steps.length,
        person_enters_steps,
        scripts_dir: dir,
      };
    }

    if (p.action === "start") {
      if (rec) {
        return {
          target_id: id,
          recording: true,
          ...(rec.name ? { name: rec.name } : {}),
          step_count: rec.steps.length,
          message: "A script recording is already active on this tab.",
        };
      }
      await this.requireInteractiveOwned(id, "start script recording on");
      const raw_url = await this.getTargetUrl(h, id).catch(() => undefined);
      const start_url = sanitize_script_url(raw_url);
      const active: ActiveScriptRecording = {
        ...(p.name?.trim() ? { name: p.name.trim() } : {}),
        started_at: new Date().toISOString(),
        ...(start_url ? { start_url } : {}),
        sites: [],
        site_checks: [],
        steps: [],
        replaying: false,
        keep_typed_text: p.keep_typed_text ?? KEEP_TYPED_TEXT_DEFAULT,
      };
      this.script_recordings.set(id, active);
      return {
        target_id: id,
        recording: true,
        ...(active.name ? { name: active.name } : {}),
        ...(active.start_url ? { start_url: active.start_url } : {}),
        scripts_dir: dir,
      };
    }

    if (!rec) {
      return { target_id: id, recording: false, message: "No script recording is active on this tab." };
    }

    rec.site_checks.push(this.note_script_site(id, rec));
    await Promise.all(rec.site_checks);
    const script: RunScript = {
      schema_version: RUN_SCRIPT_SCHEMA_VERSION,
      ...((p.name?.trim() || rec.name) ? { name: p.name?.trim() || rec.name } : {}),
      recorded_at: rec.started_at,
      ...(rec.start_url ? { start_url: rec.start_url } : {}),
      ...(rec.sites.length ? { sites: [...rec.sites] } : {}),
      steps: rec.steps.map((s, idx) => ({ ...s, step: idx + 1 })),
    };

    const file_name = p.save_path?.trim() || default_script_filename(id, script.name);
    const { saved_to, bytes } = save_run_script(script, file_name, dir);
    const person_enters_steps = script.steps.filter((s) => "person_enters" in s && s.person_enters === true).length;

    if (p.action === "stop") {
      this.script_recordings.delete(id);
    }

    return {
      target_id: id,
      recording: p.action === "save",
      saved_to,
      bytes,
      step_count: script.steps.length,
      person_enters_steps,
      script,
      ...(rec.dropped_steps ? { dropped_steps: rec.dropped_steps, message: `Recording reached ${MAX_SCRIPT_STEPS} steps and dropped ${rec.dropped_steps} later step(s).` } : {}),
    };
  }

  async replay_script(
    target_id: string | undefined,
    p: { script_path?: string; script?: unknown; stop_on_error?: boolean; step_delay_ms?: number; max_duration_ms?: number },
  ): Promise<ReplayScriptResult> {
    const { h, targetId: id, sessionId } = await this.requireInteractiveOwned(target_id, "replay a script on");
    // Each replay step calls check_replay_step_tool_group so a script cannot run a tool whose group is not loaded.
    const stop_on_error = p.stop_on_error !== false;
    const step_delay_ms = Math.max(0, Math.min(p.step_delay_ms ?? 0, 5000));

    let loaded_path: string | undefined;
    let script: RunScript;
    if (p.script_path) {
      const loaded = load_run_script(p.script_path, this.script_dir());
      loaded_path = loaded.script_path;
      script = loaded.script;
    } else if (p.script !== undefined) {
      script = validate_run_script(p.script);
    } else {
      throw new Error("replay_script requires script_path or script.");
    }

    const results: ReplayStepResult[] = [];
    let completed_steps = 0;
    const replay_started = Date.now();
    const max_duration_ms = typeof p.max_duration_ms === "number" && p.max_duration_ms > 0 ? p.max_duration_ms : undefined;
    const allowed_origins = allowed_script_origins(script, await this.getTargetUrl(h, id).catch(() => undefined));

    this.push_script_suppress(id);
    try {
      for (let i = 0; i < script.steps.length; i++) {
        const step = script.steps[i];
        const step_num = i + 1;
        if (max_duration_ms !== undefined && Date.now() - replay_started >= max_duration_ms) {
          const msg = `Stopped before step ${step_num} (${step.action}): relay replay time limit reached. Next step is ${step_num}.`;
          results.push({ step: step_num, action: step.action, status: "failed", detail: msg });
          return {
            ok: false,
            status: "failed",
            target_id: id,
            ...(loaded_path ? { script_path: loaded_path } : {}),
            completed_steps,
            total_steps: script.steps.length,
            failed_step: step_num,
            failed_action: step.action,
            message: msg,
            results,
          };
        }
        const group_check = check_replay_step_tool_group(step.action, this.config.tool_groups ?? DEFAULT_TOOL_GROUPS);
        if (!group_check.allowed || ("tool_group_step" in step && step.tool_group_step)) {
          const msg = group_check.allowed
            ? `Stopped at step ${step_num} (${step.action}): replay cannot run this tool.`
            : `Stopped at step ${step_num}: ${group_check.message}`;
          results.push({ step: step_num, action: step.action, status: "failed", detail: msg });
          return {
            ok: false,
            status: "failed",
            target_id: id,
            ...(loaded_path ? { script_path: loaded_path } : {}),
            completed_steps,
            total_steps: script.steps.length,
            failed_step: step_num,
            failed_action: step.action,
            message: msg,
            results,
          };
        }
        const step_selector =
          "selector" in step && typeof step.selector === "string" ? step.selector : undefined;

        const cur_sid = this.sessions.get(id) ?? sessionId;
        const privacy = await this.reconcilePrivacy(h, id, cur_sid, { forceDomCheck: true });
        if (privacy.locked) {
          const msg = `Stopped at step ${step_num} (${step.action}): privacy lock is active (${privacy.reason ?? "sensitive page"}).`;
          results.push({ step: step_num, action: step.action, status: "privacy_locked", ...(step_selector ? { selector: step_selector } : {}), detail: msg });
          return {
            ok: false,
            status: "privacy_locked",
            target_id: id,
            ...(loaded_path ? { script_path: loaded_path } : {}),
            completed_steps,
            total_steps: script.steps.length,
            failed_step: step_num,
            failed_action: step.action,
            ...(step_selector ? { failed_selector: step_selector } : {}),
            message: msg,
            results,
          };
        }

        // A script acts only on the sites it was made for. This stops it whatever stop_on_error says: the next
        // steps would type or press on the wrong site too. An address that can't be read counts as another site.
        // wait_for only looks, and is often what waits for a page to change, so it may run anywhere.
        if (step.action !== "navigate_tab" && step.action !== "wait_for") {
          const here = script_origin(await this.getTargetUrl(h, id).catch(() => undefined));
          if (!here || !allowed_origins.has(here)) {
            const msg = `Stopped at step ${step_num} (${step.action}): the tab is on ${here ?? "a page without a web address"}, which is not a site this script was made for.`;
            results.push({ step: step_num, action: step.action, status: "failed", ...(step_selector ? { selector: step_selector } : {}), detail: msg });
            return {
              ok: false,
              status: "failed",
              target_id: id,
              ...(loaded_path ? { script_path: loaded_path } : {}),
              completed_steps,
              total_steps: script.steps.length,
              failed_step: step_num,
              failed_action: step.action,
              ...(step_selector ? { failed_selector: step_selector } : {}),
              message: msg,
              results,
            };
          }
        }

        if ("person_enters" in step && step.person_enters === true) {
          const msg = `Stopped at step ${step_num} (${step.action}${step_selector ? " " + step_selector : ""}): ${PERSON_ENTERS_NOTE} (never automated or saved).`;
          results.push({ step: step_num, action: step.action, status: "paused_for_person", ...(step_selector ? { selector: step_selector } : {}), detail: msg });
          return {
            ok: false,
            status: "paused_for_person",
            target_id: id,
            ...(loaded_path ? { script_path: loaded_path } : {}),
            completed_steps,
            total_steps: script.steps.length,
            failed_step: step_num,
            failed_action: step.action,
            ...(step_selector ? { failed_selector: step_selector } : {}),
            message: msg,
            results,
          };
        }

        try {
          switch (step.action) {
            case "navigate_tab":
              await this.navigateTab(id, step.url, { force: true });
              break;
            case "click":
              await this.click(id, {
                ...(step.selector ? { selector: step.selector } : {}),
                ...(step.x !== undefined ? { x: step.x } : {}),
                ...(step.y !== undefined ? { y: step.y } : {}),
                ...(step.button ? { button: step.button } : {}),
                ...(step.click_count !== undefined ? { clickCount: step.click_count } : {}),
              });
              break;
            case "type_text": {
              const sens = await this.check_target_sensitivity(h, this.sessions.get(id) ?? sessionId, id, step.selector);
              if (sens.sensitive) {
                const msg = `Stopped at step ${step_num} (type_text${step.selector ? " " + step.selector : ""}): target is sensitive (${sens.reason}); ${PERSON_ENTERS_NOTE}.`;
                results.push({ step: step_num, action: step.action, status: "paused_for_person", ...(step_selector ? { selector: step_selector } : {}), detail: msg });
                return {
                  ok: false,
                  status: "paused_for_person",
                  target_id: id,
                  ...(loaded_path ? { script_path: loaded_path } : {}),
                  completed_steps,
                  total_steps: script.steps.length,
                  failed_step: step_num,
                  failed_action: step.action,
                  ...(step_selector ? { failed_selector: step_selector } : {}),
                  message: msg,
                  results,
                };
              }
              await this.typeText(
                id,
                {
                  text: step.text ?? "",
                  ...(step.selector ? { selector: step.selector } : {}),
                  ...(step.clear !== undefined ? { clear: step.clear } : {}),
                  ...(step.submit !== undefined ? { submit: step.submit } : {}),
                },
                { abort_if_sensitive: true },
              );
              break;
            }
            case "fill_form": {
              for (const field of step.fields) {
                if (field.person_enters === true) {
                  const msg = `Stopped at step ${step_num} (fill_form): ${PERSON_ENTERS_NOTE} (never automated or saved).`;
                  results.push({ step: step_num, action: step.action, status: "paused_for_person", detail: msg });
                  return {
                    ok: false,
                    status: "paused_for_person",
                    target_id: id,
                    ...(loaded_path ? { script_path: loaded_path } : {}),
                    completed_steps,
                    total_steps: script.steps.length,
                    failed_step: step_num,
                    failed_action: step.action,
                    message: msg,
                    results,
                  };
                }
                const field_sid = this.sessions.get(id) ?? sessionId;
                const field_privacy = await this.reconcilePrivacy(h, id, field_sid, { forceDomCheck: true });
                if (field_privacy.locked) {
                  const msg = `Stopped at step ${step_num} (fill_form): privacy lock is active (${field_privacy.reason ?? "sensitive page"}).`;
                  results.push({ step: step_num, action: step.action, status: "privacy_locked", detail: msg });
                  return {
                    ok: false,
                    status: "privacy_locked",
                    target_id: id,
                    ...(loaded_path ? { script_path: loaded_path } : {}),
                    completed_steps,
                    total_steps: script.steps.length,
                    failed_step: step_num,
                    failed_action: step.action,
                    message: msg,
                    results,
                  };
                }
                const sens = await this.check_target_sensitivity(
                  h,
                  field_sid,
                  id,
                  field.selector,
                  field.label,
                );
                if (sens.sensitive) {
                  const who = field.selector ?? field.label ?? "field";
                  const msg = `Stopped at step ${step_num} (fill_form ${who}): target is sensitive (${sens.reason}); ${PERSON_ENTERS_NOTE}.`;
                  results.push({ step: step_num, action: step.action, status: "paused_for_person", detail: msg });
                  return {
                    ok: false,
                    status: "paused_for_person",
                    target_id: id,
                    ...(loaded_path ? { script_path: loaded_path } : {}),
                    completed_steps,
                    total_steps: script.steps.length,
                    failed_step: step_num,
                    failed_action: step.action,
                    message: msg,
                    results,
                  };
                }
                const form_res = await this.fillForm(
                  id,
                  [{
                    ...(field.selector ? { selector: field.selector } : {}),
                    ...(field.label ? { label: field.label } : {}),
                    ...(field.value !== undefined ? { value: field.value } : {}),
                    ...(field.checked !== undefined ? { checked: field.checked } : {}),
                  }],
                  { abort_if_sensitive: true },
                );
                const field_results = Array.isArray(form_res.fields) ? (form_res.fields as Array<Record<string, unknown>>) : [];
                const fr = field_results[0];
                if (fr?.status === "paused_for_person") {
                  const who = String(fr.selector ?? fr.label ?? "field");
                  const msg = `Stopped at step ${step_num} (fill_form ${who}): target is sensitive (${String(fr.reason ?? "sensitive-field")}); ${PERSON_ENTERS_NOTE}.`;
                  results.push({ step: step_num, action: step.action, status: "paused_for_person", detail: msg });
                  return {
                    ok: false,
                    status: "paused_for_person",
                    target_id: id,
                    ...(loaded_path ? { script_path: loaded_path } : {}),
                    completed_steps,
                    total_steps: script.steps.length,
                    failed_step: step_num,
                    failed_action: step.action,
                    message: msg,
                    results,
                  };
                }
                if (!fr || fr.status !== "set") {
                  const who = String(fr?.selector ?? fr?.label ?? field.selector ?? field.label ?? "field");
                  throw new Error(`Field "${who}" ${String(fr?.status ?? "failed")}${fr?.reason ? ": " + String(fr.reason) : ""}`);
                }
              }
              break;
            }
            case "press_key": {
              const sens = await this.check_target_sensitivity(h, this.sessions.get(id) ?? sessionId, id);
              if (sens.sensitive) {
                const msg = `Stopped at step ${step_num} (press_key): target is sensitive (${sens.reason}); ${PERSON_ENTERS_NOTE}.`;
                results.push({ step: step_num, action: step.action, status: "paused_for_person", detail: msg });
                return {
                  ok: false,
                  status: "paused_for_person",
                  target_id: id,
                  ...(loaded_path ? { script_path: loaded_path } : {}),
                  completed_steps,
                  total_steps: script.steps.length,
                  failed_step: step_num,
                  failed_action: step.action,
                  message: msg,
                  results,
                };
              }
              await this.pressKey(id, step.key ?? "", step.modifiers ?? [], { abort_if_sensitive: true });
              break;
            }
            case "scroll":
              await this.scroll(id, {
                ...(step.selector ? { selector: step.selector } : {}),
                ...(step.x !== undefined ? { x: step.x } : {}),
                ...(step.y !== undefined ? { y: step.y } : {}),
                ...(step.delta_x !== undefined ? { deltaX: step.delta_x } : {}),
                ...(step.delta_y !== undefined ? { deltaY: step.delta_y } : {}),
              });
              break;
            case "move_mouse":
              await this.moveMouse(id, {
                ...(step.selector ? { selector: step.selector } : {}),
                ...(step.x !== undefined ? { x: step.x } : {}),
                ...(step.y !== undefined ? { y: step.y } : {}),
              });
              break;
            case "drag":
              await this.drag(id, {
                fromX: step.from_x,
                fromY: step.from_y,
                toX: step.to_x,
                toY: step.to_y,
                ...(step.steps !== undefined ? { steps: step.steps } : {}),
              });
              break;
            case "wait_for": {
              const remaining_ms = max_duration_ms === undefined ? undefined : Math.max(1, max_duration_ms - (Date.now() - replay_started));
              const requested_wait = step.timeout_ms;
              const capped_wait = remaining_ms === undefined ? requested_wait : Math.min(requested_wait ?? remaining_ms, remaining_ms);
              const wr = await this.waitFor(id, {
                ...(step.selector ? { selector: step.selector } : {}),
                ...(step.text ? { text: step.text } : {}),
                ...(step.url_contains ? { urlContains: step.url_contains } : {}),
                ...(capped_wait !== undefined ? { timeoutMs: capped_wait } : {}),
              });
              if (!wr.met || wr.timedOut) {
                throw new Error(`wait_for timed out waiting for ${step.selector ?? step.text ?? step.url_contains ?? "condition"}`);
              }
              break;
            }
          }
          completed_steps++;
          results.push({ step: step_num, action: step.action, status: "ok", ...(step_selector ? { selector: step_selector } : {}) });
          if (step_delay_ms > 0 && i + 1 < script.steps.length) await sleep(step_delay_ms);
        } catch (err) {
          const detail = (err as Error).message ?? String(err);
          if (err instanceof SensitiveTargetError) {
            const msg = `Stopped at step ${step_num} (${step.action}${step_selector ? " " + step_selector : ""}): target is sensitive (${err.reason}); ${PERSON_ENTERS_NOTE}.`;
            results.push({ step: step_num, action: step.action, status: "paused_for_person", ...(step_selector ? { selector: step_selector } : {}), detail: msg });
            return {
              ok: false,
              status: "paused_for_person",
              target_id: id,
              ...(loaded_path ? { script_path: loaded_path } : {}),
              completed_steps,
              total_steps: script.steps.length,
              failed_step: step_num,
              failed_action: step.action,
              ...(step_selector ? { failed_selector: step_selector } : {}),
              message: msg,
              results,
            };
          }
          if (err instanceof PrivacyStandOffError) {
            const msg = `Stopped at step ${step_num} (${step.action}): privacy lock is active (${err.reason}).`;
            results.push({ step: step_num, action: step.action, status: "privacy_locked", ...(step_selector ? { selector: step_selector } : {}), detail: msg });
            return {
              ok: false,
              status: "privacy_locked",
              target_id: id,
              ...(loaded_path ? { script_path: loaded_path } : {}),
              completed_steps,
              total_steps: script.steps.length,
              failed_step: step_num,
              failed_action: step.action,
              ...(step_selector ? { failed_selector: step_selector } : {}),
              message: msg,
              results,
            };
          }
          const msg = `Stopped at step ${step_num} (${step.action}${step_selector ? " " + step_selector : ""}): ${detail}`;
          results.push({ step: step_num, action: step.action, status: "failed", ...(step_selector ? { selector: step_selector } : {}), detail });
          if (stop_on_error) {
            return {
              ok: false,
              status: "failed",
              target_id: id,
              ...(loaded_path ? { script_path: loaded_path } : {}),
              completed_steps,
              total_steps: script.steps.length,
              failed_step: step_num,
              failed_action: step.action,
              ...(step_selector ? { failed_selector: step_selector } : {}),
              message: msg,
              results,
            };
          }
        }
      }
    } finally {
      this.pop_script_suppress(id);
    }

    const failed_any = results.find((r) => r.status !== "ok");
    return {
      ok: !failed_any,
      status: failed_any ? "failed" : "completed",
      target_id: id,
      ...(loaded_path ? { script_path: loaded_path } : {}),
      completed_steps,
      total_steps: script.steps.length,
      ...(failed_any ? { failed_step: failed_any.step, failed_action: failed_any.action, ...(failed_any.selector ? { failed_selector: failed_any.selector } : {}) } : {}),
      message: failed_any
        ? `Replay finished with failures (${completed_steps}/${script.steps.length} steps succeeded).`
        : `Replayed ${completed_steps} step(s) successfully.`,
      results,
    };
  }

  /** AG-CR-026: collect frames (same-origin via the page, cross-origin via the protocol frame tree) and open shadow roots. */
  private async extractEmbedded(
    h: BrowserHandle,
    sessionId: string,
    maxText: number,
    maxEls: number,
  ): Promise<{ frames: Record<string, unknown>[]; shadowHosts: Record<string, unknown>[] }> {
    const frames: Record<string, unknown>[] = [];
    const shadowHosts: Record<string, unknown>[] = [];
    const top = await this.evaluate_in_ever_password_world<any>(h, sessionId, embeddedScanScript("", maxText, maxEls)).catch(() => null);
    if (top) shadowHosts.push(...(top.shadowHosts ?? []));
    const tree = await this.frameTree(h, sessionId);
    const rootId = tree[0]?.frameId;
    // Map each child frame to a ref prefix. Same-origin frames get "frame=<sel>" from the page; others get "xframe=<id>".
    const sameOrigin = new Map<string, any>();
    for (const f of top?.frames ?? []) sameOrigin.set(String(f.src ?? ""), f);
    for (const node of tree.filter((n) => n.parentId === rootId)) {
      const so = (top?.frames ?? []).find((f: any) => f.matched !== true && f.same !== false && urlsMatch(f.src, node.url));
      if (so) so.matched = true;
      const prefix = so ? "frame=" + so.selector : "xframe=" + node.frameId;
      const entry: Record<string, unknown> = {
        frameId: node.frameId,
        url: sanitizeUrl(node.url),
        sameOrigin: Boolean(so),
        ref: prefix,
        ...(so ? { selector: so.selector } : {}),
      };
      try {
        const data = await this.evalInFrame<any>(h, sessionId, node.frameId, embeddedScanScript(prefix, maxText, maxEls), 8000, EVER_PASSWORD_WORLD);
        if (data) {
          entry.title = data.title;
          entry.text = data.text;
          entry.formFields = data.formFields;
          entry.interactive = data.interactive;
          if (data.shadowHosts?.length) shadowHosts.push(...data.shadowHosts);
          const nested = tree.filter((n) => n.parentId === node.frameId);
          if (nested.length) entry.childFrames = nested.map((n) => ({ frameId: n.frameId, url: sanitizeUrl(n.url), ref: "xframe=" + n.frameId }));
        }
      } catch (e) {
        entry.unavailable = (e as Error).message.slice(0, 120);
      }
      frames.push(entry);
    }
    if (top?.shadowHosts) {
      for (const sh of top.shadowHosts) {
        if (sh.formFields) { /* already included */ }
      }
    }
    return { frames, shadowHosts };
  }

}

function extractScript(maxText: number, maxEls: number): string {
  return withHelpers(`
${FIELD_HISTORY_REDACT_EXTRACT_JS}
  try {
    const history_state = globalThis[Symbol.for("bcm.ever_password_isolated_state")];
    if (history_state && typeof history_state.flush_pending === "function") history_state.flush_pending();
  } catch { throw new Error("Field history unavailable"); }
  const bcm_extract_current = () => {
  const MAX_TEXT = ${maxText}, MAX_ELS = ${maxEls};
  const visible = (el) => {
    const s = getComputedStyle(el);
    if (s.display === "none" || s.visibility === "hidden" || s.opacity === "0") return false;
    const r = el.getBoundingClientRect();
    return r.width > 0 && r.height > 0;
  };
  const cssEscape = (s) => (window.CSS && CSS.escape) ? CSS.escape(s) : s.replace(/[^a-zA-Z0-9_-]/g, (c) => "\\\\" + c);
  const selectorFor = (el) => {
    if (el.id && document.querySelectorAll("#" + cssEscape(el.id)).length === 1) return "#" + cssEscape(el.id);
    const parts = [];
    let node = el;
    while (node && node.nodeType === 1 && node !== document.documentElement) {
      let part = node.tagName.toLowerCase();
      if (node.id && document.querySelectorAll("#" + cssEscape(node.id)).length === 1) { parts.unshift("#" + cssEscape(node.id)); break; }
      const parent = node.parentElement;
      if (parent) {
        const same = Array.from(parent.children).filter((c) => c.tagName === node.tagName);
        if (same.length > 1) part += ":nth-of-type(" + (same.indexOf(node) + 1) + ")";
      }
      parts.unshift(part);
      node = parent;
    }
    return parts.join(" > ");
  };
  const box = (el) => { const r = el.getBoundingClientRect(); return { x: Math.round(r.x), y: Math.round(r.y), width: Math.round(r.width), height: Math.round(r.height), inViewport: r.bottom > 0 && r.right > 0 && r.top < innerHeight && r.left < innerWidth }; };
  const label = (el) => {
    const own = el.tagName === "LABEL" ? bcm_safe_label_text(el) : (el.innerText || "").trim();
    return bcm_redact_limit((el.getAttribute("aria-label") || own || (el.type !== "password" && !bcm_hide_field(el) && el.value) || el.getAttribute("title") || el.getAttribute("placeholder") || "").toString().trim().replace(/\\s+/g, " "), 160);
  };
  // AG-CR-075 HOLD-2: an editable field's .value, and a textarea's or contenteditable's text, is user-entered content.
  // Interactive text for those uses only safe label metadata, never the value. Button-like inputs keep their caption.
  const button_like_input = (el) => el.tagName === "INPUT" && ["submit", "button", "reset"].includes(String(el.type || "").toLowerCase());
  const interactive_text = (el) => {
    const tag = el.tagName;
    const editable_field = (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") && !button_like_input(el);
    const editable_host = !!el.isContentEditable;
    if (!editable_field && !editable_host) return label(el);
    const associated_label = el.labels && el.labels[0] ? bcm_safe_label_text(el.labels[0]) : "";
    return bcm_redact_limit((el.getAttribute("aria-label") || associated_label || el.getAttribute("placeholder") || el.getAttribute("title") || el.getAttribute("name") || "").toString().trim().replace(/\\s+/g, " "), 160);
  };
  const headings = Array.from(document.querySelectorAll("h1,h2,h3,h4,h5,h6")).filter(visible).slice(0, MAX_ELS)
    .map((h) => ({ level: Number(h.tagName[1]), text: bcm_redact_limit((h.innerText || "").trim().replace(/\\s+/g, " "), 200) }));
  const links = Array.from(document.querySelectorAll("a[href]")).filter(visible).slice(0, MAX_ELS)
    .map((a) => ({ text: label(a), href: a.href, selector: selectorFor(a), box: box(a) }));
  const fields = Array.from(document.querySelectorAll("input, textarea, select")).filter((e) => e.type !== "hidden" && visible(e)).slice(0, MAX_ELS)
    .map((e) => {
      const lab = e.labels && e.labels[0] ? bcm_safe_label_text(e.labels[0]) : (e.getAttribute("aria-label") || bcmLabelText(e) || "");
      const o = { tag: e.tagName.toLowerCase(), type: e.type || undefined, name: e.name || undefined, id: e.id || undefined, label: bcm_redact_limit(lab, 120),
        placeholder: e.getAttribute("placeholder") || undefined, required: !!e.required, disabled: !!e.disabled, selector: selectorFor(e), box: box(e) };
      if (bcm_hide_field(e)) o.value = bcm_hidden_value;
      else if (e.type !== "password") o.value = bcm_redact_limit(String(e.value ?? ""), 200); else o.value = e.value ? "[password set]" : "";
      if (e.tagName === "SELECT") o.options = Array.from(e.options).slice(0, 50).map((op) => ({ value: op.value, text: op.text, selected: op.selected }));
      if (e.type === "checkbox" || e.type === "radio") o.checked = !!e.checked;
      return o;
    });
  const interactiveSel = "a[href], button, input:not([type=hidden]), select, textarea, summary, [role=button], [role=link], [role=tab], [role=menuitem], [role=checkbox], [onclick], [tabindex]:not([tabindex='-1']), [contenteditable=true]";
  const interactive = Array.from(document.querySelectorAll(interactiveSel)).filter(visible).slice(0, MAX_ELS)
    .map((e) => ({ tag: e.tagName.toLowerCase(), role: e.getAttribute("role") || undefined, type: e.getAttribute("type") || undefined, text: interactive_text(e),
      disabled: !!e.disabled, selector: selectorFor(e), box: box(e) }));
  const rawText = (document.body ? document.body.innerText : "").replace(/\\n{3,}/g, "\\n\\n").trim();
  return {
    url: location.href, title: document.title, lang: document.documentElement.lang || undefined,
    viewport: { width: innerWidth, height: innerHeight, scrollX, scrollY, pageHeight: document.documentElement.scrollHeight },
    text: bcm_redact_limit(rawText, MAX_TEXT), textTruncated: rawText.length > MAX_TEXT, textLength: rawText.length,
    headings, links, formFields: fields, interactive,
  };
  };
  return bcm_redact_extracted(bcm_extract_current());
`);
}

const MAX_LOG_RETURN = 500;
/** AG-CR-191: largest amount a page-supplied private-interval time may lead the companion clock. */
const MAX_PAGE_CLOCK_SKEW_MS = 1000;

interface FrameNode { frameId: string; parentId?: string; url: string; depth: number; oopif?: boolean }

interface PageSnapshot {
  url?: string;
  title?: string;
  readyState?: string;
  textHash?: number;
  textLength?: number;
  fieldHash?: number;
  messages?: Array<{ kind: string; text: string }>;
  unsavedEdits?: boolean;
  blank?: boolean;
  crashed?: boolean;
  dialog?: DialogInfo;
  unavailable?: string;
}

function urlsMatch(a: string | undefined, b: string | undefined): boolean {
  if (!a || !b) return false;
  if (a === b) return true;
  try { return new URL(a).href === new URL(b).href; } catch { return false; }
}

const HANDOVER_CLEAR_JS = "(() => { if (window.__bcmHandover) window.__bcmHandover.clear(); return true; })()";

/**
 * AG-CR-021 banner: fixed, top-centre, pointer-events none (advisory only), visually distinct from any site
 * (dark pill with a dashed accent border and a "browser companion" caption). Removes itself on navigation
 * (new document), when cleared, and when heartbeats stop (agent disconnected).
 */
function handoverShowScript(state: "working" | "your_turn", message: string, label: string): string {
  return `(() => {
  const STATE = ${JSON.stringify(state)}, MSG = ${JSON.stringify(message)}, LABEL = ${JSON.stringify(label)};
  let h = window.__bcmHandover;
  if (!h) {
    h = window.__bcmHandover = { last: Date.now(), timer: null, host: null };
    h.clear = () => { if (h.host) { try { h.host.remove(); } catch {} } h.host = null; if (h.timer) clearInterval(h.timer); h.timer = null; };
    h.beat = () => { h.last = Date.now(); };
  }
  h.last = Date.now();
  if (!h.host || !h.host.isConnected) {
    h.host = document.createElement("div");
    h.host.id = "__bcm_handover";
    h.host.setAttribute("data-bcm-overlay", "handover");
    (document.documentElement || document.body).appendChild(h.host);
    h.shadow = h.host.attachShadow({ mode: "open" });
  }
  const working = STATE === "working";
  h.shadow.innerHTML = '<style>:host{all:initial;position:fixed;top:12px;left:50%;transform:translateX(-50%);z-index:2147483647;pointer-events:none;}' +
    '.b{font:600 14px/1.35 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;color:#fff;background:#1b1b2f;border:3px dashed ' + (working ? '#f5a623' : '#2ecc71') + ';border-radius:14px;padding:10px 16px;box-shadow:0 6px 24px rgba(0,0,0,.35);max-width:80vw;text-align:center}' +
    '.c{display:block;font-size:11px;font-weight:500;letter-spacing:.08em;text-transform:uppercase;opacity:.75;margin-bottom:3px}</style>' +
    '<div class="b" role="status" aria-live="polite"><span class="c"></span><span class="m"></span></div>';
  h.shadow.querySelector('.c').textContent = LABEL + ' browser companion · ' + (working ? 'agent working — please wait' : 'your turn');
  h.shadow.querySelector('.m').textContent = MSG;
  if (!h.timer) h.timer = setInterval(() => { if (Date.now() - h.last > 8000) h.clear(); }, 1000);
  return true;
})()`;
}

const REC_SHOW_JS = `(() => {
  let el = document.getElementById("__bcm_rec");
  if (!el) {
    el = document.createElement("div");
    el.id = "__bcm_rec";
    el.setAttribute("data-bcm-overlay", "recording");
    el.style.cssText = "all:initial;position:fixed;bottom:12px;left:12px;z-index:2147483647;pointer-events:none;font:700 12px system-ui,sans-serif;color:#fff;background:#c0392b;border-radius:10px;padding:4px 10px;";
    el.textContent = "● REC (companion)";
    (document.documentElement || document.body).appendChild(el);
  }
  return true;
})()`;
const REC_CLEAR_JS = `(() => { const el = document.getElementById("__bcm_rec"); if (el) el.remove(); return true; })()`;

/** Scan a document for frames, open shadow roots, and their form fields / interactive elements. */
function embeddedScanScript(prefix: string, maxText: number, maxEls: number): string {
  return withHelpers(`
${FIELD_HISTORY_REDACT_EXTRACT_JS}
  try {
    const history_state = globalThis[Symbol.for("bcm.ever_password_isolated_state")];
    if (history_state && typeof history_state.flush_pending === "function") history_state.flush_pending();
  } catch { throw new Error("Field history unavailable"); }
  const bcm_extract_current = () => {
  const PREFIX = ${jsString(prefix)};
  const MAX_TEXT = ${maxText}, MAX_ELS = ${maxEls};
  const ref = (p, el) => (p ? p + " >> " : "") + bcmSelectorFor(el);
  const fieldOf = (e, p) => {
    const lab = bcmLabelText(e);
    const o = { tag: e.tagName.toLowerCase(), type: e.type || undefined, name: e.name || undefined, label: bcm_redact_limit(lab, 120), disabled: !!e.disabled, ref: ref(p, e) };
    const t = (e.type || "").toLowerCase();
    if (e.tagName !== "BUTTON" && bcm_hide_field(e)) o.value = bcm_hidden_value;
    else if (t === "password") o.value = e.value ? "[password set]" : ""; else if (e.tagName !== "BUTTON") o.value = bcm_redact_limit(String(e.value ?? ""), 200);
    if (e.tagName === "SELECT") o.options = Array.from(e.options).slice(0, 50).map((op) => ({ value: op.value, text: op.text, selected: op.selected }));
    if (t === "checkbox" || t === "radio") o.checked = !!e.checked;
    return o;
  };
  const interSel = "a[href], button, input:not([type=hidden]), select, textarea, summary, [role=button], [role=link], [role=tab], [role=option], [role=combobox], [role=checkbox], [tabindex]:not([tabindex='-1']), [contenteditable=true]";
  const interOf = (e, p, win) => {
    const tag = e.tagName;
    const button_like = tag === "INPUT" && ["submit", "button", "reset"].includes(String(e.type || "").toLowerCase());
    const editable = ((tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") && !button_like) || !!e.isContentEditable;
    let text;
    if (editable) {
      const associated_label = e.labels && e.labels[0] ? bcm_safe_label_text(e.labels[0]) : "";
      text = e.getAttribute("aria-label") || associated_label || e.getAttribute("placeholder") || e.getAttribute("title") || e.getAttribute("name") || "";
    } else {
      text = e.getAttribute("aria-label") || (tag === "LABEL" ? bcm_safe_label_text(e) : e.innerText) || e.getAttribute("title") || (button_like ? (bcm_hide_field(e) ? bcm_hidden_value : e.value) : "") || "";
    }
    return { tag: tag.toLowerCase(), role: e.getAttribute("role") || undefined, text: bcm_redact_limit(text.toString().trim().replace(/\\s+/g, " "), 160), ref: ref(p, e) };
  };
  const shadowHosts = [];
  const scanShadow = (root, p) => {
    for (const el of root.querySelectorAll("*")) {
      if (!el.shadowRoot) continue;
      const sp = (p ? p + " >> " : "") + "shadow=" + bcmSelectorFor(el);
      const sr = el.shadowRoot;
      shadowHosts.push({
        host: el.tagName.toLowerCase(), ref: sp,
        text: bcm_redact_limit(bcm_text_without_hidden(sr).trim().replace(/\\s+/g, " "), MAX_TEXT),
        formFields: Array.from(sr.querySelectorAll("input, textarea, select")).filter((e) => e.type !== "hidden").slice(0, MAX_ELS).map((e) => fieldOf(e, sp)),
        interactive: Array.from(sr.querySelectorAll(interSel)).slice(0, MAX_ELS).map((e) => interOf(e, sp)),
      });
      scanShadow(sr, sp);
    }
  };
  scanShadow(document, PREFIX);
  const frames = Array.from(document.querySelectorAll("iframe, frame")).map((f) => { let src = ""; try { src = f.src ? new URL(f.src, location.href).href : ""; } catch {} let same = false; try { same = !!f.contentDocument; } catch { same = false; }
    return { selector: bcmSelectorFor(f), src, same }; });
  const rawText = (document.body ? document.body.innerText : "").replace(/\\n{3,}/g, "\\n\\n").trim();
  const P = PREFIX;
  return {
    title: document.title,
    text: bcm_redact_limit(rawText, MAX_TEXT),
    frames: PREFIX ? undefined : frames,
    shadowHosts,
    formFields: Array.from(document.querySelectorAll("input, textarea, select")).filter((e) => e.type !== "hidden").slice(0, MAX_ELS).map((e) => fieldOf(e, P)),
    interactive: Array.from(document.querySelectorAll(interSel)).slice(0, MAX_ELS).map((e) => interOf(e, P)),
  };
  };
  return bcm_redact_extracted(bcm_extract_current());
`);
}

/** AG-CR-023: raised when an action targets an owned tab whose renderer has crashed. */
export class TabCrashedError extends Error {
  constructor(public readonly targetId: string, action: string) {
    super(`Owned tab ${targetId} has crashed: cannot ${action} it. Navigate it again or close it.`);
    this.name = "TabCrashedError";
  }
}
