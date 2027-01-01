import { randomBytes } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { sanitizeUrl } from "./observe.js";
import {
  EVER_PASSWORD_WATCH_SCRIPT,
  EVER_PASSWORD_WORLD,
  SENSITIVE_ELEMENT_CLASSIFIER_JS,
  SensitiveTargetError,
  is_sensitive_field_hint,
  split_sensitive_tokens,
} from "./sensitivity.js";
export {
  EVER_PASSWORD_WATCH_SCRIPT,
  EVER_PASSWORD_WORLD,
  SENSITIVE_ELEMENT_CLASSIFIER_JS,
  SensitiveTargetError,
  is_sensitive_field_hint,
  split_sensitive_tokens,
};
import { validateUrl } from "./urls.js";
import { TOOL_GROUP_BY_TOOL } from "./tool_groups.js";

/**
 * AG-CR-112: save an owned tab's actions as a plain, readable JSON run script and replay it
 * without the AI. Sensitive input (password fields, OTP/MFA, payment cards, or any field on a
 * privacy-locked page) is never saved; those steps are kept as "person enters this".
 * Script files are strictly confined under <profile>/scripts (or BCM_SCRIPT_DIR).
 */

export const RUN_SCRIPT_SCHEMA_VERSION = 1;
export const PERSON_ENTERS_NOTE = "person enters this";
export const MAX_SCRIPT_STEPS = 500;
export const MAX_SCRIPT_BYTES = 1024 * 1024;

export interface RunScriptFormField {
  selector?: string;
  label?: string;
  value?: string | boolean;
  checked?: boolean;
  person_enters?: true;
  note?: string;
  reason?: string;
}

export type RunScriptStep =
  | {
      step: number;
      action: "navigate_tab";
      url: string;
    }
  | {
      step: number;
      action: "click";
      selector?: string;
      x?: number;
      y?: number;
      button?: "left" | "right" | "middle";
      click_count?: number;
    }
  | {
      step: number;
      action: "type_text";
      selector?: string;
      text?: string;
      clear?: boolean;
      submit?: boolean;
      person_enters?: true;
      note?: string;
      reason?: string;
    }
  | {
      step: number;
      action: "fill_form";
      fields: RunScriptFormField[];
      person_enters?: true;
      note?: string;
      reason?: string;
    }
  | {
      step: number;
      action: "press_key";
      key?: string;
      modifiers?: string[];
      person_enters?: true;
      note?: string;
      reason?: string;
    }
  | {
      step: number;
      action: "scroll";
      selector?: string;
      x?: number;
      y?: number;
      delta_x?: number;
      delta_y?: number;
    }
  | {
      step: number;
      action: "move_mouse";
      selector?: string;
      x?: number;
      y?: number;
    }
  | {
      step: number;
      action: "drag";
      from_x: number;
      from_y: number;
      to_x: number;
      to_y: number;
      steps?: number;
    }
  | {
      step: number;
      action: "add_network_mock" | "list_network_mocks" | "clear_network_mocks" | "request_user_browser_session" | "user_browser_tab_action" | "end_user_browser_session" | "upload_file" | "get_downloads" | "handle_dialog" | "save_pdf" | "evaluate_page" | "get_console_logs" | "get_network_logs" | "performance_trace" | "audit_page" | "set_throttling" | "record_script" | "replay_script" | "set_window_bounds" | "set_window_stack" | "hide_cursor" | "set_tab_working" | "set_handover" | "wait_for_user" | "set_viewport" | "set_emulation" | "recording" | "browser_status" | "launch_browser" | "stop_browser" | "list_browsers" | "open_tab" | "close_tab" | "close_tabs_by_tag" | "close_all_owned_tabs" | "list_owned_tabs" | "focus_tab" | "wait_for_privacy_release" | "extract_page" | "find_element" | "screenshot_tab";
      tool_group_step: true;
    }
  | {
      step: number;
      action: "wait_for";
      selector?: string;
      text?: string;
      url_contains?: string;
      timeout_ms?: number;
    };

export interface RunScript {
  schema_version: 1;
  name?: string;
  recorded_at: string;
  start_url?: string;
  /** Sites (origins) the recording acted on. Replay acts only on these, on start_url and on navigate_tab addresses. */
  sites?: string[];
  steps: RunScriptStep[];
}

/** Kai, 13:27 1 Jan: typed text dropped by default unless keep_typed_text. Flip this one line to change the default. */
export const KEEP_TYPED_TEXT_DEFAULT = false;

export interface ActiveScriptRecording {
  name?: string;
  started_at: string;
  start_url?: string;
  /** Origins seen so far, and the checks still under way. */
  sites: string[];
  site_checks: Promise<void>[];
  steps: RunScriptStep[];
  replaying: boolean;
  keep_typed_text: boolean;
  dropped_steps?: number;
}

export interface ScriptFileSummary {
  name: string;
  path: string;
  bytes: number;
  modified_at: string;
}

export interface ReplayStepResult {
  step: number;
  action: RunScriptStep["action"];
  status: "ok" | "failed" | "paused_for_person" | "privacy_locked";
  selector?: string;
  detail?: string;
}

export interface ReplayScriptResult {
  ok: boolean;
  status: "completed" | "failed" | "paused_for_person" | "privacy_locked";
  target_id: string;
  script_path?: string;
  completed_steps: number;
  total_steps: number;
  failed_step?: number;
  failed_action?: RunScriptStep["action"];
  failed_selector?: string;
  message: string;
  results: ReplayStepResult[];
}

const TARGET_LOCATOR_HELPERS_JS = String.raw`
  const bcm_deep_active_element = () => {
    let el = document.activeElement;
    const seen = new Set();
    while (el && !seen.has(el)) {
      seen.add(el);
      if (el.shadowRoot && el.shadowRoot.activeElement) { el = el.shadowRoot.activeElement; continue; }
      const tag = String(el.tagName || "").toLowerCase();
      if (tag === "iframe" || tag === "frame") {
        let cd = null;
        try { cd = el.contentDocument; } catch { cd = null; }
        if (!cd) return { blocked: true, reason: "cross-origin-frame", el };
        const inner = cd.activeElement;
        if (!inner || inner === cd.body || inner === cd.documentElement) break;
        el = inner;
        continue;
      }
      break;
    }
    return { blocked: false, reason: null, el };
  };
  const bcm_resolve_target_element = (sel, want_label) => {
    let el = null;
    if (sel) {
      try {
        if (typeof bcmFind === "function") {
          const f = bcmFind(sel);
          el = f ? f.el : null;
        } else {
          el = document.querySelector(sel);
        }
      } catch { return { error: "sensitivity-check-failed", el: null }; }
      if (!el) return { error: "target-not-found", el: null };
      return { error: null, el };
    }
    if (want_label) {
      const norm = (v) => String(v || "").trim().replace(/\s+/g, " ").toLowerCase();
      const cands = [];
      const collect = (root) => {
        for (const node of root.querySelectorAll("input, textarea, select, [contenteditable=true]")) cands.push(node);
        for (const node of root.querySelectorAll("*")) if (node.shadowRoot) collect(node.shadowRoot);
      };
      collect(document);
      const frames = (doc) => {
        for (const fr of doc.querySelectorAll("iframe, frame")) {
          let cd = null;
          try { cd = fr.contentDocument; } catch { cd = null; }
          if (!cd) continue;
          collect(cd);
          frames(cd);
        }
      };
      frames(document);
      const score = (node) => {
        const lab = typeof bcmLabelText === "function" ? norm(bcmLabelText(node)) : "";
        if (lab === want_label) return 3;
        if (norm(node.getAttribute("placeholder")) === want_label || norm(node.getAttribute("name")) === want_label || norm(node.id) === want_label) return 2;
        if (lab && lab.includes(want_label)) return 1;
        return 0;
      };
      let best = 0;
      for (const node of cands) {
        const sc = score(node);
        if (sc > best) { best = sc; el = node; }
      }
      if (!el) return { error: "target-not-found", el: null };
      return { error: null, el };
    }
    const active = bcm_deep_active_element();
    if (active.blocked) return { error: active.reason || "cross-origin-frame", el: active.el };
    return { error: null, el: active.el };
  };
  const bcm_can_host_closed_shadow = (el) => {
    if (!el || el === document.documentElement) return false;
    if (el.shadowRoot) return false;
    const tag = String(el.tagName || "").toLowerCase();
    if (!tag) return false;
    if (tag === "input" || tag === "textarea" || tag === "select" || tag === "button" || tag === "a" || tag === "option" || tag === "label" || tag === "img") {
      return false;
    }
    return true;
  };
`;

/**
 * Boolean-only in-page check for whether the targeted element (or activeElement) is a password,
 * OTP/MFA, WebAuthn, or payment-card input. SECURITY INVARIANT: never reads .value or page text.
 * Also reports `may_have_closed_shadow` so the companion can inspect the node via CDP/BiDi and
 * fail closed on uninspectable closed shadow roots.
 */
export function build_sensitive_target_check_script(selector?: string, label?: string): string {
  return `(() => {
${SENSITIVE_ELEMENT_CLASSIFIER_JS}
${TARGET_LOCATOR_HELPERS_JS}
    const sel = ${JSON.stringify(selector ?? null)};
    const want_label = ${JSON.stringify((label ?? "").trim().toLowerCase() || null)};
    const resolved = bcm_resolve_target_element(sel, want_label);
    if (resolved.error) return { sensitive: true, reason: resolved.error, may_have_closed_shadow: false };
    const el = resolved.el;
    const verdict = bcm_classify_sensitive_element(el);
    if (verdict.sensitive) return { ...verdict, may_have_closed_shadow: false };
    return { sensitive: false, reason: null, may_have_closed_shadow: bcm_can_host_closed_shadow(el) };
  })()`;
}

/**
 * Returns the resolved target DOM element itself (used by CDP DOM.describeNode and BiDi
 * includeShadowTree="all" to detect closed shadow roots on the focused/targeted host).
 */
export function build_target_element_locator_script(selector?: string, label?: string): string {
  return `(() => {
${TARGET_LOCATOR_HELPERS_JS}
    const sel = ${JSON.stringify(selector ?? null)};
    const want_label = ${JSON.stringify((label ?? "").trim().toLowerCase() || null)};
    const resolved = bcm_resolve_target_element(sel, want_label);
    return resolved.error ? null : (resolved.el || null);
  })()`;
}

/** The origin of a web address, or undefined for anything that isn't http(s). */
export function script_origin(raw_url: string | undefined): string | undefined {
  try {
    const url = new URL(raw_url ?? "");
    return url.protocol === "http:" || url.protocol === "https:" ? url.origin : undefined;
  } catch {
    return undefined;
  }
}

/**
 * Where a script may act. A script that names no site at all may act only on the site the tab is on when it starts.
 * An http address also allows https on the same host and default port, because sites redirect that way.
 */
export function allowed_script_origins(script: RunScript, current_url: string | undefined): Set<string> {
  const named = [
    script_origin(script.start_url),
    ...(script.sites ?? []),
    ...script.steps.map((step) => (step.action === "navigate_tab" ? script_origin(step.url) : undefined)),
  ].filter((origin): origin is string => Boolean(origin));
  const allowed = new Set(named.length ? named : [script_origin(current_url)].filter((origin): origin is string => Boolean(origin)));
  for (const origin of [...allowed]) {
    const url = new URL(origin);
    if (url.protocol === "http:" && url.port === "") allowed.add(`https://${url.hostname}`);
  }
  return allowed;
}

/** Strip secrets from a wait_for url_contains fragment the same way navigate_tab strips them from a URL. */
export function sanitize_url_contains(raw: string): string {
  if (/^https?:\/\//i.test(raw)) return sanitize_script_url(raw) ?? raw;
  return raw.replace(/(^|[?&#])([^=&#\s]+)=([^&#\s]*)/g, (match, prefix: string, key: string, _value: string) => {
    if (/(token|secret|passw|pwd|auth|session|sid|api[-_]?key|apikey|key|code|otp|jwt|signature|sig|credential|access)/i.test(key)) {
      return `${prefix}${key}=[redacted]`;
    }
    return match;
  });
}

export function sanitize_script_url(raw_url: string | undefined): string | undefined {
  if (!raw_url) return undefined;
  return sanitizeUrl(raw_url);
}

export function make_person_enters_type_step(
  step: number,
  selector: string | undefined,
  reason: string,
): RunScriptStep {
  return {
    step,
    action: "type_text",
    ...(selector ? { selector } : {}),
    person_enters: true,
    note: PERSON_ENTERS_NOTE,
    reason,
  };
}

export function make_person_enters_press_key_step(step: number, reason: string): RunScriptStep {
  return {
    step,
    action: "press_key",
    person_enters: true,
    note: PERSON_ENTERS_NOTE,
    reason,
  };
}

export function make_person_enters_fill_step(
  step: number,
  fields: Array<{ selector?: string; label?: string }>,
  reason: string,
): RunScriptStep {
  return {
    step,
    action: "fill_form",
    person_enters: true,
    note: PERSON_ENTERS_NOTE,
    reason,
    fields: fields.map((f) => ({
      ...(f.selector ? { selector: f.selector } : {}),
      ...(f.label ? { label: f.label } : {}),
      person_enters: true as const,
      note: PERSON_ENTERS_NOTE,
      reason,
    })),
  };
}

export function default_script_dir(profile_dir: string, env: NodeJS.ProcessEnv = process.env): string {
  const override = env.BCM_SCRIPT_DIR?.trim();
  if (override) return path.resolve(override);
  return path.join(path.resolve(profile_dir), "scripts");
}

function canonical_with_missing_tail(p: string): string {
  let cur = path.resolve(p);
  const tail: string[] = [];
  for (;;) {
    try {
      const real = fs.realpathSync.native(cur);
      return tail.length ? path.join(real, ...tail) : real;
    } catch {
      const parent = path.dirname(cur);
      if (parent === cur) return path.resolve(p);
      tail.unshift(path.basename(cur));
      cur = parent;
    }
  }
}

function is_inside_root(real_root: string, candidate: string): boolean {
  const rel = path.relative(real_root, candidate);
  return rel !== "" && !rel.startsWith("..") && !path.isAbsolute(rel);
}

/**
 * Confine script save/load paths strictly inside `allowed_root` (<profile>/scripts or BCM_SCRIPT_DIR),
 * blocking path traversal, out-of-root absolute paths, and destination/ancestor symlink escapes.
 * Follows the AG-INC-025 / AG-INC-040 canonical path verification pattern.
 */
export function resolve_safe_script_path(file_path: string, allowed_root: string): string {
  const raw = String(file_path ?? "").trim();
  if (!raw || raw.includes("\0")) {
    throw new Error("Invalid script path: must be a non-empty file path.");
  }

  fs.mkdirSync(allowed_root, { recursive: true, mode: 0o700 });
  const real_root = fs.realpathSync.native(allowed_root);

  const refuse = (detail?: string): never => {
    throw new Error(
      `Refusing to access script outside the companion scripts folder (${real_root})` +
      (detail ? `: ${detail}` : "") +
      `. Pass a relative filename (e.g. "flow.json") or a path inside ${real_root}.`,
    );
  };

  const requested = path.isAbsolute(raw) ? path.resolve(raw) : path.resolve(real_root, raw);
  const candidate = canonical_with_missing_tail(requested);
  if (!is_inside_root(real_root, candidate)) {
    refuse("path escapes scripts directory");
  }

  try {
    const st = fs.lstatSync(requested);
    if (st.isSymbolicLink()) refuse("destination is a symbolic link");
    if (st.isDirectory()) refuse("destination is a directory");
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
  }

  let cur = candidate;
  while (!fs.existsSync(cur)) {
    const parent = path.dirname(cur);
    if (parent === cur) refuse("no existing ancestor");
    cur = parent;
  }

  const real_existing = fs.realpathSync.native(cur);
  if (real_existing !== real_root && !is_inside_root(real_root, real_existing)) {
    refuse("ancestor symbolic link points outside scripts directory");
  }

  const tail = path.relative(cur, candidate);
  const final_path = tail ? path.join(real_existing, tail) : real_existing;
  if (!is_inside_root(real_root, final_path)) {
    refuse("resolved path escapes scripts directory");
  }
  return final_path;
}

export function default_script_filename(target_id: string, name?: string, now: Date = new Date()): string {
  const stamp = now.toISOString().replace(/[:.]/g, "-");
  const slug = (name ?? "")
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 40);
  const short_id = target_id.replace(/[^a-zA-Z0-9_-]/g, "").slice(0, 8) || "tab";
  return slug ? `${slug}-${stamp}.json` : `run-${stamp}-${short_id}.json`;
}

function as_finite_number(val: unknown, label: string): number {
  if (typeof val !== "number" || !Number.isFinite(val)) {
    throw new Error(`Invalid run script: ${label} must be a finite number.`);
  }
  return val;
}

function as_optional_string(val: unknown, label: string): string | undefined {
  if (val === undefined) return undefined;
  if (typeof val !== "string" || val.trim() === "") {
    throw new Error(`Invalid run script: ${label} must be a non-empty string.`);
  }
  return val;
}

function validate_step(raw: unknown, idx: number): RunScriptStep {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new Error(`Invalid run script: step ${idx + 1} must be an object.`);
  }
  const obj = raw as Record<string, unknown>;
  const step_num = idx + 1;
  const action = obj.action;
  if (typeof action !== "string") {
    throw new Error(`Invalid run script: step ${step_num} is missing a string "action".`);
  }

  switch (action) {
    case "navigate_tab": {
      const url = validateUrl(obj.url, false);
      return { step: step_num, action: "navigate_tab", url };
    }
    case "click": {
      const selector = as_optional_string(obj.selector, `step ${step_num} selector`);
      const x = obj.x !== undefined ? as_finite_number(obj.x, `step ${step_num} x`) : undefined;
      const y = obj.y !== undefined ? as_finite_number(obj.y, `step ${step_num} y`) : undefined;
      if (!selector && (x === undefined || y === undefined)) {
        throw new Error(`Invalid run script: step ${step_num} (click) requires selector or both x and y.`);
      }
      const button = obj.button !== undefined ? String(obj.button) : undefined;
      if (button !== undefined && button !== "left" && button !== "right" && button !== "middle") {
        throw new Error(`Invalid run script: step ${step_num} (click) has invalid button "${button}".`);
      }
      const click_count = obj.click_count !== undefined ? as_finite_number(obj.click_count, `step ${step_num} click_count`) : undefined;
      return {
        step: step_num,
        action: "click",
        ...(selector ? { selector } : {}),
        ...(x !== undefined && y !== undefined ? { x, y } : {}),
        ...(button ? { button: button as "left" | "right" | "middle" } : {}),
        ...(click_count !== undefined ? { click_count } : {}),
      };
    }
    case "type_text": {
      const selector = as_optional_string(obj.selector, `step ${step_num} selector`);
      if (obj.person_enters === true) {
        return {
          step: step_num,
          action: "type_text",
          ...(selector ? { selector } : {}),
          person_enters: true,
          note: typeof obj.note === "string" && obj.note.trim() ? obj.note : PERSON_ENTERS_NOTE,
          ...(typeof obj.reason === "string" ? { reason: obj.reason } : {}),
        };
      }
      if (typeof obj.text !== "string") {
        throw new Error(`Invalid run script: step ${step_num} (type_text) requires string "text" or person_enters: true.`);
      }
      return {
        step: step_num,
        action: "type_text",
        ...(selector ? { selector } : {}),
        text: obj.text,
        ...(typeof obj.clear === "boolean" ? { clear: obj.clear } : {}),
        ...(typeof obj.submit === "boolean" ? { submit: obj.submit } : {}),
      };
    }
    case "fill_form": {
      if (!Array.isArray(obj.fields) || obj.fields.length === 0 || obj.fields.length > 50) {
        throw new Error(`Invalid run script: step ${step_num} (fill_form) requires 1..50 fields.`);
      }
      let any_person_enters = obj.person_enters === true;
      const fields: RunScriptFormField[] = obj.fields.map((f, f_idx) => {
        if (!f || typeof f !== "object" || Array.isArray(f)) {
          throw new Error(`Invalid run script: step ${step_num} field ${f_idx + 1} must be an object.`);
        }
        const fo = f as Record<string, unknown>;
        const selector = as_optional_string(fo.selector, `step ${step_num} field ${f_idx + 1} selector`);
        const label = as_optional_string(fo.label, `step ${step_num} field ${f_idx + 1} label`);
        if (!selector && !label) {
          throw new Error(`Invalid run script: step ${step_num} field ${f_idx + 1} requires selector or label.`);
        }
        if (fo.person_enters === true) {
          any_person_enters = true;
          return {
            ...(selector ? { selector } : {}),
            ...(label ? { label } : {}),
            person_enters: true as const,
            note: typeof fo.note === "string" && fo.note.trim() ? fo.note : PERSON_ENTERS_NOTE,
            ...(typeof fo.reason === "string" ? { reason: fo.reason } : {}),
          };
        }
        if (fo.value !== undefined && typeof fo.value !== "string" && typeof fo.value !== "boolean") {
          throw new Error(`Invalid run script: step ${step_num} field ${f_idx + 1} value must be string or boolean.`);
        }
        if (fo.checked !== undefined && typeof fo.checked !== "boolean") {
          throw new Error(`Invalid run script: step ${step_num} field ${f_idx + 1} checked must be boolean.`);
        }
        return {
          ...(selector ? { selector } : {}),
          ...(label ? { label } : {}),
          ...(fo.value !== undefined ? { value: fo.value } : {}),
          ...(fo.checked !== undefined ? { checked: fo.checked } : {}),
        };
      });
      return {
        step: step_num,
        action: "fill_form",
        fields,
        ...(any_person_enters
          ? {
              person_enters: true as const,
              note: typeof obj.note === "string" && obj.note.trim() ? obj.note : PERSON_ENTERS_NOTE,
              ...(typeof obj.reason === "string" ? { reason: obj.reason } : {}),
            }
          : {}),
      };
    }
    case "press_key": {
      if (obj.person_enters === true) {
        return {
          step: step_num,
          action: "press_key",
          person_enters: true,
          note: typeof obj.note === "string" && obj.note.trim() ? obj.note : PERSON_ENTERS_NOTE,
          ...(typeof obj.reason === "string" ? { reason: obj.reason } : {}),
        };
      }
      const key = as_optional_string(obj.key, `step ${step_num} key`);
      if (!key) throw new Error(`Invalid run script: step ${step_num} (press_key) requires key or person_enters: true.`);
      const modifiers =
        obj.modifiers !== undefined
          ? Array.isArray(obj.modifiers) && obj.modifiers.every((m) => typeof m === "string")
            ? (obj.modifiers as string[])
            : (() => {
                throw new Error(`Invalid run script: step ${step_num} modifiers must be string[].`);
              })()
          : undefined;
      return {
        step: step_num,
        action: "press_key",
        key,
        ...(modifiers && modifiers.length ? { modifiers } : {}),
      };
    }
    case "scroll": {
      const selector = as_optional_string(obj.selector, `step ${step_num} selector`);
      const x = obj.x !== undefined ? as_finite_number(obj.x, `step ${step_num} x`) : undefined;
      const y = obj.y !== undefined ? as_finite_number(obj.y, `step ${step_num} y`) : undefined;
      const delta_x = obj.delta_x !== undefined ? as_finite_number(obj.delta_x, `step ${step_num} delta_x`) : undefined;
      const delta_y = obj.delta_y !== undefined ? as_finite_number(obj.delta_y, `step ${step_num} delta_y`) : undefined;
      return {
        step: step_num,
        action: "scroll",
        ...(selector ? { selector } : {}),
        ...(x !== undefined && y !== undefined ? { x, y } : {}),
        ...(delta_x !== undefined ? { delta_x } : {}),
        ...(delta_y !== undefined ? { delta_y } : {}),
      };
    }
    case "move_mouse": {
      const selector = as_optional_string(obj.selector, `step ${step_num} selector`);
      const x = obj.x !== undefined ? as_finite_number(obj.x, `step ${step_num} x`) : undefined;
      const y = obj.y !== undefined ? as_finite_number(obj.y, `step ${step_num} y`) : undefined;
      if (!selector && (x === undefined || y === undefined)) {
        throw new Error(`Invalid run script: step ${step_num} (move_mouse) requires selector or both x and y.`);
      }
      return {
        step: step_num,
        action: "move_mouse",
        ...(selector ? { selector } : {}),
        ...(x !== undefined && y !== undefined ? { x, y } : {}),
      };
    }
    case "drag": {
      const from_x = as_finite_number(obj.from_x, `step ${step_num} from_x`);
      const from_y = as_finite_number(obj.from_y, `step ${step_num} from_y`);
      const to_x = as_finite_number(obj.to_x, `step ${step_num} to_x`);
      const to_y = as_finite_number(obj.to_y, `step ${step_num} to_y`);
      const steps = obj.steps !== undefined ? as_finite_number(obj.steps, `step ${step_num} steps`) : undefined;
      return {
        step: step_num,
        action: "drag",
        from_x,
        from_y,
        to_x,
        to_y,
        ...(steps !== undefined ? { steps } : {}),
      };
    }
    case "wait_for": {
      const selector = as_optional_string(obj.selector, `step ${step_num} selector`);
      const text = as_optional_string(obj.text, `step ${step_num} text`);
      const url_contains = as_optional_string(obj.url_contains, `step ${step_num} url_contains`);
      const timeout_ms = obj.timeout_ms !== undefined ? as_finite_number(obj.timeout_ms, `step ${step_num} timeout_ms`) : undefined;
      if (!selector && !text && !url_contains) {
        throw new Error(`Invalid run script: step ${step_num} (wait_for) requires selector, text, or url_contains.`);
      }
      return {
        step: step_num,
        action: "wait_for",
        ...(selector ? { selector } : {}),
        ...(text ? { text } : {}),
        ...(url_contains ? { url_contains: sanitize_url_contains(url_contains) } : {}),
        ...(timeout_ms !== undefined ? { timeout_ms } : {}),
      };
    }
    default:
      // Keep a known tool name so replay can refuse it when its tool group is not loaded.
      if (Object.prototype.hasOwnProperty.call(TOOL_GROUP_BY_TOOL, action)) {
        return { step: step_num, action: action as "add_network_mock", tool_group_step: true };
      }
      throw new Error(`Invalid run script: unsupported action "${action}" at step ${step_num}.`);
  }
}

export function validate_run_script(raw: unknown): RunScript {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new Error("Invalid run script: root value must be a JSON object.");
  }
  const obj = raw as Record<string, unknown>;
  if (obj.schema_version !== RUN_SCRIPT_SCHEMA_VERSION) {
    throw new Error(`Invalid run script: schema_version must be ${RUN_SCRIPT_SCHEMA_VERSION}.`);
  }
  if (!Array.isArray(obj.steps)) {
    throw new Error('Invalid run script: "steps" must be an array.');
  }
  if (obj.steps.length > MAX_SCRIPT_STEPS) {
    throw new Error(`Invalid run script: too many steps (${obj.steps.length} > ${MAX_SCRIPT_STEPS}).`);
  }
  const steps = obj.steps.map((s, i) => validate_step(s, i));
  const name = typeof obj.name === "string" && obj.name.trim() ? obj.name.trim() : undefined;
  const recorded_at =
    typeof obj.recorded_at === "string" && obj.recorded_at.trim()
      ? obj.recorded_at.trim()
      : new Date().toISOString();
  const start_url =
    typeof obj.start_url === "string" && obj.start_url.trim()
      ? sanitize_script_url(obj.start_url.trim())
      : undefined;

  if (obj.sites !== undefined && (!Array.isArray(obj.sites) || obj.sites.length > 50)) {
    throw new Error('Invalid run script: "sites" must be an array of at most 50 web origins.');
  }
  const sites = ((obj.sites as unknown[] | undefined) ?? []).map((site) => {
    const origin = typeof site === "string" ? script_origin(site) : undefined;
    if (!origin) throw new Error('Invalid run script: "sites" must contain only http(s) origins.');
    return origin;
  });

  return {
    schema_version: RUN_SCRIPT_SCHEMA_VERSION,
    ...(name ? { name } : {}),
    recorded_at,
    ...(start_url ? { start_url } : {}),
    ...(sites.length ? { sites } : {}),
    steps,
  };
}

function nofollow_flag(): number {
  return typeof fs.constants.O_NOFOLLOW === "number" ? fs.constants.O_NOFOLLOW : 0;
}

function nonblock_flag(): number {
  return typeof fs.constants.O_NONBLOCK === "number" ? fs.constants.O_NONBLOCK : 0;
}

function directory_flag(): number {
  return typeof fs.constants.O_DIRECTORY === "number" ? fs.constants.O_DIRECTORY : 0;
}

function assert_plain_script_file(st: fs.Stats, dest: string, action: "save" | "load"): void {
  if (st.isSymbolicLink()) {
    throw new Error(`Refusing to ${action} symbolic link script: ${dest}`);
  }
  if (!st.isFile() || st.nlink > 1) {
    throw new Error(`Refusing to ${action} script that is not a single-link regular file: ${dest}`);
  }
}

interface PinnedScriptDirectory {
  dir_fd: number | undefined;
  dir_dev: number;
  dir_ino: number;
  dir_path: string;
  real_root: string;
}

/**
 * Pin the parent directory of a script file inside `real_root`.
 * Verifies every path component from `real_root` down to `dir_path` has no symlink, opens a
 * directory fd with O_NOFOLLOW | O_DIRECTORY (on POSIX), re-checks `realpathSync.native` after
 * opening, and confirms `fstatSync(dir_fd)` dev/ino matches the confined canonical directory.
 *
 * Residual limit (L7): Node's built-in `node:fs` does not expose `openat(2)` / `renameat(2)` /
 * `unlinkat(2)`, so a narrow kernel-level TOCTOU window remains between the re-check and the
 * path-based `openSync`/`renameSync` syscall if a same-UID local attacker swaps the parent
 * directory in that microsecond. Full elimination requires native `openat`/`renameat`.
 */
function pin_script_directory(dir_path: string, real_root: string): PinnedScriptDirectory {
  const rel = path.relative(real_root, dir_path);
  if (rel.startsWith("..") || path.isAbsolute(rel)) {
    throw new Error(`Refusing to access script directory outside ${real_root}`);
  }
  let cur = real_root;
  const root_st = fs.lstatSync(cur);
  if (root_st.isSymbolicLink() || !root_st.isDirectory()) {
    throw new Error(`Refusing to access non-directory scripts root: ${cur}`);
  }
  if (rel) {
    for (const seg of rel.split(path.sep)) {
      if (!seg || seg === ".") continue;
      cur = path.join(cur, seg);
      const st = fs.lstatSync(cur);
      if (st.isSymbolicLink() || !st.isDirectory()) {
        throw new Error(`Refusing to traverse symbolic link or non-directory in scripts path: ${cur}`);
      }
    }
  }

  let dir_fd: number | undefined;
  let dir_st: fs.Stats;
  if (process.platform === "win32") {
    dir_st = fs.lstatSync(dir_path);
  } else {
    try {
      dir_fd = fs.openSync(dir_path, fs.constants.O_RDONLY | nofollow_flag() | directory_flag());
      dir_st = fs.fstatSync(dir_fd);
    } catch (err) {
      if (dir_fd !== undefined) {
        try { fs.closeSync(dir_fd); } catch { /* already closed */ }
      }
      throw err;
    }
  }

  try {
    if (!dir_st.isDirectory()) {
      throw new Error(`Script parent path is not a directory: ${dir_path}`);
    }
    const pinned: PinnedScriptDirectory = {
      dir_fd,
      dir_dev: dir_st.dev,
      dir_ino: dir_st.ino,
      dir_path,
      real_root,
    };
    verify_pinned_script_directory(pinned);
    return pinned;
  } catch (err) {
    if (dir_fd !== undefined) {
      try { fs.closeSync(dir_fd); } catch { /* already closed */ }
    }
    throw err;
  }
}

function verify_pinned_script_directory(pinned: PinnedScriptDirectory): void {
  const real_dir = fs.realpathSync.native(pinned.dir_path);
  if (real_dir !== pinned.real_root && !is_inside_root(pinned.real_root, real_dir)) {
    throw new Error(`Refusing to access script directory that escaped ${pinned.real_root}`);
  }
  const current_st = fs.lstatSync(pinned.dir_path);
  if (current_st.isSymbolicLink() || !current_st.isDirectory()) {
    throw new Error(`Script parent directory was replaced with a symlink or non-directory: ${pinned.dir_path}`);
  }
  if (current_st.dev !== pinned.dir_dev || current_st.ino !== pinned.dir_ino) {
    throw new Error(`Script parent directory changed during operation: ${pinned.dir_path}`);
  }
}

function release_pinned_script_directory(pinned: PinnedScriptDirectory | undefined): void {
  if (pinned && pinned.dir_fd !== undefined) {
    try { fs.closeSync(pinned.dir_fd); } catch { /* already closed */ }
    pinned.dir_fd = undefined;
  }
}

function write_full_buffer_sync(fd: number, buf: Buffer): void {
  let offset = 0;
  while (offset < buf.length) {
    const written = fs.writeSync(fd, buf, offset, buf.length - offset, offset);
    if (written <= 0) {
      throw new Error("Short write while saving run script.");
    }
    offset += written;
  }
}

export function save_run_script(
  script: RunScript,
  file_path: string,
  allowed_root: string,
): { saved_to: string; bytes: number } {
  const validated = validate_run_script(script);
  const dest = resolve_safe_script_path(file_path, allowed_root);
  const real_root = fs.realpathSync.native(allowed_root);
  const dir = path.dirname(dest);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const pinned = pin_script_directory(dir, real_root);
  let fd: number | undefined;
  let tmp_created = false;
  const tmp = path.join(dir, `.bcm-script-${randomBytes(6).toString("hex")}.tmp`);
  const payload = JSON.stringify(validated, null, 2) + "\n";
  const buf = Buffer.from(payload, "utf8");
  try {
    try {
      const existing = fs.lstatSync(dest);
      assert_plain_script_file(existing, dest, "save");
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
    }
    verify_pinned_script_directory(pinned);
    const flags =
      fs.constants.O_WRONLY |
      fs.constants.O_CREAT |
      fs.constants.O_EXCL |
      nofollow_flag();
    fd = fs.openSync(tmp, flags, 0o600);
    tmp_created = true;
    write_full_buffer_sync(fd, buf);
    try { fs.fchmodSync(fd, 0o600); } catch { /* Windows does not enforce POSIX mode bits */ }
    fs.closeSync(fd);
    fd = undefined;

    // Re-verify parent directory and destination immediately before rename.
    verify_pinned_script_directory(pinned);
    try {
      const existing = fs.lstatSync(dest);
      assert_plain_script_file(existing, dest, "save");
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
    }
    fs.renameSync(tmp, dest);
    tmp_created = false;
  } catch (err) {
    if (fd !== undefined) {
      try { fs.closeSync(fd); } catch { /* already closed */ }
      fd = undefined;
    }
    if (tmp_created) {
      try { fs.unlinkSync(tmp); } catch { /* temp may already be gone */ }
    }
    throw err;
  } finally {
    if (fd !== undefined) {
      try { fs.closeSync(fd); } catch { /* already closed */ }
    }
    release_pinned_script_directory(pinned);
  }
  return { saved_to: dest, bytes: buf.length };
}

export function load_run_script(
  file_path: string,
  allowed_root: string,
): { script_path: string; script: RunScript } {
  const dest = resolve_safe_script_path(file_path, allowed_root);
  const real_root = fs.realpathSync.native(allowed_root);
  const dir = path.dirname(dest);
  if (!fs.existsSync(dir)) {
    throw new Error(`Run script not found: ${dest}`);
  }
  const pinned = pin_script_directory(dir, real_root);
  let fd: number | undefined;
  let parsed: unknown;
  try {
    verify_pinned_script_directory(pinned);
    try {
      fd = fs.openSync(dest, fs.constants.O_RDONLY | nofollow_flag() | nonblock_flag());
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code === "ENOENT") throw new Error(`Run script not found: ${dest}`);
      if (code === "ELOOP") throw new Error(`Refusing to read symbolic link script: ${dest}`);
      throw err;
    }
    const st = fs.fstatSync(fd);
    if (!st.isFile() || st.nlink !== 1) {
      throw new Error(`Refusing to read script that is not a single-link regular file: ${dest}`);
    }
    if (st.size > MAX_SCRIPT_BYTES) {
      throw new Error(`Run script exceeds maximum size (${MAX_SCRIPT_BYTES} bytes): ${dest}`);
    }
    verify_pinned_script_directory(pinned);
    const dest_st = fs.lstatSync(dest);
    if (dest_st.isSymbolicLink() || dest_st.dev !== st.dev || dest_st.ino !== st.ino) {
      throw new Error(`Run script changed during open: ${dest}`);
    }
    const raw = fs.readFileSync(fd, "utf8");
    try {
      parsed = JSON.parse(raw);
    } catch {
      // L9: never echo file contents in JSON parse errors.
      throw new Error(`Failed to parse run script JSON (${path.basename(dest)}): invalid JSON syntax.`);
    }
  } finally {
    if (fd !== undefined) {
      try { fs.closeSync(fd); } catch { /* already closed */ }
    }
    release_pinned_script_directory(pinned);
  }
  return { script_path: dest, script: validate_run_script(parsed) };
}

export function list_run_scripts(allowed_root: string): ScriptFileSummary[] {
  fs.mkdirSync(allowed_root, { recursive: true, mode: 0o700 });
  const real_root = fs.realpathSync.native(allowed_root);
  const out: ScriptFileSummary[] = [];
  for (const entry of fs.readdirSync(real_root, { withFileTypes: true })) {
    if (!entry.name.endsWith(".json")) continue;
    if (entry.isSymbolicLink() || !entry.isFile()) continue;
    const full = path.join(real_root, entry.name);
    try {
      const st = fs.lstatSync(full);
      if (st.isSymbolicLink() || !st.isFile()) continue;
      out.push({
        name: entry.name,
        path: full,
        bytes: st.size,
        modified_at: st.mtime.toISOString(),
      });
    } catch {
      /* ignore concurrently removed entries */
    }
  }
  out.sort((a, b) => b.modified_at.localeCompare(a.modified_at));
  return out;
}
