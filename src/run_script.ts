import { randomBytes } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { sanitizeUrl } from "./observe.js";
import { validateUrl } from "./urls.js";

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
  steps: RunScriptStep[];
}

export interface ActiveScriptRecording {
  name?: string;
  started_at: string;
  start_url?: string;
  steps: RunScriptStep[];
  replaying: boolean;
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

const SENSITIVE_HINT_RE =
  /(?:^|[^a-z0-9])(pass(?:word|wd|code|phrase)?|pwd|otp|totp|mfa|2fa|two[-_\s]?factor|verification[-_\s]?code|security[-_\s]?code|auth[-_\s]?code|one[-_\s]?time[-_\s]?code|cvv|cvc|csc|card[-_\s]?(?:number|num|no|code)|credit[-_\s]?card|cc[-_\s]?(?:number|csc|cvv|cvc|exp)|secret|api[-_\s]?key|access[-_\s]?token|refresh[-_\s]?token|private[-_\s]?key)(?:$|[^a-z0-9])/i;

/**
 * Pure heuristic check on a selector or visible label for sensitive input fields.
 * Used as defense-in-depth alongside DOM type/autocomplete checks and tab privacy locks.
 */
export function is_sensitive_field_hint(selector?: string, label?: string): boolean {
  if (selector && SENSITIVE_HINT_RE.test(selector)) return true;
  if (label && SENSITIVE_HINT_RE.test(label)) return true;
  return false;
}

/**
 * Boolean-only in-page check for whether the targeted element (or activeElement) is a password,
 * OTP/MFA, or payment-card input. SECURITY INVARIANT: never reads .value or page text.
 * Runs in the page world, so it only classifies; callers fail closed when the probe cannot run.
 */
export function build_sensitive_target_check_script(selector?: string, label?: string): string {
  return `(() => {
    const otp_re = /(^|[-_.\\s])(otp|totp|mfa|2fa|passcode|verification[-_]?code|security[-_]?code|auth[-_]?code)($|[-_.\\s])/i;
    const card_re = /(^|[-_.\\s])(cc|card)[-_]?(number|num|no)|cardnumber|credit[-_]?card|cc[-_]?(csc|cvv|cvc)|(^|[-_.\\s])(cvv|cvc|csc)($|[-_.\\s])/i;
    const pw_re = /(^|[-_.\\s])(password|passwd|passphrase|passcode|pwd|secret|token|pin)($|[-_.\\s])/i;
    const sel = ${JSON.stringify(selector ?? null)};
    const want_label = ${JSON.stringify((label ?? "").trim().toLowerCase() || null)};
    const classify = (el) => {
      if (!el || el === document.body || el === document.documentElement) return { sensitive: false, reason: null };
      const type = String(el.getAttribute?.("type") || "").toLowerCase();
      if (type === "password") return { sensitive: true, reason: "password-field" };
      const ac = String(el.getAttribute?.("autocomplete") || "").toLowerCase();
      const ac_last = ac.split(/\\s+/).pop() || "";
      if (ac_last === "current-password" || ac_last === "new-password") return { sensitive: true, reason: "password-field" };
      if (ac_last === "one-time-code") return { sensitive: true, reason: "mfa-otp" };
      if (/^cc-(number|csc|exp|exp-month|exp-year)$/.test(ac_last)) return { sensitive: true, reason: "payment-card" };
      const name = String(el.getAttribute?.("name") || "");
      const id = String(el.getAttribute?.("id") || "");
      const aria = String(el.getAttribute?.("aria-label") || "");
      const ph = String(el.getAttribute?.("placeholder") || "");
      const hay = [name, id, aria, ph].join(" ");
      if (pw_re.test(hay)) return { sensitive: true, reason: "password-field" };
      if (otp_re.test(hay)) return { sensitive: true, reason: "mfa-otp" };
      if (card_re.test(hay)) return { sensitive: true, reason: "payment-card" };
      return { sensitive: false, reason: null };
    };
    const deep_active = () => {
      let el = document.activeElement;
      const seen = new Set();
      while (el && !seen.has(el)) {
        seen.add(el);
        if (el.shadowRoot && el.shadowRoot.activeElement) { el = el.shadowRoot.activeElement; continue; }
        const tag = String(el.tagName || "").toLowerCase();
        if (tag === "iframe" || tag === "frame") {
          let cd = null;
          try { cd = el.contentDocument; } catch { cd = null; }
          if (!cd) return { blocked: true, el };
          const inner = cd.activeElement;
          if (!inner || inner === cd.body || inner === cd.documentElement) break;
          el = inner;
          continue;
        }
        break;
      }
      return { blocked: false, el };
    };
    let el = null;
    if (sel) {
      try {
        if (typeof bcmFind === "function") {
          const f = bcmFind(sel);
          el = f ? f.el : null;
        } else {
          el = document.querySelector(sel);
        }
      } catch { return { sensitive: true, reason: "sensitivity-check-failed" }; }
      if (!el) return { sensitive: true, reason: "target-not-found" };
      return classify(el);
    }
    if (want_label) {
      const norm = (v) => String(v || "").trim().replace(/\\s+/g, " ").toLowerCase();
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
      if (!el) return { sensitive: true, reason: "target-not-found" };
      return classify(el);
    }
    const active = deep_active();
    if (active.blocked) return { sensitive: true, reason: "cross-origin-frame" };
    return classify(active.el);
  })()`;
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
        ...(url_contains ? { url_contains } : {}),
        ...(timeout_ms !== undefined ? { timeout_ms } : {}),
      };
    }
    default:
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

  return {
    schema_version: RUN_SCRIPT_SCHEMA_VERSION,
    ...(name ? { name } : {}),
    recorded_at,
    ...(start_url ? { start_url } : {}),
    steps,
  };
}

function nofollow_flag(): number {
  return typeof fs.constants.O_NOFOLLOW === "number" ? fs.constants.O_NOFOLLOW : 0;
}

function assert_plain_script_file(st: fs.Stats, dest: string, action: "save" | "load"): void {
  if (st.isSymbolicLink()) {
    throw new Error(`Refusing to ${action} symbolic link script: ${dest}`);
  }
  if (!st.isFile() || st.nlink > 1) {
    throw new Error(`Refusing to ${action} script that is not a single-link regular file: ${dest}`);
  }
}

export function save_run_script(
  script: RunScript,
  file_path: string,
  allowed_root: string,
): { saved_to: string; bytes: number } {
  const validated = validate_run_script(script);
  const dest = resolve_safe_script_path(file_path, allowed_root);
  const dir = path.dirname(dest);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  try {
    const existing = fs.lstatSync(dest);
    assert_plain_script_file(existing, dest, "save");
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
  }
  const payload = JSON.stringify(validated, null, 2) + "\n";
  const buf = Buffer.from(payload, "utf8");
  const tmp = path.join(dir, `.bcm-script-${randomBytes(6).toString("hex")}.tmp`);
  const flags =
    fs.constants.O_WRONLY |
    fs.constants.O_CREAT |
    fs.constants.O_EXCL |
    nofollow_flag();
  let fd: number | undefined;
  try {
    fd = fs.openSync(tmp, flags, 0o600);
    fs.writeSync(fd, buf, 0, buf.length, 0);
    try { fs.fchmodSync(fd, 0o600); } catch { /* Windows does not enforce POSIX mode bits */ }
  } catch (err) {
    if (fd !== undefined) {
      try { fs.closeSync(fd); } catch { /* already closed */ }
      fd = undefined;
    }
    try { fs.unlinkSync(tmp); } catch { /* temp may not exist */ }
    throw err;
  } finally {
    if (fd !== undefined) fs.closeSync(fd);
  }
  try {
    // Re-check immediately before rename so a symlink or hard link swapped in is still refused.
    try {
      const existing = fs.lstatSync(dest);
      assert_plain_script_file(existing, dest, "save");
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
    }
    fs.renameSync(tmp, dest);
  } catch (err) {
    try { fs.unlinkSync(tmp); } catch { /* already renamed or removed */ }
    throw err;
  }
  return { saved_to: dest, bytes: buf.length };
}

export function load_run_script(
  file_path: string,
  allowed_root: string,
): { script_path: string; script: RunScript } {
  const dest = resolve_safe_script_path(file_path, allowed_root);
  let fd: number | undefined;
  let parsed: unknown;
  try {
    try {
      fd = fs.openSync(dest, fs.constants.O_RDONLY | nofollow_flag());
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
    const raw = fs.readFileSync(fd, "utf8");
    try {
      parsed = JSON.parse(raw);
    } catch (err) {
      throw new Error(`Failed to parse run script JSON (${dest}): ${(err as Error).message}`);
    }
  } finally {
    if (fd !== undefined) fs.closeSync(fd);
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
