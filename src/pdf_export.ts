import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { jsString, withHelpers } from "./page-helpers.js";

/**
 * AG-CR-114: Save owned tab as PDF (Chromium CDP Page.printToPDF / Firefox WebDriver BiDi
 * browsingContext.print) and single-element screenshot box resolution by CSS selector.
 *
 * Security invariants:
 * - Output PDFs are strictly confined inside <profileDir>/pdfs (or BCM_PDF_DIR) using the same
 *   canonical-path + lstat + ancestor-realpath confinement as screenshot_tab (AG-INC-025 / AG-INC-040).
 * - Only .pdf filenames are allowed; symlinks, directory targets, and traversal escapes are refused.
 * - Element screenshot resolution refuses sensitive fields (password, OTP/MFA, payment card) and
 *   containers holding them.
 */

export const CM_PER_INCH = 2.54;
export const DEFAULT_MARGIN_CM = 1.0;
export const MAX_MARGIN_CM = 10.0;
export const MIN_PRINT_SCALE = 0.1;
export const MAX_PRINT_SCALE = 2.0;
export const MAX_PDF_BYTES = 50 * 1024 * 1024;

export type PaperSizeName = "A4" | "Letter" | "Legal" | "A3" | "A5" | "Tabloid";
export type MarginUnit = "cm" | "in";

export interface PaperDimensionsCm {
  width_cm: number;
  height_cm: number;
}

export const PAPER_SIZES_CM: Record<PaperSizeName, PaperDimensionsCm> = {
  A4: { width_cm: 21.0, height_cm: 29.7 },
  Letter: { width_cm: 21.59, height_cm: 27.94 },
  Legal: { width_cm: 21.59, height_cm: 35.56 },
  A3: { width_cm: 29.7, height_cm: 42.0 },
  A5: { width_cm: 14.8, height_cm: 21.0 },
  Tabloid: { width_cm: 27.94, height_cm: 43.18 },
};

const PAPER_SIZE_LOOKUP = new Map<string, PaperSizeName>(
  (Object.keys(PAPER_SIZES_CM) as PaperSizeName[]).map((name) => [name.toLowerCase(), name]),
);

export interface MarginBoxInput {
  top?: number;
  right?: number;
  bottom?: number;
  left?: number;
}

export interface MarginBoxCm {
  top: number;
  right: number;
  bottom: number;
  left: number;
}

export interface PdfExportOptions {
  save_path?: string;
  paper_size?: string;
  landscape?: boolean;
  margins?: number | MarginBoxInput;
  margin_unit?: MarginUnit;
  background?: boolean;
  scale?: number;
}

export interface NormalizedPdfOptions {
  paper_size: PaperSizeName;
  page_width_cm: number;
  page_height_cm: number;
  landscape: boolean;
  margins_cm: MarginBoxCm;
  background: boolean;
  scale: number;
}

function round_4(value: number): number {
  return Math.round(value * 10_000) / 10_000;
}

function parse_margin_side(raw: number | undefined, unit: MarginUnit, side: string): number {
  if (raw === undefined) return DEFAULT_MARGIN_CM;
  if (typeof raw !== "number" || !Number.isFinite(raw)) {
    throw new Error(`Invalid PDF margin (${side}): must be a finite number.`);
  }
  const cm = unit === "in" ? raw * CM_PER_INCH : raw;
  if (cm < 0 || cm > MAX_MARGIN_CM) {
    throw new Error(
      `Invalid PDF margin (${side}): must be between 0 and ${unit === "in" ? round_4(MAX_MARGIN_CM / CM_PER_INCH) + " in" : MAX_MARGIN_CM + " cm"}.`,
    );
  }
  return round_4(cm);
}

export function normalize_pdf_options(raw: PdfExportOptions = {}): NormalizedPdfOptions {
  const size_key = (raw.paper_size ?? "A4").trim().toLowerCase();
  const paper_size = PAPER_SIZE_LOOKUP.get(size_key);
  if (!paper_size) {
    throw new Error(
      `Invalid paper_size "${raw.paper_size}": expected one of ${Object.keys(PAPER_SIZES_CM).join(", ")}.`,
    );
  }
  const dims = PAPER_SIZES_CM[paper_size];
  const landscape = Boolean(raw.landscape ?? false);

  const unit: MarginUnit = raw.margin_unit ?? "cm";
  if (unit !== "cm" && unit !== "in") {
    throw new Error(`Invalid margin_unit "${String(unit)}": expected "cm" or "in".`);
  }

  let margins_cm: MarginBoxCm;
  if (raw.margins === undefined) {
    margins_cm = {
      top: DEFAULT_MARGIN_CM,
      right: DEFAULT_MARGIN_CM,
      bottom: DEFAULT_MARGIN_CM,
      left: DEFAULT_MARGIN_CM,
    };
  } else if (typeof raw.margins === "number") {
    const val = parse_margin_side(raw.margins, unit, "all");
    margins_cm = { top: val, right: val, bottom: val, left: val };
  } else if (typeof raw.margins === "object" && raw.margins !== null && !Array.isArray(raw.margins)) {
    margins_cm = {
      top: parse_margin_side(raw.margins.top, unit, "top"),
      right: parse_margin_side(raw.margins.right, unit, "right"),
      bottom: parse_margin_side(raw.margins.bottom, unit, "bottom"),
      left: parse_margin_side(raw.margins.left, unit, "left"),
    };
  } else {
    throw new Error("Invalid PDF margins: pass a number or { top, right, bottom, left }.");
  }

  const effective_width_cm = landscape ? dims.height_cm : dims.width_cm;
  const effective_height_cm = landscape ? dims.width_cm : dims.height_cm;
  if (margins_cm.left + margins_cm.right >= effective_width_cm - 1) {
    throw new Error("Invalid PDF margins: left + right margins leave no printable width.");
  }
  if (margins_cm.top + margins_cm.bottom >= effective_height_cm - 1) {
    throw new Error("Invalid PDF margins: top + bottom margins leave no printable height.");
  }

  const scale = raw.scale ?? 1;
  if (typeof scale !== "number" || !Number.isFinite(scale) || scale < MIN_PRINT_SCALE || scale > MAX_PRINT_SCALE) {
    throw new Error(`Invalid PDF scale: must be between ${MIN_PRINT_SCALE} and ${MAX_PRINT_SCALE}.`);
  }

  const background = raw.background ?? true;

  return {
    paper_size,
    page_width_cm: dims.width_cm,
    page_height_cm: dims.height_cm,
    landscape,
    margins_cm,
    background,
    scale: round_4(scale),
  };
}

/** Build Chromium CDP Page.printToPDF parameters (dimensions in inches). */
export function build_cdp_print_params(opts: NormalizedPdfOptions): Record<string, unknown> {
  return {
    landscape: opts.landscape,
    printBackground: opts.background,
    scale: opts.scale,
    paperWidth: round_4(opts.page_width_cm / CM_PER_INCH),
    paperHeight: round_4(opts.page_height_cm / CM_PER_INCH),
    marginTop: round_4(opts.margins_cm.top / CM_PER_INCH),
    marginBottom: round_4(opts.margins_cm.bottom / CM_PER_INCH),
    marginLeft: round_4(opts.margins_cm.left / CM_PER_INCH),
    marginRight: round_4(opts.margins_cm.right / CM_PER_INCH),
    preferCSSPageSize: false,
  };
}

/** Build WebDriver BiDi browsingContext.print parameters (dimensions in centimetres). */
export function build_bidi_print_params(context: string, opts: NormalizedPdfOptions): Record<string, unknown> {
  return {
    context,
    background: opts.background,
    orientation: opts.landscape ? "landscape" : "portrait",
    scale: opts.scale,
    shrinkToFit: true,
    page: {
      width: opts.page_width_cm,
      height: opts.page_height_cm,
    },
    margin: {
      top: opts.margins_cm.top,
      right: opts.margins_cm.right,
      bottom: opts.margins_cm.bottom,
      left: opts.margins_cm.left,
    },
  };
}

/** Dedicated companion PDF output folder: BCM_PDF_DIR override or <profile_dir>/pdfs. */
export function default_pdf_dir(profile_dir: string, env: NodeJS.ProcessEnv = process.env): string {
  const override = env.BCM_PDF_DIR?.trim();
  if (override) return path.resolve(override);
  return path.join(path.resolve(profile_dir), "pdfs");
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
 * Resolve `save_path` strictly inside `allowed_root`, creating `allowed_root` (0o700) if needed.
 * When `save_path` is undefined, generates a unique `page-<timestamp>-<hex>.pdf` inside `allowed_root`.
 * Refuses non-.pdf extensions, traversal escapes, out-of-root paths, directory targets, and symlinks.
 */
export function resolve_safe_pdf_path(save_path: string | undefined, allowed_root: string): string {
  fs.mkdirSync(allowed_root, { recursive: true, mode: 0o700 });
  const real_root = fs.realpathSync.native(allowed_root);

  if (save_path === undefined) {
    const auto_name = `page-${Date.now()}-${crypto.randomBytes(4).toString("hex")}.pdf`;
    return path.join(real_root, auto_name);
  }

  const raw = String(save_path).trim();
  if (!raw || raw.includes("\0") || /[\r\n]/.test(raw)) {
    throw new Error("Invalid PDF save_path: must be a non-empty .pdf file path.");
  }

  const refuse = (detail?: string): never => {
    throw new Error(
      `Refusing to save PDF outside the companion PDFs folder (${real_root})` +
      (detail ? `: ${detail}` : "") +
      `. Pass a relative .pdf filename (e.g. "report.pdf") or a .pdf path inside ${real_root}.`,
    );
  };

  if (path.extname(raw).toLowerCase() !== ".pdf") {
    throw new Error(`Invalid PDF save_path "${raw}": filename must end with .pdf.`);
  }

  const requested = path.isAbsolute(raw) ? path.resolve(raw) : path.resolve(real_root, raw);
  const candidate = canonical_with_missing_tail(requested);
  if (!is_inside_root(real_root, candidate)) {
    refuse("path escapes PDFs directory");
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
    refuse("ancestor symbolic link points outside PDFs directory");
  }

  const tail = path.relative(cur, candidate);
  const final_path = tail ? path.join(real_existing, tail) : real_existing;
  if (!is_inside_root(real_root, final_path)) {
    refuse("resolved path escapes PDFs directory");
  }
  return final_path;
}

/** Decode base64 PDF payload, enforce max byte cap, and verify %PDF- header. */
export function validate_pdf_bytes(base64_data: string, max_bytes: number = MAX_PDF_BYTES): Buffer {
  if (typeof base64_data !== "string" || base64_data.length === 0) {
    throw new Error("Browser returned empty PDF data.");
  }
  const buf = Buffer.from(base64_data, "base64");
  if (buf.length > max_bytes) {
    throw new Error(`Generated PDF exceeds size limit (${buf.length} bytes > ${max_bytes} bytes).`);
  }
  if (buf.length < 8 || buf.subarray(0, 5).toString("ascii") !== "%PDF-") {
    throw new Error("Browser returned invalid PDF data (missing %PDF- header).");
  }
  return buf;
}

export interface ElementBoxResult {
  ok: boolean;
  sensitive?: boolean;
  reason?: string;
  box?: { x: number; y: number; width: number; height: number; doc_x: number; doc_y: number };
  dpr?: number;
}

const IN_PAGE_SENSITIVE_CHECK_JS = String.raw`
  const bcmOtpRe = /(^|[-_.\s])(otp|totp|mfa|2fa|passcode|verification[-_]?code|security[-_]?code|auth[-_]?code)($|[-_.\s])/i;
  const bcmCardRe = /(^|[-_.\s])(cc|card)[-_.\s]?(number|num|no)|cardnumber|credit[-_\s]?card|cc[-_\s]?(csc|cvv|cvc)|(^|[-_.\s])(cvv|cvc|csc)($|[-_.\s])/i;
  const bcmIsSensitiveEl = (el) => {
    if (!el || el.nodeType !== 1) return false;
    const tag = (el.tagName || "").toLowerCase();
    if (tag !== "input" && tag !== "textarea") return false;
    const t = (el.getAttribute("type") || el.type || "text").toLowerCase();
    if (t === "password") return true;
    const ac = (el.getAttribute("autocomplete") || "").toLowerCase().trim();
    const acLast = ac.split(/\s+/).pop() || "";
    if (ac === "one-time-code" || /^(new-password|current-password|cc-(number|csc|exp|exp-month|exp-year))$/.test(acLast)) return true;
    const name = el.getAttribute("name") || "";
    const id = el.getAttribute("id") || "";
    if (bcmOtpRe.test(name) || bcmOtpRe.test(id) || bcmOtpRe.test(ac)) return true;
    if (bcmCardRe.test(name) || bcmCardRe.test(id)) return true;
    return false;
  };
  const bcmContainsSensitiveEl = (root) => {
    if (!root || root.nodeType !== 1) return false;
    if (bcmIsSensitiveEl(root)) return true;
    if (typeof root.querySelectorAll === "function") {
      for (const child of root.querySelectorAll("input, textarea")) {
        if (bcmIsSensitiveEl(child)) return true;
      }
    }
    if (root.shadowRoot) {
      for (const child of root.shadowRoot.querySelectorAll("input, textarea")) {
        if (bcmIsSensitiveEl(child)) return true;
      }
    }
    return false;
  };
`;

/**
 * Build an in-page script that locates one element by CSS selector (or bcm shadow/frame selector),
 * rejects sensitive fields or containers holding them, scrolls it into view, and returns its
 * document/viewport bounding box and devicePixelRatio for sharp single-element screenshots.
 */
export function build_element_box_script(selector: string): string {
  return withHelpers(`
  ${IN_PAGE_SENSITIVE_CHECK_JS}
  const found = bcmFind(${jsString(selector)});
  if (!found || !found.el || !found.el.isConnected) {
    return { ok: false, reason: "not_found" };
  }
  const el = found.el;
  const win = found.win || window;
  if (bcmContainsSensitiveEl(el)) {
    return { ok: false, sensitive: true, reason: "sensitive_field" };
  }
  const style = win.getComputedStyle ? win.getComputedStyle(el) : null;
  if (style && (style.display === "none" || style.visibility === "hidden")) {
    return { ok: false, reason: "hidden" };
  }
  try {
    el.scrollIntoView({ block: "center", inline: "center", behavior: "instant" });
  } catch {}
  const r = el.getBoundingClientRect();
  const width = Math.round(r.width);
  const height = Math.round(r.height);
  if (width <= 0 || height <= 0) {
    return { ok: false, reason: "zero_size" };
  }
  const ox = found.offsetX || 0;
  const oy = found.offsetY || 0;
  return {
    ok: true,
    box: {
      x: Math.max(0, Math.round(ox + r.left)),
      y: Math.max(0, Math.round(oy + r.top)),
      width,
      height,
      doc_x: Math.max(0, Math.round(ox + r.left + (window.scrollX || 0))),
      doc_y: Math.max(0, Math.round(oy + r.top + (window.scrollY || 0))),
    },
    dpr: Number(window.devicePixelRatio || 1),
  };
`);
}
