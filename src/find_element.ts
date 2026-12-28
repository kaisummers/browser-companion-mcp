/**
 * AG-CR-075 (1): find elements by plain description, locally, from extract_page data.
 * Ranks candidates by how well their accessible text, label, placeholder, role and type match the
 * description, and reports no match rather than guessing. Field values are never copied into results.
 */

export interface FindCandidate {
  selector: string;
  kind: "interactive" | "field" | "link";
  tag?: string;
  role?: string;
  type?: string;
  text?: string;
  label?: string;
  placeholder?: string;
  name?: string;
  box?: unknown;
  where: string;
}

export interface FindMatch {
  selector: string;
  score: number;
  kind: string;
  tag?: string;
  role?: string;
  type?: string;
  label: string;
  box?: unknown;
  where: string;
}

const STOP = new Set(["the", "a", "an", "in", "on", "of", "for", "to", "with", "at", "by", "and", "or", "that", "this", "my", "please", "click", "press", "find"]);
const ROLE_WORDS: Record<string, string[]> = {
  button: ["button", "submit", "btn"],
  link: ["link"],
  field: ["field", "box", "input", "textbox", "textarea", "search", "searchbox"],
  checkbox: ["checkbox", "tick"],
  select: ["dropdown", "select", "combobox"],
  tab: ["tab"],
};

const norm = (s: unknown) => String(s ?? "").toLowerCase().replace(/[^\p{L}\p{N}]+/gu, " ").trim();
const words = (s: unknown) => norm(s).split(" ").filter(Boolean);

function role_of(c: FindCandidate): string {
  if (c.role) return c.role;
  if (c.tag === "button" || c.type === "submit" || c.type === "button") return "button";
  if (c.tag === "a") return "link";
  if (c.tag === "select") return "select";
  if (c.type === "checkbox" || c.type === "radio") return "checkbox";
  if (c.tag === "input" || c.tag === "textarea") return "field";
  return c.tag ?? "";
}

const BUTTON_INPUT_TYPES = new Set(["submit", "button", "reset"]);

/** True for an editable form control, whose text or value can be user-entered content. */
function is_editable_field(tag: string | undefined, type: string | undefined): boolean {
  if (tag !== "input" && tag !== "textarea" && tag !== "select") return false;
  return !(tag === "input" && BUTTON_INPUT_TYPES.has(String(type ?? "").toLowerCase()));
}

function candidates_from(list: unknown, kind: FindCandidate["kind"], where: string, out: FindCandidate[]): void {
  if (!Array.isArray(list)) return;
  for (const e of list as Array<Record<string, unknown>>) {
    if (!e || typeof e.selector !== "string") continue;
    const tag = typeof e.tag === "string" ? e.tag : undefined;
    const type = typeof e.type === "string" ? e.type : undefined;
    // AG-CR-075 HOLD-2: never take an editable field's interactive text as match text or label.
    // Older extracts put the filled-in .value (or a textarea's text) there.
    const drop_text = kind === "interactive" && is_editable_field(tag, type);
    let label = typeof e.label === "string" ? e.label : undefined;
    // A submit/button/reset input shows its value as its caption, which is not user-entered content.
    if (kind === "field" && !label && tag === "input" && BUTTON_INPUT_TYPES.has(String(type ?? "").toLowerCase()) && typeof e.value === "string") label = e.value;
    out.push({
      selector: e.selector, kind, where,
      tag,
      role: typeof e.role === "string" ? e.role : undefined,
      type,
      text: !drop_text && typeof e.text === "string" ? e.text : undefined,
      label,
      placeholder: typeof e.placeholder === "string" ? e.placeholder : undefined,
      name: typeof e.name === "string" ? e.name : undefined,
      box: e.box,
    });
  }
}

/** Collect candidates from an extract_page result: main document, frames and open shadow roots. */
export function collect_candidates(data: Record<string, unknown>): FindCandidate[] {
  const out: FindCandidate[] = [];
  const add = (d: Record<string, unknown>, where: string) => {
    // Form fields first: one candidate per selector keeps the field's own label, never an interactive entry.
    candidates_from(d.formFields, "field", where, out);
    candidates_from(d.interactive, "interactive", where, out);
    if (where === "page") candidates_from(d.links, "link", where, out);
  };
  add(data, "page");
  for (const f of (Array.isArray(data.frames) ? data.frames : []) as Array<Record<string, unknown>>) add(f, String(f.ref ?? "frame"));
  for (const s of (Array.isArray(data.shadowHosts) ? data.shadowHosts : []) as Array<Record<string, unknown>>) add(s, String(s.ref ?? "shadow"));
  // The same element can appear as a link, an interactive element and a field: keep one per selector and place.
  const seen = new Set<string>();
  return out.filter((c) => { const k = c.where + " " + c.selector; if (seen.has(k)) return false; seen.add(k); return true; });
}

export function rank_candidates(description: string, cands: FindCandidate[], limit = 5): FindMatch[] {
  const q = norm(description);
  const qw = words(description);
  const content = qw.filter((w) => !STOP.has(w));
  const wanted_roles = Object.entries(ROLE_WORDS).filter(([, ws]) => ws.some((w) => qw.includes(w))).map(([r]) => r);
  const content_no_role = content.filter((w) => !Object.values(ROLE_WORDS).some((ws) => ws.includes(w)));
  const scored: FindMatch[] = [];
  for (const c of cands) {
    const label_text = [c.label, c.text, c.placeholder].filter(Boolean).join(" ");
    // The tag is safe metadata, so "textarea" finds a <textarea> by its tag rather than by a filled-in value.
    const hay = norm([c.label, c.text, c.placeholder, c.name, c.tag].filter(Boolean).join(" "));
    const hay_words = new Set(hay.split(" ").filter(Boolean));
    const role = role_of(c);
    let score = 0;
    const target = content_no_role.length ? content_no_role : content;
    if (target.length) {
      let hit = 0;
      for (const w of target) {
        if (hay_words.has(w)) hit += 1;
        else if (w.length >= 4 && hay.includes(w)) hit += 0.6;
      }
      score = hit / target.length;
      const phrase = target.join(" ");
      if (phrase && hay === phrase) score += 0.5;
      else if (phrase && hay.includes(phrase)) score += 0.25;
    } else if (wanted_roles.length) {
      score = 0.3; // description is only a role word, e.g. "the button"
    }
    if (wanted_roles.length) {
      const role_hit = wanted_roles.some((r) => r === role || (r === "field" && (role === "textbox" || role === "searchbox" || role === "combobox")));
      score += role_hit ? 0.3 : -0.2;
    }
    if (!q || score < 0.5) continue;
    scored.push({
      selector: c.selector, score: Math.round(Math.min(score, 1.5) * 100) / 100, kind: c.kind,
      ...(c.tag ? { tag: c.tag } : {}), ...(c.role ? { role: c.role } : {}), ...(c.type ? { type: c.type } : {}),
      label: label_text.replace(/\s+/g, " ").trim().slice(0, 160),
      ...(c.box !== undefined ? { box: c.box } : {}), where: c.where,
    });
  }
  scored.sort((a, b) => b.score - a.score);
  return scored.slice(0, Math.max(1, Math.min(limit, 20)));
}
