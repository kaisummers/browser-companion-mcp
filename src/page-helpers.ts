/**
 * Shared in-page helpers (AG-CR-020..027).
 *
 * Element references ("bcm refs") let extract_page point at controls inside open shadow roots and
 * same-origin frames, and let click / type_text / wait_for / fill_form use them again:
 *   - plain CSS selector (top document; falls back to a deep search through open shadow roots)
 *   - "shadow=<host> >> <inner>"   (inner is inside the host's open shadow root)
 *   - "frame=<iframe> >> <inner>"  (inner is inside a same-origin iframe)
 * Chains may nest. Cross-origin frames are addressed as "xframe=<frameId> >> <inner>" and are
 * resolved by the companion through the browser protocol (see Companion.resolveRef).
 */

/** JS source defining: bcmFind, bcmVisible, bcmPoint, bcmSelectorFor, bcmLabelText, bcmShadowDeep. */
export const PAGE_HELPERS_JS = String.raw`
  const bcmShadowDeep = (root, sel, out) => {
    try { for (const el of root.querySelectorAll(sel)) out.push(el); } catch { throw new Error("Invalid selector: " + sel); }
    for (const el of root.querySelectorAll("*")) if (el.shadowRoot) bcmShadowDeep(el.shadowRoot, sel, out);
    return out;
  };
  const bcmSplit = (ref) => {
    const segs = [];
    let rest = String(ref);
    for (;;) {
      const m = /^(shadow|frame)=/.exec(rest);
      if (!m) { segs.push({ kind: "css", sel: rest.trim() }); return segs; }
      const idx = rest.indexOf(" >> ");
      if (idx < 0) throw new Error("Bad element ref (missing ' >> '): " + ref);
      segs.push({ kind: m[1], sel: rest.slice(m[1].length + 1, idx).trim() });
      rest = rest.slice(idx + 4);
    }
  };
  /** Returns { el, win, doc, offsetX, offsetY } or null. Throws "cross-origin-frame" for cross-origin iframes. */
  const bcmFind = (ref, doc, win, ox, oy) => {
    doc = doc || document; win = win || window; ox = ox || 0; oy = oy || 0;
    const segs = bcmSplit(ref);
    let root = doc, curWin = win, curDoc = doc;
    for (let i = 0; i < segs.length; i++) {
      const s = segs[i];
      if (s.kind === "css") {
        let el = null;
        try { el = root.querySelector(s.sel); } catch { throw new Error("Invalid selector: " + s.sel); }
        if (!el && segs.length === 1 && root === doc) el = bcmShadowDeep(doc, s.sel, [])[0] || null;
        return el ? { el, win: curWin, doc: curDoc, offsetX: ox, offsetY: oy } : null;
      }
      let host = null;
      try { host = root.querySelector(s.sel); } catch { throw new Error("Invalid selector: " + s.sel); }
      if (!host && root === doc) host = bcmShadowDeep(doc, s.sel, [])[0] || null;
      if (!host) return null;
      if (s.kind === "shadow") {
        if (!host.shadowRoot) return null;
        root = host.shadowRoot;
      } else {
        let cd = null;
        try { cd = host.contentDocument; } catch { cd = null; }
        if (!cd) { const err = new Error("cross-origin-frame"); err.frameEl = host; err.rest = segs.slice(i + 1); throw err; }
        const r = host.getBoundingClientRect();
        ox += r.left + (host.clientLeft || 0); oy += r.top + (host.clientTop || 0);
        curDoc = cd; curWin = host.contentWindow || curWin; root = cd;
      }
    }
    return null;
  };
  const bcmVisible = (el, win) => {
    win = win || (el.ownerDocument && el.ownerDocument.defaultView) || window;
    const s = win.getComputedStyle(el);
    if (s.display === "none" || s.visibility === "hidden" || s.opacity === "0") return false;
    const r = el.getBoundingClientRect();
    return r.width > 0 && r.height > 0;
  };
  const bcmPoint = (found, scroll) => {
    const el = found.el;
    if (scroll !== false) { try { el.scrollIntoView({ block: "center", inline: "center", behavior: "instant" }); } catch {} }
    const r = el.getBoundingClientRect();
    if (r.width === 0 && r.height === 0) return null;
    return { x: found.offsetX + r.left + r.width / 2, y: found.offsetY + r.top + r.height / 2 };
  };
  const bcmCssEsc = (s) => (window.CSS && CSS.escape) ? CSS.escape(s) : String(s).replace(/[^a-zA-Z0-9_-]/g, (c) => "\\" + c);
  const bcmSelectorFor = (el) => {
    const root = el.getRootNode();
    const scope = root.querySelectorAll ? root : document;
    if (el.id && scope.querySelectorAll("#" + bcmCssEsc(el.id)).length === 1) return "#" + bcmCssEsc(el.id);
    const parts = [];
    let node = el;
    while (node && node.nodeType === 1) {
      let part = node.tagName.toLowerCase();
      if (node.id && scope.querySelectorAll("#" + bcmCssEsc(node.id)).length === 1) { parts.unshift("#" + bcmCssEsc(node.id)); break; }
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
  // AG-CR-075 HOLD-2: Chromium's label.innerText includes a wrapped <select>'s selected option text.
  // Collect only non-control descendant text so a field's label never carries a control's value or choice.
  const bcm_safe_label_text = (el) => {
    if (!el) return "";
    const skip = { INPUT: 1, TEXTAREA: 1, SELECT: 1, BUTTON: 1, OPTION: 1, OPTGROUP: 1, SCRIPT: 1, STYLE: 1, NOSCRIPT: 1 };
    const parts = [];
    const skip_node = (node, is_root) => {
      if (node.nodeType !== 1) return false;
      if (skip[node.tagName] && (!is_root || node.tagName === "SELECT" || node.tagName === "TEXTAREA" || node.tagName === "OPTION" || node.tagName === "OPTGROUP")) return true;
      const ce = node.getAttribute ? node.getAttribute("contenteditable") : null;
      if (!is_root && (node.isContentEditable || (ce != null && ce !== "false"))) return true;
      if (!is_root && node.hidden) return true;
      if (!is_root) {
        try {
          const view = node.ownerDocument && node.ownerDocument.defaultView;
          if (view) {
            const s = view.getComputedStyle(node);
            if (s && (s.display === "none" || s.visibility === "hidden")) return true;
          }
        } catch {}
      }
      return false;
    };
    // AG-CR-075 HOLD-2: when aria-labelledby points straight at a control, a contenteditable, or a hidden element,
    // the root itself holds the field's typed text, so it contributes nothing (a plain <label> root is unaffected).
    if (el.nodeType === 1 && skip_node(el, false)) return "";
    const walk = (node, is_root) => {
      if (!node) return;
      if (node.nodeType === 3) { parts.push(node.nodeValue || ""); return; }
      if (node.nodeType !== 1 && node.nodeType !== 11) return;
      if (skip_node(node, is_root)) return;
      const kids = node.childNodes;
      for (let i = 0; i < kids.length; i++) walk(kids[i], false);
    };
    walk(el, true);
    return parts.join(" ").replace(/\s+/g, " ").trim();
  };
  const bcmLabelText = (el) => {
    if (el.labels && el.labels[0]) return bcm_safe_label_text(el.labels[0]);
    const lb = el.getAttribute("aria-labelledby");
    const root = el.getRootNode();
    if (lb && root.getElementById) { const t = lb.split(/\s+/).map((i) => root.getElementById(i)).filter(Boolean).map((n) => bcm_safe_label_text(n)).join(" "); if (t) return t; }
    if (el.id && root.querySelector) { try { const l = root.querySelector('label[for="' + bcmCssEsc(el.id) + '"]'); if (l) return bcm_safe_label_text(l); } catch {} }
    return (el.getAttribute("aria-label") || "").trim();
  };
`;

export function jsString(s: string): string {
  return JSON.stringify(s);
}

/** Wrap helper definitions plus a body into an evaluated IIFE. */
export function withHelpers(body: string): string {
  return "(() => {" + PAGE_HELPERS_JS + body + "\n})()";
}
