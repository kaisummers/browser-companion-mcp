export interface TitleLabelOptions {
  label: string;
  tag?: string;
  working?: boolean;
  privacyLocked?: boolean;
  /** Other companion labels previously applied to this tab (e.g. an earlier agent brand); stripped too so prefixes never stack. */
  previousLabels?: readonly string[];
  /** In-page boolean expression; when true, the title is left unlabelled. */
  privacy_check?: string;
}

function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^$()|[\]\\{}]/g, '\\$&');
}

/** Regex source matching a leading companion prefix for any of the given labels. */
function prefixStripSource(labels: readonly string[]): string {
  const uniq = [...new Set(labels)];
  return '^\\[(?:' + uniq.map(escapeRegExp).join('|') + ')(?: \\u00b7 [^\\]\\r\\n]+)*\\] ?';
}

/** Format the bracketed prefix for an owned tab's document.title, e.g. "[Agent · demo]". */
export function formatTitlePrefix(opts: TitleLabelOptions): string {
  const parts = [opts.label];
  if (opts.tag) parts.push(opts.tag);
  if (opts.privacyLocked) parts.push('\u{1f512}');
  else if (opts.working) parts.push('working');
  return '[' + parts.join(' \u00b7 ') + ']';
}

/** Format the native Chromium Tab Group title, e.g. "Agent" or "Agent · demo". */
export function formatGroupTitle(label: string, tag?: string): string {
  return tag ? label + ' \u00b7 ' + tag : label;
}

/** Strip any leading companion prefix for label (repeatedly, so double-prefixing is impossible). */
export function stripCompanionPrefix(title: string, label: string | readonly string[]): string {
  if (!title) return '';
  const labels = typeof label === 'string' ? [label] : [...new Set(label)];
  const re = new RegExp('^\\[(?:' + labels.map(escapeRegExp).join('|') + ')(?: \\u00b7 [^\\]\\r\\n]+)*\\] ?');
  let cur = title;
  while (re.test(cur)) {
    cur = cur.replace(re, '');
  }
  return cur;
}

/** Apply the companion prefix cleanly to a page title without ever double-prefixing. */
export function applyCompanionPrefix(title: string, opts: TitleLabelOptions): string {
  const clean = stripCompanionPrefix(title, [opts.label, ...(opts.previousLabels ?? [])]);
  const prefix = formatTitlePrefix(opts);
  return clean ? prefix + ' ' + clean : prefix;
}

/** In-page expression: fully clean existing companion artefacts, leaving a never-labelled page untouched. */
function clean_existing_artefacts_js(label: string, previous_labels: readonly string[]): string {
  const strip = JSON.stringify(prefixStripSource([label, ...previous_labels]));
  const cleanup = privacy_cleanup_script(label, previous_labels);
  return `(() => {
      const w = window;
      const remaining = () => Boolean(
        w.__bcmTitleGuard || w.__bcmTitlePrefix !== undefined || w.__bcmTitleStrip !== undefined ||
        w.__bcmWorking || w.__bcmPrivacy ||
        document.getElementById('__bcm-working-icon') || document.getElementById('__bcm-privacy-icon')
      );
      try {
        const visible_border = Boolean(w.__bcmBorder && w.__bcmBorder.isVisible && w.__bcmBorder.isVisible());
        const prefixed = new RegExp(${strip}).test(document.title || '');
        if (remaining() || prefixed || visible_border || w.__bcmCursor) ${cleanup};
        return !remaining() && !new RegExp(${strip}).test(document.title || '');
      } catch { return false; }
    })()`;
}

/**
 * Idempotent in-page script that applies the companion title prefix and installs a lightweight
 * MutationObserver on <title> so animated-title / SPA pages (e.g. brand.js title tickers) keep
 * the companion prefix intact without ever double-prefixing or looping.
 */
export function titlePrefixGuardScript(opts: TitleLabelOptions): string {
  const prefix = JSON.stringify(formatTitlePrefix(opts));
  const stripReSrc = JSON.stringify(prefixStripSource([opts.label, ...(opts.previousLabels ?? [])]));
  return `(() => {
    const title_blocked = () => { try { return Boolean(${opts.privacy_check ?? 'false'}); } catch { return true; } };
    const full_clean = () => ${clean_existing_artefacts_js(opts.label, opts.previousLabels ?? [])};
    if (title_blocked()) {
      return { privacy_skipped: true, cleaned: full_clean() };
    }
    window.__bcmTitleStrip = ${stripReSrc};
    const strip = (t) => { const stripRe = new RegExp(window.__bcmTitleStrip || ${stripReSrc}); let s = t || ''; while (stripRe.test(s)) s = s.replace(stripRe, ''); return s; };
    const apply = () => {
      if (title_blocked()) {
        full_clean();
        return document.title;
      }
      const p = window.__bcmTitlePrefix;
      if (!p) return document.title;
      const clean = strip(document.title);
      const next = clean ? p + ' ' + clean : p;
      if (document.title !== next) document.title = next;
      return document.title;
    };
    window.__bcmTitlePrefix = ${prefix};
    apply();
    if (!window.__bcmTitleGuard && typeof MutationObserver === 'function') {
      const observeTitle = () => {
        const titleEl = document.querySelector('title');
        if (!titleEl) return false;
        const obs = new MutationObserver(() => { apply(); });
        obs.observe(titleEl, { childList: true, characterData: true, subtree: true });
        window.__bcmTitleGuard = obs;
        return true;
      };
      if (!observeTitle() && document.head) {
        const headObs = new MutationObserver(() => {
          if (observeTitle()) headObs.disconnect();
        });
        headObs.observe(document.head, { childList: true });
        window.__bcmTitleGuard = headObs;
      }
    }
    return document.title;
  })()`;
}

function svgDataUri(svg: string): string {
  return 'data:image/svg+xml,' + encodeURIComponent(svg);
}

/** Four crisp SVG frames for an animated flipping hourglass favicon. */
export const HOURGLASS_FAVICON_FRAMES: readonly string[] = [
  // 0: upright, top bulb full
  svgDataUri('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><rect width="32" height="32" rx="7" fill="#141422"/><path d="M8 5h16v3l-6 8 6 8v3H8v-3l6-8-6-8z" fill="none" stroke="#ffffff" stroke-width="2.2" stroke-linejoin="round"/><path d="M10.5 7.5h11L16 14.5z" fill="#ff2a85"/><path d="M14 24.5h4L16 22.5z" fill="#00e5ff"/></svg>'),
  // 1: draining mid-stream
  svgDataUri('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><rect width="32" height="32" rx="7" fill="#141422"/><path d="M8 5h16v3l-6 8 6 8v3H8v-3l6-8-6-8z" fill="none" stroke="#ffffff" stroke-width="2.2" stroke-linejoin="round"/><path d="M12.5 10h7L16 14.5z" fill="#ff2a85"/><line x1="16" y1="14.5" x2="16" y2="21" stroke="#00e5ff" stroke-width="2"/><path d="M11 24.5h10L16 20z" fill="#00e5ff"/></svg>'),
  // 2: mid-flip (rotated 90deg)
  svgDataUri('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><rect width="32" height="32" rx="7" fill="#141422"/><g transform="rotate(90 16 16)"><path d="M8 5h16v3l-6 8 6 8v3H8v-3l6-8-6-8z" fill="none" stroke="#ffffff" stroke-width="2.2" stroke-linejoin="round"/><path d="M10.5 24.5h11L16 18z" fill="#00e5ff"/></g></svg>'),
  // 3: flipped 180deg (bottom full, ready to restart)
  svgDataUri('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><rect width="32" height="32" rx="7" fill="#141422"/><path d="M8 5h16v3l-6 8 6 8v3H8v-3l6-8-6-8z" fill="none" stroke="#ffffff" stroke-width="2.2" stroke-linejoin="round"/><path d="M10.5 24.5h11L16 18z" fill="#ff2a85"/></svg>'),
];

/** Crisp SVG padlock favicon shown when privacy stand-off locks the bot out of a sensitive tab. */
export const PADLOCK_FAVICON_URI: string = svgDataUri(
  '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><rect width="32" height="32" rx="7" fill="#0b2418"/><path d="M11 14v-3.5a5 5 0 0 1 10 0V14" fill="none" stroke="#22c55e" stroke-width="2.6" stroke-linecap="round"/><rect x="8" y="14" width="16" height="12" rx="3" fill="#22c55e"/><circle cx="16" cy="19.5" r="1.8" fill="#0b2418"/><rect x="15.1" y="20.5" width="1.8" height="3" rx="0.8" fill="#0b2418"/></svg>'
);

/** In-page script to start the animated flipping hourglass favicon + title indicator on an owned tab. */
export function workingIndicatorStartScript(label: string, tag?: string, previousLabels: readonly string[] = [], privacy_check?: string): string {
  const frames = JSON.stringify(HOURGLASS_FAVICON_FRAMES);
  const lbl = JSON.stringify(label);
  const tg = JSON.stringify(tag ?? '');
  const stripReSrc = JSON.stringify(prefixStripSource([label, ...previousLabels]));
  return `(() => {
    const frames = ${frames};
    const label = ${lbl};
    const tag = ${tg};
    const privacy_blocked = () => { try { return Boolean(${privacy_check ?? 'false'} ); } catch { return true; } };
    if (privacy_blocked()) {
      return { privacy_skipped: true, cleaned: ${clean_existing_artefacts_js(label, previousLabels)} };
    }
    window.__bcmTitleStrip = ${stripReSrc};
    const strip = (t) => { const stripRe = new RegExp(window.__bcmTitleStrip || ${stripReSrc}); let s = t || ''; while (stripRe.test(s)) s = s.replace(stripRe, ''); return s; };
    const symbols = ['\u23f3', '\u231b'];
    const head = document.head || document.documentElement;
    const oldLock = document.getElementById('__bcm-privacy-icon');
    if (oldLock && oldLock.parentNode) oldLock.parentNode.removeChild(oldLock);
    if (!window.__bcmWorking) {
      const existing = Array.from(document.querySelectorAll('link[rel~="icon"]'));
      window.__bcmWorking = {
        savedIcons: existing.map((el) => ({ el, href: el.getAttribute('href'), rel: el.getAttribute('rel') })),
        timer: null,
        frame: 0,
        active: false,
      };
    }
    const st = window.__bcmWorking;
    st.active = true;
    let link = document.getElementById('__bcm-working-icon');
    if (!link && head) {
      for (const item of st.savedIcons) { if (item.el && item.el.parentNode) item.el.setAttribute('rel', 'bcm-saved-icon'); }
      link = document.createElement('link');
      link.id = '__bcm-working-icon';
      link.rel = 'icon';
      link.type = 'image/svg+xml';
      head.appendChild(link);
    }
    const tick = () => {
      if (!st.active) return;
      if (privacy_blocked()) {
        ${clean_existing_artefacts_js(label, previousLabels)};
        st.active = false;
        if (st.timer) { clearInterval(st.timer); st.timer = null; }
        return;
      }
      const idx = st.frame % frames.length;
      st.frame++;
      if (link) link.href = frames[idx];
      const sym = symbols[Math.floor(idx / 2) % symbols.length];
      const clean = strip(document.title);
      const prefix = '[' + (tag ? label + ' \u00b7 ' + tag : label) + ' \u00b7 ' + sym + ']';
      window.__bcmTitlePrefix = prefix;
      document.title = clean ? prefix + ' ' + clean : prefix;
    };
    tick();
    if (!st.timer) st.timer = setInterval(tick, 320);
    return true;
  })()`;
}

/** In-page script to stop the animated hourglass, restore original favicon(s), and restore idle title prefix. */
export function workingIndicatorStopScript(label: string, tag?: string, previousLabels: readonly string[] = [], privacy_check?: string): string {
  const lbl = JSON.stringify(label);
  const tg = JSON.stringify(tag ?? '');
  const stripReSrc = JSON.stringify(prefixStripSource([label, ...previousLabels]));
  return `(() => {
    const label = ${lbl};
    const tag = ${tg};
    const strip = (t) => { const stripRe = new RegExp(${stripReSrc}); let s = t || ''; while (stripRe.test(s)) s = s.replace(stripRe, ''); return s; };
    const st = window.__bcmWorking;
    const had_bcm = Boolean(st) || window.__bcmTitlePrefix !== undefined || Boolean(window.__bcmTitleGuard) || Boolean(document.getElementById('__bcm-working-icon'));
    const had_prefix = strip(document.title) !== (document.title || '');
    // Leave a document BCM never labelled completely untouched, including window properties.
    if (!had_bcm && !had_prefix) return document.title;
    if (${privacy_check ?? 'false'}) {
      return { privacy_skipped: true, cleaned: ${clean_existing_artefacts_js(label, previousLabels)} };
    }
    window.__bcmTitleStrip = ${stripReSrc};
    if (st) {
      st.active = false;
      if (st.timer) { clearInterval(st.timer); st.timer = null; }
      const link = document.getElementById('__bcm-working-icon');
      if (link && link.parentNode) link.parentNode.removeChild(link);
      for (const item of st.savedIcons || []) {
        if (item.el && item.rel) item.el.setAttribute('rel', item.rel);
        if (item.el && item.href !== null) item.el.setAttribute('href', item.href);
      }
      delete window.__bcmWorking;
    }
    const clean = strip(document.title);
    // AG-INC-046: only restore the idle prefix on a document that already carried BCM state.
    const prefix = '[' + (tag ? label + ' \u00b7 ' + tag : label) + ']';
    window.__bcmTitlePrefix = prefix;
    document.title = clean ? prefix + ' ' + clean : prefix;
    return document.title;
  })()`;
}

/**
 * In-page script to engage visual privacy stand-off cues on an owned tab:
 * immediately fades out active border and bot cursor, stops the hourglass,
 * installs the SVG padlock favicon, and prefixes document.title with 🔒.
 */
export function privacyPadlockStartScript(label: string, tag?: string, previousLabels: readonly string[] = []): string {
  const padlockUri = JSON.stringify(PADLOCK_FAVICON_URI);
  const lbl = JSON.stringify(label);
  const tg = JSON.stringify(tag ?? '');
  const stripReSrc = JSON.stringify(prefixStripSource([label, ...previousLabels]));
  return `(() => {
    if (window.__bcmBorder) window.__bcmBorder.hideNow();
    if (window.__bcmCursor) window.__bcmCursor.hide();
    const label = ${lbl};
    const tag = ${tg};
    window.__bcmTitleStrip = ${stripReSrc};
    const strip = (t) => { const stripRe = new RegExp(window.__bcmTitleStrip || ${stripReSrc}); let s = t || ''; while (stripRe.test(s)) s = s.replace(stripRe, ''); return s; };
    const head = document.head || document.documentElement;
    let savedIcons = [];
    if (window.__bcmWorking) {
      window.__bcmWorking.active = false;
      if (window.__bcmWorking.timer) { clearInterval(window.__bcmWorking.timer); window.__bcmWorking.timer = null; }
      savedIcons = window.__bcmWorking.savedIcons || [];
      const wLink = document.getElementById('__bcm-working-icon');
      if (wLink && wLink.parentNode) wLink.parentNode.removeChild(wLink);
      delete window.__bcmWorking;
    } else if (window.__bcmPrivacy) {
      savedIcons = window.__bcmPrivacy.savedIcons || [];
    } else {
      const existing = Array.from(document.querySelectorAll('link[rel~="icon"]'));
      savedIcons = existing.map((el) => ({ el, href: el.getAttribute('href'), rel: el.getAttribute('rel') }));
    }
    window.__bcmPrivacy = { savedIcons, locked: true };
    let link = document.getElementById('__bcm-privacy-icon');
    if (!link && head) {
      for (const item of savedIcons) { if (item.el && item.el.parentNode) item.el.setAttribute('rel', 'bcm-saved-icon'); }
      link = document.createElement('link');
      link.id = '__bcm-privacy-icon';
      link.rel = 'icon';
      link.type = 'image/svg+xml';
      link.href = ${padlockUri};
      head.appendChild(link);
    } else if (link) {
      link.href = ${padlockUri};
    }
    const clean = strip(document.title);
    const prefix = '[' + (tag ? label + ' \u00b7 ' + tag : label) + ' \u00b7 \u{1f512}]';
    window.__bcmTitlePrefix = prefix;
    document.title = clean ? prefix + ' ' + clean : prefix;
    return true;
  })()`;
}

/**
 * In-page script to clear the privacy padlock favicon/title when privacy stand-off releases.
 */
export function privacyPadlockStopScript(label: string, tag?: string, previousLabels: readonly string[] = []): string {
  const lbl = JSON.stringify(label);
  const tg = JSON.stringify(tag ?? '');
  const stripReSrc = JSON.stringify(prefixStripSource([label, ...previousLabels]));
  return `(() => {
    const label = ${lbl};
    const tag = ${tg};
    window.__bcmTitleStrip = ${stripReSrc};
    const strip = (t) => { const stripRe = new RegExp(window.__bcmTitleStrip || ${stripReSrc}); let s = t || ''; while (stripRe.test(s)) s = s.replace(stripRe, ''); return s; };
    const link = document.getElementById('__bcm-privacy-icon');
    if (link && link.parentNode) link.parentNode.removeChild(link);
    const st = window.__bcmPrivacy;
    if (st) {
      for (const item of st.savedIcons || []) {
        if (item.el && item.rel) item.el.setAttribute('rel', item.rel);
        if (item.el && item.href !== null) item.el.setAttribute('href', item.href);
      }
      delete window.__bcmPrivacy;
    }
    const clean = strip(document.title);
    const prefix = '[' + (tag ? label + ' \u00b7 ' + tag : label) + ']';
    window.__bcmTitlePrefix = prefix;
    document.title = clean ? prefix + ' ' + clean : prefix;
    return document.title;
  })()`;
}

/**
 * AG-INC-046: in-page script run once when privacy stand-off engages on a tab that BCM previously
 * labelled. It removes every BCM main-world artefact (title prefix + title MutationObserver,
 * hourglass / padlock favicons and their timers, active border, bot cursor) and restores the
 * page's own title and favicons, so a human-verification page is left exactly as the site rendered
 * it. It adds nothing: no badge, no prefix, no observer.
 */
export function privacy_cleanup_script(label: string, previous_labels: readonly string[] = []): string {
  const strip_re_src = JSON.stringify(prefixStripSource([label, ...previous_labels]));
  return `(() => {
    const w = window;
    if (w.__bcmBorder && w.__bcmBorder.hideNow) w.__bcmBorder.hideNow();
    if (w.__bcmCursor && w.__bcmCursor.hide) w.__bcmCursor.hide();
    const guard = w.__bcmTitleGuard;
    if (guard && guard.disconnect) guard.disconnect();
    delete w.__bcmTitleGuard;
    const saved = [];
    for (const st of [w.__bcmWorking, w.__bcmPrivacy]) {
      if (!st) continue;
      if (st.timer) { clearInterval(st.timer); st.timer = null; }
      st.active = false;
      for (const item of st.savedIcons || []) saved.push(item);
    }
    delete w.__bcmWorking;
    delete w.__bcmPrivacy;
    for (const id of ['__bcm-working-icon', '__bcm-privacy-icon']) {
      const link = document.getElementById(id);
      if (link && link.parentNode) link.parentNode.removeChild(link);
    }
    for (const item of saved) {
      if (item.el && item.rel) item.el.setAttribute('rel', item.rel);
      if (item.el && item.href !== null) item.el.setAttribute('href', item.href);
    }
    const stripRe = new RegExp(${strip_re_src});
    let clean = document.title || '';
    while (stripRe.test(clean)) clean = clean.replace(stripRe, '');
    if (document.title !== clean) document.title = clean;
    delete w.__bcmTitlePrefix;
    delete w.__bcmTitleStrip;
    return document.title;
  })()`;
}

export type PageLabelResult = string | boolean | { privacy_skipped: true; cleaned: boolean } | null | undefined;
export interface DocumentBoundResult {
  value: PageLabelResult;
  document_id: number | null;
}

/** Run a label script and report which document executed it, without storing anything in the page. */
export function document_bound_script(script: string): string {
  return `(() => {
    const value = ${script};
    return {
      value: value === undefined ? null : value,
      document_id: typeof performance !== 'undefined' && typeof performance.timeOrigin === 'number' ? performance.timeOrigin : null
    };
  })()`;
}

/** Clean up only the document that received the label. */
export function document_bound_cleanup_script(label: string, previous_labels: readonly string[], document_id: number): string {
  return `(() => {
    if (typeof performance === 'undefined' || performance.timeOrigin !== ${JSON.stringify(document_id)}) return false;
    ${privacy_cleanup_script(label, previous_labels)};
    return true;
  })()`;
}

export function privacy_skip_result(value: unknown): value is { privacy_skipped: true; cleaned: boolean } {
  return Boolean(value && typeof value === "object" && (value as { privacy_skipped?: unknown }).privacy_skipped === true);
}
