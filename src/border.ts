import { TabGroupColor } from "./config.js";

export interface BorderAccent {
  border: string;
  glow: string;
}

const ACCENTS: Record<TabGroupColor, BorderAccent> = {
  grey:   { border: "#94a3b8", glow: "rgba(148, 163, 184, 0.35)" },
  blue:   { border: "#3b82f6", glow: "rgba(59, 130, 246, 0.38)" },
  red:    { border: "#ef4444", glow: "rgba(239, 68, 68, 0.38)" },
  yellow: { border: "#eab308", glow: "rgba(234, 179, 8, 0.38)" },
  green:  { border: "#22c55e", glow: "rgba(34, 197, 94, 0.38)" },
  pink:   { border: "#ff2a85", glow: "rgba(255, 42, 133, 0.40)" },
  purple: { border: "#a855f7", glow: "rgba(168, 85, 247, 0.38)" },
  cyan:   { border: "#06b6d4", glow: "rgba(6, 182, 212, 0.40)" },
  orange: { border: "#f97316", glow: "rgba(249, 115, 22, 0.38)" },
};

export function borderAccentForGroupColor(color: TabGroupColor): BorderAccent {
  return ACCENTS[color] ?? ACCENTS.blue;
}

/**
 * Idempotent in-page script that ensures window.__bcmBorder exists for the given accent color.
 * Renders a non-blocking, pointer-events:none viewport border that fades in smoothly during
 * active bot actions and fades out cleanly when idle or when privacy stand-off engages.
 */
export function ensureActiveBorderScript(color: TabGroupColor): string {
  const accent = borderAccentForGroupColor(color);
  const borderCol = JSON.stringify(accent.border);
  const glowCol = JSON.stringify(accent.glow);
  return `(() => {
    const existing = document.getElementById('__bcm-active-border');
    if (window.__bcmBorder && existing && existing.isConnected) {
      existing.style.borderColor = ${borderCol};
      existing.style.boxShadow = 'inset 0 0 18px ' + ${glowCol} + ', inset 0 0 4px ' + ${borderCol};
      return true;
    }
    const host = document.documentElement || document.body;
    if (!host) return false;
    const el = document.createElement('div');
    el.id = '__bcm-active-border';
    el.setAttribute('aria-hidden', 'true');
    el.dataset.active = 'false';
    Object.assign(el.style, {
      display: 'block',
      position: 'fixed',
      inset: '0',
      zIndex: '2147483646',
      pointerEvents: 'none',
      userSelect: 'none',
      boxSizing: 'border-box',
      border: '3px solid ' + ${borderCol},
      boxShadow: 'inset 0 0 18px ' + ${glowCol} + ', inset 0 0 4px ' + ${borderCol},
      opacity: '0',
      transition: 'opacity 220ms ease',
      willChange: 'opacity',
    });
    host.appendChild(el);

    let fadeTimer = null;
    let held = false;
    const setVisible = (on) => {
      el.dataset.active = on ? 'true' : 'false';
      el.style.opacity = on ? '1' : '0';
    };
    window.__bcmBorder = {
      pulse(graceMs = 450) {
        if (fadeTimer) { clearTimeout(fadeTimer); fadeTimer = null; }
        setVisible(true);
        if (!held) {
          fadeTimer = setTimeout(() => {
            fadeTimer = null;
            if (!held) setVisible(false);
          }, Math.max(50, Number(graceMs) || 450));
        }
      },
      hold(active) {
        if (fadeTimer) { clearTimeout(fadeTimer); fadeTimer = null; }
        held = Boolean(active);
        setVisible(held);
      },
      hideNow() {
        if (fadeTimer) { clearTimeout(fadeTimer); fadeTimer = null; }
        held = false;
        setVisible(false);
      },
      isVisible() {
        return el.dataset.active === 'true' && el.style.opacity === '1';
      },
    };
    return true;
  })()`;
}
