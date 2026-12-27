# Brand & Logo — Browser Companion MCP

Locked logo: **Variant 2 · Guided Cursor**, locked by Kai Summers on 27 Dec 2026 (AG-CR-151). Synced to RippleWeave family logos **Final v20** (Card 4 — Browser Companion MCP, locked 27 Dec 2026 13:07 UTC).

Human-readable guide: [brand.html](brand.html). Canonical assets: [brand/browser-companion-mcp-mark.svg](brand/browser-companion-mcp-mark.svg) (animated) and [brand/browser-companion-mcp-favicon.svg](brand/browser-companion-mcp-favicon.svg) (resting pose for 16/24/32px).

## Mark

- Companion browser window (rounded outline, chrome line, two chrome dots) with a guided cursor that glides in, clicks, and sends two ripples.
- Pure inline SVG + CSS. No GIFs, no external URLs, no scripts.
- `viewBox="0 0 64 64"`. Hero size 64px; favicon/badge sizes 32, 24 and 16px.

## Palette

| Token | Light | Dark | Used for |
| --- | --- | --- | --- |
| `--svg-c1` | `#0284c7` | `#38bdf8` | Window outline, chrome line, chrome dots, ripple A, `MCP` accent |
| `--svg-c2` | `#4f46e5` | `#a5b4fc` | Cursor fill, ripple B |
| `--svg-surf` | `#f8fafc` | `#0f172a` | Cursor outline |
| `--svg-ink` | `#0f172a` | `#f8fafc` | Wordmark lettering |
| Surface | `#f8fafc` | `#0f172a` | Preview background |

Standalone SVG files pick the palette with `prefers-color-scheme`. HTML docs pick it with the page theme toggle (`html[data-theme="dark"]`).

## Wordmark and `by rippleweave.com` badge

- Wordmark: `Browser Companion` in ink, `MCP` in `--svg-c1`. Weight 700, letter-spacing `-0.025em`, `white-space: nowrap`.
- Badge text is lowercase `by rippleweave.com`.
- Canonical Protrusion B badge (Final v20): anchored to the wordmark box (`.rw-bcm-badge-anchor`), not the icon + text row: `right: -16px; top: calc(100% - 3px)`.
- Anchor: `position: relative; isolation: isolate; display: inline-block; line-height: 1; min-width: 86px; text-align: left`. The anchor uses the Inter font stack so its line-box metrics match v20.
- Baseline gap: the visible typographic text baseline (non-descender letters) to the top border of the badge is **1px**. The badge stays `top: calc(100% - 3px)`; only the anchor bottom is tuned: `padding-bottom: 0.31px` on desktop and `1.69px` at `<=430px`. The compact docs header lockup uses `2.01px` desktop and `0.8px` at `<=768px` (`docs/brand.html` header: `1.09px` desktop, `1.08px` at `<=430px`).
- Optical `[icon] <app_name>` gap (rightmost visible icon ink to leftmost ink of the `B`): matches Card 4, 19.75px desktop and 14.50px at `<=430px` as specified by v20. Lockup `gap: 14px` desktop, `10px` at `<=430px`; mark 64px desktop, 52px at `<=430px`; wordmark `1.48rem` desktop, `1.02rem` at `<=430px`.
- Breathing room: the lockup reserves `padding-right: 20px` (header `18px`) so the 16px protrusion never clips.
- Badge style: pill (`border-radius: 999px`), `font-size: 9.5px`, `font-weight: 450`, `padding: 1.5px 6px`. Light: text `#5b6b82`, background `rgba(255, 255, 255, 0.84)`, border `rgba(100, 116, 139, 0.24)`. Dark: text `#a8b6ca`, background `rgba(30, 41, 59, 0.82)`, border `rgba(148, 163, 184, 0.24)`.
- Layering: primary logo lettering always sits in front of the badge. Wordmark `z-index: 2`, badge `z-index: 1`, mark `z-index: 3`. Descenders such as the `p` in `Companion` float in front of the pill.

## Motion

- Cursor: `rw_bcm_cursor 3.6s ease-in-out infinite`, from `translate(7px, 5px)` to rest at 26%, click squash at 32%.
- Ripple A: `rw_bcm_rip_a 3.6s ease-out infinite`, visible from 30%, fades by 70%.
- Ripple B: `rw_bcm_rip_b 3.6s ease-out infinite`, visible from 40%, fades by 84%.
- `prefers-reduced-motion: reduce`: animations off; cursor at rest (`translate(0, 0)`); both ripples `opacity: 0`.

## Brand guard

rippleweave.com is the umbrella brand for the AI suite. a.genticly.com is the technical relay endpoint and secondary OS apps hub, badged by rippleweave.com; never present it as a standalone brand. Functional URLs, API paths, the npm package name, CLI commands and code snippets stay unchanged.

## UI surfaces

- Docs header and hero lockup, docs favicon: `docs/index.html`, `docs/brand.html`.
- No product logo in runtime UI. The in-page bot cursor (`src/cursor.ts`) and its agent label badge, the animated hourglass and privacy padlock tab favicons (`src/labels.ts`) are functional status indicators, not the product logo, and are unchanged. The tab-group helper extension and the GNOME Shell focus helper have no icon asset.

## Verbatim mark (standalone, animated)

```svg
<!-- Browser Companion MCP — locked logo, Variant 2 · Guided Cursor (AG-CR-151). Pure SVG + CSS, no external URLs. -->
<svg xmlns="http://www.w3.org/2000/svg" class="rw-bcm-v2" viewBox="0 0 64 64" width="64" height="64" role="img" aria-label="Browser Companion MCP — Guided Cursor logo">
  <style>
    /* Palette: light by default, dark when the viewer prefers a dark colour scheme. */
    svg { --svg-surf: #f8fafc; --svg-c1: #0284c7; --svg-c2: #4f46e5; }
    @media (prefers-color-scheme: dark) {
      svg { --svg-surf: #0f172a; --svg-c1: #38bdf8; --svg-c2: #a5b4fc; }
    }
    .rw-c1-stroke { stroke: var(--svg-c1); }
    .rw-c2-stroke { stroke: var(--svg-c2); }
    .rw-surf-stroke { stroke: var(--svg-surf); }
    .rw-c1-fill { fill: var(--svg-c1); }
    .rw-c2-fill { fill: var(--svg-c2); }

    /* Motion: verbatim from the locked Variant 2 · Guided Cursor mark. */
    .rw-bcm-cursor { transform-box: fill-box; transform-origin: 0 0; animation: rw_bcm_cursor 3.6s ease-in-out infinite; }
    .rw-bcm-ripple-a { transform-box: fill-box; transform-origin: center; animation: rw_bcm_rip_a 3.6s ease-out infinite; }
    .rw-bcm-ripple-b { transform-box: fill-box; transform-origin: center; animation: rw_bcm_rip_b 3.6s ease-out infinite; }
    @keyframes rw_bcm_cursor {
      0% { transform: translate(7px, 5px); }
      26%, 100% { transform: translate(0, 0); }
      32% { transform: translate(0.8px, 0.8px) scale(0.94); }
      40% { transform: translate(0, 0) scale(1); }
    }
    @keyframes rw_bcm_rip_a {
      0%, 30% { transform: scale(0.3); opacity: 0; }
      36% { opacity: 0.8; }
      70%, 100% { transform: scale(1.35); opacity: 0; }
    }
    @keyframes rw_bcm_rip_b {
      0%, 40% { transform: scale(0.3); opacity: 0; }
      46% { opacity: 0.6; }
      84%, 100% { transform: scale(1.6); opacity: 0; }
    }
    @media (prefers-reduced-motion: reduce) {
      .rw-bcm-cursor, .rw-bcm-ripple-a, .rw-bcm-ripple-b { animation: none; }
      .rw-bcm-ripple-a, .rw-bcm-ripple-b { opacity: 0; }
    }
  </style>
  <title>Browser Companion MCP — Guided Cursor</title>
  <rect class="rw-c1-stroke" x="6" y="8" width="52" height="48" rx="7" fill="none" stroke-width="3.4"/>
  <line class="rw-c1-stroke" x1="7.5" y1="19" x2="56.5" y2="19" stroke-width="2.4"/>
  <circle class="rw-c1-fill" cx="13" cy="13.6" r="2"/>
  <circle class="rw-c1-fill" cx="19.5" cy="13.6" r="2"/>
  <circle class="rw-bcm-ripple-a rw-c1-stroke" cx="27" cy="31" r="9" fill="none" stroke-width="2.2"/>
  <circle class="rw-bcm-ripple-b rw-c2-stroke" cx="27" cy="31" r="9" fill="none" stroke-width="2.2"/>
  <g class="rw-bcm-cursor">
    <path class="rw-c2-fill rw-surf-stroke" d="M27 31 27 48.5 31.4 44.3 34.6 51.2 38.2 49.5 35 42.8 41 42.2Z" stroke-width="2" stroke-linejoin="round"/>
  </g>
</svg>
```
