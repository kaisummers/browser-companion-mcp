/** Build an idempotent in-page script that ensures window.__bcmCursor exists for the given label. */
export function ensureBotCursorScript(label: string = "Agent"): string {
  const lbl = JSON.stringify(label);
  return `(() => {
    const existing = document.getElementById('__bcm-bot-cursor');
    if (window.__bcmCursor && existing && existing.isConnected) {
      const b = document.getElementById('__bcm-bot-cursor-badge');
      if (b) b.textContent = ${lbl};
      return true;
    }
    const host = document.documentElement || document.body;
    if (!host) return false;
    const root = document.createElement('div');
    root.id = '__bcm-bot-cursor';
    root.setAttribute('aria-hidden', 'true');
    Object.assign(root.style, {
      display: 'block',
      position: 'fixed',
      left: '0px',
      top: '0px',
      zIndex: '2147483647',
      pointerEvents: 'none',
      userSelect: 'none',
      opacity: '0',
      visibility: 'hidden',
      transition: 'opacity 180ms ease',
      willChange: 'transform, opacity',
      transform: 'translate3d(-100px, -100px, 0)',
    });

    const ring = document.createElement('div');
    ring.id = '__bcm-bot-cursor-ring';
    Object.assign(ring.style, {
      position: 'absolute',
      left: '-14px',
      top: '-14px',
      width: '28px',
      height: '28px',
      borderRadius: '50%',
      border: '3px solid #00e5ff',
      boxShadow: '0 0 12px rgba(255,42,133,0.85)',
      opacity: '0',
      transform: 'scale(0.5)',
      transition: 'transform 140ms ease, opacity 140ms ease',
      pointerEvents: 'none',
    });
    root.appendChild(ring);

    const svgNS = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(svgNS, 'svg');
    svg.setAttribute('width', '28');
    svg.setAttribute('height', '28');
    svg.setAttribute('viewBox', '0 0 28 28');
    svg.style.display = 'block';
    svg.style.filter = 'drop-shadow(0 2px 6px rgba(255,42,133,0.65))';
    const path = document.createElementNS(svgNS, 'path');
    path.setAttribute('d', 'M3 2 L3 23 L9 17.5 L13.5 25.5 L17 23.8 L12.5 16 L21 16 Z');
    path.setAttribute('fill', '#ff2a85');
    path.setAttribute('stroke', '#ffffff');
    path.setAttribute('stroke-width', '2');
    path.setAttribute('stroke-linejoin', 'round');
    svg.appendChild(path);
    root.appendChild(svg);

    const badge = document.createElement('div');
    badge.id = '__bcm-bot-cursor-badge';
    badge.textContent = ${lbl};
    Object.assign(badge.style, {
      position: 'absolute',
      left: '20px',
      top: '18px',
      padding: '2px 7px',
      borderRadius: '999px',
      background: '#141422',
      color: '#ffffff',
      border: '1.5px solid #ff2a85',
      fontFamily: 'system-ui, -apple-system, sans-serif',
      fontSize: '11px',
      fontWeight: '700',
      letterSpacing: '0.02em',
      lineHeight: '1.2',
      whiteSpace: 'nowrap',
      boxShadow: '0 2px 8px rgba(0,0,0,0.35)',
      pointerEvents: 'none',
    });
    root.appendChild(badge);

    host.appendChild(root);

    let fadeTimer = null;
    let isVisible = false;
    const scheduleFade = () => {
      if (fadeTimer) clearTimeout(fadeTimer);
      fadeTimer = setTimeout(() => { api.hide(); }, 1500);
    };
    const api = {
      move(x, y, autoFade = true) {
        isVisible = true;
        root.style.visibility = 'visible';
        root.style.opacity = '1';
        root.style.transform = 'translate3d(' + Math.round(x) + 'px,' + Math.round(y) + 'px,0)';
        if (autoFade) scheduleFade(); else if (fadeTimer) { clearTimeout(fadeTimer); fadeTimer = null; }
      },
      press(x, y, down) {
        api.move(x, y, !down);
        ring.style.opacity = down ? '1' : '0';
        ring.style.transform = down ? 'scale(1.15)' : 'scale(1.6)';
        if (!down) setTimeout(() => { ring.style.transform = 'scale(0.5)'; }, 150);
      },
      hide() {
        if (fadeTimer) { clearTimeout(fadeTimer); fadeTimer = null; }
        isVisible = false;
        root.style.opacity = '0';
        root.style.visibility = 'hidden';
        ring.style.opacity = '0';
      },
      visible() { return isVisible; },
    };
    window.__bcmCursor = api;
    return true;
  })()`;
}
