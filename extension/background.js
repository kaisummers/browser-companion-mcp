// Minimal MV3 service worker for Browser Companion native Chromium Tab Groups and multi-window focus control.
// Permissions: tabs, tabGroups ONLY. Zero host_permissions, zero content scripts, zero network access.

function normalizeUrl(u) {
  if (!u || typeof u !== 'string') return '';
  return u.replace(/\/+$/, '');
}

globalThis.__browserCompanion = {
  marker: 'browser-companion-tab-groups',
  version: (typeof chrome !== 'undefined' && chrome.runtime && typeof chrome.runtime.getManifest === 'function' ? chrome.runtime.getManifest().version : '0.5.0'),

  async listGroups() {
    return chrome.tabGroups.query({});
  },

  async createWindow({ url, focused }) {
    const wantFocus = Boolean(focused);
    const win = await chrome.windows.create({ url: url || 'about:blank', focused: wantFocus });
    if (wantFocus && win && typeof win.id === 'number') {
      await chrome.windows.update(win.id, { focused: true, drawAttention: true }).catch(() => undefined);
    }
    const tab = win && Array.isArray(win.tabs) ? win.tabs[0] : undefined;
    return { windowId: win?.id, tabId: tab?.id, focused: wantFocus };
  },

  // Add a tab to an existing window without focusing that window (used to put extra tabs in a bot-owned window).
  async createTabInWindow({ windowId, url, active }) {
    const tab = await chrome.tabs.create({ windowId, url: url || 'about:blank', active: Boolean(active) });
    return { tabId: tab?.id, windowId: tab?.windowId };
  },

  async focusTab({ url, title, reparentWindow }) {
    const tabs = await chrome.tabs.query({});
    const normUrl = normalizeUrl(url);
    const byIdDesc = (a, b) => (b.id ?? 0) - (a.id ?? 0);
    const match =
      (title && normUrl
        ? tabs.filter((t) => t.title === title && normalizeUrl(t.url || t.pendingUrl) === normUrl).sort(byIdDesc)[0]
        : undefined) ||
      (title ? tabs.filter((t) => t.title === title).sort(byIdDesc)[0] : undefined) ||
      (normUrl ? tabs.filter((t) => normalizeUrl(t.url || t.pendingUrl) === normUrl).sort(byIdDesc)[0] : undefined);
    if (!match || typeof match.id !== 'number') {
      return { focused: false, reason: 'tab-not-found' };
    }
    if (reparentWindow) {
      try {
        const win = await chrome.windows.create({ tabId: match.id, focused: true });
        if (win && typeof win.id === 'number') {
          await chrome.windows.update(win.id, { focused: true, drawAttention: true }).catch(() => undefined);
          return { focused: true, reparented: true, tabId: match.id, windowId: win.id };
        }
      } catch {
        // fall through to standard tabs.update + windows.update
      }
    }
    await chrome.tabs.update(match.id, { active: true }).catch(() => undefined);
    if (typeof match.windowId === 'number') {
      await chrome.windows.update(match.windowId, { focused: true, drawAttention: true }).catch(() => undefined);
    }
    return { focused: true, reparented: false, tabId: match.id, windowId: match.windowId };
  },

  async assignTabToGroup({ tabId, url, title, groupTitle, color }) {
    let match;
    if (typeof tabId === 'number') {
      try { match = await chrome.tabs.get(tabId); } catch { match = undefined; }
    }
    if (!match) {
      const tabs = await chrome.tabs.query({});
      const normUrl = normalizeUrl(url);
      const byIdDesc = (a, b) => (b.id ?? 0) - (a.id ?? 0);
      match =
        (title && normUrl
          ? tabs.filter((t) => t.title === title && normalizeUrl(t.url || t.pendingUrl) === normUrl).sort(byIdDesc)[0]
          : undefined) ||
        (title ? tabs.filter((t) => t.title === title).sort(byIdDesc)[0] : undefined) ||
        (normUrl ? tabs.filter((t) => normalizeUrl(t.url || t.pendingUrl) === normUrl).sort(byIdDesc)[0] : undefined);
    }

    if (!match || typeof match.id !== 'number') {
      return { grouped: false, reason: 'tab-not-found' };
    }

    const windowId = match.windowId;
    const existing = (await chrome.tabGroups.query({ windowId })).find((g) => g.title === groupTitle);

    let groupId;
    if (existing) {
      groupId = await chrome.tabs.group({ groupId: existing.id, tabIds: [match.id] });
    } else {
      groupId = await chrome.tabs.group({ tabIds: [match.id], createProperties: { windowId } });
    }

    const updateProps = { title: groupTitle };
    if (color) updateProps.color = color;
    await chrome.tabGroups.update(groupId, updateProps);

    return { grouped: true, tabId: match.id, windowId, groupId, title: groupTitle, color: color || undefined };
  },
};
