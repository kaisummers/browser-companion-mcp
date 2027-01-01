import Gio from 'gi://Gio';
import GLib from 'gi://GLib';
import Meta from 'gi://Meta';
import * as Main from 'resource:///org/gnome/shell/ui/main.js';
import { Extension } from 'resource:///org/gnome/shell/extensions/extension.js';

const OBJECT_PATH = '/org/gnome/Shell/Extensions/BrowserCompanionFocus';
const DBUS_IFACE = `
<node>
  <interface name="org.gnome.Shell.Extensions.BrowserCompanionFocus">
    <method name="Ping">
      <arg type="s" direction="out" name="version"/>
    </method>
    <method name="ActivateWindow">
      <arg type="u" direction="in" name="pid"/>
      <arg type="s" direction="in" name="browserToken"/>
      <arg type="b" direction="out" name="activated"/>
      <arg type="s" direction="out" name="matchedBy"/>
    </method>
    <method name="KeepBehind">
      <arg type="u" direction="in" name="pid"/>
      <arg type="u" direction="in" name="milliseconds"/>
      <arg type="b" direction="out" name="accepted"/>
    </method>
    <method name="SetWindowStack">
      <arg type="u" direction="in" name="pid"/>
      <arg type="s" direction="in" name="titleHint"/>
      <arg type="s" direction="in" name="depth"/>
      <arg type="b" direction="out" name="applied"/>
      <arg type="i" direction="out" name="position"/>
      <arg type="i" direction="out" name="total"/>
      <arg type="s" direction="out" name="matchedTitle"/>
    </method>
  </interface>
</node>`;

/**
 * AG-INC-047 (Web Security HOLD): exact lowercase browser tokens accepted by ActivateWindow when pid is 0.
 * Each token maps to the exact lowercased WM_CLASS / WM_CLASS instance values that browser reports.
 * The caller's string is looked up as a whole key; it is never split, searched, or substring-matched,
 * so a page title such as "Chrome Firefox download" is rejected without scanning any window.
 */
const BROWSER_WM_CLASSES = new Map([
  ['brave', new Set(['brave-browser', 'brave'])],
  ['chrome', new Set(['google-chrome', 'google-chrome-stable', 'google-chrome-beta', 'google-chrome-unstable'])],
  ['chromium', new Set(['chromium', 'chromium-browser'])],
  ['edge', new Set(['microsoft-edge', 'microsoft-edge-stable', 'microsoft-edge-beta', 'microsoft-edge-dev', 'msedge'])],
  ['vivaldi', new Set(['vivaldi-stable', 'vivaldi'])],
  ['opera', new Set(['opera'])],
  ['firefox', new Set(['firefox', 'firefox-esr', 'firefox-nightly', 'firefox-bin', 'navigator'])],
]);

export default class BrowserCompanionFocusExtension extends Extension {
  enable() {
    this._dbus = Gio.DBusExportedObject.wrapJSObject(DBUS_IFACE, this);
    this._dbus.export(Gio.DBus.session, OBJECT_PATH);
    this._behind = new Map(); // browser pid -> { until: monotonic us, remaining: number }
    this._watched = new Map(); // window -> initial-open focus guard cleanup function
    this._pinned_bottom = new Map(); // window -> unmanaging signal id
    this._restacking = false;
    this._restack_idle_id = 0;
    this._created_id = global.display.connect('window-created', (_d, w) => this._on_window_created(w));
    this._restacked_id = global.display.connect('restacked', () => this._on_restacked());
    this._focus_changed_id = global.display.connect('notify::focus-window', () => this._on_focus_changed());
  }

  disable() {
    if (this._created_id) {
      global.display.disconnect(this._created_id);
      this._created_id = 0;
    }
    if (this._restacked_id) {
      global.display.disconnect(this._restacked_id);
      this._restacked_id = 0;
    }
    if (this._focus_changed_id) {
      global.display.disconnect(this._focus_changed_id);
      this._focus_changed_id = 0;
    }
    if (this._restack_idle_id) {
      GLib.source_remove(this._restack_idle_id);
      this._restack_idle_id = 0;
    }
    for (const cleanup of [...(this._watched?.values() ?? [])]) cleanup();
    this._watched = null;
    for (const [w, sig_id] of [...(this._pinned_bottom?.entries() ?? [])]) {
      if (sig_id) {
        try { w.disconnect(sig_id); } catch { /* already gone */ }
      }
    }
    this._pinned_bottom = null;
    this._behind = null;
    this._restacking = false;
    if (this._dbus) {
      this._dbus.unexport();
      this._dbus = null;
    }
  }

  Ping() {
    return '7';
  }

  /**
   * Arm the next companion-requested window opened by `pid` within `milliseconds` to be placed
   * at the bottom of the window stack without stealing focus.
   * AG-INC-021: disarms after catching that single window so a window the user opens afterwards is not pinned.
   */
  KeepBehind(pid, milliseconds) {
    const target_pid = Number(pid) || 0;
    if (target_pid <= 1) return false;
    const ms = Math.min(Number(milliseconds) || 0, 30000);
    if (ms > 0) {
      this._behind.set(target_pid, {
        until: GLib.get_monotonic_time() + ms * 1000,
        remaining: 1,
      });
    } else {
      this._behind.delete(target_pid);
    }
    return true;
  }

  _process_group_of(pid) {
    if (pid <= 1) return 0;
    try {
      const stat = new TextDecoder().decode(GLib.file_get_contents(`/proc/${pid}/stat`)[1]);
      return Number(stat.slice(stat.lastIndexOf(')') + 2).split(' ')[2]) || 0;
    } catch {
      return 0;
    }
  }

  _consume_arm(pid) {
    const now = GLib.get_monotonic_time();
    for (const [p, entry] of this._behind) {
      if (entry.until < now || entry.remaining <= 0) this._behind.delete(p);
    }
    if (this._behind.size === 0 || pid <= 1) return false;
    let key = 0;
    if (this._behind.has(pid)) {
      key = pid;
    } else {
      const pgid = this._process_group_of(pid);
      if (this._behind.has(pgid)) key = pgid;
    }
    if (!key) return false;
    const entry = this._behind.get(key);
    entry.remaining -= 1;
    if (entry.remaining <= 0) this._behind.delete(key);
    return true;
  }

  _matches_pid(w, target_pid) {
    if (target_pid <= 0) return false;
    const win_pid = w.get_pid();
    if (win_pid === target_pid) return true;
    return this._process_group_of(win_pid) === target_pid;
  }

  _is_desktop_icon_window(w) {
    return w.get_window_type() === Meta.WindowType.DESKTOP || /^@!/.test(w.get_title() || '');
  }

  _lower_desktop_icons(exclude_window) {
    for (const actor of global.get_window_actors()) {
      const d = actor.meta_window;
      if (d && d !== exclude_window && this._is_desktop_icon_window(d)) d.lower();
    }
  }

  _with_restack_guard(fn) {
    if (this._restacking) return;
    this._restacking = true;
    try {
      return fn();
    } finally {
      this._restacking = false;
    }
  }

  _lower_window_to_bottom(w) {
    if (!w || w.get_window_type() !== Meta.WindowType.NORMAL) return;
    w.lower();
    this._lower_desktop_icons(w);
  }

  _pin_window_bottom(w) {
    if (!w || !this._pinned_bottom) return;
    if (this._pinned_bottom.has(w)) {
      const existing_id = this._pinned_bottom.get(w);
      this._pinned_bottom.delete(w);
      this._pinned_bottom.set(w, existing_id);
      return;
    }
    const sig_id = w.connect('unmanaging', () => this._unpin_window_bottom(w));
    this._pinned_bottom.set(w, sig_id);
  }

  _unpin_window_bottom(w) {
    if (!this._pinned_bottom?.has(w)) return;
    const sig_id = this._pinned_bottom.get(w);
    this._pinned_bottom.delete(w);
    if (sig_id) {
      try { w.disconnect(sig_id); } catch { /* already gone */ }
    }
  }

  /**
   * AG-INC-021: once the initial 700 ms open-guard has passed, focusing or clicking a pinned
   * background window unpins it immediately so the user can bring it forward and keep it in focus.
   */
  _on_focus_changed() {
    const focused = global.display.focus_window;
    if (focused && this._pinned_bottom?.has(focused) && !this._watched?.has(focused)) {
      this._unpin_window_bottom(focused);
    }
  }

  _normal_stack_windows(workspace) {
    const list = global
      .get_window_actors()
      .map((a) => a.meta_window)
      .filter((w) => {
        if (!w || w.is_override_redirect() || w.minimized) return false;
        if (w.get_window_type() !== Meta.WindowType.NORMAL) return false;
        if (this._is_desktop_icon_window(w)) return false;
        if (workspace && !w.is_on_all_workspaces() && w.get_workspace() !== workspace) return false;
        return true;
      });
    return global.display.sort_windows_by_stacking(list);
  }

  _enforce_pinned_bottom() {
    if (!this._pinned_bottom || this._pinned_bottom.size === 0) return;
    const focused = global.display.focus_window;
    if (focused && this._pinned_bottom.has(focused) && !this._watched?.has(focused)) {
      this._unpin_window_bottom(focused);
    }
    if (this._pinned_bottom.size === 0) return;
    const sorted_low_to_high = this._normal_stack_windows(null);
    let seen_non_pinned = false;
    let needs_lower = false;
    for (const w of sorted_low_to_high) {
      if (this._pinned_bottom.has(w)) {
        if (w === focused) continue;
        if (seen_non_pinned) {
          needs_lower = true;
          break;
        }
      } else {
        seen_non_pinned = true;
      }
    }
    if (!needs_lower) return;
    this._with_restack_guard(() => {
      for (const w of [...this._pinned_bottom.keys()]) {
        if (w === focused) continue;
        if (!w.minimized && w.get_window_type() === Meta.WindowType.NORMAL) {
          w.lower();
        }
      }
      this._lower_desktop_icons(null);
    });
  }

  _on_restacked() {
    if (this._restacking || this._restack_idle_id) return;
    // AG-INC-021: defer on idle so a user click's raise and focus-window change do not race.
    this._restack_idle_id = GLib.idle_add(GLib.PRIORITY_DEFAULT_IDLE, () => {
      this._restack_idle_id = 0;
      this._enforce_pinned_bottom();
      return GLib.SOURCE_REMOVE;
    });
  }

  _on_window_created(w) {
    if (!this._consume_arm(w.get_pid())) return;
    this._pin_window_bottom(w);
    const focused = global.display.focus_window;
    const previous = focused && !this._watched.has(focused) && !this._pinned_bottom.has(focused) ? focused : null;
    let previous_gone = false;
    const ids = [];
    let timer = 0;
    const cleanup = () => {
      for (const [obj, id] of ids) obj.disconnect(id);
      ids.length = 0;
      if (timer) GLib.source_remove(timer);
      timer = 0;
      this._watched?.delete(w);
    };
    const send_back = () => {
      if (w.get_window_type() !== Meta.WindowType.NORMAL) return;
      this._with_restack_guard(() => this._lower_window_to_bottom(w));
      if (previous && !previous_gone && global.display.focus_window === w) {
        previous.focus(global.get_current_time());
      }
    };
    this._watched.set(w, cleanup);
    if (previous) ids.push([previous, previous.connect('unmanaging', () => { previous_gone = true; })]);
    ids.push([w, w.connect('shown', send_back)]);
    ids.push([w, w.connect('unmanaging', cleanup)]);
    ids.push([global.display, global.display.connect('notify::focus-window', () => {
      if (global.display.focus_window === w) send_back();
    })]);
    timer = GLib.timeout_add(GLib.PRIORITY_DEFAULT, 700, () => {
      timer = 0;
      cleanup();
      return GLib.SOURCE_REMOVE;
    });
  }

  _wm_class_matches_browser(w, allowed_classes) {
    try {
      const cls = typeof w.get_wm_class === 'function' ? String(w.get_wm_class() || '').toLowerCase() : '';
      const inst = typeof w.get_wm_class_instance === 'function' ? String(w.get_wm_class_instance() || '').toLowerCase() : '';
      return (cls !== '' && allowed_classes.has(cls)) || (inst !== '' && allowed_classes.has(inst));
    } catch {
      return false;
    }
  }

  /**
   * AG-INC-047: only when the PID is 0 (unknown), ActivateWindow may fall back to windows whose
   * WM_CLASS exactly equals one of the classes of the allowlisted browser token.
   * Ownership limit: with pid 0 the helper cannot tell a companion-owned window from the user's own
   * window of the same browser, so it activates only when every matching window belongs to ONE process
   * (same pid). If windows of two or more processes share that browser class, it refuses rather than
   * guess and possibly raise an unowned window. A non-zero PID that matches no window never falls back.
   * Never matches by title, and never used by SetWindowStack or KeepBehind.
   */
  _find_browser_window_by_class(browser_token) {
    if (typeof browser_token !== 'string') return null;
    const allowed_classes = BROWSER_WM_CLASSES.get(browser_token);
    if (!allowed_classes) return null;
    const candidates = global
      .get_window_actors()
      .map((a) => a.meta_window)
      .filter((w) =>
        w &&
        !w.is_override_redirect() &&
        w.get_window_type() === Meta.WindowType.NORMAL &&
        !this._is_desktop_icon_window(w) &&
        this._wm_class_matches_browser(w, allowed_classes)
      );
    if (candidates.length === 0) return null;
    const owner_pids = new Set(candidates.map((w) => w.get_pid()));
    if (owner_pids.size > 1) return null;
    const demanding = candidates.find((w) => {
      try { return typeof w.is_demanding_attention === 'function' && w.is_demanding_attention(); } catch { return false; }
    });
    if (demanding) return demanding;
    const stacked = global.display.sort_windows_by_stacking(candidates);
    const top_down = [...stacked].reverse();
    return top_down.find((w) => !w.minimized) || top_down[0] || null;
  }

  /**
   * AG-INC-020: match ONLY windows belonging to `pid` (or its process group).
   * Title hint narrows within those PID-matched windows; NEVER falls back to title-only matching.
   */
  _find_matching_window(pid, title_hint) {
    const target_pid = Number(pid) || 0;
    if (target_pid <= 0) return null;
    const hint = (title_hint || '').trim().toLowerCase();
    const pid_windows = global
      .get_window_actors()
      .map((a) => a.meta_window)
      .filter((w) =>
        w &&
        !w.is_override_redirect() &&
        w.get_window_type() === Meta.WindowType.NORMAL &&
        !this._is_desktop_icon_window(w) &&
        this._matches_pid(w, target_pid)
      );
    if (pid_windows.length === 0) return null;

    const has_title = (w) => hint.length > 0 && (w.get_title() || '').toLowerCase().includes(hint);
    const prefer_visible = (list) => list.find((w) => !w.minimized) || list[0];

    if (hint.length > 0) {
      const titled = pid_windows.filter(has_title);
      if (titled.length > 0) return prefer_visible(titled);
    }
    return prefer_visible(pid_windows) || null;
  }

  /**
   * AG-INC-047: among normal windows owned by target_pid (or its process group), pick the priority
   * window to activate instead of the bottom-most background window. Never reads window titles and
   * never falls back to WM_CLASS.
   */
  _find_window_for_activation(target_pid) {
    if (target_pid <= 0) return null;
    const pid_windows = global
      .get_window_actors()
      .map((a) => a.meta_window)
      .filter((w) =>
        w &&
        !w.is_override_redirect() &&
        w.get_window_type() === Meta.WindowType.NORMAL &&
        !this._is_desktop_icon_window(w) &&
        this._matches_pid(w, target_pid)
      );
    if (pid_windows.length === 0) return null;
    const stacked = global.display.sort_windows_by_stacking(pid_windows);
    const top_down = [...stacked].reverse();
    const is_demanding = (w) => {
      try { return typeof w.is_demanding_attention === 'function' && w.is_demanding_attention(); } catch { return false; }
    };
    const is_pinned = (w) => Boolean(this._pinned_bottom?.has(w));
    return (
      top_down.find((w) => !is_pinned(w) && is_demanding(w)) ||
      top_down.find((w) => is_demanding(w)) ||
      top_down.find((w) => !is_pinned(w) && !w.minimized) ||
      top_down.find((w) => !is_pinned(w)) ||
      top_down.find((w) => !w.minimized) ||
      top_down[0] ||
      null
    );
  }

  /**
   * AG-INC-047 (Web Security HOLD): pid > 0 matches only windows of that pid (or its process group) and
   * never falls back to WM_CLASS. pid 0 accepts only an exact allowlisted lowercase browser token.
   * The second argument is never used as a title hint, and the reply never carries a window title:
   * it returns (activated, matched_by) where matched_by is "pid", "token", or "".
   */
  ActivateWindow(pid, browserToken) {
    const target_pid = Number(pid) || 0;
    let best = null;
    let matched_by = '';
    if (target_pid > 0) {
      best = this._find_window_for_activation(target_pid);
      if (best) matched_by = 'pid';
    } else if (target_pid === 0) {
      best = this._find_browser_window_by_class(browserToken);
      if (best) matched_by = 'token';
    }
    if (!best) {
      return [false, ''];
    }
    this._watched.get(best)?.();
    this._unpin_window_bottom(best);
    Main.activateWindow(best);
    return [true, matched_by];
  }

  SetWindowStack(pid, titleHint, depth) {
    const target = this._find_matching_window(pid, titleHint);
    if (!target) {
      return [false, -1, 0, ''];
    }
    const depth_str = String(depth ?? '').trim().toLowerCase();
    // AG-INC-047: never return the matched window title to session-bus callers.
    const matched_title = '';
    this._watched.get(target)?.();
    if (target.minimized) {
      target.unminimize();
    }

    const ws = target.get_workspace() || global.workspace_manager.get_active_workspace();
    const low_to_high = this._normal_stack_windows(ws);
    const all_windows = low_to_high.includes(target) ? low_to_high : [...low_to_high, target];
    const top_to_bottom = [...all_windows].reverse();
    const others = top_to_bottom.filter((w) => w !== target);
    const total = others.length + 1;

    if (depth_str === 'bottom') {
      this._pin_window_bottom(target);
      this._with_restack_guard(() => this._lower_window_to_bottom(target));
      return [true, others.length, total, matched_title];
    }

    if (depth_str === 'top' || depth_str === '0') {
      this._unpin_window_bottom(target);
      this._with_restack_guard(() => target.raise());
      return [true, 0, total, matched_title];
    }

    const parsed = Number(depth_str);
    if (!Number.isInteger(parsed) || parsed < 0) {
      return [false, -1, total, matched_title];
    }

    this._unpin_window_bottom(target);
    const clamped = Math.min(parsed, others.length);
    if (clamped === 0) {
      this._with_restack_guard(() => target.raise());
    } else if (clamped >= others.length) {
      this._with_restack_guard(() => this._lower_window_to_bottom(target));
    } else {
      const above = others.slice(0, clamped);
      this._with_restack_guard(() => {
        target.raise();
        for (let i = above.length - 1; i >= 0; i--) {
          above[i].raise();
        }
      });
    }
    return [true, clamped, total, matched_title];
  }
}
