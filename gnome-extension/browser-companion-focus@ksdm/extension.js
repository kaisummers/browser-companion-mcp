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
      <arg type="s" direction="in" name="titleHint"/>
      <arg type="b" direction="out" name="activated"/>
      <arg type="s" direction="out" name="matchedTitle"/>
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

export default class BrowserCompanionFocusExtension extends Extension {
  enable() {
    this._dbus = Gio.DBusExportedObject.wrapJSObject(DBUS_IFACE, this);
    this._dbus.export(Gio.DBus.session, OBJECT_PATH);
    this._behind = new Map(); // browser pid -> expiry (monotonic microseconds)
    this._watched = new Map(); // window -> initial-open focus guard cleanup function
    this._pinned_bottom = new Map(); // window -> unmanaging signal id
    this._restacking = false;
    this._created_id = global.display.connect('window-created', (_d, w) => this._on_window_created(w));
    this._restacked_id = global.display.connect('restacked', () => this._on_restacked());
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
    return '3';
  }

  /**
   * Windows that this browser opens in the next `milliseconds` are placed at the bottom of the
   * window stack (not minimised), kept at the bottom when other windows restack, and do not steal
   * keyboard focus. 0 cancels arming for future windows (already-pinned windows stay at the bottom).
   */
  KeepBehind(pid, milliseconds) {
    const target_pid = Number(pid) || 0;
    if (target_pid <= 1) return false;
    const ms = Math.min(Number(milliseconds) || 0, 30000);
    if (ms > 0) this._behind.set(target_pid, GLib.get_monotonic_time() + ms * 1000);
    else this._behind.delete(target_pid);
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

  _is_armed(pid) {
    const now = GLib.get_monotonic_time();
    for (const [p, until] of this._behind) if (until < now) this._behind.delete(p);
    if (this._behind.size === 0 || pid <= 1) return false;
    if (this._behind.has(pid)) return true;
    // Wrapper scripts: the companion starts the browser as a process-group leader, so match the group too.
    return this._behind.has(this._process_group_of(pid));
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
    // Desktop icons are drawn in a window of their own, which must stay below all normal windows.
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
      // Re-insert so the most recently pinned window sits last (very bottom of stack).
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
    const sorted_low_to_high = this._normal_stack_windows(null);
    let seen_non_pinned = false;
    let needs_lower = false;
    for (const w of sorted_low_to_high) {
      if (this._pinned_bottom.has(w)) {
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
      // Lower oldest pinned window first and newest last so the newest background window stays at the very bottom.
      for (const w of this._pinned_bottom.keys()) {
        if (!w.minimized && w.get_window_type() === Meta.WindowType.NORMAL) {
          w.lower();
        }
      }
      this._lower_desktop_icons(null);
    });
  }

  _on_restacked() {
    if (this._restacking) return;
    this._enforce_pinned_bottom();
  }

  _on_window_created(w) {
    if (!this._is_armed(w.get_pid())) return;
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
    // Release the initial creation focus guard after 700 ms; _pinned_bottom keeps the window at the bottom.
    timer = GLib.timeout_add(GLib.PRIORITY_DEFAULT, 700, () => {
      timer = 0;
      cleanup();
      return GLib.SOURCE_REMOVE;
    });
  }

  _find_matching_window(pid, title_hint) {
    const target_pid = Number(pid) || 0;
    const hint = (title_hint || '').trim().toLowerCase();
    const windows = global
      .get_window_actors()
      .map((a) => a.meta_window)
      .filter((w) => w && !w.is_override_redirect() && w.get_window_type() === Meta.WindowType.NORMAL && !this._is_desktop_icon_window(w));

    const has_title = (w) => hint.length > 0 && (w.get_title() || '').toLowerCase().includes(hint);
    const has_pid = (w) => this._matches_pid(w, target_pid);
    const prefer_visible = (list) => list.find((w) => !w.minimized) || list[0];

    // 1. Exact PID (or process group) + title hint match
    let best = prefer_visible(windows.filter((w) => has_pid(w) && has_title(w)));
    // 2. Title hint substring match (attached browsers & wrapper PID differences)
    if (!best && hint.length > 0) {
      best = prefer_visible(windows.filter((w) => has_title(w)));
    }
    // 3. Exact PID (or process group) match
    if (!best && target_pid > 0) {
      best = prefer_visible(windows.filter((w) => has_pid(w)));
    }
    return best || null;
  }

  ActivateWindow(pid, titleHint) {
    const best = this._find_matching_window(pid, titleHint);
    if (!best) {
      return [false, ''];
    }
    this._watched.get(best)?.();
    this._unpin_window_bottom(best);
    Main.activateWindow(best);
    return [true, best.get_title() || ''];
  }

  /**
   * Place a window at a given stack depth: "top" or "0" = front, "bottom" = last in stack and
   * pinned to bottom, or a 0-based integer from the top (1 = behind top window, etc.).
   * Returns [applied, position, total, matchedTitle].
   */
  SetWindowStack(pid, titleHint, depth) {
    const target = this._find_matching_window(pid, titleHint);
    if (!target) {
      return [false, -1, 0, ''];
    }
    const depth_str = String(depth ?? '').trim().toLowerCase();
    const matched_title = target.get_title() || '';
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
