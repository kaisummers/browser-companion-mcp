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
  </interface>
</node>`;

export default class BrowserCompanionFocusExtension extends Extension {
  enable() {
    this._dbus = Gio.DBusExportedObject.wrapJSObject(DBUS_IFACE, this);
    this._dbus.export(Gio.DBus.session, OBJECT_PATH);
    this._behind = new Map(); // browser pid -> expiry (monotonic microseconds)
    this._watched = new Map(); // window -> cleanup function
    this._createdId = global.display.connect('window-created', (_d, w) => this._onWindowCreated(w));
  }

  disable() {
    if (this._createdId) {
      global.display.disconnect(this._createdId);
      this._createdId = 0;
    }
    for (const cleanup of [...(this._watched?.values() ?? [])]) cleanup();
    this._watched = null;
    this._behind = null;
    if (this._dbus) {
      this._dbus.unexport();
      this._dbus = null;
    }
  }

  Ping() {
    return '2';
  }

  /**
   * Windows that this browser opens in the next `milliseconds` go behind the user's windows, not
   * minimised, and keyboard focus stays where it was. 0 cancels.
   */
  KeepBehind(pid, milliseconds) {
    const target = Number(pid) || 0;
    if (target <= 1) return false;
    const ms = Math.min(Number(milliseconds) || 0, 30000);
    if (ms > 0) this._behind.set(target, GLib.get_monotonic_time() + ms * 1000);
    else this._behind.delete(target);
    return true;
  }

  _isArmed(pid) {
    const now = GLib.get_monotonic_time();
    for (const [p, until] of this._behind) if (until < now) this._behind.delete(p);
    if (this._behind.size === 0 || pid <= 1) return false;
    if (this._behind.has(pid)) return true;
    // Wrapper scripts: the companion starts the browser as a process-group leader, so match the group too.
    try {
      const stat = new TextDecoder().decode(GLib.file_get_contents(`/proc/${pid}/stat`)[1]);
      return this._behind.has(Number(stat.slice(stat.lastIndexOf(')') + 2).split(' ')[2]));
    } catch {
      return false;
    }
  }

  _onWindowCreated(w) {
    if (!this._isArmed(w.get_pid())) return;
    const focused = global.display.focus_window;
    const previous = focused && !this._watched.has(focused) ? focused : null;
    let previousGone = false;
    const ids = [];
    let timer = 0;
    const cleanup = () => {
      for (const [obj, id] of ids) obj.disconnect(id);
      ids.length = 0;
      if (timer) GLib.source_remove(timer);
      timer = 0;
      this._watched?.delete(w);
    };
    const sendBack = () => {
      if (w.get_window_type() !== Meta.WindowType.NORMAL) return;
      w.lower();
      // Desktop icons are drawn in a window of their own, which must stay at the very bottom.
      for (const a of global.get_window_actors()) {
        const d = a.meta_window;
        if (d && d !== w && (d.get_window_type() === Meta.WindowType.DESKTOP || /^@!/.test(d.get_title() || ''))) d.lower();
      }
      if (previous && !previousGone && global.display.focus_window === w) previous.focus(global.get_current_time());
    };
    this._watched.set(w, cleanup);
    if (previous) ids.push([previous, previous.connect('unmanaging', () => { previousGone = true; })]);
    ids.push([w, w.connect('shown', sendBack)]);
    ids.push([w, w.connect('unmanaging', cleanup)]);
    ids.push([global.display, global.display.connect('notify::focus-window', () => {
      if (global.display.focus_window === w) sendBack();
    })]);
    // Only while it opens: afterwards the user can click the window normally.
    timer = GLib.timeout_add(GLib.PRIORITY_DEFAULT, 700, () => { timer = 0; cleanup(); return GLib.SOURCE_REMOVE; });
  }

  ActivateWindow(pid, titleHint) {
    const targetPid = Number(pid) || 0;
    const hint = (titleHint || '').trim().toLowerCase();
    const windows = global
      .get_window_actors()
      .map((a) => a.meta_window)
      .filter((w) => w && !w.is_override_redirect() && w.get_window_type() === Meta.WindowType.NORMAL);

    const hasTitle = (w) => hint.length > 0 && (w.get_title() || '').toLowerCase().includes(hint);
    const hasPid = (w) => targetPid > 0 && w.get_pid() === targetPid;
    const preferVisible = (list) => list.find((w) => !w.minimized) || list[0];

    // 1. Exact PID + titleHint match (distinguishes priority vs background/personal windows of same browser)
    let best = preferVisible(windows.filter((w) => hasPid(w) && hasTitle(w)));
    // 2. TitleHint substring match (handles attached browsers & Snap wrapper PID differences)
    if (!best && hint.length > 0) {
      best = preferVisible(windows.filter((w) => hasTitle(w)));
    }
    // 3. Exact PID match (preferring non-minimized normal window)
    if (!best && targetPid > 0) {
      best = preferVisible(windows.filter((w) => hasPid(w)));
    }

    if (!best) {
      return [false, ''];
    }
    this._watched.get(best)?.();
    Main.activateWindow(best);
    return [true, best.get_title() || ''];
  }
}
