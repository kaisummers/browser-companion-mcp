import Gio from 'gi://Gio';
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
  </interface>
</node>`;

export default class BrowserCompanionFocusExtension extends Extension {
  enable() {
    this._dbus = Gio.DBusExportedObject.wrapJSObject(DBUS_IFACE, this);
    this._dbus.export(Gio.DBus.session, OBJECT_PATH);
  }

  disable() {
    if (this._dbus) {
      this._dbus.unexport();
      this._dbus = null;
    }
  }

  Ping() {
    return '1';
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
    Main.activateWindow(best);
    return [true, best.get_title() || ''];
  }
}
