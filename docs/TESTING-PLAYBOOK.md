# Browser Companion MCP — Living Staging Verification Playbook

This playbook is the repeatable pre-release verification workflow for `browser-companion-mcp`. Keep it updated alongside every release so staging verification never has to be rebuilt from scratch.

## 1. Pre-flight Checks (Headed Linux / GNOME Wayland)

Before running headed browser tests on GNOME Wayland:

1. Check `browser_status` → `gnome_helper`:
   - Confirm `installed_version >= bundled_version` (currently `v6`) and `up_to_date: true`.
   - If outdated (e.g. `v3 < v6`), run `browser-companion-mcp install-gnome-helper`, then **log out and back in** to GNOME Wayland before running headed tests so background windows do not steal focus.
2. Check Native Messaging host install:
   - `browser-companion-mcp install-native-host --browser all` (or `--browser brave`, `chrome`, `edge`, `chromium`).
   - Confirm the manifest points at the owner-only `0755` wrapper under `~/.local/share/browser-companion-mcp/native-host/bcm-native-host`.
   - Verify `browser-companion-mcp uninstall-native-host --browser all` cleanly removes manifests and wrapper.
3. Check bundled extension versions via `browser_status` → `extensions`:
   - **User Session Bridge:** `extension_version === host_version` (`version_match: true`), pinned extension ID `phphcmpmnkimbbbcagdljajjfmmhanfp`.
   - **Tab Groups MV3 Helper:** `loaded_version === bundled_version` (`version_match: true`).
   - **GNOME Focus Helper:** `installed_version >= bundled_version` (`up_to_date: true`).

## 2. Automated Repeatable Playbook Run

```bash
# Run all automated staging verification suites (Chromium + Firefox when BCM_TEST_FIREFOX is set)
npm run test:staging-playbook

# Package versioned extension archives & verify pinned ID + SHA-256 checksums
npm run pack:extensions
```

### Suites Covered
- `test/ag_inc_049_ag_cr_202_user_session_isolation.test.ts` — Multi-companion IPC isolation, caller-bound grants, opaque `utab_...` tab handles, live native-host `browser_status` & `wait_for_approval`, `0755` wrapper on `0775` npm installs, world-writable rejection, and `uninstall-native-host`.
- `test/user_browser_session.test.ts` & `test/user_browser_session_reaudit.test.ts` — User Session Bridge threat model H1–H5 & M1–M3.
- `test/ag_inc_050_firefox_fixes.test.ts` — Live Firefox geolocation emulation (`permissions.setPermission`), same-millisecond early `console.log`/`console.warn`/`console.error` capture, `iphone-se` viewport preset, and empty-browser shutdown on closing the last owned tab.
- `test/ag_cr_201_203_204_helpers_and_extensions.test.ts` — GNOME Focus Helper version-check warnings, headless `focus_tab` OS-raise guard (`windowRaised: false`), extension version-match reporting, and `scripts/pack-extensions.mjs` verification.

## 3. Clean Upgrade & Removal Path (earlier release to the next beta)

- **Upgrade unpacked User Session Bridge:** Extract `user-session-bridge-v<version>.zip` (or point at `extension/user-session-bridge`) and reload in `chrome://extensions` / `brave://extensions`. Because the manifest `"key"` is pinned, the extension keeps ID `phphcmpmnkimbbbcagdljajjfmmhanfp`.
- **Re-sync native host manifests:** Run `browser-companion-mcp install-native-host --browser all`.
- **Remove cleanly:** Run `browser-companion-mcp uninstall-native-host --browser all` and remove the extension in the browser.
