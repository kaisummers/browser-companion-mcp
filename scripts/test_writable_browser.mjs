// Test harness opt-in (BCM-CR-041): tests create temporary, user-writable browser fixtures and use Firefox under the workspace.
// Product launches still refuse user-writable browsers unless the operator sets --allow-writable-browser.
process.env.BROWSER_COMPANION_ALLOW_WRITABLE_BROWSER = "1";
