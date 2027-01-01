// Test-only preload for suites that deliberately exercise the writable-browser opt-in.
// Not included in the published package.
import { register } from "node:module";
import { fileURLToPath } from "node:url";

register(new URL("./launch_identity_loader.js", import.meta.url), import.meta.url);
const identity = await import("../src/browser_launch_identity.js") as Record<string, unknown>;
(identity.enable_writable_browser_opt_in_for_tests as () => void)();
const preload = "--import=" + fileURLToPath(import.meta.url);
if (!(process.env.NODE_OPTIONS ?? "").split(/\s+/).includes(preload)) {
  process.env.NODE_OPTIONS = [process.env.NODE_OPTIONS, preload].filter(Boolean).join(" ");
}
