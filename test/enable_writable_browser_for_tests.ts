// Test-only preload for suites that deliberately exercise the writable-browser opt-in.
// Not included in the published package.
import { fileURLToPath } from "node:url";
import { enable_writable_browser_opt_in_for_tests } from "../src/browser_launch_identity.js";

enable_writable_browser_opt_in_for_tests();
const preload = "--import=" + fileURLToPath(import.meta.url);
if (!(process.env.NODE_OPTIONS ?? "").split(/\s+/).includes(preload)) {
  process.env.NODE_OPTIONS = [process.env.NODE_OPTIONS, preload].filter(Boolean).join(" ");
}
