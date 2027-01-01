// Test-only preload. Suites that launch fake browser scripts import this file.
// It is not referenced by the CLI, environment, MCP config or tool inputs.
import { register } from "node:module";

register(new URL("./launch_identity_loader.js", import.meta.url), import.meta.url);
const identity = await import("../src/browser_launch_identity.js") as Record<string, unknown>;
(identity.stub_launch_identity_gate_for_tests as () => void)();
