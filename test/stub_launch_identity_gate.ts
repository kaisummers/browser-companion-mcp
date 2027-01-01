// Test-only preload. Suites that launch fake browser scripts import this file.
// It is not referenced by the CLI, environment, MCP config or tool inputs.
import { stub_launch_identity_gate_for_tests } from "../src/browser_launch_identity.js";
stub_launch_identity_gate_for_tests();
