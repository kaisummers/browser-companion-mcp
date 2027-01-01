#!/usr/bin/env node
// Generate server.json for MCP registry readiness from the release manifest (AG-CR-259).
// Does not publish or log in.
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const pkg = JSON.parse(fs.readFileSync(path.join(root, "package.json"), "utf8"));
const manifest = JSON.parse(fs.readFileSync(path.join(root, "dist", "release-manifest.json"), "utf8"));

const description = "MCP server for dedicated local browsers: Chromium-family over CDP, and Firefox over WebDriver BiDi.";
if (description.length > 100) throw new Error("server.json description exceeds 100 characters");

const server = {
  $schema: "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json",
  name: pkg.mcpName,
  title: "Browser Companion MCP",
  description,
  version: manifest.version,
  websiteUrl: pkg.homepage,
  packages: [
    {
      registryType: "npm",
      registryBaseUrl: "https://registry.npmjs.org",
      identifier: pkg.name,
      version: manifest.version,
      transport: { type: "stdio" },
    },
  ],
};
if (server.name !== "com.rippleweave/browser-companion-mcp") {
  throw new Error("mcpName must be com.rippleweave/browser-companion-mcp");
}
fs.writeFileSync(path.join(root, "server.json"), JSON.stringify(server, null, 2) + "\n");
console.log("server.json: " + server.name + " " + server.version);
