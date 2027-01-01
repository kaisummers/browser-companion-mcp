import type { CompanionConfig } from "./config.js";

/** Short MCP initialize instructions: which browsers are enabled and how to enable others. No secrets or paths. */
export function build_server_instructions(config: Pick<CompanionConfig, "allowedBrowsers">): string {
  const spec = config.allowedBrowsers;
  let enabled: string;
  if (spec === "all") enabled = "all installed supported browsers";
  else if (spec === "primary" || spec === undefined) enabled = "the primary browser only (the default)";
  else enabled = spec.join(", ") || "the primary browser only";
  return [
    "Browser Companion MCP controls a dedicated local browser. Enabled browsers: " + enabled + ".",
    "Chrome, Brave, Edge and Chromium are auto-detected. Firefox uses WebDriver BiDi and is not chosen just because it is the system default.",
    "Enable more browsers with --allowed-browsers firefox (or brave, chrome, chromium, edge, custom), or --allowed-browsers all. Safari is not supported.",
  ].join("\n");
}
