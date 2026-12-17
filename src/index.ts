#!/usr/bin/env node
import { loadConfig, parseArgs } from "./config.js";
import { startStdioServer, VERSION } from "./server.js";

const HELP = `browser-companion-mcp ${VERSION} - MCP server for a dedicated local Chromium-family browser over loopback CDP

Usage: browser-companion-mcp [options]

Options:
  --browser <path>       Browser binary (env BROWSER_COMPANION_BIN)
  --profile-dir <path>   Dedicated profile dir (env BROWSER_COMPANION_PROFILE_DIR,
                         default $XDG_DATA_HOME/browser-companion-mcp/profile)
  --port <n>             Loopback CDP port, 0 = auto (env BROWSER_COMPANION_PORT, default 9222)
  --headless             Launch headless (env BROWSER_COMPANION_HEADLESS=1)
  --allow-unsafe-urls    Allow file:, chrome:, javascript: etc. (env BROWSER_COMPANION_ALLOW_UNSAFE_URLS=1)
  --label <name>         Owned tab/group label (env BROWSER_COMPANION_LABEL, default "Agent")
  --group-color <color>  Tab group color: grey,blue,red,yellow,green,pink,purple,cyan,orange (default "blue")
  --no-tab-groups        Disable bundled MV3 Tab Groups helper extension (env BROWSER_COMPANION_TAB_GROUPS=0)
  -h, --help             Show this help
`;

try {
  const args = parseArgs(process.argv.slice(2));
  if (args.help) {
    process.stdout.write(HELP);
    process.exit(0);
  }
  await startStdioServer(loadConfig(args));
} catch (e) {
  process.stderr.write(`browser-companion-mcp: ${(e as Error).message}\n`);
  process.exit(1);
}
