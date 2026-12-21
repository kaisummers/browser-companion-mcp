# Browser Companion public docs update (prepared 21 Dec 2026)

## Where the public docs live
The pages /docs/browser-companion-mcp, /transports, /tools and /troubleshooting are rendered by the a.genticly.com site repo
(gitlab.com/kaisummers.com/a.genticly.com), not by the browser-companion-mcp repo. Source: src/pages/docs.ts (page bodies),
with routes in src/index.ts, the sitemap in src/config.ts and breadcrumbs in src/structured-data.ts.
The browser-companion-mcp repo only has README.md, docs/HELP.md and docs/INTEGRATION.md.
That site repo belongs to another project, so it was not edited. These files are for its owner to apply.

## Files
- docs_browser-companion-mcp.md / .html / .txt: quick start (/docs/browser-companion-mcp)
- docs_browser-companion-mcp_tldr.md / .html / .txt: new TLDR page (/docs/browser-companion-mcp/tldr), linked from the quick start
- docs_browser-companion-mcp_transports.*: /docs/browser-companion-mcp/transports
- docs_browser-companion-mcp_tools.*: /docs/browser-companion-mcp/tools
- docs_browser-companion-mcp_troubleshooting.*: /docs/browser-companion-mcp/troubleshooting
- src_pages_docs.ts: proposed full src/pages/docs.ts, based on a.genticly.com origin/main a55b256
- a-genticly-docs.patch: git patch against a.genticly.com origin/main a55b256 covering docs.ts, index.ts (TLDR route),
  config.ts (sitemap + "22"->"23"), structured-data.ts, services.ts ("22"->"23"), scripts/verify-live.mjs (TLDR path).
  Checked in a scratch copy: applies cleanly, tsc passes, npm test 76/76.

The .html files are full rendered pages from that scratch copy (production host). The .md files are the plain-text source.

## Version basis
- Released: npm latest 0.2.0, browser-companion-mcp origin/main acd009b.
- Unreleased on staging: origin/staging e5cf669 (Firefox BiDi, GNOME focus helper, brand labels, 11 more tools).
- Unreleased feature branches: feat/window-isolation-default 2671c6f (--tack, bot-owned windows, confirmed open results, 4003 replaced reconnect);
  feat/relay-session-hardening f8e63fb (required pinned client key, used-message record kept across key exchanges).
- v0.4.0 (feat/v0.4.0) is in progress and is not documented as a feature.
