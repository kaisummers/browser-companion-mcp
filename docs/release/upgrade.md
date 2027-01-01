# Browser Companion MCP upgrade notes

Browser Companion MCP by rippleweave.com. Current version: <!-- bcm:generated:version -->0.5.0<!-- /bcm:generated -->. npm tag: <!-- bcm:generated:npm-tag -->beta<!-- /bcm:generated -->.

## Install

<!-- bcm:generated:install -->
Install from npm with `npx`. This release is published under the `beta` tag:

```bash
npx -y browser-companion-mcp@beta
```

Optional, later: build from source.

```bash
git clone <repository-url> browser-companion-mcp
cd browser-companion-mcp
npm install
npm run build
```
<!-- /bcm:generated -->

## Browser support

<!-- bcm:generated:support-table -->
| Browser | Engine | Linux | macOS | Windows |
| --- | --- | --- | --- | --- |
| Google Chrome | Chromium (CDP) | Auto-detected | Auto-detected | Auto-detected |
| Brave | Chromium (CDP) | Auto-detected | Auto-detected | Auto-detected |
| Microsoft Edge | Chromium (CDP) | Auto-detected | Auto-detected | Auto-detected |
| Chromium | Chromium (CDP) | Auto-detected | Auto-detected | Auto-detected |
| Firefox (standard, ESR, Developer Edition, Nightly) | WebDriver BiDi | Explicit selection | Explicit selection | Explicit selection |
| Vivaldi | Chromium (CDP) | Untested (custom --browser path) | Untested (custom --browser path) | Untested (custom --browser path) |
| Opera | Chromium (CDP) | Untested (custom --browser path) | Untested (custom --browser path) | Untested (custom --browser path) |
| Safari | WebKit | Not supported | Not supported | Not supported |
<!-- /bcm:generated -->

## HTTP

The HTTP bearer token is <!-- bcm:generated:http-bearer -->required, including on 127.0.0.1<!-- /bcm:generated -->.
