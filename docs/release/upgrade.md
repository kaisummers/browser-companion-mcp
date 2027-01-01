# Browser Companion MCP upgrade notes

Browser Companion MCP by rippleweave.com. Current version: <!-- bcm:generated:version -->0.6.0-beta.1<!-- /bcm:generated -->. npm tag: <!-- bcm:generated:npm-tag -->beta<!-- /bcm:generated -->.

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
| Google Chrome | Chromium (CDP) | Auto-detected; source: build | Auto-detected; source: build | Auto-detected; source: build |
| Brave | Chromium (CDP) | Auto-detected; source: build | Auto-detected; source: build | Auto-detected; source: build |
| Microsoft Edge | Chromium (CDP) | Auto-detected; source: build | Auto-detected; source: build | Auto-detected; source: build |
| Chromium | Chromium (CDP) | Auto-detected; source: build | Auto-detected; source: build | Auto-detected; source: build |
| Firefox (standard, ESR, Developer Edition, Nightly) | WebDriver BiDi | Explicit selection; source: build | Explicit selection; source: build | Explicit selection; source: build |
| Vivaldi | Chromium (CDP) | Untested (custom --browser path); source: not_tested | Listed as a custom candidate, untested; source: build | Listed as a custom candidate, untested; source: build |
| Opera | Chromium (CDP) | Untested (custom --browser path); source: not_tested | Listed as a custom candidate, untested; source: build | Listed as a custom candidate, untested; source: build |
| Safari | WebKit | Not supported; source: build | Not supported; source: build | Not supported; source: build |

Each cell is the support status, then where that status comes from: `build` means it was derived from the detection code, `human_tested` means a person tested it on the given date, and `not_tested` means it was not derived and has not been tested.
<!-- /bcm:generated -->

## HTTP

The HTTP bearer token is <!-- bcm:generated:http-bearer -->required, including on 127.0.0.1<!-- /bcm:generated -->.
