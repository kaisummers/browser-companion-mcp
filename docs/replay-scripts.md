# Replay scripts

Browser Companion MCP by rippleweave.com can record browser actions and repeat them later without an AI. To try it, open a fresh tab with `open_tab`, then use the steps below with that tab's ID. Always use a fresh tab for replay, because replay navigation continues past unsaved edits.

On most websites, replay stops at each box and waits for a person to type. Clicking, scrolling and moving between pages replay by themselves. Form filling now hides what it typed more often than before.

## Try a starter script

The `examples/replay-scripts/` folder in <!-- bcm:generated:replay-source -->[the public source repository (v0.6.0-beta.1)](https://github.com/kaisummers/browser-companion-mcp/tree/v0.6.0-beta.1)<!-- /bcm:generated --> contains four ready-made scripts. These examples are not included in the npm package.

| Script | What it does |
|---|---|
| `01-open-example.json` | Opens https://example.com and waits for its link to appear. |
| `02-scroll-and-read.json` | Scrolls down a local demo page and back up. After `open_tab`, use `focus_tab`, then replay. Scrolling a page that isn't in front can time out. Bring it to the front first (`focus_tab`), then scroll. |
| `03-navigate-between-pages.json` | Follows links between two local demo pages. |
| `04-fill-demo-search.json` | Types two sample words into a local demo search box. Nothing is submitted. |

The first script needs internet access. For the other three, start the local demo site from the root of <!-- bcm:generated:replay-source -->[the public source repository (v0.6.0-beta.1)](https://github.com/kaisummers/browser-companion-mcp/tree/v0.6.0-beta.1)<!-- /bcm:generated --> and leave it running. It listens only on your own computer:

```sh
python3 -m http.server 8765 --bind 127.0.0.1 --directory examples/replay-scripts/site
```

Before running scripts 02, 03 or 04, check that the demo server is running by opening http://127.0.0.1:8765/ in your browser. If you don't see the demo page, stop.

Choose a private folder for scripts. On Linux or macOS, run this from the root of <!-- bcm:generated:replay-source -->[the public source repository (v0.6.0-beta.1)](https://github.com/kaisummers/browser-companion-mcp/tree/v0.6.0-beta.1)<!-- /bcm:generated -->:

```sh
mkdir -p -m 700 "$HOME/browser-companion-scripts"
cp examples/replay-scripts/*.json "$HOME/browser-companion-scripts/"
chmod 600 "$HOME"/browser-companion-scripts/*.json
```

On Windows PowerShell:

```powershell
New-Item -ItemType Directory -Force "$HOME\browser-companion-scripts"
Copy-Item examples\replay-scripts\*.json "$HOME\browser-companion-scripts\"
```

Set `BCM_SCRIPT_DIR` to the full path of that folder in the environment where the companion starts, then restart the companion. You can copy the files into the default scripts folder instead. Use `record_script` with `list` to see which folder is active.

## Record your own script

1. Start recording with `record_script`:

```json
{"targetId": "YOUR_TAB_ID", "action": "start", "name": "My first script"}
```

2. Perform the actions in that tab through the companion, such as `navigate_tab`, `click`, `type_text`, `fill_form` and `wait_for`. Use `{"targetId": "YOUR_TAB_ID", "action": "status"}` with `record_script` to check progress.

3. Stop and save with `record_script`:

```json
{"targetId": "YOUR_TAB_ID", "action": "stop", "save_path": "my-first-script.json"}
```

To save a copy and keep recording, use `save` instead of `stop`. If you leave out `save_path`, the companion generates a file name. Saving to an existing file name replaces that file, so choose a new name to keep both.

## List, load and replay

1. List saved scripts by calling `record_script`:

```json
{"action": "list"}
```

2. Check the script before running it. It is plain JSON, so you can open the file in a text editor and review each step.

3. Load and run the saved file on an open companion tab with `replay_script`:

```json
{"targetId": "YOUR_TAB_ID", "script_path": "03-navigate-between-pages.json", "step_delay_ms": 300}
```

There is no separate load tool: `replay_script` loads and validates the file before running it. Add `step_delay_ms`, from 0 to 5000, to slow it down. By default, replay stops at the first step that fails and reports which step and why. After replaying the scrolling script, use `extract_page` to read the page.

## Where scripts live

- By default, scripts are stored in the `scripts` folder inside the companion's browser profile: `<profile>/scripts`.
- Set `BCM_SCRIPT_DIR` before starting the companion to use another folder.
- The companion saves and loads only files inside that folder. On Linux and macOS, saved scripts are readable and writable only by your user account (`0600`).
- A script can contain up to 500 steps and can be up to 1 MB.

## Sensitive fields and secrets

When a recording reaches a password, one-time code, card field or privacy-locked page, the companion does not save what was entered. It marks the step as "person enters this". Replay pauses there, reports `paused_for_person`, and hands over to the person, who enters the information in the browser. Replay also stops if a field turns out to be sensitive or the page is privacy-locked. It does not continue automatically; after handing back, the operator can run the remaining steps as a separate script.

Scripts are not encrypted. **Do not put passwords, keys, tokens, personal data or other secrets in a script.** Other typed text is saved as written, so read a recorded script before sharing it. Only replay scripts you trust, because they act in the browser as if you had performed those steps.

## Known issues

- Scrolling a page that isn't in front can time out. Bring it to the front first (`focus_tab`), then scroll.
- If you run two companions, give both the same never-visit list.
- Very large pages (over about 50,000 nodes) are locked.

## For AI assistants

- Tools: `record_script` (`start`, `stop`, `status`, `save`, `list`) and `replay_script` (`script_path` or inline `script`).
- Format: `schema_version: 1`, with optional `name`, `recorded_at`, `start_url`, and an array of `steps`. The loader is `load_run_script` in `src/run_script.ts`.
- If the script format changes, re-check the starter scripts and run `test/replay_starter_pack.test.ts`.
