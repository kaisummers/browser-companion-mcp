# Browser Companion MCP upgrade guide

This guide explains what to check when you upgrade Browser Companion MCP by rippleweave.com to <!-- bcm:generated:version -->0.6.0-beta.1<!-- /bcm:generated -->.

## Upgrading to <!-- bcm:generated:version -->0.6.0-beta.1<!-- /bcm:generated -->

This upgrade changes which tools Browser Companion MCP offers when it starts, and what it saves when it records a script. If you are happy with the safer defaults, start the companion as usual without `--tools` and record your scripts as usual.

### Tool groups

A tool group is a set of related tools that the AI assistant can use. The default group is now named `standard`, and `all` still works as an old name for `standard`. Neither one turns on the two hidden groups below, so `all` does not mean every tool.

Five tools are hidden by default. Hidden tools don't appear in the assistant's tool list, and the companion refuses to run them.

- **`network_mock`** lets the assistant pretend a website returned a different response, or block the website's requests, which is useful for testing. It hides three tools: `add_network_mock`, `list_network_mocks` and `clear_network_mocks`. It is hidden because fake or blocked responses change how a page behaves, and you could mistake those changes for what the real website does.
- **`user_browser`** lets the assistant ask to use tabs in the operator's personal browser and, once the operator agrees, act on those tabs. It hides two tools: `request_user_browser_session` and `user_browser_tab_action`. It is hidden because a personal browser can contain signed-in accounts and private pages, so the operator should choose when to offer this access.

`end_user_browser_session` is always available, whatever groups you choose, so the assistant can always end a session in a personal browser.

#### Turn on a hidden group

The operator chooses the groups when starting Browser Companion MCP. Add the `--tools` command-line option, followed by the groups, separated by commas. Include `standard` to keep the usual tools.

To keep the usual tools and add simulated network responses:

```bash
npx -y <!-- bcm:generated:install-spec -->browser-companion-mcp@beta<!-- /bcm:generated --> --tools standard,network_mock
```

To keep the usual tools and add access to the operator's personal browser:

```bash
npx -y <!-- bcm:generated:install-spec -->browser-companion-mcp@beta<!-- /bcm:generated --> --tools standard,user_browser
```

To turn on both hidden groups:

```bash
npx -y <!-- bcm:generated:install-spec -->browser-companion-mcp@beta<!-- /bcm:generated --> --tools standard,network_mock,user_browser
```

If your assistant starts the companion itself, add two items to its argument list: `"--tools"` and, for example, `"standard,network_mock"`. If you use only `--tools network_mock` or `--tools user_browser`, the standard tools are not loaded.

The choice is fixed when the companion starts. Restart it to change the groups, and remove the option to return to the default. You can also set the `BCM_TOOLS` environment variable to the same comma-separated list. `--tools` takes priority over that variable.

### Deny-sites rules

Invalid `--deny-sites` rules stop the companion at startup with exit status 1, and the error names the rule. Use a host, a subdomain wildcard, or an HTTP(S) URL without user information. If a URL contains user information, remove the `user:pass` part and keep the host.

### Replay recording

A recording saves browser actions as a script that the companion can repeat later. By default, anything typed during a recording is left out of the saved script. Typed text is saved only if you start the recording with `record_script` and set `keep_typed_text: true`. Before sharing a recording that keeps typed text, check what it contains.

Boxes we recognise as private, and boxes we can't be sure about, are left out. No check is perfect, so read a recording before you share it.

On most websites, replay stops at each box and waits for a person to type. Clicking, scrolling and moving between pages replay by themselves.

## Known limitations

- **Human checks:** unresolved. This limitation came in with <!-- bcm:generated:human-check-introduced-version -->0.5.0<!-- /bcm:generated -->, when the private control pipe was added. Chrome and Brave report that the browser is controlled by a program when started with the control pipe. The companion does not hide automation. "This check often refuses a browser that a program controls. Open this address in your own browser."
- Writable browsers are not supported in beta.1. The `--allow-writable-browser` flag and the `BROWSER_COMPANION_ALLOW_WRITABLE_BROWSER` environment variable are rejected with an error. Use a system-installed browser, or `--browser` with a system-owned binary.
- **Background scrolling:** Scrolling a page that isn't in front can time out. Bring it to the front first (focus_tab), then scroll.
- **Two companions:** If you run two companions, give both the same never-visit list.
- **Very large pages:** Very large pages (over about 50,000 nodes) are locked.
- **Password boxes that disguise themselves.** The companion locks a page when it sees a password box, including when you press "show password". If a page turns its own password box into ordinary text the moment it is made, the companion can miss it. A screenshot, a script the assistant runs on the page, or the page's own console messages could then show the assistant what is in it. Reading the page normally still hides it. If the page itself copies what you type into visible text, reading the page will show that copy. We are working on this. Until then, don't let an assistant use a page you don't trust with your passwords.
  In Firefox, the companion doesn't yet watch the page in the background, so a screenshot or a script the assistant runs may show the password just after it's shown as text, before the page locks. Reading the page still hides the value.
- **Snap Firefox:** Not checked in this beta.
