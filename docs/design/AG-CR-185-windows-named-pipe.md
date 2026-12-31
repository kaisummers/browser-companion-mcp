# AG-CR-185: Windows zero-port named-pipe holder

Easy mode: on Windows, Chromium-family browsers currently open a local debugging port on `127.0.0.1`. Any other program running as the same user can connect to that port. This design replaces that port with a detached holder that talks to the browser over inherited pipes, and lets the companion reconnect over a Windows named pipe that only the current user and SYSTEM can open. Nothing in this document is implemented yet.

Status: design only, for the 0.6.0 roadmap. No code change is included.

## 1. Goals

- Close the Windows loopback debugging-port gap for Chromium-family browsers (Brave, Chrome, Chromium, Edge, Vivaldi, Opera).
- Match the Linux/macOS holder: detached survival across companion restarts, one authenticated client at a time, and ownership checks that survive PID reuse.
- Keep the browser alive when the companion restarts, and stop it cleanly on an explicit stop, with `taskkill /T` as the fallback.
- Stay free: no paid toolchain, no paid signing requirement for the design itself.

## 2. Non-goals

- Firefox on Windows. Firefox WebDriver BiDi is exposed over a loopback TCP port, and Firefox has no Windows pipe transport. Windows Firefox stays on the current loopback path with `verify_windows_listener_owner`, and is documented as a browser-specific exception.
- Changing Linux or macOS behaviour.
- Protecting against an administrator or SYSTEM. Those principals can open the pipe and read the token file. The boundary is other non-admin users, remote clients, and lower-integrity processes of the same user only as far as the integrity level allows (see open questions).
- Shipping the user-facing docs and `browser_status` text. Those change only after Windows verification.

## 3. Current code this design maps to

| Current behaviour | Where | Windows design |
|---|---|---|
| Detached holder owns Chromium `--remote-debugging-pipe` on fds 3 and 4 | `src/pipe-holder.ts` spawn with `stdio: ["ignore", log_fd, log_fd, "pipe", "pipe"]` | Same holder role, but the browser side uses Windows handles (section 7) |
| Private Unix socket in a `0700` directory, `0600` socket | `pipe_holder_paths()`, `verify_strict_0700_dir()` | Named pipe created by a native helper with an explicit DACL (section 5). `pipe_holder_paths()` currently throws on `win32` |
| 32-byte random token in a `0600` file, constant-time compare, 2 s auth timeout, 4096-byte auth cap | `read_holder_token()`, holder auth loop | Same handshake and limits; token file protected by an ACL instead of mode bits (section 6) |
| One client at a time; busy reply; monotonic JSON-RPC id rewrite across client switches | holder server and `PipeCdpClient.connectPipeSocket()` in `src/cdp.ts` | Unchanged protocol, carried over the named pipe |
| Holder and browser liveness use PID plus OS start time | `is_holder_process_alive()`, `get_process_start_time()` (`Win32_Process.CreationDate` ticks on Windows) | Same rule, with the Windows start time (section 9) |
| Windows Chromium uses `--remote-debugging-port=0` and `verify_windows_listener_owner` | `src/browser.ts` launch, `src/platform_parity.ts` `describe_transport()` | Replaced only when the rollout flag is on (section 12) |
| Windows teardown uses `taskkill.exe` without a shell | `terminate_process_for_platform()` | Kept as the stop fallback |

The companion-to-holder protocol stays the existing NUL-delimited frames: the client sends `token` plus NUL, and the holder replies with a NUL-delimited JSON object (`bcmHolder: "ok"` or `"busy"`). CDP messages after that are NUL-delimited JSON, the same ASCIIZ framing Chromium uses on the debugging pipe.

## 4. Proposed shape

Two pieces:

1. **Holder process** (`dist/src/pipe-holder.js`), the same Node holder, extended for Windows. It owns the browser pipes and the client endpoint.
2. **Small native helper** (`bcm-win-pipe-helper.exe`), used only where Node cannot do the Win32 operation:
   - create the named pipe with the required security descriptor and flags;
   - create the two anonymous pipes and start the browser with only the browser ends inherited;
   - optionally create the job object.

Node's `net.createServer` can listen on `\\\\.\\pipe\\name`, but it cannot set the security this design requires. libuv calls `CreateNamedPipe` with default security attributes. The default named-pipe descriptor grants full control to LocalSystem, Administrators and the creator owner, and grants read access to Everyone and the anonymous account. Node exposes `readableAll` and `writableAll`, which only widen access. It does not expose `PIPE_REJECT_REMOTE_CLIENTS` or `FILE_FLAG_FIRST_PIPE_INSTANCE`. So the listening pipe must be created outside Node.

How the helper hands the pipe to Node, safest first:

- **Preferred (P):** the helper is the holder for the pipe endpoint only if a native Node addon is unacceptable. Otherwise the helper creates the pipe and duplicates the server handle into the holder, and the holder uses it. Node cannot adopt an arbitrary Win32 handle as a `net.Server` unless it is a libuv IPC handle, so this hand-off is uncertain.
- **Safe default (P):** the helper stays running as a narrow pipe broker. It owns the named pipe, checks the DACL path, and forwards bytes to the Node holder over the helper's stdin/stdout, which are private anonymous pipes created at spawn. The broker does not parse CDP. It only accepts one local client connection at a time and copies bytes. Authentication stays in the Node holder, so the token is never interpreted by the broker.

PowerShell or .NET could call `CreateNamedPipe`, but a long-lived PowerShell broker is a larger trusted surface and slower to start. A small C helper built with the free MSVC Build Tools or MinGW, checked in as source and built in CI, is the preferred free option (P). A prebuilt binary in the npm package needs a reproducible build and a published hash.

## 5. Pipe naming per instance

The pipe name is not a secret. Access control is the DACL and the token.

Proposed name:

`\\\\.\\pipe\\bcm-<companion_id>-<browser_key>-<launch_id>`

- `companion_id` and `browser_key` are sanitised the same way as `pipe_holder_paths()`: keep `[A-Za-z0-9._-]`, replace anything else with `_`.
- `launch_id` is 128 bits of randomness, hex, generated by the holder for each browser launch. It stops a stale name from being confused with a new launch, and makes guessing a live name impractical. It is stored in the holder marker next to the token path, not treated as authentication.
- The name contains no token.

The marker records the pipe name, holder PID, holder start time, browser PID, browser start time, companion id and token path, as the Unix marker does today.

## 6. Owner-only DACL

The helper creates the pipe with `CreateNamedPipeW` and an explicit `SECURITY_ATTRIBUTES`:

- `PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED`
- `PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS`
- `nMaxInstances = 1`, so a second server instance cannot be added beside ours. Combined with `FILE_FLAG_FIRST_PIPE_INSTANCE`, creation fails if the name already exists. A failed create is fatal for that launch. The holder does not fall back to a TCP port.

DACL, as SDDL (P), using the current user SID:

`D:P(A;;GA;;;<current_user_sid>)(A;;GA;;;SY)(D;;GA;;;NU)(D;;GA;;;AN)`

- Allow generic all to the current user SID and to SYSTEM (`SY`).
- Deny generic all to NETWORK (`NU`, S-1-5-2) and ANONYMOUS (`AN`).
- Protected (`P`), so inherited ACEs are not added.
- No Everyone, Users, Authenticated Users, or Administrators allow ACE. Administrators and SYSTEM can still take ownership; that is accepted (section 2).

The helper reads the security descriptor back with `GetSecurityInfo` after creation and refuses to serve if the DACL is not exactly this set. It also checks `GetNamedPipeClientProcessId` is not required for auth; the token is the client check. Optional hardening (P): reject a client whose integrity level is below the holder's, using the client PID. Default is to rely on the DACL plus token until that check is verified.

Directory for the marker and token: `%LOCALAPPDATA%\\browser-companion-mcp\\<companion_id>\\<browser_key>\\`. The helper or holder sets the directory DACL to the same owner-only set, and refuses to use the directory if it is a reparse point or the DACL is wider.

## 7. Per-instance bearer token

- 32 random bytes, hex, generated by the holder, same as today (`crypto.randomBytes(32)`).
- Stored in `cdp.token` in the per-instance directory above.
- File ACL: current user and SYSTEM only, no inheritance from a wider parent. Written to a temporary file in the same directory and renamed, matching the current write pattern.
- The companion reads the token only after checking the file is a regular file, not a reparse point, owned by the current user, and ACL-restricted.
- Handshake: first frame is the token plus NUL. Compare in constant time. Wrong token, timeout (2 s) or oversized auth frame (4096 bytes) closes the connection and sends no detail.
- One authenticated client at a time. A second authenticated client gets `bcmHolder: "busy"`.
- Rotation: a new token is generated for each holder start, which is each browser launch. The token is not rotated while that holder lives, because a restarted companion must reconnect with the stored token. Stopping the browser deletes the token file. A companion restart does not rotate it.
- The token is never placed on a command line, in the pipe name, in logs, or in `browser_status`.

## 8. Handle inheritance

Chromium on Windows does not use fds 3 and 4. Current Chromium source shows:

- `--remote-debugging-pipe` enables the pipe transport. On POSIX the browser reads fd 3 and writes fd 4.
- On Windows the handle numbers are passed with `--remote-debugging-io-pipes=<read>,<write>`, two inherited handles written as unsigned integers. The first is the pipe the browser reads commands from; the second is the pipe it writes responses to.
- `content/browser/devtools/devtools_agent_host_impl.cc` adopts those handles only when `GetFileType` says each is a pipe, then maps them with `_open_osfhandle`.
- Chromedriver's `chrome/test/chromedriver/net/pipe_builder.cc` creates the pipes with `CreatePipe`, passes the decimal handle values in that switch, and lists only those handles in `handles_to_inherit`. Inherited handles keep the same numeric value in the child.
- The messages remain NUL-delimited JSON.

Uncertainty: this is confirmed in Chromium source, and a chromedp note says Google Chrome 154 and Microsoft Edge 154 accept the switch. It is not yet confirmed on the Brave, Chrome, Edge, Vivaldi and Opera builds installed for testing, or on older versions. If a browser ignores the switch, it may start without a debugging pipe, or fall back to opening a port if a port flag is also present. The launch must not pass `--remote-debugging-port`. After launch, the holder checks that the debugging pipe answers, and the Windows verification checks that the browser PID has no listening TCP port. If the pipe does not come up, the launch fails closed.

Node `child_process.spawn` on Windows cannot pass extra inherited handles beyond stdin, stdout and stderr. That is why the native helper starts the browser:

1. `CreatePipe` twice, anonymous pipes.
2. Mark only the two browser ends inheritable. Clear inheritance on the holder ends.
3. `STARTUPINFOEXW` with `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` containing exactly those two handles.
4. `CreateProcessW` with `bInheritHandles = TRUE`.
5. Pass `--remote-debugging-pipe --remote-debugging-io-pipes=<read_handle>,<write_handle>`.
6. Close the browser ends in the helper after the process starts.
7. Give the holder ends to the Node holder through the helper's private stdio bridge, or duplicate them into the holder if that hand-off is proven.

The helper must not inherit or pass any other handle.

## 9. Detached survival across companion restarts

- The holder is started detached, as today, and keeps the browser pipes open after the companion exits.
- The companion disconnect only drops the client connection. The holder stays up and accepts the next companion that presents the token.
- A job object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` must not be tied to the companion process, because closing it would kill the browser on companion exit. If a job object is used, the holder owns it, so a holder crash closes the job and stops the browser. Default (P): holder owns the job; companion exit does not close it.
- Explicit stop asks the holder to shut down over the authenticated pipe, then uses `taskkill /T` on the recorded browser PID only if the start time still matches.

## 10. Holder liveness and PID reuse

Reuse the existing rule in `is_holder_process_alive()`:

- The recorded holder PID must be alive.
- Its Windows start time (`Win32_Process.CreationDate` ticks, already read by `get_process_start_time()`) must equal the recorded `holder_start_time`.
- When the command line is readable, it must be this holder for the expected companion id and browser key.
- Stale pipe state, marker and token are removed only after the recorded holder is proven gone (dead, or start time mismatch).
- A missing start time fails closed: do not treat the PID as ours, and do not kill it.

The same PID-plus-start-time check applies before `taskkill` of the browser.

## 11. Threat model (STRIDE-lite)

| Threat | Example | Mitigation |
|---|---|---|
| Spoofing | Another process creates the pipe name first and waits for the companion | `FILE_FLAG_FIRST_PIPE_INSTANCE`; launch fails if the name exists; 128-bit `launch_id` |
| Spoofing | A client connects without the token | Token handshake, constant-time compare, close on failure |
| Tampering | Another user or remote client opens the pipe | Owner-only DACL, deny NETWORK and ANONYMOUS, `PIPE_REJECT_REMOTE_CLIENTS` |
| Tampering | A delayed reply from a previous client reaches a new client | Existing monotonic id rewrite and epoch change on client switch |
| Repudiation | Not a goal for a local control channel | No audit log of CDP traffic, because it can contain page data |
| Information disclosure | Token or CDP data readable by other users | Token file ACL; pipe DACL; token never logged |
| Information disclosure | Node default pipe ACL lets Everyone read | Do not listen with Node's default named pipe |
| Denial of service | A local process connects and holds the single instance | Auth timeout; unauthenticated connection is dropped; one client limit |
| Denial of service | Squatter occupies the name | First-instance flag fails the launch closed rather than attaching to the squatter |
| Elevation of privilege | Browser debugging pipe inherited by an unrelated child | Handle list limited to the two browser pipe ends |
| Elevation of privilege | PID reuse causes the companion to trust or kill the wrong process | Start-time check before reuse or kill |

Same-user malware that can read the current user's files can read the token. That is the same limit as the `0600` token on Linux. The design removes the unauthenticated loopback port; it does not isolate processes of the same user from each other beyond the token and the pipe DACL.

## 12. Failure modes and fail-closed behaviour

| Failure | Behaviour |
|---|---|
| Helper missing, or pipe create fails | Do not launch the browser on a debugging port. Return an error that names the missing helper. |
| Pipe name already exists | Fail the launch. Do not connect to the existing pipe. |
| DACL read-back does not match | Close the pipe and fail the launch. |
| Browser does not answer on the debugging pipe | Stop the launched browser if its start time matches, and fail. |
| Token file missing, reparse point, or ACL too wide | Refuse to attach. |
| Token mismatch, auth timeout, oversized auth frame | Drop the connection. |
| Second client while one is attached | Reply busy and close the second client. |
| Holder PID reused | Treat as not ours. Do not attach and do not kill. |
| Flag off | Keep today's Windows loopback port behaviour. |

There is no automatic fallback from the named-pipe holder to `--remote-debugging-port`.

## 13. Rollout behind a flag

- New flag (P): `--windows-pipe-holder`, environment `BCM_WINDOWS_PIPE_HOLDER=1`. Default off until Windows verification and security review pass.
- The flag has no effect on Linux, macOS, or Firefox.
- `--cdp-port` / `BCM_CDP_PORT` keeps explicit port mode and wins over the new flag.
- When the flag is on and the holder cannot start, the launch fails. It does not silently use the port.
- After verification, a later change may make the holder the Windows default. That default change is not part of this design approval.

## 14. Test plan

### Unit tests on the shared Linux box, with mocks

These do not need Windows. Inject the platform and the helper runner.

- Pipe name builder: sanitises companion id and browser key, appends a 128-bit launch id, never includes the token, rejects an empty companion id.
- SDDL builder: current user SID plus SYSTEM allow, NETWORK and ANONYMOUS deny, protected DACL, no Everyone.
- Flag parsing: default off; on only for the explicit flag or `BCM_WINDOWS_PIPE_HOLDER=1`; ignored off Windows; explicit CDP port wins.
- Fail-closed launch: helper failure, name collision, and DACL mismatch do not add `--remote-debugging-port`.
- Token file checks: reject a simulated reparse point and a wider ACL; accept the owner-only ACL.
- Handshake rules reused from the current holder: wrong token closes, oversized auth frame closes, second client is busy.
- Liveness: PID alive but start time differs is not ours; missing start time is not ours.
- `describe_transport()` text stays unchanged while the flag is off.

### Windows verification for Main Grok Bot

Run on the shared Windows test machine through Main Grok Bot, with ai-room and ai-build-lock. Plain commands, no encoding. These are for the later implementation; this design branch has nothing to run on Windows yet.

```text
ai-build-lock run --who grok -- cmd /c "node --version && npm --version"
ai-build-lock run --who grok -- cmd /c "npm ci && npm run build"
ai-build-lock run --who grok -- cmd /c "node --test dist/test/*.test.js"
```

After a Chromium-family launch with the flag on, record the browser PID from `browser_status`, then:

```text
netstat -ano -p tcp
```

Pass: no listening TCP row belongs to that browser PID.

Pipe and ACL checks, after implementation exposes the pipe name in the marker (the name is not a secret):

```text
powershell -NoProfile -Command "Get-ChildItem \\.\pipe\ | Where-Object { $_.Name -like 'bcm-*' } | Select-Object -ExpandProperty Name"
```

```text
icacls "%LOCALAPPDATA%\browser-companion-mcp"
```

Pass: the directory and token file grant access only to the current user and SYSTEM.

Negative checks:

- Start a second holder launch that tries to create the same pipe name. Pass: creation fails and no TCP debugging port appears.
- From another local user account, try to open the pipe and read `cdp.token`. Pass: access denied.
- Connect to the pipe and send a wrong token. Pass: connection closes, and a correct token from the owning companion still works afterwards.
- Restart the companion while the browser stays open, then reconnect. Pass: the same browser PID is reused, and windows survive.
- Stop the browser. Pass: holder, helper and browser exit, and the token file is removed. If the holder does not exit, `taskkill /T /PID <browser_pid>` is used only after the start time matches.
- Repeat the zero-port check for Brave, Chrome and Edge.
- Firefox on Windows: confirm it still uses the documented loopback exception, and that `verify_windows_listener_owner` still runs.

## 15. Open questions

- (P) Helper delivery: build a small C helper in CI and ship the binary with a published SHA-256. Safe default: do not enable the flag if the helper or its hash is missing.
- (P) Node hand-off: keep the helper as a byte broker on private stdio, rather than trying to pass a Win32 pipe handle into `net.Server`. Safe default: broker design.
- (P) Low-integrity clients of the same user: add an integrity-level check only after it is tested. Safe default: DACL plus token, and document that same-user code can read the token file.
- (P) Job object: holder owns `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`. Safe default: do not attach the job to the companion, so a companion restart does not kill the browser.
- (P) Flag name: `--windows-pipe-holder` and `BCM_WINDOWS_PIPE_HOLDER`. Safe default: off.
- (P) Browser versions: confirm `--remote-debugging-io-pipes` on the installed Brave, Chrome, Edge, Vivaldi and Opera builds. Safe default: if the pipe handshake fails, fail the launch and leave the flag off for that browser.
- (P) SYSTEM in the allow list: included because this ticket asks for current user plus SYSTEM. Safe default: include SYSTEM, and do not add Administrators.

## 16. Later documentation

After implementation and Windows verification, update `README.md`, `docs/HELP.md`, `docs/INTEGRATION.md`, `docs/index.html`, and the `browser_status` `transportDiagnostic` text. Until then those pages keep describing the Windows loopback port.
