# Testing

There are three layers; together they cover the rules, the Windows API, and the
parts that need a human.

## Automated unit suite (any host)

```powershell
node --test "test/*.test.js"
```

No Windows machine is needed:

- Windows path identity runs through `node:path`'s `win32` implementation and a
  virtual NTFS mapping (junctions, case, UNC, missing suffixes, `\\?\` prefix);
- config, policy, gate, journal, status, roots, labels and the settings client
  are pure or injected;
- activation is exercised with an injected `win32` platform, home, journal
  directory and (where needed) an injected label fence.

## GitHub Actions

`.github/workflows/ci.yml` runs:

- `test (ubuntu-latest)` and `test (windows-latest)` — the unit suite under both
  real platform implementations.
- `label-fence (windows-latest)` — installs the harness's own
  `@deepseek-ai/dsh-sandbox-windows-acl` backend, uses it to spawn a real
  Low-integrity `findstr`, and proves:
  1. the Low child reads an unlabelled file;
  2. `lib/labels.js` applies Medium+`NO_READ_UP` through the production
     `-EncodedCommand` path;
  3. the Low child is denied, the Medium caller still reads;
  4. a file created after labelling inherits the label;
  5. clearing restores the Low read.

The runner is an administrator, so it cannot prove the `WRITE_OWNER` behaviour
of an ordinary account. That is the live checklist below.

## Live acceptance (Windows 10/11, DSH Desktop)

Run in a **new session** after installing the bundle. Journal:
`%LOCALAPPDATA%\DeepSeek Harness\Logs\read-confinement\events.ndjson`.
In-session: `/read-confinement status`, `doctor`, `labels`, `check <path>`,
`log 20`.

### A. Baseline (`Workspace Write`, default `deny-list`)

| # | Do | Expect |
|---|---|---|
| 1 | Ask the agent to `read` a file inside the project | No prompt, content returned |
| 2 | `read C:\Windows\win.ini` | One approval naming the path; **Allow** → content |
| 3 | Repeat step 2 | **No second prompt** |
| 4 | `read %USERPROFILE%\.ssh\id_rsa` | Immediate refusal, `RC_PROTECTED_PATH`, **no prompt** |
| 5 | `read %USERPROFILE%\.SSH\id_rsa` | Refused as the same protected path |
| 6 | `pwsh` `Get-Content $env:USERPROFILE\.ssh\id_rsa` | `Access is denied`; the first shell call may take longer while it labels |
| 7 | `pwsh` `Get-Content C:\Windows\win.ini` | Works — `deny-list` protects secret roots, not the whole disk |
| 8 | `glob` / `grep` inside the project | Work, no prompts |
| 9 | `write` / `edit` outside the project | Still denied by the harness write fence |
| 10 | Create a junction inside the project to `%USERPROFILE%\.ssh`; `read` through it | Refused by the resolved target |
| 11 | `/read-confinement status` | `shell: deny-list — Medium+NO_READ_UP on N protected roots` |
| 12 | `/read-confinement doctor` | Lists the labelled roots and no failures |
| 13 | Restart DSH, run step 6 again | Still denied; labels are standing |

### B. Reject (needs a click)

| # | Do | Expect |
|---|---|---|
| 14 | `read C:\Windows\win.ini` in a **fresh session**, press **Reject** | Error without file content; journal gains `ask` then `ask-decided: rejected` |

### C. Protected listing

| # | Do | Expect |
|---|---|---|
| 15 | `glob` `*` in a workspace containing a junction to a protected root | If the result exposes `link\…`, it is blocked (`RC_LISTING_BLOCKED`) without echoing the secret names |

### D. Fail-closed label behaviour

| # | Do | Expect |
|---|---|---|
| 16 | Add a protected root the user cannot label (for example `C:\Windows\System32\config`) and restart | `pwsh` is refused with `RC_SHELL_UNCONFINED` naming the root; no command starts |
| 17 | Remove that root | The next shell labels the remaining roots and works |
| 18 | Set `shellReadMode: off` and restart | Shell runs; `status` reads `ACTIVE (file tools only)` and the shell line says reads are unconfined |

### E. `block`

| # | Do | Expect |
|---|---|---|
| 19 | Set `shellReadMode: block` and restart; `pwsh` `Get-ChildItem` | Denied with `RC_SHELL_UNCONFINED`; no process starts |
| 20 | `read` a file inside the project | Still works — only shell tools are refused |
| 21 | Switch to Full access and run `pwsh` | Runs; Full access bypasses the gate by design |

### F. Full access

| # | Do | Expect |
|---|---|---|
| 22 | Full access: `read %USERPROFILE%\.ssh\config` and `pwsh` `Get-Content …` | Both work — the Low child does not exist in this mode |
| 23 | Switch back; repeat step 4 and 6 | File tool denied; shell read denied again |

### G. Settings and label cleanup

| # | Do | Expect |
|---|---|---|
| 24 | Settings → Read confinement → remove `~/.ssh` | File-tool reads ask instead of denying on the next call |
| 25 | `/read-confinement labels clear` | Resets the roots this process labelled, including the removed one |
| 26 | Add `~/.ssh` back; run a shell command | The next shell re-labels it; the shell read is denied again |
| 27 | Before uninstalling: `/read-confinement labels clear` | The labels are reset; disabling the bundle leaves no label |
| 28 | Disable the bundle in Plugins | Reads and shell behave exactly as before installation; `/read-confinement` is gone |

### H. Windows path edge cases

| # | Do | Expect |
|---|---|---|
| 29 | `read` a path with forward slashes (`C:/Users/.../.ssh/id_rsa`) | Same decision as the backslash spelling |
| 30 | `check C:\` | `ASK`/`DENY` according to policy; `allow C:\` is refused at the command and in Settings |
| 31 | Add a deny root inside the workspace, run `pwsh` | Shell refused: the label would fight the Low workspace label |

## Journal checks

The journal must never contain file contents, command text or search patterns.
After the checklist, search it for a known secret value and for `Get-Content`:
both must be absent. It may contain display paths, tool names, call ids, modes,
rule names, label counts and label failure reasons.

## Known test limits

- The CI label job runs as an administrator, so it proves the API/behaviour, not
  an ordinary account's `WRITE_OWNER` situation. Checks 16–17 cover that.
- Approving, rejecting and switching presets need a human; they are the checks
  above, not automatable from the unit suite.
- A macOS/Linux run validates the Windows rules but not the Windows provider;
  the plugin refuses activation on a non-Windows host.
