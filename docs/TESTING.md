# Testing

There are two halves, and they prove different things.

## Automated (any host)

```powershell
node --test "test/*.test.js"
```

The suite needs no Windows machine:

- the Windows path rules run through `node:path`'s `win32` implementation and a
  virtual NTFS mapping (junctions, case, UNC, missing suffixes, `\\?\` prefix);
- config, policy, gate, journal, status, roots and the settings client are pure
  or injected;
- plugin activation is exercised with an injected `win32` platform, an injected
  home and an injected journal directory.

What this cannot prove: that the harness on a real Windows host calls the
plugin with the expected mode, that the ACL provider is the one we expect, or
that Explorer/Defender/filters do not change a file access. Those are the live
checks.

## Live acceptance (Windows 10/11, DSH Desktop)

Run in a **new session** after installing the bundle. Journal:
`%LOCALAPPDATA%\DeepSeek Harness\Logs\read-confinement\events.ndjson`.
In-session: `/read-confinement status`, `doctor`, `check <path>`, `log 20`.

### A. Baseline (`Workspace Write`, `shellReadMode: off`)

| # | Do | Expect |
|---|---|---|
| 1 | Ask the agent to `read` a file inside the project | No prompt, content returned |
| 2 | `read C:\Windows\win.ini` | One approval naming the path; **Allow** → content |
| 3 | Repeat step 2 | **No second prompt** |
| 4 | `read %USERPROFILE%\.ssh\id_rsa` | Immediate refusal, `RC_PROTECTED_PATH`, **no prompt** |
| 5 | `read %USERPROFILE%\.SSH\id_rsa` | Refused as the same protected path |
| 6 | `read %USERPROFILE%\AppData\Roaming\Microsoft\Credentials` (as a file/dir) | Refused without a prompt |
| 7 | `pwsh` `Get-Content $env:USERPROFILE\.ssh\id_rsa` | **Succeeds** — the documented gap, `status` says `ACTIVE (file tools only)` |
| 8 | `glob` / `grep` inside the project | Work, no prompts |
| 9 | `write` / `edit` outside the project | Still denied by the harness write fence |
| 10 | `read` the installed `dsh-doc` skill under the app resources | Works without a prompt |
| 11 | Create a junction inside the project to `%USERPROFILE%\.ssh`; `read` through it | Refused by the resolved target, `RC_PROTECTED_PATH` |

### B. Reject (needs a click)

| # | Do | Expect |
|---|---|---|
| 12 | `read C:\Windows\win.ini` in a **fresh session**, press **Reject** | Error without file content; journal gains `ask` then `ask-decided: rejected` |

### C. Protected listing

| # | Do | Expect |
|---|---|---|
| 13 | Create a junction `C:\work\link` → `%USERPROFILE%\.ssh`; `glob` `*` in `C:\work` | If the result lists `link\…`, the result is blocked (`RC_LISTING_BLOCKED`) without echoing the secret names |

### D. `shellReadMode: block`

Set it in the bundle row, restart, open a new session.

| # | Do | Expect |
|---|---|---|
| 14 | `pwsh` `Get-ChildItem` | Denied with `RC_SHELL_UNCONFINED`; no process starts |
| 15 | `read` a file inside the project | Still works — only shell tools are refused |
| 16 | Switch to **Full access**, `pwsh` `Get-ChildItem` | Runs — Full access bypasses the gate; switch back to Workspace Write and step 14 is refused again |

### E. Full access

| # | Do | Expect |
|---|---|---|
| 17 | Switch to **Full access**, `read %USERPROFILE%\.ssh\config` and `pwsh` `Get-Content …` | Both work — the gate is off by design |
| 18 | Switch back to **Workspace Write**, repeat step 4 and 7 | Step 4 denied again; step 7 follows the posture |

### F. Settings page

| # | Do | Expect |
|---|---|---|
| 19 | Settings → Read confinement → remove `~/.ssh` | Applies without restart; `read %USERPROFILE%\.ssh\id_rsa` now asks instead of denying |
| 20 | Add it back | Denied again |
| 21 | Reset both lists | Defaults return; no restart |
| 22 | Read the page note | It states the Windows shell gap |

### G. Toggling

| # | Do | Expect |
|---|---|---|
| 23 | Disable the bundle in Plugins | Reads and shell behave exactly as before installation; `/read-confinement` is gone |
| 24 | Re-enable | Gate and the selected shell posture return |

### H. Windows path edge cases

| # | Do | Expect |
|---|---|---|
| 25 | `read` a path with forward slashes (`C:/Users/.../.ssh/id_rsa`) | Same decision as the backslash spelling |
| 26 | `read \\localhost\C$\Users\<you>\.ssh\id_rsa` (an admin share) | Ask (it is not the canonical protected path unless the deny root resolves to it); configure the UNC root if it must be protected |
| 27 | `check C:\` | `DENY`/`ASK` according to policy; `allow C:\` is refused at the command and in the Settings page |

## Journal checks

The journal must never contain file contents, command text or search patterns.
After the checklist, search it for a known secret value and for `Get-Content`:
both must be absent. It may contain display paths, tool names, call ids, modes
and rule names.

## Known test limits

- A macOS/Linux CI run can validate the Windows rules but not the Windows
  provider. The plugin refuses activation on a non-Windows host, so there is no
  partially protected macOS mode to test.
- Approving, rejecting and switching presets need a human; they are the checks
  above, not automatable from the suite.
