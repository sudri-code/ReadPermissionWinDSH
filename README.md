# ReadPermissionWinDSH

Read confinement for **DeepSeek Harness on Windows**.

The harness already blocks writes outside the workspace. Reading is open: any
path the user can read can be read through a file tool. This bundle adds the
missing half for the model's file tools:

- **`read`, `read_image`, `glob`, `grep`** are decided on `tools/pre-execute`.
  A path outside the session workspace asks once; a protected root is refused
  without a prompt.
- **Write-shaped tools** (`write`, `edit`, `str_replace_editor`, `apply_patch`)
  still defer to the harness write fence, except that a protected root is
  refused even for them.
- **`danger-full-access`** sessions are untouched.
- The effective mode always comes from `ctx.sandboxPolicy`, never from tool
  arguments, so a call cannot widen its own permissions.

## Windows has no process-read fence here

This is the part to read before installing.

macOS gets a kernel read fence by appending rules to a Seatbelt profile. Windows
does not have that seam in this harness: the shipped
[`@deepseek-ai/dsh-sandbox-windows-acl`](https://github.com/deepseek-ai/deepseek-harness/tree/master/packages/sandbox/sandbox-windows-acl)
backend creates a **`WRITE_RESTRICTED` token**, whose second access check covers
writes only. A confined PowerShell command can read any file the user can read.
Appending anything to its argv cannot change that.

So this bundle offers two honest shell postures instead of a fake fence:

| `shellReadMode` | Behaviour | When to choose it |
|---|---|---|
| `off` (default) | The shell runs untouched. Activation, `status`, `doctor`, the Settings page and the journal all say that protected roots are readable from a shell command. | Daily development where PowerShell must keep working. |
| `block` | In `read-only` and `workspace-write` sessions, `pwsh`/`bash`/`terminal` tool calls are refused with `RC_SHELL_UNCONFINED`. The bypass is closed by removing it, not by pretending to inspect commands. | A secret must not be reachable by the agent at all. |

`deny-list` and `allow-list` are macOS-only and are rejected on Windows with an
explanation. The full engineering analysis — why the write-restricted token
cannot be turned into a read fence, and what a real one would require — is in
[docs/WINDOWS-SHELL.md](docs/WINDOWS-SHELL.md).

## What you get

| Situation | Behaviour |
|---|---|
| Read inside the workspace | No prompt |
| Read outside the workspace | One approval prompt naming the path; the same file is remembered for the rest of the session |
| Read a protected root (`%USERPROFILE%\.ssh`, `.dsh`, `.aws`, Windows Credential Manager, …) | Refused immediately, without a prompt |
| Read through a junction or symlink | Decided by the resolved target |
| Read with a differently-cased spelling | Decided case-insensitively, like NTFS |
| Shell command reading a protected root | Depends on `shellReadMode`: allowed (`off`) or the tool is refused (`block`) |
| Session in Full access | Nothing is confined |

## Install

```powershell
# from this directory
dsh --profile desktop
# then Plugins -> Add plugin -> this directory
```

With the plugin manager tool, install this directory as a bundle. The bundle
inserts its own row (`read-confinement`); it overrides no shipped row, so
disabling the bundle restores the previous behaviour exactly.

## Configure

Edit the bundle row's `config` in `cordis.patch.yml`:

```yaml
- id: read-confinement
  config:
    outsideAction: ask          # or deny
    readRoots: ['D:\shared']    # always readable
    denyRoots: ['~/.ssh']       # always denied, before any allow rule
    shellReadMode: off          # off | block
```

Full reference: [docs/DETAIL.md](docs/DETAIL.md).

## Verify on Windows

1. `read` a file inside the project — no prompt.
2. `read C:\Windows\win.ini` — one approval prompt naming the path.
3. Repeat step 2 — no second prompt.
4. `read %USERPROFILE%\.ssh\id_rsa` — refused with `RC_PROTECTED_PATH`, no prompt.
5. With `shellReadMode: off`, `pwsh` `Get-Content $env:USERPROFILE\.ssh\id_rsa`
   succeeds — that is the documented gap, not a bug.
6. Switch to `shellReadMode: block`; the same call is refused with
   `RC_SHELL_UNCONFINED`, and Full access runs it again.
7. In Full access, everything behaves as before.

The journal at `%LOCALAPPDATA%\DeepSeek Harness\Logs\read-confinement\events.ndjson`
records what the gate decided and why. It never contains file contents, command
text or search patterns.

## Tests

```powershell
node --test "test/*.test.js"
```

The suite runs on any OS: the Windows path rules are exercised through
`node:path`'s `win32` implementation and a virtual NTFS mapping, and the plugin
activation is exercised with an injected `win32` platform. That is not a
substitute for the live checks above on a real Windows host; the split is stated
in [docs/TESTING.md](docs/TESTING.md).

## Limits

- **Shell reads are not confined** (see above). With `off`, the shell is a
  complete bypass around the protected roots. With `block`, the agent cannot use
  the shell in fenced modes at all; that is the price of closing the bypass.
- A human terminal, a job started before the plugin was enabled, or a shell call
  made in Full access is outside this bundle's control.
- Tools without a declared path argument are trusted by default;
  `strictUnknownTools` turns that into a refusal.
- Environment secrets, network exfiltration, and a narrow junction race between
  the path check and the open are out of scope, the same as on macOS.
- Windows ACLs can grant a second user or AppContainer access to a protected
  root. This bundle gates the agent's tools, it does not audit the machine.
- Case-insensitive decisions use case folding, not the NTFS upcase table. An
  exotic locale can therefore fold two distinct names together; the fail-closed
  direction is the deny root.

## Settings page

The bundle ships a client half, so it adds a **Read confinement** section to
Settings: both root lists, editable, applied live (the lists are volatile
configuration, no restart). The section also states the shell gap in the page
itself. The slash commands remain as the scriptable equivalent.

## Acceptance

The automated suite covers the gate, the policy, Windows path identity, the
config, the journal, the shell posture and the bundle wiring. The checks that
need a human on a Windows host are listed in [docs/TESTING.md](docs/TESTING.md).

## Repository

<https://github.com/sudri-code/ReadPermissionWinDSH>
