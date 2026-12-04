# Workspace-only reads on Windows

The agent keeps working freely inside the project folder. Reading a file outside
it needs explicit approval, and a list of secret roots can never be read through
a file tool. This document is the reference; [WINDOWS-SHELL.md](WINDOWS-SHELL.md)
explains why the process layer stops at "refuse the shell" instead of filtering
what it reads.

## What changes

| Situation | Behaviour |
|---|---|
| Read inside the workspace | Unchanged, no prompts |
| Read outside the workspace | One approval prompt showing the path; the same file is remembered for the rest of the session |
| Read a protected root | Refused immediately, without a prompt |
| Read through a junction, symlink or a different case | Decided by the resolved target, case-insensitively |
| Shell command reading a protected root | `shellReadMode: off` allows it and records the gap; `shellReadMode: block` refuses the shell tool |
| Session in Full access | Nothing is confined |

The effective mode is read from the session's sandbox policy, never from tool
arguments, so a call cannot widen its own permissions.

## Gate coverage

Registered on `tools/pre-execute` and `tools/post-execute` with `prepend: true`.
The listener calls the downstream policy first and may only narrow its decision,
never widen it.

| Tool | Field | Intent |
|---|---|---|
| `read`, `read_image` | `file_path` | read |
| `glob`, `grep` | `path` (defaults to the working directory) | listing |
| `write`, `edit` | `file_path` | write |
| `str_replace_editor` | `path` — `view` is read, everything else write | read/write |
| `apply_patch` | `*** Add/Update/Delete File:` and `*** Move to:` headers | write |
| `pwsh`, `bash`, `powershell`, `shell`, `terminal` | none (pathless) | shell — refused only under `block` |
| `skill`, `job_*`, `web_*`, `subagent`, `workflow`, session channels | none (pathless) | not gated by this bundle |

A write-intent path outside every root is left to the harness write fence; only
the protected roots stop it here. An unknown tool is allowed and journaled as a
`coverage-gap`; `strictUnknownTools: true` turns it into a refusal. An
`apply_patch` body without the documented begin/end markers is refused instead of
being guessed at.

After a listing call, the result is checked: if the approved search root returns
a path that resolves into a protected root (through a junction, for example),
the result is blocked with `RC_LISTING_BLOCKED` and no path names are echoed.
More than 500 listed paths are blocked rather than filtered.

## Path identity on Windows

`startsWith` on raw strings is not containment and NTFS is case-insensitive, so
every comparison runs on a canonical identity:

1. the argument is resolved against the session working directory
   (`C:\...`, `\\server\share\...`, a relative path, either separator);
2. `~`, `~/` and `~\` expand to the user profile;
3. `fs.realpathSync.native` resolves junctions, symlinks and the on-disk case;
   when the target does not exist yet, the nearest existing ancestor is resolved
   and the missing suffix is re-attached;
4. the Win32 `\\?\` extended-length prefix is removed;
5. the result is NFC-normalized and case-folded for comparison.

Containment is segment-aware: `C:\work-evil` is not under `C:\work`, and a UNC
share is not confused with a longer share name. A drive root (`C:\`) or a UNC
share root (`\\server\share`) as a **readable** root is refused, because it
disables the boundary; it is allowed as a protected root.

Residual limits: NTFS short (8.3) aliases and hard links are file-object
aliases, not path aliases. `realpathSync.native` returns the long canonical name
for existing objects, which covers the normal short-name case, but a hard link
inside the workspace remains a second name for the same bytes. The deny-root
check sees the path the tool was given.

## Settings reference

All settings live in the bundle row (`Read confinement` in the plugin list) and
are edited in `cordis.patch.yml`, except the two root lists, which the Settings
page edits live.

| Key | Default | Meaning |
|---|---|---|
| `fenceModes` | `[read-only, workspace-write]` | Session modes in which file-tool reads are confined |
| `outsideAction` | `ask` | `ask` for approval, or `deny` for a hard refusal |
| `readRoots` | install directory | Extra roots that are always readable |
| `denyRoots` | SSH, `.dsh`, cloud credentials, Windows Credential Manager, … | Roots that are always denied, before every allow |
| `allowTempRoots` | `true` | Let the agent read `%TEMP%` without approval |
| `shellReadMode` | `off` | `off` states the gap; `block` refuses shell tools in fenced modes |
| `strictUnknownTools` | `false` | Deny tools that have no path declaration |
| `sessionGrant` | `true` | Remember one approved file until the session ends |
| `diagnostics` | `false` | Also journal the calls that were allowed |

The default protected roots on Windows:

```
~/.ssh  ~/.dsh  ~/.aws  ~/.azure  ~/.config/gcloud  ~/.config/gh  ~/.config/op
~/.kube  ~/.gnupg  ~/.docker  ~/.netrc  ~/_netrc  ~/.npmrc  ~/.pypirc
~/.git-credentials  ~/.password-store
~/AppData/Roaming/gcloud  ~/AppData/Roaming/gnupg  ~/AppData/Roaming/GitHub CLI
~/AppData/Roaming/Microsoft/Credentials  ~/AppData/Local/Microsoft/Credentials
~/AppData/Roaming/Microsoft/Vault  ~/AppData/Local/Microsoft/Vault
~/AppData/Roaming/Microsoft/Protect
```

`$DSH_HOME`, when set to a non-default directory, is appended automatically.
An explicit `denyRoots` list replaces the defaults entirely.

## Settings page and commands

The page lists both root lists, lets you add or remove roots, and shows the
effective defaults when the stored list is empty. It applies changes to the next
decision without a restart. It also carries a short note about the shell gap.

Commands:

```
/read-confinement status
/read-confinement doctor
/read-confinement log [n]
/read-confinement check <path>
/read-confinement list
/read-confinement allow <path>
/read-confinement deny <path>
/read-confinement remove <path>
```

`allow`/`deny`/`remove` persist through the profile config editor. `check`
answers what would happen to one path under the current session's mode. `doctor`
prints the gate, provider, shell posture, journal health and temp roots.

## Journal

`%LOCALAPPDATA%\DeepSeek Harness\Logs\read-confinement\events.ndjson` (falling
back to the profile directory). Override the root with an absolute
`DSH_READ_CONFINEMENT_JOURNAL_DIR`.

It records activation, the shell posture, configuration warnings, approvals,
refusals, blocked listings and coverage gaps. It never contains file contents,
command text, search patterns or arguments, and rotates to `.1` at the next activation once it exceeds 1 MiB. A
failed write degrades the journal and is reported once; the gate keeps working.

## Known limits

- **Process reads are not confined.** `off` leaves the shell as a complete
  bypass; `block` removes shell access in fenced modes. See
  [WINDOWS-SHELL.md](WINDOWS-SHELL.md) for the mechanism analysis.
- A human terminal, an already-running background job, or a shell call made in
  Full access is outside this bundle.
- Tools without a declared path argument are trusted unless
  `strictUnknownTools` is on.
- Environment secrets, network exfiltration and a narrow junction race between
  the path check and the open are out of scope.
- Windows ACLs can grant another user or an AppContainer access to a protected
  root; this bundle gates the agent's tools, it does not audit the machine.
- A workspace that is the user profile, a volume root, or a parent of the
  profile makes the workspace half of the fence a no-op. The gate journals a
  `workspace-contains-home` warning once per session instead of pretending
  otherwise.

## Diagnostics

`status` is the one-screen truth: it says `ACTIVE (file tools only)` unless
`shellReadMode` is `block`, and it always prints the process-read gap. `doctor`
adds the provider name, journal health and temp roots. The journal is the
after-the-fact record; `log 20` shows its tail in-session.
