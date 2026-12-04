# Workspace-only reads on Windows

The agent keeps working freely inside the project folder. Reading a file outside
it needs explicit approval, a list of secret roots can never be read through a
file tool, and the low-integrity shell child is denied those roots by the
kernel. This document is the reference; [WINDOWS-SHELL.md](WINDOWS-SHELL.md)
records the mechanism analysis behind the label fence.

## What changes

| Situation | Behaviour |
|---|---|
| Read inside the workspace | Unchanged, no prompts |
| Read outside the workspace | One approval prompt showing the path; the same file is remembered for the rest of the session |
| Read a protected root | Refused immediately, without a prompt |
| Read through a junction, symlink or a different case | Decided by the resolved target, case-insensitively |
| Shell command reading a protected root | Denied by the kernel for the Low-integrity child (`deny-list`); the shell is refused if its labels cannot be applied |
| Shell command reading an ordinary outside path | Allowed in `deny-list`, like the macOS default; `block` refuses the shell instead |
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
| `pwsh`, `bash`, `powershell`, `shell`, `terminal` | none (pathless) | shell — fenced by `deny-list`/`block` |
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

## The shell fence (`deny-list`)

The shipped Windows ACL sandbox lowers its child to **Low integrity** and makes
it write-restricted; it does not intersect reads. The fence uses the integrity
label instead of the token:

1. before a shell tool executes in a fenced mode, the gate asks the label fence
   to ensure the protected roots are labelled;
2. `scripts/integrity-fence.ps1` applies a Medium mandatory label with
   `SYSTEM_MANDATORY_LABEL_NO_READ_UP` (SDDL `S:(ML;OICI;NWNR;;;ME)`) through
   `SetNamedSecurityInfoW(LABEL_SECURITY_INFORMATION)`;
3. the label inherits to existing and future children of the root;
4. Windows denies the Low-integrity child read access; Medium processes (the
   harness, the user's terminal, Full access) keep reading;
5. the helper verifies the stored SID/mask after applying and reports each root
   separately.

Writing the label needs `WRITE_OWNER` on the object — not `SeSecurityPrivilege`
— so a user can label directories they own. The helper is invoked with a
UTF-16LE base64 `-EncodedCommand`; roots travel in the environment, never in
argv.

### Fail-closed rules

- A configured root that exists but cannot be labelled → the shell is refused
  with `RC_SHELL_UNCONFINED`, naming the roots and the Win32 reason.
- The PowerShell helper is missing, blocked by policy, exits non-zero without a
  parseable result, or times out (120 s) → the shell is refused.
- A protected root that is inside the workspace, or contains it, cannot carry a
  Medium label without fighting the ACL grant's Low workspace label → the shell
  is refused for that workspace.
- A failed attempt is retried after 60 s rather than spawning the helper on every
  shell call.
- Roots that do not exist are skipped; if one appears later, the next shell call
  labels it (tracked by canonical path and creation time).

### Standing labels and cleanup

Labels are security-descriptor edits on real directories; they are **not**
rolled back when the plugin process exits, so a restart does not re-walk a large
tree. `/read-confinement labels clear` resets every root this process labelled
(including one removed from `denyRoots` while this process was running) to the default Medium
no-write-up label. If the process has already exited, re-open the session and
run the command before disabling the bundle: roots still in `denyRoots` are
relabelled then, while a root removed from the list can only be reset manually.
The labels only affect Low processes, so a leftover is inert for ordinary work.

The label replaces the root's SACL with the single mandatory-label ACE. Audit
ACEs on a protected root are not preserved. This is the same trade the ACL
backend makes for its workspace labels.

### Overlap with the ACL workspace label

The ACL backend labels the workspace Low (no-write-up) so its restricted child
can write there. A Medium+`NO_READ_UP` label on a root inside that workspace
would conflict with the next grant propagation, and a label on an ancestor would
flow into the workspace. Both layouts are rejected for the shell: the file-tool
gate still protects those paths, but the shell is refused instead of pretending.

## Settings reference

All settings live in the bundle row (`Read confinement` in the plugin list) and
are edited in `cordis.patch.yml`, except the two root lists, which the Settings
page edits live.

| Key | Default | Meaning |
|---|---|---|
| `fenceModes` | `[read-only, workspace-write]` | Session modes in which file-tool reads and the shell are confined |
| `outsideAction` | `ask` | `ask` for approval, or `deny` for a hard refusal |
| `readRoots` | install directory | Extra roots that are always readable |
| `denyRoots` | SSH, `.dsh`, cloud credentials, Windows Credential Manager, … | Roots that are always denied, before every allow, and labelled for the shell |
| `allowTempRoots` | `true` | Let the agent read `%TEMP%` without approval |
| `shellReadMode` | `deny-list` | `deny-list` labels protected roots; `block` refuses shell tools; `off` disables the shell fence |
| `strictUnknownTools` | `false` | Deny tools that have no path declaration |
| `sessionGrant` | `true` | Remember one approved file until the session ends |
| `diagnostics` | `false` | Also journal the calls that were allowed |

`DSH_PWSH_PATH`, when set, selects the PowerShell executable used by the label
helper.

The default protected roots on Windows:

```
~/.ssh  ~/.dsh  ~/.aws  ~/.azure  ~/.config/gcloud  ~/.config/gh  ~/.config/op
~/.kube  ~/.gnupg  ~/.docker  ~/.netrc  ~/_netrc  ~/.npmrc  ~/.pypirc
~/.git-credentials  ~/.password-store
~/AppData/Roaming/gcloud  ~/AppData/Roaming/gnupg  ~/AppData/Roaming/GitHub CLI
~/AppData/Roaming/Microsoft/Credentials  ~/AppData/Local/Microsoft/Credentials
~/AppData/Roaming/Microsoft/Vault  ~/AppData/Local/Microsoft/Vault
```

`$DSH_HOME`, when set to a non-default directory, is appended automatically.
An explicit `denyRoots` list replaces the defaults entirely.

`~/AppData/Roaming/Microsoft/Protect` is deliberately not in the defaults: on
some hosts it does not grant the user `WRITE_OWNER`, which would make every
shell call fail closed. Add it manually if your account can label it.

## Settings page and commands

The page lists both root lists, lets you add or remove roots, and shows the
effective defaults when the stored list is empty. It applies changes to the next
decision without a restart and carries a short note about the shell fence.

Commands:

```
/read-confinement status
/read-confinement doctor
/read-confinement labels [clear]
/read-confinement log [n]
/read-confinement check <path>
/read-confinement list
/read-confinement allow <path>
/read-confinement deny <path>
/read-confinement remove <path>
```

`allow`/`deny`/`remove` persist through the profile config editor. `check`
answers what would happen to one path under the current session's mode. `doctor`
prints the gate, provider, shell posture, label coverage and failures, journal
health and temp roots. `labels clear` resets the label on every root this
process has labelled.

## Journal

`%LOCALAPPDATA%\DeepSeek Harness\Logs\read-confinement\events.ndjson` (falling
back to the profile directory). Override the root with an absolute
`DSH_READ_CONFINEMENT_JOURNAL_DIR`.

It records activation, the shell posture, configuration warnings, approvals,
refusals, blocked listings, `label-fence` apply/clear attempts and coverage
gaps. It never contains file contents, command text, search patterns or
arguments, and rotates to `.1` at the next activation once it exceeds 1 MiB. A
failed write degrades the journal and is reported once; the gate keeps working.

## Known limits

- **The shell fence covers the harness's Low-integrity child only.** A human
  terminal, an already-running background job, a job started in Full access, or
  a Medium process the agent launches some other way is not affected.
- A protected root the user cannot label refuses the shell; that is deliberate.
  Remove it from `denyRoots` only if you accept the hole.
- The label replaces a root's SACL; audit ACEs are not preserved.
- A root removed from `denyRoots` keeps its standing label until
  `labels clear` (or until manually reset); the file-tool gate honours the new
  list immediately, the shell may still be denied there.
- A root that contains or sits inside the workspace is refused for the shell.
- Hard links, environment secrets, network exfiltration, and a narrow junction
  race between the path check and the open are out of scope.
- A workspace that is the user profile, a volume root, or a parent of the
  profile makes the workspace half of the fence a no-op. The gate journals a
  `workspace-contains-home` warning once per session instead of pretending
  otherwise.

## Diagnostics

`status` is the one-screen truth: `ACTIVE` with labels ready, `ACTIVE (labels
pending)` before the first shell, `DEGRADED` when a label or the journal failed,
and `ACTIVE (file tools only)` when `shellReadMode: off`. `doctor` adds the
provider name, label coverage and failures, journal health and temp roots. The
journal is the after-the-fact record; `log 20` shows its tail in-session.
