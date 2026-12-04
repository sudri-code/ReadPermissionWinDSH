# The Windows shell fence: mechanism and alternatives

This note records why the Windows port cannot append a read rule the way the
macOS bundle appends Seatbelt forms, and why the shipped `deny-list` posture uses
a mandatory integrity label instead.

## The backend that ships with the harness

`@deepseek-ai/dsh-sandbox-local` selects the Windows ACL runner on `win32`, and
`@deepseek-ai/dsh-sandbox-windows-acl` builds the token. Its own documentation is
explicit:

> `WRITE_RESTRICTED` intersects write accesses only, so pair this backend with a
> read-side policy or an AppContainer capability token for stronger confinement.

The Microsoft documentation for [`CreateRestrictedToken`](https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-createrestrictedtoken)
defines the flag the same way:

> **WRITE_RESTRICTED** — The new token contains restricting SIDs that are
> considered only when evaluating write access.

The process therefore keeps the caller's full read authority. The harness
reports this honestly as `enforcement: 'partial'` and its subsystem reference
states that reads stay outside the vocabulary.

Two consequences shaped this port:

1. `confine()` returns `[node, runner.js, --workspace … --mode … --, argv]`.
   There is no profile string to decorate; the runner parses a closed argument
   set and builds its own token.
2. The tool gate cannot constrain a child after it starts. A command string is
   not a path declaration; a string-matching filter is bypassable by design.

## What the label fence does

The ACL runner lowers its child to **Low integrity**. Windows applies the
mandatory-integrity check to file reads as well as writes: a lower-integrity
subject is denied access to an object whose label carries
[`SYSTEM_MANDATORY_LABEL_NO_READ_UP`](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dtyp/25fa6565-6cb0-46ab-a30a-016b32c4939a).
The label has no effect on a subject at the same or a higher level.

The fence is therefore:

```
Low-integrity shell child        ──read──►  Medium+NO_READ_UP root  ✗ denied
Medium harness / user terminal   ──read──►  Medium+NO_READ_UP root  ✓ allowed
Full access shell (Medium)       ──read──►  Medium+NO_READ_UP root  ✓ allowed
```

`scripts/integrity-fence.ps1` applies `S:(ML;OICI;NWNR;;;ME)` to each protected
root with `SetNamedSecurityInfoW(LABEL_SECURITY_INFORMATION)`. Writing a
mandatory label needs `WRITE_OWNER` on the object and does **not** need
`SeSecurityPrivilege` or `ACCESS_SYSTEM_SECURITY`, so an ordinary user can label
directories it owns. The label is inheritable (`OI|CI`), so existing and future
children are covered. The helper reads the label back and verifies the Medium SID
and the `NR` policy bit before reporting success.

The plugin applies the labels **before the first shell command**, not at
activation, and refuses the shell if any existing protected root cannot be
labelled. That is the fail-closed boundary: a misconfigured machine loses the
shell, never the secret. The `label-fence` CI job proves the mechanism on a real
`windows-latest` runner using the harness's own ACL sandbox as the Low subject:
Low read allowed → label applied → Low read denied → Medium read allowed → a new
child file inherits → clearing restores the Low read.

## Alternatives considered

**1. Add a deny-read ACE for the write capability SID.** The ACL runner's
restricting list carries a workspace SID. A deny ACE naming that SID is evaluated
during the normal access check, where the token does not carry the SID; the
restricting list only participates in the write check. No read is denied.

**2. Create a normal restricted token with a read allow-list.** A restricted
token without `WRITE_RESTRICTED` intersects *every* access, including reads. It
would need allow ACEs over every DLL, data file and AppData path `pwsh` and Node
touch before `-Command` is parsed. Propagating those inheritable ACEs over
`C:\Windows`, `C:\Program Files` and the profile needs `WRITE_DAC` on system
directories an ordinary user does not have, and a missing entry fails as an
opaque process-start error. This is the Windows analogue of the macOS
`allow-list`, and it is not shippable for the same reason.

**3. Deny-only SID.** A token can carry a deny-only SID, and a deny ACE naming it
would deny reads without granting anything. It is not reachable from this seam:
`CreateRestrictedToken`'s `SidsToDisable` only works on SIDs already present in
the token, adding a group through `SetTokenInformation(TokenGroups)` needs a
privilege an ordinary process does not hold, and disabling an existing group
(Users, the logon SID) makes the deny global to every process of that
user/logon.

**4. Wrap the ACL runner in a read-restricted token.** Nested restricted tokens
intersect their restricting SID lists, so an outer token composes with the ACL
runner. The outer token still needs the read allow-list from option 2 to start
`pwsh`, so the blocker is unchanged.

**5. AppContainer.** The ACL package points to AppContainer for a read side: the
child gets an AppContainer token and reads require an ACE for the package SID or
its capabilities. A shippable version would need an AppContainer profile, package
SIDs, read/write grants on the workspace and temp for that SID, a validated system
root list that grants `ALL APPLICATION PACKAGES`, its own restricted-process
runner, and a PowerShell compatibility story (the ACL package already documents
language-mode differences for its own token). That is a larger native project;
the integrity-label path reaches the same Low child the harness already creates
with a far smaller surface.

**6. Global ACL deny for the user SID.** Enforceable with `icacls`, but it
applies to every process of the user, including the harness and Explorer, and a
crash leaves secret directories unreadable.

**7. Command-string filtering.** Rejected by the project's own rule: a guard that
only hides one spelling of the access is not a fix, and it would report
"protected" for a boundary that a one-line PowerShell expression walks through.

## Limits of the label fence

- **Low child only.** It denies the harness's Low-integrity shell child. The
  user's Medium terminal, a job started in Full access, and a Medium process
  started another way still read.
- **SACL replacement.** The helper sets the root's SACL to the single label ACE;
  existing audit ACEs are not preserved.
- **Standing edits.** Labels outlive the plugin process so a restart does not
  re-walk a large tree. `/read-confinement labels clear` resets the roots this
  process labelled; a root removed from the list keeps its label until that
  clear (the file gate honours the new list immediately).
- **Ownership.** A root without `WRITE_OWNER` for the user refuses the shell.
  `%APPDATA%\Microsoft\Protect` is not a default for this reason.
- **Workspace overlap.** A root inside the workspace, or an ancestor of it, is
  refused for the shell: the ACL grant's Low workspace label and a Medium+NR
  label would fight.
- **PowerShell dependency.** The helper runs through `pwsh` (or
  `DSH_PWSH_PATH`); a machine where PowerShell cannot start refuses the shell.
- **Not a perimeter.** Anything outside `denyRoots` is readable by the shell,
  exactly like the macOS `deny-list`. That is the chosen posture, not a bug.

## What this bundle offers

- `deny-list` (default): label protected roots before the first shell command;
  refuse the shell if that fails.
- `block`: refuse shell tools in fenced modes.
- `off`: run the shell untouched and state the gap in status, doctor, activation
  and the journal.

A real policy-level fix still belongs upstream: a `readMode` dimension plus a
read-side backend. See [upstream-note.md](upstream-note.md).

## References

- [`CreateRestrictedToken`](https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-createrestrictedtoken) — `WRITE_RESTRICTED`, deny-only SIDs, restricting-SID intersection.
- [`SYSTEM_MANDATORY_LABEL_ACE`](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dtyp/25fa6565-6cb0-46ab-a30a-016b32c4939a) — `NO_READ_UP`, `NO_WRITE_UP`, `NO_EXECUTE_UP`.
- [DeepSeek Harness process sandbox reference](https://deepseek-harness.github.io/deepseek-harness/en/reference/subsystems/sandbox.md) — modes, `partial` enforcement, the Windows unconfined-read boundary.
- `@deepseek-ai/dsh-sandbox-windows-acl` README — the token lists, the Low label, and the documented read boundary.
