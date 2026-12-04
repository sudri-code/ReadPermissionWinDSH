# Why the Windows port does not ship a process-read fence

This note records the mechanism analysis behind the Windows port's shell
posture. It is the Windows counterpart of the macOS plugin's Seatbelt layer: the
macOS bundle can append `(deny file-read-data …)` forms to the profile the
sandbox provider already builds. The Windows bundle has no equivalent window.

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

The process therefore has the caller's full read authority. A shell command runs
as a Low-integrity, write-restricted process, and low integrity does not stop a
read: the mandatory-integrity check also covers write-class access. The harness
reports this honestly as `enforcement: 'partial'` and its subsystem reference
states that reads stay outside the vocabulary.

Two consequences matter for a plugin:

1. The `confine()` result is `[node, runner.js, --workspace … --mode … --, argv]`.
   Appending a read rule, the macOS trick, has nowhere to go. The runner parses
   a closed argument set and builds its own token.
2. The gate on `tools/pre-execute` cannot constrain what a child process does
   after it starts. A command string is not a path declaration, and a
   string-matching filter is bypassable by design (`[System.IO.File]::ReadAllText`,
   `cmd /c`, a nested process, an encoded command, …). Shipping it would be the
   false sense of protection the project exists to avoid.

## Mechanisms considered

**1. Add a deny-read ACE for the write capability SID.** The ACL runner's
restricting list carries a workspace SID. A deny ACE naming that SID would be
evaluated during the *normal* access check, where the token does not carry the
SID, and the write check is the only place the restricting list participates.
No read is denied. It also does not matter that the grant already labels the
workspace Low: reads are still allowed.

**2. Create a normal restricted token with a read allow-list.** A restricted
token without `WRITE_RESTRICTED` performs two access checks for *every* access,
including reads. A read fence could be expressed as "deny by default, allow the
workspace, `%TEMP%`, and the system roots". This is the Windows analogue of the
macOS `allow-list` mode, and it has the same failure mode the macOS bundle
documents as experimental — except worse:

- the allow-list must cover every DLL, locale file, registry-independent data
  file and AppData path `pwsh` and Node touch before `-Command` is even parsed;
- propagating inheritable read ACEs over `C:\Windows`, `C:\Program Files` and
  the user profile is a full-tree `SetNamedSecurityInfoW` walk that takes
  minutes and needs `WRITE_DAC` on system directories an ordinary user does
  not have;
- a missing entry fails as an opaque process-start error, not as a readable
  denial, and gets attributed to the user's tooling.

**3. Deny-only SID.** A token can carry a deny-only SID, and a deny ACE naming
that SID would deny reads without granting anything anywhere else. This is the
right shape. It is not reachable from the current seam:

- `CreateRestrictedToken`'s `SidsToDisable` [only works on SIDs already present
  in the token](https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-createrestrictedtoken)
  ("The function ignores any SIDs in the array that are not also found in the
  existing token");
- adding a new group through `SetTokenInformation(TokenGroups)` needs a
  privilege an ordinary process does not hold;
- disabling an existing group (Users, the logon SID) makes the deny global to
  every process of that user/logon, including the harness that has to keep
  reading files.

**4. Wrap the ACL runner in a read-restricted token.** Nested restricted tokens
intersect their restricting SID lists, so an outer token is technically
composed with the ACL runner's token. The outer token still needs the read
allow-list from option 2 to start `pwsh` at all, so the blocker is unchanged.

**5. AppContainer.** This is the mechanism the ACL package points to for a read
side: the child gets an AppContainer token, and reads require an ACE for the
package SID or its capabilities. The harness's own packages note that trees
ACL'd by AppContainer tools are unreadable to the Low-integrity ACL child, which
shows the kernel boundary is real. A shippable implementation would need:

- an AppContainer profile and package SID (`CreateAppContainerProfile` is
  per-user, but the profile/asset story must be verified on the target hosts);
- read write grants on the workspace and private temp for that package SID;
- system roots that already grant `ALL APPLICATION PACKAGES` to remain
  readable — and a documented failure for the ones that do not;
- its own restricted-process runner (FFI, job/stdio plumbing, exit-code
  mirroring, denial diagnostics) instead of the shipped runner;
- validation that `pwsh`, Node and the harness's spill files work inside the
  container. PowerShell's language mode and profile behavior differ per mode,
  which the ACL package already documents for its own token.

That is a native project with a Windows-only test matrix, not a plugin-side
decoration, and it cannot be validated from this repository's CI host. It is the
direction a future `readMode` in `SandboxExecutionPolicy` should take (see
[upstream-note.md](upstream-note.md)).

**6. Mandatory integrity labels with `NO_READ_UP`.** This is the closest
Windows analogue to the macOS deny list, and it is worth recording because it
does not need a new token. A Low-integrity process is denied read access to an
object whose mandatory label is Medium with the
[`SYSTEM_MANDATORY_LABEL_NO_READ_UP`](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dtyp/25fa6565-6cb0-46ab-a30a-016b32c4939a)
policy; Medium and higher subjects still read it. The ACL sandbox child is
already lowered to Low, while the harness and the user's own processes run at
Medium, so labelling the deny roots Medium+`NR` would deny exactly the shell and
nothing else. Writing a label needs `WRITE_OWNER` on the object, not
`SeSecurityPrivilege`; the ACL package already writes its own Low labels this
way, and it reads the current label back for its idempotent skip.

That mechanism is not shipped here for these reasons:

- it needs a SACL mutation per deny root (a PowerShell/C# or FFI helper),
  including inheritance propagation over the whole tree, which is the same
  full-tree walk the ACL package pays for the workspace;
- a deny root inside or above a session workspace collides with the ACL grant's
  Low workspace label, so a shell would have to be refused in those layouts;
- a failed apply must fail the shell closed, and the helper cannot be exercised
  from this repository's macOS host — shipping it unverified would put a
  security-critical operation in the default path;
- the label stands after the plugin is removed, so cleanup and a visible
  `doctor` report are required before it can be a default.

It is the best candidate for a future `deny-list` posture once it has a Windows
test lane. Until then `block` is the only enforced process-read answer.

**7. Global ACL deny for the user SID.** Enforceable with `icacls`, but it
applies to every process of the user, including the harness, Explorer and the
user's own tools; a crash leaves secret directories unreadable. Rejected.

**8. Command-string filtering.** Rejected by the project's own rule: a guard
that only hides one spelling of the access is not a fix, and it would report
"protected" for a boundary that a one-line PowerShell expression walks through.

## What this bundle does instead

The file-tool half is enforced exactly: the gate sees the path, resolves
junctions and case, and can deny or ask before the tool opens anything. That is
where a path declaration exists and where a decision is truthful.

The process half is stated, not faked:

- `shellReadMode: off` lets the shell run, and activation, `status`, `doctor`,
  the Settings page and the journal all say that protected roots are readable
  from a shell command. The status reads `ACTIVE (file tools only)`.
- `shellReadMode: block` refuses the shell tools in fenced modes with
  `RC_SHELL_UNCONFINED`. It closes the bypass by removing it; it does not claim
  to filter reads. Full access remains an explicit, human-approved exit.

Anyone who needs a real process read fence should treat the upstream policy
change — a `readMode` dimension plus an AppContainer (or equivalent) runner —
as the prerequisite. Until then, `block` is the only honest Windows answer for
"the agent must not read secrets through a shell".

## References

- [`CreateRestrictedToken`](https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-createrestrictedtoken) — `WRITE_RESTRICTED`, deny-only SIDs, restricting-SID intersection.
- [`CreateAppContainerProfile`](https://learn.microsoft.com/en-us/windows/win32/api/userenv/nf-userenv-createappcontainerprofile) — per-user AppContainer profiles.
- [DeepSeek Harness process sandbox reference](https://deepseek-harness.github.io/deepseek-harness/en/reference/subsystems/sandbox.md) — modes, `partial` enforcement, the Windows unconfined-read boundary.
- `@deepseek-ai/dsh-sandbox-windows-acl` README — the token lists, the Low label, and the documented read boundary.
