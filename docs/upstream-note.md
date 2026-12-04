# Design note: read confinement belongs in the policy, especially on Windows

Status: proposal for upstream (DeepSeek Harness). Companion to the macOS
bundle's design note and to [WINDOWS-SHELL.md](WINDOWS-SHELL.md).

## Problem

`SandboxExecutionPolicy` describes file *effects*: a mode, a workspace root and
extra writable roots. Reading is not part of the vocabulary, so every backend
treats it as unrestricted. On Windows this is structural rather than a missing
rule: the ACL backend is a `WRITE_RESTRICTED` token, and that flag only makes the
kernel consult the restricting SIDs for write access. No plugin can add a read
dimension by shaping argv.

`dsh-fs` emits `fs/write-intent` and `fs/observed` but has no read-intent event,
and each read tool hardcodes which argument is a path. A plugin can still gate
those tools — this bundle does — but it cannot govern the process layer.

## Proposal

1. **Add the dimension to the policy.** `SandboxExecutionPolicy` gains
   `readMode: 'workspace' | 'unrestricted'` and `additionalReadRoots?: string[]`,
   mirroring the write fields. `danger-full-access` implies `unrestricted`.

2. **Give `dsh-fs` a read-intent event.** `fs/read-intent` with the resolved
   `FsTarget`, dispatched before the backend reads. One gate covers every
   `ctx.fs` consumer instead of a tool-name table.

3. **Declare path arguments in tool schemas.** An `x-dsh-path` marker (or a
   `paths` field in `defineTool`) exposes "which arguments are paths" and
   removes the plugin's extractor table, along with most of the need for
   `strictUnknownTools`.

4. **Give the Windows backend a read-side rung.** The ACL backend can keep
   owning writes. A read fence needs a different primitive — an AppContainer
   token, or a runner that composes a normal restricted token with a validated
   read allow-list — and must report `partial` until the system-root list is
   proven on the host. A `readMode` field is what would let that rung exist
   without a plugin reaching into another provider's argv.

5. **Presets get the third switch.** `PresetSpec` carries `read` beside sandbox
   mode and approval policy, and `/permission` shows it.

6. **A read-only escalation rung.** `WIDER_MODES` currently jumps from
   `workspace-write` to `danger-full-access`, which widens *write* as a side
   effect of asking to read one file. A `workspace-write+reads` rung would
   remove that trade-off on every platform.

## What stays plugin-side

Path canonicalization for the host (NTFS case folding, junctions, UNC, the
`\\?\` prefix), the deny-root blocklist, approval copy, the journal, and the
shell posture (`off` or `block`) are deployment choices, not policy vocabulary.

## Until that lands on Windows

The honest options are the two this bundle ships:

- gate the file tools and state the process gap loudly (`shellReadMode: off`);
- or refuse shell tools in fenced modes so the gap cannot be walked through
  (`shellReadMode: block`).

A third-party command-string filter is not a substitute for a read-side backend,
for the reasons in [WINDOWS-SHELL.md](WINDOWS-SHELL.md).
