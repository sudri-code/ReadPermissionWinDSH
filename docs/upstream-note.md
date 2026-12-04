# Design note: read confinement belongs in the policy, especially on Windows

Status: proposal for upstream (DeepSeek Harness). Companion to
[WINDOWS-SHELL.md](WINDOWS-SHELL.md).

## Problem

`SandboxExecutionPolicy` describes file *effects*: a mode, a workspace root and
extra writable roots. Reading is not part of the vocabulary, so every backend
treats it as unrestricted. On Windows this is structural: the ACL backend is a
`WRITE_RESTRICTED` token, and that flag only makes the kernel consult the
restricting SIDs for write access. No plugin can add a read dimension by shaping
argv.

`dsh-fs` emits `fs/write-intent` and `fs/observed` but has no read-intent event,
and each read tool hardcodes which argument is a path. A plugin can still gate
those tools — this bundle does — but it cannot govern the process layer without a
platform mechanism.

## Proposal

1. **Add the dimension to the policy.** `SandboxExecutionPolicy` gains
   `readMode: 'workspace' | 'unrestricted'` and `additionalReadRoots?: string[]`,
   mirroring the write fields. `danger-full-access` implies `unrestricted`.

2. **Give `dsh-fs` a read-intent event.** `fs/read-intent` with the resolved
   `FsTarget`, dispatched before the backend reads. One gate covers every
   `ctx.fs` consumer instead of a tool-name table.

3. **Declare path arguments in tool schemas.** An `x-dsh-path` marker (or a
   `paths` field in `defineTool`) exposes "which arguments are paths" and
   removes most of the need for the plugin's extractor table and
   `strictUnknownTools`.

4. **Give the Windows backend a read-side rung.** The ACL backend can keep
   owning writes. A read fence can be expressed with the Low-integrity child the
   backend already creates: a Medium mandatory label with `NO_READ_UP` on the
   deny roots (what this bundle's `deny-list` does), or an AppContainer token
   with capability ACEs. The policy should carry the deny roots so the backend
   can prepare them before spawning, instead of a plugin mutating security
   descriptors and racing the first shell call.

5. **Presets get the third switch.** `PresetSpec` carries `read` beside sandbox
   mode and approval policy, and `/permission` shows it.

6. **A read-only escalation rung.** `WIDER_MODES` currently jumps from
   `workspace-write` to `danger-full-access`, which widens *write* as a side
   effect of asking to read one file. A `workspace-write+reads` rung would
   remove that trade-off on every platform.

## What stays plugin-side

Path canonicalization for the host (NTFS case folding, junctions, UNC, the
`\\?\` prefix), the deny-root blocklist, approval copy, the journal, the label
helper and its fail-closed rules, and the `block`/`off` escape hatches are
deployment choices, not policy vocabulary.

## The bridge this repository ships

`deny-list` is a real Windows bridge, not a heuristic: it uses the integrity
level the ACL backend already assigns, applies Medium+`NO_READ_UP` to the
protected roots before the first shell command, and refuses the shell when a
root cannot be labelled. A policy-level `readMode` would remove the per-plugin
security-descriptor mutation and let the backend prepare the labels as part of
its own grant lifecycle.

Until then, `block` is the only posture that needs no security-descriptor edit,
and `off` states the gap.
