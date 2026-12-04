/**
 * Human-facing status rendering for the `/read-confinement` command.
 *
 * The Windows port must not borrow the macOS "ACTIVE" claim: the shipped
 * windows-acl backend confines writes only, so process reads stay open unless
 * the stricter shell posture is chosen. The status says both facts separately.
 *
 * @module read-confinement/status
 */

import { CODE, DECISION, decideAll } from './policy.js'

/**
 * @typedef {object} RuntimeState
 * @property {import('./config.js').ReadConfinementConfig} config - normalized config.
 * @property {import('./paths.js').PathTools} paths - path helpers.
 * @property {string[]} tempRoots - canonical temp roots.
 * @property {string | undefined} journalFile - journal path when writable.
 * @property {boolean} journalDegraded - whether journal writes failed.
 * @property {string | undefined} provider - name of the mounted process sandbox provider.
 * @property {boolean} gateInstalled - whether the tool gate is live.
 * @property {{ status?: () => { phase: string, applied: number, total: number, failures: object[], lastError?: string } } | undefined} [labelFence] - the shell label fence.
 * @property {string[]} [warnings] - configuration findings surfaced at activation.
 */

/**
 * Render the activation summary.
 *
 * @param {RuntimeState} state - live plugin state.
 * @param {string} version - plugin version.
 * @returns {string} a short status block.
 */
export function renderStatus(state, version) {
  const lines = [
    `read-confinement-win32 ${version} — ${statusLabel(state)}`,
    `platform: win32 · modes: ${state.config.fenceModes.join(', ') || '(none)'} · outside: ${state.config.outsideAction}`,
    `roots: ${state.config.readRoots.length} readable, ${state.config.denyRoots.length} protected`,
    `tool reads: ${state.gateInstalled ? 'gated (read, read_image, glob, grep, write/edit/patch)' : 'NOT gated'}`,
    'process reads: NOT confined — the shipped windows-acl sandbox is a WRITE_RESTRICTED token and intersects writes only',
  ]
  if (state.config.shellReadMode === 'block') {
    lines.push('shell: block — shell tools are refused in fenced modes, so the unconfined-read bypass is closed')
  } else if (state.config.shellReadMode === 'deny-list') {
    const fence = state.labelFence?.status?.()
    if (fence === undefined || fence.phase === 'pending') {
      lines.push('shell: deny-list — protected roots are labelled before the first shell command')
    } else if (fence.phase === 'degraded') {
      lines.push(`shell: deny-list — DEGRADED: ${fence.lastError ?? 'labels unavailable'}; shell tools are refused`)
    } else {
      lines.push(`shell: deny-list — Medium+NO_READ_UP on ${fence.applied} protected root${fence.applied === 1 ? '' : 's'}; the Low-integrity child is denied reads`)
    }
  } else {
    lines.push('shell: off — shell commands can read protected roots; set shellReadMode: deny-list or block to close it')
  }
  lines.push(`journal: ${state.journalFile ?? 'unavailable'}${state.journalDegraded ? ' (degraded)' : ''}`)
  const warnings = state.warnings ?? state.config.warnings
  if (warnings.length > 0) lines.push(`warnings: ${warnings.join('; ')}`)
  return lines.join('\n')
}

/**
 * @param {RuntimeState} state - live plugin state.
 * @returns {string} `ACTIVE`, `ACTIVE (file tools only)`, or `DEGRADED`.
 */
function statusLabel(state) {
  if (!state.gateInstalled || state.journalDegraded) return 'DEGRADED'
  if (state.config.shellReadMode === 'off') return 'ACTIVE (file tools only)'
  if (state.config.shellReadMode === 'deny-list') {
    const phase = state.labelFence?.status?.().phase
    if (phase === 'degraded') return 'DEGRADED'
    if (phase !== 'ready') return 'ACTIVE (labels pending)'
  }
  return 'ACTIVE'
}

/**
 * Answer "would this path be allowed?" for the given session policy.
 *
 * @param {object} input - check inputs.
 * @param {RuntimeState} input.state - live plugin state.
 * @param {string} input.target - `~`-relative or absolute path.
 * @param {string} input.cwd - current working directory.
 * @param {string} input.mode - effective sandbox mode.
 * @param {string} input.workspaceRoot - session workspace root.
 * @returns {string} the verdict with its rule.
 */
export function renderCheck(input) {
  const { state } = input
  if (input.target.trim() === '') return 'usage: /read-confinement check <path>'
  const canonical = state.paths.canonical(state.paths.resolve(input.cwd, state.paths.expand(input.target.trim())))
  const decision = decideAll({
    canonicalPaths: [canonical],
    workspaceRoot: state.paths.canonical(input.workspaceRoot),
    mode: input.mode,
    config: state.config,
    tempRoots: state.tempRoots,
    paths: state.paths,
    intent: 'read',
  })
  const verdict = decision.kind === DECISION.ALLOW
    ? 'ALLOW'
    : decision.kind === DECISION.ASK
      ? 'ASK (approval prompt)'
      : `DENY (${decision.code ?? CODE.READ_DENIED})`
  return `${state.paths.display(canonical)}\n  ${verdict} — rule: ${decision.rule}${decision.root === undefined ? '' : ` ${state.paths.display(decision.root)}`}\n  mode: ${input.mode} · workspace: ${state.paths.display(state.paths.canonical(input.workspaceRoot))}`
}
