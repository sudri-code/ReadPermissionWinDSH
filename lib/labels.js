/**
 * The Windows shell read fence.
 *
 * The harness's confined child runs at Low integrity. A Medium mandatory label
 * with `NO_READ_UP` denies that child reads while leaving the Medium harness and
 * the user's own processes alone, which is exactly the "deny-list" shape: every
 * protected root is labelled, everything else stays readable by the shell.
 *
 * The label mutation lives in `scripts/integrity-fence.ps1` because writing the
 * label needs `WRITE_OWNER` on the object and the documented
 * `SetNamedSecurityInfoW(LABEL_SECURITY_INFORMATION)` call, which is not
 * reachable from a bundle's plain Node imports. This module owns the policy:
 * which roots, when to apply, and the fail-closed answer when they cannot be.
 *
 * @module read-confinement/labels
 */

import fs from 'node:fs'
import { spawn } from 'node:child_process'
import { fileURLToPath } from 'node:url'

/** The helper shipped beside the bundle. */
export const HELPER_PATH = fileURLToPath(new URL('../scripts/integrity-fence.ps1', import.meta.url))

/** Prefix of the one JSON line the helper writes. */
export const RESULT_PREFIX = 'DSH_LABEL_RESULT='

/** How long one helper run may take; a large protected tree can be slow. */
export const DEFAULT_TIMEOUT_MS = 120_000

/** How long a failed root stays failed before the next shell retries it. */
export const FAILURE_BACKOFF_MS = 60_000

/**
 * @typedef {object} FenceOutcome
 * @property {boolean} ok - whether the shell may run.
 * @property {string} [reason] - a stable reason when it may not.
 * @property {string} [detail] - a short human sentence.
 */

/**
 * Build the shell fence over the live deny-root list.
 *
 * @param {object} options - fence inputs.
 * @param {import('./paths.js').PathTools} options.paths - path helpers.
 * @param {() => string[]} options.roots - the current canonical protected roots.
 * @param {(entry: object) => void} [options.record] - journal sink.
 * @param {(mode: 'apply' | 'clear', roots: string[]) => Promise<{status: number | null, stdout?: string, stderr?: string, error?: string}>} [options.run] - helper runner (tests).
 * @param {(candidate: string) => boolean} [options.exists] - existence probe (tests).
 * @param {(candidate: string) => {birthtimeMs?: number}} [options.stat] - root identity probe (tests).
 * @param {() => number} [options.now] - clock (tests).
 * @param {number} [options.timeoutMs] - helper timeout.
 * @returns {{ ensure: (workspaceRoot: string) => Promise<FenceOutcome>, clear: () => Promise<FenceOutcome>, status: () => object }} the fence.
 */
export function createLabelFence(options) {
  const paths = options.paths
  const roots = options.roots
  const record = options.record ?? (() => {})
  const run = options.run ?? ((mode, entries) => runHelper(mode, entries, options.timeoutMs ?? DEFAULT_TIMEOUT_MS))
  const exists = options.exists ?? ((candidate) => fs.existsSync(candidate))
  const stat = options.stat ?? ((candidate) => {
    try {
      return fs.statSync(candidate)
    } catch {
      return undefined
    }
  })
  const now = options.now ?? Date.now
  const applied = new Map()
  const state = {
    phase: 'pending',
    failures: [],
    lastError: undefined,
    lastRunAt: undefined,
    failedAt: undefined,
  }
  let chain = Promise.resolve()

  /**
   * @param {object} input - one shell call.
   * @returns {Promise<FenceOutcome>} whether the shell may run.
   */
  function ensure(workspaceRoot) {
    const next = chain.then(() => evaluate(workspaceRoot))
    chain = next.then(() => {}, () => {})
    return next
  }

  /**
   * @param {string} workspaceRoot - the session's canonical workspace.
   * @returns {Promise<FenceOutcome>} the fused answer.
   */
  async function evaluate(workspaceRoot) {
    const deny = roots()
    if (deny.length === 0) {
      state.phase = 'ready'
      return { ok: true, reason: 'no-protected-roots' }
    }
    const overlap = deny.find((root) => paths.isUnder(root, workspaceRoot) || paths.isUnder(workspaceRoot, root))
    if (overlap !== undefined) {
      state.phase = 'degraded'
      state.lastError = 'protected-root-overlaps-workspace'
      return {
        ok: false,
        reason: 'protected-root-overlaps-workspace',
        detail: `protected root ${paths.display(overlap)} overlaps the workspace; a Medium label there would fight the ACL grant's Low workspace label`,
      }
    }
    const current = deny.filter(exists)
    const missing = current.filter((root) => !hasCurrentLabel(root))
    if (missing.length === 0) {
      state.phase = 'ready'
      return { ok: true, reason: 'already-labelled', n: current.length }
    }
    if (state.failedAt !== undefined && now() - state.failedAt < FAILURE_BACKOFF_MS) {
      state.phase = 'degraded'
      return {
        ok: false,
        reason: 'label-failed-recently',
        detail: state.lastError ?? 'the protected roots could not be labelled',
      }
    }

    state.lastRunAt = now()
    const started = now()
    const outcome = await run('apply', missing)
    const parsed = parseOutcome(outcome)
    let labelled = 0
    const failures = []
    for (const entry of parsed.results) {
      if (entry.ok === true) {
        const info = stat(entry.path)
        applied.set(paths.key(entry.path), { path: entry.path, birthtimeMs: info?.birthtimeMs ?? 0 })
        labelled += 1
      } else {
        failures.push({ path: entry.path, reason: entry.detail ?? entry.state ?? 'unknown' })
      }
    }
    if (parsed.error !== undefined) failures.push({ path: '', reason: parsed.error })

    state.failures = failures
    if (failures.length > 0 || parsed.error !== undefined) {
      state.phase = 'degraded'
      state.failedAt = now()
      state.lastError = failures[0]?.reason ?? parsed.error
      record({
        ev: 'label-fence',
        lv: 'warn',
        act: 'failed',
        why: state.lastError,
        extra: { attempted: missing.length, labelled, failed: failures.length, ms: now() - started },
      })
      return {
        ok: false,
        reason: 'label-failed',
        detail: `${failures.length} protected root${failures.length === 1 ? '' : 's'} could not be labelled: ${failures.map((entry) => paths.display(entry.path) + ' (' + entry.reason + ')').join(', ')}`,
      }
    }
    state.failures = []
    state.failedAt = undefined
    state.lastError = undefined
    state.phase = 'ready'
    record({
      ev: 'label-fence',
      lv: 'info',
      act: 'applied',
      why: 'medium-no-read-up',
      extra: { roots: labelled, ms: now() - started },
    })
    return { ok: true, reason: 'labelled', n: labelled }
  }

  /**
   * @param {string} root - canonical root.
   * @returns {boolean} whether the cache still describes the path's label.
   */
  function hasCurrentLabel(root) {
    const previous = applied.get(paths.key(root))
    if (previous === undefined) return false
    const info = stat(root)
    if (info === undefined) return false
    return (info.birthtimeMs ?? 0) === previous.birthtimeMs
  }

  /**
   * Clear the labels this fence applied. Used by the command surface; the
   * plugin deliberately leaves labels standing on unload so a reload does not
   * re-walk large trees, exactly like the ACL backend's workspace labels.
   *
   * @returns {Promise<FenceOutcome>} the helper outcome.
   */
  async function clear() {
    const candidates = new Map()
    for (const root of roots()) candidates.set(paths.key(root), root)
    for (const entry of applied.values()) candidates.set(paths.key(entry.path), entry.path)
    const current = [...candidates.values()].filter(exists)
    if (current.length === 0) return { ok: true, reason: 'no-roots' }
    const outcome = await run('clear', current)
    const parsed = parseOutcome(outcome)
    const failed = parsed.results.filter((entry) => entry.ok !== true)
    applied.clear()
    state.phase = 'pending'
    if (failed.length > 0 || parsed.error !== undefined) {
      record({ ev: 'label-fence', lv: 'warn', act: 'clear-failed', why: parsed.error ?? failed[0]?.detail ?? 'unknown' })
      return { ok: false, reason: 'clear-failed', detail: parsed.error ?? 'some roots could not be cleared' }
    }
    record({ ev: 'label-fence', lv: 'info', act: 'cleared', extra: { roots: current.length } })
    return { ok: true, reason: 'cleared', n: current.length }
  }

  /**
   * @returns {object} a status snapshot for `doctor` and the command surface.
   */
  function status() {
    return {
      phase: state.phase,
      applied: applied.size,
      total: roots().length,
      failures: state.failures.map((entry) => ({ path: paths.display(entry.path), reason: entry.reason })),
      lastError: state.lastError,
    }
  }

  return { ensure, clear, status }
}

/**
 * @param {{status: number | null, stdout?: string, stderr?: string, error?: string}} outcome - raw runner result.
 * @returns {{ results: object[], error?: string }} parsed per-root results.
 */
export function parseOutcome(outcome) {
  if (outcome.error !== undefined) return { results: [], error: outcome.error }
  const text = outcome.stdout ?? ''
  const line = text.split(/\r?\n/u).find((entry) => entry.startsWith(RESULT_PREFIX))
  if (line === undefined) {
    return { results: [], error: `helper returned no ${RESULT_PREFIX} line (exit ${outcome.status ?? 'null'})` }
  }
  try {
    const parsed = JSON.parse(line.slice(RESULT_PREFIX.length))
    const results = Array.isArray(parsed) ? parsed : [parsed]
    return { results: results.filter((entry) => entry !== null && typeof entry === 'object') }
  } catch {
    return { results: [], error: 'helper result was not valid JSON' }
  }
}

/**
 * Run the PowerShell helper with the roots in the environment, so a root path
 * with quotes, spaces or non-ASCII characters never has to survive argv.
 *
 * @param {'apply' | 'clear'} mode - helper action.
 * @param {string[]} roots - canonical roots.
 * @param {number} timeoutMs - hard timeout.
 * @returns {Promise<{status: number | null, stdout: string, stderr: string, error?: string}>} the process result.
 */
export function runHelper(mode, roots, timeoutMs) {
  return new Promise((resolve) => {
    let script
    try {
      script = fs.readFileSync(HELPER_PATH, 'utf8')
    } catch (error) {
      resolve({ status: null, stdout: '', stderr: '', error: `label helper unreadable: ${error instanceof Error ? error.message : String(error)}` })
      return
    }
    const encoded = Buffer.from(script, 'utf16le').toString('base64')
    const program = process.env.DSH_PWSH_PATH ?? 'pwsh'
    const child = spawn(program, [
      '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass',
      '-EncodedCommand', encoded,
    ], {
      env: {
        ...process.env,
        DSH_RC_LABEL_ROOTS: JSON.stringify(roots),
        DSH_RC_LABEL_MODE: mode,
      },
      windowsHide: true,
      timeout: timeoutMs,
    })
    let stdout = ''
    let stderr = ''
    let settled = false
    const finish = (result) => {
      if (settled) return
      settled = true
      resolve(result)
    }
    child.stdout?.on('data', (chunk) => {
      if (stdout.length < 1_000_000) stdout += chunk.toString('utf8')
    })
    child.stderr?.on('data', (chunk) => {
      if (stderr.length < 1_000_000) stderr += chunk.toString('utf8')
    })
    child.on('error', (error) => finish({ status: null, stdout, stderr, error: `label helper failed to start: ${error.message}` }))
    child.on('close', (status) => finish({ status, stdout, stderr }))
  })
}
