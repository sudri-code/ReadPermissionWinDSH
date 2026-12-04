/**
 * Read confinement for DeepSeek Harness on Windows.
 *
 * The model's file tools are gated on `tools/pre-execute`: a path outside the
 * session workspace needs one approval, and a protected root is refused without
 * a prompt. The effective mode comes from `ctx.sandboxPolicy`, never from tool
 * arguments, and a `danger-full-access` session is left untouched.
 *
 * The process layer is not decorated: the shipped Windows ACL sandbox is a
 * `WRITE_RESTRICTED` token, whose second access check covers writes only. The
 * default `shellReadMode: deny-list` instead labels the protected roots Medium
 * with NO_READ_UP, so the Low-integrity child is denied reads while the Medium
 * harness and the user keep reading. `block` refuses shell tools in fenced
 * modes; `off` journals and surfaces the gap.
 *
 * @module @local/dsh-read-confinement-win32
 */

import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { createHash } from 'node:crypto'

import { normalizeConfig } from './lib/config.js'
import { createPathTools } from './lib/paths.js'
import { createJournal } from './lib/journal.js'
import { createGate } from './lib/gate.js'
import { renderCheck, renderStatus } from './lib/status.js'
import { changeRoot, normalizeRootInput, renderRoots } from './lib/roots.js'
import { createLabelFence } from './lib/labels.js'
import z from './vendor/schemastery.mjs'

/**
 * Row schema. Every field is declared so the loader validates the row, and the
 * two root lists are `volatile`: the settings service updates them in place, so
 * the panel and the commands change the boundary without restarting the plugin.
 */
export const Config = z.object({
  fenceModes: z.array(z.string()).default(['read-only', 'workspace-write']),
  outsideAction: z.string().default('ask'),
  readRoots: z.array(z.string()).volatile().default([]),
  denyRoots: z.array(z.string()).volatile().default([]),
  allowTempRoots: z.boolean().default(true),
  strictUnknownTools: z.boolean().default(false),
  shellReadMode: z.string().default('deny-list'),
  sessionGrant: z.boolean().default(true),
  diagnostics: z.boolean().default(false),
})

export const name = 'read-confinement'

/** The row id this plugin occupies; also its settings namespace. */
const ENTRY_ID = 'read-confinement'

/** Services that must exist before the gate can decide anything. */
export const inject = ['tools', 'sandboxPolicy']

/**
 * Activate the plugin for one profile.
 *
 * @param {object} ctx - plugin context.
 * @param {unknown} rawConfig - the row's `config`.
 * @returns {void}
 * @throws {Error} when the platform is not Windows or the config is invalid.
 */
export function apply(ctx, rawConfig) {
  activate(ctx, rawConfig, {})
}

/**
 * Testable activation body: every host fact is an injectable option.
 *
 * @param {object} ctx - plugin context.
 * @param {unknown} rawConfig - the row's `config`.
 * @param {object} [options] - host facts (tests).
 * @param {string} [options.platform] - `process.platform` value.
 * @param {string} [options.home] - home directory.
 * @param {typeof path} [options.path] - path implementation.
 * @param {NodeJS.ProcessEnv} [options.env] - environment.
 * @param {string | undefined} [options.resourcesPath] - Electron resources directory.
 * @param {string | undefined} [options.journalDirectory] - journal root override.
 * @param {object} [options.labelFence] - injectable shell label fence (tests).
 * @param {number} [options.labelTimeoutMs] - helper timeout.
 * @returns {void}
 */
export function activate(ctx, rawConfig, options = {}) {
  const platform = options.platform ?? process.platform
  if (platform !== 'win32') {
    throw new Error(
      'read-confinement: this Windows bundle enforces the file tools through the Harness tool gate and expects '
      + 'the Windows ACL process sandbox; it refuses to activate on ' + platform + ' rather than pretending the same '
      + 'boundary exists there. Use the macOS bundle on macOS.',
    )
  }
  const home = options.home ?? os.homedir()
  const env = options.env ?? process.env
  const pathImpl = options.path ?? path.win32
  const resourcesPath = options.resourcesPath ?? process.resourcesPath

  const stored = storedRoots(rawConfig)
  const { config, errors } = normalizeConfig(stored.overlay, { home, env, resourcesPath, platform, path: pathImpl })
  if (errors.length > 0) {
    throw new Error(`read-confinement: invalid configuration: ${errors.join('; ')}`)
  }

  const paths = createPathTools({ home, platform, path: pathImpl })
  config.readRoots = dedupe(config.readRoots.map((root) => paths.canonical(root)).filter((root) => root !== ''))
  config.denyRoots = dedupe(config.denyRoots.map((root) => paths.canonical(root)).filter((root) => root !== ''))
  config.defaultReadRoots = [...config.readRoots]
  config.defaultDenyRoots = [...config.denyRoots]
  const tempRoots = collectTempRoots(paths, env)
  const journal = createJournal({
    directory: options.journalDirectory ?? journalDirectory(ctx, env),
    onDegraded: (reason) => writeStderr(`[read-confinement] ${reason}`),
  })
  const labelFence = options.labelFence ?? createLabelFence({
    paths,
    roots: () => config.denyRoots,
    record: (entry) => journal.record(entry),
    timeoutMs: options.labelTimeoutMs,
  })

  const warnings = [...config.warnings, ...collectConfigWarnings(config, paths, home, env)]
  const provider = safeGet(ctx, 'sandbox')

  const state = {
    config,
    rawConfig: rawConfig !== null && typeof rawConfig === 'object' ? rawConfig : {},
    paths,
    warnings,
    home: paths.canonical(home),
    tempRoots,
    journalFile: journal.file,
    journalDegraded: journal.degraded,
    gateInstalled: false,
    provider: provider?.constructor?.name,
    labelFence,
    platform,
  }

  journal.record({
    ev: 'activate',
    lv: 'info',
    act: config.shellReadMode === 'block'
      ? 'gate+shell-block'
      : config.shellReadMode === 'deny-list' ? 'gate+shell-labels' : 'gate-only',
    why: 'win32',
    extra: {
      mode: config.fenceModes.join(','),
      outsideAction: config.outsideAction,
      readRoots: config.readRoots.length,
      denyRoots: config.denyRoots.length,
      sessionGrant: config.sessionGrant,
      shellReadMode: config.shellReadMode,
      journal: journal.degraded ? 'degraded' : journal.file ?? 'none',
      provider: state.provider ?? 'none',
      cfg: configHash(config),
    },
  })
  for (const warning of warnings) journal.record({ ev: 'config-warning', lv: 'warn', why: warning })
  journal.record({
    ev: 'shell',
    lv: config.shellReadMode === 'off' ? 'warn' : 'info',
    act: config.shellReadMode,
    why: config.shellReadMode === 'block'
      ? 'shell-tools-refused-in-fenced-modes'
      : config.shellReadMode === 'deny-list'
        ? 'medium-no-read-up-labels-on-protected-roots'
        : 'windows-process-reads-unconfined',
  })

  /**
   * Re-read the volatile lists so an edit made through Settings applies to the
   * next decision without restarting the plugin. Empty lists mean "no override".
   *
   * @returns {void}
   */
  const refreshRoots = () => {
    const live = storedRoots(rawConfig)
    config.readRoots = live.read === undefined
      ? config.defaultReadRoots
      : live.read.map((root) => paths.canonical(root)).filter((root) => root !== '')
    config.denyRoots = live.deny === undefined
      ? config.defaultDenyRoots
      : live.deny.map((root) => paths.canonical(root)).filter((root) => root !== '')
  }

  const seenUnknownTools = new Set()
  const gate = createGate({
    config,
    paths,
    tempRoots,
    extraTools: {},
    record: (entry) => journal.record(entry),
    approval: () => safeGet(ctx, 'approval'),
    workingDirectory: (session) => {
      try {
        return safeGet(ctx, 'workingDirectory')?.get(session)
      } catch {
        return undefined
      }
    },
    resolvePolicy: (session) => {
      try {
        return safeGet(ctx, 'sandboxPolicy')?.resolve({ session })
      } catch {
        return undefined
      }
    },
    grants: createGrantStore(),
    home: state.home,
    refresh: refreshRoots,
    shellFence: labelFence,
    onUnknownTool: (toolName) => {
      if (seenUnknownTools.has(toolName)) return
      seenUnknownTools.add(toolName)
      journal.record({ ev: 'coverage-gap', lv: 'warn', tool: toolName, why: 'no-path-declaration' })
    },
  })

  ctx.on('tools/pre-execute', gate.preExecute, { prepend: true })
  ctx.on('tools/post-execute', gate.postExecute, { prepend: true })
  state.gateInstalled = true
  journal.record({ ev: 'selfcheck', lv: 'info', act: 'gate-installed', why: config.outsideAction })
  registerCommand(ctx, state, journal)
}

/**
 * Configuration findings that are legal but weaken the boundary. They are
 * surfaced instead of silently accepted, because a protection that is on paper
 * only is worse than none.
 *
 * @param {import('./lib/config.js').ReadConfinementConfig} config - normalized config.
 * @param {import('./lib/paths.js').PathTools} paths - path helpers.
 * @param {string} home - home directory.
 * @param {NodeJS.ProcessEnv} env - environment.
 * @returns {string[]} human-readable warnings.
 */
function collectConfigWarnings(config, paths, home, env) {
  const warnings = []
  const homeRoot = paths.canonical(home)
  for (const root of config.readRoots) {
    const canonical = paths.canonical(root)
    if (paths.isUnder(homeRoot, canonical)) warnings.push(`read root ${paths.display(canonical)} contains the home directory`)
    if (config.denyRoots.some((denied) => paths.isUnder(paths.canonical(denied), canonical))) {
      warnings.push(`read root ${paths.display(canonical)} contains a protected root; the protected root still wins`)
    }
  }
  const profileDir = env.DSH_PROFILE_DIR
  if (typeof profileDir === 'string' && config.readRoots.some((root) => paths.isUnder(profileDir, paths.canonical(root)))) {
    warnings.push('a read root exposes the DSH profile directory')
  }
  return warnings
}

/**
 * Stable short fingerprint of the effective boundary, so a journal can answer
 * "did the configuration change when protection weakened".
 *
 * @param {import('./lib/config.js').ReadConfinementConfig} config - normalized config.
 * @returns {string} a 16-character hex digest.
 */
function configHash(config) {
  const material = JSON.stringify({
    fenceModes: [...config.fenceModes].sort(),
    outsideAction: config.outsideAction,
    readRoots: [...config.readRoots].sort(),
    denyRoots: [...config.denyRoots].sort(),
    shellReadMode: config.shellReadMode,
    allowTempRoots: config.allowTempRoots,
    strictUnknownTools: config.strictUnknownTools,
    sessionGrant: config.sessionGrant,
  })
  return createHash('sha256').update(material).digest('hex').slice(0, 16)
}

/**
 * The journal lives with the other logs rather than under the profile: it holds
 * only paths and decisions, and the user reads it there.
 *
 * @param {object} ctx - plugin context.
 * @param {NodeJS.ProcessEnv} env - environment.
 * @returns {string | undefined} the journal root directory.
 */
function journalDirectory(ctx, env) {
  const override = env.DSH_READ_CONFINEMENT_JOURNAL_DIR
  if (typeof override === 'string' && path.isAbsolute(override)) return override
  const local = env.LOCALAPPDATA
  if (typeof local === 'string' && path.isAbsolute(local)) {
    const directory = path.join(local, 'DeepSeek Harness', 'Logs')
    try {
      fs.mkdirSync(directory, { recursive: true, mode: 0o700 })
      return directory
    } catch {
      // Fall through to the profile directory.
    }
  }
  return safeGet(ctx, 'profileContext')?.dir
}

/**
 * Read the two root lists from the row config, unwrapping volatile references
 * when the loader supplied them.
 *
 * @param {unknown} rawConfig - the row's config.
 * @returns {{ read: string[] | undefined, deny: string[] | undefined, overlay: object }} stored values and the config to normalize.
 */
function storedRoots(rawConfig) {
  const raw = rawConfig !== null && typeof rawConfig === 'object' ? rawConfig : {}
  const { readRoots: rawRead, denyRoots: rawDeny, ...rest } = raw
  const read = unwrapList(rawRead)
  const deny = unwrapList(rawDeny)
  return {
    read,
    deny,
    overlay: {
      ...rest,
      ...read === undefined ? {} : { readRoots: read },
      ...deny === undefined ? {} : { denyRoots: deny },
    },
  }
}

/**
 * @param {unknown} value - a plain array or a volatile reference.
 * @returns {string[] | undefined} the stored list, or `undefined` when unset.
 */
function unwrapList(value) {
  const inner = value !== null && typeof value === 'object' && typeof value.get === 'function' ? value.get() : value
  if (!Array.isArray(inner) || inner.length === 0) return undefined
  return inner.filter((entry) => typeof entry === 'string')
}

/**
 * @param {object} ctx - plugin context.
 * @param {string} name - service name.
 * @returns {any} the service, or undefined.
 */
function safeGet(ctx, name) {
  try {
    const declared = typeof ctx.get === 'function' ? ctx.get(name) : undefined
    return declared !== undefined ? declared : ctx[name]
  } catch {
    return undefined
  }
}

/**
 * @param {import('./lib/paths.js').PathTools} paths - path helpers.
 * @param {NodeJS.ProcessEnv} env - environment.
 * @returns {string[]} canonical temp roots readable without approval.
 */
function collectTempRoots(paths, env) {
  const candidates = [os.tmpdir(), env.TEMP, env.TMP]
    .filter((entry) => typeof entry === 'string' && entry.trim() !== '')
  return dedupe(candidates.map((entry) => paths.canonical(entry)).filter((entry) => entry !== ''))
}

/**
 * @param {string[]} values - possibly duplicated entries.
 * @returns {string[]} order-preserving unique entries.
 */
function dedupe(values) {
  return [...new Set(values)]
}

/**
 * @param {unknown} error - caught value.
 * @returns {string} a short description.
 */
function describe(error) {
  return error instanceof Error ? error.message.slice(0, 160) : String(error).slice(0, 160)
}

/**
 * @param {string} line - diagnostics line for the host process.
 * @returns {void}
 */
function writeStderr(line) {
  process.stderr.write(`${line}\n`)
}

/**
 * Session-scoped memory of reads the user approved once. A grant is keyed by
 * the canonical path, never by a parent directory, so one approval cannot widen
 * into a whole tree.
 *
 * @returns {{ has: (sessionId: string, key: string) => boolean, add: (sessionId: string, key: string) => void }} grant store.
 */
function createGrantStore() {
  const store = new Map()
  const MAX_PER_SESSION = 200
  return {
    has(sessionId, key) {
      return store.get(sessionId)?.has(key) ?? false
    },
    add(sessionId, key) {
      let granted = store.get(sessionId)
      if (granted === undefined) {
        granted = new Set()
        store.set(sessionId, granted)
      }
      if (granted.size >= MAX_PER_SESSION) {
        const oldest = granted.values().next().value
        if (oldest !== undefined) granted.delete(oldest)
      }
      granted.add(key)
    },
  }
}

/**
 * Register the `/read-confinement` command when the commands service is
 * mounted.
 *
 * @param {object} ctx - plugin context.
 * @param {object} state - live runtime state for the renderers.
 * @param {ReturnType<typeof createJournal>} journal - decision journal.
 * @returns {void}
 */
function registerCommand(ctx, state, journal) {
  if (typeof ctx.inject !== 'function') return
  // The settings document only lists ACTIVE entries, so this check must run
  // after this fiber settles; a synchronous describe() would exclude ourselves.
  const settingsTimer = setTimeout(() => {
    const settings = safeGet(ctx, 'settings')
    if (typeof settings?.describe !== 'function') return
    try {
      const descriptors = settings.describe()
      const form = descriptors.find((entry) => entry.ns === ENTRY_ID)
      journal.record({
        ev: 'selfcheck',
        lv: form === undefined ? 'warn' : 'info',
        act: form === undefined ? 'settings-form-absent' : 'settings-form-exposed',
        why: form === undefined ? 'namespace-not-found' : 'volatile-roots',
        extra: form === undefined
          ? { total: descriptors.length }
          : { revision: form.revision, fields: Object.keys(form.value ?? {}) },
      })
    } catch (error) {
      journal.record({ ev: 'selfcheck', lv: 'warn', act: 'settings-form-error', why: describe(error) })
    }
  }, 1000)
  if (typeof settingsTimer?.unref === 'function') settingsTimer.unref()
  ctx.effect(() => () => clearTimeout(settingsTimer))

  ctx.inject(['commands'], (sub) => {
    if (typeof sub.commands?.register !== 'function') return
    const writable = ctx.fiber?.entry !== undefined && typeof safeGet(ctx, 'configEditor')?.edit === 'function'
    journal.record({ ev: 'commands', lv: 'info', act: writable ? 'writable' : 'readonly', why: writable ? 'config-editor' : 'no-config-editor' })
    sub.commands.register({
      name: 'read-confinement',
      description: 'Show read-confinement status, journal tail, a path verdict, or manage readable and protected roots',
      input: { hint: '[status|doctor|labels [clear]|log [n]|check <path>|list|allow <path>|deny <path>|remove <path>]', attachments: false },
      handler: (invocation) => runCommand({ ctx, state, journal, invocation }),
    })
  })
}

/**
 * @param {object} input - command inputs.
 * @param {object} input.ctx - plugin context.
 * @param {object} input.state - live runtime state.
 * @param {ReturnType<typeof createJournal>} input.journal - decision journal.
 * @param {{ rawInput: string, agent: object }} input.invocation - the command invocation.
 * @returns {Promise<{ kind: 'success' | 'error', text: string }>} the command result.
 */
async function runCommand(input) {
  const [word = 'status', ...rest] = input.invocation.rawInput.trim().split(/\s+/u).filter(Boolean)
  try {
    switch (word) {
      case 'status':
        return { kind: 'success', text: renderStatus(input.state, currentVersion()) }
      case 'roots':
      case 'list':
        return {
          kind: 'success',
          text: renderRoots({
            readRoots: input.state.config.readRoots,
            denyRoots: input.state.config.denyRoots,
            configuredReadRoots: configuredRoots(input.state, 'readRoots'),
            configuredDenyRoots: configuredRoots(input.state, 'denyRoots'),
            paths: input.state.paths,
          }),
        }
      case 'allow':
      case 'deny':
      case 'remove':
        return editRoot(input, word, rest.join(' '))
      case 'doctor':
        return { kind: 'success', text: renderDoctor(input.state) }
      case 'labels':
        return runLabels(input.state, rest)
      case 'log':
        return { kind: 'success', text: journalTail(input.state.journalFile, Number(rest[0] ?? 20)) }
      case 'check':
        return { kind: 'success', text: renderCheck(checkInput(input.ctx, input.state, rest.join(' '))) }
      default:
        return { kind: 'error', text: 'usage: /read-confinement [status|doctor|labels [clear]|log [n]|check <path>|list|allow <path>|deny <path>|remove <path>]' }
    }
  } catch (error) {
    return { kind: 'error', text: `read-confinement: ${describe(error)}` }
  }
}

/**
 * The doctor view: status plus the facts a Windows user needs before trusting
 * it. It never claims a process-read fence.
 *
 * @param {object} state - live runtime state.
 * @returns {string} the diagnostic block.
 */
function renderDoctor(state) {
  const fence = state.labelFence?.status?.()
  const shell = state.config.shellReadMode === 'off'
    ? 'off — protected roots are readable from a shell command'
    : state.config.shellReadMode === 'block'
      ? 'block — shell tools are refused in fenced modes'
      : `deny-list — ${fence === undefined ? 'no fence' : `${fence.phase}, ${fence.applied}/${fence.total} roots labelled`}`
  const failures = fence?.failures ?? []
  return [
    renderStatus(state, currentVersion()),
    '',
    'diagnosis:',
    `  gate listeners: ${state.gateInstalled ? 'installed' : 'MISSING'}`,
    `  process sandbox provider: ${state.provider ?? 'none'}`,
    `  shell posture: ${shell}`,
    `  protected roots still labelable: ${fence === undefined ? 'n/a' : `${Math.max(0, fence.total - fence.applied)}`}`,
    ...failures.map((entry) => `  label failure: ${entry.path} (${entry.reason})`),
    `  journal writable: ${state.journalDegraded ? 'no' : 'yes'}`,
    `  temp roots: ${state.tempRoots.map((root) => state.paths.display(root)).join(', ') || '(none)'}`,
  ].join('\n')
}

/**
 * Report or clear the shell labels. Applying is automatic before the first
 * shell command; clearing is an explicit opt-out and is also what a user runs
 * before uninstalling this bundle.
 *
 * @param {object} state - live runtime state.
 * @param {string[]} rest - command words after `labels`.
 * @returns {Promise<{ kind: 'success' | 'error', text: string }>} the command result.
 */
async function runLabels(state, rest) {
  const fence = state.labelFence
  if (fence === undefined) return { kind: 'error', text: 'read-confinement: no label fence in this runtime' }
  if (rest[0] === 'clear') {
    const outcome = await fence.clear()
    return outcome.ok
      ? { kind: 'success', text: `read-confinement: cleared the shell label on ${outcome.n ?? 0} protected root${outcome.n === 1 ? '' : 's'}` }
      : { kind: 'error', text: `read-confinement: ${outcome.detail ?? 'the labels were not cleared'}` }
  }
  const status = fence.status()
  return {
    kind: 'success',
    text: [
      `shell labels: ${status.phase} — ${status.applied}/${status.total} protected roots labelled`,
      ...status.failures.map((entry) => `  FAILED ${entry.path}: ${entry.reason}`),
      'apply: automatic before the first shell command',
      'clear: /read-confinement labels clear',
    ].join('\n'),
  }
}

/**
 * Persist one root-list change through the profile config editor. The row is
 * the source of truth, so a successful edit restarts the plugin and the new
 * lists apply to every session.
 *
 * @param {object} input - command inputs.
 * @param {string} word - `allow`, `deny`, or `remove`.
 * @param {string} rawPath - the path argument.
 * @returns {Promise<{ kind: 'success' | 'error', text: string }>} the command result.
 */
async function editRoot(input, word, rawPath) {
  const { ctx, state } = input
  const normalized = normalizeRootInput(rawPath, {
    home: os.homedir(),
    expand: state.paths.expand,
    canonical: state.paths.canonical,
    isAbsolute: state.paths.isAbsolute,
    isVolumeRoot: state.paths.isVolumeRoot,
  })
  if (normalized.root === undefined) return { kind: 'error', text: `read-confinement: ${normalized.error}` }
  const root = normalized.root
  const lists = rootListsFor(word)
  const next = {}
  const touched = []
  let warning
  for (const list of lists) {
    const effective = list === 'denyRoots' ? state.config.denyRoots : state.config.readRoots
    const result = changeRoot({ raw: {}, action: word === 'remove' ? 'remove' : 'add', list, root, effective, paths: state.paths })
    if (result.config === undefined) continue
    next[list] = result.config[list]
    touched.push(list)
    if (result.warning !== undefined) warning = result.warning
  }
  if (touched.length === 0) return { kind: 'error', text: `read-confinement: ${state.paths.display(root)} is not managed` }

  const settings = safeGet(ctx, 'settings')
  try {
    if (typeof settings?.update === 'function') {
      await settings.update(ENTRY_ID, next)
    } else {
      const editor = safeGet(ctx, 'configEditor')
      const entry = ctx.fiber?.entry
      if (editor === undefined || entry === undefined) {
        return { kind: 'error', text: 'read-confinement: this profile cannot save configuration; edit cordis.patch.yml instead' }
      }
      await editor.edit(entry, (raw) => ({ ...(raw !== null && typeof raw === 'object' ? raw : {}), ...next }))
    }
  } catch (error) {
    return { kind: 'error', text: `read-confinement: the change was not saved: ${describe(error)}` }
  }
  const where = touched.map((list) => (list === 'denyRoots' ? 'protected' : 'readable')).join(' and ')
  return {
    kind: 'success',
    text: `read-confinement: ${word === 'remove' ? 'removed' : 'added'} ${state.paths.display(root)} (${where}).${warning === undefined ? '' : `\nwarning: ${warning}`}`,
  }
}

/**
 * @param {string} word - command word.
 * @returns {('readRoots' | 'denyRoots')[]} lists the word touches.
 */
function rootListsFor(word) {
  if (word === 'allow') return ['readRoots']
  if (word === 'deny') return ['denyRoots']
  return ['readRoots', 'denyRoots']
}

/**
 * @param {unknown} value - candidate list.
 * @returns {string[]} the list's string members.
 */
function asList(value) {
  return Array.isArray(value) ? value.filter((entry) => typeof entry === 'string') : []
}

/**
 * Canonicalize the stored (possibly `~`-relative) configured lists so the
 * renderer can tell a user-set root from a plugin default.
 *
 * @param {object} state - live runtime state.
 * @param {'readRoots' | 'denyRoots'} field - list name.
 * @returns {string[]} canonical roots.
 */
function configuredRoots(state, field) {
  const stored = state.rawConfig[field]
  const raw = asList(stored !== null && typeof stored === 'object' && typeof stored.get === 'function' ? stored.get() : stored)
  return raw
    .map((entry) => {
      try {
        return state.paths.canonical(state.paths.expand(entry))
      } catch {
        return undefined
      }
    })
    .filter((entry) => entry !== undefined)
}

/**
 * @param {object} ctx - plugin context.
 * @param {object} state - live runtime state.
 * @param {string} target - path to classify.
 * @returns {object} renderer inputs for the current session.
 */
function checkInput(ctx, state, target) {
  const session = safeGet(ctx, 'agent')?.session
  const policy = session === undefined ? undefined : safeResolve(ctx, session)
  const cwd = session === undefined
    ? process.cwd()
    : safeGet(ctx, 'workingDirectory')?.get(session) ?? session.header?.cwd ?? process.cwd()
  return {
    state,
    target,
    cwd,
    mode: policy?.mode ?? state.config.fenceModes[0] ?? 'workspace-write',
    workspaceRoot: policy?.workspaceRoot ?? cwd,
  }
}

/**
 * @param {object} ctx - plugin context.
 * @param {object} session - session to resolve.
 * @returns {{ mode: string, workspaceRoot: string } | undefined} the resolved policy.
 */
function safeResolve(ctx, session) {
  try {
    return safeGet(ctx, 'sandboxPolicy')?.resolve({ session })
  } catch {
    return undefined
  }
}

/**
 * @param {string | undefined} file - journal path.
 * @param {number} count - number of trailing lines.
 * @returns {string} the last `count` journal lines.
 */
function journalTail(file, count) {
  if (file === undefined) return 'journal: unavailable'
  const limit = Number.isFinite(count) && count > 0 ? Math.min(Math.trunc(count), 200) : 20
  try {
    const lines = fs.readFileSync(file, 'utf8').trim().split('\n')
    return lines.slice(-limit).join('\n')
  } catch (error) {
    return `journal: ${describe(error)}`
  }
}

/**
 * @returns {string} the installed package version, or `unknown`.
 */
function currentVersion() {
  try {
    const manifest = JSON.parse(fs.readFileSync(new URL('./package.json', import.meta.url), 'utf8'))
    return typeof manifest.version === 'string' ? manifest.version : 'unknown'
  } catch {
    return 'unknown'
  }
}
