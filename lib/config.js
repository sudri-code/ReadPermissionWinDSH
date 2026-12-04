/**
 * Configuration parsing for the read-confinement plugin (Windows).
 *
 * The row's `config` is untrusted input, so it is parsed exactly once here and
 * everything downstream works with the normalized shape produced by
 * {@link normalizeConfig}. Risky-but-legal values produce recorded warnings
 * instead of being silently accepted.
 *
 * @module read-confinement/config
 */

import nodePath from 'node:path'
import os from 'node:os'

/**
 * Roots that hold durable secrets on a developer's Windows account.
 *
 * `~/.dsh` is the default Harness home; a custom `$DSH_HOME` is appended at
 * parse time. Windows-specific credential stores live under `AppData`, while
 * the dotfiles cover tools that follow the Unix convention on Windows (git,
 * curl, npm, gcloud, gh, gpg, docker).
 */
export const DEFAULT_DENY_ROOTS = Object.freeze([
  '~/.ssh',
  '~/.dsh',
  '~/.aws',
  '~/.azure',
  '~/.config/gcloud',
  '~/.config/gh',
  '~/.config/op',
  '~/.kube',
  '~/.gnupg',
  '~/.docker',
  '~/.netrc',
  '~/_netrc',
  '~/.npmrc',
  '~/.pypirc',
  '~/.git-credentials',
  '~/.password-store',
  '~/AppData/Roaming/gcloud',
  '~/AppData/Roaming/gnupg',
  '~/AppData/Roaming/GitHub CLI',
  '~/AppData/Roaming/Microsoft/Credentials',
  '~/AppData/Local/Microsoft/Credentials',
  '~/AppData/Roaming/Microsoft/Vault',
  '~/AppData/Local/Microsoft/Vault',
])

/** Modes in which the read gate is on by default. */
export const DEFAULT_FENCE_MODES = Object.freeze(['read-only', 'workspace-write'])

export const OUTSIDE_ACTIONS = Object.freeze(['ask', 'deny'])

/**
 * Windows shell postures. `deny-list` applies a Medium+NO_READ_UP mandatory
 * label to the protected roots: the Low-integrity child the ACL runner spawns
 * is denied reads, while the Medium harness and the user's processes keep
 * reading. `block` refuses shell tools outright; `off` leaves the bypass and
 * says so. The labels are applied before the first shell call, not at
 * activation, so a root that cannot be labelled fails the shell closed.
 */
export const SHELL_READ_MODES = Object.freeze(['deny-list', 'block', 'off'])

export const SANDBOX_MODES = Object.freeze(['read-only', 'workspace-write', 'danger-full-access'])

/**
 * Expand `~`, make a path absolute, and normalize its unicode form. Returns
 * `undefined` for a value that is not a non-empty string.
 *
 * @param {unknown} value - candidate root.
 * @param {string} home - home directory used for `~` expansion.
 * @param {typeof nodePath} [path] - path implementation.
 * @returns {string | undefined} normalized absolute path.
 */
export function normalizeRoot(value, home, path = nodePath) {
  if (typeof value !== 'string' || value.trim() === '') return undefined
  const expanded = expandHome(value.trim(), home, path)
  if (!path.isAbsolute(expanded)) return undefined
  return stripSeparator(path.resolve(expanded.normalize('NFC')), path)
}

/**
 * Expand the three `~` spellings the model and the settings page may type.
 *
 * @param {string} value - candidate path.
 * @param {string} home - home directory.
 * @param {typeof nodePath} path - path implementation.
 * @returns {string} the expanded path.
 */
export function expandHome(value, home, path = nodePath) {
  if (home === '') return value
  if (value === '~') return home
  if (value.startsWith('~/') || value.startsWith('~\\')) return path.join(home, value.slice(2))
  return value
}

/**
 * The dsh installation directory, which ships the `dsh-doc` skill sources and
 * contains no user secrets. Absent when the host does not expose it.
 *
 * @param {NodeJS.ProcessEnv} env - process environment.
 * @param {string | undefined} resourcesPath - Electron resources directory.
 * @param {typeof nodePath} [path] - path implementation.
 * @returns {string | undefined} absolute install directory.
 */
export function defaultInstallRoot(env, resourcesPath, path = nodePath) {
  const explicit = normalizeRoot(env.DSH_INSTALL_ROOT, os.homedir(), path)
  if (explicit !== undefined) return explicit
  if (typeof resourcesPath !== 'string' || resourcesPath === '') return undefined
  return stripSeparator(path.join(resourcesPath, 'app.asar', 'dsh'), path)
}

/**
 * @typedef {object} ReadConfinementConfig
 * @property {string[]} fenceModes - sandbox modes in which reads are gated.
 * @property {'ask' | 'deny'} outsideAction - decision for a path outside every root.
 * @property {string[]} readRoots - always-readable roots outside the workspace.
 * @property {string[]} denyRoots - hard-denied roots, evaluated before every allow.
 * @property {boolean} allowTempRoots - permit temp roots without approval.
 * @property {boolean} strictUnknownTools - deny tools without a path extractor.
 * @property {'deny-list' | 'block' | 'off'} shellReadMode - how the process layer is handled.
 * @property {boolean} sessionGrant - remember one approved read per session.
 * @property {boolean} diagnostics - log per-call allow decisions too.
 * @property {string[]} warnings - non-fatal configuration findings.
 */

/**
 * Validate and normalize the plugin configuration.
 *
 * @param {unknown} raw - the row's `config` value.
 * @param {object} [options] - environment overrides for tests.
 * @param {string} [options.home] - home directory.
 * @param {NodeJS.ProcessEnv} [options.env] - process environment.
 * @param {string | undefined} [options.resourcesPath] - Electron resources dir.
 * @param {string} [options.platform] - `process.platform` value.
 * @param {typeof nodePath} [options.path] - path implementation.
 * @returns {{ config: ReadConfinementConfig, errors: string[] }}
 */
export function normalizeConfig(raw, options = {}) {
  const platform = options.platform ?? process.platform
  const path = options.path ?? (platform === 'win32' ? nodePath.win32 : nodePath.posix)
  const home = options.home ?? os.homedir()
  const env = options.env ?? process.env
  const resourcesPath = options.resourcesPath ?? /** @type {string | undefined} */ (process.resourcesPath)
  const errors = []
  const warnings = []
  const input = raw !== null && typeof raw === 'object' && !Array.isArray(raw) ? raw : {}

  const fenceModes = modeList(input.fenceModes, DEFAULT_FENCE_MODES, 'fenceModes', errors)
  const outsideAction = enumValue(input.outsideAction, OUTSIDE_ACTIONS, 'ask', 'outsideAction', errors)
  const shellReadMode = shellMode(input.shellReadMode, errors)

  const readRoots = rootList(input.readRoots, 'readRoots', home, path, errors)
  for (const root of readRoots) {
    if (isVolumeRoot(root, path)) errors.push(`readRoots must not contain a volume root (${root}): that disables the read boundary`)
  }
  const installRoot = defaultInstallRoot(env, resourcesPath, path)
  if (installRoot !== undefined && !readRoots.includes(installRoot)) readRoots.push(installRoot)

  const denyRoots = input.denyRoots === undefined
    ? defaultDenyRoots(home, env, path)
    : rootList(input.denyRoots, 'denyRoots', home, path, errors)

  const config = {
    fenceModes,
    outsideAction,
    readRoots: dedupe(readRoots),
    denyRoots: dedupe(denyRoots),
    allowTempRoots: boolValue(input.allowTempRoots, true),
    strictUnknownTools: boolValue(input.strictUnknownTools, false),
    shellReadMode,
    sessionGrant: boolValue(input.sessionGrant, true),
    diagnostics: boolValue(input.diagnostics, false),
    warnings,
  }

  if (config.denyRoots.length === 0) warnings.push('denyRoots is empty: file secrets are not hard-denied')
  if (config.fenceModes.length === 0) warnings.push('fenceModes is empty: the read gate never engages')
  if (config.shellReadMode === 'off') {
    warnings.push('shellReadMode is off: shell commands can still read protected roots on Windows; use deny-list or block to close that bypass')
  }

  return { config, errors }
}

/**
 * The effective default deny list: the static Windows set plus a custom Harness
 * home when `$DSH_HOME` points somewhere else.
 *
 * @param {string} home - home directory.
 * @param {NodeJS.ProcessEnv} env - process environment.
 * @param {typeof nodePath} path - path implementation.
 * @returns {string[]} absolute default roots.
 */
function defaultDenyRoots(home, env, path) {
  const roots = DEFAULT_DENY_ROOTS
    .map((root) => normalizeRoot(root, home, path))
    .filter((root) => typeof root === 'string')
  const customHome = normalizeRoot(env.DSH_HOME, home, path)
  if (customHome !== undefined && !roots.some((root) => samePath(root, customHome, path))) {
    roots.push(customHome)
  }
  return roots
}

/**
 * @param {unknown} value - candidate list.
 * @param {string[]} fallback - value used when the field is absent.
 * @param {string} field - field name for the error text.
 * @param {string[]} errors - collected validation errors.
 * @returns {string[]} validated modes.
 */
function modeList(value, fallback, field, errors) {
  if (value === undefined) return [...fallback]
  if (!Array.isArray(value)) {
    errors.push(`${field} must be an array of sandbox modes`)
    return [...fallback]
  }
  const valid = value.filter((entry) => SANDBOX_MODES.includes(entry))
  if (valid.length !== value.length) errors.push(`${field} contains an unknown sandbox mode`)
  return valid
}

/**
 * Windows has no kernel read filter to switch on: only `off` and `block` are
 * honest. The macOS vocabulary is rejected with an explanation instead of
 * being silently downgraded to `off` (which would look protected).
 *
 * @param {unknown} value - candidate value.
 * @param {string[]} errors - collected validation errors.
 * @returns {'off' | 'block'} the accepted posture.
 */
function shellMode(value, errors) {
  if (value === undefined) return 'deny-list'
  if (typeof value === 'string' && SHELL_READ_MODES.includes(value)) return /** @type {'deny-list' | 'block' | 'off'} */ (value)
  if (value === 'allow-list') {
    errors.push('shellReadMode "allow-list" is macOS-only: Windows has no readable-root allow-list for subprocesses; use deny-list, block or off')
  } else {
    errors.push(`shellReadMode must be one of: ${SHELL_READ_MODES.join(', ')}`)
  }
  return 'deny-list'
}

/**
 * @param {unknown} value - candidate.
 * @param {readonly string[]} allowed - vocabulary.
 * @param {string} fallback - value used when the field is absent or invalid.
 * @param {string} field - field name for the error text.
 * @param {string[]} errors - collected validation errors.
 * @returns {string} the accepted value.
 */
function enumValue(value, allowed, fallback, field, errors) {
  if (value === undefined) return fallback
  if (typeof value !== 'string' || !allowed.includes(value)) {
    errors.push(`${field} must be one of: ${allowed.join(', ')}`)
    return fallback
  }
  return value
}

/**
 * @param {unknown} value - candidate root list.
 * @param {string} field - field name for the error text.
 * @param {string} home - home directory.
 * @param {typeof nodePath} path - path implementation.
 * @param {string[]} errors - collected validation errors.
 * @returns {string[]} normalized absolute roots.
 */
function rootList(value, field, home, path, errors) {
  if (value === undefined) return []
  if (!Array.isArray(value)) {
    errors.push(`${field} must be an array of absolute paths`)
    return []
  }
  const roots = []
  for (const entry of value) {
    const root = normalizeRoot(entry, home, path)
    if (root === undefined) errors.push(`${field} entry is not an absolute path: ${String(entry)}`)
    else roots.push(root)
  }
  return roots
}

/**
 * @param {string} candidate - normalized path.
 * @param {typeof nodePath} path - path implementation.
 * @returns {boolean} whether the path is a drive or UNC-share root.
 */
function isVolumeRoot(candidate, path) {
  const root = stripSeparator(path.parse(candidate).root, path)
  return samePath(candidate, root, path)
}

/**
 * @param {string} left - path.
 * @param {string} right - path.
 * @param {typeof nodePath} path - path implementation.
 * @returns {boolean} case-insensitive equality after normalization.
 */
function samePath(left, right, path) {
  return stripSeparator(path.normalize(left), path).toLowerCase() === stripSeparator(path.normalize(right), path).toLowerCase()
}

/**
 * Drop a trailing separator unless the value is a root.
 *
 * @param {string} value - path.
 * @param {typeof nodePath} path - path implementation.
 * @returns {string} normalized path.
 */
function stripSeparator(value, path) {
  const root = path.parse(value).root
  if (value.length > root.length && (value.endsWith(path.sep) || value.endsWith('/'))) return value.slice(0, -1)
  return value
}

/**
 * @param {unknown} value - candidate value.
 * @param {boolean} fallback - value used when the field is absent.
 * @returns {boolean} the accepted boolean.
 */
function boolValue(value, fallback) {
  return typeof value === 'boolean' ? value : fallback
}

/**
 * @param {string[]} values - possibly duplicated entries.
 * @returns {string[]} order-preserving unique entries.
 */
function dedupe(values) {
  return [...new Set(values)]
}
