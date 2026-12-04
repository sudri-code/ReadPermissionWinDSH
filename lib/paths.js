/**
 * Path identity for read decisions on Windows.
 *
 * Windows is case-insensitive by default, accepts both separators, and has
 * three shapes of absolute path (drive, drive-relative, UNC). `startsWith` on
 * raw strings is not containment: `C:\work-evil` would pass a `C:\work` prefix
 * test, and a differently-cased spelling of a protected directory would pass a
 * `~/.ssh` deny root. Every comparison therefore runs on a canonical identity:
 * the native real path of the nearest existing ancestor with the missing suffix
 * re-attached, scrubbed of the `\\?\` long-path prefix, unicode-normalized and
 * case-folded.
 *
 * The path implementation is injectable so the Windows rules can be tested on
 * any host with `node:path`'s `win32` implementation.
 *
 * @module read-confinement/paths
 */

import nodeFs from 'node:fs'
import nodePath from 'node:path'

/**
 * @typedef {object} PathTools
 * @property {(candidate: string) => string} canonical - absolute real identity.
 * @property {(candidate: string) => string} key - comparison key for canonical paths.
 * @property {(child: string, parent: string) => boolean} isUnder - containment test.
 * @property {(candidate: string) => string} display - `~`-relative spelling for humans.
 * @property {(candidate: string) => string} expand - absolute path with `~` resolved.
 * @property {(cwd: string, value: string) => string} resolve - absolute path from a model argument.
 * @property {(candidate: string) => boolean} isAbsolute - absolute-path test.
 * @property {(candidate: string) => boolean} isVolumeRoot - drive or UNC-share root test.
 * @property {string} separator - the platform separator.
 */

/**
 * Build the path helpers for one host.
 *
 * @param {object} [options] - injection points for tests.
 * @param {typeof nodeFs} [options.fs] - filesystem implementation.
 * @param {string} [options.platform] - `process.platform` value.
 * @param {string} [options.home] - home directory.
 * @param {typeof nodePath} [options.path] - path implementation.
 * @returns {PathTools} path helpers.
 */
export function createPathTools(options = {}) {
  const fs = options.fs ?? nodeFs
  const platform = options.platform ?? process.platform
  const path = options.path ?? (platform === 'win32' ? nodePath.win32 : nodePath.posix)
  const home = stripSeparator(options.home ?? (platform === 'win32' ? process.env.USERPROFILE : process.env.HOME) ?? '', path)
  const caseInsensitive = platform === 'win32' || platform === 'darwin'
  const separator = path.sep

  /**
   * Canonical identity of `candidate`: the native real path when it exists,
   * otherwise the real path of its nearest existing ancestor with the missing
   * suffix re-attached. A non-ENOENT filesystem failure falls back to the same
   * walk instead of throwing inside a tool gate.
   *
   * @param {string} candidate - absolute or relative path.
   * @returns {string} canonical absolute path.
   */
  function canonical(candidate) {
    if (typeof candidate !== 'string' || candidate.trim() === '') return ''
    const absolute = stripSeparator(path.resolve(candidate.normalize('NFC')), path)
    let current = absolute
    /** @type {string[]} */
    const missing = []
    for (;;) {
      const real = tryRealpath(current)
      if (real !== undefined) {
        const base = normalizeReal(real, path)
        return missing.length === 0 ? base : path.join(base, ...missing)
      }
      const parent = path.dirname(current)
      if (parent === current) return absolute
      missing.unshift(path.basename(current))
      current = parent
    }
  }

  /**
   * @param {string} candidate - path to resolve.
   * @returns {string | undefined} native real path when available.
   */
  function tryRealpath(candidate) {
    try {
      const realpath = fs.realpathSync?.native ?? fs.realpathSync
      if (typeof realpath !== 'function') return undefined
      return realpath(candidate)
    } catch {
      return undefined
    }
  }

  /**
   * @param {string} candidate - canonical path.
   * @returns {string} comparison key.
   */
  function key(candidate) {
    const normalized = stripSeparator(path.normalize(candidate.normalize('NFC')), path)
    return caseInsensitive ? normalized.toLowerCase() : normalized
  }

  /**
   * @param {string} child - canonical path.
   * @param {string} parent - canonical root.
   * @returns {boolean} whether `child` is `parent` or lies beneath it.
   */
  function isUnder(child, parent) {
    if (typeof child !== 'string' || typeof parent !== 'string') return false
    const childKey = key(child)
    const parentKey = key(parent)
    if (childKey === parentKey) return true
    const prefix = parentKey.endsWith(separator) ? parentKey : parentKey + separator
    return childKey.startsWith(prefix)
  }

  /**
   * @param {string} candidate - absolute path.
   * @returns {string} `~`-relative spelling when beneath home.
   */
  function display(candidate) {
    if (home === '' || typeof candidate !== 'string' || candidate === '') return candidate
    if (!isUnder(candidate, home)) return candidate
    const suffix = candidate.slice(home.length)
    return suffix === '' ? '~' : `~${suffix}`
  }

  /**
   * @param {string} candidate - path, possibly `~`-relative.
   * @returns {string} an absolute path with `~` resolved.
   */
  function expand(candidate) {
    if (home === '') return candidate
    if (candidate === '~') return home
    if (candidate.startsWith('~/') || candidate.startsWith('~\\')) return path.join(home, candidate.slice(2))
    return candidate
  }

  /**
   * Resolve a model-supplied path against the session directory. Handles drive
   * letters (`C:\x`), UNC shares (`\\server\share\x`) and both separators.
   *
   * @param {string} cwd - session working directory.
   * @param {string} value - path from the model.
   * @returns {string} absolute path.
   */
  function resolve(cwd, value) {
    return path.resolve(cwd === '' ? path.sep : cwd, value)
  }

  /**
   * @param {string} candidate - path to test.
   * @returns {boolean} whether the path is absolute under this platform.
   */
  function isAbsolute(candidate) {
    return typeof candidate === 'string' && path.isAbsolute(candidate)
  }

  /**
   * A drive root (`C:\`) or a UNC share root (`\\server\share`) as a read root
   * would disable the boundary, exactly like `/` on POSIX.
   *
   * @param {string} candidate - path to test.
   * @returns {boolean} whether the path is a volume root.
   */
  function isVolumeRoot(candidate) {
    if (typeof candidate !== 'string' || candidate === '') return false
    const normalized = stripSeparator(path.resolve(candidate), path)
    const root = path.parse(normalized).root
    return key(normalized) === key(stripSeparator(root, path))
  }

  return { canonical, key, isUnder, display, expand, resolve, isAbsolute, isVolumeRoot, separator }
}

/**
 * Drop a trailing separator unless the path is itself a root.
 *
 * @param {string} value - path.
 * @param {typeof nodePath} path - path implementation.
 * @returns {string} normalized path without a trailing separator.
 */
export function stripSeparator(value, path) {
  if (typeof value !== 'string' || value.length === 0) return value
  const root = path.parse(value).root
  if (value.length > root.length && (value.endsWith(path.sep) || value.endsWith('/'))) {
    return value.slice(0, -1)
  }
  return value
}

/**
 * Normalize a native real path: remove the Win32 extended-length prefix that
 * `realpathSync.native` can return and collapse separators.
 *
 * @param {string} value - native real path.
 * @returns {string} a normal absolute path.
 */
function normalizeReal(value, path) {
  let next = value
  if (next.startsWith('\\\\?\\UNC\\')) next = `\\\\${next.slice(8)}`
  else if (next.startsWith('\\\\?\\')) next = next.slice(4)
  return stripSeparator(path.normalize(next), path)
}
