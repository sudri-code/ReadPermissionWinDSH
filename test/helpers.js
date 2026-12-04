/**
 * Test helpers: a virtual NTFS filesystem for the Windows path rules.
 *
 * `realpathSync.native` on a real Windows host resolves junctions, symlinks and
 * the on-disk case. Tests run on any host, so the mapping below is the only
 * filesystem those rules see; everything else walks up to the volume root.
 */
import path from 'node:path'

const WIN = path.win32

/**
 * Build a fake `fs` with only the entry point the path helpers use.
 *
 * @param {Record<string, string>} mapping - lower-cased input path to real path.
 * @returns {{ realpathSync: Function }} the fake filesystem.
 */
export function fakeFs(mapping = {}) {
  const entries = new Map(Object.entries(mapping).map(([from, to]) => [WIN.normalize(from).toLowerCase(), WIN.normalize(to)]))
  function realpath(candidate) {
    const key = WIN.normalize(candidate).toLowerCase()
    if (entries.has(key)) return entries.get(key)
    throw Object.assign(new Error(`ENOENT: ${candidate}`), { code: 'ENOENT' })
  }
  realpath.native = realpath
  return { realpathSync: realpath }
}

/** The Windows home used throughout the suite. */
export const HOME = 'C:\\Users\\Tester'

/**
 * @param {object} [overrides] - overrides for `createPathTools`.
 * @returns {import('../lib/paths.js').PathTools} Windows path helpers.
 */
export { WIN }
