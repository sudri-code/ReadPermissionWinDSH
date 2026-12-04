import test from 'node:test'
import assert from 'node:assert/strict'
import path from 'node:path'

import { changeRoot, normalizeRootInput, renderRoots } from '../lib/roots.js'
import { createPathTools } from '../lib/paths.js'
import { fakeFs, HOME, WIN } from './helpers.js'

const paths = createPathTools({ home: HOME, platform: 'win32', path: WIN, fs: fakeFs() })
const base = {
  home: HOME,
  expand: paths.expand,
  canonical: paths.canonical,
  isAbsolute: paths.isAbsolute,
  isVolumeRoot: paths.isVolumeRoot,
}

test('a user-supplied root is expanded and canonicalized', () => {
  assert.equal(normalizeRootInput('~\\docs', base).root, `${HOME}\\docs`)
  assert.equal(normalizeRootInput('C:\\work\\', base).root, 'C:\\work')
  assert.match(normalizeRootInput('relative\\x', base).error, /not an absolute path/)
  assert.match(normalizeRootInput('C:\\', base).error, /volume root/)
  assert.match(normalizeRootInput('\\\\server\\share', base).error, /volume root/)
  assert.match(normalizeRootInput('  ', base).error, /root is required/)
})

test('adding a root appends it and refuses duplicates case-insensitively', () => {
  const first = changeRoot({ raw: {}, action: 'add', list: 'readRoots', root: 'D:\\shared', effective: [], paths })
  assert.deepEqual(first.config.readRoots, ['D:\\shared'])
  const duplicate = changeRoot({ raw: first.config, action: 'add', list: 'readRoots', root: 'd:\\SHARED', effective: ['D:\\shared'], paths })
  assert.match(duplicate.error, /already in readRoots/)
})

test('removing a default root writes the remaining list explicitly', () => {
  const result = changeRoot({
    raw: {},
    action: 'remove',
    list: 'denyRoots',
    root: `${HOME}\\.ssh`,
    effective: [`${HOME}\\.ssh`, `${HOME}\\.dsh`],
    paths,
  })
  assert.deepEqual(result.config.denyRoots, [`${HOME}\\.dsh`])
})

test('removing the last protected root warns that secrets are no longer denied', () => {
  const result = changeRoot({ raw: {}, action: 'remove', list: 'denyRoots', root: `${HOME}\\.ssh`, effective: [`${HOME}\\.ssh`], paths })
  assert.deepEqual(result.config.denyRoots, [])
  assert.match(result.warning, /no longer hard-denied/)
})

test('a read root that covers a protected root carries a warning, even from a tilde spelling', () => {
  const result = changeRoot({
    raw: { denyRoots: ['~/.ssh'] },
    action: 'add',
    list: 'readRoots',
    root: HOME,
    effective: [],
    paths,
  })
  assert.deepEqual(result.config.readRoots, [HOME])
  assert.match(result.warning, /deny rule still wins/)
})

test('removing an absent root is an error, not a silent no-op', () => {
  const result = changeRoot({ raw: {}, action: 'remove', list: 'readRoots', root: 'D:\\x', effective: ['D:\\y'], paths })
  assert.match(result.error, /is not in readRoots/)
})

test('the listing marks which roots are plugin defaults', () => {
  const text = renderRoots({
    readRoots: ['C:\\Program Files\\dsh', 'D:\\shared'],
    denyRoots: [`${HOME}\\.ssh`],
    configuredReadRoots: ['D:\\shared'],
    configuredDenyRoots: [],
    paths,
  })
  assert.match(text, /C:\\Program Files\\dsh \(plugin default\)/)
  assert.match(text, /~\\\.ssh \(plugin default\)/)
  assert.match(text, /allow <path>/)
})
