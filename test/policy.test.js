import test from 'node:test'
import assert from 'node:assert/strict'
import path from 'node:path'

import { decide, decideAll, DECISION, CODE } from '../lib/policy.js'
import { createPathTools } from '../lib/paths.js'
import { fakeFs, HOME, WIN } from './helpers.js'

const paths = createPathTools({ home: HOME, platform: 'win32', path: WIN, fs: fakeFs() })
const WORKSPACE = 'C:\\work'
const TEMP = `${HOME}\\AppData\\Local\\Temp`

const config = {
  fenceModes: ['read-only', 'workspace-write'],
  outsideAction: 'ask',
  readRoots: ['D:\\shared'],
  denyRoots: [`${HOME}\\.ssh`],
  allowTempRoots: true,
  strictUnknownTools: false,
  shellReadMode: 'off',
  sessionGrant: true,
  diagnostics: false,
  warnings: [],
}
const tempRoots = [TEMP]

function decideOne(canonicalPath, overrides = {}) {
  return decide({
    canonicalPath,
    workspaceRoot: WORKSPACE,
    mode: 'workspace-write',
    config,
    tempRoots,
    paths,
    intent: 'read',
    ...overrides,
  })
}

test('a protected path is denied before any allow rule applies', () => {
  const decision = decideOne(`${HOME}\\.ssh\\id_rsa`)
  assert.equal(decision.kind, DECISION.DENY)
  assert.equal(decision.code, CODE.PROTECTED_PATH)
  assert.equal(decision.rule, 'deny-root')
})

test('a differently-cased protected spelling is still denied', () => {
  const decision = decideOne(`${HOME}\\.SSH\\id_rsa`)
  assert.equal(decision.kind, DECISION.DENY)
})

test('a protected path stays denied even when listed as a read root', () => {
  const decision = decideOne(`${HOME}\\.ssh\\id_rsa`, { config: { ...config, readRoots: [`${HOME}\\.ssh`] } })
  assert.equal(decision.kind, DECISION.DENY)
})

test('the workspace, configured roots and temp are allowed without approval', () => {
  assert.equal(decideOne('C:\\work\\src\\a.ts').rule, 'workspace')
  assert.equal(decideOne('D:\\shared\\lib.js').rule, 'read-root')
  assert.equal(decideOne(`${TEMP}\\x.txt`).rule, 'temp-root')
})

test('a path on another drive follows the configured outside action', () => {
  assert.equal(decideOne('D:\\data\\tax.pdf').kind, DECISION.ASK)
  const denied = decideOne('D:\\data\\tax.pdf', { config: { ...config, outsideAction: 'deny' } })
  assert.equal(denied.kind, DECISION.DENY)
  assert.equal(denied.code, CODE.READ_DENIED)
})

test('a mode outside fenceModes is not gated', () => {
  const decision = decideOne(`${HOME}\\.ssh\\id_rsa`, { mode: 'danger-full-access' })
  assert.equal(decision.kind, DECISION.ALLOW)
  assert.equal(decision.rule, 'mode-ungated')
})

test('a write intent leaves refusal to the write fence except for protected paths', () => {
  assert.equal(decideOne('D:\\data\\out.txt', { intent: 'write' }).rule, 'write-intent')
  assert.equal(decideOne(`${HOME}\\.ssh\\id_rsa`, { intent: 'write' }).kind, DECISION.DENY)
})

test('one protected path denies a whole multi-path call', () => {
  const decision = decideAll({
    canonicalPaths: ['C:\\work\\a.ts', `${HOME}\\.ssh\\id_rsa`],
    workspaceRoot: WORKSPACE,
    mode: 'workspace-write',
    config,
    tempRoots,
    paths,
    intent: 'read',
  })
  assert.equal(decision.kind, DECISION.DENY)
})

test('every outside path is collected into one approval', () => {
  const decision = decideAll({
    canonicalPaths: ['D:\\a.txt', 'E:\\b.txt'],
    workspaceRoot: WORKSPACE,
    mode: 'workspace-write',
    config,
    tempRoots,
    paths,
    intent: 'read',
  })
  assert.equal(decision.kind, DECISION.ASK)
  assert.deepEqual(decision.paths, ['D:\\a.txt', 'E:\\b.txt'])
})
