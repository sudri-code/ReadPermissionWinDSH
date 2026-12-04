import test from 'node:test'
import assert from 'node:assert/strict'
import path from 'node:path'

import { normalizeConfig, DEFAULT_DENY_ROOTS } from '../lib/config.js'
import { HOME, WIN } from './helpers.js'

function config(raw, options = {}) {
  return normalizeConfig(raw, {
    home: HOME,
    env: {},
    resourcesPath: undefined,
    platform: 'win32',
    path: WIN,
    ...options,
  })
}

test('defaults fence the two confined modes, ask outside roots, and state the shell gap', () => {
  const { config: value, errors } = config(undefined)
  assert.deepEqual(errors, [])
  assert.deepEqual(value.fenceModes, ['read-only', 'workspace-write'])
  assert.equal(value.outsideAction, 'ask')
  assert.equal(value.shellReadMode, 'deny-list')
  assert.equal(value.sessionGrant, true)
  assert.deepEqual(value.denyRoots, DEFAULT_DENY_ROOTS.map((root) => WIN.join(HOME, root.slice(2))))
  assert.equal(value.warnings.some((warning) => warning.includes('shellReadMode is off')), false)
})

test('the default protected roots cover Windows credential stores', () => {
  const { config: value } = config(undefined)
  assert.ok(value.denyRoots.some((root) => root.endsWith('\\AppData\\Roaming\\Microsoft\\Credentials')))
  assert.ok(value.denyRoots.some((root) => root.endsWith('\\AppData\\Local\\Microsoft\\Vault')))
  assert.equal(value.denyRoots.some((root) => root.endsWith('\\Microsoft\\Protect')), false, 'DPAPI Protect is not labelable on every host')
  assert.equal(value.shellReadMode, 'deny-list')
  assert.ok(value.denyRoots.includes(`${HOME}\\.ssh`))
  assert.ok(value.denyRoots.includes(`${HOME}\\.dsh`))
})

test('a custom DSH_HOME joins the default protected roots', () => {
  const { config: value } = config(undefined, { env: { DSH_HOME: 'D:\\harness-home' } })
  assert.ok(value.denyRoots.includes('D:\\harness-home'))
})

test('explicit protected roots are used verbatim and not extended by DSH_HOME', () => {
  const { config: value } = config({ denyRoots: ['~/.ssh'] }, { env: { DSH_HOME: 'D:\\harness-home' } })
  assert.deepEqual(value.denyRoots, [`${HOME}\\.ssh`])
})

test('roots expand both tilde spellings and normalize separators', () => {
  const { config: value } = config({ readRoots: ['~/docs', '~\\shared'], denyRoots: ['~/.ssh'] })
  assert.deepEqual(value.readRoots.filter((root) => root.startsWith(HOME)), [`${HOME}\\docs`, `${HOME}\\shared`])
  assert.deepEqual(value.denyRoots, [`${HOME}\\.ssh`])
})

test('the install directory is readable without being configured', () => {
  const { config: value } = config({}, { resourcesPath: 'C:\\Program Files\\DeepSeek Harness\\resources' })
  assert.ok(value.readRoots.includes('C:\\Program Files\\DeepSeek Harness\\resources\\app.asar\\dsh'))
})

test('an unknown mode, action or shell posture is a validation error', () => {
  const { errors } = config({ fenceModes: ['root'], outsideAction: 'maybe', shellReadMode: 'nope' })
  assert.equal(errors.length, 3)
})

test('the Windows shell vocabulary includes deny-list; the macOS-only allow-list is rejected', () => {
  for (const mode of ['deny-list', 'block']) {
    const { config: value, errors } = config({ shellReadMode: mode })
    assert.deepEqual(errors, [])
    assert.equal(value.shellReadMode, mode)
  }
  const allow = config({ shellReadMode: 'allow-list' })
  assert.match(allow.errors.join(' '), /macOS-only/)
  assert.equal(allow.config.shellReadMode, 'deny-list')
  const off = config({ shellReadMode: 'off' })
  assert.equal(off.config.warnings.some((warning) => warning.includes('shellReadMode is off')), true)
})

test('a volume root as a readable root is refused instead of disabling the boundary', () => {
  for (const root of ['C:\\', 'D:/', '\\\\server\\share']) {
    const { errors } = config({ readRoots: [root] })
    assert.match(errors.join(' '), /volume root/)
  }
})

test('a volume root is allowed as a protected root', () => {
  const { errors } = config({ denyRoots: ['D:\\'] })
  assert.deepEqual(errors, [])
})

test('an empty deny list is legal but recorded as a warning', () => {
  const { config: value, errors } = config({ denyRoots: [] })
  assert.deepEqual(errors, [])
  assert.equal(value.warnings.some((warning) => warning.includes('denyRoots is empty')), true)
})

test('a relative root is a validation error', () => {
  const { errors } = config({ readRoots: ['relative\\path'] })
  assert.match(errors.join(' '), /not an absolute path/)
})

test('UNC read roots are accepted when they are not the share root itself', () => {
  const { config: value, errors } = config({ readRoots: ['\\\\server\\share\\team'] })
  assert.deepEqual(errors, [])
  assert.ok(value.readRoots.includes('\\\\server\\share\\team'))
})
