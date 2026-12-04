import test from 'node:test'
import assert from 'node:assert/strict'
import path from 'node:path'

import { createPathTools } from '../lib/paths.js'
import { renderStatus, renderCheck } from '../lib/status.js'
import { fakeFs, HOME, WIN } from './helpers.js'

const paths = createPathTools({ home: HOME, platform: 'win32', path: WIN, fs: fakeFs() })

function state(overrides = {}) {
  const { config: configOverride, ...rest } = overrides
  return {
    config: {
      fenceModes: ['read-only', 'workspace-write'],
      outsideAction: 'ask',
      readRoots: ['C:\\Program Files\\DeepSeek Harness\\resources\\app.asar\\dsh'],
      denyRoots: [`${HOME}\\.ssh`],
      allowTempRoots: true,
      strictUnknownTools: false,
      shellReadMode: 'off',
      sessionGrant: true,
      diagnostics: false,
      warnings: [],
      ...configOverride,
    },
    paths,
    tempRoots: [`${HOME}\\AppData\\Local\\Temp`],
    journalFile: `${HOME}\\AppData\\Local\\DeepSeek Harness\\Logs\\read-confinement\\events.ndjson`,
    journalDegraded: false,
    gateInstalled: true,
    provider: 'LocalSandboxProvider',
    ...rest,
  }
}

test('the status never claims a process-read fence', () => {
  const text = renderStatus(state(), '0.1.0')
  assert.match(text, /^read-confinement-win32 0\.1\.0 — ACTIVE \(file tools only\)/)
  assert.match(text, /platform: win32/)
  assert.match(text, /tool reads: gated/)
  assert.match(text, /process reads: NOT confined/)
  assert.match(text, /shell: off/)
  assert.match(text, /shellReadMode: deny-list or block/)
})

test('the block posture is stated as closing the bypass', () => {
  const text = renderStatus(state({ config: { shellReadMode: 'block' } }), '0.1.0')
  assert.match(text, /— ACTIVE$/m)
  assert.match(text, /shell: block/)
  assert.match(text, /bypass is closed/)
})

test('a missing gate or degraded journal reads as DEGRADED', () => {
  assert.match(renderStatus(state({ gateInstalled: false }), '0.1.0'), /DEGRADED/)
  assert.match(renderStatus(state({ journalDegraded: true }), '0.1.0'), /DEGRADED/)
})

test('check explains a protected path as DENY with its rule', () => {
  const text = renderCheck({
    state: state(),
    target: '~\\.ssh\\id_rsa',
    cwd: 'C:\\work',
    mode: 'workspace-write',
    workspaceRoot: 'C:\\work',
  })
  assert.match(text, /DENY \(RC_PROTECTED_PATH\)/)
  assert.match(text, /rule: deny-root/)
})

test('check explains an outside path as ASK', () => {
  const text = renderCheck({ state: state(), target: 'D:\\data\\tax.pdf', cwd: 'C:\\work', mode: 'workspace-write', workspaceRoot: 'C:\\work' })
  assert.match(text, /ASK \(approval prompt\)/)
})

test('check explains a workspace path as ALLOW', () => {
  const text = renderCheck({ state: state(), target: 'README.md', cwd: 'C:\\work', mode: 'workspace-write', workspaceRoot: 'C:\\work' })
  assert.match(text, /ALLOW — rule: workspace/)
})

test('check needs a path', () => {
  assert.match(renderCheck({ state: state(), target: '  ', cwd: 'C:\\', mode: 'workspace-write', workspaceRoot: 'C:\\work' }), /usage/)
})

test('deny-list reports pending, ready and degraded label states honestly', () => {
  const pending = renderStatus(state({ config: { shellReadMode: 'deny-list' } }), '0.1.0')
  assert.match(pending, /— ACTIVE \(labels pending\)/)
  assert.match(pending, /shell: deny-list/)
  assert.match(pending, /before the first shell command/)

  const ready = renderStatus(state({
    config: { shellReadMode: 'deny-list' },
    labelFence: { status: () => ({ phase: 'ready', applied: 3, total: 3, failures: [] }) },
  }), '0.1.0')
  assert.match(ready, /— ACTIVE$/m)
  assert.match(ready, /Medium\+NO_READ_UP on 3 protected roots/)

  const degraded = renderStatus(state({
    config: { shellReadMode: 'deny-list' },
    labelFence: { status: () => ({ phase: 'degraded', applied: 1, total: 2, failures: [], lastError: 'set:5' }) },
  }), '0.1.0')
  assert.match(degraded, /— DEGRADED/)
  assert.match(degraded, /set:5/)
})
