import test from 'node:test'
import assert from 'node:assert/strict'
import path from 'node:path'

import { createLabelFence, parseOutcome, RESULT_PREFIX } from '../lib/labels.js'
import { createPathTools } from '../lib/paths.js'
import { fakeFs, HOME, WIN } from './helpers.js'

const paths = createPathTools({ home: HOME, platform: 'win32', path: WIN, fs: fakeFs() })
const ROOT = `${HOME}\\.ssh`
const OTHER = `${HOME}\\.aws`
const WS = 'C:\\work'

function setup(options = {}) {
  const calls = []
  const records = []
  let present = new Map([...(options.present ?? [[ROOT, { birthtimeMs: 1 }]])].map(([key, value]) => [paths.key(key), value]))
  const fence = createLabelFence({
    paths,
    roots: typeof options.roots === 'function' ? options.roots : () => options.roots ?? [ROOT],
    record: (entry) => records.push(entry),
    now: options.now ?? (() => 1_000),
    exists: (root) => present.has(paths.key(root)),
    stat: (root) => present.get(paths.key(root)),
    run: options.run ?? (async (mode, roots) => {
      calls.push({ mode, roots })
      return {
        status: 0,
        stdout: `${RESULT_PREFIX}${JSON.stringify(roots.map((root) => ({ path: root, ok: true, state: 'labelled' })))}`,
      }
    }),
  })
  return {
    fence,
    calls,
    records,
    add: (root, info = { birthtimeMs: 2 }) => present.set(paths.key(root), info),
    remove: (root) => present.delete(paths.key(root)),
  }
}

test('ensure labels every existing protected root and caches the result', async () => {
  const { fence, calls } = setup({ roots: [ROOT, OTHER], present: [[ROOT, { birthtimeMs: 1 }], [OTHER, { birthtimeMs: 1 }]] })
  const first = await fence.ensure(WS)
  assert.equal(first.ok, true)
  assert.deepEqual(calls, [{ mode: 'apply', roots: [ROOT, OTHER] }])
  const second = await fence.ensure(WS)
  assert.equal(second.ok, true)
  assert.equal(calls.length, 1, 'a cached root must not spawn the helper again')
})

test('an absent root is skipped and labelled when it appears', async () => {
  const { fence, calls, add } = setup({ present: new Map() })
  const first = await fence.ensure(WS)
  assert.equal(first.ok, true)
  assert.equal(calls.length, 0, 'nothing exists, so nothing is labelled')
  add(ROOT, { birthtimeMs: 1 })
  const second = await fence.ensure(WS)
  assert.equal(second.ok, true)
  assert.deepEqual(calls, [{ mode: 'apply', roots: [ROOT] }])
})

test('a recreated root is relabelled because its birth time changed', async () => {
  const { fence, calls, add } = setup({ roots: [ROOT] })
  await fence.ensure(WS)
  add(ROOT, { birthtimeMs: 99 })
  const again = await fence.ensure(WS)
  assert.equal(again.ok, true)
  assert.equal(calls.length, 2)
})

test('the shell is refused when the helper reports a root failure', async () => {
  const { fence, records } = setup({
    run: async (mode, roots) => ({
      status: 1,
      stdout: `${RESULT_PREFIX}${JSON.stringify(roots.map((root) => ({ path: root, ok: false, state: 'failed', detail: 'set:5' })))}`,
    }),
  })
  const outcome = await fence.ensure(WS)
  assert.equal(outcome.ok, false)
  assert.match(outcome.detail, /could not be labelled/)
  assert.equal(records.some((entry) => entry.ev === 'label-fence' && entry.act === 'failed'), true)
  assert.equal(fence.status().phase, 'degraded')
})

test('a recent failure backs off instead of spawning the helper per shell call', async () => {
  let runs = 0
  const { fence } = setup({
    run: async () => {
      runs += 1
      return { status: 1, stdout: '' }
    },
  })
  assert.equal((await fence.ensure(WS)).ok, false)
  assert.equal((await fence.ensure(WS)).ok, false)
  assert.equal(runs, 1)
})

test('a protected root overlapping the workspace fails closed without a helper run', async () => {
  const { fence, calls } = setup({ roots: [`${WS}\\.secret`] })
  const outcome = await fence.ensure(WS)
  assert.equal(outcome.ok, false)
  assert.equal(outcome.reason, 'protected-root-overlaps-workspace')
  assert.equal(calls.length, 0)
})

test('a workspace inside a protected root also fails closed', async () => {
  const { fence } = setup({ roots: ['C:\\'] })
  const outcome = await fence.ensure(WS)
  assert.equal(outcome.ok, false)
  assert.equal(outcome.reason, 'protected-root-overlaps-workspace')
})

test('a malformed helper result fails closed', async () => {
  const { fence } = setup({ run: async () => ({ status: 0, stdout: 'noise only' }) })
  const outcome = await fence.ensure(WS)
  assert.equal(outcome.ok, false)
  assert.match(outcome.detail, /could not be labelled|helper returned no|not valid JSON/)
})

test('clear covers cached roots even after they leave the configured list', async () => {
  let configured = [ROOT]
  const { fence, calls } = setup({ roots: () => configured })
  await fence.ensure(WS)
  configured = []
  const clear = await fence.clear()
  assert.equal(clear.ok, true)
  assert.deepEqual(calls.at(-1), { mode: 'clear', roots: [ROOT] })
  assert.equal(fence.status().applied, 0)
})

test('parseOutcome accepts one object, an array, and reports noise', () => {
  assert.deepEqual(parseOutcome({ status: 0, stdout: `${RESULT_PREFIX}{"path":"C:\\\\x","ok":true}` }).results.length, 1)
  assert.equal(parseOutcome({ status: 0, stdout: `${RESULT_PREFIX}[]` }).results.length, 0)
  assert.match(parseOutcome({ status: 0, stdout: 'x' }).error, /no DSH_LABEL_RESULT/)
  assert.match(parseOutcome({ status: null, stdout: '', error: 'boom' }).error, /boom/)
})

test('status reports the phase and per-root failures', async () => {
  const { fence } = setup({
    run: async (mode, roots) => ({
      status: 1,
      stdout: `${RESULT_PREFIX}${JSON.stringify(roots.map((root) => ({ path: root, ok: false, detail: 'WRITE_OWNER denied' })))}`,
    }),
  })
  await fence.ensure(WS)
  const status = fence.status()
  assert.equal(status.phase, 'degraded')
  assert.equal(status.total, 1)
  assert.match(status.failures[0].reason, /WRITE_OWNER/)
})
