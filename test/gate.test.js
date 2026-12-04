import test from 'node:test'
import assert from 'node:assert/strict'
import path from 'node:path'

import { createGate } from '../lib/gate.js'
import { createPathTools } from '../lib/paths.js'
import { CODE } from '../lib/policy.js'
import { fakeFs, HOME, WIN } from './helpers.js'

const WS = 'C:\\work'

function baseConfig(overrides = {}) {
  return {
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
    ...overrides,
  }
}

function setup(options = {}) {
  const records = []
  const grants = new Map()
  const calls = []
  const approval = options.approval === undefined
    ? {
      request: async (request) => {
        calls.push(request)
        return options.outcome ?? 'allowed-once'
      },
    }
    : options.approval
  const gate = createGate({
    config: baseConfig(options.config),
    paths: createPathTools({ home: HOME, platform: 'win32', path: WIN, fs: fakeFs(options.fs) }),
    tempRoots: [`${HOME}\\AppData\\Local\\Temp`],
    extraTools: {},
    record: (entry) => records.push(entry),
    approval: () => approval ?? undefined,
    workingDirectory: () => options.workspace ?? WS,
    resolvePolicy: () => ({ mode: options.mode ?? 'workspace-write', workspaceRoot: options.workspace ?? WS }),
    grants: {
      has: (sessionId, key) => grants.get(sessionId)?.has(key) ?? false,
      add: (sessionId, key) => {
        const granted = grants.get(sessionId) ?? new Set()
        granted.add(key)
        grants.set(sessionId, granted)
      },
    },
    shellFence: options.shellFence,
  })
  return { gate, records, calls, grants }
}

function exec(name, args, { id = 'c1', session = 's1' } = {}) {
  return {
    name,
    arguments: args,
    callId: id,
    signal: new AbortController().signal,
    agent: { session: { id: session, header: { cwd: WS } } },
  }
}

const allowDownstream = async () => ({ kind: 'allow' })

test('reading inside the workspace needs no approval', async () => {
  const { gate, calls } = setup()
  const decision = await gate.preExecute(exec('read', { file_path: `${WS}\\README.md` }), allowDownstream)
  assert.deepEqual(decision, { kind: 'allow' })
  assert.equal(calls.length, 0)
})

test('an outside read asks once and the approval is remembered for the session', async () => {
  const { gate, calls } = setup()
  const first = await gate.preExecute(exec('read', { file_path: 'D:\\data\\tax.pdf' }), allowDownstream)
  assert.deepEqual(first, { kind: 'allow' })
  assert.equal(calls.length, 1)
  assert.match(calls[0].reason, /read-outside-workspace/)
  assert.match(calls[0].displayReason.en, /outside the workspace/)
  assert.match(calls[0].displayReason.ru, /вне рабочей области/)

  const second = await gate.preExecute(exec('read', { file_path: 'D:\\data\\tax.pdf' }, { id: 'c2' }), allowDownstream)
  assert.deepEqual(second, { kind: 'allow' })
  assert.equal(calls.length, 1)
})

test('a protected path is denied without a prompt, including a differently-cased spelling', async () => {
  const { gate, calls } = setup()
  const decision = await gate.preExecute(exec('read', { file_path: `${HOME}\\.SSH\\id_rsa` }), allowDownstream)
  assert.equal(decision.kind, 'deny')
  assert.equal(decision.info.code, CODE.PROTECTED_PATH)
  assert.equal(calls.length, 0)
})

test('a rejected approval denies the call with a stable code', async () => {
  const { gate } = setup({ outcome: 'rejected' })
  const decision = await gate.preExecute(exec('read', { file_path: 'D:\\data\\tax.pdf' }), allowDownstream)
  assert.equal(decision.kind, 'deny')
  assert.equal(decision.info.code, CODE.APPROVAL_REJECTED)
})

test('a cancelled approval is reported as cancelled, not as a refusal', async () => {
  const { gate } = setup({ outcome: 'cancelled' })
  const decision = await gate.preExecute(exec('read', { file_path: 'D:\\data\\tax.pdf' }), allowDownstream)
  assert.equal(decision.kind, 'deny')
  assert.equal(decision.info.code, CODE.APPROVAL_CANCELLED)
})

test('no approval channel fails closed', async () => {
  const { gate } = setup({ approval: null })
  const decision = await gate.preExecute(exec('read', { file_path: 'D:\\data\\tax.pdf' }), allowDownstream)
  assert.equal(decision.kind, 'deny')
  assert.equal(decision.info.code, CODE.APPROVAL_UNAVAILABLE)
})

test('a throwing approval channel fails closed', async () => {
  const { gate } = setup({ approval: { request: async () => { throw new Error('answerer exploded') } } })
  const decision = await gate.preExecute(exec('read', { file_path: 'D:\\data\\tax.pdf' }), allowDownstream)
  assert.equal(decision.kind, 'deny')
  assert.equal(decision.info.code, CODE.APPROVAL_UNAVAILABLE)
})

test('a downstream denial is never widened into permission', async () => {
  const { gate } = setup()
  const denied = await gate.preExecute(exec('read', { file_path: `${WS}\\a` }), async () => ({ kind: 'deny', reason: 'other policy' }))
  assert.deepEqual(denied, { kind: 'deny', reason: 'other policy' })
})

test('outsideAction deny refuses without asking', async () => {
  const { gate, calls } = setup({ config: { outsideAction: 'deny' } })
  const decision = await gate.preExecute(exec('read', { file_path: 'D:\\data\\tax.pdf' }), allowDownstream)
  assert.equal(decision.kind, 'deny')
  assert.equal(calls.length, 0)
})

test('a listing root outside the workspace asks before searching', async () => {
  const { gate, calls } = setup()
  const decision = await gate.preExecute(exec('glob', { pattern: '*', path: 'C:\\' }), allowDownstream)
  assert.deepEqual(decision, { kind: 'allow' })
  assert.equal(calls.length, 1)
  assert.match(calls[0].displayReason.en, /outside the workspace/)
})

test('danger-full-access leaves every read alone', async () => {
  const { gate, calls } = setup({ mode: 'danger-full-access' })
  const decision = await gate.preExecute(exec('read', { file_path: `${HOME}\\.ssh\\id_rsa` }), allowDownstream)
  assert.deepEqual(decision, { kind: 'allow' })
  assert.equal(calls.length, 0)
})

test('an unknown tool is allowed by default and reported as a coverage gap', async () => {
  const seen = []
  const gate = createGate({
    config: baseConfig(),
    paths: createPathTools({ home: HOME, platform: 'win32', path: WIN, fs: fakeFs() }),
    tempRoots: [],
    extraTools: {},
    record: () => {},
    approval: () => undefined,
    workingDirectory: () => WS,
    resolvePolicy: () => ({ mode: 'workspace-write', workspaceRoot: WS }),
    grants: { has: () => false, add: () => {} },
    onUnknownTool: (tool) => seen.push(tool),
  })
  const decision = await gate.preExecute(exec('mcp_fs', { file: 'D:\\data\\x' }), allowDownstream)
  assert.deepEqual(decision, { kind: 'allow' })
  assert.deepEqual(seen, ['mcp_fs'])
})

test('strictUnknownTools denies a tool without a path declaration', async () => {
  const { gate } = setup({ config: { strictUnknownTools: true } })
  const decision = await gate.preExecute(exec('mcp_fs', { file: 'D:\\data\\x' }), allowDownstream)
  assert.equal(decision.kind, 'deny')
  assert.equal(decision.info.code, CODE.UNKNOWN_TOOL)
})

test('an unparsable patch is denied instead of reaching the filesystem', async () => {
  const { gate } = setup()
  const decision = await gate.preExecute(exec('apply_patch', { input: '*** Add File: C:\\secret' }), allowDownstream)
  assert.equal(decision.kind, 'deny')
})

test('a listing result that resolves into a protected root is blocked', async () => {
  const records = []
  const gate = createGate({
    config: baseConfig({ denyRoots: ['C:\\secrets'] }),
    paths: createPathTools({
      home: HOME,
      platform: 'win32',
      path: WIN,
      fs: fakeFs({ 'C:\\work\\link': 'C:\\secrets', 'C:\\work\\link\\id_rsa': 'C:\\secrets\\id_rsa' }),
    }),
    tempRoots: [],
    extraTools: {},
    record: (entry) => records.push(entry),
    approval: () => ({ request: async () => 'allowed-once' }),
    workingDirectory: () => WS,
    resolvePolicy: () => ({ mode: 'workspace-write', workspaceRoot: WS }),
    grants: { has: () => false, add: () => {} },
  })
  const call = exec('glob', { pattern: '*', path: WS }, { id: 'c9' })
  await gate.preExecute(call, allowDownstream)
  const blocked = await gate.postExecute(
    call,
    { isError: false, value: { paths: ['link\\id_rsa'] }, content: [] },
    async () => ({ kind: 'accept' }),
  )
  assert.equal(blocked.kind, 'block')
  assert.equal(blocked.info.code, CODE.LISTING_BLOCKED)
  assert.equal(blocked.feedback[0].text.includes('id_rsa'), false)
  assert.ok(records.some((entry) => entry.ev === 'listing-blocked'))
})

test('a listed path outside the workspace but not protected is left alone', async () => {
  const { gate } = setup()
  const call = exec('glob', { pattern: '*', path: WS })
  await gate.preExecute(call, allowDownstream)
  const downstream = { kind: 'accept', content: [] }
  const result = await gate.postExecute(
    call,
    { isError: false, value: { paths: ['D:\\data\\x.txt'] }, content: [] },
    async () => downstream,
  )
  assert.deepEqual(result, downstream)
})

test('a listing approved for a root passes results under that root', async () => {
  const { gate } = setup()
  const call = exec('glob', { pattern: '*', path: 'C:\\' })
  await gate.preExecute(call, allowDownstream)
  const downstream = { kind: 'accept', content: [] }
  const result = await gate.postExecute(
    call,
    { isError: false, value: { paths: ['C:\\Windows\\notepad.exe', 'D:\\data\\x'] }, content: [] },
    async () => downstream,
  )
  assert.deepEqual(result, downstream)
})

test('a listing root is never remembered as a session grant', async () => {
  const { gate, calls } = setup()
  await gate.preExecute(exec('glob', { pattern: '*', path: 'D:\\other\\sub' }, { id: 'c1' }), allowDownstream)
  await gate.preExecute(exec('glob', { pattern: '*', path: 'D:\\other\\sub' }, { id: 'c2' }), allowDownstream)
  assert.equal(calls.length, 2)
})

test('an error result is never re-blocked', async () => {
  const { gate } = setup()
  const call = exec('grep', { pattern: 'x', path: WS })
  await gate.preExecute(call, allowDownstream)
  const result = await gate.postExecute(
    call,
    { isError: true, error: { message: 'boom' }, content: [] },
    async () => ({ kind: 'accept' }),
  )
  assert.deepEqual(result, { kind: 'accept' })
})

test('an approval in one session does not leak into another', async () => {
  const { gate, calls } = setup()
  await gate.preExecute(exec('read', { file_path: 'D:\\data\\a' }, { session: 'sa', id: 'a1' }), allowDownstream)
  await gate.preExecute(exec('read', { file_path: 'D:\\data\\a' }, { session: 'sb', id: 'b1' }), allowDownstream)
  assert.equal(calls.length, 2)
})

test('read-only fenced mode gates like workspace-write', async () => {
  const { gate, calls } = setup({ mode: 'read-only' })
  const decision = await gate.preExecute(exec('read', { file_path: 'D:\\data\\a' }), allowDownstream)
  assert.deepEqual(decision, { kind: 'allow' })
  assert.equal(calls.length, 1)
})

test('a write-intent path outside the workspace is left to the write fence', async () => {
  const { gate, calls } = setup()
  const decision = await gate.preExecute(exec('edit', { file_path: 'D:\\data\\out.txt', old_string: 'a', new_string: 'b' }), allowDownstream)
  assert.deepEqual(decision, { kind: 'allow' })
  assert.equal(calls.length, 0)
})

test('a write-intent path inside a protected root is still denied', async () => {
  const { gate, calls } = setup()
  const decision = await gate.preExecute(exec('edit', { file_path: `${HOME}\\.ssh\\config`, old_string: 'a', new_string: 'b' }), allowDownstream)
  assert.equal(decision.kind, 'deny')
  assert.equal(decision.info.code, CODE.PROTECTED_PATH)
  assert.equal(calls.length, 0)
})

test('a workspace that is a volume root records a guard warning once', async () => {
  const records = []
  const gate = createGate({
    config: baseConfig(),
    paths: createPathTools({ home: HOME, platform: 'win32', path: WIN, fs: fakeFs() }),
    tempRoots: [],
    extraTools: {},
    record: (entry) => records.push(entry),
    approval: () => ({ request: async () => 'allowed-once' }),
    workingDirectory: () => 'C:\\',
    resolvePolicy: () => ({ mode: 'workspace-write', workspaceRoot: 'C:\\' }),
    grants: { has: () => false, add: () => {} },
    home: HOME,
  })
  await gate.preExecute(exec('read', { file_path: 'C:\\work\\a' }, { id: 'g1' }), allowDownstream)
  await gate.preExecute(exec('read', { file_path: 'C:\\work\\b' }, { id: 'g2' }), allowDownstream)
  const guards = records.filter((entry) => entry.ev === 'workspace-guard')
  assert.equal(guards.length, 1)
  assert.equal(guards[0].why, 'workspace-contains-home')
})

test('diagnostics mode journals allowed decisions, quiet mode does not', async () => {
  const quiet = setup()
  await quiet.gate.preExecute(exec('read', { file_path: `${WS}\\a` }), allowDownstream)
  assert.equal(quiet.records.some((entry) => entry.ev === 'decision' && entry.act === 'allow'), false)

  const loud = setup({ config: { diagnostics: true } })
  await loud.gate.preExecute(exec('read', { file_path: `${WS}\\a` }), allowDownstream)
  const record = loud.records.find((entry) => entry.ev === 'decision' && entry.act === 'allow')
  assert.ok(record)
  assert.equal(record.why, 'workspace')
  assert.equal(record.mode, 'workspace-write')
  assert.equal('arguments' in record, false)
})

test('shellReadMode block refuses shell tools in a fenced mode', async () => {
  const { gate, calls } = setup({ config: { shellReadMode: 'block' } })
  for (const name of ['pwsh', 'bash']) {
    const decision = await gate.preExecute(exec(name, { command: 'Get-Content C:\\Users\\Tester\\.ssh\\id_rsa', description: 'x' }), allowDownstream)
    assert.equal(decision.kind, 'deny')
    assert.equal(decision.info.code, CODE.SHELL_UNCONFINED)
    assert.match(decision.reason, /shellReadMode is block/)
  }
  assert.equal(calls.length, 0)
})

test('shellReadMode block leaves non-shell pathless tools alone', async () => {
  const { gate } = setup({ config: { shellReadMode: 'block' } })
  const decision = await gate.preExecute(exec('web_fetch', { url: 'https://example.com' }, { id: 'w1' }), allowDownstream)
  assert.deepEqual(decision, { kind: 'allow' })
})

test('full access runs the shell even with the block posture', async () => {
  const { gate } = setup({ config: { shellReadMode: 'block' }, mode: 'danger-full-access' })
  const decision = await gate.preExecute(exec('pwsh', { command: 'Get-ChildItem', description: 'x' }), allowDownstream)
  assert.deepEqual(decision, { kind: 'allow' })
})

test('the default posture leaves the shell alone and journals nothing per call', async () => {
  const { gate, records } = setup()
  const decision = await gate.preExecute(exec('pwsh', { command: 'Get-ChildItem', description: 'x' }), allowDownstream)
  assert.deepEqual(decision, { kind: 'allow' })
  assert.equal(records.some((entry) => entry.ev === 'decision'), false)
})

test('deny-list labels the roots before a shell command runs', async () => {
  const ensured = []
  const fence = {
    ensure: async (workspace) => {
      ensured.push(workspace)
      return { ok: true }
    },
  }
  const { gate } = setup({ config: { shellReadMode: 'deny-list' }, shellFence: fence })
  const decision = await gate.preExecute(exec('pwsh', { command: 'Get-ChildItem', description: 'x' }), allowDownstream)
  assert.deepEqual(decision, { kind: 'allow' })
  assert.deepEqual(ensured, [WS])
})

test('deny-list refuses the shell when a root cannot be labelled', async () => {
  const fence = { ensure: async () => ({ ok: false, detail: 'protected root ~/.ssh could not be labelled' }) }
  const { gate } = setup({ config: { shellReadMode: 'deny-list' }, shellFence: fence })
  const decision = await gate.preExecute(exec('pwsh', { command: 'Get-ChildItem', description: 'x' }), allowDownstream)
  assert.equal(decision.kind, 'deny')
  assert.equal(decision.info.code, CODE.SHELL_UNCONFINED)
  assert.match(decision.reason, /could not be labelled/)
})

test('deny-list without a fence fails closed', async () => {
  const { gate } = setup({ config: { shellReadMode: 'deny-list' } })
  const decision = await gate.preExecute(exec('pwsh', { command: 'Get-ChildItem', description: 'x' }), allowDownstream)
  assert.equal(decision.kind, 'deny')
  assert.equal(decision.info.code, CODE.SHELL_UNCONFINED)
})

test('deny-list leaves non-shell pathless tools alone', async () => {
  const fence = { ensure: async () => { throw new Error('must not run') } }
  const { gate } = setup({ config: { shellReadMode: 'deny-list' }, shellFence: fence })
  const decision = await gate.preExecute(exec('web_fetch', { url: 'https://example.com' }), allowDownstream)
  assert.deepEqual(decision, { kind: 'allow' })
})
