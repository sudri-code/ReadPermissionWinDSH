import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'

import { activate } from '../index.js'
import { HOME, WIN } from './helpers.js'

const WS = 'C:\\work'

/** Build a stand-in plugin context with the seams `activate` actually uses. */
function fakeContext({ withCommands = false, settings } = {}) {
  const listeners = new Map()
  const disposers = []
  const workspace = WS
  const commands = []
  const provider = { confine: async (argv) => ({ argv }) }
  const ctx = {
    get(name) {
      if (name === 'profileContext') return { dir: path.join(os.tmpdir(), 'rc-profile') }
      if (name === 'workingDirectory') return { get: () => workspace }
      if (name === 'sandbox') return provider
      if (name === 'settings') return settings
      if (name === 'approval') return { request: async () => 'allowed-once' }
      return undefined
    },
    on(event, listener) {
      listeners.set(event, listener)
    },
    effect(factory) {
      const disposer = factory()
      if (typeof disposer === 'function') disposers.push(disposer)
    },
    inject(deps, callback) {
      if (withCommands && deps.includes('commands')) {
        callback({ commands: { register: (definition) => commands.push(definition) } })
      }
    },
    sandboxPolicy: { resolve: () => ({ mode: 'workspace-write', workspaceRoot: workspace }) },
    dispose() {
      for (const disposer of disposers.reverse()) disposer()
    },
  }
  return { ctx, listeners, provider, commands, workspace }
}

function options(journalDirectory) {
  return {
    platform: 'win32',
    home: HOME,
    path: WIN,
    env: {},
    resourcesPath: undefined,
    journalDirectory,
  }
}

function journalRoot() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'rc-journal-'))
}

function exec(name, args, { id = 'c1' } = {}) {
  return {
    name,
    arguments: args,
    callId: id,
    signal: new AbortController().signal,
    agent: { session: { id: 's1', header: { cwd: WS } } },
  }
}

const allowDownstream = async () => ({ kind: 'allow' })

test('activation installs the gate listeners and leaves the provider untouched', () => {
  const directory = journalRoot()
  const { ctx, listeners, provider } = fakeContext()
  const original = provider.confine
  activate(ctx, {}, options(directory))
  assert.deepEqual([...listeners.keys()].sort(), ['tools/post-execute', 'tools/pre-execute'])
  assert.equal(provider.confine, original, 'the Windows build must not decorate a write-restricted provider')
  const journal = fs.readFileSync(path.join(directory, 'read-confinement', 'events.ndjson'), 'utf8')
  assert.match(journal, /"ev":"activate"/)
  assert.match(journal, /"act":"gate\+shell-labels"/)
  assert.match(journal, /"ev":"shell".*"act":"deny-list".*medium-no-read-up-labels/)
  assert.match(journal, /"act":"gate-installed"/)
  fs.rmSync(directory, { recursive: true, force: true })
})

test('the block posture is journaled explicitly', () => {
  const directory = journalRoot()
  const { ctx } = fakeContext()
  activate(ctx, { shellReadMode: 'block' }, options(directory))
  const journal = fs.readFileSync(path.join(directory, 'read-confinement', 'events.ndjson'), 'utf8')
  assert.match(journal, /"act":"gate\+shell-block"/)
  assert.match(journal, /"ev":"shell".*"act":"block".*shell-tools-refused/)
  fs.rmSync(directory, { recursive: true, force: true })
})

test('an invalid configuration refuses activation instead of half-working', () => {
  const directory = journalRoot()
  const { ctx } = fakeContext()
  assert.throws(() => activate(ctx, { fenceModes: ['root'] }, options(directory)), /invalid configuration/)
  assert.throws(() => activate(ctx, { shellReadMode: 'allow-list' }, options(directory)), /macOS-only/)
  assert.throws(() => activate(ctx, { readRoots: ['C:\\'] }, options(directory)), /volume root/)
  fs.rmSync(directory, { recursive: true, force: true })
})

test('a non-Windows host refuses activation instead of protecting partially', () => {
  const { ctx } = fakeContext()
  assert.throws(
    () => activate(ctx, {}, { ...options(journalRoot()), platform: 'darwin' }),
    /refuses to activate on darwin/,
  )
})

test('the gate denies a protected read without a prompt', async () => {
  const directory = journalRoot()
  const { ctx, listeners } = fakeContext()
  activate(ctx, {}, options(directory))
  const decision = await listeners.get('tools/pre-execute')(exec('read', { file_path: `${HOME}\\.ssh\\id_rsa` }), allowDownstream)
  assert.equal(decision.kind, 'deny')
  assert.equal(decision.info.code, 'RC_PROTECTED_PATH')
  fs.rmSync(directory, { recursive: true, force: true })
})

test('shellReadMode block is enforced through the installed listener', async () => {
  const directory = journalRoot()
  const { ctx, listeners } = fakeContext()
  activate(ctx, { shellReadMode: 'block' }, options(directory))
  const decision = await listeners.get('tools/pre-execute')(exec('pwsh', { command: 'Get-ChildItem', description: 'x' }), allowDownstream)
  assert.equal(decision.kind, 'deny')
  assert.equal(decision.info.code, 'RC_SHELL_UNCONFINED')
  fs.rmSync(directory, { recursive: true, force: true })
})

test('a danger-full-access session is not gated', async () => {
  const directory = journalRoot()
  const { ctx, listeners } = fakeContext()
  ctx.sandboxPolicy.resolve = () => ({ mode: 'danger-full-access', workspaceRoot: WS })
  activate(ctx, { shellReadMode: 'block' }, options(directory))
  const decision = await listeners.get('tools/pre-execute')(exec('read', { file_path: `${HOME}\\.ssh\\id_rsa` }), allowDownstream)
  assert.deepEqual(decision, { kind: 'allow' })
  fs.rmSync(directory, { recursive: true, force: true })
})

test('the slash command reports status, roots and the honest shell gap', async () => {
  const directory = journalRoot()
  const { ctx, commands } = fakeContext({ withCommands: true })
  activate(ctx, {}, options(directory))
  assert.equal(commands.length, 1)
  assert.equal(commands[0].name, 'read-confinement')

  const status = await commands[0].handler({ rawInput: 'status', agent: {} })
  assert.equal(status.kind, 'success')
  assert.match(status.text, /read-confinement-win32 .* — ACTIVE \(labels pending\)/)
  assert.match(status.text, /process reads: NOT confined/)

  const doctor = await commands[0].handler({ rawInput: 'doctor', agent: {} })
  assert.match(doctor.text, /diagnosis:/)
  assert.match(doctor.text, /shell posture: deny-list/)

  const labels = await commands[0].handler({ rawInput: 'labels', agent: {} })
  assert.equal(labels.kind, 'success')
  assert.match(labels.text, /shell labels: pending/)

  const list = await commands[0].handler({ rawInput: 'list', agent: {} })
  assert.match(list.text, /protected roots:/)
  assert.match(list.text, /~\\\.ssh \(plugin default\)/)

  const unknown = await commands[0].handler({ rawInput: 'nonsense', agent: {} })
  assert.equal(unknown.kind, 'error')
  assert.match(unknown.text, /usage/)

  fs.rmSync(directory, { recursive: true, force: true })
})

test('activation journals the configuration fingerprint and surfaces risky roots', () => {
  const directory = journalRoot()
  const { ctx } = fakeContext()
  activate(ctx, { readRoots: [HOME] }, options(directory))
  const journal = fs.readFileSync(path.join(directory, 'read-confinement', 'events.ndjson'), 'utf8')
  assert.match(journal, /"cfg":"[0-9a-f]{16}"/)
  assert.match(journal, /config-warning.*contains the home directory/)
  fs.rmSync(directory, { recursive: true, force: true })
})

test('a volatile root edit applies to the next decision without a restart', async () => {
  const directory = journalRoot()
  const { ctx, listeners } = fakeContext()
  const raw = { denyRoots: ['C:\\first'] }
  activate(ctx, raw, options(directory))
  const first = await listeners.get('tools/pre-execute')(exec('read', { file_path: 'C:\\first\\x' }), allowDownstream)
  assert.equal(first.kind, 'deny')

  raw.denyRoots = ['C:\\second']
  const oldRoot = await listeners.get('tools/pre-execute')(exec('read', { file_path: 'C:\\first\\x' }, { id: 'c2' }), allowDownstream)
  assert.deepEqual(oldRoot, { kind: 'allow' }, 'the stale root no longer denies!')
  const newRoot = await listeners.get('tools/pre-execute')(exec('read', { file_path: 'C:\\second\\x' }, { id: 'c3' }), allowDownstream)
  assert.equal(newRoot.kind, 'deny')
  fs.rmSync(directory, { recursive: true, force: true })
})

test('the command persists a root edit through the settings service', async () => {
  const directory = journalRoot()
  const updates = []
  const raw = {}
  const settings = {
    describe: () => [],
    update: async (ns, next) => { updates.push({ ns, next }); Object.assign(raw, next) },
  }
  const { ctx, commands, listeners } = fakeContext({ withCommands: true, settings })
  activate(ctx, raw, options(directory))

  const result = await commands[0].handler({ rawInput: 'deny C:\\secret', agent: {} })
  assert.equal(result.kind, 'success')
  assert.match(result.text, /added ~?C:\\secret|\(protected\)/)
  assert.equal(updates.length, 1)
  assert.equal(updates[0].ns, 'read-confinement')
  assert.ok(updates[0].next.denyRoots.includes('C:\\secret'))

  // The next decision re-reads the volatile row, as the settings service does.
  await listeners.get('tools/pre-execute')(exec('read', { file_path: 'C:\\work\\a' }, { id: 'r1' }), allowDownstream)
  const remove = await commands[0].handler({ rawInput: 'remove C:\\secret', agent: {} })
  assert.equal(remove.kind, 'success')
  assert.equal(updates.length, 2)
  assert.equal(updates[1].next.denyRoots.includes('C:\\secret'), false)

  fs.rmSync(directory, { recursive: true, force: true })
})

test('deny-list labels before a shell call through an injected fence', async () => {
  const directory = journalRoot()
  const ensured = []
  const fence = {
    ensure: async (workspace) => { ensured.push(workspace); return { ok: true } },
    clear: async () => ({ ok: true, n: 0 }),
    status: () => ({ phase: 'ready', applied: 1, total: 1, failures: [] }),
  }
  const { ctx, listeners } = fakeContext()
  activate(ctx, { shellReadMode: 'deny-list' }, { ...options(directory), labelFence: fence })
  const decision = await listeners.get('tools/pre-execute')(exec('pwsh', { command: 'Get-ChildItem', description: 'x' }), allowDownstream)
  assert.deepEqual(decision, { kind: 'allow' })
  assert.deepEqual(ensured, ['C:\\work'])
  fs.rmSync(directory, { recursive: true, force: true })
})

test('a label failure refuses the shell and is visible in doctor', async () => {
  const directory = journalRoot()
  const fence = {
    ensure: async () => ({ ok: false, detail: 'protected root ~/.ssh could not be labelled' }),
    clear: async () => ({ ok: true, n: 0 }),
    status: () => ({ phase: 'degraded', applied: 0, total: 1, failures: [{ path: '~/.ssh', reason: 'set:5' }], lastError: 'set:5' }),
  }
  const { ctx, listeners, commands } = fakeContext({ withCommands: true })
  activate(ctx, { shellReadMode: 'deny-list' }, { ...options(directory), labelFence: fence })
  const decision = await listeners.get('tools/pre-execute')(exec('pwsh', { command: 'Get-ChildItem', description: 'x' }), allowDownstream)
  assert.equal(decision.kind, 'deny')
  assert.equal(decision.info.code, 'RC_SHELL_UNCONFINED')
  const doctor = await commands[0].handler({ rawInput: 'doctor', agent: {} })
  assert.match(doctor.text, /DEGRADED/)
  assert.match(doctor.text, /label failure: ~\/\.ssh/)
  fs.rmSync(directory, { recursive: true, force: true })
})

test('labels clear runs through the injected fence', async () => {
  const directory = journalRoot()
  let cleared = 0
  const fence = {
    ensure: async () => ({ ok: true }),
    clear: async () => { cleared += 1; return { ok: true, n: 2 } },
    status: () => ({ phase: 'ready', applied: 2, total: 2, failures: [] }),
  }
  const { ctx, commands } = fakeContext({ withCommands: true })
  activate(ctx, { shellReadMode: 'deny-list' }, { ...options(directory), labelFence: fence })
  const result = await commands[0].handler({ rawInput: 'labels clear', agent: {} })
  assert.equal(result.kind, 'success')
  assert.match(result.text, /cleared the shell label on 2 protected roots/)
  assert.equal(cleared, 1)
  fs.rmSync(directory, { recursive: true, force: true })
})
