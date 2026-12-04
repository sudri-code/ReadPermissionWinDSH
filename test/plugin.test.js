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
  assert.match(journal, /"act":"gate-only"/)
  assert.match(journal, /"ev":"shell".*"act":"off".*windows-process-reads-unconfined/)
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
  assert.throws(() => activate(ctx, { shellReadMode: 'deny-list' }, options(directory)), /macOS-only/)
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
  assert.match(status.text, /read-confinement-win32 .* — ACTIVE \(file tools only\)/)
  assert.match(status.text, /process reads: NOT confined/)

  const doctor = await commands[0].handler({ rawInput: 'doctor', agent: {} })
  assert.match(doctor.text, /diagnosis:/)
  assert.match(doctor.text, /shell posture: off/)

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
