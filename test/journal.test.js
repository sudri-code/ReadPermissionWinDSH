import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'

import { createJournal } from '../lib/journal.js'

function root() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'rc-journal-'))
}

test('records append-only NDJSON under the read-confinement directory', () => {
  const directory = root()
  const journal = createJournal({ directory })
  journal.record({ ev: 'activate', act: 'gate-only', lv: 'info' })
  journal.record({ ev: 'decision', act: 'deny', why: 'deny-root' })
  const file = path.join(directory, 'read-confinement', 'events.ndjson')
  const lines = fs.readFileSync(file, 'utf8').trim().split('\n').map((line) => JSON.parse(line))
  assert.equal(lines.length, 2)
  assert.equal(lines[0].ev, 'activate')
  assert.equal(lines[0].v, 1)
  assert.equal(lines[0].platform, process.platform)
  assert.equal(lines[1].act, 'deny')
  assert.ok(lines[1].seq > lines[0].seq)
  fs.rmSync(directory, { recursive: true, force: true })
})

test('a missing directory degrades instead of throwing into the gate', () => {
  const reasons = []
  const journal = createJournal({ directory: undefined, onDegraded: (reason) => reasons.push(reason) })
  assert.equal(journal.degraded, true)
  journal.record({ ev: 'activate' })
  assert.match(reasons[0], /journal-unusable/)
})

test('a journal beyond the threshold rotates to .1 at the next activation', () => {
  const directory = root()
  const first = createJournal({ directory })
  first.record({ ev: 'one', padding: 'x'.repeat(200) })
  const journal = createJournal({ directory, maxBytes: 120 })
  journal.record({ ev: 'two' })
  const file = path.join(directory, 'read-confinement', 'events.ndjson')
  assert.equal(fs.existsSync(`${file}.1`), true)
  assert.match(fs.readFileSync(file, 'utf8'), /"ev":"two"/)
  assert.match(fs.readFileSync(`${file}.1`, 'utf8'), /"ev":"one"/)
  fs.rmSync(directory, { recursive: true, force: true })
})

test('the journal never receives file contents or command text by construction', () => {
  const directory = root()
  const journal = createJournal({ directory })
  journal.record({ ev: 'decision', tool: 'read', why: 'workspace', paths: ['~/a.txt'] })
  const text = fs.readFileSync(path.join(directory, 'read-confinement', 'events.ndjson'), 'utf8')
  assert.equal(text.includes('command'), false)
  assert.equal(text.includes('arguments'), false)
  fs.rmSync(directory, { recursive: true, force: true })
})
