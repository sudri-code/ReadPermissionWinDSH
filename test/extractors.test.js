import test from 'node:test'
import assert from 'node:assert/strict'

import { extractPaths, SHELL_TOOLS } from '../lib/extractors.js'

test('read and read_image expose their file path', () => {
  assert.deepEqual(extractPaths({ toolName: 'read', arguments: { file_path: 'C:\\work\\a.ts' } }), {
    kind: 'paths',
    paths: [{ value: 'C:\\work\\a.ts', intent: 'read', kind: 'file' }],
    listing: false,
  })
  assert.equal(extractPaths({ toolName: 'read_image', arguments: { file_path: 'C:\\work\\a.png' } }).paths.length, 1)
})

test('a read without a path resolves nothing and stays pathless', () => {
  assert.equal(extractPaths({ toolName: 'read', arguments: {} }).kind, 'readless')
  assert.equal(extractPaths({ toolName: 'read', arguments: { file_path: '   ' } }).kind, 'readless')
})

test('glob and grep expose their search root and are listings', () => {
  const glob = extractPaths({ toolName: 'glob', arguments: { pattern: '*.ts', path: 'C:\\work' } })
  assert.equal(glob.listing, true)
  assert.deepEqual(glob.paths[0], { value: 'C:\\work', intent: 'read', kind: 'listing' })
  assert.equal(extractPaths({ toolName: 'grep', arguments: { pattern: 'x' } }).kind, 'listing-default')
})

test('str_replace_editor view is a read, everything else defers to the write fence', () => {
  assert.equal(extractPaths({ toolName: 'str_replace_editor', arguments: { command: 'view', path: 'C:\\a' } }).paths[0].intent, 'read')
  assert.equal(extractPaths({ toolName: 'str_replace_editor', arguments: { command: 'str_replace', path: 'C:\\a' } }).paths[0].intent, 'write')
})

test('apply_patch targets every documented header, including indented ones', () => {
  const patch = [
    '*** Begin Patch',
    ' *** Add File: C:\\work\\a.txt',
    '*** Update File: C:\\work\\b.txt',
    '*** Move to: C:\\work\\c.txt',
    '*** Delete File: C:\\work\\d.txt',
    '*** End Patch',
  ].join('\n')
  const extraction = extractPaths({ toolName: 'apply_patch', arguments: { input: patch } })
  assert.deepEqual(extraction.paths.map((entry) => entry.value), ['C:\\work\\a.txt', 'C:\\work\\b.txt', 'C:\\work\\c.txt', 'C:\\work\\d.txt'])
})

test('an unparsable patch body is reported instead of being ignored', () => {
  assert.equal(extractPaths({ toolName: 'apply_patch', arguments: { input: '*** Add File: C:\\a' } }).kind, 'unparsed')
})

test('the Windows shell tool and its POSIX twin are readless', () => {
  for (const tool of ['pwsh', 'bash', 'terminal']) {
    assert.equal(extractPaths({ toolName: tool, arguments: { command: 'Get-Content C:\\Users\\Tester\\.ssh\\id_rsa' } }).kind, 'readless')
    assert.equal(SHELL_TOOLS.has(tool), true)
  }
})

test('known pathless tools and unknown tools are distinguishable', () => {
  assert.equal(extractPaths({ toolName: 'web_fetch', arguments: { url: 'https://example.com' } }).kind, 'readless')
  assert.equal(extractPaths({ toolName: 'some_mcp_tool', arguments: { file: 'C:\\Users\\Tester\\.ssh\\id_rsa' } }).kind, 'unknown')
})

test('a user-declared extractor reads only the declared fields', () => {
  const extraction = extractPaths({
    toolName: 'my_tool',
    arguments: { input_file: 'C:\\work\\a.ts', note: 'C:\\nope' },
    extraTools: { my_tool: ['input_file'] },
  })
  assert.deepEqual(extraction.paths.map((entry) => entry.value), ['C:\\work\\a.ts'])
})
