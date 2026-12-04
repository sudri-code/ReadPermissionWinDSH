import test from 'node:test'
import assert from 'node:assert/strict'
import path from 'node:path'

import { createPathTools } from '../lib/paths.js'
import { fakeFs, HOME, WIN } from './helpers.js'

function tools(mapping = {}) {
  return createPathTools({ home: HOME, platform: 'win32', path: WIN, fs: fakeFs(mapping) })
}

test('containment respects path segments, not string prefixes', () => {
  const paths = tools()
  assert.equal(paths.isUnder('C:\\work\\a', 'C:\\work'), true)
  assert.equal(paths.isUnder('C:\\work-evil\\a', 'C:\\work'), false)
  assert.equal(paths.isUnder('C:\\work', 'C:\\work'), true)
  assert.equal(paths.isUnder('C:\\work', 'C:\\'), true)
})

test('Windows spellings are case-insensitive for containment', () => {
  const paths = tools()
  assert.equal(paths.isUnder('C:\\Users\\Tester\\.SSH\\id_rsa', 'C:\\Users\\Tester\\.ssh'), true)
  assert.equal(paths.key('C:\\Users\\Tester\\Secret'), paths.key('c:\\users\\tester\\secret'))
})

test('forward and backward separators describe the same path', () => {
  const paths = tools()
  assert.equal(paths.isUnder('C:/work/src/a.ts', 'C:\\work'), true)
  assert.equal(paths.key('C:/work'), paths.key('C:\\work'))
})

test('a junction is classified by its target', () => {
  const paths = tools({ 'C:\\work\\link\\id_rsa': 'C:\\secrets\\id_rsa' })
  const throughLink = paths.canonical('C:\\work\\link\\id_rsa')
  assert.equal(throughLink, 'C:\\secrets\\id_rsa')
  assert.equal(paths.isUnder(throughLink, 'C:\\secrets'), true)
  assert.equal(paths.isUnder(throughLink, 'C:\\work'), false)
})

test('dot-dot segments cannot escape containment', () => {
  const paths = tools()
  assert.equal(paths.canonical('C:\\work\\..\\secrets\\id_rsa'), 'C:\\secrets\\id_rsa')
  assert.equal(paths.isUnder('C:\\secrets\\id_rsa', 'C:\\work'), false)
})

test('a missing path resolves through its nearest existing ancestor', () => {
  const paths = tools({ 'C:\\work': 'C:\\work' })
  assert.equal(paths.canonical('C:\\work\\not\\yet\\file.txt'), 'C:\\work\\not\\yet\\file.txt')
})

test('the extended-length prefix is stripped from the real path', () => {
  const paths = tools({ 'C:\\work\\x.txt': '\\\\?\\C:\\work\\x.txt' })
  assert.equal(paths.canonical('C:\\work\\x.txt'), 'C:\\work\\x.txt')
})

test('a UNC share is an absolute root and is not a drive path', () => {
  const paths = tools()
  assert.equal(paths.isAbsolute('\\\\server\\share\\file'), true)
  assert.equal(paths.isUnder('\\\\server\\share\\dir\\file', '\\\\server\\share'), true)
  assert.equal(paths.isUnder('\\\\server\\share-evil\\file', '\\\\server\\share'), false)
  assert.equal(paths.isVolumeRoot('\\\\server\\share'), true)
})

test('drive and UNC share roots are volume roots', () => {
  const paths = tools()
  assert.equal(paths.isVolumeRoot('C:\\'), true)
  assert.equal(paths.isVolumeRoot('c:/'), true)
  assert.equal(paths.isVolumeRoot('C:\\work'), false)
  assert.equal(paths.isVolumeRoot('\\\\server\\share\\sub'), false)
})

test('resolve handles drive, UNC and rooted arguments', () => {
  const paths = tools()
  assert.equal(paths.resolve('C:\\work', 'src\\a.ts'), 'C:\\work\\src\\a.ts')
  assert.equal(paths.resolve('C:\\work', 'D:\\data\\a.txt'), 'D:\\data\\a.txt')
  assert.equal(paths.resolve('C:\\work', '\\\\server\\share\\a.txt'), '\\\\server\\share\\a.txt')
  assert.equal(paths.resolve('C:\\work', '\\rooted.txt'), 'C:\\rooted.txt')
})

test('display shortens paths beneath the Windows home', () => {
  const paths = tools()
  assert.equal(paths.display('C:\\Users\\Tester\\Documents\\a.txt'), '~\\Documents\\a.txt')
  assert.equal(paths.display('C:\\Users\\Tester'), '~')
  assert.equal(paths.display('D:\\data\\a.txt'), 'D:\\data\\a.txt')
})

test('expand accepts both tilde separators', () => {
  const paths = tools()
  assert.equal(paths.expand('~'), HOME)
  assert.equal(paths.expand('~\\docs'), `${HOME}\\docs`)
  assert.equal(paths.expand('~/docs'), `${HOME}\\docs`)
  assert.equal(paths.expand('D:\\data'), 'D:\\data')
})

test('the Windows implementation is the one under test', () => {
  assert.equal(WIN.sep, '\\')
  assert.equal(WIN.resolve('C:\\work', 'a.ts'), 'C:\\work\\a.ts')
})
