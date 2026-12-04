/**
 * Live Windows check for the integrity-label read fence.
 *
 * The label itself is applied by scripts/integrity-fence.ps1. This script uses
 * the harness's own Windows ACL sandbox — the same backend that runs a confined
 * `pwsh` in DSH — as the Low-integrity child, so the test exercises the real
 * mechanism rather than a hand-built token. It proves, in order:
 *
 *   Low child reads an unlabelled file
 *   -> the Medium+NO_READ_UP label is applied
 *   -> the Low child is denied, the Medium caller still reads
 *   -> a child file created afterwards inherits the label
 *   -> clearing restores the Low read.
 *
 * Run it on Windows; the GitHub workflow does.
 */
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

const helper = fileURLToPath(new URL('./integrity-fence.ps1', import.meta.url))

const failures = []

/**
 * @param {boolean} condition - assertion.
 * @param {string} message - description.
 * @returns {void}
 */
function check(condition, message) {
  if (condition) {
    console.log(`ok: ${message}`)
    return
  }
  failures.push(message)
  console.log(`FAIL: ${message}`)
  console.log(`::error title=Label fence::${message}`)
}

/**
 * Run the label helper and return its parsed result.
 *
 * @param {string} mode - apply, verify or clear.
 * @param {string} root - directory to label.
 * @returns {{ status: number | null, results: object[] }} helper outcome.
 */
function label(mode, root) {
  const run = spawnSync('pwsh', [
    '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass',
    '-File', helper, '-Roots', root, '-Mode', mode,
  ], { encoding: 'utf8' })
  const output = `${run.stdout ?? ''}\n${run.stderr ?? ''}`
  process.stdout.write(output)
  const line = output.split(/\r?\n/u).find((entry) => entry.startsWith('DSH_LABEL_RESULT='))
  let results = []
  if (line !== undefined) {
    try {
      results = JSON.parse(line.slice('DSH_LABEL_RESULT='.length))
    } catch {
      // The check below reports the malformed payload.
    }
  }
  return { status: run.status, results: Array.isArray(results) ? results : [] }
}

/**
 * Spawn a Low-integrity `findstr` through the DSH ACL backend.
 *
 * @param {string} file - file to read.
 * @returns {Promise<number>} the child exit code: 0 read, 2 denied, other tool error.
 */
async function lowRead(file) {
  const { AclSandbox } = await import('@deepseek-ai/dsh-sandbox-windows-acl')
  const sandbox = new AclSandbox({ writableDirs: [], mode: 'read-only' })
  await sandbox.init()
  try {
    const command = join(process.env.SystemRoot ?? 'C:\\Windows', 'System32', 'findstr.exe')
    const child = sandbox.spawn({
      command,
      args: ['/C:secret', file],
      stdio: 'pipe',
    })
    const result = await child.wait()
    if (result.stdout.length > 0) process.stdout.write(`findstr stdout: ${result.stdout.toString('utf8')}`)
    if (result.stderr.length > 0) process.stdout.write(`findstr stderr: ${result.stderr.toString('utf8')}`)
    return result.exitCode
  } finally {
    sandbox.dispose()
  }
}

const root = mkdtempSync(join(tmpdir(), 'dsh-rc-label-'))
const file = join(root, 'id_rsa')
const newFile = join(root, 'created-after-label')
writeFileSync(file, 'secret')

try {
  console.log(`root: ${root}`)

  const before = await lowRead(file)
  check(before === 0, `a Low child reads an unlabelled file (exit ${before})`)

  const normalBefore = readFileSync(file, 'utf8') === 'secret'
  check(normalBefore, 'the Medium caller reads an unlabelled file')

  const apply = label('apply', root)
  const applied = apply.results[0]
  check(apply.status === 0, `the label helper exits 0 (exit ${apply.status})`)
  check(applied?.ok === true, `the helper reports the root labelled (${JSON.stringify(applied)})`)

  const after = await lowRead(file)
  check(after !== 0, `the Low child is denied after the label (exit ${after})`)

  const normalAfter = readFileSync(file, 'utf8') === 'secret'
  check(normalAfter, 'the Medium caller still reads after the label')

  writeFileSync(newFile, 'secret')
  const inherited = await lowRead(newFile)
  check(inherited !== 0, `a file created after the label inherits it (exit ${inherited})`)

  const clear = label('clear', root)
  const cleared = clear.results[0]
  check(clear.status === 0, `the clear helper exits 0 (exit ${clear.status})`)
  check(cleared?.ok === true, `the helper reports the root cleared (${JSON.stringify(cleared)})`)

  const recovered = await lowRead(file)
  check(recovered === 0, `the Low child reads again after the clear (exit ${recovered})`)
} catch (error) {
  check(false, `unexpected failure: ${error instanceof Error ? error.message : String(error)}`)
} finally {
  try {
    label('clear', root)
  } catch {
    // Best effort; the directory is disposable.
  }
  rmSync(root, { recursive: true, force: true })
}

if (failures.length > 0) {
  console.log(`FAILED (${failures.length})`)
  process.exitCode = 1
} else {
  console.log('PASS: integrity-label read fence')
}
