// v1.0.6 加固：持久化时序/崩溃恢复、跨槽双锁与别名台账（全部离线，mock refresh，不发真实请求、不花积分）
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, utimesSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, beforeEach, test } from 'node:test'

import {
  renewOnce, readLedger, readRotation, readJournal, sweepRotations, recoverPendingJournals,
  accountKeyOf, tokenDigest, RotationPersistedFailedError, ROTATION_TTL_MS,
} from '../src/renew-lock.mjs'
import { isTerminalRefreshError } from '../src/accio.mjs'

let dir
const stateDirOf = () => join(dir, 'state')

/** 起一个立刻退出的 node 进程，取它的 pid（随后必死）作为「已崩溃持有者」。 */
const deadPid = () => Number(execFileSync(process.execPath, ['-e', 'process.stdout.write(String(process.pid))'], { encoding: 'utf8' }))

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'magpie-accio-hard-'))
  process.env.MAGPIE_ACCIO_STATE_DIR = stateDirOf()
  process.env.MAGPIE_ACCIO_UTDID = 'accio-test-device-1'
})

afterEach(() => {
  delete process.env.MAGPIE_ACCIO_STATE_DIR
  delete process.env.MAGPIE_ACCIO_UTDID
  rmSync(dir, { recursive: true, force: true })
})

const RT_OLD = 'rt-old-1'
const cred = (over = {}) => ({ access_token: 'access-old', refresh_token: RT_OLD, expires_at: Date.now() - 1000, sgcookie: 'sg-A', ...over })
const nextOf = (tag) => ({ access_token: `access-${tag}`, refresh_token: `rt-${tag}`, expires_at: Date.now() + 3_600_000, sgcookie: 'sg-A' })

test('续期成功后：台账+旋转记录已落盘，在途标记清除，告警为零', async () => {
  const alerts = []
  const next = await renewOnce(cred(), async () => nextOf('A'), { alert: (m) => alerts.push(m) })
  assert.equal(next.refresh_token, 'rt-A')
  assert.equal(readLedger(cred()).refresh_token, 'rt-A')
  assert.equal(readRotation(tokenDigest(RT_OLD)).refresh_token, 'rt-A')
  assert.equal(readJournal(tokenDigest(RT_OLD)), undefined)
  assert.equal(alerts.length, 0)
  const led = JSON.parse(readFileSync(join(stateDirOf(), 'accounts', `${accountKeyOf(cred())}.json`), 'utf8'))
  assert.ok(led.aliases.includes(tokenDigest(RT_OLD)))
  assert.ok(led.aliases.includes(tokenDigest('rt-A')))
})

test('上游已刷新但本地未落盘时崩溃：检测残留标记，告警并拒绝用旧 RT 再打上游', async () => {
  const digest = tokenDigest(RT_OLD)
  mkdirSync(join(stateDirOf(), 'renew'), { recursive: true })
  writeFileSync(join(stateDirOf(), 'renew', `${digest}.pending.json`),
    JSON.stringify({ digest, accountKey: accountKeyOf(cred()), pid: deadPid(), startedAt: Date.now(), state: 'pending' }), 'utf8')
  let calls = 0
  const alerts = []
  await assert.rejects(
    renewOnce(cred(), async () => { calls += 1; return nextOf('X') }, { alert: (m) => alerts.push(m) }),
    (error) => error.code === 'ROTATION_PERSIST_FAILED' && error instanceof RotationPersistedFailedError,
  )
  assert.equal(calls, 0)
  assert.equal(alerts.length, 1)
  assert.match(alerts[0], /重新登录/)
  assert.equal(readJournal(digest), undefined)
})

test('刷新成功但本地落盘失败：告警+可恢复错误，标记保留为 lost，后续不再消费旧 RT', async () => {
  const digest = tokenDigest(RT_OLD)
  const renewRoot = join(stateDirOf(), 'renew')
  mkdirSync(renewRoot, { recursive: true })
  // 让台账目录和旋转记录路径都无法写入：accounts 是普通文件、记录路径是目录
  writeFileSync(join(stateDirOf(), 'accounts'), 'not a directory', 'utf8')
  mkdirSync(join(renewRoot, `${digest}.json`), { recursive: true })
  let calls = 0
  const alerts = []
  await assert.rejects(
    renewOnce(cred(), async () => { calls += 1; return nextOf('P') }, { alert: (m) => alerts.push(m) }),
    (error) => error.code === 'ROTATION_PERSIST_FAILED',
  )
  assert.equal(calls, 1)
  assert.match(alerts.join('\n'), /落盘失败/)
  assert.equal(readJournal(digest)?.state, 'lost')
  let laterCalls = 0
  await assert.rejects(
    renewOnce(cred(), async () => { laterCalls += 1; return nextOf('Q') }, { alert: () => {} }),
    (error) => error.code === 'ROTATION_PERSIST_FAILED',
  )
  assert.equal(laterCalls, 0)
})

test('双槽共享同一 RT 且一槽无 sgcookie：按别名命中台账，不再二次消费旧 RT', async () => {
  const cn = cred({ sgcookie: 'sg-A', refresh_token: 'rt-shared' })
  const global = { access_token: 'access-old', refresh_token: 'rt-shared', expires_at: Date.now() - 1000 }
  assert.notEqual(accountKeyOf(cn), accountKeyOf(global))
  let calls = 0
  const next = await renewOnce(cn, async () => { calls += 1; return nextOf('S') }, { alert: () => {} })
  const reused = await renewOnce(global, async () => { calls += 1; return nextOf('T') }, { alert: () => {} })
  assert.equal(calls, 1)
  assert.equal(reused.refresh_token, next.refresh_token)
  assert.equal(reused.access_token, next.access_token)
})

test('同一 RT 两个不同账号键并发：RT 指纹锁保证上游只调一次', async () => {
  const a = { access_token: 'a', refresh_token: 'rt-conc', expires_at: Date.now() - 1000, sgcookie: 'sg-X' }
  const b = { access_token: 'b', refresh_token: 'rt-conc', expires_at: Date.now() - 1000, sgcookie: 'sg-Y' }
  let calls = 0
  const fake = async () => {
    calls += 1
    await new Promise((r) => setTimeout(r, 50))
    return { access_token: 'new', refresh_token: 'rt-new', expires_at: Date.now() + 3_600_000, sgcookie: 'sg-X' }
  }
  const [r1, r2] = await Promise.all([renewOnce(a, fake, { alert: () => {} }), renewOnce(b, fake, { alert: () => {} })])
  assert.equal(calls, 1)
  assert.equal(r1.refresh_token, 'rt-new')
  assert.equal(r2.refresh_token, 'rt-new')
})

test('sweepRotations：过期旋转记录清理、新记录与 pending 保留、死锁清理、活锁保留', () => {
  const renewRoot = join(stateDirOf(), 'renew')
  mkdirSync(renewRoot, { recursive: true })
  const old = new Date(Date.now() - ROTATION_TTL_MS - 60_000)
  const oldFile = join(renewRoot, 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.json')
  writeFileSync(oldFile, JSON.stringify({ at: Date.now() - ROTATION_TTL_MS - 60_000, credential: {} }), 'utf8')
  utimesSync(oldFile, old, old)
  const freshFile = join(renewRoot, 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.json')
  writeFileSync(freshFile, JSON.stringify({ at: Date.now(), credential: {} }), 'utf8')
  const pendingFile = join(renewRoot, 'cccccccccccccccccccccccccccccccc.pending.json')
  writeFileSync(pendingFile, JSON.stringify({ digest: 'cccccccccccccccccccccccccccccccc', state: 'pending', startedAt: Date.now() }), 'utf8')
  utimesSync(pendingFile, old, old)
  const deadLock = join(renewRoot, 'dead.lock')
  writeFileSync(deadLock, JSON.stringify({ pid: deadPid(), at: Date.now() - 40 * 60_000 }), 'utf8')
  utimesSync(deadLock, old, old)
  const liveLock = join(renewRoot, 'live.lock')
  writeFileSync(liveLock, JSON.stringify({ pid: process.pid, at: Date.now() }), 'utf8')
  utimesSync(liveLock, old, old)
  sweepRotations()
  assert.equal(existsSync(oldFile), false)
  assert.equal(existsSync(freshFile), true)
  assert.equal(existsSync(pendingFile), true)
  assert.equal(existsSync(deadLock), false)
  assert.equal(existsSync(liveLock), true)
})

test('终态判定：令牌端点 401 直接终态；403/429/5xx 与风控文本不误判', () => {
  assert.equal(isTerminalRefreshError(Object.assign(new Error('x'), { httpStatus: 401 })), true)
  assert.equal(isTerminalRefreshError(Object.assign(new Error('accio: /api/auth/refresh_token 失败（401 invalid_grant）'), { httpStatus: 401 })), true)
  assert.equal(isTerminalRefreshError(Object.assign(new Error('invalid_grant'), { httpStatus: 400 })), true)
  assert.equal(isTerminalRefreshError(Object.assign(new Error('invalid_grant'), { httpStatus: 403 })), false)
  assert.equal(isTerminalRefreshError(Object.assign(new Error('invalid_grant'), { httpStatus: 429 })), false)
  assert.equal(isTerminalRefreshError(Object.assign(new Error('not_login'), { httpStatus: 502 })), false)
  assert.equal(isTerminalRefreshError(Object.assign(new Error('PERMISSION_DENIED'), { code: 'PERMISSION_DENIED' })), false)
  assert.equal(isTerminalRefreshError(new Error('fetch failed')), false)
})

test('recoverPendingJournals：死 pid 的 pending 标记立即判 lost 并只告警一次', () => {
  const digest = tokenDigest(RT_OLD)
  const renewRoot = join(stateDirOf(), 'renew')
  mkdirSync(renewRoot, { recursive: true })
  writeFileSync(join(renewRoot, `${digest}.pending.json`),
    JSON.stringify({ digest, pid: deadPid(), startedAt: Date.now(), state: 'pending' }), 'utf8')
  const alerts = []
  const lost = recoverPendingJournals((m) => alerts.push(m))
  assert.equal(lost.length, 1)
  assert.equal(alerts.length, 1)
  assert.equal(readJournal(digest)?.state, 'lost')
  assert.equal(recoverPendingJournals((m) => alerts.push(m)).length, 0)
  assert.equal(alerts.length, 1)
})
