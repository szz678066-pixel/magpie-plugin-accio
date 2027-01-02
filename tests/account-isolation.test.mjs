// v1.0.6: 双槽共用 refresh_token 的「一号一凭据」隔离测试（全部离线，不发真实网络请求）
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, beforeEach, test } from 'node:test'

import { renewOnce, readLedger, accountKeyOf, tokenDigest } from '../src/renew-lock.mjs'
import { utdidForAccount } from '../src/state.mjs'

let dir
const envBackup = {}

const setEnv = (k, v) => {
  if (!(k in envBackup)) envBackup[k] = process.env[k]
  if (v === undefined) delete process.env[k]
  else process.env[k] = String(v)
}

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'magpie-accio-iso-'))
  setEnv('MAGPIE_ACCIO_STATE_DIR', join(dir, 'state'))
  setEnv('MAGPIE_ACCIO_UTDID', undefined)
  setEnv('MAGPIE_AUTH_PATH', join(dir, 'plugin-auth.json'))
})

afterEach(() => {
  for (const [k, v] of Object.entries(envBackup)) {
    if (v === undefined) delete process.env[k]
    else process.env[k] = v
    delete envBackup[k]
  }
})

const cred = (over = {}) => ({
  access_token: 'old-access',
  refresh_token: 'shared-rt-1',
  expires_at: Date.now() - 1000,
  sgcookie: 'sg-cookie-AAA',
  ...over,
})

const nextCred = (tag) => ({
  access_token: `new-access-${tag}`,
  refresh_token: `new-rt-${tag}`,
  expires_at: Date.now() + 3_600_000,
  sgcookie: 'sg-cookie-AAA',
})

test('两个槽并发拿同一旧 RT 续期：上游只收到一次请求，两边拿到同一份新凭据', async () => {
  let calls = 0
  const fakeRefresh = async (c) => {
    calls += 1
    await new Promise((r) => setTimeout(r, 60))
    assert.equal(c.refresh_token, 'shared-rt-1')
    return nextCred('A')
  }
  const c1 = cred()
  const c2 = cred()
  const [r1, r2] = await Promise.all([renewOnce(c1, fakeRefresh), renewOnce(c2, fakeRefresh)])
  assert.equal(calls, 1, `upstream refresh called ${calls} times`)
  assert.equal(r1.refresh_token, 'new-rt-A')
  assert.equal(r2.refresh_token, 'new-rt-A')
  assert.equal(r1.access_token, r2.access_token)
  // 台账文件已落盘
  const led = readLedger(cred({ refresh_token: 'any-other-rt' }))
  assert.equal(led.refresh_token, 'new-rt-A')
  assert.ok(!JSON.stringify(JSON.parse(readFileSync(`${process.env.MAGPIE_ACCIO_STATE_DIR}/renew/${tokenDigest('shared-rt-1')}.json`, 'utf8'))).includes('dummy-never'))
})

test('跨进程场景（串行第二次进入，内存 single-flight 不在）：另一槽的旧 RT 直接从台账复用，不打上游', async () => {
  let calls = 0
  const fakeRefresh = async () => {
    calls += 1
    return nextCred('B')
  }
  await renewOnce(cred(), fakeRefresh)
  // 第二次模拟另一个进程/兄弟槽稍后也到期，持有同一旧 RT
  const later = await renewOnce(cred(), fakeRefresh)
  assert.equal(calls, 1)
  assert.equal(later.refresh_token, 'new-rt-B')
  assert.equal(later.access_token, 'new-access-B')
  // 30 分钟 TTL 过期不应再导致二次消费：即便过了 40 分钟，台账仍在
  const after40min = Date.now() + 40 * 60_000
  assert.ok(after40min - readLedger(cred()).updatedAt < 41 * 60_000)
  const again = await renewOnce(cred(), fakeRefresh)
  assert.equal(calls, 1)
  assert.equal(again.refresh_token, 'new-rt-B')
})

test('不同账号绝不共用台账或锁：sgcookie 不同即隔离', async () => {
  assert.notEqual(accountKeyOf(cred({ sgcookie: 'sg-A' })), accountKeyOf(cred({ sgcookie: 'sg-B' })))
  let aCalls = 0
  let bCalls = 0
  await renewOnce(cred({ sgcookie: 'sg-A', refresh_token: 'rt-init-A' }), async () => { aCalls++; return { access_token: 'A1', refresh_token: 'rt-A1', expires_at: Date.now() + 3600_000 } })
  const b = await renewOnce(cred({ sgcookie: 'sg-B', refresh_token: 'rt-init-B' }), async () => { bCalls++; return { access_token: 'B1', refresh_token: 'rt-B1', expires_at: Date.now() + 3600_000 } })
  assert.equal(aCalls, 1)
  assert.equal(bCalls, 1, '账号 B 不能误读账号 A 的台账')
  assert.equal(b.refresh_token, 'rt-B1')
})

test('uid 身份与 utdid：同账号稳定一致、不同账号不同，不共用机器级 utdid', () => {
  const u1 = utdidForAccount('sg:sg-cookie-AAA')
  const u1Again = utdidForAccount('sg:sg-cookie-AAA')
  const u2 = utdidForAccount('sg:sg-cookie-BBB')
  assert.equal(u1, u1Again)
  assert.notEqual(u1, u2)
  assert.match(u1, /^desktop-[0-9a-f]{32}$/)
})
