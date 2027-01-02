// refresh_token 一次性轮换的跨进程保护 + 按账号的共享凭据台账（v1.0.6 加固）。
//
// ## 为什么按「账号」而不是按「槽」
//
// magpie 按「账号槽」上锁（`accio`、`accio-global` 各一把），但本插件的国际版
// 复用了国内版的登录，两个槽持有**同一个** refresh_token；两个槽同时到期时
// 会拿同一个旧 token 各续一次：先到的一边成功，后到的一边拿到 invalid_grant，
// 账号被标成「需要重新登录」。而且轮换后两槽各存一份新 token，后写的覆盖先写
// 的，被覆盖的那份立刻变废票。
//
// 这里做「一号一凭据实体」：
//   · 账号身份 = sgcookie（最稳，跨槽一致）→ uid/user_id → refresh_token 血缘；
//   · 台账 `accounts/<accountKey>.json` 存该账号**最新**的凭据（0600，原子写）；
//   · 锁：**双锁** —— `renew/<rtDigest>.lock`（同一 refresh_token 全局只允许一个
//     在途续期，跨槽跨进程）+ `renew/<accountKey>.lock`（同一账号不同旧 RT 的并发
//     续期也只发一次，锁序固定为 [rtDigest, accountKey]，无死锁）；
//   · 锁内先读台账（含**别名回退**：双槽共享同一 RT 时，无 sgcookie 的槽也能按
//     RT 指纹找到另一槽的台账）：台账已有更新就直接复用，绝不向服务端发第二次
//     续期；只有台账落后才真的调上游；
//   · **轮换台账（journal）**：调上游**之前**先写 `renew/<rtDigest>.pending.json`
//     标记「本次续期已在途」。上游成功后**先落盘台账、再落盘旋转记录**，最后清
//     除标记。进程若在「上游已刷新、本地未落盘」之间崩溃：标记仍在，下一个进程
//     拿到锁后发现标记未清、又没有新台账/旋转记录 ⇒ 判定新 token 已丢失，**不再
//     用已作废的旧 RT 重试**，走告警 + 要求重新登录的可恢复路径；
//   · 旧 RT 的旋转记录 `renew/<rtDigest>.json` 仍保留（7 天），兼容旧路径与测试。
//
// ⚠️ 记录写在插件自己的状态目录（`~/.cache/magpie-accio/`，`0600`），
//    绝不写 magpie 的配置目录。

import { createHash, randomUUID } from 'node:crypto'
import { mkdirSync, readFileSync, readdirSync, renameSync, statSync, unlinkSync, writeFileSync, openSync, closeSync, fsyncSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { debugLog } from './transport.mjs'
import { stateDir } from './state.mjs'

const LOCK_STALE_MS = 60_000
const LOCK_WAIT_MS = 120_000
/** 轮换标记（journal）的宽限期：超过它仍为 pending ⇒ 判定持有进程已崩溃。 */
export const PENDING_STALE_MS = 90_000
/** 清理锁文件的保守阈值：仅在持有 pid 已死且锁龄超过它时才删。 */
const LOCK_SWEEP_MS = 30 * 60_000
export const ROTATION_TTL_MS = 7 * 24 * 60 * 60_000

export const tokenDigest = (token) => createHash('sha256').update(String(token ?? ''), 'utf8').digest('hex').slice(0, 32)

const renewDir = () => join(stateDir(), 'renew')
const accountsDir = () => join(stateDir(), 'accounts')

function ensureDir(dir = renewDir()) {
  mkdirSync(dir, { recursive: true, mode: 0o700 })
}

function alive(pid) {
  try {
    process.kill(pid, 0)
    return true
  } catch (error) {
    return error?.code === 'EPERM'
  }
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms))

/**
 * 原子写 JSON：临时文件（同目录、pid+时间戳+随机名，并发写不互相覆盖）写完后
 * `rename` 发布。POSIX 与 Windows（同卷 MoveFileEx 替换）的 rename 都是原子的：
 * 读者要么看到旧文件、要么看到完整的新文件，不存在半写文件。写失败时旧文件原样
 * 保留（临时文件可能残留，由 sweepRotations 按 mtime 清理）。
 */
function writeJsonAtomic(file, obj) {
  ensureDir(dirname(file))
  const tmp = `${file}.${process.pid}.${Date.now()}.${randomUUID().slice(0, 6)}.tmp`
  const fd = openSync(tmp, 'w', 0o600)
  try {
    writeFileSync(fd, JSON.stringify(obj))
    fsyncSync(fd) // 断电安全：确保内容真正落盘后再改名
  } finally {
    closeSync(fd)
  }
  renameSync(tmp, file)
}

/**
 * 获取一把文件锁（`flag:'wx'` 独占创建）。返回释放函数。
 *
 * 健壮性：
 *   · EEXIST / EPERM / EACCES 一律视为「锁被占用或目录受限」，进入等待；
 *   · 等待期间指数退避（10ms→500ms），总等待上限 LOCK_WAIT_MS；
 *   · 锁内容可读时：持有 pid 已死或锁龄超过 LOCK_STALE_MS ⇒ 判定 stale，
 *     双重检查（读回内容一致）后接管；
 *   · 锁内容不可读（权限/损坏/正在写）：超过 LOCK_WAIT_MS 后尝试强制接管；
 *     连 unlink 都因 EPERM/EACCES 失败 ⇒ 抛出明确错误（目录不可写，无法继续），
 *     而不是无限空转。
 */
async function acquireOne(name) {
  ensureDir()
  const lock = join(renewDir(), `${name}.lock`)
  const me = JSON.stringify({ pid: process.pid, at: Date.now(), id: randomUUID() })
  for (let start = Date.now(), wait = 10; ; wait = Math.min(wait * 2, 500)) {
    try {
      writeFileSync(lock, me, { flag: 'wx', mode: 0o600 })
      return () => {
        try {
          if (readFileSync(lock, 'utf8') === me) unlinkSync(lock)
        } catch { /* 已被接管或清理 */ }
      }
    } catch (error) {
      if (!['EEXIST', 'EPERM', 'EACCES'].includes(error?.code)) throw error
    }
    let raw = null
    let holder = null
    let age = 0
    try {
      raw = readFileSync(lock, 'utf8')
      age = Date.now() - statSync(lock).mtimeMs
      holder = JSON.parse(raw)
    } catch { /* 正在写或刚被删 */ }
    const stale = Number.isInteger(holder?.pid)
      ? !alive(holder.pid) || Date.now() - holder.at > LOCK_STALE_MS
      : age > LOCK_STALE_MS
    const timedOut = Date.now() - start > LOCK_WAIT_MS
    if (raw !== null && (stale || timedOut)) {
      try {
        if (readFileSync(lock, 'utf8') === raw) unlinkSync(lock)
        continue
      } catch (error) {
        // 锁文件删不掉（Windows 上被其它进程占用等）：明确报错，而不是无限重试
        if (['EPERM', 'EACCES', 'EBUSY'].includes(error?.code)) {
          throw new Error(`accio: 无法接管续期锁 ${lock}（${error?.code ?? error}）`)
        }
        // 别人先清了：继续重试
      }
    }
    if (timedOut) {
      // 锁不可读且等满了：强制接管；连删都删不掉说明目录权限有问题，明确报错。
      try {
        unlinkSync(lock)
      } catch (error) {
        if (['EPERM', 'EACCES', 'ENOENT'].includes(error?.code)) {
          if (error?.code === 'ENOENT') continue
          throw new Error(`accio: 无法获取续期锁 ${lock}（目录不可写：${error?.code ?? error}）`)
        }
        throw error
      }
      continue
    }
    await sleep(wait)
  }
}

/**
 * 按固定顺序获取多把锁（[rtDigest, accountKey]），返回统一释放函数（逆序释放）。
 * 固定顺序保证跨进程无死锁：任何进程都先拿 RT 锁再拿账号锁。
 */
async function acquire(names) {
  const unlocks = []
  for (const name of names) unlocks.push(await acquireOne(name))
  return () => {
    for (let i = unlocks.length - 1; i >= 0; i -= 1) {
      try { unlocks[i]() } catch { /* 已被接管或清理 */ }
    }
  }
}

/** 账号身份键：sgcookie 最稳；否则真实 uid/user_id；都没有才退回 refresh_token 血缘。 */
export function accountKeyOf(credential) {
  const c = credential && typeof credential === 'object' ? credential : {}
  const sg = typeof c.sgcookie === 'string' && c.sgcookie !== '' ? c.sgcookie : ''
  if (sg !== '') return 'sg_' + createHash('sha256').update(sg, 'utf8').digest('hex').slice(0, 24)
  const uid = typeof c.uid === 'string' && c.uid !== ''
    ? c.uid
    : (typeof c.user_id === 'string' && c.user_id !== '' ? c.user_id : '')
  if (uid !== '') return 'uid_' + createHash('sha256').update(uid, 'utf8').digest('hex').slice(0, 24)
  return 'rt_' + tokenDigest(c.refresh_token)
}

const ledgerPath = (key) => join(accountsDir(), `${key}.json`)

function readLedgerFile(file) {
  try {
    const rec = JSON.parse(readFileSync(file, 'utf8'))
    if (!rec || typeof rec !== 'object' || typeof rec.access_token !== 'string' || rec.access_token === '') return undefined
    return rec
  } catch {
    return undefined
  }
}

/**
 * 读账号台账（最新凭据）。优先按账号键读；不存在或损坏时**按 RT 指纹别名回退**：
 * 扫描 `accounts/*.json`，凡 `aliases` 含当前 refresh_token 指纹的台账都算候选，
 * 取 updatedAt 最新者。这样双槽共享同一 refresh_token 时（哪怕一槽没有
 * sgcookie/uid，账号键不同），也能复用另一槽刚轮换出的新凭据，覆盖双槽。
 */
export function readLedger(credential) {
  const key = accountKeyOf(credential)
  const primary = readLedgerFile(ledgerPath(key))
  if (primary !== undefined) return primary
  const digest = tokenDigest(credential?.refresh_token)
  if (digest === '') return undefined
  let best
  let bestAt = -1
  let names
  try {
    names = readdirSync(accountsDir())
  } catch {
    return undefined
  }
  for (const name of names) {
    if (!name.endsWith('.json')) continue
    const rec = readLedgerFile(join(accountsDir(), name))
    if (rec === undefined) continue
    if (!Array.isArray(rec.aliases) || !rec.aliases.includes(digest)) continue
    if (Number(rec.updatedAt || 0) > bestAt) {
      bestAt = Number(rec.updatedAt || 0)
      best = rec
    }
  }
  return best
}

function writeLedger(credential, next) {
  const key = accountKeyOf({ ...credential, ...next })
  const prev = readLedger(credential)
  const aliases = new Set([...(prev?.aliases ?? [])])
  if (credential?.refresh_token) aliases.add(tokenDigest(credential.refresh_token))
  if (next?.refresh_token) aliases.add(tokenDigest(next.refresh_token))
  writeJsonAtomic(ledgerPath(key), {
    key,
    access_token: next.access_token,
    refresh_token: next.refresh_token ?? credential?.refresh_token ?? '',
    expires_at: next.expires_at ?? credential?.expires_at ?? 0,
    ...(typeof next.sgcookie === 'string' && next.sgcookie !== '' ? { sgcookie: next.sgcookie } : {}),
    updatedAt: Date.now(),
    aliases: [...aliases].slice(-32),
  })
}

function recordPath(digest) {
  return join(renewDir(), `${digest}.json`)
}

export function readRotation(digest, now = Date.now()) {
  try {
    const record = JSON.parse(readFileSync(recordPath(digest), 'utf8'))
    if (!Number.isFinite(record?.at) || now - record.at > ROTATION_TTL_MS) return undefined
    return record.credential && typeof record.credential === 'object' ? record.credential : undefined
  } catch {
    return undefined
  }
}

function writeRotation(digest, credential) {
  ensureDir()
  writeJsonAtomic(recordPath(digest), { at: Date.now(), credential })
}

// ── 轮换台账（journal）：调上游前先落「在途」标记，崩溃可检测 ──────────────

const journalPath = (digest) => join(renewDir(), `${digest}.pending.json`)

function writeJournal(digest, credential) {
  ensureDir()
  writeJsonAtomic(journalPath(digest), {
    digest,
    accountKey: accountKeyOf(credential),
    pid: process.pid,
    startedAt: Date.now(),
    state: 'pending',
  })
}

export function readJournal(digest) {
  try {
    const rec = JSON.parse(readFileSync(journalPath(digest), 'utf8'))
    return rec && typeof rec === 'object' ? rec : undefined
  } catch {
    return undefined
  }
}

function clearJournal(digest) {
  try {
    unlinkSync(journalPath(digest))
  } catch { /* 没有或已被清理 */ }
}

/** 把在途标记改写成 `state:'lost'`（保留记录供复查，下次扫描不再重复告警）。 */
function markJournalLost(digest, rec = {}) {
  try {
    writeJsonAtomic(journalPath(digest), {
      digest,
      pid: process.pid,
      startedAt: Date.now(),
      ...rec,
      state: 'lost',
      lostAt: Date.now(),
    })
  } catch { /* 写不动时由宽限期/pid 检测兜底 */ }
}

/**
 * 启动/每次续期时扫描残留的 pending 标记：持有 pid 已死，或挂起超过
 * PENDING_STALE_MS 仍为 pending ⇒ 持有进程已崩溃（上游多半已消费旧 RT，
 * 新 token 没落盘）。把标记改写为 `state:'lost'`（保留记录供复查，且只告警
 * 一次），返回被判定丢失的标记列表（测试用）。
 */
export function recoverPendingJournals(onAlert = debugLog, now = Date.now()) {
  let names
  try {
    names = readdirSync(renewDir())
  } catch {
    return []
  }
  const lost = []
  for (const name of names) {
    if (!name.endsWith('.pending.json')) continue
    const file = join(renewDir(), name)
    let rec
    try {
      rec = JSON.parse(readFileSync(file, 'utf8'))
    } catch {
      continue
    }
    const pending = rec?.state === undefined || rec?.state === 'pending'
    if (!pending) continue
    const age = Number.isFinite(rec?.startedAt) ? now - rec.startedAt : Number.MAX_SAFE_INTEGER
    const deadHolder = Number.isInteger(rec?.pid) ? !alive(rec.pid) : false
    if (!deadHolder && age <= PENDING_STALE_MS) continue
    lost.push({ file, digest: rec?.digest, age })
    try {
      writeJsonAtomic(file, { ...rec, state: 'lost', lostAt: now })
    } catch { /* 写不动时保持 pending，下次再判 */ }
    try {
      onAlert(`accio: 检测到未完成的 refresh_token 轮换（rtDigest=${rec?.digest ?? name}，已挂起 ${Math.round(age / 1000)}s）：上游可能已消费旧 refresh_token 而新 token 未落盘，请重新登录该 Accio 账号`)
    } catch { /* 告警失败不影响判定 */ }
  }
  return lost
}

/**
 * 清理 renew/ 目录：
 *   · 旋转记录 `<digest>.json`：同时要求内容 `at` 与文件 mtime 都超过 TTL，
 *     且 unlink 前重新 stat —— 避免「读到旧记录后恰有进程 rename 覆盖成新记录、
 *     再被误删」的竞态；
 *   · 临时文件 `*.tmp`：按 mtime 清理；
 *   · 锁文件 `*.lock`：仅当持有 pid 已死且锁龄超过 LOCK_SWEEP_MS 才删；
 *   · 轮换标记 `*.pending.json`：不在此清理（由 recoverPendingJournals 告警后处理）。
 */
export function sweepRotations(now = Date.now()) {
  let names
  try {
    names = readdirSync(renewDir())
  } catch {
    return
  }
  for (const name of names) {
    const file = join(renewDir(), name)
    try {
      if (name.endsWith('.pending.json')) continue
      if (name.endsWith('.json')) {
        let at = 0
        try {
          const rec = JSON.parse(readFileSync(file, 'utf8'))
          at = Number(rec?.at)
        } catch {
          continue // 损坏记录不动，等下次写覆盖
        }
        if (!Number.isFinite(at) || now - at <= ROTATION_TTL_MS) continue
        const mtime = statSync(file).mtimeMs
        if (now - mtime <= ROTATION_TTL_MS) continue
        // rename 竞态防护：重新 stat，mtime 变了说明刚被新记录覆盖，别删
        if (statSync(file).mtimeMs !== mtime) continue
        unlinkSync(file)
      } else if (name.endsWith('.tmp')) {
        if (now - statSync(file).mtimeMs > ROTATION_TTL_MS) unlinkSync(file)
      } else if (name.endsWith('.lock')) {
        const mtime = statSync(file).mtimeMs
        if (now - mtime <= LOCK_SWEEP_MS) continue
        let holder
        try {
          holder = JSON.parse(readFileSync(file, 'utf8'))
        } catch {
          continue
        }
        if (Number.isInteger(holder?.pid) && alive(holder.pid)) continue
        unlinkSync(file)
      }
    } catch { /* 并发清理 */ }
  }
}

/** 台账里的凭据是否比传入的新：RT 不同（且台账 RT 未明显过期），或同 RT 但到期更晚。 */
export function ledgerIsNewer(ledger, credential) {
  if (!ledger) return false
  if (!ledger.access_token) return false
  if (ledger.refresh_token && credential?.refresh_token && ledger.refresh_token !== credential.refresh_token) {
    // 只有台账的 RT 仍然有效（未过期或没写到期）才采纳
    return !(Number(ledger.expires_at) > 0 && Number(ledger.expires_at) <= Date.now() - 24 * 3600_000)
  }
  return Number(ledger.expires_at || 0) > Number(credential?.expires_at || 0)
}

function mergeLedger(credential, ledger) {
  return {
    ...credential,
    access_token: ledger.access_token,
    ...(ledger.refresh_token ? { refresh_token: ledger.refresh_token } : {}),
    ...(Number(ledger.expires_at) > 0 ? { expires_at: ledger.expires_at } : {}),
    sgcookie: ledger.sgcookie ?? credential.sgcookie,
  }
}

/** 刷新成功但本地落盘失败（台账与旋转记录都没写成）时抛出的可恢复错误。 */
export class RotationPersistedFailedError extends Error {
  constructor(message, { digest, accountKey } = {}) {
    super(message)
    this.name = 'RotationPersistedFailedError'
    this.code = 'ROTATION_PERSIST_FAILED'
    this.digest = digest
    this.accountKey = accountKey
  }
}

/**
 * 用 refresh_token 续期一次，保证同一账号在本机只会被消费一次（跨槽、跨进程）。
 *
 * @param credential 当前凭据（至少含 refresh_token）
 * @param refresh    真正发请求的函数
 * @param opts       { alert } 告警回调（默认 debugLog）
 */
export async function renewOnce(credential, refresh, opts = {}) {
  const alert = typeof opts?.alert === 'function' ? opts.alert : debugLog
  const key = accountKeyOf(credential)
  const digest = tokenDigest(credential.refresh_token)
  // 双锁：先 RT 指纹（同一 token 全局只允许一个在途续期），再账号键
  // （同一账号不同旧 RT 的并发续期也只发一次）。固定顺序，无死锁。
  const unlock = await acquire([digest, key])
  try {
    sweepRotations()
    recoverPendingJournals(alert)
    // 1) 账号台账里已有更新的凭据：直接复用，不再打上游
    const ledger = readLedger(credential)
    if (ledgerIsNewer(ledger, credential)) {
      return mergeLedger(credential, ledger)
    }
    // 2) 旧 RT 旋转记录（同 RT 已在本进程/其它进程换过）
    const rotated = readRotation(digest)
    if (rotated !== undefined) return { ...credential, ...rotated }
    // 3) 残留的在途标记：上一个持有进程可能已在上游消费了旧 RT 却没落盘。
    //    宽限期内先等它把台账/旋转记录写完；超过宽限期仍无 → 新 token 已丢失，
    //    绝不拿已作废的旧 RT 再打上游，告警并走重新登录的可恢复路径。
    const journal = readJournal(digest)
    if (journal !== undefined) {
      if (journal.state === 'lost') {
        // 已被判定丢失：新 token 确认无法从本地恢复，清掉标记并走可恢复错误
        clearJournal(digest)
        throw new RotationPersistedFailedError(
          `refresh_token 已在上游轮换但本地落盘失败（rtDigest=${digest}），新 token 丢失，请重新登录`,
          { digest, accountKey: key },
        )
      }
      if (journal.state === undefined || journal.state === 'pending') {
        const startedAt = Number.isFinite(journal?.startedAt) ? journal.startedAt : Date.now()
        const deadline = startedAt + PENDING_STALE_MS
        for (;;) {
          const now = Date.now()
          const waitLedger = readLedger(credential)
          if (ledgerIsNewer(waitLedger, credential)) return mergeLedger(credential, waitLedger)
          const waitRotated = readRotation(digest)
          if (waitRotated !== undefined) return { ...credential, ...waitRotated }
          if (now >= deadline) break
          await sleep(500)
        }
        clearJournal(digest)
        alert(`accio: refresh_token（rtDigest=${digest}）已在上游轮换但本地未落盘（进程崩溃），新 token 丢失，请重新登录该 Accio 账号`)
        throw new RotationPersistedFailedError(
          `refresh_token 已在上游轮换但本地落盘失败（rtDigest=${digest}），新 token 丢失，请重新登录`,
          { digest, accountKey: key },
        )
      }
      clearJournal(digest)
    }
    // 4) 真的续期：**先写在途标记**，再调上游
    writeJournal(digest, credential)
    let next
    try {
      next = await refresh(credential)
    } catch (error) {
      // 上游失败：RT 未被消费（或已被服务端拒绝），清掉标记，允许下次重试
      clearJournal(digest)
      throw error
    }
    // 5) 先落盘再返回：台账（账号级、权威）优先，旋转记录（RT 级、兜底）随后。
    //    任一写成即构成可恢复路径；两者都失败则保留标记 + 告警 + 抛可恢复错误。
    const saved = {
      access_token: next.access_token,
      refresh_token: next.refresh_token,
      expires_at: next.expires_at,
      ...(next.sgcookie === undefined ? {} : { sgcookie: next.sgcookie }),
    }
    const persistErrors = []
    try {
      writeLedger(credential, next)
    } catch (error) {
      persistErrors.push(error)
    }
    try {
      writeRotation(digest, saved)
    } catch (error) {
      persistErrors.push(error)
    }
    if (persistErrors.length === 0) {
      clearJournal(digest)
      return next
    }
    // 落盘失败：把在途标记改写为 lost（保留供复查），告警，抛可恢复错误
    const detail = persistErrors.map((e) => e?.code ?? e?.message ?? String(e)).join('; ')
    markJournalLost(digest)
    alert(`accio: refresh_token 轮换成功但落盘失败（rtDigest=${digest}，账号键=${key}）：${detail}；已保留轮换标记，请重新登录或等待其它进程恢复`)
    throw new RotationPersistedFailedError(
      `refresh_token 轮换成功但本地落盘失败（${detail}），请重新登录`,
      { digest, accountKey: key },
    )
  } finally {
    unlock()
  }
}
