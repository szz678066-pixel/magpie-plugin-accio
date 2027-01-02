// Accio（阿里 Accio Work）—— magpie / OpenCode 独立供应商插件。
//
// **一个插件，两条供应商**：
//   · `accio`        —— Accio 国内版（www.accio-ai.com）
//   · `accio-global` —— Accio 国际版（www.accio.com）
// 两者共用同一套网关与账号体系，只有登录站点与 `x-package-region` 头不同，
// 但**模型目录不同**（国际版有 Claude / GPT / Gemini，国内版有 GLM / DeepSeek /
// Kimi），所以拆成两条独立供应商：各自登录、各自开关、各自额度。
//
// ## 商户空间（team）
//
// Accio 的「商户空间」在接口层就是 **team**：`POST /api/team/queryUserTeams`
// 取列表，之后所有网关请求带 `x-team-id` 头，额度类端点还要 `?teamId=`。
// 空间选择是**账号级**属性，存进 magpie 的账号槽（`team_id` / `team_name`），
// 续期时原样保留 —— 否则每次续期都会静默退回个人空间。
//
// ## 为什么能读账号槽
//
// magpie 给插件的 `client.auth` 只有 set/remove，没有 get。切换空间需要
// **当前账号的 token**，所以这里以**只读**方式读取 magpie 自己的
// `plugin-auth.json`（只取本供应商的槽，且绝不写入该文件 —— 写入一律走
// `client.auth.set`，那是 magpie 的地盘）。

import { readFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'

import {
  accioChannel,
  accioGlobalChannel,
  refreshCredential,
  isTerminalRefreshError,
  spaceLabelOf,
  SITE_CN,
  SITE_GLOBAL,
} from './src/accio.mjs'
import { debugLog } from './src/transport.mjs'
import { renewOnce, sweepRotations, readLedger, accountKeyOf, ledgerIsNewer, recoverPendingJournals, RotationPersistedFailedError } from './src/renew-lock.mjs'

export const PROVIDER = 'accio'
export const PROVIDER_GLOBAL = 'accio-global'
const REFRESH_LEAD_MS = 10 * 60 * 1000
/** 旧的多渠道插件里的 Accio 槽 —— 一次性导入用。 */
const LEGACY_KEY = 'hub-accio'

// ── magpie 账号槽（只读）────────────────────────────────────────────────

const authPath = () => process.env.MAGPIE_AUTH_PATH
  ?? join(process.env.MAGPIE_CONFIG_DIR ?? join(homedir(), '.config', 'magpie'), 'plugin-auth.json')

/** 本供应商的全部账号槽：`{key, auth}`（只读；不含别人的槽）。 */
function readSlots(provider = PROVIDER) {
  let all
  try {
    all = JSON.parse(readFileSync(authPath(), 'utf8'))
  } catch {
    return []
  }
  if (all === null || typeof all !== 'object') return []
  const out = []
  for (const [key, auth] of Object.entries(all)) {
    if (auth === null || typeof auth !== 'object') continue
    if (key !== provider && !key.startsWith(`${provider}#`)) continue
    out.push({ key, auth })
  }
  return out.sort((a, b) => (a.key === provider ? -1 : b.key === provider ? 1 : a.key < b.key ? -1 : 1))
}

/** 主槽（`accio` 优先，否则第一个）。 */
function primarySlot(provider = PROVIDER) {
  return readSlots(provider)[0]
}

/** 旧插件（hub-accio）的槽 —— 只在导入时读一次。 */
function legacySlot() {
  let all
  try {
    all = JSON.parse(readFileSync(authPath(), 'utf8'))
  } catch {
    return undefined
  }
  const auth = all?.[LEGACY_KEY]
  return auth !== null && typeof auth === 'object' ? auth : undefined
}

// ── 凭据形状 ────────────────────────────────────────────────────────────

/**
 * magpie 的 oauth auth → 渠道凭据。
 *
 * magpie 存 `{type:'oauth', access, refresh, expires}`；渠道用
 * `{access_token, refresh_token, expires_at}`。两套都要认：旧槽里可能
 * 是渠道形状（hub 写的就是这一套）。
 */
function credentialOf(auth) {
  if (auth === null || typeof auth !== 'object') return undefined
  const access = typeof auth.access_token === 'string' && auth.access_token !== ''
    ? auth.access_token
    : typeof auth.access === 'string' ? auth.access : ''
  const refresh = typeof auth.refresh_token === 'string' && auth.refresh_token !== ''
    ? auth.refresh_token
    : typeof auth.refresh === 'string' ? auth.refresh : ''
  const expires = Number.isFinite(Number(auth.expires_at)) ? Number(auth.expires_at)
    : Number.isFinite(Number(auth.expires)) ? Number(auth.expires) : undefined
  if (access === '') return undefined
  return {
    access_token: access,
    ...(refresh === '' ? {} : { refresh_token: refresh }),
    ...(expires === undefined ? {} : { expires_at: expires }),
    ...(typeof auth.sgcookie === 'string' && auth.sgcookie !== '' ? { sgcookie: auth.sgcookie } : {}),
    ...(typeof auth.region === 'string' && auth.region !== '' ? { region: auth.region } : {}),
    ...(typeof auth.team_id === 'string' && auth.team_id !== '' ? { team_id: auth.team_id } : {}),
    ...(typeof auth.team_name === 'string' && auth.team_name !== '' ? { team_name: auth.team_name } : {}),
  }
}

/**
 * 渠道凭据 → 要交给 magpie 保存的 auth（oauth 形状 + 本插件附加字段）。
 *
 * `region` 由调用方按**供应商**传入并覆盖凭据里的值 —— 国际版复用国内版登录时，
 * 源凭据带的是 `cn`，照抄会让国际版槽永久记住错误的区域。
 */
function authOf(credential, channel, extra = {}, region, base = undefined) {
  return {
    ...(base !== null && typeof base === 'object' ? base : {}),
    type: 'oauth',
    channel,
    access: credential.access_token,
    ...(typeof credential.refresh_token === 'string' && credential.refresh_token !== ''
      ? { refresh: credential.refresh_token }
      : {}),
    ...(Number.isFinite(credential.expires_at) ? { expires: credential.expires_at } : {}),
    ...(typeof credential.sgcookie === 'string' && credential.sgcookie !== '' ? { sgcookie: credential.sgcookie } : {}),
    ...(typeof region === 'string' && region !== '' ? { region } : {}),
    ...(typeof credential.team_id === 'string' && credential.team_id !== '' ? { team_id: credential.team_id } : {}),
    ...(typeof credential.team_name === 'string' && credential.team_name !== '' ? { team_name: credential.team_name } : {}),
    ...extra,
  }
}

// ── 续期 ────────────────────────────────────────────────────────────────
//
// ⚠️ Accio 的 refresh_token **用一次就轮换**。三层保护：
//   1. 进程内：同一个 refresh_token 只发一次续期，并发请求共享结果；
//   2. 跨进程：按 refresh_token 指纹上文件锁，锁内先看它是否刚被换过；
//   3. 跨槽：国内版和国际版共用同一个 refresh_token，任何一边续期后都把
//      新凭据同步给另一边，避免另一边以后拿旧 token 续期被判 invalid_grant。

const renewing = new Map()
const SIBLINGS = [PROVIDER, PROVIDER_GLOBAL]

function gatedRenew(credential, alert) {
  // v1.0.6: 单飞键按账号（sgcookie/uid/RT 血缘），同一账号不同旧 RT 的并发续期也只发一次
  const key = accountKeyOf(credential)
  const inFlight = renewing.get(key)
  if (inFlight !== undefined) return inFlight
  const run = renewOnce(credential, refreshCredential, { alert }).finally(() => renewing.delete(key))
  renewing.set(key, run)
  return run
}

/** 取该账号台账里的最新凭据（若比槽里新则采用；判定与 renewOnce 同一口径）。 */
function ledgerCredentialOf(credential) {
  if (credential === undefined) return undefined
  const led = readLedger(credential)
  if (!led) return credential
  if (!ledgerIsNewer(led, credential)) return credential
  return {
    ...credential,
    access_token: led.access_token,
    ...(led.refresh_token ? { refresh_token: led.refresh_token } : {}),
    ...(Number(led.expires_at) > 0 ? { expires_at: led.expires_at } : {}),
    ...(led.sgcookie ? { sgcookie: led.sgcookie } : {}),
  }
}

/**
 * 续期成功后，把新凭据写回**当前调用所在的账号槽**（loader / usage 内部续期时调用）。
 *
 * ⚠️ 宿主 `client.auth.set({ path })` 只认 `path.id` 并按 `keyFor(path.id)` 落盘，
 *    完全忽略 `path.account`。因此绝不能给其它子槽或兄弟供应商传 `{account}` 假装跨槽写
 *    （那样会覆盖当前 ALS 槽或主槽！）。其它持有同一旧 refresh_token 的槽由
 *    `renew-lock.mjs` 的跨进程轮换台账（30 分钟 TTL）在各自下次续期时直接复用新凭据，
 *    不会再向服务端二次消费同一个 refresh_token。
 *
 * 写回前重新核对当前作用域槽（`magpie.account(provider)` → `keyFor`）磁盘上的
 * refresh_token 仍是 `previous.refresh_token`，避免覆盖并发登录/换号的新凭据。
 */
async function syncRotated(authSet, self, previous, next, { scopedKey, channel = self, baseAuth } = {}) {
  if (typeof authSet !== 'function' || previous?.refresh_token === next?.refresh_token) return
  const targetKey = typeof scopedKey === 'string' && scopedKey !== ''
    ? scopedKey
    : self
  // Only ever write this provider's own slot (never a sibling provider's main slot).
  if (targetKey !== self && !targetKey.startsWith(`${self}#`)) return
  const slot = readSlots(self).find((s) => s.key === targetKey)
  if (slot !== undefined && credentialOf(slot.auth)?.refresh_token !== previous.refresh_token) return
  try {
    await authSet({
      // path.account is ignored by host keyFor(); keyFor(self) resolves to targetKey in ALS scope.
      path: { id: self },
      body: authOf(next, channel, {
        ...(slot?.auth?.accountId !== undefined ? { accountId: slot.auth.accountId } : {}),
      }, slot?.auth?.region ?? undefined, slot?.auth ?? baseAuth),
    })
  } catch (error) {
    debugLog(`sync rotated token to ${targetKey} failed: ${error?.message ?? error}`)
  }
}

/** 续期成功后，把新凭据同步给持有同一旧 RT 的兄弟供应商主槽（仅当 sgcookie/uid 证明同账号；绝不动其它账号）。 */
async function syncSiblingSlots(self, authSet, previous, next) {
  if (typeof authSet !== 'function') return
  for (const provider of SIBLINGS) {
    if (provider === self) continue
    const slot = readSlots(provider).find((s) => s.key === provider)
    if (slot === undefined) continue
    const cand = credentialOf(slot.auth)
    // 只有磁盘上仍持有本次刚被消费掉的同一个旧 RT（铁证同一线血缘）才写，绝不碰其它账号
    if (cand?.refresh_token !== previous.refresh_token) continue
    try {
      await authSet({
        path: { id: provider },
        body: authOf(next, provider === PROVIDER_GLOBAL ? 'accio-global' : 'accio', {
          ...(slot.auth.accountId !== undefined ? { accountId: slot.auth.accountId } : {}),
        }, slot.auth.region ?? undefined, slot.auth),
      })
    } catch (error) {
      debugLog(`sync rotated token to sibling ${provider} failed: ${error?.message ?? error}`)
    }
  }
}

/** 自己的 refresh_token 已作废时，看兄弟槽是否已经拿到同一账号的新凭据（按原 refresh_token 血缘或真实 uid 校验，不只看写死的 accountId）。 */
function rotatedSibling(self, auth, previous) {
  for (const provider of SIBLINGS) {
    if (provider === self) continue
    for (const slot of readSlots(provider)) {
      const candidate = credentialOf(slot?.auth)
      if (candidate?.refresh_token === undefined || candidate.refresh_token === previous.refresh_token) continue
      if (!(Number(candidate.expires_at) > Date.now())) continue
      // Must share evidence of same account: sgcookie or uid if present, otherwise only accept when previous refresh matches known lineage (never adopt a stranger's refresh on bare accountId)
      // Prefer explicit uid/sgcookie identity when present; never adopt when both have uid and they differ.
      // Do not adopt another account's token on bare accountId equality (e.g. two 'Accio 国际版' slots).
      const uidA = String(auth?.uid || auth?.user_id || slot.auth?.metadata?.uid || '').trim()
      const uidB = String(slot.auth?.uid || slot.auth?.user_id || slot.auth?.metadata?.uid || '').trim()
      if (uidA && uidB && uidA !== uidB) continue
      const sameSg = Boolean(auth?.sgcookie && slot.auth?.sgcookie && auth.sgcookie === slot.auth.sgcookie)
      const sameTeam = Boolean(auth?.team_id && slot.auth?.team_id && String(auth.team_id) === String(slot.auth.team_id))
      if (!sameSg && !(uidA && uidA === uidB) && !sameTeam) continue
      return candidate
    }
  }
  return undefined
}

// ── 模型目录 ────────────────────────────────────────────────────────────

function withParsedRate(models) {
  const out = {}
  for (const [k, m] of Object.entries(models || {})) {
    if (m === null || typeof m !== 'object') { out[k] = m; continue }
    if (!(typeof m.rate === 'number' && Number.isFinite(m.rate) && m.rate > 0) && typeof m.name === 'string') {
      const match = m.name.match(/·\s*x\s*(\d+(?:\.\d+)?)\s*$/i)
      if (match) {
        const n = Number(match[1])
        if (Number.isFinite(n) && n >= 0) { out[k] = { ...m, rate: n }; continue }
      }
    }
    out[k] = m
  }
  return out
}

async function catalogOf(channel, credential) {
  try {
    const models = await channel.catalog(credential)
    if (models !== null && typeof models === 'object' && Object.keys(models).length > 0) return withParsedRate(models)
  } catch (error) {
    debugLog(`catalog failed: ${error?.message ?? error}`)
  }
  return withParsedRate(channel.fallbackModels)
}

/** 请求体里的模型名可能是 `accio/kimi-k2-6` 或裸 `kimi-k2-6`。 */
const stripProvider = (model, provider = PROVIDER) => {
  const s = String(model ?? '').trim()
  const prefix = `${provider}/`
  return s.startsWith(prefix) ? s.slice(prefix.length) : s
}

// ── 空间切换 ────────────────────────────────────────────────────────────

const spaceOf = (auth) => (typeof auth?.team_id === 'string' && auth.team_id !== ''
  ? `商户空间 ${typeof auth.team_name === 'string' && auth.team_name !== '' ? auth.team_name : auth.team_id}`
  : '个人空间')

/**
 * 「切换空间」入口。
 *
 * 借 magpie 的 api 型登录方式做一个**无 Key 的一键入口**：
 *   - `keyless: true` → 不弹输入框；
 *   - `ask(inputs)` → 动态返回空间列表（上游数据，静态 prompts 表达不了）；
 *   - `authorize()` → 返回 oauth 形状的 success，magpie 按 `accountId` 去重，
 *     原地更新同一个账号槽，不会多出一个账号。
 */
function buildSpaceMethod({ channel, provider, displayName, spaceLabel, authSet, toast }) {
  /** 区域以供应商为准（见 makePlugin 里 credentialFor 的同款说明）。 */
  const withSite = (credential) => (credential === undefined ? undefined : { ...credential, region: channel.site })
  return {
    type: 'api',
    keyless: true,
    label: spaceLabel,
    labels: {
      zh: spaceLabel,
      en: `Switch ${displayName} space (personal / business)`,
    },
    async ask(inputs) {
      if (inputs?.team !== undefined) return null
      const slot = primarySlot(provider)
      if (slot === undefined) return null
      const credential = withSite(credentialOf(slot.auth))
      if (credential === undefined) return null
      let teams
      try {
        teams = await channel.listTeams(credential)
      } catch (error) {
        return {
          type: 'select',
          key: 'team',
          message: `读取 ${displayName} 空间列表失败：${error instanceof Error ? error.message : String(error)}`,
          options: [{ label: '重试', value: '' }],
        }
      }
      const options = [{
        label: `个人空间（当前：${spaceOf(slot.auth)}）`,
        value: 'personal',
        hint: `使用 ${displayName} 个人账号的额度`,
      }]
      for (const team of teams) {
        options.push({
          label: `商户空间 · ${team.name}`,
          value: team.teamId,
          hint: [team.role, team.planId === '' ? '' : `plan ${team.planId}`].filter((s) => s !== '').join(' · '),
        })
      }
      return {
        type: 'select',
        key: 'team',
        message: teams.length === 0
          ? `这个 ${displayName} 账号没有加入任何商户空间`
          : '选择要使用的 Accio 空间（切换后额度与模型目录都按该空间）',
        options,
      }
    },
    async authorize(inputs) {
      const slot = primarySlot(provider)
      if (slot === undefined) {
        return { type: 'failed', error: `请先登录 ${displayName} 账号，再切换空间` }
      }
      const pick = String(inputs?.team ?? '').trim()
      if (pick === '') return { type: 'failed', error: '没有选择空间' }

      const stored = slot.auth
      let credential = withSite(credentialOf(stored))
      if (credential === undefined) {
        return { type: 'failed', error: `账号槽里没有 access token，请重新登录 ${displayName}` }
      }
      // 槽里的 token 可能已过期（切换时没有请求替它续期）：先续一次。
      if (channel.expired(credential) && typeof credential.refresh_token === 'string') {
        const previous = credential
        try {
          credential = await gatedRenew(credential, alertRenew)
          await syncRotated(authSet, provider, previous, credential)
        } catch (error) {
          return {
            type: 'failed',
            error: `续期失败：${error instanceof Error ? error.message : String(error)}。请重新登录 ${displayName}`,
          }
        }
      }

      let teamId = ''
      let teamName = ''
      if (pick !== 'personal') {
        let teams
        try {
          teams = await channel.listTeams(credential)
        } catch (error) {
          return { type: 'failed', error: `读取空间列表失败：${error instanceof Error ? error.message : String(error)}` }
        }
        const hit = teams.find((team) => team.teamId === pick)
        if (hit === undefined) return { type: 'failed', error: `空间 ${pick} 不在当前账号下` }
        teamId = hit.teamId
        teamName = hit.name
      }

      const next = {
        ...authOf(credential, channel.id, {}, channel.site),
        ...(teamId === '' ? {} : { team_id: teamId, team_name: teamName }),
        // accountId 必须与原来一致：magpie 按它去重写回同一个槽。
        accountId: typeof stored.accountId === 'string' && stored.accountId !== ''
          ? stored.accountId
          : displayName,
      }
      if (teamId === '') {
        // 显式切回个人空间：字段必须真的删掉，不能留旧值。
        delete next.team_id
        delete next.team_name
      }
      toast(`${displayName}：已切换到${teamId === '' ? '个人空间' : `商户空间 ${teamName}`}`)
      // ⚠️ `type` 必须在最后：authOf() 带的是 `type: 'oauth'`（账号槽形状），
      //    而 magpie 的登录结果要 `type: 'success'` —— 顺序反了会把结果判成失败。
      return { ...next, type: 'success' }
    },
  }
}

// ── 插件 ────────────────────────────────────────────────────────────────

/**
 * 造一条供应商插件。
 *
 * ⚠️ 入口模块里**每个函数导出都是一条供应商**，所以下面只导出两个
 *    `makePlugin()` 的成品，别把工厂本身导出。
 */
function makePlugin({
  provider,
  displayName,
  channel,
  importLegacy,
  seedFrom,
  spaceLabel = `切换 ${displayName} 空间（个人 / 商户）`,
}) {
  const BASE_URL = `https://${provider}.invalid`
  const stripOwn = (model) => stripProvider(model, provider)

  return async (input = {}) => {
  sweepRotations()
  const toast = (message, variant = 'info') => {
    try { void input?.client?.tui?.showToast?.({ body: { message, variant } }) } catch { /* 忽略 */ }
    try { void input?.client?.app?.log?.({ level: 'info', message }) } catch { /* 忽略 */ }
  }
  // 启动时扫描残留的「在途轮换」标记：上个进程在上游刷新成功后崩溃、新 token 未落盘
  // 时，在这里告警并清理（下次续期也会再查一次）。
  const alertRenew = (message) => {
    debugLog(message)
    toast(message, 'error')
  }
  recoverPendingJournals(alertRenew)
  const authSet = typeof input?.client?.auth?.set === 'function' ? input.client.auth.set.bind(input.client.auth) : undefined
  // magpie.account(id) is host keyFor: inside an account scope it returns the exact sub-slot key.
  const scopedKeyOf = () => {
    try {
      const k = typeof input?.magpie?.account === 'function' ? input.magpie.account(provider) : provider
      return typeof k === 'string' && k !== '' ? k : provider
    } catch {
      return provider
    }
  }

    // 旧的多渠道插件（magpie-providers-hub）里的 Accio 登录：本供应商还没有账号
    // 时一次性搬过来，用户不必重新登录。只在**没有**本供应商槽时动，幂等。
    if (importLegacy) {
      try {
        if (readSlots(provider).length === 0) {
          const legacy = legacySlot()
          if (legacy !== undefined) {
            const credential = credentialOf(legacy)
            if (credential !== undefined) {
              await authSet?.({
                path: { id: provider },
                body: authOf(credential, channel.id, {
                  accountId: typeof legacy.accountId === 'string' && legacy.accountId !== ''
                    ? legacy.accountId
                    : displayName,
              }, channel.site),
              })
              toast(`${displayName}：已从 Providers Hub 导入登录`)
            }
          }
        }
      } catch (error) {
        debugLog(`legacy import failed: ${error?.message ?? error}`)
      }
    }

    // 国内版与国际版是**同一个 Accio 账号**（同一网关、同一套 token），只是
    // 请求头与模型目录不同。所以国际版还没有账号时直接复用国内版的登录态 ——
    // 让用户为同一个账号登录两次没有意义。
    if (seedFrom !== undefined) {
      try {
        const own = primarySlot(provider)
        const source = own ?? primarySlot(seedFrom)
        const credential = source === undefined ? undefined : credentialOf(source.auth)
        // 已经记着正确区域就什么都不做；只在「没有账号」或「区域记错了」时写回。
        if (credential !== undefined && (own === undefined || own.auth.region !== channel.site)) {
          await authSet?.({
            path: { id: provider },
            body: authOf(credential, channel.id, {
              accountId: typeof source.auth.accountId === 'string' && source.auth.accountId !== ''
                ? source.auth.accountId
                : displayName,
            }, channel.site),
          })
          if (own === undefined) toast(`${displayName}：已复用 ${seedFrom} 的登录`)
        }
      } catch (error) {
        debugLog(`seed from ${seedFrom} failed: ${error?.message ?? error}`)
      }
    }

    /** 取当前账号的凭据（magpie 已按账号作用域传入）。 */
    const credentialFor = async (getAuth) => {
      let auth
      try {
        auth = await getAuth?.()
      } catch {
        auth = undefined
      }
      let credential = credentialOf(auth)
      if (credential === undefined) {
        const slot = primarySlot(provider)
        credential = slot === undefined ? undefined : credentialOf(slot.auth)
      }
      // v1.0.6: 优先采用台账里同账号的最新凭据（兄弟槽刚轮换过时直接复用，不碰上游刷新）
      if (credential !== undefined) {
        const merged = ledgerCredentialOf(credential)
        if (merged !== credential && merged.refresh_token !== credential.refresh_token) {
          void syncRotated(authSet, provider, credential, merged, {
            scopedKey: scopedKeyOf(),
            channel: channel.id,
          }).catch(() => {})
        }
        credential = merged
      }
      // ⚠️ 区域由**供应商**决定，不信账号槽里的值：国际版是从国内版复用的
      //    登录态，槽里可能还带着 `region: 'cn'` —— 照抄就会去拉国内目录。
      return credential === undefined ? undefined : { ...credential, region: channel.site }
    }

    const signedOut = (message) => Object.assign(new Error(message), { signIn: 'expired' })

    return {
      async config(cfg) {
        cfg.provider ??= {}
        cfg.provider[provider] ??= {
          name: displayName,
          npm: '@ai-sdk/openai-compatible',
          api: BASE_URL,
          models: {},
        }
      },

      auth: {
        provider,
        refreshLead: REFRESH_LEAD_MS,

        methods: [
          {
            type: 'oauth',
            label: `登录 ${displayName}`,
            async authorize() {
              // 不自己开浏览器：把 URL 交给 magpie（`opened` 不设 true），
              // 它会在用户的默认浏览器里打开，与其它插件一致。
              const started = await channel.beginLogin()
              return {
                url: started.url,
                method: 'auto',
                instructions: started.instructions,
                async callback() {
                  const credential = await started.result
                  const auth = authOf(credential, channel.id, {
                    accountId: displayName,
                  }, channel.site)
                  toast(`${displayName}：登录成功`)
                  // `type` 放最后：authOf() 带账号槽的 `type: 'oauth'`。
                  return { ...auth, type: 'success' }
                },
              }
            },
          },
          buildSpaceMethod({ channel, provider, displayName, spaceLabel, authSet, toast }),
        ],

      // v1.0.6: 关闭后台定时保活续期（同一账号多槽后台同时唤醒徒增上游压力）；
      // 请求/查额度/拉模型时仍会按 `fresh` 正常按需续期。
      keepAlive: false,

      async refresh(auth) {
        const rawCredential = credentialOf(auth)
        if (rawCredential === undefined) return undefined
        const credential = ledgerCredentialOf(rawCredential) ?? rawCredential
        const extra = {
          accountId: typeof auth?.accountId === 'string' && auth.accountId !== '' ? auth.accountId : displayName,
        }
        try {
          const next = await gatedRenew(credential, alertRenew)
          // Host renewLocked merges returned fields into `was` and saves to the current
          // slot under its renewal lock; passing `auth` as base also keeps uid/metadata.
          // 同时把兄弟槽里仍持有同一个旧 RT 的槽一起更新（只在当前作用域写允许时），台账已保证它们下次拿到新值。
          await syncSiblingSlots(provider, authSet, rawCredential, next)
          return authOf(next, channel.id, extra, channel.site, auth)
        } catch (error) {
          // WAF/risk-control HTML block (PERMISSION_DENIED), 403, 429 and 5xx are NEVER
          // sign-in expiry: keep the sign-in and let magpie retry later. Only an explicit
          // invalid_grant / HTTP 401 invalid refresh token marks `expired`.
          if (error?.code === 'PERMISSION_DENIED') {
            throw Object.assign(new Error(String(error?.message ?? error)), { code: 'PERMISSION_DENIED', httpStatus: 403 })
          }
          // 刷新成功但本地落盘失败（台账+旋转记录都没写成）：新 token 已丢失，旧 RT 已作废，
          // 必须按登出处理并提示重新登录（告警已在 renewOnce 内发出）。
          if (error?.code === 'ROTATION_PERSIST_FAILED') {
            throw signedOut(String(error?.message ?? error))
          }
          if (isTerminalRefreshError(error)) {
            // 先查台账（另一个进程可能刚刚轮换成功并落盘），再查兄弟槽；都没拿到才判终态。
            const fromLedger = ledgerCredentialOf(rawCredential)
            if (fromLedger !== rawCredential) {
              return authOf(fromLedger, channel.id, extra, channel.site, auth)
            }
            const sibling = rotatedSibling(provider, auth, credential)
            if (sibling !== undefined) {
              return authOf({ ...credential, ...sibling }, channel.id, extra, channel.site, auth)
            }
            throw signedOut(String(error?.message ?? error))
          }
          throw error
        }
      },

      async loader(getAuth) {
        // v1.0.6: 同一账号的 CN/Global 共用一把账号级并发闸：最多 2 个在途，排队超时（默认 8s）快速 429。
        const inflight = (globalThis.__accioInflight || (globalThis.__accioInflight = new Map()))
        const waiters = (globalThis.__accioWaiters || (globalThis.__accioWaiters = new Map()))
        const acquireSlot = async (acctKey, signal) => {
          const cur = inflight.get(acctKey) || 0
          if (cur < 2) { inflight.set(acctKey, cur + 1); return () => { const n = (inflight.get(acctKey) || 1) - 1; if (n <= 0) inflight.delete(acctKey); else inflight.set(acctKey, n) } }
          const maxWait = Math.max(0, Number(process.env.MAGPIE_ACCIO_QUEUE_WAIT_MS) || 8000)
          const t0 = Date.now()
          while ((inflight.get(acctKey) || 0) >= 2) {
            if (signal?.aborted) return null
            if (Date.now() - t0 > maxWait) return null
            await new Promise((r) => setTimeout(r, 120))
          }
          inflight.set(acctKey, (inflight.get(acctKey) || 0) + 1)
          return () => { const n = (inflight.get(acctKey) || 1) - 1; if (n <= 0) inflight.delete(acctKey); else inflight.set(acctKey, n) }
        }
        return {
          // ⚠️ baseURL 不能是空串：magpie 会据此判「无处可发」；真正上游在 fetch 里改写。
          baseURL: BASE_URL,
          apiKey: provider,
          async fetch(request, init) {
            let body
            try {
              body = typeof init?.body === 'string' ? JSON.parse(init.body) : undefined
            } catch {
              body = undefined
            }
            const model = stripOwn(body?.model)
            if (model === '') {
              return Response.json(
                { error: { type: 'invalid_request_error', message: `无法识别的模型：${body?.model ?? '(空)'}` } },
                { status: 404 },
              )
            }
            const credential = await credentialFor(getAuth)
            if (credential === undefined) {
              return Response.json(
                { error: { type: 'authentication_error', message: `未登录 ${displayName}，请先在供应商页登录` } },
                { status: 401 },
              )
            }
            try {
              // ⚠️ magpie 把 `/v1/images/generations`、`/v1/videos` **原样**转到插件
              //    的 loader —— 这些请求不是 chat 形状（顶层 prompt），要单独接。
              const rawUrl = typeof request === 'string' ? request : (request?.url ?? '')
              const path = new URL(String(rawUrl) === '' ? 'http://accio.invalid/' : String(rawUrl), 'http://accio.invalid/').pathname
              if (path.includes('/images/')) {
                // 模型 id 原样交给渠道解析（对外 id / 旧档位 / 目录 code 都认），不在这里折叠档位。
                const images = await channel.generateImage(credential, {
                  prompt: typeof body?.prompt === 'string' ? body.prompt : '',
                  model,
                  size: typeof body?.size === 'string' ? body.size : undefined,
                  aspect: typeof body?.aspect_ratio === 'string' ? body.aspect_ratio : undefined,
                  signal: init?.signal,
                })
                return Response.json({
                  created: Math.floor(Date.now() / 1000),
                  data: images.map((image) => ({ b64_json: image.b64, ...(image.mime !== 'image/png' ? { mime_type: image.mime } : {}) })),
                })
              }
              const releaseSlot = await acquireSlot(accountKeyOf(credential), init?.signal)
              if (releaseSlot === null) {
                return Response.json(
                  { error: { type: 'rate_limit_error', message: `${displayName} 同一账号并发请求过多，请稍后重试` } },
                  { status: 429, headers: { 'retry-after': '8', 'x-magpie-sign-in': 'kept' } },
                )
              }
              try {
                return await channel.chat(credential, {
                  body: { ...body, model },
                  signal: init?.signal,
                  renew: async (current) => {
                    // v1.0.6: 先看台账/兄弟槽是否已有更新凭据；没有再走账号锁续期，成功后同步兄弟槽
                    const fromLedger = ledgerCredentialOf(current)
                    if (fromLedger !== current && fromLedger.access_token !== current.access_token) return fromLedger
                    const next = await gatedRenew(current, alertRenew)
                    await syncRotated(authSet, provider, current, next, {
                      scopedKey: scopedKeyOf(),
                      channel: channel.id,
                      baseAuth: await getAuth?.().catch(() => undefined),
                    })
                    await syncSiblingSlots(provider, authSet, current, next)
                    return next
                  },
                })
              } finally {
                try { releaseSlot() } catch {}
              }
            } catch (error) {
              const message = error instanceof Error ? error.message : String(error)
              const denied = error?.code === 'PERMISSION_DENIED'
              const risk = error?.code === 'CONTENT_RISK_REJECTED'
              const mapped = Number(error?.httpStatus || 0)
              const st = denied ? 403 : risk ? 400 : (mapped >= 400 && mapped < 600 ? mapped : 502)
              const headers = {}
              if (st === 429) {
                const ra = error?.retryAfter ?? error?.retry_after
                headers['retry-after'] = ra !== undefined && ra !== '' ? String(ra) : '60'
              }
              // Risk-control 403 / rate-limit 429 never mark the sign-in expired.
              if (denied || st === 403 || st === 429) headers['x-magpie-sign-in'] = 'kept'
              return Response.json(
                {
                  error: {
                    type: denied ? 'permission_error' : risk ? 'invalid_request_error' : st === 429 ? 'rate_limit_error' : 'provider_error',
                    ...(denied ? { code: 'PERMISSION_DENIED' } : {}),
                    ...(risk ? { code: 'CONTENT_RISK_REJECTED' } : {}),
                    message,
                  },
                },
                { status: st, headers },
              )
            }
          },
        }
      },

      async usage(getAuth) {
        const credential = await credentialFor(getAuth)
        if (credential === undefined) {
          return {
            plan: displayName,
            windows: [{ name: displayName, used: 0, display: `未登录（${provider}）` }],
          }
        }
        try {
          // local patch: magpie-plugin-accio v1 (in-stream error HTTP codes + sub-slot token sync + abort timeouts) — renew expired access_token via locked gate before reading usage, and propagate signedOut
          let credNow = credential
          if (channel?.expired && channel.expired(credential)) {
            // v1.0.6: 续期失败不再吞掉错误后拿死 token 去查额度（NOT_LOGIN 会被误判为登出）。
            // 台账/兄弟槽有可用新凭据就用，没有就抛「本次查询失败，登录保留」。
            try {
              const next = await gatedRenew(credential, alertRenew)
              await syncRotated(authSet, provider, credential, next, {
                scopedKey: scopedKeyOf(),
                channel: channel.id,
              })
              credNow = next
            } catch (renewError) {
              // 风控/限流保留登录，原样抛出；终态（invalid_grant 等）与落盘失败按登出处理。
              if (renewError?.code === 'PERMISSION_DENIED') throw renewError
              if (isTerminalRefreshError(renewError) || renewError?.code === 'ROTATION_PERSIST_FAILED') {
                throw signedOut(String(renewError?.message ?? renewError))
              }
              const fallback = ledgerCredentialOf(credential)
              if (fallback !== credential && !(channel.expired && channel.expired(fallback))) {
                credNow = fallback
              } else {
                return {
                  plan: displayName,
                  windows: [{
                    name: displayName,
                    used: 0,
                    display: `额度暂缓读取（续期待重试，登录已保留）：${renewError instanceof Error ? renewError.message : String(renewError)}`,
                  }],
                }
              }
            }
          }
          const u = await channel.usage(credNow)
          // channel.usage returns { balance, windows } (older shape was bare array).
          const windows = Array.isArray(u) ? u : (Array.isArray(u?.windows) ? u.windows : [])
          const balance = Array.isArray(u) ? '' : (typeof u?.balance === 'string' ? u.balance : '')
          // Parse fallback numeric rate from ` · x<数字>` too for any row that lacks it
          for (const w of windows) {
            if (w.unit === 'credits' || w.unit === 'Credits') w.unit = '积分'
          }
          return { plan: `${displayName} · ${spaceLabelOf(credNow)}`, ...(balance ? { balance } : {}), windows }
        } catch (error) {
          if (error?.signedOut || error?.signIn === 'expired') {
            return { error: String(error?.message ?? error), signIn: 'expired' }
          }
          return {
            plan: displayName,
            windows: [{
              name: displayName,
              used: 0,
              display: `额度查询失败：${error instanceof Error ? error.message : String(error)}`,
            }],
          }
        }
      },
    },

      provider: {
        id: provider,
        /**
         * ⚠️ 第二参是 magpie 给的上下文（`{ auth }`）：凭据只在内存/账号槽，
         *    冷启动时用 `auth` 才能拉到当前空间的远端目录。
         */
        async models(prov, ctx = {}) {
          const auth = ctx?.auth
          const raw = credentialOf(auth) ?? credentialOf(primarySlot(provider)?.auth)
          // 区域按供应商归一（同 credentialFor：国际版可能复用了国内登录态）。
          const credential = raw === undefined ? undefined : { ...raw, region: channel.site }
          if (credential === undefined) {
            // ⚠️ 空对象也是「有值」：`prov.models ?? fallback` 会在宿主传 `{}` 时
            //    返回空目录，选择器整个空掉。必须按键数判。
            const known = prov?.models
            return known !== null && typeof known === 'object' && Object.keys(known).length > 0
              ? withParsedRate(known)
              : channel.fallbackModels
          }
          return catalogOf(channel, credential)
        },
      },
    }
  }
}

/** Accio 国内版（www.accio-ai.com）。 */
export const AccioPlugin = makePlugin({
  provider: PROVIDER,
  displayName: 'Accio (阿里)',
  channel: accioChannel,
  importLegacy: true,
  spaceLabel: '切换 Accio 空间（个人 / 商户）',
})

/** Accio 国际版（www.accio.com）—— Claude / GPT / Gemini 等模型。 */
export const AccioGlobalPlugin = makePlugin({
  provider: PROVIDER_GLOBAL,
  displayName: 'Accio 国际版',
  channel: accioGlobalChannel,
  importLegacy: false,
  seedFrom: PROVIDER,
})

export default AccioPlugin
