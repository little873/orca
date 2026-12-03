import { createServer } from 'node:http'
import QRCode from 'qrcode'
import {
  deriveRelayHostIdFromPublicKeyB64,
  safeEqual,
  sha256Base64Url,
  signCookieToken,
  signEs256Jwt,
  verifyCookieToken,
  verifyPassword
} from './crypto-primitives.mjs'
import { buildOtpAuthUri, generateTotpSecret, verifyTotpCode } from './totp.mjs'
import {
  renderAdminDashboard,
  renderAdminLoginPage,
  renderHostedCodePage,
  renderLoginPage,
  renderRegisterPage,
  renderServerApprovePage,
  renderSimpleMessage,
  renderTotpEnrollPage,
  renderTotpVerifyPage
} from './views.mjs'

const MAX_BODY_BYTES = 64 * 1024
const RELAY_HOST_ID_RE = /^[A-Za-z0-9_-]{16}$/
const CONNECTOR_MACHINE_ID_RE = /^[A-Za-z0-9._:-]{1,128}$/
const PRE2FA_COOKIE = 'orca_pre2fa'
const ADMIN_COOKIE = 'orca_admin'
const SERVER_APPROVE_COOKIE = 'orca_server_2fa'

class SlidingWindowRateLimiter {
  constructor(maxAttempts = 10, windowMs = 15 * 60 * 1000) {
    this.maxAttempts = maxAttempts
    this.windowMs = windowMs
    this.buckets = new Map()
  }

  isLimited(key, now = Date.now()) {
    const cutoff = now - this.windowMs
    const list = (this.buckets.get(key) ?? []).filter((ts) => ts > cutoff)
    if (list.length === 0) {
      this.buckets.delete(key)
      return false
    }
    this.buckets.set(key, list)
    return list.length >= this.maxAttempts
  }

  recordFailure(key, now = Date.now()) {
    const cutoff = now - this.windowMs
    const list = (this.buckets.get(key) ?? []).filter((ts) => ts > cutoff)
    list.push(now)
    this.buckets.set(key, list)
  }

  reset(key) {
    this.buckets.delete(key)
  }
}

function parseCookies(header) {
  const result = {}
  if (!header) return result
  for (const part of header.split(';')) {
    const eq = part.indexOf('=')
    if (eq <= 0) continue
    const key = part.slice(0, eq).trim()
    const val = part.slice(eq + 1).trim()
    if (key) result[key] = decodeURIComponent(val)
  }
  return result
}

function serializeCookie(name, value, { maxAgeSeconds, secure, path = '/' }) {
  const parts = [`${name}=${encodeURIComponent(value)}`, `Path=${path}`, 'HttpOnly', 'SameSite=Lax']
  if (typeof maxAgeSeconds === 'number') parts.push(`Max-Age=${maxAgeSeconds}`)
  if (secure) parts.push('Secure')
  return parts.join('; ')
}

function readBearer(req) {
  const header = req.headers.authorization
  if (typeof header !== 'string') return null
  const match = /^Bearer ([^\s]+)$/.exec(header.trim())
  return match?.[1] ?? null
}

function getClientIp(req) {
  const xff = req.headers['x-forwarded-for']
  if (typeof xff === 'string' && xff.trim()) {
    return xff.split(',')[0].trim()
  }
  return req.socket?.remoteAddress || 'unknown'
}

async function readRawBody(req) {
  const chunks = []
  let total = 0
  for await (const chunk of req) {
    total += chunk.length
    if (total > MAX_BODY_BYTES) {
      throw Object.assign(new Error('payload_too_large'), { statusCode: 413 })
    }
    chunks.push(chunk)
  }
  return Buffer.concat(chunks).toString('utf8')
}

async function readJsonBody(req) {
  const raw = await readRawBody(req)
  if (!raw.trim()) return {}
  try {
    const parsed = JSON.parse(raw)
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error('invalid_json_object')
    }
    return parsed
  } catch {
    throw Object.assign(new Error('invalid_json'), { statusCode: 400 })
  }
}

async function readFormBody(req) {
  const raw = await readRawBody(req)
  const params = new URLSearchParams(raw)
  const out = {}
  for (const [k, v] of params.entries()) {
    out[k] = v
  }
  return out
}

function setBaseSecurityHeaders(res) {
  res.setHeader('X-Content-Type-Options', 'nosniff')
  res.setHeader('X-Frame-Options', 'DENY')
  res.setHeader('Referrer-Policy', 'no-referrer')
}

function sendJson(res, statusCode, data, extraHeaders = {}) {
  setBaseSecurityHeaders(res)
  res.setHeader('Content-Type', 'application/json; charset=utf-8')
  res.setHeader('Cache-Control', 'no-store')
  for (const [k, v] of Object.entries(extraHeaders)) {
    res.setHeader(k, v)
  }
  res.writeHead(statusCode)
  res.end(JSON.stringify(data))
}

function sendHtml(res, statusCode, html, extraHeaders = {}) {
  setBaseSecurityHeaders(res)
  res.setHeader('Content-Type', 'text/html; charset=utf-8')
  res.setHeader('Cache-Control', 'no-store')
  // Omit form-action so Chromium allows OAuth2 302 form redirects to http://127.0.0.1:<port>/auth/callback.
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'"
  )
  for (const [k, v] of Object.entries(extraHeaders)) {
    res.setHeader(k, v)
  }
  res.writeHead(statusCode)
  res.end(html)
}

function redirect(res, location, cookies = []) {
  setBaseSecurityHeaders(res)
  res.setHeader('Cache-Control', 'no-store')
  if (cookies.length > 0) {
    res.setHeader('Set-Cookie', cookies)
  }
  res.setHeader('Location', location)
  res.writeHead(302)
  res.end()
}

function isAllowedRedirectUri(rawUri, publicUrl) {
  if (typeof rawUri !== 'string' || !rawUri) return false
  try {
    const parsed = new URL(rawUri)
    if (
      parsed.protocol === 'http:' &&
      parsed.hostname === '127.0.0.1' &&
      parsed.port !== '' &&
      parsed.pathname === '/auth/callback' &&
      !parsed.search &&
      !parsed.hash
    ) {
      return true
    }
    const hosted = `${publicUrl}/v1/desktop/auth/server-sign-in/code`
    return rawUri === hosted
  } catch {
    return false
  }
}

export function createAuthServer({ config, db }) {
  const rateLimiter = new SlidingWindowRateLimiter(10, 15 * 60 * 1000)

  function buildOrganizations(user) {
    return [
      {
        orgId: config.orgId,
        name: config.orgName,
        role: user.role === 'admin' ? 'admin' : 'member'
      }
    ]
  }

  function buildCapabilities() {
    return {
      flags: {
        'relay.use': true
      },
      refreshedAt: Date.now()
    }
  }

  function buildCloudSummary(user, session) {
    return {
      cloudProfileId: session.cloudProfileId ?? session.cloud_profile_id,
      userId: user.id,
      email: user.email,
      displayName: user.display_name,
      activeOrgId: session.orgId ?? session.org_id ?? config.orgId,
      activeOrgName: config.orgName,
      linkedAt: session.created_at ?? Date.now()
    }
  }

  function buildSessionPayload(user, session) {
    return {
      accessToken: session.accessToken,
      refreshToken: session.refreshToken,
      expiresAt: session.expiresAt,
      cloud: buildCloudSummary(user, session),
      organizations: buildOrganizations(user),
      capabilities: buildCapabilities()
    }
  }

  function isAdminAuthed(req) {
    const bearer = readBearer(req)
    if (bearer && safeEqual(bearer, config.adminToken)) return true
    const cookies = parseCookies(req.headers.cookie)
    const token = cookies[ADMIN_COOKIE]
    const payload = verifyCookieToken(token, config.cookieSecret)
    return Boolean(payload && payload.kind === 'admin')
  }

  async function renderTotpStep(res, user, { error, actionPath = '/v1/desktop/auth/authorize/totp' } = {}) {
    if (!user.totp_enabled) {
      let secret = user.totp_secret
      if (!secret) {
        secret = generateTotpSecret()
        db.setPendingTotpSecret(user.id, secret)
      }
      const otpUri = buildOtpAuthUri({
        issuer: config.issuerName,
        email: user.email,
        secretBase32: secret
      })
      const qrSvg = await QRCode.toString(otpUri, { type: 'svg', margin: 1 })
      sendHtml(
        res,
        error ? 400 : 200,
        renderTotpEnrollPage({
          issuerName: config.issuerName,
          email: user.email,
          secretBase32: secret,
          qrSvg,
          error,
          actionPath
        })
      )
      return
    }
    sendHtml(
      res,
      error ? 400 : 200,
      renderTotpVerifyPage({
        issuerName: config.issuerName,
        email: user.email,
        error,
        actionPath
      })
    )
  }

  function requireActive2faUser(session) {
    if (!session) return null
    const user = db.getUserById(session.user_id)
    if (!user || !user.active || !user.totp_enabled) {
      return null
    }
    return user
  }

  async function handleRequest(req, res) {
    const url = new URL(req.url || '/', 'http://localhost')
    const { pathname } = url
    const method = req.method || 'GET'
    const ip = getClientIp(req)

    try {
      // --- Health & JWKS ---
      if (method === 'GET' && (pathname === '/health' || pathname === '/ready' || pathname === '/auth/health')) {
        if (!db.ping()) {
          sendJson(res, 503, { ok: false, error: 'database_unavailable' })
          return
        }
        sendJson(res, 200, { ok: true, service: 'orca-auth', mandatory2fa: true })
        return
      }

      if (method === 'GET' && pathname === '/.well-known/jwks.json') {
        sendJson(res, 200, db.getPublicJwks(), { 'Cache-Control': 'public, max-age=300' })
        return
      }

      if (method === 'GET' && pathname === '/') {
        sendHtml(
          res,
          200,
          renderSimpleMessage({
            issuerName: config.issuerName,
            title: 'Orca 私有认证与中转服务',
            message: '服务运行正常。所有用户均强制启用二次验证（TOTP 2FA）。管理员请访问 /admin。'
          })
        )
        return
      }

      // --- Client probe (used by headless `orca auth login`) ---
      if (method === 'GET' && pathname.startsWith('/v1/desktop/auth/clients/')) {
        const clientId = decodeURIComponent(pathname.slice('/v1/desktop/auth/clients/'.length))
        if (config.clientIds.has(clientId)) {
          sendJson(res, 200, { ok: true, clientId })
        } else {
          sendJson(res, 404, { error: 'unknown_client' })
        }
        return
      }

      // --- Desktop OAuth2 PKCE Authorize (Step 1: Login page) ---
      if (method === 'GET' && pathname === '/v1/desktop/auth/authorize') {
        const clientId = url.searchParams.get('client_id') || ''
        const responseType = url.searchParams.get('response_type') || ''
        const redirectUri = url.searchParams.get('redirect_uri') || ''
        const codeChallenge = url.searchParams.get('code_challenge') || ''
        const codeChallengeMethod = url.searchParams.get('code_challenge_method') || ''
        const state = url.searchParams.get('state') || ''
        const nonce = url.searchParams.get('nonce') || ''
        const localProfileId = url.searchParams.get('local_profile_id') || ''

        if (
          !config.clientIds.has(clientId) ||
          responseType !== 'code' ||
          codeChallengeMethod !== 'S256' ||
          codeChallenge.length < 43 ||
          !state ||
          !nonce ||
          !isAllowedRedirectUri(redirectUri, config.publicUrl)
        ) {
          sendHtml(
            res,
            400,
            renderSimpleMessage({
              issuerName: config.issuerName,
              title: '无效的登录请求',
              message: '授权参数缺失或回调地址不被允许，请从 Orca 桌面端重新发起登录。',
              isError: true
            })
          )
          return
        }

        const flowToken = signCookieToken(
          {
            kind: 'pkce',
            clientId,
            redirectUri,
            codeChallenge,
            state,
            nonce,
            localProfileId
          },
          config.cookieSecret,
          10 * 60 * 1000
        )
        sendHtml(res, 200, renderLoginPage({ issuerName: config.issuerName, flowToken }))
        return
      }

      // --- Step 1 POST: Verify password, NEVER skip 2FA ---
      if (method === 'POST' && pathname === '/v1/desktop/auth/authorize/login') {
        const form = await readFormBody(req)
        const flowToken = form.flow || ''
        const flow = verifyCookieToken(flowToken, config.cookieSecret)
        if (!flow || (flow.kind !== 'pkce' && flow.kind !== 'server_approve')) {
          sendHtml(
            res,
            400,
            renderSimpleMessage({
              issuerName: config.issuerName,
              title: '登录会话已过期',
              message: '请返回 Orca 客户端重新发起登录。',
              isError: true
            })
          )
          return
        }

        const email = (form.email || '').trim().toLowerCase()
        const password = form.password || ''
        const limitKey = `login:${ip}:${email}`
        if (rateLimiter.isLimited(limitKey)) {
          sendHtml(
            res,
            429,
            renderLoginPage({
              issuerName: config.issuerName,
              flowToken,
              email,
              error: '尝试次数过多，请 15 分钟后再试。'
            })
          )
          return
        }

        const user = db.getUserByEmail(email)
        if (!user || !verifyPassword(password, user.password_hash)) {
          rateLimiter.recordFailure(limitKey)
          sendHtml(
            res,
            401,
            renderLoginPage({
              issuerName: config.issuerName,
              flowToken,
              email,
              error: '邮箱或密码错误。'
            })
          )
          return
        }

        if (!user.active) {
          sendHtml(
            res,
            403,
            renderLoginPage({
              issuerName: config.issuerName,
              flowToken,
              email,
              error: '该账号已被管理员禁用。'
            })
          )
          return
        }

        rateLimiter.reset(limitKey)
        const pre2faCookieValue = signCookieToken(
          { kind: 'pre2fa', userId: user.id, flow },
          config.cookieSecret,
          10 * 60 * 1000
        )
        res.setHeader(
          'Set-Cookie',
          serializeCookie(PRE2FA_COOKIE, pre2faCookieValue, {
            maxAgeSeconds: 600,
            secure: config.isHttps
          })
        )
        await renderTotpStep(res, user)
        return
      }

      // --- Step 2 POST: Mandatory TOTP 2FA verification / enrollment ---
      if (method === 'POST' && pathname === '/v1/desktop/auth/authorize/totp') {
        const cookies = parseCookies(req.headers.cookie)
        const pre2fa = verifyCookieToken(cookies[PRE2FA_COOKIE], config.cookieSecret)
        if (!pre2fa || pre2fa.kind !== 'pre2fa' || !pre2fa.userId || !pre2fa.flow) {
          sendHtml(
            res,
            400,
            renderSimpleMessage({
              issuerName: config.issuerName,
              title: '二次验证会话已过期',
              message: '请重新从 Orca 发起登录。',
              isError: true
            })
          )
          return
        }

        const user = db.getUserById(pre2fa.userId)
        if (!user || !user.active || !user.totp_secret) {
          sendHtml(
            res,
            403,
            renderSimpleMessage({
              issuerName: config.issuerName,
              title: '账号不可用',
              message: '账号状态已变更或已禁用，请联系管理员。',
              isError: true
            })
          )
          return
        }

        const limitKey = `totp:${ip}:${user.id}`
        if (rateLimiter.isLimited(limitKey)) {
          await renderTotpStep(res, user, { error: '验证码错误次数过多，请 15 分钟后再试。' })
          return
        }

        const form = await readFormBody(req)
        const check = verifyTotpCode(user.totp_secret, form.code, {
          lastAcceptedStep: user.totp_last_step
        })
        if (!check.ok) {
          rateLimiter.recordFailure(limitKey)
          const msg =
            check.reason === 'replayed_code'
              ? '该 6 位动态码已被使用，请等待身份验证器刷新下一个验证码。'
              : '动态验证码不正确或已过期，请检查设备时间后重试。'
          await renderTotpStep(res, user, { error: msg })
          return
        }

        rateLimiter.reset(limitKey)
        if (!user.totp_enabled) {
          db.enableTotp(user.id, check.step)
        } else {
          db.recordTotpStep(user.id, check.step)
        }

        const clearPre2fa = serializeCookie(PRE2FA_COOKIE, '', {
          maxAgeSeconds: 0,
          secure: config.isHttps
        })

        const flow = pre2fa.flow
        if (flow.kind === 'register_enroll') {
          res.setHeader('Set-Cookie', clearPre2fa)
          sendHtml(
            res,
            200,
            renderRegisterPage({
              issuerName: config.issuerName,
              successMessage: `账号 ${user.email} 已完成注册并启用二次验证（2FA）。`
            })
          )
          return
        }

        if (flow.kind === 'server_approve') {
          const reqRow = db.getServerSignInByUserCode(flow.userCode)
          if (!reqRow || reqRow.status !== 'pending' || reqRow.expires_at <= Date.now()) {
            res.setHeader('Set-Cookie', clearPre2fa)
            sendHtml(
              res,
              400,
              renderSimpleMessage({
                issuerName: config.issuerName,
                title: '授权请求已过期',
                message: '请回到服务器终端重新执行 orca auth login。',
                isError: true
              })
            )
            return
          }
          const approveCookie = serializeCookie(
            SERVER_APPROVE_COOKIE,
            signCookieToken(
              { kind: 'server_approve_2fa', userId: user.id, userCode: reqRow.user_code },
              config.cookieSecret,
              5 * 60 * 1000
            ),
            { maxAgeSeconds: 300, secure: config.isHttps }
          )
          res.setHeader('Set-Cookie', [clearPre2fa, approveCookie])
          sendHtml(res, 200, renderServerApprovePage({ issuerName: config.issuerName, reqRow, user }))
          return
        }

        // Standard PKCE flow -> issue single-use authorization code and redirect to loopback/hosted page
        const code = db.createAuthCode({
          userId: user.id,
          clientId: flow.clientId,
          codeChallenge: flow.codeChallenge,
          redirectUri: flow.redirectUri,
          state: flow.state,
          nonce: flow.nonce,
          localProfileId: flow.localProfileId,
          twofaVerified: true
        })
        const dest = new URL(flow.redirectUri)
        dest.searchParams.set('code', code)
        dest.searchParams.set('state', flow.state)
        redirect(res, dest.toString(), [clearPre2fa])
        return
      }

      // --- Hosted code display page (paste-code fallback) ---
      if (method === 'GET' && pathname === '/v1/desktop/auth/server-sign-in/code') {
        const code = url.searchParams.get('code') || ''
        const state = url.searchParams.get('state') || ''
        sendHtml(
          res,
          code ? 200 : 400,
          renderHostedCodePage({
            issuerName: config.issuerName,
            code,
            state,
            error: code ? undefined : '缺少授权码参数。'
          })
        )
        return
      }

      // --- Headless server sign-in approval flow (`orca auth login`) ---
      if (method === 'POST' && pathname === '/v1/server-sign-in/requests') {
        const body = await readJsonBody(req)
        const clientId = String(body.clientId || '')
        if (
          !config.clientIds.has(clientId) ||
          body.codeChallengeMethod !== 'S256' ||
          typeof body.codeChallenge !== 'string' ||
          body.codeChallenge.length < 43 ||
          typeof body.state !== 'string' ||
          !body.state ||
          typeof body.nonce !== 'string' ||
          !body.nonce
        ) {
          sendJson(res, 400, { error: 'invalid_request' })
          return
        }
        const created = db.createServerSignInRequest({
          clientId,
          codeChallenge: body.codeChallenge,
          state: body.state,
          nonce: body.nonce,
          scope: String(body.scope || 'openid profile email offline_access'),
          machineLabel: String(body.machineLabel || 'server').slice(0, 256),
          machinePlatform: String(body.machinePlatform || 'linux'),
          localProfileId: String(body.localProfileId || 'default')
        })
        sendJson(res, 201, {
          requestId: created.requestId,
          claimToken: created.claimToken,
          userCode: created.userCode,
          verificationUrl: `${config.publicUrl}/v1/server-sign-in/approve?code=${encodeURIComponent(created.userCode)}`,
          intervalSeconds: created.intervalSeconds,
          expiresInSeconds: created.expiresInSeconds
        })
        return
      }

      if (method === 'POST' && pathname === '/v1/server-sign-in/requests/poll') {
        const body = await readJsonBody(req)
        const row = db.getServerSignInByClaim(String(body.requestId || ''), String(body.claimToken || ''))
        if (!row) {
          sendJson(res, 404, { error: 'not_found' })
          return
        }
        if (row.status === 'approved' && row.auth_code && row.redirect_uri) {
          sendJson(res, 200, { status: 'approved', code: row.auth_code, redirectUri: row.redirect_uri })
          return
        }
        if (row.status === 'denied') {
          sendJson(res, 200, { status: 'denied' })
          return
        }
        if (row.status === 'expired' || row.expires_at <= Date.now()) {
          sendJson(res, 200, { status: 'expired' })
          return
        }
        sendJson(res, 200, { status: 'pending' })
        return
      }

      if (method === 'POST' && pathname === '/v1/server-sign-in/requests/close') {
        const body = await readJsonBody(req)
        db.closeServerSignInRequest(String(body.requestId || ''), String(body.claimToken || ''))
        sendJson(res, 200, { ok: true })
        return
      }

      if (method === 'GET' && pathname === '/v1/server-sign-in/approve') {
        const userCode = (url.searchParams.get('code') || '').trim().toUpperCase()
        const reqRow = db.getServerSignInByUserCode(userCode)
        if (!reqRow || reqRow.status !== 'pending' || reqRow.expires_at <= Date.now()) {
          sendHtml(
            res,
            400,
            renderSimpleMessage({
              issuerName: config.issuerName,
              title: '无效或已过期的核对码',
              message: '请回到服务器终端重新发起 orca auth login。',
              isError: true
            })
          )
          return
        }
        const flowToken = signCookieToken(
          { kind: 'server_approve', userCode: reqRow.user_code },
          config.cookieSecret,
          10 * 60 * 1000
        )
        sendHtml(
          res,
          200,
          renderLoginPage({
            issuerName: config.issuerName,
            flowToken,
            subtitle: `正在为主机 ${reqRow.machine_label}（核对码 ${reqRow.user_code}）授权登录。请先完成密码与 2FA 验证。`
          })
        )
        return
      }

      if (method === 'POST' && pathname === '/v1/server-sign-in/approve') {
        const cookies = parseCookies(req.headers.cookie)
        const verified = verifyCookieToken(cookies[SERVER_APPROVE_COOKIE], config.cookieSecret)
        const form = await readFormBody(req)
        const userCode = (form.code || '').trim().toUpperCase()
        if (!verified || verified.kind !== 'server_approve_2fa' || verified.userCode !== userCode) {
          sendHtml(
            res,
            403,
            renderSimpleMessage({
              issuerName: config.issuerName,
              title: '授权会话已失效',
              message: '请重新打开终端里的授权链接并完成 2FA 验证。',
              isError: true
            })
          )
          return
        }
        const user = db.getUserById(verified.userId)
        const reqRow = db.getServerSignInByUserCode(userCode)
        const clearApprove = serializeCookie(SERVER_APPROVE_COOKIE, '', {
          maxAgeSeconds: 0,
          secure: config.isHttps
        })
        res.setHeader('Set-Cookie', clearApprove)
        if (!user || !user.active || !user.totp_enabled || !reqRow || reqRow.status !== 'pending' || reqRow.expires_at <= Date.now()) {
          sendHtml(
            res,
            400,
            renderSimpleMessage({
              issuerName: config.issuerName,
              title: '无法完成授权',
              message: '请求已过期或账号未通过 2FA 检查。',
              isError: true
            })
          )
          return
        }
        if (form.decision === 'deny') {
          db.denyServerSignInRequest(reqRow.request_id)
          sendHtml(
            res,
            200,
            renderServerApprovePage({
              issuerName: config.issuerName,
              reqRow,
              user,
              doneMessage: '已拒绝此次服务器登录请求。'
            })
          )
          return
        }
        const redirectUri = `${config.publicUrl}/v1/desktop/auth/server-sign-in/code`
        const authCode = db.createAuthCode({
          userId: user.id,
          clientId: reqRow.client_id,
          codeChallenge: reqRow.code_challenge,
          redirectUri,
          state: reqRow.state,
          nonce: reqRow.nonce,
          localProfileId: reqRow.local_profile_id,
          twofaVerified: true
        })
        db.approveServerSignInRequest(reqRow.request_id, { authCode, redirectUri })
        sendHtml(
          res,
          200,
          renderServerApprovePage({
            issuerName: config.issuerName,
            reqRow,
            user,
            doneMessage: `已授权主机 ${reqRow.machine_label} 登录。`
          })
        )
        return
      }

      // --- Desktop JSON API: Exchange auth code for session ---
      if (method === 'POST' && pathname === '/v1/desktop/auth/session') {
        const body = await readJsonBody(req)
        const code = typeof body.code === 'string' ? body.code : ''
        const codeVerifier = typeof body.codeVerifier === 'string' ? body.codeVerifier : ''
        const nonce = typeof body.nonce === 'string' ? body.nonce : ''
        const redirectUri = typeof body.redirectUri === 'string' ? body.redirectUri : ''
        const state = typeof body.state === 'string' ? body.state : ''

        if (!code || !codeVerifier || !nonce || !redirectUri || !state) {
          sendJson(res, 400, { error: 'invalid_request' })
          return
        }
        const authCode = db.consumeAuthCode(code)
        if (!authCode) {
          sendJson(res, 401, { error: 'invalid_grant' })
          return
        }
        if (
          authCode.twofa_verified !== 1 ||
          !safeEqual(sha256Base64Url(codeVerifier), authCode.code_challenge) ||
          !safeEqual(nonce, authCode.nonce) ||
          !safeEqual(state, authCode.state) ||
          !safeEqual(redirectUri, authCode.redirect_uri)
        ) {
          sendJson(res, 401, { error: 'invalid_grant' })
          return
        }
        const user = db.getUserById(authCode.user_id)
        if (!user || !user.active || !user.totp_enabled) {
          sendJson(res, 403, { error: 'two_factor_required' })
          return
        }
        const session = db.createSession({
          userId: user.id,
          orgId: config.orgId,
          accessTokenTtlMs: config.accessTokenTtlMs,
          refreshTokenTtlMs: config.refreshTokenTtlMs
        })
        sendJson(res, 200, buildSessionPayload(user, session))
        return
      }

      // --- Desktop JSON API: Refresh session ---
      if (method === 'POST' && pathname === '/v1/desktop/auth/refresh') {
        const body = await readJsonBody(req)
        const refreshToken = typeof body.refreshToken === 'string' ? body.refreshToken : ''
        if (!refreshToken) {
          sendJson(res, 401, { error: 'invalid_refresh_token' })
          return
        }
        const sessionRow = db.getActiveSessionByRefreshToken(refreshToken)
        const user = requireActive2faUser(sessionRow)
        if (!sessionRow || !user) {
          sendJson(res, 401, { error: 'invalid_refresh_token' })
          return
        }
        const rotated = db.rotateSession(sessionRow, {
          accessTokenTtlMs: config.accessTokenTtlMs,
          refreshTokenTtlMs: config.refreshTokenTtlMs
        })
        sendJson(res, 200, buildSessionPayload(user, rotated))
        return
      }

      // --- Desktop JSON API: Capabilities ---
      if (method === 'POST' && pathname === '/v1/desktop/auth/capabilities') {
        const accessToken = readBearer(req)
        const sessionRow = accessToken ? db.getActiveSessionByAccessToken(accessToken) : null
        const user = requireActive2faUser(sessionRow)
        if (!sessionRow || !user) {
          sendJson(res, 401, { error: 'unauthorized' })
          return
        }
        sendJson(res, 200, {
          cloud: buildCloudSummary(user, sessionRow),
          organizations: buildOrganizations(user),
          capabilities: buildCapabilities()
        })
        return
      }

      // --- Desktop JSON API: Create linked cloud profile ---
      if (method === 'POST' && pathname === '/v1/desktop/auth/profile') {
        const accessToken = readBearer(req)
        const body = await readJsonBody(req)
        const sessionRow = accessToken ? db.getActiveSessionByAccessToken(accessToken) : null
        const refreshRow =
          typeof body.refreshToken === 'string' ? db.getActiveSessionByRefreshToken(body.refreshToken) : null
        const user = requireActive2faUser(sessionRow)
        if (!sessionRow || !refreshRow || !user || refreshRow.user_id !== user.id) {
          sendJson(res, 401, { error: 'unauthorized' })
          return
        }
        const newSession = db.createSession({
          userId: user.id,
          orgId: config.orgId,
          accessTokenTtlMs: config.accessTokenTtlMs,
          refreshTokenTtlMs: config.refreshTokenTtlMs
        })
        sendJson(res, 200, buildSessionPayload(user, newSession))
        return
      }

      // --- Desktop JSON API: Select org ---
      if (method === 'POST' && pathname === '/v1/desktop/auth/org') {
        const accessToken = readBearer(req)
        const body = await readJsonBody(req)
        const sessionRow = accessToken ? db.getActiveSessionByAccessToken(accessToken) : null
        const user = requireActive2faUser(sessionRow)
        if (!sessionRow || !user) {
          sendJson(res, 401, { error: 'unauthorized' })
          return
        }
        const orgId = typeof body.orgId === 'string' ? body.orgId.trim() : ''
        if (orgId !== config.orgId) {
          sendJson(res, 404, { error: 'organization_not_found' })
          return
        }
        db.updateSessionOrg(sessionRow.id, orgId)
        sendJson(res, 200, {
          cloud: buildCloudSummary(user, { ...sessionRow, org_id: orgId }),
          organizations: buildOrganizations(user),
          capabilities: buildCapabilities()
        })
        return
      }

      // --- Desktop JSON API: Logout ---
      if (method === 'POST' && pathname === '/v1/desktop/auth/logout') {
        const accessToken = readBearer(req)
        const body = await readJsonBody(req)
        const refreshToken = typeof body.refreshToken === 'string' ? body.refreshToken : undefined
        db.revokeSessionByTokens({ accessToken, refreshToken })
        sendJson(res, 200, { ok: true })
        return
      }

      // --- Desktop JSON API: Mint ES256 Relay JWT ---
      if (method === 'POST' && pathname === '/v1/desktop/auth/relay-token') {
        const accessToken = readBearer(req)
        const sessionRow = accessToken ? db.getActiveSessionByAccessToken(accessToken) : null
        const user = requireActive2faUser(sessionRow)
        if (!sessionRow || !user) {
          sendJson(res, 401, { error: 'unauthorized' })
          return
        }
        const body = await readJsonBody(req)
        const relayHostId = typeof body.relayHostId === 'string' ? body.relayHostId.trim() : ''
        const hostPublicKeyB64 = typeof body.hostPublicKeyB64 === 'string' ? body.hostPublicKeyB64.trim() : ''
        if (!RELAY_HOST_ID_RE.test(relayHostId)) {
          sendJson(res, 400, { error: 'invalid_relay_host_id' })
          return
        }
        if (hostPublicKeyB64) {
          const derived = deriveRelayHostIdFromPublicKeyB64(hostPublicKeyB64)
          if (!derived || !safeEqual(derived, relayHostId)) {
            sendJson(res, 400, { error: 'relay_host_id_mismatch' })
            return
          }
        }

        const nowMs = Date.now()
        const expiresAt = nowMs + config.relayTokenTtlMs
        const relayToken = signEs256Jwt({
          kid: db.activeKey.kid,
          privateKeyPem: db.activeKey.privateKeyPem,
          payload: {
            iss: config.publicUrl,
            aud: 'orca-relay',
            sub: user.id,
            prof: sessionRow.cloud_profile_id,
            org: sessionRow.org_id,
            relayHostId,
            purpose: 'host-control',
            iat: Math.floor(nowMs / 1000),
            exp: Math.floor(expiresAt / 1000)
          }
        })
        sendJson(res, 200, { relayToken, expiresAt })
        return
      }

      // --- Desktop JSON API: Mint ES256 Connector JWT ---
      if (method === 'POST' && pathname === '/v1/desktop/auth/connector-token') {
        const accessToken = readBearer(req)
        const sessionRow = accessToken ? db.getActiveSessionByAccessToken(accessToken) : null
        const user = requireActive2faUser(sessionRow)
        if (!sessionRow || !user) {
          sendJson(res, 401, { error: 'unauthorized' })
          return
        }
        const body = await readJsonBody(req)
        const machineId = typeof body.machineId === 'string' ? body.machineId.trim() : ''
        if (!CONNECTOR_MACHINE_ID_RE.test(machineId)) {
          sendJson(res, 400, { error: 'invalid_machine_id' })
          return
        }

        const nowMs = Date.now()
        const expiresAt = nowMs + config.connectorTokenTtlMs
        const connectorToken = signEs256Jwt({
          kid: db.activeKey.kid,
          privateKeyPem: db.activeKey.privateKeyPem,
          payload: {
            iss: config.publicUrl,
            aud: 'orca-connector',
            sub: user.id,
            mid: machineId,
            prof: sessionRow.cloud_profile_id,
            org: sessionRow.org_id,
            purpose: 'connector-machine',
            iat: Math.floor(nowMs / 1000),
            exp: Math.floor(expiresAt / 1000)
          }
        })
        sendJson(res, 200, { connectorToken, expiresAt })
        return
      }

      // --- Invite Self-Registration (immediately enforces 2FA setup) ---
      if (method === 'GET' && pathname === '/register') {
        const inviteToken = url.searchParams.get('invite') || ''
        const invite = db.getValidInvite(inviteToken)
        if (!invite) {
          sendHtml(
            res,
            400,
            renderSimpleMessage({
              issuerName: config.issuerName,
              title: '邀请链接无效或已过期',
              message: '请联系管理员重新生成一次性邀请链接。',
              isError: true
            })
          )
          return
        }
        sendHtml(
          res,
          200,
          renderRegisterPage({
            issuerName: config.issuerName,
            inviteToken,
            lockedEmail: invite.email,
            defaultName: invite.display_name
          })
        )
        return
      }

      if (method === 'POST' && pathname === '/register') {
        const form = await readFormBody(req)
        const inviteToken = form.invite || ''
        const invite = db.getValidInvite(inviteToken)
        if (!invite) {
          sendHtml(
            res,
            400,
            renderSimpleMessage({
              issuerName: config.issuerName,
              title: '邀请链接无效或已过期',
              message: '请联系管理员重新生成邀请链接。',
              isError: true
            })
          )
          return
        }
        const email = (invite.email || form.email || '').trim().toLowerCase()
        const displayName = (form.displayName || invite.display_name || '').trim()
        const password = form.password || ''

        if (!email.includes('@') || password.length < 10) {
          sendHtml(
            res,
            400,
            renderRegisterPage({
              issuerName: config.issuerName,
              inviteToken,
              lockedEmail: invite.email,
              defaultName: displayName,
              error: '请输入有效邮箱，且密码长度至少 10 位。'
            })
          )
          return
        }
        if (db.getUserByEmail(email)) {
          sendHtml(
            res,
            409,
            renderRegisterPage({
              issuerName: config.issuerName,
              inviteToken,
              lockedEmail: invite.email,
              defaultName: displayName,
              error: '该邮箱已注册。'
            })
          )
          return
        }
        const user = db.createUser({ email, displayName, password, role: invite.role })
        db.consumeInvite(inviteToken, user.id)

        // Immediately force TOTP enrollment right after registration
        const pre2faCookieValue = signCookieToken(
          { kind: 'pre2fa', userId: user.id, flow: { kind: 'register_enroll' } },
          config.cookieSecret,
          15 * 60 * 1000
        )
        res.setHeader(
          'Set-Cookie',
          serializeCookie(PRE2FA_COOKIE, pre2faCookieValue, {
            maxAgeSeconds: 900,
            secure: config.isHttps
          })
        )
        await renderTotpStep(res, user)
        return
      }

      // --- Admin Console ---
      if (method === 'GET' && pathname === '/admin') {
        if (!isAdminAuthed(req)) {
          sendHtml(res, 200, renderAdminLoginPage({ issuerName: config.issuerName }))
          return
        }
        sendHtml(
          res,
          200,
          renderAdminDashboard({
            issuerName: config.issuerName,
            publicUrl: config.publicUrl,
            users: db.listUsers(),
            invites: db.listRecentInvites()
          })
        )
        return
      }

      if (method === 'POST' && pathname === '/admin/login') {
        const limitKey = `admin:${ip}`
        if (rateLimiter.isLimited(limitKey)) {
          sendHtml(
            res,
            429,
            renderAdminLoginPage({ issuerName: config.issuerName, error: '尝试次数过多，请稍后再试。' })
          )
          return
        }
        const form = await readFormBody(req)
        if (!safeEqual(form.token || '', config.adminToken)) {
          rateLimiter.recordFailure(limitKey)
          sendHtml(
            res,
            401,
            renderAdminLoginPage({ issuerName: config.issuerName, error: 'Admin Token 不正确。' })
          )
          return
        }
        rateLimiter.reset(limitKey)
        const adminCookie = serializeCookie(
          ADMIN_COOKIE,
          signCookieToken({ kind: 'admin' }, config.cookieSecret, 12 * 3600 * 1000),
          { maxAgeSeconds: 12 * 3600, secure: config.isHttps }
        )
        redirect(res, '/admin', [adminCookie])
        return
      }

      if (method === 'POST' && pathname === '/admin/logout') {
        redirect(res, '/admin', [
          serializeCookie(ADMIN_COOKIE, '', { maxAgeSeconds: 0, secure: config.isHttps })
        ])
        return
      }

      if (pathname.startsWith('/admin/') && method === 'POST') {
        if (!isAdminAuthed(req)) {
          redirect(res, '/admin')
          return
        }
        const form = await readFormBody(req)
        let flash = null
        let inviteLink = null
        try {
          if (pathname === '/admin/invites/create') {
            const ttlHours = Math.min(720, Math.max(1, Number(form.ttlHours) || 72))
            const created = db.createInvite({
              email: form.email || null,
              displayName: form.displayName || null,
              role: form.role === 'admin' ? 'admin' : 'member',
              ttlHours
            })
            inviteLink = `${config.publicUrl}/register?invite=${encodeURIComponent(created.token)}`
            flash = { type: 'ok', text: '邀请链接已生成（一次性有效）。' }
          } else if (pathname === '/admin/users/create') {
            const created = db.createUser({
              email: form.email || '',
              displayName: form.displayName || '',
              password: form.password || '',
              role: form.role === 'admin' ? 'admin' : 'member'
            })
            flash = { type: 'ok', text: `已创建用户 ${created.email}（首次登录将强制绑定 2FA）。` }
          } else if (pathname === '/admin/users/reset-2fa') {
            db.resetUserTotp(form.userId || '')
            flash = { type: 'ok', text: '已重置该用户 2FA 并吊销其现有会话，下次登录需重新扫码绑定。' }
          } else if (pathname === '/admin/users/toggle-active') {
            const active = form.active === '1'
            db.setUserActive(form.userId || '', active)
            flash = { type: 'ok', text: active ? '已重新启用该用户。' : '已禁用该用户并吊销全部会话。' }
          } else if (pathname === '/admin/users/revoke-sessions') {
            db.revokeAllUserSessions(form.userId || '')
            flash = { type: 'ok', text: '已吊销该用户全部活跃会话。' }
          } else {
            sendJson(res, 404, { error: 'not_found' })
            return
          }
        } catch (err) {
          flash = { type: 'error', text: err instanceof Error ? err.message : String(err) }
        }
        sendHtml(
          res,
          200,
          renderAdminDashboard({
            issuerName: config.issuerName,
            publicUrl: config.publicUrl,
            users: db.listUsers(),
            invites: db.listRecentInvites(),
            flash,
            inviteLink
          })
        )
        return
      }

      sendJson(res, 404, { error: 'not_found' })
    } catch (error) {
      const status = typeof error?.statusCode === 'number' ? error.statusCode : 500
      if (status >= 500) {
        console.error('[orca-auth] unhandled error:', error)
      }
      sendJson(res, status, { error: status >= 500 ? 'internal_error' : error.message })
    }
  }

  const server = createServer((req, res) => {
    void handleRequest(req, res)
  })
  const cleanupTimer = setInterval(() => {
    try {
      db.cleanupExpired()
    } catch {
      // ignore periodic cleanup errors
    }
  }, 10 * 60 * 1000)
  cleanupTimer.unref()

  server.on('close', () => clearInterval(cleanupTimer))
  return server
}
