import { createServer } from 'node:http'
import { safeEqual, verifyAdapterSignature } from './crypto-primitives.mjs'
import {
  WEBHOOK_ADAPTER_SET,
  WEBHOOK_CALL_ID_PATTERN,
  WEBHOOK_HOOK_ID_PATTERN,
  matchesWebhookCall,
  parseHelloWebhookTriggers,
  parseInboundBody,
  scrubHeaders,
  truncateEnvelopeBody,
  webhookCallSubject
} from './webhook-matcher.mjs'

const MAX_CONTROL_BODY_BYTES = 1024 * 1024
const POLL_TIMEOUT_CAP_MS = 69_000
const CLOUD_FEATURES = ['webhooks', 'bots.pages']

function readBearer(req) {
  const header = req.headers.authorization
  if (typeof header !== 'string') return null
  const match = /^Bearer ([^\s]+)$/.exec(header.trim())
  return match?.[1] ?? null
}

async function readRawBuffer(req, maxBytes) {
  const chunks = []
  let total = 0
  for await (const chunk of req) {
    total += chunk.length
    if (total > maxBytes) {
      throw Object.assign(new Error('request_too_large'), { statusCode: 413 })
    }
    chunks.push(chunk)
  }
  return Buffer.concat(chunks)
}

async function readJsonBody(req, maxBytes = MAX_CONTROL_BODY_BYTES) {
  const buf = await readRawBuffer(req, maxBytes)
  const raw = buf.toString('utf8')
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

function setSecurityHeaders(res) {
  res.setHeader('X-Content-Type-Options', 'nosniff')
  res.setHeader('X-Frame-Options', 'DENY')
  res.setHeader('Referrer-Policy', 'no-referrer')
}

function sendJson(res, statusCode, data) {
  if (res.writableEnded) return
  setSecurityHeaders(res)
  res.setHeader('Content-Type', 'application/json; charset=utf-8')
  res.setHeader('Cache-Control', 'no-store')
  res.writeHead(statusCode)
  res.end(JSON.stringify(data))
}

function sendNoContent(res) {
  if (res.writableEnded) return
  setSecurityHeaders(res)
  res.setHeader('Cache-Control', 'no-store')
  res.writeHead(204)
  res.end()
}

// Bare 404 with empty body signals an unimplemented source/feature to desktop clients (error === null).
function sendBareNotFound(res) {
  if (res.writableEnded) return
  setSecurityHeaders(res)
  res.setHeader('Cache-Control', 'no-store')
  res.writeHead(404)
  res.end()
}

function isNonEmptyString(value, maxLen = 128) {
  return typeof value === 'string' && value.length > 0 && value.length <= maxLen
}

function readDedupeHeader(headers) {
  for (const name of ['x-gitlab-event-uuid', 'x-github-delivery', 'webhook-id', 'svix-id', 'idempotency-key']) {
    const raw = headers[name]
    const value = Array.isArray(raw) ? raw[0] : raw
    if (typeof value === 'string' && value.trim().length > 0 && value.trim().length <= 128) {
      return `${name}:${value.trim()}`
    }
  }
  return null
}

function decodeSegment(raw) {
  try {
    return decodeURIComponent(raw)
  } catch {
    return null
  }
}

export function createConnectorServer({ config, db, verifier }) {
  // Active long-poll waiters keyed by `${userId}:${machineId}`.
  const pollWaiters = new Map()

  function machineKey(userId, machineId) {
    return `${userId}:${machineId}`
  }

  function wakePoll(userId, machineId, reason) {
    const key = machineKey(userId, machineId)
    const waiter = pollWaiters.get(key)
    if (waiter) {
      pollWaiters.delete(key)
      waiter.wake(reason)
    }
  }

  function releaseAllWaiters(reason) {
    for (const [key, waiter] of pollWaiters.entries()) {
      pollWaiters.delete(key)
      waiter.wake(reason)
    }
  }

  async function handleInboundHook(req, res, pathname) {
    if (req.method !== 'POST') {
      sendJson(res, 405, { error: 'method_not_allowed' })
      return
    }
    const tail = pathname.slice('/hooks/'.length)
    const parts = tail.split('/')
    if (parts.length < 1 || parts.length > 2) {
      sendJson(res, 404, { error: 'not_found' })
      return
    }
    const hookId = decodeSegment(parts[0])
    const pathKey = parts.length === 2 ? decodeSegment(parts[1]) : null
    if (!hookId || !WEBHOOK_HOOK_ID_PATTERN.test(hookId) || (parts.length === 2 && !pathKey)) {
      sendJson(res, 404, { error: 'not_found' })
      return
    }

    const hook = db.getPublicHookRow(hookId)
    if (!hook) {
      sendJson(res, 404, { error: 'not_found' })
      return
    }

    const now = Date.now()
    const activeKeys = [hook.current_key]
    if (hook.previous_key && hook.previous_key_expires_at && hook.previous_key_expires_at > now) {
      activeKeys.push(hook.previous_key)
    }
    const matchesActiveKey = (candidate) =>
      typeof candidate === 'string' && candidate.length > 0 && activeKeys.some((k) => safeEqual(candidate, k))

    const bearerKey = readBearer(req)
    const rawGitlabToken = req.headers['x-gitlab-token']
    const gitlabToken =
      typeof rawGitlabToken === 'string' && rawGitlabToken.trim() ? rawGitlabToken.trim() : null

    let keyAuthorized = false
    if (pathKey !== null) {
      keyAuthorized = matchesActiveKey(pathKey)
      if (keyAuthorized && gitlabToken !== null) {
        keyAuthorized =
          matchesActiveKey(gitlabToken) ||
          (Boolean(hook.signing_secret) && safeEqual(gitlabToken, hook.signing_secret))
      }
    } else if (bearerKey !== null || gitlabToken !== null) {
      const bearerOk = bearerKey === null || matchesActiveKey(bearerKey)
      const gitlabOk =
        gitlabToken === null ||
        matchesActiveKey(gitlabToken) ||
        (Boolean(hook.signing_secret) && safeEqual(gitlabToken, hook.signing_secret))
      keyAuthorized = bearerOk && gitlabOk
    }

    if (!keyAuthorized) {
      db.recordMinuteBucket(hookId, 'refused', now)
      sendJson(res, 401, { error: 'unauthorized' })
      return
    }

    const rawBuf = await readRawBuffer(req, config.maxBodyBytes)

    if (hook.adapter && hook.signing_secret) {
      const sigValid = verifyAdapterSignature(hook.adapter, hook.signing_secret, req.headers, rawBuf, now)
      if (!sigValid) {
        db.recordMinuteBucket(hookId, 'refused', now)
        sendJson(res, 401, { error: 'invalid_signature' })
        return
      }
    }

    if (hook.state !== 'live') {
      const callId = db.recordNonQueuedCall({ hook, state: 'paused', signatureValid: true }, now)
      sendJson(res, 200, { callId, status: 'paused' })
      return
    }

    const dedupeKey = readDedupeHeader(req.headers)
    if (dedupeKey) {
      const existingCallId = db.findRecentDuplicateCall(hookId, dedupeKey, now)
      if (existingCallId) {
        db.recordMinuteBucket(hookId, 'duplicate', now)
        sendJson(res, 200, { callId: existingCallId, status: 'duplicate' })
        return
      }
    }

    const extraSecrets = [hook.current_key, hook.previous_key, hook.signing_secret].filter(Boolean)
    const parsedBody = parseInboundBody(rawBuf, req.headers['content-type'], extraSecrets)
    if (!parsedBody.ok) {
      sendJson(res, parsedBody.status, { error: parsedBody.error })
      return
    }

    const cleanHeaders = scrubHeaders(req.headers, extraSecrets)
    const filters = JSON.parse(hook.filters_json || '{}')
    const callView = { headers: cleanHeaders, body: parsedBody.body.value }

    if (!matchesWebhookCall(filters, callView)) {
      const callId = db.recordNonQueuedCall(
        { hook, state: 'ignored', reason: "Did not match the hook's filters.", signatureValid: true },
        now
      )
      sendJson(res, 200, { callId, status: 'ignored' })
      return
    }

    const subject = webhookCallSubject(filters, callView)
    const { body: storedBody, truncated } = truncateEnvelopeBody(parsedBody.body, config.storedBodyBytes)
    const envelope = {
      receivedAt: now,
      contentType: parsedBody.contentType,
      headers: cleanHeaders,
      body: storedBody,
      truncated
    }

    const enqueued = db.enqueueWebhookCall(
      { hook, envelope, subject, sample: false, dedupeKey, signatureValid: true },
      now
    )
    wakePoll(enqueued.userId, enqueued.machineId, 'delivery')
    sendJson(res, 200, { callId: enqueued.callId, status: 'queued' })
  }

  async function handlePoll(req, res, auth) {
    const body = await readJsonBody(req)
    if (body.v !== 1 || !Number.isInteger(body.helloRev) || body.helloRev < 1) {
      sendJson(res, 400, { error: 'invalid_request' })
      return
    }
    const { userId, machineId } = auth
    const helloRev = body.helloRev
    const startedAt = Date.now()

    const initial = db.leaseDeliveriesForPoll({ userId, machineId, helloRev }, startedAt)
    if (!initial.ok) {
      sendJson(res, 409, { error: initial.error })
      return
    }
    if (initial.deliveries.length > 0 || (initial.unsettled && initial.unsettled.length > 0)) {
      sendJson(res, 200, {
        v: 1,
        serverNow: Date.now(),
        holdMs: 0,
        ...(initial.unsettled ? { unsettled: initial.unsettled } : {}),
        deliveries: initial.deliveries
      })
      return
    }

    const tokenLeftMs = Math.max(0, auth.expMs - startedAt - 5_000)
    const maxHoldMs = Math.min(config.pollHoldMs, tokenLeftMs, POLL_TIMEOUT_CAP_MS - 1_000)
    const requestedHoldMs =
      typeof body.holdMs === 'number' && Number.isInteger(body.holdMs)
        ? Math.max(0, body.holdMs)
        : maxHoldMs
    let effectiveHoldMs = Math.min(requestedHoldMs, maxHoldMs)
    if (initial.nextLeaseExpiry !== null) {
      effectiveHoldMs = Math.min(effectiveHoldMs, Math.max(50, initial.nextLeaseExpiry - startedAt + 20))
    }

    if (effectiveHoldMs <= 0) {
      sendJson(res, 200, {
        v: 1,
        serverNow: Date.now(),
        holdMs: 0,
        deliveries: []
      })
      return
    }

    const key = machineKey(userId, machineId)
    const existingWaiter = pollWaiters.get(key)
    if (existingWaiter) {
      pollWaiters.delete(key)
      existingWaiter.wake('replaced')
    }

    const wakeReason = await new Promise((resolve) => {
      let settled = false
      const finish = (reason) => {
        if (settled) return
        settled = true
        clearTimeout(timer)
        res.off('close', onClose)
        if (pollWaiters.get(key) === entry) {
          pollWaiters.delete(key)
        }
        resolve(reason)
      }
      const onClose = () => {
        if (!res.writableEnded) {
          finish('aborted')
        }
      }
      const timer = setTimeout(() => finish('timeout'), effectiveHoldMs)
      timer.unref?.()
      const entry = { wake: finish }
      pollWaiters.set(key, entry)
      res.on('close', onClose)
    })

    if (wakeReason === 'aborted' || res.writableEnded || res.destroyed) {
      return
    }
    if (wakeReason === 'hello') {
      sendJson(res, 409, { error: 'hello_required' })
      return
    }

    const now = Date.now()
    const elapsedMs = Math.min(POLL_TIMEOUT_CAP_MS, Math.max(0, now - startedAt))
    if (wakeReason === 'delivery' || wakeReason === 'timeout') {
      const next = db.leaseDeliveriesForPoll({ userId, machineId, helloRev }, now)
      if (!next.ok) {
        sendJson(res, 409, { error: next.error })
        return
      }
      sendJson(res, 200, {
        v: 1,
        serverNow: now,
        holdMs: elapsedMs,
        deliveries: next.deliveries
      })
      return
    }

    sendJson(res, 200, {
      v: 1,
      serverNow: now,
      holdMs: elapsedMs,
      deliveries: []
    })
  }

  async function handleConnectorApi(req, res, url) {
    const token = readBearer(req)
    const auth = token ? await verifier.verifyConnectorToken(token) : null
    if (!auth) {
      sendJson(res, 401, { error: 'invalid_token' })
      return
    }

    const { pathname } = url
    const method = req.method || 'GET'
    const { userId, machineId } = auth

    // --- Bot pages staging ---
    if (method === 'PUT' && pathname === '/v1/connector/bot-pages') {
      const body = await readJsonBody(req)
      if (
        body.v !== 1 ||
        !isNonEmptyString(body.inventoryId, 128) ||
        !Number.isInteger(body.index) ||
        body.index < 0 ||
        !Number.isInteger(body.pages) ||
        body.pages < 1 ||
        body.pages > 100 ||
        body.index >= body.pages ||
        !Array.isArray(body.bots)
      ) {
        sendJson(res, 400, { error: 'invalid_request' })
        return
      }
      db.stageBotPage({
        userId,
        machineId,
        inventoryId: body.inventoryId,
        index: body.index,
        pages: body.pages,
        bots: body.bots
      })
      sendNoContent(res)
      return
    }

    // --- Machine hello ---
    if (method === 'PUT' && pathname === '/v1/connector/hello') {
      const body = await readJsonBody(req)
      if (
        body.v !== 1 ||
        !Number.isInteger(body.contract) ||
        body.contract < 1 ||
        !isNonEmptyString(body.hostName, 256) ||
        !isNonEmptyString(body.platform, 64) ||
        !['serve', 'desktop'].includes(body.runtime) ||
        !isNonEmptyString(body.orcaVersion, 128) ||
        !Array.isArray(body.promptKinds) ||
        !Array.isArray(body.features) ||
        !Array.isArray(body.sources)
      ) {
        sendJson(res, 400, { error: 'invalid_request' })
        return
      }
      if (body.bots !== undefined && body.botPages !== undefined) {
        sendJson(res, 400, { error: 'invalid_request' })
        return
      }
      const parsedTriggers = parseHelloWebhookTriggers(body.triggers)
      const recorded = db.recordHello({ userId, machineId, hello: body, parsedTriggers })
      if (!recorded.ok) {
        sendJson(res, 409, { error: recorded.error })
        return
      }
      // Wake any poll still waiting on the superseded helloRev so it re-polls immediately.
      wakePoll(userId, machineId, 'hello')
      sendJson(res, 200, {
        helloRev: recorded.helloRev,
        features: CLOUD_FEATURES
      })
      return
    }

    // --- Long poll ---
    if (method === 'POST' && pathname === '/v1/connector/poll') {
      await handlePoll(req, res, auth)
      return
    }

    // --- Delivery acks ---
    if (method === 'POST' && pathname === '/v1/connector/acks') {
      const body = await readJsonBody(req)
      if (
        body.v !== 1 ||
        !Number.isInteger(body.helloRev) ||
        body.helloRev < 1 ||
        !Array.isArray(body.acks) ||
        body.acks.length === 0
      ) {
        sendJson(res, 400, { error: 'invalid_request' })
        return
      }
      const applied = db.applyAcks({ userId, machineId, helloRev: body.helloRev, acks: body.acks })
      if (!applied.ok) {
        sendJson(res, 409, { error: applied.error })
        return
      }
      sendNoContent(res)
      return
    }

    // --- Outbound events (snapshot / turn events; accepted as no-op in webhook-only mode) ---
    if (method === 'POST' && pathname === '/v1/connector/events') {
      const body = await readJsonBody(req)
      if (
        body.v !== 1 ||
        !Number.isInteger(body.helloRev) ||
        body.helloRev < 1 ||
        !Array.isArray(body.events)
      ) {
        sendJson(res, 400, { error: 'invalid_request' })
        return
      }
      const machine = db.getMachine(userId, machineId)
      if (!machine || machine.hello_rev !== body.helloRev) {
        sendJson(res, 409, { error: 'hello_required' })
        return
      }
      db.touchMachine(userId, machineId)
      sendNoContent(res)
      return
    }

    // --- Webhook collection: POST mint / GET list ---
    if (pathname === '/v1/connector/webhooks') {
      if (method === 'POST') {
        const body = await readJsonBody(req)
        if (
          body.v !== 1 ||
          !isNonEmptyString(body.operationId, 128) ||
          !isNonEmptyString(body.automationId, 128) ||
          !isNonEmptyString(body.botId, 128)
        ) {
          sendJson(res, 400, { error: 'invalid_request' })
          return
        }
        const minted = db.mintWebhook({
          userId,
          machineId,
          operationId: body.operationId,
          automationId: body.automationId,
          botId: body.botId
        })
        if (!minted.ok) {
          sendJson(res, minted.status, { error: minted.error })
          return
        }
        sendJson(res, 200, minted.hook)
        return
      }
      if (method === 'GET') {
        const botId = (url.searchParams.get('botId') || '').trim() || undefined
        const hooks = db.listWebhooks({ userId, machineId, botId })
        sendJson(res, 200, { hooks })
        return
      }
      sendJson(res, 405, { error: 'method_not_allowed' })
      return
    }

    // --- Webhook single-resource & sub-routes: /v1/connector/webhooks/:hookId[/:sub] ---
    if (pathname.startsWith('/v1/connector/webhooks/')) {
      const tail = pathname.slice('/v1/connector/webhooks/'.length)
      const parts = tail.split('/')
      if (parts.length < 1 || parts.length > 2) {
        sendJson(res, 404, { error: 'not_found' })
        return
      }
      const hookId = decodeSegment(parts[0])
      const sub = parts[1] ?? null
      if (!hookId || !WEBHOOK_HOOK_ID_PATTERN.test(hookId)) {
        sendJson(res, 404, { error: 'not_found' })
        return
      }

      if (sub === null) {
        if (method === 'GET') {
          const hook = db.getWebhook({ userId, machineId, hookId })
          if (!hook) {
            sendJson(res, 404, { error: 'not_found' })
            return
          }
          sendJson(res, 200, hook)
          return
        }
        if (method === 'DELETE') {
          const deleted = db.deleteWebhook({ userId, machineId, hookId })
          if (!deleted) {
            sendJson(res, 404, { error: 'not_found' })
            return
          }
          sendNoContent(res)
          return
        }
        sendJson(res, 405, { error: 'method_not_allowed' })
        return
      }

      if (sub === 'state' && method === 'PUT') {
        const body = await readJsonBody(req)
        if (
          body.v !== 1 ||
          !isNonEmptyString(body.operationId, 128) ||
          (body.state !== 'live' && body.state !== 'paused')
        ) {
          sendJson(res, 400, { error: 'invalid_request' })
          return
        }
        const updated = db.setWebhookState({
          userId,
          machineId,
          hookId,
          operationId: body.operationId,
          state: body.state
        })
        if (!updated) {
          sendJson(res, 404, { error: 'not_found' })
          return
        }
        sendJson(res, 200, updated)
        return
      }

      if (sub === 'reveal' && method === 'POST') {
        const body = await readJsonBody(req)
        if (body.v !== 1) {
          sendJson(res, 400, { error: 'invalid_request' })
          return
        }
        const key = db.revealWebhookKey({ userId, machineId, hookId })
        if (!key) {
          sendJson(res, 404, { error: 'not_found' })
          return
        }
        sendJson(res, 200, { key })
        return
      }

      if (sub === 'rotate' && method === 'POST') {
        const body = await readJsonBody(req)
        if (body.v !== 1 || !isNonEmptyString(body.operationId, 128) || typeof body.stopNow !== 'boolean') {
          sendJson(res, 400, { error: 'invalid_request' })
          return
        }
        const rotated = db.rotateWebhookKey({
          userId,
          machineId,
          hookId,
          operationId: body.operationId,
          stopNow: body.stopNow
        })
        if (!rotated) {
          sendJson(res, 404, { error: 'not_found' })
          return
        }
        sendJson(res, 200, rotated)
        return
      }

      if (sub === 'secret' && method === 'PUT') {
        const body = await readJsonBody(req)
        const hasSecret = typeof body.secret === 'string' && body.secret.length >= 1 && body.secret.length <= 1024
        const hasGenerate = body.generate === true
        if (
          body.v !== 1 ||
          !isNonEmptyString(body.operationId, 128) ||
          !WEBHOOK_ADAPTER_SET.has(body.adapter) ||
          (!hasSecret && !hasGenerate)
        ) {
          sendJson(res, 400, { error: 'invalid_request' })
          return
        }
        const updated = db.setWebhookSecret({
          userId,
          machineId,
          hookId,
          operationId: body.operationId,
          adapter: body.adapter,
          secret: hasSecret ? body.secret : undefined,
          generate: hasGenerate
        })
        if (!updated) {
          sendJson(res, 404, { error: 'not_found' })
          return
        }
        sendJson(res, 200, updated)
        return
      }

      if (sub === 'sample' && method === 'POST') {
        const body = await readJsonBody(req)
        if (body.v !== 1 || !isNonEmptyString(body.operationId, 200)) {
          sendJson(res, 400, { error: 'invalid_request' })
          return
        }
        const sampled = db.enqueueSampleCall({
          userId,
          machineId,
          hookId,
          operationId: body.operationId
        })
        if (!sampled) {
          sendJson(res, 404, { error: 'not_found' })
          return
        }
        if (sampled.enqueued) {
          wakePoll(userId, machineId, 'delivery')
        }
        sendJson(res, 200, { callId: sampled.callId })
        return
      }

      if (sub === 'calls' && method === 'GET') {
        const calls = db.listCalls({ userId, machineId, hookId })
        if (!calls) {
          sendJson(res, 404, { error: 'not_found' })
          return
        }
        sendJson(res, 200, { calls })
        return
      }

      sendJson(res, 404, { error: 'not_found' })
      return
    }

    // --- Webhook call sub-routes: /v1/connector/webhook-calls/:callId/{envelope,start} ---
    if (pathname.startsWith('/v1/connector/webhook-calls/')) {
      const tail = pathname.slice('/v1/connector/webhook-calls/'.length)
      const parts = tail.split('/')
      if (parts.length !== 2) {
        sendJson(res, 404, { error: 'not_found' })
        return
      }
      const callId = decodeSegment(parts[0])
      const sub = parts[1]
      if (!callId || !WEBHOOK_CALL_ID_PATTERN.test(callId)) {
        sendJson(res, 404, { error: 'not_found' })
        return
      }

      if (sub === 'envelope' && method === 'GET') {
        const envelope = db.getCallEnvelope({ userId, machineId, callId })
        if (!envelope) {
          sendJson(res, 404, { error: 'not_found' })
          return
        }
        sendJson(res, 200, envelope)
        return
      }

      if (sub === 'start' && method === 'POST') {
        const body = await readJsonBody(req)
        if (
          body.v !== 1 ||
          (body.runId !== undefined && !isNonEmptyString(body.runId, 200))
        ) {
          sendJson(res, 400, { error: 'invalid_request' })
          return
        }
        const started = db.startWebhookCall({
          userId,
          machineId,
          callId,
          runId: body.runId
        })
        if (started.kind === 'not_found') {
          sendJson(res, 404, { error: 'not_found' })
          return
        }
        if (started.kind === 'settled') {
          sendJson(res, 410, { error: 'settled' })
          return
        }
        if (started.kind === 'conflict') {
          sendJson(res, 409, { error: 'started_for_another_run', runId: started.runId })
          return
        }
        if (started.kind === 'capacity') {
          sendJson(res, 200, { started: false, retryAt: started.retryAt })
          return
        }
        sendJson(res, 200, started.answer)
        return
      }

      sendJson(res, 404, { error: 'not_found' })
      return
    }

    // Unimplemented connector routes (Slack/Linear/GitHub/access-requests/etc.) return bare 404.
    sendBareNotFound(res)
  }

  async function handleRequest(req, res) {
    const url = new URL(req.url || '/', 'http://localhost')
    const { pathname } = url
    const method = req.method || 'GET'

    try {
      if (method === 'GET' && (pathname === '/health' || pathname === '/ready' || pathname === '/connector/health')) {
        if (!db.ping()) {
          sendJson(res, 503, { ok: false, error: 'database_unavailable' })
          return
        }
        sendJson(res, 200, { ok: true, service: 'orca-connector', mode: 'webhook-only' })
        return
      }

      if (pathname.startsWith('/hooks/')) {
        await handleInboundHook(req, res, pathname)
        return
      }

      if (pathname.startsWith('/v1/connector/')) {
        await handleConnectorApi(req, res, url)
        return
      }

      sendBareNotFound(res)
    } catch (error) {
      const status = typeof error?.statusCode === 'number' ? error.statusCode : 500
      if (status >= 500) {
        console.error('[orca-connector] unhandled error:', error)
      }
      sendJson(res, status, { error: status >= 500 ? 'internal_error' : error.message })
    }
  }

  const server = createServer((req, res) => {
    void handleRequest(req, res)
  })
  // Allow 50s+ long-poll connections without premature Node request/keepAlive timeouts.
  server.requestTimeout = 90_000
  server.headersTimeout = 30_000
  server.keepAliveTimeout = 75_000

  const cleanupTimer = setInterval(() => {
    try {
      db.cleanupExpired()
    } catch {
      // ignore periodic cleanup errors
    }
  }, 10 * 60 * 1000)
  cleanupTimer.unref()

  server.on('close', () => {
    clearInterval(cleanupTimer)
    releaseAllWaiters('shutdown')
  })

  server.releaseWaiters = () => releaseAllWaiters('shutdown')
  return server
}
