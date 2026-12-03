import test from 'node:test'
import assert from 'node:assert/strict'
import { createHmac, generateKeyPairSync, sign } from 'node:crypto'
import { createServer } from 'node:http'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { loadConnectorConfig } from '../src/config.mjs'
import { ConnectorDatabase } from '../src/database.mjs'
import { JwksJwtVerifier } from '../src/jwks-verifier.mjs'
import { createConnectorServer } from '../src/server.mjs'
import { toBase64Url } from '../src/crypto-primitives.mjs'
import { loadAuthConfig } from '../../orca-auth/src/config.mjs'
import { AuthDatabase } from '../../orca-auth/src/database.mjs'
import { createAuthServer } from '../../orca-auth/src/server.mjs'

function makeEs256Signer() {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' })
  const privateKeyPem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString()
  const jwk = publicKey.export({ format: 'jwk' })
  const kid = 'test-kid-1'
  const publicJwk = { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y, kid, use: 'sig', alg: 'ES256' }

  function signJwt(payload, overrides = {}) {
    const header = { alg: 'ES256', typ: 'JWT', kid, ...overrides }
    const h = toBase64Url(JSON.stringify(header))
    const p = toBase64Url(JSON.stringify(payload))
    const sig = sign('sha256', Buffer.from(`${h}.${p}`, 'utf8'), {
      key: privateKeyPem,
      dsaEncoding: 'ieee-p1363'
    })
    return `${h}.${p}.${toBase64Url(sig)}`
  }

  return { publicJwk, signJwt }
}

async function startTestConnector(extraEnv = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'orca-connector-test-'))
  const signer = makeEs256Signer()

  const jwksServer = createServer((req, res) => {
    if (req.url === '/.well-known/jwks.json') {
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ keys: [signer.publicJwk] }))
      return
    }
    res.writeHead(404)
    res.end()
  })
  await new Promise((resolve) => jwksServer.listen(0, '127.0.0.1', resolve))
  const jwksPort = jwksServer.address().port
  const issuer = `http://127.0.0.1:${jwksPort}`
  const jwksUrl = `${issuer}/.well-known/jwks.json`

  const config = loadConnectorConfig({
    PORT: '8082',
    ORCA_CONNECTOR_PUBLIC_URL: 'http://127.0.0.1:8082',
    ORCA_CONNECTOR_AUTH_ISSUER: issuer,
    ORCA_CONNECTOR_AUTH_AUDIENCE: 'orca-connector',
    ORCA_CONNECTOR_JWKS_URL: jwksUrl,
    ORCA_CONNECTOR_DATA_DIR: dir,
    ORCA_CONNECTOR_POLL_HOLD_MS: '5000',
    ...extraEnv
  })
  const db = new ConnectorDatabase(dir, {
    publicUrl: config.publicUrl,
    keyOverlapMs: config.keyOverlapMs,
    callRetentionMs: config.callRetentionMs
  })
  const verifier = new JwksJwtVerifier({
    jwksUrl,
    issuer: config.authIssuer,
    audience: config.authAudience
  })
  const server = createConnectorServer({ config, db, verifier })
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
  const { port } = server.address()
  const baseUrl = `http://127.0.0.1:${port}`
  config.publicUrl = baseUrl
  db.publicUrl = baseUrl

  function mintToken({ userId = 'usr_alice', machineId = 'mach_1', aud = 'orca-connector', ttlSec = 300 } = {}) {
    const nowSec = Math.floor(Date.now() / 1000)
    return signer.signJwt({
      iss: issuer,
      aud,
      sub: userId,
      mid: machineId,
      purpose: 'connector-machine',
      iat: nowSec,
      exp: nowSec + ttlSec
    })
  }

  return {
    baseUrl,
    db,
    config,
    mintToken,
    async close() {
      server.releaseWaiters()
      server.closeAllConnections()
      jwksServer.closeAllConnections()
      await new Promise((resolve) => server.close(resolve))
      await new Promise((resolve) => jwksServer.close(resolve))
      db.close()
      rmSync(dir, { recursive: true, force: true })
    }
  }
}

function helloBody(triggers = [], extra = {}) {
  return {
    v: 1,
    contract: 1,
    hostName: 'macbook-pro',
    platform: 'darwin',
    runtime: 'desktop',
    orcaVersion: '1.2.3',
    promptKinds: ['approval', 'question'],
    features: ['trigger', 'webhook'],
    sources: ['slack', 'linear', 'github'],
    bots: [{ id: 'bot_pr', name: 'PR 助手', agent: 'claude', members: [], paused: false }],
    triggers,
    triggersTruncated: false,
    ...extra
  }
}

async function apiJson(baseUrl, path, { method = 'POST', token, body } = {}) {
  const res = await fetch(`${baseUrl}${path}`, {
    method,
    headers: {
      ...(body !== undefined ? { 'content-type': 'application/json' } : {}),
      ...(token ? { authorization: `Bearer ${token}` } : {})
    },
    body: body === undefined ? undefined : JSON.stringify(body)
  })
  const text = await res.text()
  let json = null
  if (text) {
    try {
      json = JSON.parse(text)
    } catch {
      json = text
    }
  }
  return { status: res.status, json, text }
}

test('full webhook lifecycle: hello, mint, reveal, GitLab filter match/miss, real-time poll, start, ack, calls, rotate, pause, delete', async () => {
  const ctx = await startTestConnector()
  try {
    const token = ctx.mintToken()

    // 1. Health check
    const health = await apiJson(ctx.baseUrl, '/connector/health', { method: 'GET' })
    assert.equal(health.status, 200)
    assert.equal(health.json.ok, true)
    assert.equal(health.json.mode, 'webhook-only')

    // 2. Initial hello
    const hello1 = await apiJson(ctx.baseUrl, '/v1/connector/hello', {
      method: 'PUT',
      token,
      body: helloBody()
    })
    assert.equal(hello1.status, 200)
    assert.equal(hello1.json.helloRev, 1)
    assert.ok(hello1.json.features.includes('webhooks'))

    // 2b. Snapshot event accepted on current helloRev, rejected on stale helloRev
    const snapOk = await apiJson(ctx.baseUrl, '/v1/connector/events', {
      token,
      body: { v: 1, helloRev: 1, seq: 1, events: [{ kind: 'snapshot', conversations: [] }] }
    })
    assert.equal(snapOk.status, 204)
    const snapStale = await apiJson(ctx.baseUrl, '/v1/connector/events', {
      token,
      body: { v: 1, helloRev: 99, seq: 2, events: [] }
    })
    assert.equal(snapStale.status, 409)
    assert.equal(snapStale.json.error, 'hello_required')

    // 3. Mint webhook (and verify operationId idempotency + duplicate automation refusal)
    const mint1 = await apiJson(ctx.baseUrl, '/v1/connector/webhooks', {
      token,
      body: { v: 1, operationId: 'op-mint-1', automationId: 'auto_pr', botId: 'bot_pr' }
    })
    assert.equal(mint1.status, 200)
    const hook = mint1.json
    assert.match(hook.hookId, /^wh_[A-Za-z0-9]{16}$/)
    assert.equal(hook.state, 'pending')
    assert.equal(hook.epoch, 1)
    assert.equal(hook.hostGen, 1)
    assert.equal(hook.keyGeneration, 1)
    assert.equal(hook.url, `${ctx.baseUrl}/hooks/${hook.hookId}`)

    const mintIdem = await apiJson(ctx.baseUrl, '/v1/connector/webhooks', {
      token,
      body: { v: 1, operationId: 'op-mint-1', automationId: 'auto_pr', botId: 'bot_pr' }
    })
    assert.equal(mintIdem.status, 200)
    assert.equal(mintIdem.json.hookId, hook.hookId)

    const mintDupAuto = await apiJson(ctx.baseUrl, '/v1/connector/webhooks', {
      token,
      body: { v: 1, operationId: 'op-mint-2', automationId: 'auto_pr', botId: 'bot_pr' }
    })
    assert.equal(mintDupAuto.status, 409)
    assert.equal(mintDupAuto.json.error, 'automation_has_webhook')

    // 4. List, Get, Reveal (Copy URL)
    const listed = await apiJson(ctx.baseUrl, '/v1/connector/webhooks?botId=bot_pr', { method: 'GET', token })
    assert.equal(listed.status, 200)
    assert.equal(listed.json.hooks.length, 1)
    assert.equal(listed.json.hooks[0].hookId, hook.hookId)

    const revealed = await apiJson(ctx.baseUrl, `/v1/connector/webhooks/${hook.hookId}/reveal`, {
      token,
      body: { v: 1 }
    })
    assert.equal(revealed.status, 200)
    const key1 = revealed.json.key
    assert.match(key1, /^orcawh_[A-Za-z0-9_-]{43}$/)

    // 5. Second hello syncs webhook rule + filters and transitions hook pending -> live
    const ruleId = `wh-${hook.hookId}`
    const hello2 = await apiJson(ctx.baseUrl, '/v1/connector/hello', {
      method: 'PUT',
      token,
      body: helloBody([
        {
          id: ruleId,
          automationId: 'auto_pr',
          botId: 'bot_pr',
          source: 'webhook',
          event: 'call',
          rev: 1,
          where: [
            { path: 'body.object_kind', op: '=', values: ['push'] },
            { path: 'body.ref', op: 'in', values: ['refs/heads/main', 'refs/heads/release'] }
          ],
          pick: ['body.project.path_with_namespace', 'body.ref', 'body.after'],
          subjectFrom: 'body.after',
          graceMinutes: 60
        }
      ])
    })
    assert.equal(hello2.status, 200)
    assert.equal(hello2.json.helloRev, 2)

    const gotLive = await apiJson(ctx.baseUrl, `/v1/connector/webhooks/${hook.hookId}`, { method: 'GET', token })
    assert.equal(gotLive.status, 200)
    assert.equal(gotLive.json.state, 'live')

    // 6. Start a live long-poll waiting for real-time delivery
    const pollStartedAt = Date.now()
    const pollPromise = apiJson(ctx.baseUrl, '/v1/connector/poll', {
      token,
      body: { v: 1, helloRev: 2, holdMs: 4000 }
    })

    // Give poll a moment to park in waiter map
    await new Promise((r) => setTimeout(r, 40))

    // 7. Send a NON-MATCHING GitLab Push event (dev branch -> ignored, does not wake poll)
    const missRes = await fetch(`${ctx.baseUrl}/hooks/${hook.hookId}/${key1}`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-gitlab-event': 'Push Hook'
      },
      body: JSON.stringify({
        object_kind: 'push',
        ref: 'refs/heads/dev',
        after: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
      })
    })
    assert.equal(missRes.status, 200)
    const missJson = await missRes.json()
    assert.equal(missJson.status, 'ignored')
    assert.match(missJson.callId, /^call_[A-Za-z0-9]{20}$/)

    // Ignored calls keep no envelope
    const missEnv = await apiJson(ctx.baseUrl, `/v1/connector/webhook-calls/${missJson.callId}/envelope`, {
      method: 'GET',
      token
    })
    assert.equal(missEnv.status, 404)

    // 8. Send a MATCHING GitLab Push event -> wakes long-poll immediately
    const sha = '1234567890abcdef1234567890abcdef12345678'
    const hitRes = await fetch(`${ctx.baseUrl}/hooks/${hook.hookId}/${key1}`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-gitlab-event': 'Push Hook',
        'x-gitlab-event-uuid': 'evt-uuid-1'
      },
      body: JSON.stringify({
        object_kind: 'push',
        ref: 'refs/heads/main',
        after: sha,
        project: { path_with_namespace: 'team/repo' }
      })
    })
    assert.equal(hitRes.status, 200)
    const hitJson = await hitRes.json()
    assert.equal(hitJson.status, 'queued')

    // Duplicate delivery with same x-gitlab-event-uuid is deduplicated
    const dupRes = await fetch(`${ctx.baseUrl}/hooks/${hook.hookId}/${key1}`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-gitlab-event': 'Push Hook',
        'x-gitlab-event-uuid': 'evt-uuid-1'
      },
      body: JSON.stringify({ object_kind: 'push', ref: 'refs/heads/main', after: sha })
    })
    assert.equal(dupRes.status, 200)
    const dupJson = await dupRes.json()
    assert.equal(dupJson.status, 'duplicate')
    assert.equal(dupJson.callId, hitJson.callId)

    // Real-time long-poll should have returned immediately (well under 4000ms)
    const pollRes = await pollPromise
    const elapsed = Date.now() - pollStartedAt
    assert.equal(pollRes.status, 200)
    assert.ok(elapsed < 2000, `expected immediate wake, took ${elapsed}ms`)
    assert.equal(pollRes.json.deliveries.length, 1)

    const delivery = pollRes.json.deliveries[0]
    assert.equal(delivery.kind, 'trigger')
    assert.equal(delivery.conversation.source, 'webhook')
    assert.equal(delivery.automationId, 'auto_pr')
    assert.equal(delivery.triggerId, ruleId)
    assert.equal(delivery.botId, 'bot_pr')
    assert.equal(delivery.event.key, hitJson.callId)
    assert.equal(delivery.event.actorId, `webhook:${hook.hookId}`)
    assert.equal(delivery.event.subject, sha)
    assert.equal(delivery.event.webhook.callId, hitJson.callId)
    assert.equal(delivery.event.webhook.epoch, 1)
    assert.equal(delivery.event.webhook.hostGen, 1)
    assert.equal(delivery.event.text, undefined)
    assert.equal(delivery.event.actor, undefined)

    // 9. Fetch envelope & reserve run start
    const envRes = await apiJson(ctx.baseUrl, `/v1/connector/webhook-calls/${hitJson.callId}/envelope`, {
      method: 'GET',
      token
    })
    assert.equal(envRes.status, 200)
    assert.equal(envRes.json.body.kind, 'json')
    assert.equal(envRes.json.body.value.project.path_with_namespace, 'team/repo')
    assert.equal(envRes.json.headers['x-gitlab-event'], 'Push Hook')
    assert.equal(envRes.json.truncated, false)

    const start1 = await apiJson(ctx.baseUrl, `/v1/connector/webhook-calls/${hitJson.callId}/start`, {
      token,
      body: { v: 1, runId: 'run-1' }
    })
    assert.equal(start1.status, 200)
    assert.deepEqual(start1.json, { started: true, runId: 'run-1' })

    const startIdem = await apiJson(ctx.baseUrl, `/v1/connector/webhook-calls/${hitJson.callId}/start`, {
      token,
      body: { v: 1, runId: 'run-1' }
    })
    assert.equal(startIdem.status, 200)
    assert.deepEqual(startIdem.json, { started: true, runId: 'run-1' })

    const startConflict = await apiJson(ctx.baseUrl, `/v1/connector/webhook-calls/${hitJson.callId}/start`, {
      token,
      body: { v: 1, runId: 'run-2' }
    })
    assert.equal(startConflict.status, 409)
    assert.deepEqual(startConflict.json, { error: 'started_for_another_run', runId: 'run-1' })

    // 10. Ack delivery -> must not redeliver on subsequent poll
    const ackRes = await apiJson(ctx.baseUrl, '/v1/connector/acks', {
      token,
      body: {
        v: 1,
        helloRev: 2,
        acks: [{ deliveryId: delivery.deliveryId, step: 'done', result: { outcome: 'accepted' } }]
      }
    })
    assert.equal(ackRes.status, 204)

    const pollEmpty = await apiJson(ctx.baseUrl, '/v1/connector/poll', {
      token,
      body: { v: 1, helloRev: 2, holdMs: 50 }
    })
    assert.equal(pollEmpty.status, 200)
    assert.equal(pollEmpty.json.deliveries.length, 0)

    // 11. Call log shows started call, ignored call, and duplicate minute bucket
    const callsRes = await apiJson(ctx.baseUrl, `/v1/connector/webhooks/${hook.hookId}/calls`, {
      method: 'GET',
      token
    })
    assert.equal(callsRes.status, 200)
    const callItems = callsRes.json.calls.filter((r) => r.kind === 'call')
    assert.equal(callItems.find((c) => c.callId === hitJson.callId)?.state, 'started')
    assert.equal(callItems.find((c) => c.callId === hitJson.callId)?.runId, 'run-1')
    assert.equal(callItems.find((c) => c.callId === missJson.callId)?.state, 'ignored')
    assert.ok(callsRes.json.calls.some((r) => r.kind === 'duplicate' && r.count === 1))

    // 12. Sample call bypasses filters and marks sample: true
    const sampleRes = await apiJson(ctx.baseUrl, `/v1/connector/webhooks/${hook.hookId}/sample`, {
      token,
      body: { v: 1, operationId: 'op-sample-1' }
    })
    assert.equal(sampleRes.status, 200)
    const samplePoll = await apiJson(ctx.baseUrl, '/v1/connector/poll', {
      token,
      body: { v: 1, helloRev: 2, holdMs: 0 }
    })
    assert.equal(samplePoll.status, 200)
    assert.equal(samplePoll.json.deliveries.length, 1)
    assert.equal(samplePoll.json.deliveries[0].event.webhook.sample, true)
    assert.equal(samplePoll.json.deliveries[0].event.webhook.callId, sampleRes.json.callId)

    // 13. Rotate key with overlap (stopNow: false) -> both old and new key accepted
    const rotSoft = await apiJson(ctx.baseUrl, `/v1/connector/webhooks/${hook.hookId}/rotate`, {
      token,
      body: { v: 1, operationId: 'op-rot-1', stopNow: false }
    })
    assert.equal(rotSoft.status, 200)
    assert.equal(rotSoft.json.cancelledCalls, 0)
    const key2 = (
      await apiJson(ctx.baseUrl, `/v1/connector/webhooks/${hook.hookId}/reveal`, { token, body: { v: 1 } })
    ).json.key
    assert.notEqual(key2, key1)

    const oldStillWorks = await fetch(`${ctx.baseUrl}/hooks/${hook.hookId}/${key1}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ object_kind: 'push', ref: 'refs/heads/main', after: 'bbbb' })
    })
    assert.equal(oldStillWorks.status, 200)
    assert.equal((await oldStillWorks.json()).status, 'queued')

    // 14. Rotate key with stopNow: true -> cancels queued call, immediately revokes old keys
    const rotHard = await apiJson(ctx.baseUrl, `/v1/connector/webhooks/${hook.hookId}/rotate`, {
      token,
      body: { v: 1, operationId: 'op-rot-2', stopNow: true }
    })
    assert.equal(rotHard.status, 200)
    assert.ok(rotHard.json.cancelledCalls >= 1)
    const key3 = (
      await apiJson(ctx.baseUrl, `/v1/connector/webhooks/${hook.hookId}/reveal`, { token, body: { v: 1 } })
    ).json.key

    const revokedKeyRes = await fetch(`${ctx.baseUrl}/hooks/${hook.hookId}/${key2}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ object_kind: 'push', ref: 'refs/heads/main' })
    })
    assert.equal(revokedKeyRes.status, 401)

    // 15. Pause webhook -> inbound does not queue or trigger poll; resume restores live delivery
    const pauseRes = await apiJson(ctx.baseUrl, `/v1/connector/webhooks/${hook.hookId}/state`, {
      method: 'PUT',
      token,
      body: { v: 1, operationId: 'op-pause-1', state: 'paused' }
    })
    assert.equal(pauseRes.status, 200)
    assert.equal(pauseRes.json.state, 'paused')

    const pausedInbound = await fetch(`${ctx.baseUrl}/hooks/${hook.hookId}/${key3}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ object_kind: 'push', ref: 'refs/heads/main' })
    })
    assert.equal(pausedInbound.status, 200)
    assert.equal((await pausedInbound.json()).status, 'paused')

    const pollWhilePaused = await apiJson(ctx.baseUrl, '/v1/connector/poll', {
      token,
      body: { v: 1, helloRev: 2, holdMs: 50 }
    })
    assert.equal(pollWhilePaused.json.deliveries.length, 0)

    const resumeRes = await apiJson(ctx.baseUrl, `/v1/connector/webhooks/${hook.hookId}/state`, {
      method: 'PUT',
      token,
      body: { v: 1, operationId: 'op-resume-1', state: 'live' }
    })
    assert.equal(resumeRes.status, 200)
    assert.equal(resumeRes.json.state, 'live')

    const resumedInbound = await fetch(`${ctx.baseUrl}/hooks/${hook.hookId}/${key3}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ object_kind: 'push', ref: 'refs/heads/main', after: 'cccc' })
    })
    assert.equal(resumedInbound.status, 200)
    assert.equal((await resumedInbound.json()).status, 'queued')

    // 16. Delete webhook -> 204, subsequent get & inbound return 404
    const delRes = await apiJson(ctx.baseUrl, `/v1/connector/webhooks/${hook.hookId}`, {
      method: 'DELETE',
      token
    })
    assert.equal(delRes.status, 204)

    const getAfterDel = await apiJson(ctx.baseUrl, `/v1/connector/webhooks/${hook.hookId}`, {
      method: 'GET',
      token
    })
    assert.equal(getAfterDel.status, 404)
    assert.equal(getAfterDel.json.error, 'not_found')

    const inboundAfterDel = await fetch(`${ctx.baseUrl}/hooks/${hook.hookId}/${key3}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ object_kind: 'push', ref: 'refs/heads/main' })
    })
    assert.equal(inboundAfterDel.status, 404)
  } finally {
    await ctx.close()
  }
})

test('offline buffering delivers queued webhooks when poll reconnects, including X-Gitlab-Token header auth', async () => {
  const ctx = await startTestConnector()
  try {
    const token = ctx.mintToken()
    const hello1 = await apiJson(ctx.baseUrl, '/v1/connector/hello', {
      method: 'PUT',
      token,
      body: helloBody()
    })
    assert.equal(hello1.status, 200)

    const hook = (
      await apiJson(ctx.baseUrl, '/v1/connector/webhooks', {
        token,
        body: { v: 1, operationId: 'op-offline-1', automationId: 'auto_offline', botId: 'bot_pr' }
      })
    ).json
    const key = (
      await apiJson(ctx.baseUrl, `/v1/connector/webhooks/${hook.hookId}/reveal`, { token, body: { v: 1 } })
    ).json.key

    // Mark live via hello with rule
    const hello2 = await apiJson(ctx.baseUrl, '/v1/connector/hello', {
      method: 'PUT',
      token,
      body: helloBody([
        {
          id: `wh-${hook.hookId}`,
          automationId: 'auto_offline',
          botId: 'bot_pr',
          source: 'webhook',
          event: 'call',
          rev: 1,
          graceMinutes: 120
        }
      ])
    })
    assert.equal(hello2.status, 200)

    // No poll is connected! Send 2 webhooks while machine is offline:
    // #1 via path key, #2 via POST /hooks/:hookId + X-Gitlab-Token
    const r1 = await fetch(`${ctx.baseUrl}/hooks/${hook.hookId}/${key}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ seq: 1, msg: 'offline-first' })
    })
    assert.equal(r1.status, 200)
    const c1 = await r1.json()
    assert.equal(c1.status, 'queued')

    const r2 = await fetch(`${ctx.baseUrl}/hooks/${hook.hookId}`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-gitlab-token': key,
        'x-gitlab-event': 'Merge Request Hook'
      },
      body: JSON.stringify({ seq: 2, msg: 'offline-second' })
    })
    assert.equal(r2.status, 200)
    const c2 = await r2.json()
    assert.equal(c2.status, 'queued')

    // Later the desktop reconnects (new hello + poll) and receives both buffered calls in order
    const hello3 = await apiJson(ctx.baseUrl, '/v1/connector/hello', {
      method: 'PUT',
      token,
      body: helloBody([
        {
          id: `wh-${hook.hookId}`,
          automationId: 'auto_offline',
          botId: 'bot_pr',
          source: 'webhook',
          event: 'call',
          rev: 1,
          graceMinutes: 120
        }
      ])
    })
    assert.equal(hello3.status, 200)

    const poll = await apiJson(ctx.baseUrl, '/v1/connector/poll', {
      token,
      body: { v: 1, helloRev: hello3.json.helloRev, holdMs: 0 }
    })
    assert.equal(poll.status, 200)
    assert.equal(poll.json.deliveries.length, 2)
    assert.equal(poll.json.deliveries[0].event.webhook.callId, c1.callId)
    assert.equal(poll.json.deliveries[1].event.webhook.callId, c2.callId)

    // Unimplemented connector routes return bare 404 (empty body, no JSON error code)
    const unimpl = await apiJson(ctx.baseUrl, '/v1/connector/access-requests', { method: 'GET', token })
    assert.equal(unimpl.status, 404)
    assert.equal(unimpl.text, '')
  } finally {
    await ctx.close()
  }
})

test('security: wrong keys, tenant isolation, header stripping, body key redaction, body cap, adapter signatures, bad JWTs', async () => {
  const ctx = await startTestConnector({ ORCA_CONNECTOR_MAX_BODY_BYTES: '4096' })
  try {
    const tokenAlice1 = ctx.mintToken({ userId: 'usr_alice', machineId: 'mach_1' })
    const tokenAlice2 = ctx.mintToken({ userId: 'usr_alice', machineId: 'mach_2' })
    const tokenBob = ctx.mintToken({ userId: 'usr_bob', machineId: 'mach_1' })
    const wrongAudToken = ctx.mintToken({ userId: 'usr_alice', machineId: 'mach_1', aud: 'orca-relay' })
    const expiredToken = ctx.mintToken({ userId: 'usr_alice', machineId: 'mach_1', ttlSec: -30 })

    // Bad JWTs rejected with 401
    for (const bad of [undefined, 'not-a-jwt', wrongAudToken, expiredToken]) {
      const r = await apiJson(ctx.baseUrl, '/v1/connector/webhooks', { method: 'GET', token: bad })
      assert.equal(r.status, 401)
      assert.equal(r.json.error, 'invalid_token')
    }

    await apiJson(ctx.baseUrl, '/v1/connector/hello', { method: 'PUT', token: tokenAlice1, body: helloBody() })
    const hook = (
      await apiJson(ctx.baseUrl, '/v1/connector/webhooks', {
        token: tokenAlice1,
        body: { v: 1, operationId: 'op-sec-1', automationId: 'auto_sec', botId: 'bot_pr' }
      })
    ).json
    const key = (
      await apiJson(ctx.baseUrl, `/v1/connector/webhooks/${hook.hookId}/reveal`, {
        token: tokenAlice1,
        body: { v: 1 }
      })
    ).json.key

    // Set a filter that attempts to read stripped header `headers.x-gitlab-token` -> must NOT match
    await apiJson(ctx.baseUrl, '/v1/connector/hello', {
      method: 'PUT',
      token: tokenAlice1,
      body: helloBody([
        {
          id: `wh-${hook.hookId}`,
          automationId: 'auto_sec',
          botId: 'bot_pr',
          source: 'webhook',
          event: 'call',
          rev: 1,
          where: [{ path: 'headers.x-gitlab-token', op: 'exists' }],
          graceMinutes: 60
        }
      ])
    })

    const stripFilterTest = await fetch(`${ctx.baseUrl}/hooks/${hook.hookId}/${key}`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-gitlab-token': key,
        authorization: 'Bearer super-secret',
        cookie: 'session=secret-cookie'
      },
      body: JSON.stringify({ hello: 'world' })
    })
    assert.equal(stripFilterTest.status, 200)
    assert.equal((await stripFilterTest.json()).status, 'ignored')

    // Now remove header filter so call is stored, and verify sensitive headers + echoed key are scrubbed
    await apiJson(ctx.baseUrl, '/v1/connector/hello', {
      method: 'PUT',
      token: tokenAlice1,
      body: helloBody([
        {
          id: `wh-${hook.hookId}`,
          automationId: 'auto_sec',
          botId: 'bot_pr',
          source: 'webhook',
          event: 'call',
          rev: 2,
          graceMinutes: 60
        }
      ])
    })

    // Wrong key -> 401
    const wrongKey = await fetch(`${ctx.baseUrl}/hooks/${hook.hookId}/orcawh_${'A'.repeat(43)}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: '{}'
    })
    assert.equal(wrongKey.status, 401)

    // Valid path key + wrong X-Gitlab-Token -> 401
    const wrongGitlabTok = await fetch(`${ctx.baseUrl}/hooks/${hook.hookId}/${key}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-gitlab-token': 'wrong-token' },
      body: '{}'
    })
    assert.equal(wrongGitlabTok.status, 401)

    // Oversized body -> 413
    const tooBig = await fetch(`${ctx.baseUrl}/hooks/${hook.hookId}/${key}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ data: 'x'.repeat(5000) })
    })
    assert.equal(tooBig.status, 413)
    assert.equal((await tooBig.json()).error, 'request_too_large')

    // Valid call carrying sensitive headers and an accidentally echoed webhook key in body
    const scrubHit = await fetch(`${ctx.baseUrl}/hooks/${hook.hookId}/${key}`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: 'Bearer top-secret',
        cookie: 'sid=top-secret',
        'x-gitlab-token': key,
        'x-api-key': 'secret-api-key',
        'x-forwarded-for': '1.2.3.4',
        'x-gitlab-event': 'Push Hook',
        'x-custom-info': `url=${ctx.baseUrl}/hooks/${hook.hookId}/${key}`
      },
      body: JSON.stringify({ note: `leaked ${key}` })
    })
    assert.equal(scrubHit.status, 200)
    const scrubCall = await scrubHit.json()
    assert.equal(scrubCall.status, 'queued')

    const env = (
      await apiJson(ctx.baseUrl, `/v1/connector/webhook-calls/${scrubCall.callId}/envelope`, {
        method: 'GET',
        token: tokenAlice1
      })
    ).json
    assert.equal(env.headers.authorization, undefined)
    assert.equal(env.headers.cookie, undefined)
    assert.equal(env.headers['x-gitlab-token'], undefined)
    assert.equal(env.headers['x-api-key'], undefined)
    assert.equal(env.headers['x-forwarded-for'], undefined)
    assert.equal(env.headers['x-gitlab-event'], 'Push Hook')
    assert.equal(env.headers['x-custom-info'].includes(key), false)
    assert.equal(env.body.value.note.includes(key), false)
    assert.match(env.body.value.note, /\[orca webhook key\]/)

    // Cross-user (Bob) and cross-machine (Alice machine 2) isolation
    for (const otherToken of [tokenBob, tokenAlice2]) {
      const listOther = await apiJson(ctx.baseUrl, '/v1/connector/webhooks', { method: 'GET', token: otherToken })
      assert.equal(listOther.status, 200)
      assert.equal(listOther.json.hooks.length, 0)

      assert.equal(
        (await apiJson(ctx.baseUrl, `/v1/connector/webhooks/${hook.hookId}`, { method: 'GET', token: otherToken })).status,
        404
      )
      assert.equal(
        (
          await apiJson(ctx.baseUrl, `/v1/connector/webhooks/${hook.hookId}/reveal`, {
            token: otherToken,
            body: { v: 1 }
          })
        ).status,
        404
      )
      assert.equal(
        (
          await apiJson(ctx.baseUrl, `/v1/connector/webhooks/${hook.hookId}/state`, {
            method: 'PUT',
            token: otherToken,
            body: { v: 1, operationId: 'op-x', state: 'paused' }
          })
        ).status,
        404
      )
      assert.equal(
        (
          await apiJson(ctx.baseUrl, `/v1/connector/webhook-calls/${scrubCall.callId}/envelope`, {
            method: 'GET',
            token: otherToken
          })
        ).status,
        404
      )
      assert.equal(
        (
          await apiJson(ctx.baseUrl, `/v1/connector/webhook-calls/${scrubCall.callId}/start`, {
            token: otherToken,
            body: { v: 1, runId: 'run-hijack' }
          })
        ).status,
        404
      )
      assert.equal(
        (await apiJson(ctx.baseUrl, `/v1/connector/webhooks/${hook.hookId}`, { method: 'DELETE', token: otherToken }))
          .status,
        404
      )
    }

    // Native GitHub HMAC signature adapter via PUT /secret
    const secretRes = await apiJson(ctx.baseUrl, `/v1/connector/webhooks/${hook.hookId}/secret`, {
      method: 'PUT',
      token: tokenAlice1,
      body: { v: 1, operationId: 'op-sec-gh', adapter: 'github', generate: true }
    })
    assert.equal(secretRes.status, 200)
    const ghSecret = secretRes.json.secret
    assert.ok(typeof ghSecret === 'string' && ghSecret.length >= 32)

    const payload = JSON.stringify({ action: 'opened' })
    const badSig = await fetch(`${ctx.baseUrl}/hooks/${hook.hookId}/${key}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-hub-signature-256': 'sha256=deadbeef' },
      body: payload
    })
    assert.equal(badSig.status, 401)
    assert.equal((await badSig.json()).error, 'invalid_signature')

    const validSig = `sha256=${createHmac('sha256', ghSecret).update(payload).digest('hex')}`
    const goodSig = await fetch(`${ctx.baseUrl}/hooks/${hook.hookId}/${key}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-hub-signature-256': validSig },
      body: payload
    })
    assert.equal(goodSig.status, 200)
    assert.equal((await goodSig.json()).status, 'queued')
  } finally {
    await ctx.close()
  }
})

test('end-to-end integration: live orca-auth mints connector-token verified by live orca-connector via JWKS', async () => {
  const authDir = mkdtempSync(join(tmpdir(), 'orca-e2e-auth-'))
  const connDir = mkdtempSync(join(tmpdir(), 'orca-e2e-conn-'))
  const authDb = new AuthDatabase(authDir)
  const authConfig = loadAuthConfig({
    PORT: '8081',
    ORCA_AUTH_PUBLIC_URL: 'http://127.0.0.1:8081',
    ORCA_AUTH_COOKIE_SECRET: '0123456789abcdef0123456789abcdef',
    ORCA_AUTH_ADMIN_TOKEN: 'admin-token-0123456789abcdef',
    ORCA_AUTH_DATA_DIR: authDir
  })
  const authServer = createAuthServer({ config: authConfig, db: authDb })
  await new Promise((resolve) => authServer.listen(0, '127.0.0.1', resolve))
  const authUrl = `http://127.0.0.1:${authServer.address().port}`
  authConfig.publicUrl = authUrl

  const connConfig = loadConnectorConfig({
    PORT: '8082',
    ORCA_CONNECTOR_PUBLIC_URL: 'http://127.0.0.1:8082',
    ORCA_CONNECTOR_AUTH_ISSUER: authUrl,
    ORCA_CONNECTOR_AUTH_AUDIENCE: 'orca-connector',
    ORCA_CONNECTOR_JWKS_URL: `${authUrl}/.well-known/jwks.json`,
    ORCA_CONNECTOR_DATA_DIR: connDir,
    ORCA_CONNECTOR_POLL_HOLD_MS: '5000'
  })
  const connDb = new ConnectorDatabase(connDir, { publicUrl: connConfig.publicUrl })
  const verifier = new JwksJwtVerifier({
    jwksUrl: connConfig.jwksUrl,
    issuer: connConfig.authIssuer,
    audience: connConfig.authAudience
  })
  const connServer = createConnectorServer({ config: connConfig, db: connDb, verifier })
  await new Promise((resolve) => connServer.listen(0, '127.0.0.1', resolve))
  const connUrl = `http://127.0.0.1:${connServer.address().port}`
  connConfig.publicUrl = connUrl
  connDb.publicUrl = connUrl

  try {
    // Create active 2FA user & session in orca-auth
    const user = authDb.createUser({
      email: 'dev@example.com',
      displayName: 'Dev',
      password: 'VeryStrongPassword123!'
    })
    authDb.setPendingTotpSecret(user.id, 'JBSWY3DPEHPK3PXP')
    authDb.enableTotp(user.id, 100)
    const session = authDb.createSession({
      userId: user.id,
      orgId: authConfig.orgId,
      accessTokenTtlMs: authConfig.accessTokenTtlMs,
      refreshTokenTtlMs: authConfig.refreshTokenTtlMs
    })

    // Mint real connector-token from orca-auth
    const mintTokRes = await apiJson(authUrl, '/v1/desktop/auth/connector-token', {
      token: session.accessToken,
      body: { machineId: 'e2e-machine-001' }
    })
    assert.equal(mintTokRes.status, 200)
    const { connectorToken } = mintTokRes.json

    // Use real connector-token against orca-connector
    const hello = await apiJson(connUrl, '/v1/connector/hello', {
      method: 'PUT',
      token: connectorToken,
      body: helloBody()
    })
    assert.equal(hello.status, 200)
    assert.ok(hello.json.features.includes('webhooks'))

    const hook = (
      await apiJson(connUrl, '/v1/connector/webhooks', {
        token: connectorToken,
        body: { v: 1, operationId: 'op-e2e', automationId: 'auto_e2e', botId: 'bot_pr' }
      })
    ).json
    const key = (
      await apiJson(connUrl, `/v1/connector/webhooks/${hook.hookId}/reveal`, {
        token: connectorToken,
        body: { v: 1 }
      })
    ).json.key

    const hello2 = await apiJson(connUrl, '/v1/connector/hello', {
      method: 'PUT',
      token: connectorToken,
      body: helloBody([
        {
          id: `wh-${hook.hookId}`,
          automationId: 'auto_e2e',
          botId: 'bot_pr',
          source: 'webhook',
          event: 'call',
          rev: 1,
          where: [{ path: 'body.object_kind', op: '=', values: ['merge_request'] }],
          subjectFrom: 'body.object_attributes.iid',
          graceMinutes: 60
        }
      ])
    })
    assert.equal(hello2.status, 200)

    // Simulate GitLab MR webhook
    const mrRes = await fetch(`${connUrl}/hooks/${hook.hookId}`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-gitlab-token': key,
        'x-gitlab-event': 'Merge Request Hook'
      },
      body: JSON.stringify({
        object_kind: 'merge_request',
        object_attributes: { iid: 42, action: 'open', title: 'feat: add webhook connector' }
      })
    })
    assert.equal(mrRes.status, 200)
    const mrCall = await mrRes.json()
    assert.equal(mrCall.status, 'queued')

    const poll = await apiJson(connUrl, '/v1/connector/poll', {
      token: connectorToken,
      body: { v: 1, helloRev: hello2.json.helloRev, holdMs: 0 }
    })
    assert.equal(poll.status, 200)
    assert.equal(poll.json.deliveries.length, 1)
    assert.equal(poll.json.deliveries[0].event.subject, '42')
    assert.equal(poll.json.deliveries[0].event.webhook.callId, mrCall.callId)
  } finally {
    connServer.releaseWaiters()
    connServer.closeAllConnections()
    authServer.closeAllConnections()
    await new Promise((resolve) => connServer.close(resolve))
    await new Promise((resolve) => authServer.close(resolve))
    connDb.close()
    authDb.close()
    rmSync(authDir, { recursive: true, force: true })
    rmSync(connDir, { recursive: true, force: true })
  }
})

test('filters (contains=, subject=, form/text bodies), bot-pages hello, and new hello wakes active poll with 409', async () => {
  const ctx = await startTestConnector()
  try {
    const token = ctx.mintToken()

    // Stage bot-pages and send paged hello
    const invId = 'inv_page_1'
    const page0 = await apiJson(ctx.baseUrl, '/v1/connector/bot-pages', {
      method: 'PUT',
      token,
      body: {
        v: 1,
        inventoryId: invId,
        index: 0,
        pages: 1,
        bots: [{ id: 'bot_ci', name: 'CI 助手', agent: 'claude', members: [], paused: false }]
      }
    })
    assert.equal(page0.status, 204)

    const hello1 = await apiJson(ctx.baseUrl, '/v1/connector/hello', {
      method: 'PUT',
      token,
      body: helloBody([], { bots: undefined, botPages: { inventoryId: invId, pages: 1 } })
    })
    assert.equal(hello1.status, 200)
    assert.equal(hello1.json.helloRev, 1)

    const hook = (
      await apiJson(ctx.baseUrl, '/v1/connector/webhooks', {
        token,
        body: { v: 1, operationId: 'op-filter-1', automationId: 'auto_ci', botId: 'bot_ci' }
      })
    ).json
    const key = (
      await apiJson(ctx.baseUrl, `/v1/connector/webhooks/${hook.hookId}/reveal`, { token, body: { v: 1 } })
    ).json.key

    // Start a long-poll on helloRev 1; sending a newer hello must wake it immediately with 409 hello_required
    const waitingPoll = apiJson(ctx.baseUrl, '/v1/connector/poll', {
      token,
      body: { v: 1, helloRev: 1, holdMs: 4000 }
    })
    await new Promise((r) => setTimeout(r, 30))

    const hello2 = await apiJson(ctx.baseUrl, '/v1/connector/hello', {
      method: 'PUT',
      token,
      body: helloBody([
        {
          id: `wh-${hook.hookId}`,
          automationId: 'auto_ci',
          botId: 'bot_ci',
          source: 'webhook',
          event: 'call',
          rev: 1,
          where: [
            { path: 'body.status', op: '!=', values: ['success'] },
            { path: 'body.tags', op: 'contains', values: ['prod'] }
          ],
          textContains: 'deploy',
          subjectFrom: 'body.service',
          subject: 'billing',
          graceMinutes: 30
        }
      ])
    })
    assert.equal(hello2.status, 200)
    assert.equal(hello2.json.helloRev, 2)

    const wokenPoll = await waitingPoll
    assert.equal(wokenPoll.status, 409)
    assert.equal(wokenPoll.json.error, 'hello_required')

    // Form-urlencoded body matching all clauses (including subject= case-insensitive & repeated form keys as array)
    const formHit = await fetch(`${ctx.baseUrl}/hooks/${hook.hookId}`, {
      method: 'POST',
      headers: {
        authorization: `Bearer ${key}`,
        'content-type': 'application/x-www-form-urlencoded'
      },
      body: new URLSearchParams([
        ['status', 'failed'],
        ['tags', 'eu-west'],
        ['tags', 'prod-cluster'],
        ['service', 'Billing'],
        ['message', 'Deploy step timed out']
      ])
    })
    assert.equal(formHit.status, 200)
    const hitJson = await formHit.json()
    assert.equal(hitJson.status, 'queued')

    const env = (
      await apiJson(ctx.baseUrl, `/v1/connector/webhook-calls/${hitJson.callId}/envelope`, {
        method: 'GET',
        token
      })
    ).json
    assert.equal(env.body.kind, 'form')
    assert.deepEqual(env.body.value.tags, ['eu-west', 'prod-cluster'])

    // Wrong subject -> ignored
    const formMiss = await fetch(`${ctx.baseUrl}/hooks/${hook.hookId}`, {
      method: 'POST',
      headers: {
        authorization: `Bearer ${key}`,
        'content-type': 'application/x-www-form-urlencoded'
      },
      body: new URLSearchParams({
        status: 'failed',
        tags: 'prod',
        service: 'search',
        message: 'deploy failed'
      })
    })
    assert.equal(formMiss.status, 200)
    assert.equal((await formMiss.json()).status, 'ignored')
  } finally {
    await ctx.close()
  }
})
