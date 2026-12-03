import test from 'node:test'
import assert from 'node:assert/strict'
import { createPublicKey, randomBytes, verify } from 'node:crypto'
import { mkdtempSync as fsMkdtempSync, rmSync as fsRmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { loadAuthConfig } from '../src/config.mjs'
import { AuthDatabase } from '../src/database.mjs'
import { createAuthServer } from '../src/server.mjs'
import {
  deriveRelayHostIdFromPublicKeyB64,
  fromBase64Url,
  sha256Base64Url,
  toBase64Url
} from '../src/crypto-primitives.mjs'
import { generateTotpCode, totpStepForTime } from '../src/totp.mjs'

function extractHidden(html, name) {
  const re = new RegExp(`name="${name}"\\s+value="([^"]+)"`)
  const m = re.exec(html)
  return m ? m[1] : null
}

function collectCookieHeader(res) {
  const raw = res.headers.getSetCookie?.() ?? []
  return raw.map((c) => c.split(';')[0]).join('; ')
}

async function startTestAuth() {
  const dir = fsMkdtempSync(join(tmpdir(), 'orca-auth-test-'))
  const db = new AuthDatabase(dir)
  // Bind to ephemeral port first, then set publicUrl to match.
  const baseConfig = loadAuthConfig({
    PORT: '8081',
    ORCA_AUTH_PUBLIC_URL: 'http://127.0.0.1:8081',
    ORCA_AUTH_COOKIE_SECRET: '0123456789abcdef0123456789abcdef',
    ORCA_AUTH_ADMIN_TOKEN: 'admin-token-0123456789abcdef',
    ORCA_AUTH_DATA_DIR: dir,
    ORCA_AUTH_ISSUER_NAME: 'Orca Test Team'
  })
  const server = createAuthServer({ config: baseConfig, db })
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
  const { port } = server.address()
  baseConfig.publicUrl = `http://127.0.0.1:${port}`
  const baseUrl = baseConfig.publicUrl
  return {
    baseUrl,
    db,
    config: baseConfig,
    async close() {
      await new Promise((resolve) => server.close(resolve))
      db.close()
      fsRmSync(dir, { recursive: true, force: true })
    }
  }
}

test('mandatory TOTP 2FA gates PKCE login, session, refresh, and ES256 relay JWT', async () => {
  const ctx = await startTestAuth()
  try {
    const user = ctx.db.createUser({
      email: 'alice@example.com',
      displayName: 'Alice',
      password: 'VeryStrongPassword123!'
    })
    assert.equal(user.totp_enabled, 0)

    // 1. Open redirect must be rejected
    const badRedirect = await fetch(
      `${ctx.baseUrl}/v1/desktop/auth/authorize?client_id=orca-desktop&response_type=code&redirect_uri=https://evil.example/cb&code_challenge=${'a'.repeat(43)}&code_challenge_method=S256&state=s1&nonce=n1`
    )
    assert.equal(badRedirect.status, 400)

    // 2. Valid desktop PKCE authorize request
    const codeVerifier = toBase64Url(randomBytes(32))
    const codeChallenge = sha256Base64Url(codeVerifier)
    const state = toBase64Url(randomBytes(16))
    const nonce = toBase64Url(randomBytes(16))
    const redirectUri = 'http://127.0.0.1:45123/auth/callback'

    const authPageRes = await fetch(
      `${ctx.baseUrl}/v1/desktop/auth/authorize?` +
        new URLSearchParams({
          client_id: 'orca-desktop',
          response_type: 'code',
          redirect_uri: redirectUri,
          scope: 'openid profile email offline_access',
          code_challenge: codeChallenge,
          code_challenge_method: 'S256',
          state,
          nonce,
          local_profile_id: 'default'
        })
    )
    assert.equal(authPageRes.status, 200)
    const authPageHtml = await authPageRes.text()
    const flowToken = extractHidden(authPageHtml, 'flow')
    assert.ok(flowToken, 'flow token present on login page')

    // 3. Password login must NOT redirect with code; it must require mandatory 2FA enrollment
    const loginRes = await fetch(`${ctx.baseUrl}/v1/desktop/auth/authorize/login`, {
      method: 'POST',
      redirect: 'manual',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        flow: flowToken,
        email: 'alice@example.com',
        password: 'VeryStrongPassword123!'
      })
    })
    assert.equal(loginRes.status, 200)
    const csp = loginRes.headers.get('content-security-policy') || ''
    assert.equal(csp.includes("form-action 'self'"), false, 'CSP must not block OAuth2 loopback redirects')
    const enrollHtml = await loginRes.text()
    assert.match(enrollHtml, /<svg/)
    const pre2faCookie = collectCookieHeader(loginRes)
    assert.match(pre2faCookie, /orca_pre2fa=/)

    // 4. Wrong TOTP code is rejected
    const badTotpRes = await fetch(`${ctx.baseUrl}/v1/desktop/auth/authorize/totp`, {
      method: 'POST',
      redirect: 'manual',
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        cookie: pre2faCookie
      },
      body: new URLSearchParams({ code: '000000' })
    })
    assert.equal(badTotpRes.status, 400)

    // 5. Valid TOTP code completes mandatory 2FA enrollment and redirects with single-use code
    const updatedUser = ctx.db.getUserById(user.id)
    assert.ok(updatedUser.totp_secret)
    const step = totpStepForTime()
    const validTotp = generateTotpCode(updatedUser.totp_secret, step)

    const totpRes = await fetch(`${ctx.baseUrl}/v1/desktop/auth/authorize/totp`, {
      method: 'POST',
      redirect: 'manual',
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        cookie: pre2faCookie
      },
      body: new URLSearchParams({ code: validTotp })
    })
    assert.equal(totpRes.status, 302)
    const location = new URL(totpRes.headers.get('location'))
    assert.equal(`${location.origin}${location.pathname}`, redirectUri)
    assert.equal(location.searchParams.get('state'), state)
    const authCode = location.searchParams.get('code')
    assert.ok(authCode)

    // Verify replay of same TOTP code is blocked on next login
    const replayLoginRes = await fetch(`${ctx.baseUrl}/v1/desktop/auth/authorize/login`, {
      method: 'POST',
      redirect: 'manual',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        flow: flowToken,
        email: 'alice@example.com',
        password: 'VeryStrongPassword123!'
      })
    })
    const replayCookie = collectCookieHeader(replayLoginRes)
    const replayTotpRes = await fetch(`${ctx.baseUrl}/v1/desktop/auth/authorize/totp`, {
      method: 'POST',
      redirect: 'manual',
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        cookie: replayCookie
      },
      body: new URLSearchParams({ code: validTotp })
    })
    assert.equal(replayTotpRes.status, 400)

    // 6. Exchange code with valid PKCE verifier
    const sessionRes = await fetch(`${ctx.baseUrl}/v1/desktop/auth/session`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        code: authCode,
        codeVerifier,
        nonce,
        redirectUri,
        state,
        localProfileId: 'default'
      })
    })
    assert.equal(sessionRes.status, 200)
    const session = await sessionRes.json()
    assert.equal(session.cloud.email, 'alice@example.com')
    assert.equal(session.capabilities.flags['relay.use'], true)
    assert.ok(session.expiresAt > Date.now())

    // 7. Mint ES256 Relay JWT and verify signature against /.well-known/jwks.json
    const hostPubKey = randomBytes(32)
    const hostPublicKeyB64 = hostPubKey.toString('base64')
    const relayHostId = deriveRelayHostIdFromPublicKeyB64(hostPublicKeyB64)

    // Mismatched hostPublicKeyB64 must be rejected
    const badHostRes = await fetch(`${ctx.baseUrl}/v1/desktop/auth/relay-token`, {
      method: 'POST',
      headers: {
        authorization: `Bearer ${session.accessToken}`,
        'content-type': 'application/json'
      },
      body: JSON.stringify({ relayHostId: 'AAAAAAAAAAAAAAAA', hostPublicKeyB64 })
    })
    assert.equal(badHostRes.status, 400)

    const relayTokRes = await fetch(`${ctx.baseUrl}/v1/desktop/auth/relay-token`, {
      method: 'POST',
      headers: {
        authorization: `Bearer ${session.accessToken}`,
        'content-type': 'application/json'
      },
      body: JSON.stringify({ relayHostId, hostPublicKeyB64 })
    })
    assert.equal(relayTokRes.status, 200)
    const { relayToken, expiresAt } = await relayTokRes.json()
    assert.ok(expiresAt > Date.now())

    const jwksRes = await fetch(`${ctx.baseUrl}/.well-known/jwks.json`)
    assert.equal(jwksRes.status, 200)
    const jwks = await jwksRes.json()
    assert.equal(jwks.keys.length, 1)

    const [hB64, pB64, sB64] = relayToken.split('.')
    const header = JSON.parse(fromBase64Url(hB64).toString('utf8'))
    const payload = JSON.parse(fromBase64Url(pB64).toString('utf8'))
    assert.equal(header.alg, 'ES256')
    assert.equal(header.kid, jwks.keys[0].kid)
    assert.equal(payload.iss, ctx.baseUrl)
    assert.equal(payload.aud, 'orca-relay')
    assert.equal(payload.sub, user.id)
    assert.equal(payload.prof, session.cloud.cloudProfileId)
    assert.equal(payload.relayHostId, relayHostId)
    assert.equal(payload.purpose, 'host-control')

    const pubKeyObj = createPublicKey({ key: jwks.keys[0], format: 'jwk' })
    const sigOk = verify(
      'sha256',
      Buffer.from(`${hB64}.${pB64}`, 'utf8'),
      { key: pubKeyObj, dsaEncoding: 'ieee-p1363' },
      fromBase64Url(sB64)
    )
    assert.equal(sigOk, true)

    // 7b. Mint ES256 Connector JWT and verify claims, signature, and validation refusals
    const unauthConnRes = await fetch(`${ctx.baseUrl}/v1/desktop/auth/connector-token`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ machineId: '11111111-2222-4333-8444-555555555555' })
    })
    assert.equal(unauthConnRes.status, 401)

    const badMachineRes = await fetch(`${ctx.baseUrl}/v1/desktop/auth/connector-token`, {
      method: 'POST',
      headers: {
        authorization: `Bearer ${session.accessToken}`,
        'content-type': 'application/json'
      },
      body: JSON.stringify({ machineId: 'bad machine id!' })
    })
    assert.equal(badMachineRes.status, 400)
    assert.equal((await badMachineRes.json()).error, 'invalid_machine_id')

    const machineId = '11111111-2222-4333-8444-555555555555'
    const connTokRes = await fetch(`${ctx.baseUrl}/v1/desktop/auth/connector-token`, {
      method: 'POST',
      headers: {
        authorization: `Bearer ${session.accessToken}`,
        'content-type': 'application/json'
      },
      body: JSON.stringify({ machineId })
    })
    assert.equal(connTokRes.status, 200)
    const { connectorToken, expiresAt: connExpiresAt } = await connTokRes.json()
    assert.ok(typeof connectorToken === 'string' && connectorToken.length > 20)
    assert.ok(Number.isInteger(connExpiresAt) && connExpiresAt > Date.now())

    const [chB64, cpB64, csB64] = connectorToken.split('.')
    const cHeader = JSON.parse(fromBase64Url(chB64).toString('utf8'))
    const cPayload = JSON.parse(fromBase64Url(cpB64).toString('utf8'))
    assert.equal(cHeader.alg, 'ES256')
    assert.equal(cHeader.kid, jwks.keys[0].kid)
    assert.equal(cPayload.iss, ctx.baseUrl)
    assert.equal(cPayload.aud, 'orca-connector')
    assert.equal(cPayload.sub, user.id)
    assert.equal(cPayload.mid, machineId)
    assert.equal(cPayload.prof, session.cloud.cloudProfileId)
    assert.equal(cPayload.org, ctx.config.orgId)
    assert.equal(cPayload.purpose, 'connector-machine')
    assert.ok(cPayload.exp > cPayload.iat)
    const connSigOk = verify(
      'sha256',
      Buffer.from(`${chB64}.${cpB64}`, 'utf8'),
      { key: pubKeyObj, dsaEncoding: 'ieee-p1363' },
      fromBase64Url(csB64)
    )
    assert.equal(connSigOk, true)

    // 8. Refresh rotation + 60s grace window
    const refresh1 = await fetch(`${ctx.baseUrl}/v1/desktop/auth/refresh`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ refreshToken: session.refreshToken })
    })
    assert.equal(refresh1.status, 200)
    const rotated = await refresh1.json()
    assert.notEqual(rotated.refreshToken, session.refreshToken)

    // Replaying previous refresh token within 60s grace succeeds
    const refreshGrace = await fetch(`${ctx.baseUrl}/v1/desktop/auth/refresh`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ refreshToken: session.refreshToken })
    })
    assert.equal(refreshGrace.status, 200)
    const rotated2 = await refreshGrace.json()

    // 9. Resetting 2FA immediately revokes sessions & blocks relay + connector token minting
    ctx.db.resetUserTotp(user.id)
    const blockedRelay = await fetch(`${ctx.baseUrl}/v1/desktop/auth/relay-token`, {
      method: 'POST',
      headers: {
        authorization: `Bearer ${rotated2.accessToken}`,
        'content-type': 'application/json'
      },
      body: JSON.stringify({ relayHostId, hostPublicKeyB64 })
    })
    assert.equal(blockedRelay.status, 401)

    const blockedConnector = await fetch(`${ctx.baseUrl}/v1/desktop/auth/connector-token`, {
      method: 'POST',
      headers: {
        authorization: `Bearer ${rotated2.accessToken}`,
        'content-type': 'application/json'
      },
      body: JSON.stringify({ machineId })
    })
    assert.equal(blockedConnector.status, 401)
  } finally {
    await ctx.close()
  }
})

test('invite registration enforces immediate 2FA enrollment and headless server approval works', async () => {
  const ctx = await startTestAuth()
  try {
    const inv = ctx.db.createInvite({ email: 'bob@example.com', displayName: 'Bob', ttlHours: 24 })
    const regRes = await fetch(`${ctx.baseUrl}/register`, {
      method: 'POST',
      redirect: 'manual',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        invite: inv.token,
        email: 'bob@example.com',
        displayName: 'Bob',
        password: 'BobStrongPassword123!'
      })
    })
    assert.equal(regRes.status, 200)
    const regHtml = await regRes.text()
    assert.match(regHtml, /<svg/)
    const regCookie = collectCookieHeader(regRes)

    const bob = ctx.db.getUserByEmail('bob@example.com')
    assert.ok(bob && bob.totp_enabled === 0 && bob.totp_secret)

    // Complete mandatory 2FA right after registration
    const step = totpStepForTime() - 1
    const enrollCode = generateTotpCode(bob.totp_secret, step)
    const enrollRes = await fetch(`${ctx.baseUrl}/v1/desktop/auth/authorize/totp`, {
      method: 'POST',
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        cookie: regCookie
      },
      body: new URLSearchParams({ code: enrollCode })
    })
    assert.equal(enrollRes.status, 200)
    assert.equal(ctx.db.getUserById(bob.id).totp_enabled, 1)

    // Headless server sign-in request -> approve with password + next-step TOTP -> poll -> exchange
    const verifier = toBase64Url(randomBytes(32))
    const challenge = sha256Base64Url(verifier)
    const state = toBase64Url(randomBytes(16))
    const nonce = toBase64Url(randomBytes(16))
    const reqRes = await fetch(`${ctx.baseUrl}/v1/server-sign-in/requests`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        clientId: 'orca-server',
        codeChallenge: challenge,
        codeChallengeMethod: 'S256',
        state,
        nonce,
        scope: 'openid profile email offline_access',
        machineLabel: 'tokyo-aliyun-170',
        machinePlatform: 'linux',
        localProfileId: 'default'
      })
    })
    assert.equal(reqRes.status, 201)
    const ssr = await reqRes.json()
    assert.match(ssr.userCode, /^[A-Z0-9]{4}-[A-Z0-9]{4}$/)

    const approvePage = await fetch(ssr.verificationUrl)
    assert.equal(approvePage.status, 200)
    const flowToken = extractHidden(await approvePage.text(), 'flow')

    const loginRes = await fetch(`${ctx.baseUrl}/v1/desktop/auth/authorize/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        flow: flowToken,
        email: 'bob@example.com',
        password: 'BobStrongPassword123!'
      })
    })
    const pre2faCookie = collectCookieHeader(loginRes)
    const nextCode = generateTotpCode(bob.totp_secret, totpStepForTime())
    const totpRes = await fetch(`${ctx.baseUrl}/v1/desktop/auth/authorize/totp`, {
      method: 'POST',
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        cookie: pre2faCookie
      },
      body: new URLSearchParams({ code: nextCode })
    })
    assert.equal(totpRes.status, 200)
    const approveCookie = collectCookieHeader(totpRes)

    const confirmRes = await fetch(`${ctx.baseUrl}/v1/server-sign-in/approve`, {
      method: 'POST',
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        cookie: approveCookie
      },
      body: new URLSearchParams({ code: ssr.userCode, decision: 'approve' })
    })
    assert.equal(confirmRes.status, 200)

    const pollRes = await fetch(`${ctx.baseUrl}/v1/server-sign-in/requests/poll`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ requestId: ssr.requestId, claimToken: ssr.claimToken })
    })
    const poll = await pollRes.json()
    assert.equal(poll.status, 'approved')
    assert.ok(poll.code && poll.redirectUri)

    const exRes = await fetch(`${ctx.baseUrl}/v1/desktop/auth/session`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        code: poll.code,
        codeVerifier: verifier,
        nonce,
        redirectUri: poll.redirectUri,
        state,
        localProfileId: 'default'
      })
    })
    assert.equal(exRes.status, 200)
    const ex = await exRes.json()
    assert.equal(ex.cloud.email, 'bob@example.com')
  } finally {
    await ctx.close()
  }
})
