import { createPublicKey, verify } from 'node:crypto'
import { fromBase64Url } from './crypto-primitives.mjs'

export class JwksJwtVerifier {
  constructor({
    jwksUrl,
    issuer,
    audience,
    fetchImpl = globalThis.fetch,
    cacheTtlMs = 5 * 60 * 1000,
    minRefreshIntervalMs = 5_000,
    clockSkewSeconds = 5
  }) {
    this.jwksUrl = jwksUrl
    this.issuer = issuer
    this.audience = audience
    this.fetchImpl = fetchImpl
    this.cacheTtlMs = cacheTtlMs
    this.minRefreshIntervalMs = minRefreshIntervalMs
    this.clockSkewSeconds = clockSkewSeconds
    this.keys = new Map()
    this.fetchedAt = 0
    this.inflight = null
  }

  async refreshKeys(force = false) {
    const now = Date.now()
    if (!force && this.keys.size > 0 && now - this.fetchedAt < this.cacheTtlMs) {
      return
    }
    if (force && this.fetchedAt > 0 && now - this.fetchedAt < this.minRefreshIntervalMs) {
      return
    }
    if (this.inflight) {
      return await this.inflight
    }
    this.inflight = (async () => {
      const response = await this.fetchImpl(this.jwksUrl, {
        headers: { accept: 'application/json' },
        signal: AbortSignal.timeout(5_000)
      })
      if (!response.ok) {
        throw new Error(`jwks_http_${response.status}`)
      }
      const data = await response.json()
      if (!data || !Array.isArray(data.keys)) {
        throw new Error('jwks_invalid')
      }
      const next = new Map()
      for (const jwk of data.keys) {
        if (!jwk || typeof jwk !== 'object' || typeof jwk.kid !== 'string' || !jwk.kid) continue
        if (jwk.kty !== 'EC' || jwk.crv !== 'P-256') continue
        try {
          next.set(jwk.kid, createPublicKey({ key: jwk, format: 'jwk' }))
        } catch {
          // skip unreadable key entry
        }
      }
      if (next.size === 0) {
        throw new Error('jwks_empty')
      }
      this.keys = next
      this.fetchedAt = Date.now()
    })().finally(() => {
      this.inflight = null
    })
    return await this.inflight
  }

  async verifyConnectorToken(token) {
    if (typeof token !== 'string' || !token) return null
    const parts = token.split('.')
    if (parts.length !== 3) return null
    const [headerB64, payloadB64, sigB64] = parts

    let header
    let payload
    let sigBuf
    try {
      header = JSON.parse(fromBase64Url(headerB64).toString('utf8'))
      payload = JSON.parse(fromBase64Url(payloadB64).toString('utf8'))
      sigBuf = fromBase64Url(sigB64)
    } catch {
      return null
    }

    if (!header || typeof header !== 'object' || header.alg !== 'ES256' || typeof header.kid !== 'string' || !header.kid) {
      return null
    }
    if (!payload || typeof payload !== 'object') {
      return null
    }

    try {
      await this.refreshKeys(false)
      if (!this.keys.has(header.kid)) {
        await this.refreshKeys(true)
      }
    } catch {
      if (!this.keys.has(header.kid)) {
        return null
      }
    }

    const publicKey = this.keys.get(header.kid)
    if (!publicKey) return null

    const sigOk = verify(
      'sha256',
      Buffer.from(`${headerB64}.${payloadB64}`, 'utf8'),
      { key: publicKey, dsaEncoding: 'ieee-p1363' },
      sigBuf
    )
    if (!sigOk) return null

    const nowSec = Math.floor(Date.now() / 1000)
    if (payload.iss !== this.issuer) return null
    const audOk = Array.isArray(payload.aud)
      ? payload.aud.includes(this.audience)
      : payload.aud === this.audience
    if (!audOk) return null
    if (typeof payload.sub !== 'string' || !payload.sub) return null
    if (typeof payload.mid !== 'string' || !payload.mid) return null
    if (typeof payload.exp !== 'number' || !Number.isFinite(payload.exp)) return null
    if (nowSec >= payload.exp + this.clockSkewSeconds) return null
    if (payload.nbf !== undefined && (typeof payload.nbf !== 'number' || nowSec + this.clockSkewSeconds < payload.nbf)) {
      return null
    }
    if (payload.iat !== undefined && (typeof payload.iat !== 'number' || payload.iat > nowSec + 60)) {
      return null
    }

    return {
      userId: payload.sub,
      machineId: payload.mid,
      orgId: typeof payload.org === 'string' ? payload.org : null,
      expMs: Math.floor(payload.exp * 1000)
    }
  }
}
