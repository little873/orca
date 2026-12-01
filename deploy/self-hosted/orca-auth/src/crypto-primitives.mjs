import {
  createHash,
  createHmac,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  randomBytes,
  scryptSync,
  sign,
  timingSafeEqual
} from 'node:crypto'

const SCRYPT_N = 16384
const SCRYPT_R = 8
const SCRYPT_P = 1
const SCRYPT_KEYLEN = 64

export function toBase64Url(input) {
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(input, 'utf8')
  return buf.toString('base64').replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '')
}

export function fromBase64Url(input) {
  const padLen = (4 - (input.length % 4)) % 4
  const padded = input.replaceAll('-', '+').replaceAll('_', '/') + '='.repeat(padLen)
  return Buffer.from(padded, 'base64')
}

export function randomToken(bytes = 32) {
  return toBase64Url(randomBytes(bytes))
}

export function sha256Base64Url(input) {
  return toBase64Url(createHash('sha256').update(input).digest())
}

export function deriveRelayHostIdFromPublicKeyB64(publicKeyB64) {
  const raw = Buffer.from(publicKeyB64, 'base64')
  if (raw.length !== 32) {
    return null
  }
  return toBase64Url(createHash('sha256').update(raw).digest()).slice(0, 16)
}

export function safeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false
  const bufA = Buffer.from(a, 'utf8')
  const bufB = Buffer.from(b, 'utf8')
  if (bufA.length !== bufB.length) return false
  return timingSafeEqual(bufA, bufB)
}

export function hashPassword(password) {
  const salt = randomBytes(16)
  const derived = scryptSync(password, salt, SCRYPT_KEYLEN, {
    N: SCRYPT_N,
    r: SCRYPT_R,
    p: SCRYPT_P
  })
  return `scrypt$${SCRYPT_N}$${SCRYPT_R}$${SCRYPT_P}$${salt.toString('hex')}$${derived.toString('hex')}`
}

export function verifyPassword(password, stored) {
  if (typeof password !== 'string' || typeof stored !== 'string') return false
  const parts = stored.split('$')
  if (parts.length !== 6 || parts[0] !== 'scrypt') return false
  const N = Number(parts[1])
  const r = Number(parts[2])
  const p = Number(parts[3])
  const salt = Buffer.from(parts[4], 'hex')
  const expected = Buffer.from(parts[5], 'hex')
  if (!Number.isInteger(N) || !Number.isInteger(r) || !Number.isInteger(p) || expected.length === 0) {
    return false
  }
  const actual = scryptSync(password, salt, expected.length, { N, r, p })
  return timingSafeEqual(actual, expected)
}

export function generateEs256KeyPair() {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' })
  const privateKeyPem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString()
  const jwk = publicKey.export({ format: 'jwk' })
  const kid = sha256Base64Url(`${jwk.kty}:${jwk.crv}:${jwk.x}:${jwk.y}`).slice(0, 16)
  return {
    kid,
    privateKeyPem,
    publicJwk: {
      kty: jwk.kty,
      crv: jwk.crv,
      x: jwk.x,
      y: jwk.y,
      kid,
      use: 'sig',
      alg: 'ES256'
    }
  }
}

export function deriveEs256KeyPairFromPem(privateKeyPem) {
  const privateKey = createPrivateKey(privateKeyPem)
  const publicKey = createPublicKey(privateKey)
  const jwk = publicKey.export({ format: 'jwk' })
  if (jwk.kty !== 'EC' || jwk.crv !== 'P-256') {
    throw new Error('ORCA_AUTH_ES256_PRIVATE_KEY_PEM must be an EC P-256 private key')
  }
  const kid = sha256Base64Url(`${jwk.kty}:${jwk.crv}:${jwk.x}:${jwk.y}`).slice(0, 16)
  return {
    kid,
    privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
    publicJwk: {
      kty: jwk.kty,
      crv: jwk.crv,
      x: jwk.x,
      y: jwk.y,
      kid,
      use: 'sig',
      alg: 'ES256'
    }
  }
}

export function signEs256Jwt({ kid, payload, privateKeyPem }) {
  const headerB64 = toBase64Url(JSON.stringify({ alg: 'ES256', typ: 'JWT', kid }))
  const payloadB64 = toBase64Url(JSON.stringify(payload))
  const signingInput = `${headerB64}.${payloadB64}`
  // JWS ES256 requires raw IEEE P1363 (R || S) 64-byte signature, not ASN.1 DER.
  const sig = sign('sha256', Buffer.from(signingInput, 'utf8'), {
    key: privateKeyPem,
    dsaEncoding: 'ieee-p1363'
  })
  return `${signingInput}.${toBase64Url(sig)}`
}

export function signCookieToken(payload, secret, ttlMs) {
  const body = toBase64Url(
    JSON.stringify({
      ...payload,
      exp: Date.now() + ttlMs
    })
  )
  const mac = toBase64Url(createHmac('sha256', secret).update(body).digest())
  return `${body}.${mac}`
}

export function verifyCookieToken(token, secret) {
  if (typeof token !== 'string') return null
  const dot = token.indexOf('.')
  if (dot <= 0 || dot !== token.lastIndexOf('.')) return null
  const body = token.slice(0, dot)
  const mac = token.slice(dot + 1)
  const expected = toBase64Url(createHmac('sha256', secret).update(body).digest())
  if (!safeEqual(mac, expected)) return null
  try {
    const parsed = JSON.parse(fromBase64Url(body).toString('utf8'))
    if (!parsed || typeof parsed !== 'object' || typeof parsed.exp !== 'number' || parsed.exp <= Date.now()) {
      return null
    }
    return parsed
  } catch {
    return null
  }
}

export function formatUserCode() {
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'
  const bytes = randomBytes(8)
  let out = ''
  for (let i = 0; i < 8; i++) {
    out += alphabet[bytes[i] % alphabet.length]
  }
  return `${out.slice(0, 4)}-${out.slice(4)}`
}
