import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto'

const ALNUM = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'

export const WEBHOOK_KEY_PREFIX = 'orcawh_'
export const REDACTED_WEBHOOK_KEY = '[orca webhook key]'

const KEY_CHAR_CODE = '(?:3[0-9]|[46][1-9A-Fa-f]|[57][0-9Aa]|5[Ff]|2[Dd])'
const KEY_CHAR = String.raw`(?:[A-Za-z0-9_-]|\\[_-]|(?:%|\\u00)${KEY_CHAR_CODE})`

function writtenAs(char) {
  const hex = char.charCodeAt(0).toString(16)
  const code = `${hex[0]}[${hex[1]?.toLowerCase()}${hex[1]?.toUpperCase()}]`
  const markdown = char === '_' ? String.raw`|\\_` : ''
  return String.raw`(?:${char}${markdown}|(?:%|\\u00)${code})`
}

const KEY_TOKEN = `${[...WEBHOOK_KEY_PREFIX].map(writtenAs).join('')}${KEY_CHAR}+`
const KEY_IN_PATH = String.raw`(?<=\/hooks\/wh_[A-Za-z0-9]{16}\/)[^\s/?#"'<>)\]]+`
const KEY_IN_TEXT = new RegExp(`${KEY_TOKEN}|${KEY_IN_PATH}`, 'g')

export function toBase64Url(input) {
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(input, 'utf8')
  return buf.toString('base64').replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '')
}

export function fromBase64Url(input) {
  if (typeof input !== 'string' || !/^[A-Za-z0-9_-]+$/.test(input)) {
    throw new Error('invalid_base64url')
  }
  const padLen = (4 - (input.length % 4)) % 4
  const padded = input.replaceAll('-', '+').replaceAll('_', '/') + '='.repeat(padLen)
  return Buffer.from(padded, 'base64')
}

export function safeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false
  const digestA = createHash('sha256').update(a, 'utf8').digest()
  const digestB = createHash('sha256').update(b, 'utf8').digest()
  return timingSafeEqual(digestA, digestB) && a.length === b.length
}

function randomAlnum(length) {
  let out = ''
  // Rejection sampling avoids modulo bias across the 62-char alphabet (248 = 62 * 4).
  while (out.length < length) {
    const bytes = randomBytes(length * 2)
    for (let i = 0; i < bytes.length && out.length < length; i++) {
      if (bytes[i] < 248) {
        out += ALNUM[bytes[i] % ALNUM.length]
      }
    }
  }
  return out
}

export function generateHookId() {
  return `wh_${randomAlnum(16)}`
}

export function generateCallId() {
  return `call_${randomAlnum(20)}`
}

export function generateWebhookKey() {
  return `${WEBHOOK_KEY_PREFIX}${toBase64Url(randomBytes(32))}`
}

export function generateAdapterSecret(adapter) {
  if (adapter === 'standard') {
    return `whsec_${randomBytes(24).toString('base64')}`
  }
  return randomBytes(32).toString('hex')
}

export function redactWebhookText(text, extraSecrets = []) {
  let out = text.replace(KEY_IN_TEXT, REDACTED_WEBHOOK_KEY)
  for (const secret of extraSecrets) {
    if (typeof secret === 'string' && secret.length >= 6) {
      out = out.replaceAll(secret, REDACTED_WEBHOOK_KEY)
    }
  }
  return out
}

function hmacHex(secret, payload) {
  return createHmac('sha256', secret).update(payload).digest('hex')
}

function hmacBase64(secret, payload) {
  return createHmac('sha256', secret).update(payload).digest('base64')
}

function headerStr(headers, name) {
  const val = headers[name.toLowerCase()]
  if (Array.isArray(val)) return val.join(', ')
  return typeof val === 'string' ? val.trim() : ''
}

const SIGNATURE_MAX_SKEW_SECONDS = 300

export function verifyAdapterSignature(adapter, secret, headers, rawBodyBuf, nowMs = Date.now()) {
  if (!adapter || !secret) return false
  const nowSec = Math.floor(nowMs / 1000)

  if (adapter === 'github') {
    const sig = headerStr(headers, 'x-hub-signature-256')
    if (!sig.startsWith('sha256=')) return false
    const expected = `sha256=${hmacHex(secret, rawBodyBuf)}`
    return safeEqual(sig.toLowerCase(), expected.toLowerCase())
  }

  if (adapter === 'linear') {
    const sig = headerStr(headers, 'linear-signature')
    if (!sig) return false
    return safeEqual(sig.toLowerCase(), hmacHex(secret, rawBodyBuf).toLowerCase())
  }

  if (adapter === 'sentry') {
    const sig = headerStr(headers, 'sentry-hook-signature')
    if (!sig) return false
    return safeEqual(sig.toLowerCase(), hmacHex(secret, rawBodyBuf).toLowerCase())
  }

  if (adapter === 'pagerduty') {
    const sig = headerStr(headers, 'x-pagerduty-signature')
    if (!sig) return false
    const expected = `v1=${hmacHex(secret, rawBodyBuf).toLowerCase()}`
    return sig
      .split(',')
      .map((part) => part.trim().toLowerCase())
      .some((part) => safeEqual(part, expected))
  }

  if (adapter === 'stripe') {
    const sig = headerStr(headers, 'stripe-signature')
    if (!sig) return false
    let timestamp = null
    const v1s = []
    for (const part of sig.split(',')) {
      const [k, v] = part.split('=').map((s) => s.trim())
      if (k === 't') timestamp = v
      if (k === 'v1' && v) v1s.push(v.toLowerCase())
    }
    const tsNum = Number(timestamp)
    if (!timestamp || !Number.isInteger(tsNum) || Math.abs(nowSec - tsNum) > SIGNATURE_MAX_SKEW_SECONDS) {
      return false
    }
    const signedPayload = `${timestamp}.${rawBodyBuf.toString('utf8')}`
    const expected = hmacHex(secret, signedPayload).toLowerCase()
    return v1s.some((candidate) => safeEqual(candidate, expected))
  }

  if (adapter === 'standard') {
    const id = headerStr(headers, 'webhook-id')
    const ts = headerStr(headers, 'webhook-timestamp')
    const sigHeader = headerStr(headers, 'webhook-signature')
    const tsNum = Number(ts)
    if (!id || !ts || !sigHeader || !Number.isInteger(tsNum) || Math.abs(nowSec - tsNum) > SIGNATURE_MAX_SKEW_SECONDS) {
      return false
    }
    const keyBytes = secret.startsWith('whsec_')
      ? Buffer.from(secret.slice('whsec_'.length), 'base64')
      : Buffer.from(secret, 'utf8')
    const signedPayload = `${id}.${ts}.${rawBodyBuf.toString('utf8')}`
    const expected = hmacBase64(keyBytes, signedPayload)
    return sigHeader
      .split(/\s+/)
      .filter(Boolean)
      .some((entry) => {
        const comma = entry.indexOf(',')
        if (comma <= 0) return false
        const version = entry.slice(0, comma)
        const value = entry.slice(comma + 1)
        return version === 'v1' && safeEqual(value, expected)
      })
  }

  return false
}
