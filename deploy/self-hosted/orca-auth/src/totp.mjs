import { createHmac, randomBytes } from 'node:crypto'
import { safeEqual } from './crypto-primitives.mjs'

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
export const TOTP_PERIOD_SECONDS = 30
export const TOTP_DIGITS = 6

export function base32Encode(buffer) {
  let bits = 0
  let value = 0
  let output = ''
  for (const byte of buffer) {
    value = (value << 8) | byte
    bits += 8
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31]
      bits -= 5
    }
  }
  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 31]
  }
  return output
}

export function base32Decode(input) {
  const clean = input.toUpperCase().replace(/[\s=-]+/g, '')
  let bits = 0
  let value = 0
  const bytes = []
  for (const ch of clean) {
    const idx = BASE32_ALPHABET.indexOf(ch)
    if (idx === -1) {
      throw new Error('Invalid base32 character')
    }
    value = (value << 5) | idx
    bits += 5
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 0xff)
      bits -= 8
    }
  }
  return Buffer.from(bytes)
}

export function generateTotpSecret() {
  return base32Encode(randomBytes(20))
}

export function totpStepForTime(nowMs = Date.now()) {
  return Math.floor(nowMs / 1000 / TOTP_PERIOD_SECONDS)
}

export function generateTotpCode(secretBase32, step = totpStepForTime()) {
  const key = base32Decode(secretBase32)
  const counter = Buffer.alloc(8)
  counter.writeBigUInt64BE(BigInt(step))
  const hmac = createHmac('sha1', key).update(counter).digest()
  const offset = hmac[hmac.length - 1] & 0x0f
  const binary =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff)
  return String(binary % 10 ** TOTP_DIGITS).padStart(TOTP_DIGITS, '0')
}

/**
 * Verifies a 6-digit RFC 6238 TOTP code with ±window step tolerance and replay protection.
 */
export function verifyTotpCode(secretBase32, rawCode, { nowMs = Date.now(), lastAcceptedStep = -1, window = 1 } = {}) {
  const code = String(rawCode ?? '').replace(/[\s-]+/g, '')
  if (!/^\d{6}$/.test(code)) {
    return { ok: false, reason: 'invalid_format' }
  }
  const currentStep = totpStepForTime(nowMs)
  for (let delta = -window; delta <= window; delta++) {
    const step = currentStep + delta
    if (step < 0) continue
    const expected = generateTotpCode(secretBase32, step)
    if (safeEqual(code, expected)) {
      if (step <= lastAcceptedStep) {
        return { ok: false, reason: 'replayed_code' }
      }
      return { ok: true, step }
    }
  }
  return { ok: false, reason: 'invalid_code' }
}

export function buildOtpAuthUri({ issuer, email, secretBase32 }) {
  const label = `${encodeURIComponent(issuer)}:${encodeURIComponent(email)}`
  const params = new URLSearchParams({
    secret: secretBase32,
    issuer,
    algorithm: 'SHA1',
    digits: String(TOTP_DIGITS),
    period: String(TOTP_PERIOD_SECONDS)
  })
  return `otpauth://totp/${label}?${params.toString()}`
}

export function formatSecretForDisplay(secretBase32) {
  return secretBase32.replace(/(.{4})/g, '$1 ').trim()
}
