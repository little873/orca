import { resolve } from 'node:path'

function parseCanonicalOrigin(raw, name) {
  const value = (raw ?? '').trim().replace(/\/+$/, '')
  if (!value) {
    throw new Error(`${name} is required`)
  }
  const url = new URL(value)
  if (url.origin !== value || url.pathname !== '/') {
    throw new Error(`${name} must be a canonical origin without path/query (e.g. https://orca.example.com)`)
  }
  const loopback = ['127.0.0.1', 'localhost', '::1', '[::1]'].includes(url.hostname)
  if (url.protocol !== 'https:' && !(loopback && url.protocol === 'http:')) {
    throw new Error(`${name} must use https:// outside loopback development`)
  }
  return value
}

function parseHttpUrl(raw, name) {
  const value = (raw ?? '').trim()
  if (!value) {
    throw new Error(`${name} is required`)
  }
  const url = new URL(value)
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new Error(`${name} must use http:// or https://`)
  }
  return value
}

function parsePositiveInt(raw, fallback, min, max, name) {
  if (raw === undefined || raw === '') return fallback
  const n = Number(raw)
  if (!Number.isInteger(n) || n < min || n > max) {
    throw new Error(`${name} must be an integer between ${min} and ${max}`)
  }
  return n
}

export function loadConnectorConfig(env = process.env) {
  const port = parsePositiveInt(env.PORT, 8082, 1, 65535, 'PORT')
  const host = (env.HOST ?? '0.0.0.0').trim() || '0.0.0.0'
  const publicUrl = parseCanonicalOrigin(env.ORCA_CONNECTOR_PUBLIC_URL, 'ORCA_CONNECTOR_PUBLIC_URL')
  const authIssuer = parseCanonicalOrigin(
    env.ORCA_CONNECTOR_AUTH_ISSUER || publicUrl,
    'ORCA_CONNECTOR_AUTH_ISSUER'
  )
  const authAudience = (env.ORCA_CONNECTOR_AUTH_AUDIENCE ?? 'orca-connector').trim() || 'orca-connector'
  const jwksUrl = parseHttpUrl(
    env.ORCA_CONNECTOR_JWKS_URL || `${authIssuer}/.well-known/jwks.json`,
    'ORCA_CONNECTOR_JWKS_URL'
  )
  const dataDir = resolve((env.ORCA_CONNECTOR_DATA_DIR ?? './data/connector').trim() || './data/connector')
  const pollHoldMs = parsePositiveInt(
    env.ORCA_CONNECTOR_POLL_HOLD_MS,
    50_000,
    500,
    60_000,
    'ORCA_CONNECTOR_POLL_HOLD_MS'
  )
  const maxBodyBytes = parsePositiveInt(
    env.ORCA_CONNECTOR_MAX_BODY_BYTES,
    1024 * 1024,
    1024,
    4 * 1024 * 1024,
    'ORCA_CONNECTOR_MAX_BODY_BYTES'
  )
  const storedBodyBytes = parsePositiveInt(
    env.ORCA_CONNECTOR_STORED_BODY_BYTES,
    256 * 1024,
    4096,
    maxBodyBytes,
    'ORCA_CONNECTOR_STORED_BODY_BYTES'
  )
  const keyOverlapMs =
    parsePositiveInt(
      env.ORCA_CONNECTOR_KEY_OVERLAP_SECONDS,
      86_400,
      60,
      7 * 86_400,
      'ORCA_CONNECTOR_KEY_OVERLAP_SECONDS'
    ) * 1000
  const callRetentionMs =
    parsePositiveInt(
      env.ORCA_CONNECTOR_CALL_RETENTION_DAYS,
      7,
      1,
      90,
      'ORCA_CONNECTOR_CALL_RETENTION_DAYS'
    ) *
    86_400 *
    1000

  return {
    port,
    host,
    publicUrl,
    authIssuer,
    authAudience,
    jwksUrl,
    dataDir,
    pollHoldMs,
    maxBodyBytes,
    storedBodyBytes,
    keyOverlapMs,
    callRetentionMs
  }
}
