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

function parsePositiveInt(raw, fallback, min, max, name) {
  if (raw === undefined || raw === '') return fallback
  const n = Number(raw)
  if (!Number.isInteger(n) || n < min || n > max) {
    throw new Error(`${name} must be an integer between ${min} and ${max}`)
  }
  return n
}

export function loadAuthConfig(env = process.env) {
  const port = parsePositiveInt(env.PORT, 8081, 1, 65535, 'PORT')
  const host = (env.HOST ?? '0.0.0.0').trim() || '0.0.0.0'
  const publicUrl = parseCanonicalOrigin(env.ORCA_AUTH_PUBLIC_URL, 'ORCA_AUTH_PUBLIC_URL')
  const cookieSecret = (env.ORCA_AUTH_COOKIE_SECRET ?? '').trim()
  if (cookieSecret.length < 32) {
    throw new Error('ORCA_AUTH_COOKIE_SECRET must be at least 32 characters')
  }
  const adminToken = (env.ORCA_AUTH_ADMIN_TOKEN ?? '').trim()
  if (adminToken.length < 24) {
    throw new Error('ORCA_AUTH_ADMIN_TOKEN must be at least 24 characters')
  }
  const dataDir = resolve((env.ORCA_AUTH_DATA_DIR ?? './data/auth').trim() || './data/auth')
  const issuerName = (env.ORCA_AUTH_ISSUER_NAME ?? 'Orca Self-Hosted').trim() || 'Orca Self-Hosted'
  const orgId = (env.ORCA_AUTH_ORG_ID ?? 'org_team').trim() || 'org_team'
  const orgName = (env.ORCA_AUTH_ORG_NAME ?? 'Team').trim() || 'Team'
  const clientIds = new Set(
    (env.ORCA_AUTH_CLIENT_IDS ?? 'orca-desktop,orca-server')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean)
  )
  if (clientIds.size === 0) {
    throw new Error('ORCA_AUTH_CLIENT_IDS must include at least one client id')
  }

  const accessTokenTtlMs =
    parsePositiveInt(env.ORCA_AUTH_ACCESS_TOKEN_TTL_SECONDS, 3600, 300, 86400, 'ORCA_AUTH_ACCESS_TOKEN_TTL_SECONDS') *
    1000
  const refreshTokenTtlMs =
    parsePositiveInt(env.ORCA_AUTH_REFRESH_TOKEN_TTL_DAYS, 30, 1, 365, 'ORCA_AUTH_REFRESH_TOKEN_TTL_DAYS') *
    86400 *
    1000
  const relayTokenTtlMs =
    parsePositiveInt(env.ORCA_AUTH_RELAY_TOKEN_TTL_SECONDS, 900, 120, 3600, 'ORCA_AUTH_RELAY_TOKEN_TTL_SECONDS') *
    1000
  const connectorTokenTtlMs =
    parsePositiveInt(
      env.ORCA_AUTH_CONNECTOR_TOKEN_TTL_SECONDS,
      300,
      120,
      3600,
      'ORCA_AUTH_CONNECTOR_TOKEN_TTL_SECONDS'
    ) * 1000

  const bootstrapAdminEmail = (env.ORCA_AUTH_BOOTSTRAP_ADMIN_EMAIL ?? '').trim().toLowerCase() || undefined
  const bootstrapAdminPassword = (env.ORCA_AUTH_BOOTSTRAP_ADMIN_PASSWORD ?? '').trim() || undefined
  const bootstrapAdminName = (env.ORCA_AUTH_BOOTSTRAP_ADMIN_NAME ?? 'Admin').trim() || 'Admin'
  if (Boolean(bootstrapAdminEmail) !== Boolean(bootstrapAdminPassword)) {
    throw new Error('ORCA_AUTH_BOOTSTRAP_ADMIN_EMAIL and ORCA_AUTH_BOOTSTRAP_ADMIN_PASSWORD must be set together')
  }

  const es256PrivateKeyPem = (env.ORCA_AUTH_ES256_PRIVATE_KEY_PEM ?? '').trim() || undefined
  const isHttps = publicUrl.startsWith('https://')

  return {
    port,
    host,
    publicUrl,
    isHttps,
    cookieSecret,
    adminToken,
    dataDir,
    issuerName,
    orgId,
    orgName,
    clientIds,
    accessTokenTtlMs,
    refreshTokenTtlMs,
    relayTokenTtlMs,
    connectorTokenTtlMs,
    bootstrapAdminEmail,
    bootstrapAdminPassword,
    bootstrapAdminName,
    es256PrivateKeyPem
  }
}
