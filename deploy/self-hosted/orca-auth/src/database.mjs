import { mkdirSync } from 'node:fs'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import {
  deriveEs256KeyPairFromPem,
  formatUserCode,
  generateEs256KeyPair,
  hashPassword,
  randomToken,
  sha256Base64Url
} from './crypto-primitives.mjs'

const REFRESH_GRACE_MS = 60_000

export class AuthDatabase {
  constructor(dataDir, { es256PrivateKeyPem } = {}) {
    mkdirSync(dataDir, { recursive: true })
    this.dbPath = join(dataDir, 'auth.sqlite')
    this.db = new DatabaseSync(this.dbPath)
    this.db.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA foreign_keys = ON;
      PRAGMA busy_timeout = 5000;

      CREATE TABLE IF NOT EXISTS signing_keys (
        kid TEXT PRIMARY KEY,
        private_key_pem TEXT NOT NULL,
        public_jwk_json TEXT NOT NULL,
        created_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS users (
        id TEXT PRIMARY KEY,
        email TEXT UNIQUE NOT NULL,
        display_name TEXT NOT NULL,
        password_hash TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'member',
        active INTEGER NOT NULL DEFAULT 1,
        totp_secret TEXT,
        totp_enabled INTEGER NOT NULL DEFAULT 0,
        totp_last_step INTEGER NOT NULL DEFAULT -1,
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS invites (
        token_hash TEXT PRIMARY KEY,
        email TEXT,
        display_name TEXT,
        role TEXT NOT NULL DEFAULT 'member',
        expires_at INTEGER NOT NULL,
        used_at INTEGER,
        used_by_user_id TEXT,
        created_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS auth_codes (
        code_hash TEXT PRIMARY KEY,
        user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        client_id TEXT NOT NULL,
        code_challenge TEXT NOT NULL,
        redirect_uri TEXT NOT NULL,
        state TEXT NOT NULL,
        nonce TEXT NOT NULL,
        local_profile_id TEXT,
        twofa_verified INTEGER NOT NULL DEFAULT 0,
        expires_at INTEGER NOT NULL,
        consumed_at INTEGER,
        created_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS sessions (
        id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        cloud_profile_id TEXT NOT NULL,
        org_id TEXT NOT NULL,
        access_token_hash TEXT UNIQUE NOT NULL,
        refresh_token_hash TEXT UNIQUE NOT NULL,
        previous_refresh_token_hash TEXT,
        previous_refresh_grace_until INTEGER,
        access_expires_at INTEGER NOT NULL,
        refresh_expires_at INTEGER NOT NULL,
        revoked_at INTEGER,
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS server_sign_in_requests (
        request_id TEXT PRIMARY KEY,
        claim_token_hash TEXT NOT NULL,
        user_code TEXT UNIQUE NOT NULL,
        client_id TEXT NOT NULL,
        code_challenge TEXT NOT NULL,
        state TEXT NOT NULL,
        nonce TEXT NOT NULL,
        scope TEXT NOT NULL,
        machine_label TEXT NOT NULL,
        machine_platform TEXT NOT NULL,
        local_profile_id TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'pending',
        auth_code TEXT,
        redirect_uri TEXT,
        expires_at INTEGER NOT NULL,
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
      CREATE INDEX IF NOT EXISTS idx_sessions_prev_refresh ON sessions(previous_refresh_token_hash);
      CREATE INDEX IF NOT EXISTS idx_server_req_code ON server_sign_in_requests(user_code);
    `)

    this.activeKey = this.ensureSigningKey(es256PrivateKeyPem)
  }

  close() {
    this.db.close()
  }

  ping() {
    const row = this.db.prepare('SELECT 1 AS ok').get()
    return row?.ok === 1
  }

  ensureSigningKey(es256PrivateKeyPem) {
    if (es256PrivateKeyPem) {
      const derived = deriveEs256KeyPairFromPem(es256PrivateKeyPem)
      this.db
        .prepare(
          `INSERT INTO signing_keys (kid, private_key_pem, public_jwk_json, created_at)
           VALUES (?, ?, ?, ?)
           ON CONFLICT(kid) DO NOTHING`
        )
        .run(derived.kid, derived.privateKeyPem, JSON.stringify(derived.publicJwk), Date.now())
      return derived
    }
    const existing = this.db
      .prepare('SELECT kid, private_key_pem, public_jwk_json FROM signing_keys ORDER BY created_at DESC LIMIT 1')
      .get()
    if (existing) {
      return {
        kid: existing.kid,
        privateKeyPem: existing.private_key_pem,
        publicJwk: JSON.parse(existing.public_jwk_json)
      }
    }
    const generated = generateEs256KeyPair()
    this.db
      .prepare('INSERT INTO signing_keys (kid, private_key_pem, public_jwk_json, created_at) VALUES (?, ?, ?, ?)')
      .run(generated.kid, generated.privateKeyPem, JSON.stringify(generated.publicJwk), Date.now())
    return generated
  }

  getPublicJwks() {
    const rows = this.db
      .prepare('SELECT public_jwk_json FROM signing_keys ORDER BY created_at DESC LIMIT 4')
      .all()
    return {
      keys: rows.map((r) => JSON.parse(r.public_jwk_json))
    }
  }

  // --- Users ---

  countUsers() {
    return Number(this.db.prepare('SELECT COUNT(*) AS count FROM users').get().count)
  }

  listUsers() {
    return this.db
      .prepare(
        `SELECT u.id, u.email, u.display_name, u.role, u.active, u.totp_enabled, u.created_at, u.updated_at,
                (SELECT COUNT(*) FROM sessions s WHERE s.user_id = u.id AND s.revoked_at IS NULL AND s.refresh_expires_at > ?) AS active_sessions
         FROM users u
         ORDER BY u.created_at DESC`
      )
      .all(Date.now())
  }

  getUserById(id) {
    return this.db.prepare('SELECT * FROM users WHERE id = ?').get(id) ?? null
  }

  getUserByEmail(email) {
    return this.db.prepare('SELECT * FROM users WHERE email = ?').get(email.trim().toLowerCase()) ?? null
  }

  createUser({ email, displayName, password, role = 'member' }) {
    const normalizedEmail = email.trim().toLowerCase()
    const cleanName = (displayName ?? '').trim() || normalizedEmail.split('@')[0]
    if (!normalizedEmail || !normalizedEmail.includes('@')) {
      throw new Error('Invalid email address')
    }
    if (typeof password !== 'string' || password.length < 10) {
      throw new Error('Password must be at least 10 characters')
    }
    const now = Date.now()
    const id = `usr_${randomToken(12)}`
    const passwordHash = hashPassword(password)
    this.db
      .prepare(
        `INSERT INTO users (id, email, display_name, password_hash, role, active, totp_enabled, totp_last_step, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, 1, 0, -1, ?, ?)`
      )
      .run(id, normalizedEmail, cleanName, passwordHash, role === 'admin' ? 'admin' : 'member', now, now)
    return this.getUserById(id)
  }

  setPendingTotpSecret(userId, secretBase32) {
    this.db
      .prepare('UPDATE users SET totp_secret = ?, updated_at = ? WHERE id = ? AND totp_enabled = 0')
      .run(secretBase32, Date.now(), userId)
  }

  enableTotp(userId, step) {
    this.db
      .prepare('UPDATE users SET totp_enabled = 1, totp_last_step = ?, updated_at = ? WHERE id = ?')
      .run(step, Date.now(), userId)
  }

  recordTotpStep(userId, step) {
    this.db
      .prepare('UPDATE users SET totp_last_step = ?, updated_at = ? WHERE id = ?')
      .run(step, Date.now(), userId)
  }

  resetUserTotp(userId) {
    const now = Date.now()
    this.db
      .prepare('UPDATE users SET totp_secret = NULL, totp_enabled = 0, totp_last_step = -1, updated_at = ? WHERE id = ?')
      .run(now, userId)
    this.revokeAllUserSessions(userId)
  }

  setUserActive(userId, active) {
    const now = Date.now()
    this.db.prepare('UPDATE users SET active = ?, updated_at = ? WHERE id = ?').run(active ? 1 : 0, now, userId)
    if (!active) {
      this.revokeAllUserSessions(userId)
    }
  }

  resetUserPassword(userId, newPassword) {
    if (typeof newPassword !== 'string' || newPassword.length < 10) {
      throw new Error('Password must be at least 10 characters')
    }
    const now = Date.now()
    this.db
      .prepare('UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?')
      .run(hashPassword(newPassword), now, userId)
    this.revokeAllUserSessions(userId)
  }

  // --- Invites ---

  createInvite({ email = null, displayName = null, role = 'member', ttlHours = 72 }) {
    const rawToken = randomToken(24)
    const tokenHash = sha256Base64Url(rawToken)
    const now = Date.now()
    const expiresAt = now + ttlHours * 3600 * 1000
    const normalizedEmail = email?.trim().toLowerCase() || null
    const cleanName = displayName?.trim() || null
    this.db
      .prepare(
        `INSERT INTO invites (token_hash, email, display_name, role, expires_at, created_at)
         VALUES (?, ?, ?, ?, ?, ?)`
      )
      .run(tokenHash, normalizedEmail, cleanName, role === 'admin' ? 'admin' : 'member', expiresAt, now)
    return { token: rawToken, email: normalizedEmail, displayName: cleanName, role, expiresAt }
  }

  getValidInvite(rawToken) {
    if (!rawToken) return null
    const row = this.db
      .prepare('SELECT * FROM invites WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?')
      .get(sha256Base64Url(rawToken), Date.now())
    return row ?? null
  }

  consumeInvite(rawToken, userId) {
    const result = this.db
      .prepare('UPDATE invites SET used_at = ?, used_by_user_id = ? WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?')
      .run(Date.now(), userId, sha256Base64Url(rawToken), Date.now())
    return result.changes === 1
  }

  listRecentInvites() {
    return this.db
      .prepare('SELECT email, display_name, role, expires_at, used_at, created_at FROM invites ORDER BY created_at DESC LIMIT 25')
      .all()
  }

  // --- Authorization Codes (PKCE) ---

  createAuthCode({
    userId,
    clientId,
    codeChallenge,
    redirectUri,
    state,
    nonce,
    localProfileId,
    twofaVerified
  }) {
    if (!twofaVerified) {
      throw new Error('Cannot issue auth code without 2FA verification')
    }
    const code = randomToken(32)
    const now = Date.now()
    this.db
      .prepare(
        `INSERT INTO auth_codes
         (code_hash, user_id, client_id, code_challenge, redirect_uri, state, nonce, local_profile_id, twofa_verified, expires_at, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)`
      )
      .run(
        sha256Base64Url(code),
        userId,
        clientId,
        codeChallenge,
        redirectUri,
        state,
        nonce,
        localProfileId || null,
        now + 5 * 60 * 1000,
        now
      )
    return code
  }

  consumeAuthCode(rawCode) {
    const codeHash = sha256Base64Url(rawCode)
    const now = Date.now()
    const row = this.db
      .prepare('SELECT * FROM auth_codes WHERE code_hash = ? AND consumed_at IS NULL AND expires_at > ?')
      .get(codeHash, now)
    if (!row) return null
    const updated = this.db
      .prepare('UPDATE auth_codes SET consumed_at = ? WHERE code_hash = ? AND consumed_at IS NULL')
      .run(now, codeHash)
    if (updated.changes !== 1) return null
    return row
  }

  // --- Sessions ---

  createSession({ userId, orgId, cloudProfileId, accessTokenTtlMs, refreshTokenTtlMs }) {
    const now = Date.now()
    const id = `ses_${randomToken(12)}`
    const profileId = cloudProfileId || `prof_${randomToken(10)}`
    const accessToken = `oat_${randomToken(32)}`
    const refreshToken = `ort_${randomToken(32)}`
    const accessExpiresAt = now + accessTokenTtlMs
    const refreshExpiresAt = now + refreshTokenTtlMs
    this.db
      .prepare(
        `INSERT INTO sessions
         (id, user_id, cloud_profile_id, org_id, access_token_hash, refresh_token_hash, access_expires_at, refresh_expires_at, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        id,
        userId,
        profileId,
        orgId,
        sha256Base64Url(accessToken),
        sha256Base64Url(refreshToken),
        accessExpiresAt,
        refreshExpiresAt,
        now,
        now
      )
    return {
      id,
      userId,
      cloudProfileId: profileId,
      orgId,
      accessToken,
      refreshToken,
      expiresAt: accessExpiresAt
    }
  }

  getActiveSessionByAccessToken(rawAccessToken) {
    const now = Date.now()
    const row = this.db
      .prepare(
        `SELECT * FROM sessions
         WHERE access_token_hash = ? AND revoked_at IS NULL AND access_expires_at > ? AND refresh_expires_at > ?`
      )
      .get(sha256Base64Url(rawAccessToken), now, now)
    return row ?? null
  }

  getActiveSessionByRefreshToken(rawRefreshToken) {
    const now = Date.now()
    const hash = sha256Base64Url(rawRefreshToken)
    const current = this.db
      .prepare('SELECT * FROM sessions WHERE refresh_token_hash = ? AND revoked_at IS NULL AND refresh_expires_at > ?')
      .get(hash, now)
    if (current) return current
    const grace = this.db
      .prepare(
        `SELECT * FROM sessions
         WHERE previous_refresh_token_hash = ? AND revoked_at IS NULL
           AND previous_refresh_grace_until > ? AND refresh_expires_at > ?`
      )
      .get(hash, now, now)
    return grace ?? null
  }

  rotateSession(sessionRow, { accessTokenTtlMs, refreshTokenTtlMs }) {
    const now = Date.now()
    const accessToken = `oat_${randomToken(32)}`
    const refreshToken = `ort_${randomToken(32)}`
    const accessExpiresAt = now + accessTokenTtlMs
    const refreshExpiresAt = now + refreshTokenTtlMs
    this.db
      .prepare(
        `UPDATE sessions
         SET access_token_hash = ?,
             previous_refresh_token_hash = refresh_token_hash,
             previous_refresh_grace_until = ?,
             refresh_token_hash = ?,
             access_expires_at = ?,
             refresh_expires_at = ?,
             updated_at = ?
         WHERE id = ? AND revoked_at IS NULL`
      )
      .run(
        sha256Base64Url(accessToken),
        now + REFRESH_GRACE_MS,
        sha256Base64Url(refreshToken),
        accessExpiresAt,
        refreshExpiresAt,
        now,
        sessionRow.id
      )
    return {
      id: sessionRow.id,
      userId: sessionRow.user_id,
      cloudProfileId: sessionRow.cloud_profile_id,
      orgId: sessionRow.org_id,
      accessToken,
      refreshToken,
      expiresAt: accessExpiresAt
    }
  }

  updateSessionOrg(sessionId, orgId) {
    this.db.prepare('UPDATE sessions SET org_id = ?, updated_at = ? WHERE id = ?').run(orgId, Date.now(), sessionId)
  }

  revokeSessionByTokens({ accessToken, refreshToken }) {
    const now = Date.now()
    if (accessToken) {
      this.db
        .prepare('UPDATE sessions SET revoked_at = ? WHERE access_token_hash = ? AND revoked_at IS NULL')
        .run(now, sha256Base64Url(accessToken))
    }
    if (refreshToken) {
      const h = sha256Base64Url(refreshToken)
      this.db
        .prepare(
          'UPDATE sessions SET revoked_at = ? WHERE (refresh_token_hash = ? OR previous_refresh_token_hash = ?) AND revoked_at IS NULL'
        )
        .run(now, h, h)
    }
  }

  revokeAllUserSessions(userId) {
    this.db
      .prepare('UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL')
      .run(Date.now(), userId)
  }

  // --- Server Sign-In Approval Requests (headless `orca auth login`) ---

  createServerSignInRequest(input, ttlSeconds = 600) {
    const now = Date.now()
    const requestId = `ssr_${randomToken(16)}`
    const claimToken = randomToken(32)
    let userCode = formatUserCode()
    for (let i = 0; i < 5; i++) {
      const exists = this.db.prepare('SELECT 1 FROM server_sign_in_requests WHERE user_code = ?').get(userCode)
      if (!exists) break
      userCode = formatUserCode()
    }
    this.db
      .prepare(
        `INSERT INTO server_sign_in_requests
         (request_id, claim_token_hash, user_code, client_id, code_challenge, state, nonce, scope, machine_label, machine_platform, local_profile_id, status, expires_at, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?)`
      )
      .run(
        requestId,
        sha256Base64Url(claimToken),
        userCode,
        input.clientId,
        input.codeChallenge,
        input.state,
        input.nonce,
        input.scope,
        input.machineLabel,
        input.machinePlatform,
        input.localProfileId,
        now + ttlSeconds * 1000,
        now,
        now
      )
    return { requestId, claimToken, userCode, expiresInSeconds: ttlSeconds, intervalSeconds: 3 }
  }

  getServerSignInByClaim(requestId, claimToken) {
    const row = this.db.prepare('SELECT * FROM server_sign_in_requests WHERE request_id = ?').get(requestId)
    if (!row) return null
    if (row.claim_token_hash !== sha256Base64Url(claimToken)) return null
    return row
  }

  getServerSignInByUserCode(userCode) {
    const normalized = String(userCode ?? '')
      .trim()
      .toUpperCase()
    return this.db.prepare('SELECT * FROM server_sign_in_requests WHERE user_code = ?').get(normalized) ?? null
  }

  approveServerSignInRequest(requestId, { authCode, redirectUri }) {
    const now = Date.now()
    const res = this.db
      .prepare(
        `UPDATE server_sign_in_requests
         SET status = 'approved', auth_code = ?, redirect_uri = ?, updated_at = ?
         WHERE request_id = ? AND status = 'pending' AND expires_at > ?`
      )
      .run(authCode, redirectUri, now, requestId, now)
    return res.changes === 1
  }

  denyServerSignInRequest(requestId) {
    this.db
      .prepare(
        `UPDATE server_sign_in_requests
         SET status = 'denied', updated_at = ?
         WHERE request_id = ? AND status = 'pending'`
      )
      .run(Date.now(), requestId)
  }

  closeServerSignInRequest(requestId, claimToken) {
    const row = this.getServerSignInByClaim(requestId, claimToken)
    if (!row) return false
    this.db
      .prepare(
        `UPDATE server_sign_in_requests
         SET status = CASE WHEN status = 'pending' THEN 'expired' ELSE status END, updated_at = ?
         WHERE request_id = ?`
      )
      .run(Date.now(), requestId)
    return true
  }

  cleanupExpired() {
    const now = Date.now()
    this.db.prepare('DELETE FROM auth_codes WHERE expires_at < ?').run(now - 3600_000)
    this.db.prepare('DELETE FROM server_sign_in_requests WHERE expires_at < ?').run(now - 3600_000)
  }
}
