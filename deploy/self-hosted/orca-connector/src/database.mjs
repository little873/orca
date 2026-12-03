import { mkdirSync } from 'node:fs'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import {
  generateAdapterSecret,
  generateCallId,
  generateHookId,
  generateWebhookKey
} from './crypto-primitives.mjs'
import {
  WEBHOOK_RUN_CAPS,
  webhookActorId,
  webhookRuleId
} from './webhook-matcher.mjs'

const LEASE_MS = 30_000
const DELIVERY_TTL_MIN_MS = 5 * 60 * 1000
const MAX_TRIGGER_WAIT_MS = 24 * 60 * 60 * 1000
const MAX_DELIVERIES_PER_POLL = 20
const MAX_POLL_DELIVERY_BYTES = 8 * 1024 * 1024
const BOT_PAGE_TTL_MS = 10 * 60 * 1000
const DEDUPE_WINDOW_MS = 10 * 60 * 1000
const PENDING_HOOK_TTL_MS = 60 * 60 * 1000
const HOST_WEBHOOK_CAP = 50
const ACCOUNT_WEBHOOK_CAP = 100
const MAX_CALL_ROWS = 100

function computeWaitMs(graceMinutes) {
  const graceMs = Number.isInteger(graceMinutes) && graceMinutes > 0 ? graceMinutes * 60_000 : 0
  return Math.min(MAX_TRIGGER_WAIT_MS, Math.max(DELIVERY_TTL_MIN_MS, graceMs))
}

export class ConnectorDatabase {
  constructor(dataDir, { publicUrl, keyOverlapMs = 86_400_000, callRetentionMs = 7 * 86_400_000 } = {}) {
    mkdirSync(dataDir, { recursive: true })
    this.publicUrl = publicUrl
    this.keyOverlapMs = keyOverlapMs
    this.callRetentionMs = callRetentionMs
    this.dbPath = join(dataDir, 'connector.sqlite')
    this.db = new DatabaseSync(this.dbPath)
    this.db.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA foreign_keys = ON;
      PRAGMA busy_timeout = 5000;

      CREATE TABLE IF NOT EXISTS machines (
        user_id TEXT NOT NULL,
        machine_id TEXT NOT NULL,
        hello_rev INTEGER NOT NULL DEFAULT 0,
        host_name TEXT,
        platform TEXT,
        runtime TEXT,
        orca_version TEXT,
        features_json TEXT NOT NULL DEFAULT '[]',
        bots_json TEXT,
        next_delivery_seq INTEGER NOT NULL DEFAULT 1,
        first_poll_sent INTEGER NOT NULL DEFAULT 0,
        last_seen_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL,
        PRIMARY KEY (user_id, machine_id)
      );

      CREATE TABLE IF NOT EXISTS bot_pages (
        user_id TEXT NOT NULL,
        machine_id TEXT NOT NULL,
        inventory_id TEXT NOT NULL,
        page_index INTEGER NOT NULL,
        total_pages INTEGER NOT NULL,
        bots_json TEXT NOT NULL,
        expires_at INTEGER NOT NULL,
        PRIMARY KEY (user_id, machine_id, inventory_id, page_index)
      );

      CREATE TABLE IF NOT EXISTS webhooks (
        hook_id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL,
        machine_id TEXT NOT NULL,
        automation_id TEXT NOT NULL,
        bot_id TEXT NOT NULL,
        state TEXT NOT NULL,
        epoch INTEGER NOT NULL DEFAULT 1,
        host_gen INTEGER NOT NULL DEFAULT 1,
        key_generation INTEGER NOT NULL DEFAULT 1,
        current_key TEXT NOT NULL,
        previous_key TEXT,
        previous_key_expires_at INTEGER,
        adapter TEXT,
        signing_secret TEXT,
        filters_json TEXT NOT NULL DEFAULT '{}',
        grace_minutes INTEGER NOT NULL DEFAULT 720,
        rule_rev INTEGER NOT NULL DEFAULT 1,
        last_call_at INTEGER,
        last_call_state TEXT,
        last_call_sig_valid INTEGER,
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL,
        deleted_at INTEGER
      );

      CREATE TABLE IF NOT EXISTS webhook_operations (
        user_id TEXT NOT NULL,
        machine_id TEXT NOT NULL,
        op_kind TEXT NOT NULL,
        operation_id TEXT NOT NULL,
        result_json TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        PRIMARY KEY (user_id, machine_id, op_kind, operation_id)
      );

      CREATE TABLE IF NOT EXISTS webhook_calls (
        call_id TEXT PRIMARY KEY,
        hook_id TEXT NOT NULL REFERENCES webhooks(hook_id) ON DELETE CASCADE,
        user_id TEXT NOT NULL,
        machine_id TEXT NOT NULL,
        received_at INTEGER NOT NULL,
        state TEXT NOT NULL,
        sample INTEGER NOT NULL DEFAULT 0,
        epoch INTEGER NOT NULL,
        run_id TEXT,
        reason TEXT,
        dedupe_key TEXT,
        envelope_json TEXT,
        started_at INTEGER,
        updated_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS webhook_minute_buckets (
        hook_id TEXT NOT NULL REFERENCES webhooks(hook_id) ON DELETE CASCADE,
        kind TEXT NOT NULL,
        minute INTEGER NOT NULL,
        count INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (hook_id, kind, minute)
      );

      CREATE TABLE IF NOT EXISTS connector_deliveries (
        delivery_id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL,
        machine_id TEXT NOT NULL,
        hook_id TEXT,
        call_id TEXT,
        seq INTEGER NOT NULL,
        state TEXT NOT NULL,
        expires_at INTEGER NOT NULL,
        lease_until INTEGER,
        payload_json TEXT NOT NULL,
        result_json TEXT,
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_webhooks_owner
        ON webhooks(user_id, machine_id, deleted_at);
      CREATE INDEX IF NOT EXISTS idx_webhooks_automation
        ON webhooks(user_id, machine_id, automation_id, deleted_at);
      CREATE INDEX IF NOT EXISTS idx_calls_hook_received
        ON webhook_calls(hook_id, received_at DESC);
      CREATE INDEX IF NOT EXISTS idx_calls_dedupe
        ON webhook_calls(hook_id, dedupe_key, received_at DESC);
      CREATE INDEX IF NOT EXISTS idx_calls_started_hook
        ON webhook_calls(hook_id, started_at);
      CREATE INDEX IF NOT EXISTS idx_calls_started_user
        ON webhook_calls(user_id, started_at);
      CREATE INDEX IF NOT EXISTS idx_deliveries_machine_state
        ON connector_deliveries(user_id, machine_id, state, seq);
      CREATE INDEX IF NOT EXISTS idx_deliveries_hook
        ON connector_deliveries(hook_id, state);
    `)
  }

  close() {
    this.db.close()
  }

  ping() {
    const row = this.db.prepare('SELECT 1 AS ok').get()
    return row?.ok === 1
  }

  withTransaction(fn) {
    this.db.exec('BEGIN IMMEDIATE')
    try {
      const result = fn()
      this.db.exec('COMMIT')
      return result
    } catch (err) {
      try {
        this.db.exec('ROLLBACK')
      } catch {
        // ignore rollback error
      }
      throw err
    }
  }

  // --- Machines, bot pages, hello ---

  getMachine(userId, machineId) {
    return (
      this.db
        .prepare('SELECT * FROM machines WHERE user_id = ? AND machine_id = ?')
        .get(userId, machineId) || null
    )
  }

  touchMachine(userId, machineId, now = Date.now()) {
    this.db
      .prepare('UPDATE machines SET last_seen_at = ?, updated_at = ? WHERE user_id = ? AND machine_id = ?')
      .run(now, now, userId, machineId)
  }

  stageBotPage({ userId, machineId, inventoryId, index, pages, bots }, now = Date.now()) {
    this.db
      .prepare(
        `INSERT INTO bot_pages (user_id, machine_id, inventory_id, page_index, total_pages, bots_json, expires_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(user_id, machine_id, inventory_id, page_index)
         DO UPDATE SET total_pages = excluded.total_pages, bots_json = excluded.bots_json, expires_at = excluded.expires_at`
      )
      .run(userId, machineId, inventoryId, index, pages, JSON.stringify(bots), now + BOT_PAGE_TTL_MS)
  }

  recordHello({ userId, machineId, hello, parsedTriggers }, now = Date.now()) {
    return this.withTransaction(() => {
      let resolvedBots = null
      if (hello.botPages) {
        const { inventoryId, pages } = hello.botPages
        const rows = this.db
          .prepare(
            `SELECT page_index, total_pages, bots_json FROM bot_pages
             WHERE user_id = ? AND machine_id = ? AND inventory_id = ? AND expires_at > ?
             ORDER BY page_index ASC`
          )
          .all(userId, machineId, inventoryId, now)
        if (rows.length !== pages) {
          return { ok: false, error: 'bot_pages_missing' }
        }
        const merged = []
        for (let i = 0; i < pages; i++) {
          if (rows[i].page_index !== i || rows[i].total_pages !== pages) {
            return { ok: false, error: 'bot_pages_missing' }
          }
          merged.push(...JSON.parse(rows[i].bots_json))
        }
        resolvedBots = merged
        this.db
          .prepare('DELETE FROM bot_pages WHERE user_id = ? AND machine_id = ? AND inventory_id = ?')
          .run(userId, machineId, inventoryId)
      } else if (Array.isArray(hello.bots)) {
        resolvedBots = hello.bots
      }

      const existing = this.getMachine(userId, machineId)
      const nextRev = existing ? existing.hello_rev + 1 : 1
      const botsJson =
        resolvedBots !== null ? JSON.stringify(resolvedBots) : (existing?.bots_json ?? null)

      if (existing) {
        this.db
          .prepare(
            `UPDATE machines
             SET hello_rev = ?, host_name = ?, platform = ?, runtime = ?, orca_version = ?,
                 features_json = ?, bots_json = ?, first_poll_sent = 0, last_seen_at = ?, updated_at = ?
             WHERE user_id = ? AND machine_id = ?`
          )
          .run(
            nextRev,
            hello.hostName,
            hello.platform,
            hello.runtime,
            hello.orcaVersion,
            JSON.stringify(hello.features),
            botsJson,
            now,
            now,
            userId,
            machineId
          )
      } else {
        this.db
          .prepare(
            `INSERT INTO machines (
               user_id, machine_id, hello_rev, host_name, platform, runtime, orca_version,
               features_json, bots_json, next_delivery_seq, first_poll_sent, last_seen_at, updated_at
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 0, ?, ?)`
          )
          .run(
            userId,
            machineId,
            nextRev,
            hello.hostName,
            hello.platform,
            hello.runtime,
            hello.orcaVersion,
            JSON.stringify(hello.features),
            botsJson,
            now,
            now
          )
      }

      // Sync webhook rules from hello.triggers.
      if (parsedTriggers.present) {
        const seenHookIds = new Set()
        for (const rule of parsedTriggers.rules) {
          seenHookIds.add(rule.hookId)
          const hook = this.db
            .prepare(
              'SELECT * FROM webhooks WHERE hook_id = ? AND user_id = ? AND machine_id = ? AND deleted_at IS NULL'
            )
            .get(rule.hookId, userId, machineId)
          if (!hook) continue
          const filters = {}
          if (rule.where !== undefined) filters.where = rule.where
          if (rule.textContains !== undefined) filters.textContains = rule.textContains
          if (rule.pick !== undefined) filters.pick = rule.pick
          if (rule.subjectFrom !== undefined) filters.subjectFrom = rule.subjectFrom
          if (rule.subject !== undefined) filters.subject = rule.subject

          const nextState = hook.state === 'pending' || hook.state === 'orphaned' ? 'live' : hook.state
          this.db
            .prepare(
              `UPDATE webhooks
               SET state = ?, filters_json = ?, grace_minutes = ?, rule_rev = ?, updated_at = ?
               WHERE hook_id = ?`
            )
            .run(nextState, JSON.stringify(filters), rule.graceMinutes, rule.rev, now, hook.hook_id)
        }

        // Only orphan live hooks when the machine supports webhooks and sent the untruncated trigger list.
        if (hello.features.includes('webhook') && hello.triggersTruncated === false) {
          const liveHooks = this.db
            .prepare(
              "SELECT hook_id FROM webhooks WHERE user_id = ? AND machine_id = ? AND deleted_at IS NULL AND state = 'live'"
            )
            .all(userId, machineId)
          for (const row of liveHooks) {
            if (!seenHookIds.has(row.hook_id) && !parsedTriggers.unreadHookIds.has(row.hook_id)) {
              this.db
                .prepare("UPDATE webhooks SET state = 'orphaned', updated_at = ? WHERE hook_id = ?")
                .run(now, row.hook_id)
            }
          }
        }
      }

      return { ok: true, helloRev: nextRev }
    })
  }

  // --- Webhook view & operations ---

  getOperationResult(userId, machineId, opKind, operationId) {
    const row = this.db
      .prepare(
        `SELECT result_json FROM webhook_operations
         WHERE user_id = ? AND machine_id = ? AND op_kind = ? AND operation_id = ?`
      )
      .get(userId, machineId, opKind, operationId)
    return row ? JSON.parse(row.result_json) : null
  }

  saveOperationResult(userId, machineId, opKind, operationId, result, now = Date.now()) {
    this.db
      .prepare(
        `INSERT OR IGNORE INTO webhook_operations (user_id, machine_id, op_kind, operation_id, result_json, created_at)
         VALUES (?, ?, ?, ?, ?, ?)`
      )
      .run(userId, machineId, opKind, operationId, JSON.stringify(result), now)
  }

  formatWebhookView(row, now = Date.now()) {
    const pendingRow = this.db
      .prepare("SELECT COUNT(*) AS cnt FROM webhook_calls WHERE hook_id = ? AND state IN ('queued', 'delivered')")
      .get(row.hook_id)
    const prevExpires =
      row.previous_key && row.previous_key_expires_at && row.previous_key_expires_at > now
        ? row.previous_key_expires_at
        : null
    return {
      hookId: row.hook_id,
      automationId: row.automation_id,
      botId: row.bot_id,
      state: row.state,
      epoch: row.epoch,
      hostGen: row.host_gen,
      keyGeneration: row.key_generation,
      url: `${this.publicUrl}/hooks/${row.hook_id}`,
      adapter: row.adapter ?? null,
      previousKeyExpiresAt: prevExpires,
      lastCall:
        row.last_call_at !== null && row.last_call_state !== null
          ? {
              at: row.last_call_at,
              state: row.last_call_state,
              signatureValid: row.last_call_sig_valid === 1
            }
          : null,
      pendingCalls: pendingRow?.cnt ?? 0
    }
  }

  mintWebhook({ userId, machineId, operationId, automationId, botId }, now = Date.now()) {
    return this.withTransaction(() => {
      const prior = this.getOperationResult(userId, machineId, 'mint', operationId)
      if (prior?.hookId) {
        const existingHook = this.getOwnedHookRow(userId, machineId, prior.hookId)
        if (existingHook) {
          return { ok: true, hook: this.formatWebhookView(existingHook, now) }
        }
      }

      const sameAuto = this.db
        .prepare(
          `SELECT hook_id FROM webhooks
           WHERE user_id = ? AND machine_id = ? AND automation_id = ? AND deleted_at IS NULL`
        )
        .get(userId, machineId, automationId)
      if (sameAuto) {
        return { ok: false, status: 409, error: 'automation_has_webhook' }
      }

      const hostCount = this.db
        .prepare(
          'SELECT COUNT(*) AS cnt FROM webhooks WHERE user_id = ? AND machine_id = ? AND deleted_at IS NULL'
        )
        .get(userId, machineId).cnt
      if (hostCount >= HOST_WEBHOOK_CAP) {
        return { ok: false, status: 409, error: 'host_webhook_cap' }
      }

      const accountCount = this.db
        .prepare('SELECT COUNT(*) AS cnt FROM webhooks WHERE user_id = ? AND deleted_at IS NULL')
        .get(userId).cnt
      if (accountCount >= ACCOUNT_WEBHOOK_CAP) {
        return { ok: false, status: 409, error: 'account_webhook_cap' }
      }

      let hookId = generateHookId()
      while (this.db.prepare('SELECT 1 FROM webhooks WHERE hook_id = ?').get(hookId)) {
        hookId = generateHookId()
      }
      const key = generateWebhookKey()

      this.db
        .prepare(
          `INSERT INTO webhooks (
             hook_id, user_id, machine_id, automation_id, bot_id, state, epoch, host_gen,
             key_generation, current_key, filters_json, grace_minutes, rule_rev, created_at, updated_at
           ) VALUES (?, ?, ?, ?, ?, 'pending', 1, 1, 1, ?, '{}', 720, 1, ?, ?)`
        )
        .run(hookId, userId, machineId, automationId, botId, key, now, now)

      this.saveOperationResult(userId, machineId, 'mint', operationId, { hookId }, now)
      const row = this.getOwnedHookRow(userId, machineId, hookId)
      return { ok: true, hook: this.formatWebhookView(row, now) }
    })
  }

  getOwnedHookRow(userId, machineId, hookId) {
    return (
      this.db
        .prepare(
          'SELECT * FROM webhooks WHERE hook_id = ? AND user_id = ? AND machine_id = ? AND deleted_at IS NULL'
        )
        .get(hookId, userId, machineId) || null
    )
  }

  getPublicHookRow(hookId) {
    return (
      this.db
        .prepare('SELECT * FROM webhooks WHERE hook_id = ? AND deleted_at IS NULL')
        .get(hookId) || null
    )
  }

  listWebhooks({ userId, machineId, botId }, now = Date.now()) {
    const rows = botId
      ? this.db
          .prepare(
            `SELECT * FROM webhooks
             WHERE user_id = ? AND machine_id = ? AND bot_id = ? AND deleted_at IS NULL
             ORDER BY created_at DESC`
          )
          .all(userId, machineId, botId)
      : this.db
          .prepare(
            `SELECT * FROM webhooks
             WHERE user_id = ? AND machine_id = ? AND deleted_at IS NULL
             ORDER BY created_at DESC`
          )
          .all(userId, machineId)
    return rows.map((row) => this.formatWebhookView(row, now))
  }

  getWebhook({ userId, machineId, hookId }, now = Date.now()) {
    const row = this.getOwnedHookRow(userId, machineId, hookId)
    return row ? this.formatWebhookView(row, now) : null
  }

  cancelPendingForHook(hookId, now) {
    const cancelledCalls = this.db
      .prepare(
        `UPDATE webhook_calls
         SET state = 'cancelled', envelope_json = NULL, updated_at = ?
         WHERE hook_id = ? AND state IN ('queued', 'delivered')`
      )
      .run(now, hookId).changes
    this.db
      .prepare(
        `UPDATE connector_deliveries
         SET state = 'cancelled', updated_at = ?
         WHERE hook_id = ? AND state IN ('queued', 'leased', 'received')`
      )
      .run(now, hookId)
    return Number(cancelledCalls)
  }

  setWebhookState({ userId, machineId, hookId, operationId, state }, now = Date.now()) {
    return this.withTransaction(() => {
      const row = this.getOwnedHookRow(userId, machineId, hookId)
      if (!row) return null
      const prior = this.getOperationResult(userId, machineId, `state:${hookId}`, operationId)
      if (prior) {
        return this.formatWebhookView(row, now)
      }
      if (state === 'paused') {
        this.db
          .prepare('UPDATE webhooks SET state = ?, epoch = epoch + 1, updated_at = ? WHERE hook_id = ?')
          .run('paused', now, hookId)
        this.cancelPendingForHook(hookId, now)
      } else {
        this.db
          .prepare('UPDATE webhooks SET state = ?, updated_at = ? WHERE hook_id = ?')
          .run('live', now, hookId)
      }
      this.saveOperationResult(userId, machineId, `state:${hookId}`, operationId, { state }, now)
      const updated = this.getOwnedHookRow(userId, machineId, hookId)
      return this.formatWebhookView(updated, now)
    })
  }

  deleteWebhook({ userId, machineId, hookId }, now = Date.now()) {
    return this.withTransaction(() => {
      const row = this.getOwnedHookRow(userId, machineId, hookId)
      if (!row) return false
      this.db
        .prepare('UPDATE webhooks SET deleted_at = ?, epoch = epoch + 1, updated_at = ? WHERE hook_id = ?')
        .run(now, now, hookId)
      this.cancelPendingForHook(hookId, now)
      return true
    })
  }

  revealWebhookKey({ userId, machineId, hookId }) {
    const row = this.getOwnedHookRow(userId, machineId, hookId)
    return row ? row.current_key : null
  }

  rotateWebhookKey({ userId, machineId, hookId, operationId, stopNow }, now = Date.now()) {
    return this.withTransaction(() => {
      const row = this.getOwnedHookRow(userId, machineId, hookId)
      if (!row) return null
      const prior = this.getOperationResult(userId, machineId, `rotate:${hookId}`, operationId)
      if (prior) return prior

      const newKey = generateWebhookKey()
      let cancelledCalls = 0
      if (stopNow) {
        this.db
          .prepare(
            `UPDATE webhooks
             SET current_key = ?, previous_key = NULL, previous_key_expires_at = NULL,
                 key_generation = key_generation + 1, epoch = epoch + 1, updated_at = ?
             WHERE hook_id = ?`
          )
          .run(newKey, now, hookId)
        cancelledCalls = this.cancelPendingForHook(hookId, now)
      } else {
        this.db
          .prepare(
            `UPDATE webhooks
             SET current_key = ?, previous_key = ?, previous_key_expires_at = ?,
                 key_generation = key_generation + 1, updated_at = ?
             WHERE hook_id = ?`
          )
          .run(newKey, row.current_key, now + this.keyOverlapMs, now, hookId)
      }
      const result = { cancelledCalls }
      this.saveOperationResult(userId, machineId, `rotate:${hookId}`, operationId, result, now)
      return result
    })
  }

  setWebhookSecret({ userId, machineId, hookId, operationId, adapter, secret, generate }, now = Date.now()) {
    return this.withTransaction(() => {
      const row = this.getOwnedHookRow(userId, machineId, hookId)
      if (!row) return null
      const prior = this.getOperationResult(userId, machineId, `secret:${hookId}`, operationId)
      if (prior) return prior

      const storedSecret = generate ? generateAdapterSecret(adapter) : secret
      this.db
        .prepare('UPDATE webhooks SET adapter = ?, signing_secret = ?, updated_at = ? WHERE hook_id = ?')
        .run(adapter, storedSecret, now, hookId)
      const result = generate ? { secret: storedSecret } : {}
      this.saveOperationResult(userId, machineId, `secret:${hookId}`, operationId, result, now)
      return result
    })
  }

  // --- Calls, Inbound Ingestion, Deliveries ---

  nextSeqForMachine(userId, machineId, now) {
    const machine = this.getMachine(userId, machineId)
    if (!machine) {
      this.db
        .prepare(
          `INSERT INTO machines (
             user_id, machine_id, hello_rev, next_delivery_seq, first_poll_sent, last_seen_at, updated_at
           ) VALUES (?, ?, 0, 2, 0, ?, ?)`
        )
        .run(userId, machineId, now, now)
      return 1
    }
    const seq = machine.next_delivery_seq
    this.db
      .prepare('UPDATE machines SET next_delivery_seq = next_delivery_seq + 1 WHERE user_id = ? AND machine_id = ?')
      .run(userId, machineId)
    return seq
  }

  recordMinuteBucket(hookId, kind, now = Date.now()) {
    const minute = Math.floor(now / 60_000) * 60_000
    this.db
      .prepare(
        `INSERT INTO webhook_minute_buckets (hook_id, kind, minute, count)
         VALUES (?, ?, ?, 1)
         ON CONFLICT(hook_id, kind, minute) DO UPDATE SET count = count + 1`
      )
      .run(hookId, kind, minute)
  }

  findRecentDuplicateCall(hookId, dedupeKey, now = Date.now()) {
    if (!dedupeKey) return null
    const row = this.db
      .prepare(
        `SELECT call_id FROM webhook_calls
         WHERE hook_id = ? AND dedupe_key = ? AND received_at > ?
         ORDER BY received_at DESC LIMIT 1`
      )
      .get(hookId, dedupeKey, now - DEDUPE_WINDOW_MS)
    return row?.call_id ?? null
  }

  recordNonQueuedCall({ hook, state, reason = null, signatureValid = true }, now = Date.now()) {
    return this.withTransaction(() => {
      const callId = generateCallId()
      this.db
        .prepare(
          `INSERT INTO webhook_calls (
             call_id, hook_id, user_id, machine_id, received_at, state, sample, epoch,
             reason, envelope_json, updated_at
           ) VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?, NULL, ?)`
        )
        .run(callId, hook.hook_id, hook.user_id, hook.machine_id, now, state, hook.epoch, reason, now)
      this.db
        .prepare(
          `UPDATE webhooks
           SET last_call_at = ?, last_call_state = ?, last_call_sig_valid = ?, updated_at = ?
           WHERE hook_id = ?`
        )
        .run(now, state, signatureValid ? 1 : 0, now, hook.hook_id)
      return callId
    })
  }

  enqueueWebhookCall(
    { hook, envelope, subject, sample = false, dedupeKey = null, signatureValid = true },
    now = Date.now()
  ) {
    return this.withTransaction(() => {
      const callId = generateCallId()
      const deliveryId = `trigger:${callId}`
      const seq = this.nextSeqForMachine(hook.user_id, hook.machine_id, now)
      const expiresAt = now + computeWaitMs(hook.grace_minutes)

      this.db
        .prepare(
          `INSERT INTO webhook_calls (
             call_id, hook_id, user_id, machine_id, received_at, state, sample, epoch,
             dedupe_key, envelope_json, updated_at
           ) VALUES (?, ?, ?, ?, ?, 'queued', ?, ?, ?, ?, ?)`
        )
        .run(
          callId,
          hook.hook_id,
          hook.user_id,
          hook.machine_id,
          now,
          sample ? 1 : 0,
          hook.epoch,
          dedupeKey,
          JSON.stringify(envelope),
          now
        )

      const deliveryPayload = {
        deliveryId,
        seq,
        expiresAt,
        conversation: {
          source: 'webhook',
          externalId: deliveryId
        },
        kind: 'trigger',
        automationId: hook.automation_id,
        triggerId: webhookRuleId(hook.hook_id),
        botId: hook.bot_id,
        event: {
          key: callId,
          actorId: webhookActorId(hook.hook_id),
          ...(subject !== undefined ? { subject } : {}),
          occurredAt: now,
          webhook: {
            callId,
            epoch: hook.epoch,
            hostGen: hook.host_gen,
            ...(sample ? { sample: true } : {})
          }
        }
      }

      this.db
        .prepare(
          `INSERT INTO connector_deliveries (
             delivery_id, user_id, machine_id, hook_id, call_id, seq, state,
             expires_at, lease_until, payload_json, created_at, updated_at
           ) VALUES (?, ?, ?, ?, ?, ?, 'queued', ?, NULL, ?, ?, ?)`
        )
        .run(
          deliveryId,
          hook.user_id,
          hook.machine_id,
          hook.hook_id,
          callId,
          seq,
          expiresAt,
          JSON.stringify(deliveryPayload),
          now,
          now
        )

      this.db
        .prepare(
          `UPDATE webhooks
           SET last_call_at = ?, last_call_state = 'queued', last_call_sig_valid = ?, updated_at = ?
           WHERE hook_id = ?`
        )
        .run(now, signatureValid ? 1 : 0, now, hook.hook_id)

      return { callId, deliveryId, userId: hook.user_id, machineId: hook.machine_id }
    })
  }

  enqueueSampleCall({ userId, machineId, hookId, operationId }, now = Date.now()) {
    return this.withTransaction(() => {
      const hook = this.getOwnedHookRow(userId, machineId, hookId)
      if (!hook) return null
      const prior = this.getOperationResult(userId, machineId, `sample:${hookId}`, operationId)
      if (prior) return { ...prior, enqueued: false }

      const envelope = {
        receivedAt: now,
        contentType: 'application/json',
        headers: {
          'content-type': 'application/json',
          'user-agent': 'Orca-Webhook-Sample/1.0'
        },
        body: {
          kind: 'json',
          value: {
            sample: true,
            hookId,
            message: 'Sample webhook call sent from Orca.'
          }
        },
        truncated: false
      }

      const callId = generateCallId()
      const deliveryId = `trigger:${callId}`
      const seq = this.nextSeqForMachine(hook.user_id, hook.machine_id, now)
      const expiresAt = now + computeWaitMs(hook.grace_minutes)

      this.db
        .prepare(
          `INSERT INTO webhook_calls (
             call_id, hook_id, user_id, machine_id, received_at, state, sample, epoch,
             envelope_json, updated_at
           ) VALUES (?, ?, ?, ?, ?, 'queued', 1, ?, ?, ?)`
        )
        .run(callId, hook.hook_id, hook.user_id, hook.machine_id, now, hook.epoch, JSON.stringify(envelope), now)

      const deliveryPayload = {
        deliveryId,
        seq,
        expiresAt,
        conversation: {
          source: 'webhook',
          externalId: deliveryId
        },
        kind: 'trigger',
        automationId: hook.automation_id,
        triggerId: webhookRuleId(hook.hook_id),
        botId: hook.bot_id,
        event: {
          key: callId,
          actorId: webhookActorId(hook.hook_id),
          occurredAt: now,
          webhook: {
            callId,
            epoch: hook.epoch,
            hostGen: hook.host_gen,
            sample: true
          }
        }
      }

      this.db
        .prepare(
          `INSERT INTO connector_deliveries (
             delivery_id, user_id, machine_id, hook_id, call_id, seq, state,
             expires_at, lease_until, payload_json, created_at, updated_at
           ) VALUES (?, ?, ?, ?, ?, ?, 'queued', ?, NULL, ?, ?, ?)`
        )
        .run(
          deliveryId,
          hook.user_id,
          hook.machine_id,
          hook.hook_id,
          callId,
          seq,
          expiresAt,
          JSON.stringify(deliveryPayload),
          now,
          now
        )

      this.db
        .prepare(
          `UPDATE webhooks
           SET last_call_at = ?, last_call_state = 'queued', last_call_sig_valid = 1, updated_at = ?
           WHERE hook_id = ?`
        )
        .run(now, now, hook.hook_id)

      const result = { callId }
      this.saveOperationResult(userId, machineId, `sample:${hookId}`, operationId, result, now)
      return { ...result, enqueued: true }
    })
  }

  listCalls({ userId, machineId, hookId }) {
    const hook = this.getOwnedHookRow(userId, machineId, hookId)
    if (!hook) return null

    const callRows = this.db
      .prepare(
        `SELECT call_id, received_at, state, sample, run_id, reason
         FROM webhook_calls
         WHERE hook_id = ?
         ORDER BY received_at DESC
         LIMIT ?`
      )
      .all(hookId, MAX_CALL_ROWS)

    const bucketRows = this.db
      .prepare(
        `SELECT kind, minute, count
         FROM webhook_minute_buckets
         WHERE hook_id = ?
         ORDER BY minute DESC
         LIMIT ?`
      )
      .all(hookId, MAX_CALL_ROWS)

    const merged = [
      ...callRows.map((row) => ({
        ts: row.received_at,
        item: {
          kind: 'call',
          callId: row.call_id,
          receivedAt: row.received_at,
          state: row.state,
          ...(row.sample === 1 ? { sample: true } : {}),
          ...(row.run_id ? { runId: row.run_id } : {}),
          ...(row.reason ? { reason: row.reason } : {})
        }
      })),
      ...bucketRows.map((row) => ({
        ts: row.minute,
        item: {
          kind: row.kind,
          minute: row.minute,
          count: row.count
        }
      }))
    ]
    merged.sort((a, b) => b.ts - a.ts)
    return merged.slice(0, MAX_CALL_ROWS).map((entry) => entry.item)
  }

  getCallEnvelope({ userId, machineId, callId }) {
    const row = this.db
      .prepare(
        `SELECT c.envelope_json, c.state
         FROM webhook_calls c
         JOIN webhooks w ON w.hook_id = c.hook_id
         WHERE c.call_id = ? AND c.user_id = ? AND c.machine_id = ? AND w.deleted_at IS NULL`
      )
      .get(callId, userId, machineId)
    if (!row || !row.envelope_json || row.state === 'cancelled' || row.state === 'ignored') {
      return null
    }
    return JSON.parse(row.envelope_json)
  }

  startWebhookCall({ userId, machineId, callId, runId }, now = Date.now()) {
    return this.withTransaction(() => {
      const row = this.db
        .prepare(
          `SELECT c.*, w.deleted_at
           FROM webhook_calls c
           JOIN webhooks w ON w.hook_id = c.hook_id
           WHERE c.call_id = ? AND c.user_id = ? AND c.machine_id = ?`
        )
        .get(callId, userId, machineId)
      if (!row || row.deleted_at !== null) {
        return { kind: 'not_found' }
      }
      if (['cancelled', 'ignored', 'paused', 'refused', 'missed', 'unavailable'].includes(row.state)) {
        return { kind: 'settled' }
      }
      if (row.state === 'started') {
        if (!runId || !row.run_id || row.run_id === runId) {
          return {
            kind: 'granted',
            answer: { started: true, ...(row.run_id ? { runId: row.run_id } : {}) }
          }
        }
        return { kind: 'conflict', runId: row.run_id }
      }

      // Check rolling-hour run caps (200/hr per hook, 300/hr per account).
      const hourCutoff = now - 3_600_000
      const hookStats = this.db
        .prepare(
          `SELECT COUNT(*) AS cnt, MIN(started_at) AS oldest
           FROM webhook_calls
           WHERE hook_id = ? AND started_at IS NOT NULL AND started_at > ?`
        )
        .get(row.hook_id, hourCutoff)
      if (hookStats.cnt >= WEBHOOK_RUN_CAPS.hookDefault) {
        return { kind: 'capacity', retryAt: (hookStats.oldest ?? now) + 3_600_000 }
      }

      const accountStats = this.db
        .prepare(
          `SELECT COUNT(*) AS cnt, MIN(started_at) AS oldest
           FROM webhook_calls
           WHERE user_id = ? AND started_at IS NOT NULL AND started_at > ?`
        )
        .get(userId, hourCutoff)
      if (accountStats.cnt >= WEBHOOK_RUN_CAPS.account) {
        return { kind: 'capacity', retryAt: (accountStats.oldest ?? now) + 3_600_000 }
      }

      this.db
        .prepare(
          `UPDATE webhook_calls
           SET state = 'started', run_id = ?, started_at = ?, updated_at = ?
           WHERE call_id = ?`
        )
        .run(runId ?? null, now, now, callId)
      this.db
        .prepare(
          `UPDATE webhooks
           SET last_call_state = CASE WHEN last_call_at = ? THEN 'started' ELSE last_call_state END,
               updated_at = ?
           WHERE hook_id = ?`
        )
        .run(row.received_at, now, row.hook_id)

      return {
        kind: 'granted',
        answer: { started: true, ...(runId ? { runId } : {}) }
      }
    })
  }

  // --- Polling & Acks ---

  expireStaleDeliveries(userId, machineId, now = Date.now()) {
    const expired = this.db
      .prepare(
        `SELECT delivery_id, call_id FROM connector_deliveries
         WHERE user_id = ? AND machine_id = ? AND state IN ('queued', 'leased') AND expires_at <= ?`
      )
      .all(userId, machineId, now)
    if (expired.length === 0) return
    const updateDelivery = this.db.prepare(
      "UPDATE connector_deliveries SET state = 'expired', updated_at = ? WHERE delivery_id = ?"
    )
    const updateCall = this.db.prepare(
      "UPDATE webhook_calls SET state = 'missed', updated_at = ? WHERE call_id = ? AND state IN ('queued', 'delivered')"
    )
    for (const row of expired) {
      updateDelivery.run(now, row.delivery_id)
      if (row.call_id) {
        updateCall.run(now, row.call_id)
      }
    }
  }

  leaseDeliveriesForPoll({ userId, machineId, helloRev }, now = Date.now()) {
    return this.withTransaction(() => {
      const machine = this.getMachine(userId, machineId)
      if (!machine || machine.hello_rev !== helloRev) {
        return { ok: false, error: 'hello_required' }
      }
      this.expireStaleDeliveries(userId, machineId, now)

      const firstPoll = machine.first_poll_sent === 0
      const candidates = this.db
        .prepare(
          `SELECT delivery_id, call_id, payload_json
           FROM connector_deliveries
           WHERE user_id = ? AND machine_id = ?
             AND (state = 'queued' OR (state = 'leased' AND lease_until <= ?))
             AND expires_at > ?
           ORDER BY seq ASC
           LIMIT ?`
        )
        .all(userId, machineId, now, now, MAX_DELIVERIES_PER_POLL)

      const selected = []
      let totalBytes = 0
      for (const row of candidates) {
        const bytes = Buffer.byteLength(row.payload_json, 'utf8')
        if (selected.length > 0 && totalBytes + bytes > MAX_POLL_DELIVERY_BYTES) {
          break
        }
        selected.push(row)
        totalBytes += bytes
      }

      const leaseUntil = now + LEASE_MS
      const leaseStmt = this.db.prepare(
        "UPDATE connector_deliveries SET state = 'leased', lease_until = ?, updated_at = ? WHERE delivery_id = ?"
      )
      const deliverCallStmt = this.db.prepare(
        "UPDATE webhook_calls SET state = 'delivered', updated_at = ? WHERE call_id = ? AND state = 'queued'"
      )
      for (const row of selected) {
        leaseStmt.run(leaseUntil, now, row.delivery_id)
        if (row.call_id) {
          deliverCallStmt.run(now, row.call_id)
        }
      }

      let unsettled
      if (firstPoll) {
        const receivedRows = this.db
          .prepare(
            `SELECT delivery_id, payload_json FROM connector_deliveries
             WHERE user_id = ? AND machine_id = ? AND state = 'received'
             ORDER BY seq ASC`
          )
          .all(userId, machineId)
        if (receivedRows.length > 0) {
          unsettled = receivedRows.map((row) => {
            const payload = JSON.parse(row.payload_json)
            return { deliveryId: row.delivery_id, conversation: payload.conversation }
          })
        }
        this.db
          .prepare(
            'UPDATE machines SET first_poll_sent = 1, last_seen_at = ?, updated_at = ? WHERE user_id = ? AND machine_id = ?'
          )
          .run(now, now, userId, machineId)
      } else {
        this.touchMachine(userId, machineId, now)
      }

      let nextLeaseExpiry = null
      if (selected.length === 0) {
        const nextRow = this.db
          .prepare(
            `SELECT MIN(lease_until) AS next_lease FROM connector_deliveries
             WHERE user_id = ? AND machine_id = ? AND state = 'leased' AND lease_until > ? AND expires_at > ?`
          )
          .get(userId, machineId, now, now)
        nextLeaseExpiry = nextRow?.next_lease ?? null
      }

      return {
        ok: true,
        deliveries: selected.map((row) => JSON.parse(row.payload_json)),
        unsettled,
        nextLeaseExpiry
      }
    })
  }

  applyAcks({ userId, machineId, helloRev, acks }, now = Date.now()) {
    return this.withTransaction(() => {
      const machine = this.getMachine(userId, machineId)
      if (!machine || machine.hello_rev !== helloRev) {
        return { ok: false, error: 'hello_required' }
      }
      this.touchMachine(userId, machineId, now)

      const findStmt = this.db.prepare(
        'SELECT delivery_id, call_id, state FROM connector_deliveries WHERE delivery_id = ? AND user_id = ? AND machine_id = ?'
      )
      const markReceived = this.db.prepare(
        "UPDATE connector_deliveries SET state = 'received', lease_until = NULL, updated_at = ? WHERE delivery_id = ? AND state IN ('queued', 'leased')"
      )
      const markDone = this.db.prepare(
        "UPDATE connector_deliveries SET state = 'done', lease_until = NULL, result_json = ?, updated_at = ? WHERE delivery_id = ? AND state != 'done'"
      )
      const updateCall = this.db.prepare(
        "UPDATE webhook_calls SET state = ?, reason = ?, updated_at = ? WHERE call_id = ? AND state IN ('queued', 'delivered')"
      )

      for (const ack of acks) {
        const row = findStmt.get(ack.deliveryId, userId, machineId)
        if (!row) continue
        if (ack.step === 'received') {
          markReceived.run(now, ack.deliveryId)
        } else if (ack.step === 'done') {
          if (row.state === 'done') continue // First done wins
          markDone.run(JSON.stringify(ack.result), now, ack.deliveryId)
          if (row.call_id) {
            const outcome = ack.result?.outcome
            if (outcome === 'refused') {
              updateCall.run('refused', ack.result.reason ?? null, now, row.call_id)
            } else if (outcome === 'expired') {
              updateCall.run('missed', null, now, row.call_id)
            } else if (outcome === 'unsupported' || outcome === 'unknown') {
              updateCall.run('unavailable', ack.result.reason ?? null, now, row.call_id)
            }
          }
        }
      }
      return { ok: true }
    })
  }

  cleanupExpired(now = Date.now()) {
    const retentionCutoff = now - this.callRetentionMs
    this.db.prepare('DELETE FROM bot_pages WHERE expires_at <= ?').run(now)
    this.db.prepare('DELETE FROM webhook_operations WHERE created_at <= ?').run(retentionCutoff)
    this.db.prepare('DELETE FROM webhook_minute_buckets WHERE minute <= ?').run(retentionCutoff)
    this.db.prepare('DELETE FROM webhook_calls WHERE received_at <= ?').run(retentionCutoff)
    this.db
      .prepare("DELETE FROM connector_deliveries WHERE state IN ('done', 'cancelled', 'expired') AND updated_at <= ?")
      .run(retentionCutoff)
    // Expire abandoned pending hooks (never saved on desktop) after 1 hour.
    this.db
      .prepare("UPDATE webhooks SET deleted_at = ?, updated_at = ? WHERE state = 'pending' AND deleted_at IS NULL AND created_at <= ?")
      .run(now, now, now - PENDING_HOOK_TTL_MS)
  }
}
