import { redactWebhookText } from './crypto-primitives.mjs'

export const WEBHOOK_HOOK_ID_PATTERN = /^wh_[A-Za-z0-9]{16}$/
export const WEBHOOK_CALL_ID_PATTERN = /^call_[A-Za-z0-9]{20}$/

export const WEBHOOK_ADAPTERS = ['standard', 'github', 'sentry', 'linear', 'pagerduty', 'stripe']
export const WEBHOOK_ADAPTER_SET = new Set(WEBHOOK_ADAPTERS)

export const WEBHOOK_RUN_CAPS = { hookDefault: 200, account: 300 }

export const WEBHOOK_FILTER_LIMITS = {
  maxWhere: 8,
  maxValues: 10,
  maxPick: 12,
  maxPathLength: 200,
  maxValueLength: 200,
  maxSubjectLength: 256,
  maxRuleBytes: 2560
}

export const WEBHOOK_BODY_LIMITS = { maxDepth: 128, maxNodes: 100_000 }
export const WEBHOOK_ENVELOPE_LIMITS = { maxBodyBytes: 1024 * 1024, maxHeaderValueLength: 1024 }
export const WEBHOOK_WHERE_OPS = ['=', '!=', 'in', 'contains', 'exists', '!exists']
const WEBHOOK_WHERE_OP_SET = new Set(WEBHOOK_WHERE_OPS)

const RULE_ID_PREFIX = 'wh-'
const ACTOR_ID_PREFIX = 'webhook:'

function hookIdAfter(prefix, id) {
  if (typeof id !== 'string') return null
  const hookId = id.startsWith(prefix) ? id.slice(prefix.length) : ''
  return WEBHOOK_HOOK_ID_PATTERN.test(hookId) ? hookId : null
}

export function webhookRuleId(hookId) {
  return `${RULE_ID_PREFIX}${hookId}`
}

export function hookIdOfRule(ruleId) {
  return hookIdAfter(RULE_ID_PREFIX, ruleId)
}

export function webhookActorId(hookId) {
  return `${ACTOR_ID_PREFIX}${hookId}`
}

export function hookIdOfActor(actorId) {
  return hookIdAfter(ACTOR_ID_PREFIX, actorId)
}

const SEGMENT = /^([^.[\]\s]+)((?:\[\d{1,6}\])*)$/
const FORBIDDEN_SEGMENTS = new Set(['__proto__', 'prototype', 'constructor'])
const ROOTS = new Set(['body', 'headers'])

function pathSteps(path) {
  if (typeof path !== 'string' || path.length === 0 || path.length > WEBHOOK_FILTER_LIMITS.maxPathLength) {
    return null
  }
  const steps = []
  for (const part of path.split('.')) {
    const match = SEGMENT.exec(part)
    const key = match?.[1]
    if (key === undefined || FORBIDDEN_SEGMENTS.has(key)) {
      return null
    }
    steps.push(steps.length === 1 && steps[0] === 'headers' ? key.toLowerCase() : key)
    for (const [, index] of match?.[2]?.matchAll(/\[(\d+)\]/g) ?? []) {
      steps.push(Number(index))
    }
  }
  return typeof steps[0] === 'string' && ROOTS.has(steps[0]) ? steps : null
}

function valueAt(call, path) {
  const steps = pathSteps(path)
  let value = steps ? call : undefined
  for (const step of steps ?? []) {
    if (typeof step === 'number') {
      value = Array.isArray(value) ? value[step] : undefined
    } else {
      value =
        typeof value === 'object' && value !== null && !Array.isArray(value)
          ? Object.getOwnPropertyDescriptor(value, step)?.value
          : undefined
    }
  }
  return value
}

const isExactNumber = (value) => Math.abs(value) <= Number.MAX_SAFE_INTEGER

function scalarText(value) {
  if (typeof value === 'number') {
    return isExactNumber(value) ? String(value) : null
  }
  return typeof value === 'string' || typeof value === 'boolean' ? String(value) : null
}

const NUMBER_RE = /^-?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?$/

function equalsValue(item, expected) {
  if (typeof item !== 'number') {
    return scalarText(item) === expected
  }
  const value = NUMBER_RE.test(expected) ? Number(expected) : Number.NaN
  return isExactNumber(item) && isExactNumber(value) && item === value
}

const containsText = (text, needle) =>
  text !== null && text.toLowerCase().includes(needle.toLowerCase())

function whereMatches({ path, op, values = [] }, call) {
  const value = valueAt(call, path)
  const present = value !== undefined && value !== null
  const items = Array.isArray(value) ? value : [value]
  const equal = () =>
    present && values.some((expected) => items.some((item) => equalsValue(item, expected)))
  switch (op) {
    case 'exists':
      return present
    case '!exists':
      return !present
    case '=':
    case 'in':
      return equal()
    case '!=':
      return !equal()
    case 'contains':
      return (
        present &&
        values.some((needle) => items.some((item) => containsText(scalarText(item), needle)))
      )
    default:
      return false
  }
}

export function webhookCallSubject(filters, call) {
  const text =
    filters?.subjectFrom === undefined ? null : scalarText(valueAt(call, filters.subjectFrom))
  return text && text.length <= WEBHOOK_FILTER_LIMITS.maxSubjectLength ? text : undefined
}

export function webhookBodyFits(body) {
  const { maxDepth, maxNodes } = WEBHOOK_BODY_LIMITS
  const containers = []
  const push = (value, depth) => {
    if (typeof value === 'object' && value !== null) {
      containers.push({ value, depth })
    }
  }
  push(body, 1)
  let nodes = 1
  for (let next = containers.pop(); next; next = containers.pop()) {
    const children = Object.values(next.value)
    nodes += children.length
    if (next.depth > maxDepth || nodes > maxNodes) {
      return false
    }
    for (const child of children) {
      push(child, next.depth + 1)
    }
  }
  return true
}

function bodyText(body) {
  if (typeof body === 'string') {
    return body
  }
  return webhookBodyFits(body) ? (JSON.stringify(body) ?? '') : null
}

export function matchesWebhookCall(filters, call) {
  const f = filters ?? {}
  return (
    (f.where ?? []).every((clause) => whereMatches(clause, call)) &&
    (!f.textContains || containsText(bodyText(call.body), f.textContains)) &&
    (!f.subject || f.subject.toLowerCase() === webhookCallSubject(f, call)?.toLowerCase())
  )
}

export function webhookPicks(filters, call) {
  return (filters?.pick ?? []).flatMap((path) => {
    const value = valueAt(call, path)
    return value === undefined ? [] : [{ path, value }]
  })
}

function arityProblem({ path, op, values = [] }) {
  const [least, most, words] =
    op === 'in'
      ? [1, WEBHOOK_FILTER_LIMITS.maxValues, `1 to ${WEBHOOK_FILTER_LIMITS.maxValues} values`]
      : op === 'exists' || op === '!exists'
        ? [0, 0, 'no value']
        : [1, 1, 'one value']
  return values.length < least || values.length > most
    ? `where="${path} ${op}" takes ${words}.`
    : null
}

export function webhookFiltersProblem(filters) {
  const { maxWhere, maxPick, maxValueLength } = WEBHOOK_FILTER_LIMITS
  const where = filters.where ?? []
  const pick = filters.pick ?? []
  if (where.length > maxWhere || pick.length > maxPick) {
    return `A webhook takes at most ${maxWhere} where= clauses and ${maxPick} pick= paths.`
  }
  const paths = [
    ...where.map(({ path }) => path),
    ...pick,
    ...(filters.subjectFrom === undefined ? [] : [filters.subjectFrom])
  ]
  const badPath = paths.find((path) => !pathSteps(path))
  if (badPath !== undefined) {
    return `"${badPath}" isn't a path.`
  }
  const arity = where.map(arityProblem).find((problem) => problem !== null)
  if (arity) {
    return arity
  }
  const texts = [
    ...where.flatMap(({ values = [] }) => values),
    ...[filters.textContains, filters.subject].filter((text) => text !== undefined)
  ]
  if (texts.some((text) => typeof text !== 'string' || text.length === 0 || text.length > maxValueLength)) {
    return `Each value, contains= and subject= takes 1 to ${maxValueLength} characters.`
  }
  if (filters.subject !== undefined && filters.subjectFrom === undefined) {
    return "subject= needs subject-from=, which says where each call's subject is."
  }
  return null
}

export function webhookRuleBytes(rule) {
  return Buffer.byteLength(JSON.stringify(rule), 'utf8')
}

const ALLOWED_RULE_KEYS = new Set([
  'id',
  'automationId',
  'botId',
  'source',
  'event',
  'rev',
  'where',
  'textContains',
  'pick',
  'subjectFrom',
  'subject',
  'graceMinutes'
])
const ALLOWED_WHERE_KEYS = new Set(['path', 'op', 'values'])

function validateWebhookTriggerRule(entry) {
  if (!entry || typeof entry !== 'object' || Array.isArray(entry)) return null
  for (const key of Object.keys(entry)) {
    if (!ALLOWED_RULE_KEYS.has(key)) return null
  }
  const hookId = hookIdOfRule(entry.id)
  if (!hookId) return null
  if (entry.source !== 'webhook' || entry.event !== 'call') return null
  if (typeof entry.automationId !== 'string' || !entry.automationId || entry.automationId.length > 128) return null
  if (typeof entry.botId !== 'string' || !entry.botId || entry.botId.length > 128) return null
  if (!Number.isInteger(entry.rev) || entry.rev < 1) return null
  if (!Number.isInteger(entry.graceMinutes) || entry.graceMinutes < 0) return null

  const rule = {
    id: entry.id,
    hookId,
    automationId: entry.automationId,
    botId: entry.botId,
    source: 'webhook',
    event: 'call',
    rev: entry.rev,
    graceMinutes: entry.graceMinutes
  }

  if (entry.where !== undefined) {
    if (!Array.isArray(entry.where)) return null
    const clauses = []
    for (const clause of entry.where) {
      if (!clause || typeof clause !== 'object' || Array.isArray(clause)) return null
      for (const k of Object.keys(clause)) {
        if (!ALLOWED_WHERE_KEYS.has(k)) return null
      }
      if (typeof clause.path !== 'string' || !WEBHOOK_WHERE_OP_SET.has(clause.op)) return null
      if (clause.values !== undefined) {
        if (!Array.isArray(clause.values) || !clause.values.every((v) => typeof v === 'string')) return null
      }
      clauses.push({
        path: clause.path,
        op: clause.op,
        ...(clause.values !== undefined ? { values: clause.values } : {})
      })
    }
    rule.where = clauses
  }
  if (entry.textContains !== undefined) {
    if (typeof entry.textContains !== 'string') return null
    rule.textContains = entry.textContains
  }
  if (entry.pick !== undefined) {
    if (!Array.isArray(entry.pick) || !entry.pick.every((p) => typeof p === 'string')) return null
    rule.pick = entry.pick
  }
  if (entry.subjectFrom !== undefined) {
    if (typeof entry.subjectFrom !== 'string') return null
    rule.subjectFrom = entry.subjectFrom
  }
  if (entry.subject !== undefined) {
    if (typeof entry.subject !== 'string') return null
    rule.subject = entry.subject
  }

  if (webhookFiltersProblem(rule) !== null) return null
  if (webhookRuleBytes(entry) > WEBHOOK_FILTER_LIMITS.maxRuleBytes) return null
  return rule
}

export function parseHelloWebhookTriggers(entries) {
  if (!Array.isArray(entries)) {
    return { present: false, rules: [], unreadHookIds: new Set() }
  }
  const parsed = entries.map((entry) => ({
    ruleId:
      entry && typeof entry === 'object' && typeof entry.id === 'string' && hookIdOfRule(entry.id) !== null
        ? entry.id
        : null,
    rule: validateWebhookTriggerRule(entry)
  }))
  const unreadRuleIds = new Set(parsed.flatMap(({ ruleId, rule }) => (ruleId && !rule ? [ruleId] : [])))
  const validHooks = parsed.flatMap(({ rule }) => (rule ? [rule] : []))

  const listings = new Map()
  const firstOfAutomation = new Map()
  for (const rule of validHooks) {
    listings.set(rule.id, (listings.get(rule.id) ?? 0) + 1)
    if (!firstOfAutomation.has(rule.automationId)) {
      firstOfAutomation.set(rule.automationId, rule.id)
    }
  }
  for (const rule of validHooks) {
    if (listings.get(rule.id) !== 1 || firstOfAutomation.get(rule.automationId) !== rule.id) {
      unreadRuleIds.add(rule.id)
    }
  }

  const rules = validHooks.filter((rule) => !unreadRuleIds.has(rule.id))
  const unreadHookIds = new Set([...unreadRuleIds].map((id) => hookIdOfRule(id)).filter(Boolean))
  return { present: true, rules, unreadHookIds }
}

// Strip credentials, tokens, cookies, webhook signatures, and proxy-added hop headers.
const STRIPPED_HEADERS = new Set([
  'authorization',
  'proxy-authorization',
  'cookie',
  'set-cookie',
  'host',
  'connection',
  'keep-alive',
  'transfer-encoding',
  'te',
  'trailer',
  'upgrade',
  'proxy-connection',
  'content-length',
  'forwarded',
  'via',
  'x-real-ip',
  'true-client-ip',
  'cdn-loop',
  'x-cloud-trace-context',
  'traceparent',
  'tracestate',
  'x-gitlab-token',
  'x-hub-signature',
  'x-hub-signature-256',
  'webhook-signature',
  'linear-signature',
  'sentry-hook-signature',
  'x-pagerduty-signature',
  'stripe-signature',
  'x-slack-signature',
  'x-lark-signature'
])

const SENSITIVE_HEADER_RE =
  /(^|[-_])(authorization|cookie|secret|token|signature|sig|api[-_]?key|credential|password|passwd)($|[-_])/

function isStrippedHeader(lowerName) {
  if (STRIPPED_HEADERS.has(lowerName)) return true
  if (lowerName.startsWith('x-forwarded-') || lowerName.startsWith('cf-')) return true
  if (SENSITIVE_HEADER_RE.test(lowerName)) return true
  return false
}

export function scrubHeaders(rawHeaders, extraSecrets = []) {
  const out = {}
  for (const [rawName, rawValue] of Object.entries(rawHeaders ?? {})) {
    const name = rawName.toLowerCase()
    if (isStrippedHeader(name)) continue
    const joined = Array.isArray(rawValue) ? rawValue.join(', ') : typeof rawValue === 'string' ? rawValue : ''
    const redacted = redactWebhookText(joined, extraSecrets)
    out[name] =
      redacted.length > WEBHOOK_ENVELOPE_LIMITS.maxHeaderValueLength
        ? redacted.slice(0, WEBHOOK_ENVELOPE_LIMITS.maxHeaderValueLength)
        : redacted
  }
  return out
}

export function scrubValue(value, extraSecrets = []) {
  if (typeof value === 'string') {
    return redactWebhookText(value, extraSecrets)
  }
  if (value === null || typeof value !== 'object') {
    return value
  }
  // Iterative clone + scrub so deep inputs within WEBHOOK_BODY_LIMITS never overflow the stack.
  const root = Array.isArray(value) ? [] : {}
  const stack = [{ src: value, dst: root }]
  while (stack.length > 0) {
    const { src, dst } = stack.pop()
    if (Array.isArray(src)) {
      for (let i = 0; i < src.length; i++) {
        const item = src[i]
        if (typeof item === 'string') {
          dst[i] = redactWebhookText(item, extraSecrets)
        } else if (item !== null && typeof item === 'object') {
          const child = Array.isArray(item) ? [] : {}
          dst[i] = child
          stack.push({ src: item, dst: child })
        } else {
          dst[i] = item
        }
      }
    } else {
      for (const [k, item] of Object.entries(src)) {
        if (FORBIDDEN_SEGMENTS.has(k)) continue
        if (typeof item === 'string') {
          dst[k] = redactWebhookText(item, extraSecrets)
        } else if (item !== null && typeof item === 'object') {
          const child = Array.isArray(item) ? [] : {}
          dst[k] = child
          stack.push({ src: item, dst: child })
        } else {
          dst[k] = item
        }
      }
    }
  }
  return root
}

export function parseInboundBody(rawBuf, contentTypeHeader, extraSecrets = []) {
  const rawContentType = typeof contentTypeHeader === 'string' ? contentTypeHeader.trim() : ''
  const contentType = rawContentType
    ? redactWebhookText(rawContentType, extraSecrets).slice(0, WEBHOOK_ENVELOPE_LIMITS.maxHeaderValueLength)
    : null
  const mediaType = rawContentType.split(';')[0].trim().toLowerCase()
  const rawText = rawBuf.toString('utf8')

  if (mediaType === 'application/json' || (mediaType.startsWith('application/') && mediaType.endsWith('+json'))) {
    let parsed
    try {
      parsed = JSON.parse(rawText)
    } catch {
      return { ok: false, status: 400, error: 'invalid_json' }
    }
    if (!webhookBodyFits(parsed)) {
      return { ok: false, status: 400, error: 'body_too_complex' }
    }
    return {
      ok: true,
      contentType,
      body: { kind: 'json', value: scrubValue(parsed, extraSecrets) }
    }
  }

  if (mediaType === 'application/x-www-form-urlencoded') {
    const params = new URLSearchParams(rawText)
    const obj = {}
    for (const [key, val] of params.entries()) {
      if (FORBIDDEN_SEGMENTS.has(key)) continue
      const cleanVal = redactWebhookText(val, extraSecrets)
      if (!Object.hasOwn(obj, key)) {
        obj[key] = cleanVal
      } else if (Array.isArray(obj[key])) {
        obj[key].push(cleanVal)
      } else {
        obj[key] = [obj[key], cleanVal]
      }
    }
    return { ok: true, contentType, body: { kind: 'form', value: obj } }
  }

  return {
    ok: true,
    contentType,
    body: { kind: 'text', value: redactWebhookText(rawText, extraSecrets) }
  }
}

export function truncateEnvelopeBody(body, maxBytes) {
  const serialized = JSON.stringify(body)
  if (Buffer.byteLength(serialized, 'utf8') <= maxBytes) {
    return { body, truncated: false }
  }
  const asText = body.kind === 'text' ? body.value : JSON.stringify(body.value)
  const slice = Buffer.from(asText, 'utf8').subarray(0, Math.max(0, maxBytes - 64)).toString('utf8')
  return {
    body: { kind: 'text', value: slice },
    truncated: true
  }
}
