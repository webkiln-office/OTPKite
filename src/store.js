import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import Database from 'better-sqlite3';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');
const DATA_DIR = path.join(ROOT_DIR, 'data');
const DB_PATH = path.join(DATA_DIR, 'otpkite.sqlite');
const LEGACY_JSON_PATH = path.join(DATA_DIR, 'db.json');
const LEGACY_JSON_BAK_PATH = path.join(DATA_DIR, 'db.json.bak');
const LEGACY_JSON_MIGRATED_PATH = path.join(DATA_DIR, 'db.json.migrated');
const AUTH_ROOT_DIR = path.join(ROOT_DIR, 'auth_info');

const MAX_LOGS = 100;

export const DEFAULT_TEMPLATE = [
  '*{{appName}}* — Verification Code',
  '',
  'Your one-time password (OTP) is:',
  '',
  '{{otp}}',
  '',
  'Valid for *{{expiry}} minutes*.',
  'Do not share this code with anyone.',
].join('\n');

export function getDefaultSettings() {
  return {
    ipAllowlistEnabled: false,
    ipAllowlist: [],
    spintaxEnabled: process.env.BAILEYS_SPINTAX !== 'false',
    recipientCooldownSeconds: Math.max(10, Number(process.env.RECIPIENT_COOLDOWN_SECONDS || 60)),
    minDelayMs: Math.max(500, Number(process.env.BAILEYS_MIN_DELAY_MS || 2500)),
    maxDelayMs: Math.max(1000, Number(process.env.BAILEYS_MAX_DELAY_MS || 7500)),
    maxPerHour: Math.max(1, Number(process.env.BAILEYS_MAX_PER_HOUR || 30)),
    dailyCap: Math.max(1, Number(process.env.BAILEYS_DAILY_CAP || 150)),
  };
}

function getHourKey(date = new Date()) {
  return date.toISOString().slice(0, 13); // YYYY-MM-DDTHH
}

function getDayKey(date = new Date()) {
  return date.toISOString().slice(0, 10); // YYYY-MM-DD
}

function createEmptyCounters() {
  const now = new Date();
  return {
    hourKey: getHourKey(now),
    hourCount: 0,
    dayKey: getDayKey(now),
    dayCount: 0,
    totalSent: 0,
    totalFailed: 0,
  };
}

function ensureDir(dir) {
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true });
  }
}

// ---------- Database bootstrap ----------
ensureDir(DATA_DIR);

export const sqlite = new Database(DB_PATH);
// WAL = crash-safe, atomic commits, no more "whole file corrupted by a partial write".
sqlite.pragma('journal_mode = WAL');
sqlite.pragma('synchronous = NORMAL');
sqlite.pragma('foreign_keys = ON');

sqlite.exec(`
  CREATE TABLE IF NOT EXISTS kv (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS senders (
    id             TEXT PRIMARY KEY,
    label          TEXT,
    phone          TEXT,
    jid            TEXT,
    status         TEXT,
    paused         INTEGER DEFAULT 0,
    cooldown_until TEXT,
    last_error     TEXT,
    last_used_at   TEXT,
    created_at     TEXT,
    counters       TEXT
  );

  CREATE TABLE IF NOT EXISTS apps (
    id               TEXT PRIMARY KEY,
    name             TEXT,
    slug             TEXT UNIQUE,
    api_keys         TEXT,
    message_template TEXT,
    otp_length       INTEGER,
    otp_ttl_seconds  INTEGER,
    otp_style        TEXT,
    bold_otp         INTEGER,
    stats            TEXT,
    created_at       TEXT,
    updated_at       TEXT,
    last_used_at     TEXT
  );

  CREATE TABLE IF NOT EXISTS logs (
    id           TEXT PRIMARY KEY,
    ts           TEXT,
    app_id       TEXT,
    app_name     TEXT,
    event        TEXT,
    status       TEXT,
    phone        TEXT,
    sender_label TEXT,
    detail       TEXT
  );
  CREATE INDEX IF NOT EXISTS idx_logs_ts ON logs (ts DESC);
`);

function kvGet(key, fallback = null) {
  const row = sqlite.prepare('SELECT value FROM kv WHERE key = ?').get(key);
  if (!row) return fallback;
  try {
    return JSON.parse(row.value);
  } catch {
    return fallback;
  }
}

function kvSet(key, value) {
  sqlite
    .prepare('INSERT INTO kv (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value')
    .run(key, JSON.stringify(value));
}

// ---------- One-time migration from the old single-file db.json ----------
function migrateLegacyJsonIfNeeded() {
  const alreadyHasData =
    sqlite.prepare('SELECT COUNT(*) AS c FROM apps').get().c > 0 ||
    sqlite.prepare('SELECT COUNT(*) AS c FROM senders').get().c > 0 ||
    kvGet('settings') !== null;
  if (alreadyHasData) return;

  let raw = null;
  for (const candidate of [LEGACY_JSON_PATH, LEGACY_JSON_BAK_PATH]) {
    if (!fs.existsSync(candidate)) continue;
    try {
      raw = JSON.parse(fs.readFileSync(candidate, 'utf8'));
      break;
    } catch {
      // try the next candidate (backup) file
    }
  }
  if (!raw) return;

  const migrate = sqlite.transaction(() => {
    for (const app of Array.isArray(raw.apps) ? raw.apps : []) {
      const apiKeys = Array.isArray(app.apiKeys) && app.apiKeys.length
        ? app.apiKeys
        : app.apiKeyHash
          ? [
              {
                id: 'key_default',
                name: 'Default Key',
                keyHash: app.apiKeyHash,
                keyPrefix: app.apiKeyPrefix || 'wa_live_••••••••',
                createdAt: app.createdAt || new Date().toISOString(),
                lastUsedAt: app.lastUsedAt || null,
              },
            ]
          : [];
      sqlite
        .prepare(
          `INSERT OR REPLACE INTO apps
           (id, name, slug, api_keys, message_template, otp_length, otp_ttl_seconds, otp_style, bold_otp, stats, created_at, updated_at, last_used_at)
           VALUES (@id, @name, @slug, @api_keys, @message_template, @otp_length, @otp_ttl_seconds, @otp_style, @bold_otp, @stats, @created_at, @updated_at, @last_used_at)`
        )
        .run({
          id: app.id,
          name: app.name,
          slug: app.slug,
          api_keys: JSON.stringify(apiKeys),
          message_template: app.messageTemplate || DEFAULT_TEMPLATE,
          otp_length: app.otpLength || 6,
          otp_ttl_seconds: app.otpTtlSeconds || 300,
          otp_style: app.otpStyle || 'spaced_grouped',
          bold_otp: app.boldOtp ? 1 : 0,
          stats: JSON.stringify(app.stats || { sent: 0, verified: 0, failed: 0 }),
          created_at: app.createdAt || new Date().toISOString(),
          updated_at: app.updatedAt || new Date().toISOString(),
          last_used_at: app.lastUsedAt || null,
        });
    }

    for (const s of Array.isArray(raw.senders) ? raw.senders : []) {
      sqlite
        .prepare(
          `INSERT OR REPLACE INTO senders
           (id, label, phone, jid, status, paused, cooldown_until, last_error, last_used_at, created_at, counters)
           VALUES (@id, @label, @phone, @jid, @status, @paused, @cooldown_until, @last_error, @last_used_at, @created_at, @counters)`
        )
        .run({
          id: s.id,
          label: s.label,
          phone: s.phone || null,
          jid: s.jid || null,
          status: s.status || 'disconnected',
          paused: s.paused ? 1 : 0,
          cooldown_until: s.cooldownUntil || null,
          last_error: s.lastError || null,
          last_used_at: s.lastUsedAt || null,
          created_at: s.createdAt || new Date().toISOString(),
          counters: JSON.stringify(s.counters || createEmptyCounters()),
        });
    }

    for (const log of Array.isArray(raw.logs) ? raw.logs.slice(0, MAX_LOGS) : []) {
      sqlite
        .prepare(
          `INSERT OR REPLACE INTO logs (id, ts, app_id, app_name, event, status, phone, sender_label, detail)
           VALUES (@id, @ts, @app_id, @app_name, @event, @status, @phone, @sender_label, @detail)`
        )
        .run({
          id: log.id || crypto.randomUUID(),
          ts: log.ts || new Date().toISOString(),
          app_id: log.appId || null,
          app_name: log.appName || 'Gateway',
          event: log.event || 'unknown',
          status: log.status || 'ok',
          phone: log.phone || '',
          sender_label: log.senderLabel || '',
          detail: log.detail || '',
        });
    }

    kvSet('settings', { ...getDefaultSettings(), ...(raw.settings || {}) });
    kvSet('rotation_state', { lastSenderId: raw.rotationState?.lastSenderId || null });
  });

  migrate();

  // Keep the old file around renamed, rather than silently deleting someone's data.
  try {
    for (const p of [LEGACY_JSON_PATH, LEGACY_JSON_BAK_PATH]) {
      if (fs.existsSync(p)) fs.renameSync(p, `${LEGACY_JSON_MIGRATED_PATH}.${path.basename(p)}`);
    }
  } catch {
    // non-fatal: migration itself already succeeded
  }

  console.log('[OTPKite] Migrated legacy data/db.json into SQLite (data/otpkite.sqlite).');
}

migrateLegacyJsonIfNeeded();

if (kvGet('settings') === null) {
  kvSet('settings', getDefaultSettings());
}
if (kvGet('rotation_state') === null) {
  kvSet('rotation_state', { lastSenderId: null });
}

function normalizeSenderCounters(sender) {
  const now = new Date();
  const hKey = getHourKey(now);
  const dKey = getDayKey(now);
  const c = sender.counters || createEmptyCounters();
  let changed = false;

  if (c.hourKey !== hKey) {
    c.hourKey = hKey;
    c.hourCount = 0;
    changed = true;
  }
  if (c.dayKey !== dKey) {
    c.dayKey = dKey;
    c.dayCount = 0;
    changed = true;
  }
  sender.counters = c;

  if (sender.status === 'cooldown' && sender.cooldownUntil && Date.now() >= Date.parse(sender.cooldownUntil)) {
    sender.cooldownUntil = null;
    if (!sender.paused) {
      sender.status = 'disconnected';
    }
    changed = true;
  }
  return changed;
}

function normalizeAppApiKeys(app) {
  if (Array.isArray(app.apiKeys) && app.apiKeys.length > 0) {
    return app.apiKeys;
  }
  if (app.apiKeyHash) {
    return [
      {
        id: 'key_default',
        name: 'Default Key',
        keyHash: app.apiKeyHash,
        keyPrefix: app.apiKeyPrefix || 'wa_live_••••••••',
        createdAt: app.createdAt || new Date().toISOString(),
        lastUsedAt: app.lastUsedAt || null,
      },
    ];
  }
  return [];
}

// ---------- Row <-> domain object mapping ----------
function rowToSender(row) {
  if (!row) return null;
  return {
    id: row.id,
    label: row.label,
    phone: row.phone,
    jid: row.jid,
    status: row.status,
    paused: Boolean(row.paused),
    cooldownUntil: row.cooldown_until,
    lastError: row.last_error,
    lastUsedAt: row.last_used_at,
    createdAt: row.created_at,
    counters: JSON.parse(row.counters || '{}'),
  };
}

function persistSender(sender) {
  sqlite
    .prepare(
      `UPDATE senders SET label=@label, phone=@phone, jid=@jid, status=@status, paused=@paused,
       cooldown_until=@cooldownUntil, last_error=@lastError, last_used_at=@lastUsedAt, counters=@counters
       WHERE id=@id`
    )
    .run({
      id: sender.id,
      label: sender.label,
      phone: sender.phone,
      jid: sender.jid,
      status: sender.status,
      paused: sender.paused ? 1 : 0,
      cooldownUntil: sender.cooldownUntil,
      lastError: sender.lastError,
      lastUsedAt: sender.lastUsedAt,
      counters: JSON.stringify(sender.counters || createEmptyCounters()),
    });
}

function rowToApp(row) {
  if (!row) return null;
  return {
    id: row.id,
    name: row.name,
    slug: row.slug,
    apiKeys: JSON.parse(row.api_keys || '[]'),
    messageTemplate: row.message_template,
    otpLength: row.otp_length,
    otpTtlSeconds: row.otp_ttl_seconds,
    otpStyle: row.otp_style,
    boldOtp: Boolean(row.bold_otp),
    stats: JSON.parse(row.stats || '{"sent":0,"verified":0,"failed":0}'),
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    lastUsedAt: row.last_used_at,
  };
}

function persistApp(app) {
  sqlite
    .prepare(
      `UPDATE apps SET name=@name, slug=@slug, api_keys=@apiKeys, message_template=@messageTemplate,
       otp_length=@otpLength, otp_ttl_seconds=@otpTtlSeconds, otp_style=@otpStyle, bold_otp=@boldOtp,
       stats=@stats, updated_at=@updatedAt, last_used_at=@lastUsedAt
       WHERE id=@id`
    )
    .run({
      id: app.id,
      name: app.name,
      slug: app.slug,
      apiKeys: JSON.stringify(app.apiKeys || []),
      messageTemplate: app.messageTemplate,
      otpLength: app.otpLength,
      otpTtlSeconds: app.otpTtlSeconds,
      otpStyle: app.otpStyle,
      boldOtp: app.boldOtp ? 1 : 0,
      stats: JSON.stringify(app.stats || { sent: 0, verified: 0, failed: 0 }),
      updatedAt: app.updatedAt,
      lastUsedAt: app.lastUsedAt,
    });
}

// Auto-migrate legacy single-sender auth_info/creds.json into auth_info/<senderId>/
export function migrateLegacySingleSenderIfNeeded() {
  const legacyCreds = path.join(AUTH_ROOT_DIR, 'creds.json');
  if (!fs.existsSync(legacyCreds)) return null;
  const existingCount = sqlite.prepare('SELECT COUNT(*) AS c FROM senders').get().c;
  if (existingCount > 0) return null;

  const senderId = 'sender_primary';
  const targetDir = path.join(AUTH_ROOT_DIR, senderId);
  ensureDir(targetDir);

  for (const entry of fs.readdirSync(AUTH_ROOT_DIR, { withFileTypes: true })) {
    if (!entry.isFile()) continue;
    const from = path.join(AUTH_ROOT_DIR, entry.name);
    const to = path.join(targetDir, entry.name);
    try {
      fs.renameSync(from, to);
    } catch {
      fs.copyFileSync(from, to);
      fs.unlinkSync(from);
    }
  }

  const migrated = {
    id: senderId,
    label: 'Primary Sender',
    phone: null,
    jid: null,
    status: 'disconnected',
    paused: false,
    cooldownUntil: null,
    lastError: null,
    lastUsedAt: null,
    createdAt: new Date().toISOString(),
    counters: createEmptyCounters(),
  };
  sqlite
    .prepare(
      `INSERT INTO senders (id, label, phone, jid, status, paused, cooldown_until, last_error, last_used_at, created_at, counters)
       VALUES (@id, @label, @phone, @jid, @status, @paused, @cooldownUntil, @lastError, @lastUsedAt, @createdAt, @counters)`
    )
    .run({
      id: migrated.id,
      label: migrated.label,
      phone: migrated.phone,
      jid: migrated.jid,
      status: migrated.status,
      paused: 0,
      cooldownUntil: migrated.cooldownUntil,
      lastError: migrated.lastError,
      lastUsedAt: migrated.lastUsedAt,
      createdAt: migrated.createdAt,
      counters: JSON.stringify(migrated.counters),
    });
  return migrated;
}

// ---------- Helpers ----------
export function slugify(input) {
  return String(input || '')
    .toLowerCase()
    .trim()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 32);
}

export function generateApiKey() {
  const token = crypto.randomBytes(24).toString('base64url');
  return `wa_live_${token}`;
}

export function hashApiKey(key) {
  return crypto.createHash('sha256').update(String(key || '')).digest('hex');
}

export function maskApiKey(key) {
  if (!key || key.length < 16) return 'wa_live_••••••••';
  return `${key.slice(0, 12)}••••••••${key.slice(-4)}`;
}

export function verifyApiKeyHash(providedKey, storedHash) {
  if (!providedKey || !storedHash) return false;
  const candidate = Buffer.from(hashApiKey(providedKey), 'hex');
  const expected = Buffer.from(storedHash, 'hex');
  if (candidate.length !== expected.length) return false;
  return crypto.timingSafeEqual(candidate, expected);
}

export function maskPhone(phone) {
  const digits = String(phone || '').replace(/\D/g, '');
  if (digits.length <= 4) return '••••';
  const last4 = digits.slice(-4);
  if (digits.length === 12 && digits.startsWith('91')) {
    return `+91 ••••••${last4}`;
  }
  return `+${digits.slice(0, Math.min(2, digits.length - 4))} ••••••${last4}`;
}

// ---------- Settings ----------
export function getSettings() {
  return { ...getDefaultSettings(), ...kvGet('settings', {}) };
}

export function updateSettings(input = {}) {
  const next = getSettings();

  if (typeof input.ipAllowlistEnabled === 'boolean') {
    next.ipAllowlistEnabled = input.ipAllowlistEnabled;
  }
  if (Array.isArray(input.ipAllowlist)) {
    next.ipAllowlist = input.ipAllowlist
      .map((item) => String(item || '').trim())
      .filter((item) => item.length > 0 && item.length <= 64)
      .slice(0, 50);
  } else if (typeof input.ipAllowlist === 'string') {
    next.ipAllowlist = input.ipAllowlist
      .split(/[\n,]/)
      .map((item) => item.trim())
      .filter((item) => item.length > 0 && item.length <= 64)
      .slice(0, 50);
  }
  if (typeof input.spintaxEnabled === 'boolean') {
    next.spintaxEnabled = input.spintaxEnabled;
  }
  if (input.recipientCooldownSeconds !== undefined) {
    const val = Number(input.recipientCooldownSeconds);
    if (Number.isFinite(val)) next.recipientCooldownSeconds = Math.min(Math.max(Math.round(val), 0), 600);
  }
  if (input.minDelayMs !== undefined) {
    const val = Number(input.minDelayMs);
    if (Number.isFinite(val)) next.minDelayMs = Math.min(Math.max(Math.round(val), 0), 30_000);
  }
  if (input.maxDelayMs !== undefined) {
    const val = Number(input.maxDelayMs);
    if (Number.isFinite(val)) next.maxDelayMs = Math.min(Math.max(Math.round(val), next.minDelayMs), 60_000);
  }
  if (next.maxDelayMs < next.minDelayMs) {
    next.maxDelayMs = next.minDelayMs;
  }
  if (input.maxPerHour !== undefined) {
    const val = Number(input.maxPerHour);
    if (Number.isFinite(val)) next.maxPerHour = Math.min(Math.max(Math.round(val), 1), 1000);
  }
  if (input.dailyCap !== undefined) {
    const val = Number(input.dailyCap);
    if (Number.isFinite(val)) next.dailyCap = Math.min(Math.max(Math.round(val), 1), 5000);
  }

  kvSet('settings', next);
  return getSettings();
}

// ---------- Admin security (2FA) ----------
export function getAdminSecurity() {
  return { totpEnabled: false, totpSecret: null, ...kvGet('admin_security', {}) };
}

export function setAdminSecurity(patch = {}) {
  const next = { ...getAdminSecurity(), ...patch };
  kvSet('admin_security', next);
  return next;
}

// ---------- Multi-Sender Pool ----------
export function sanitizeSender(sender) {
  normalizeSenderCounters(sender);
  const c = sender.counters || createEmptyCounters();
  return {
    id: sender.id,
    label: sender.label,
    phone: sender.phone || null,
    status: sender.paused ? 'paused' : sender.status,
    paused: Boolean(sender.paused),
    cooldownUntil: sender.cooldownUntil || null,
    lastError: sender.lastError || null,
    lastUsedAt: sender.lastUsedAt || null,
    createdAt: sender.createdAt,
    hourCount: c.hourCount || 0,
    dayCount: c.dayCount || 0,
    totalSent: c.totalSent || 0,
    totalFailed: c.totalFailed || 0,
  };
}

export function listRawSenders() {
  const rows = sqlite.prepare('SELECT * FROM senders ORDER BY created_at ASC').all().map(rowToSender);
  for (const s of rows) {
    if (normalizeSenderCounters(s)) persistSender(s);
  }
  return rows;
}

export function listSenders() {
  return listRawSenders().map(sanitizeSender);
}

export function getSenderById(id) {
  const row = sqlite.prepare('SELECT * FROM senders WHERE id = ?').get(id);
  const s = rowToSender(row);
  if (s && normalizeSenderCounters(s)) persistSender(s);
  return s;
}

export function createSenderRecord({ label, phone = null }) {
  const count = sqlite.prepare('SELECT COUNT(*) AS c FROM senders').get().c;
  const cleanLabel = String(label || '').trim().slice(0, 40) || `Sender ${count + 1}`;
  const id = `sender_${crypto.randomBytes(6).toString('hex')}`;
  const sender = {
    id,
    label: cleanLabel,
    phone,
    jid: null,
    status: 'disconnected',
    paused: false,
    cooldownUntil: null,
    lastError: null,
    lastUsedAt: null,
    createdAt: new Date().toISOString(),
    counters: createEmptyCounters(),
  };
  sqlite
    .prepare(
      `INSERT INTO senders (id, label, phone, jid, status, paused, cooldown_until, last_error, last_used_at, created_at, counters)
       VALUES (@id, @label, @phone, @jid, @status, @paused, @cooldownUntil, @lastError, @lastUsedAt, @createdAt, @counters)`
    )
    .run({
      id: sender.id,
      label: sender.label,
      phone: sender.phone,
      jid: sender.jid,
      status: sender.status,
      paused: 0,
      cooldownUntil: sender.cooldownUntil,
      lastError: sender.lastError,
      lastUsedAt: sender.lastUsedAt,
      createdAt: sender.createdAt,
      counters: JSON.stringify(sender.counters),
    });
  return sender;
}

export function updateSenderRecord(id, patch = {}) {
  const sender = getSenderById(id);
  if (!sender) return null;
  if (patch.label !== undefined) {
    const label = String(patch.label).trim().slice(0, 40);
    if (label) sender.label = label;
  }
  if (patch.phone !== undefined) sender.phone = patch.phone;
  if (patch.jid !== undefined) sender.jid = patch.jid;
  if (patch.status !== undefined) sender.status = patch.status;
  if (typeof patch.paused === 'boolean') {
    sender.paused = patch.paused;
    if (!patch.paused && sender.status === 'paused') {
      sender.status = 'disconnected';
    }
  }
  if (patch.cooldownUntil !== undefined) sender.cooldownUntil = patch.cooldownUntil;
  if (patch.lastError !== undefined) sender.lastError = patch.lastError;
  if (patch.lastUsedAt !== undefined) sender.lastUsedAt = patch.lastUsedAt;
  persistSender(sender);
  return sender;
}

export function recordSenderSendSuccess(id) {
  const sender = getSenderById(id);
  if (!sender) return;
  normalizeSenderCounters(sender);
  sender.counters.hourCount += 1;
  sender.counters.dayCount += 1;
  sender.counters.totalSent += 1;
  sender.lastUsedAt = new Date().toISOString();
  sender.lastError = null;
  kvSet('rotation_state', { lastSenderId: id });

  const { maxPerHour, dailyCap } = getSettings();
  if (sender.counters.dayCount >= dailyCap) {
    const tomorrow = new Date();
    tomorrow.setUTCHours(24, 0, 0, 0);
    sender.status = 'cooldown';
    sender.cooldownUntil = tomorrow.toISOString();
    sender.lastError = `Daily cap reached (${dailyCap}/${dailyCap})`;
  } else if (sender.counters.hourCount >= maxPerHour) {
    const nextHour = new Date();
    nextHour.setUTCHours(nextHour.getUTCHours() + 1, 0, 0, 0);
    sender.status = 'cooldown';
    sender.cooldownUntil = nextHour.toISOString();
    sender.lastError = `Hourly cap reached (${maxPerHour}/${maxPerHour})`;
  }
  persistSender(sender);
}

export function recordSenderSendFailure(id, reason, { markStatus = null, cooldownMinutes = 0 } = {}) {
  const sender = getSenderById(id);
  if (!sender) return;
  normalizeSenderCounters(sender);
  sender.counters.totalFailed += 1;
  sender.lastError = String(reason || 'Send failed').slice(0, 180);
  if (markStatus) {
    sender.status = markStatus;
  }
  if (cooldownMinutes > 0) {
    sender.status = 'cooldown';
    sender.cooldownUntil = new Date(Date.now() + cooldownMinutes * 60_000).toISOString();
  }
  persistSender(sender);
}

export function deleteSenderRecord(id) {
  const row = sqlite.prepare('SELECT * FROM senders WHERE id = ?').get(id);
  if (!row) return null;
  sqlite.prepare('DELETE FROM senders WHERE id = ?').run(id);
  const rotation = kvGet('rotation_state', { lastSenderId: null });
  if (rotation.lastSenderId === id) {
    kvSet('rotation_state', { lastSenderId: null });
  }
  return rowToSender(row);
}

export function getLastUsedSenderId() {
  return kvGet('rotation_state', { lastSenderId: null }).lastSenderId || null;
}

// ---------- Apps ----------
export function sanitizeApiKeyMeta(k) {
  return {
    id: k.id,
    name: k.name,
    keyPrefix: k.keyPrefix,
    createdAt: k.createdAt,
    lastUsedAt: k.lastUsedAt || null,
  };
}

export function sanitizeApp(app) {
  const keys = normalizeAppApiKeys(app);
  return {
    id: app.id,
    name: app.name,
    slug: app.slug,
    apiKeyPrefix: keys[0]?.keyPrefix || app.apiKeyPrefix || 'No keys',
    apiKeys: keys.map(sanitizeApiKeyMeta),
    messageTemplate: app.messageTemplate,
    otpLength: app.otpLength,
    otpTtlSeconds: app.otpTtlSeconds,
    otpStyle: app.otpStyle,
    boldOtp: app.boldOtp,
    stats: app.stats || { sent: 0, verified: 0, failed: 0 },
    createdAt: app.createdAt,
    updatedAt: app.updatedAt,
    lastUsedAt: app.lastUsedAt || null,
  };
}

export function listApps() {
  return sqlite.prepare('SELECT * FROM apps ORDER BY created_at DESC').all().map(rowToApp).map(sanitizeApp);
}

export function getAppById(id) {
  return rowToApp(sqlite.prepare('SELECT * FROM apps WHERE id = ?').get(id));
}

export function getAppBySlug(slug) {
  const normalized = slugify(slug);
  return rowToApp(sqlite.prepare('SELECT * FROM apps WHERE slug = ?').get(normalized));
}

export function verifyAppApiKey(app, providedKey) {
  if (!app || !providedKey) return null;
  const keys = normalizeAppApiKeys(app);
  for (const k of keys) {
    if (verifyApiKeyHash(providedKey, k.keyHash)) {
      k.lastUsedAt = new Date().toISOString();
      app.apiKeys = keys;
      persistApp(app);
      return sanitizeApiKeyMeta(k);
    }
  }
  return null;
}

export function findAppByApiKey(apiKey) {
  if (!apiKey) return null;
  const rows = sqlite.prepare('SELECT * FROM apps').all().map(rowToApp);
  for (const app of rows) {
    const keys = normalizeAppApiKeys(app);
    for (const k of keys) {
      if (verifyApiKeyHash(apiKey, k.keyHash)) {
        k.lastUsedAt = new Date().toISOString();
        app.apiKeys = keys;
        persistApp(app);
        return app;
      }
    }
  }
  return null;
}

function normalizeAppConfig(input = {}, fallback = {}) {
  const otpLength = Number(input.otpLength ?? fallback.otpLength ?? 6) === 4 ? 4 : 6;
  const rawTtl = Number(input.otpTtlSeconds ?? fallback.otpTtlSeconds ?? 300);
  const otpTtlSeconds = Number.isFinite(rawTtl)
    ? Math.min(Math.max(Math.round(rawTtl), 60), 1800)
    : 300;
  const allowedStyles = ['spaced_grouped', 'spaced', 'compact'];
  const otpStyle = allowedStyles.includes(input.otpStyle)
    ? input.otpStyle
    : fallback.otpStyle || 'spaced_grouped';
  const boldOtp = typeof input.boldOtp === 'boolean'
    ? input.boldOtp
    : fallback.boldOtp ?? true;
  const rawTemplate = typeof input.messageTemplate === 'string'
    ? input.messageTemplate.trim()
    : fallback.messageTemplate || DEFAULT_TEMPLATE;
  const messageTemplate = (rawTemplate || DEFAULT_TEMPLATE).slice(0, 800);

  return { otpLength, otpTtlSeconds, otpStyle, boldOtp, messageTemplate };
}

export function createApp(input) {
  const name = String(input?.name || '').trim().slice(0, 40);
  if (name.length < 2) {
    const err = new Error('App name must be at least 2 characters.');
    err.status = 400;
    throw err;
  }

  const slug = slugify(input?.slug || name);
  if (slug.length < 2) {
    const err = new Error('Endpoint slug must contain at least 2 letters or numbers.');
    err.status = 400;
    throw err;
  }

  if (getAppBySlug(slug)) {
    const err = new Error(`An app with endpoint slug "${slug}" already exists.`);
    err.status = 409;
    throw err;
  }

  const rawKey = generateApiKey();
  const keyEntry = {
    id: `key_${crypto.randomBytes(6).toString('hex')}`,
    name: String(input?.keyName || 'Default Key').trim().slice(0, 40) || 'Default Key',
    keyHash: hashApiKey(rawKey),
    keyPrefix: maskApiKey(rawKey),
    createdAt: new Date().toISOString(),
    lastUsedAt: null,
  };
  const config = normalizeAppConfig(input);
  const now = new Date().toISOString();

  const app = {
    id: crypto.randomUUID(),
    name,
    slug,
    apiKeys: [keyEntry],
    ...config,
    stats: { sent: 0, verified: 0, failed: 0 },
    createdAt: now,
    updatedAt: now,
    lastUsedAt: null,
  };

  sqlite
    .prepare(
      `INSERT INTO apps (id, name, slug, api_keys, message_template, otp_length, otp_ttl_seconds, otp_style, bold_otp, stats, created_at, updated_at, last_used_at)
       VALUES (@id, @name, @slug, @api_keys, @message_template, @otp_length, @otp_ttl_seconds, @otp_style, @bold_otp, @stats, @created_at, @updated_at, @last_used_at)`
    )
    .run({
      id: app.id,
      name: app.name,
      slug: app.slug,
      api_keys: JSON.stringify(app.apiKeys),
      message_template: app.messageTemplate,
      otp_length: app.otpLength,
      otp_ttl_seconds: app.otpTtlSeconds,
      otp_style: app.otpStyle,
      bold_otp: app.boldOtp ? 1 : 0,
      stats: JSON.stringify(app.stats),
      created_at: app.createdAt,
      updated_at: app.updatedAt,
      last_used_at: app.lastUsedAt,
    });

  return { app: sanitizeApp(app), apiKey: rawKey, key: sanitizeApiKeyMeta(keyEntry) };
}

export function updateApp(id, input) {
  const app = getAppById(id);
  if (!app) {
    const err = new Error('App not found.');
    err.status = 404;
    throw err;
  }

  if (input?.name !== undefined) {
    const name = String(input.name).trim().slice(0, 40);
    if (name.length < 2) {
      const err = new Error('App name must be at least 2 characters.');
      err.status = 400;
      throw err;
    }
    app.name = name;
  }

  if (input?.slug !== undefined) {
    const slug = slugify(input.slug);
    if (slug.length < 2) {
      const err = new Error('Endpoint slug must contain at least 2 letters or numbers.');
      err.status = 400;
      throw err;
    }
    const clash = getAppBySlug(slug);
    if (clash && clash.id !== id) {
      const err = new Error(`Endpoint slug "${slug}" is already in use.`);
      err.status = 409;
      throw err;
    }
    app.slug = slug;
  }

  Object.assign(app, normalizeAppConfig(input, app));
  app.updatedAt = new Date().toISOString();
  persistApp(app);
  return sanitizeApp(app);
}

export function createApiKeyForApp(id, keyName) {
  const app = getAppById(id);
  if (!app) {
    const err = new Error('App not found.');
    err.status = 404;
    throw err;
  }
  const keys = normalizeAppApiKeys(app);
  if (keys.length >= 20) {
    const err = new Error('Maximum 20 API keys allowed per app.');
    err.status = 400;
    throw err;
  }

  const rawKey = generateApiKey();
  const cleanName = String(keyName || '').trim().slice(0, 40) || `Key ${keys.length + 1}`;
  const entry = {
    id: `key_${crypto.randomBytes(6).toString('hex')}`,
    name: cleanName,
    keyHash: hashApiKey(rawKey),
    keyPrefix: maskApiKey(rawKey),
    createdAt: new Date().toISOString(),
    lastUsedAt: null,
  };
  keys.unshift(entry);
  app.apiKeys = keys;
  app.updatedAt = new Date().toISOString();
  persistApp(app);
  return { app: sanitizeApp(app), apiKey: rawKey, key: sanitizeApiKeyMeta(entry) };
}

export function revokeApiKeyForApp(id, keyId) {
  const app = getAppById(id);
  if (!app) {
    const err = new Error('App not found.');
    err.status = 404;
    throw err;
  }
  const keys = normalizeAppApiKeys(app);
  const idx = keys.findIndex((k) => k.id === keyId);
  if (idx === -1) {
    const err = new Error('API key not found.');
    err.status = 404;
    throw err;
  }
  const [removed] = keys.splice(idx, 1);
  app.apiKeys = keys;
  app.updatedAt = new Date().toISOString();
  persistApp(app);
  return { app: sanitizeApp(app), removedKey: sanitizeApiKeyMeta(removed) };
}

export function rotateApiKey(id) {
  const app = getAppById(id);
  if (!app) {
    const err = new Error('App not found.');
    err.status = 404;
    throw err;
  }

  const rawKey = generateApiKey();
  const entry = {
    id: `key_${crypto.randomBytes(6).toString('hex')}`,
    name: 'Default Key',
    keyHash: hashApiKey(rawKey),
    keyPrefix: maskApiKey(rawKey),
    createdAt: new Date().toISOString(),
    lastUsedAt: null,
  };
  app.apiKeys = [entry];
  app.updatedAt = new Date().toISOString();
  persistApp(app);
  return { app: sanitizeApp(app), apiKey: rawKey, key: sanitizeApiKeyMeta(entry) };
}

export function deleteApp(id) {
  const app = getAppById(id);
  if (!app) {
    const err = new Error('App not found.');
    err.status = 404;
    throw err;
  }
  sqlite.prepare('DELETE FROM apps WHERE id = ?').run(id);
  return sanitizeApp(app);
}

export function recordAppStat(id, field) {
  const app = getAppById(id);
  if (!app) return;
  if (!app.stats) app.stats = { sent: 0, verified: 0, failed: 0 };
  if (field in app.stats) {
    app.stats[field] += 1;
  }
  app.lastUsedAt = new Date().toISOString();
  persistApp(app);
}

// ---------- Logs ----------
export function addLog({ appId = null, appName = 'Gateway', event, status, phone = '', detail = '', senderLabel = '' }) {
  const entry = {
    id: crypto.randomUUID(),
    ts: new Date().toISOString(),
    appId,
    appName,
    event,
    status,
    phone: phone ? maskPhone(phone) : '',
    senderLabel: String(senderLabel || '').slice(0, 40),
    detail: String(detail || '').slice(0, 140),
  };
  sqlite
    .prepare(
      `INSERT INTO logs (id, ts, app_id, app_name, event, status, phone, sender_label, detail)
       VALUES (@id, @ts, @appId, @appName, @event, @status, @phone, @senderLabel, @detail)`
    )
    .run(entry);

  const total = sqlite.prepare('SELECT COUNT(*) AS c FROM logs').get().c;
  if (total > MAX_LOGS) {
    sqlite
      .prepare(
        `DELETE FROM logs WHERE id IN (SELECT id FROM logs ORDER BY ts ASC LIMIT ?)`
      )
      .run(total - MAX_LOGS);
  }
  return entry;
}

export function listLogs(limit = 50) {
  return sqlite
    .prepare('SELECT * FROM logs ORDER BY ts DESC LIMIT ?')
    .all(limit)
    .map((row) => ({
      id: row.id,
      ts: row.ts,
      appId: row.app_id,
      appName: row.app_name,
      event: row.event,
      status: row.status,
      phone: row.phone,
      senderLabel: row.sender_label,
      detail: row.detail,
    }));
}

export function getSummaryStats() {
  const apps = sqlite.prepare('SELECT stats FROM apps').all();
  const totals = apps.reduce(
    (acc, row) => {
      const s = JSON.parse(row.stats || '{}');
      acc.sent += s.sent || 0;
      acc.verified += s.verified || 0;
      acc.failed += s.failed || 0;
      return acc;
    },
    { sent: 0, verified: 0, failed: 0 }
  );
  const authDenied = sqlite
    .prepare("SELECT COUNT(*) AS c FROM logs WHERE event = 'invalid_key'")
    .get().c;
  const senders = listSenders();
  return {
    appsCount: sqlite.prepare('SELECT COUNT(*) AS c FROM apps').get().c,
    sendersTotal: senders.length,
    sendersActive: senders.filter((s) => s.status === 'active').length,
    ...totals,
    authDenied,
  };
}
