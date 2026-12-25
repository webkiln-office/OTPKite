import 'dotenv/config';
import express from 'express';
import rateLimit from 'express-rate-limit';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  isProductionMissingPassword,
  isAdminPasswordConfigured,
  verifyAdminPassword,
  signAdminToken,
  revokeAdminToken,
  extractAdminToken,
  setSessionCookie,
  clearSessionCookie,
  getAuthStatusForRequest,
  requireAdminAuth,
  checkLoginLockout,
  recordFailedLogin,
  clearFailedLogins,
  corsMiddleware,
  isIpAllowed,
  normalizeClientIp,
  securityHeadersMiddleware,
  signPreAuthToken,
  verifyPreAuthToken,
  generateTotpSecret,
  buildOtpauthUri,
  verifyTotpToken,
} from './auth.js';
import {
  DEFAULT_TEMPLATE,
  listApps,
  getAppById,
  getAppBySlug,
  findAppByApiKey,
  verifyAppApiKey,
  createApp,
  updateApp,
  createApiKeyForApp,
  revokeApiKeyForApp,
  rotateApiKey,
  deleteApp,
  recordAppStat,
  addLog,
  listLogs,
  getSummaryStats,
  getSettings,
  updateSettings,
  getAdminSecurity,
  setAdminSecurity,
} from './store.js';
import { runBackup, listBackups, resolveBackupPath, startBackupScheduler } from './backup.js';
import {
  normalizePhone,
  generateOtp,
  renderOtpMessage,
  saveOtp,
  verifyOtp,
  checkRecipientCooldown,
  startRecipientCooldown,
} from './otp.js';
import {
  initWhatsApp,
  getWhatsAppStatus,
  getSenderPoolSnapshot,
  addAndPairSender,
  pairExistingSender,
  toggleSenderPause,
  updateSenderLabel,
  removeSender,
  sendWhatsAppMessage,
} from './whatsapp.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');
const DIST_DIR = path.join(ROOT_DIR, 'dist');

const PORT = Number(process.env.PORT || 3000);
const PUBLIC_BASE_URL = (process.env.PUBLIC_BASE_URL || '').replace(/\/+$/, '');

if (isProductionMissingPassword()) {
  console.warn('[SECURITY WARNING] NODE_ENV=production but ADMIN_PASSWORD is not set.');
}

const app = express();
app.set('trust proxy', 1);
app.disable('x-powered-by');
app.use(securityHeadersMiddleware);
app.use(corsMiddleware);
app.use(express.json({ limit: '128kb' }));
app.use(express.static(DIST_DIR));

function extractApiKey(req) {
  const direct = req.get('x-api-key');
  if (direct) return direct.trim();
  const auth = req.get('authorization') || '';
  if (auth.toLowerCase().startsWith('bearer ')) {
    return auth.slice(7).trim();
  }
  return '';
}

function getBaseUrl(req) {
  if (PUBLIC_BASE_URL) return PUBLIC_BASE_URL;
  return `${req.protocol}://${req.get('host')}`;
}

// Optional IP allowlist check for public API endpoints
function enforceApiIpAllowlist(req, res, next) {
  const settings = getSettings();
  if (!settings.ipAllowlistEnabled || settings.ipAllowlist.length === 0) {
    return next();
  }
  const clientIp = normalizeClientIp(req.ip || req.socket?.remoteAddress);
  if (!isIpAllowed(clientIp, settings.ipAllowlist)) {
    addLog({
      appName: 'Firewall',
      event: 'ip_blocked',
      status: 'err',
      detail: `Blocked IP ${clientIp}`,
    });
    return res.status(403).json({
      ok: false,
      error: 'Forbidden: client IP is not in the gateway allowlist.',
    });
  }
  return next();
}

// Rate limiters
const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 10,
  standardHeaders: true,
  legacyHeaders: false,
  message: { ok: false, error: 'Too many login attempts. Please wait 15 minutes.' },
});

const sendLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 40,
  standardHeaders: true,
  legacyHeaders: false,
  message: { ok: false, error: 'Too many OTP requests. Please try again later.' },
});

const verifyLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 60,
  standardHeaders: true,
  legacyHeaders: false,
  message: { ok: false, error: 'Too many verification attempts. Please try again later.' },
});

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 15,
  standardHeaders: true,
  legacyHeaders: false,
  message: { ok: false, error: 'Too many pairing requests. Wait a moment and try again.' },
});

async function handleSendOtpForApp(targetApp, rawPhone, res, { isAdminTest = false } = {}) {
  const phone = normalizePhone(rawPhone);
  if (phone.length < 10 || phone.length > 15) {
    return res.status(400).json({
      ok: false,
      error: 'Provide a valid mobile number (e.g. 9876543210 or 919876543210).',
    });
  }

  const settings = getSettings();
  const cooldown = checkRecipientCooldown(phone, settings.recipientCooldownSeconds);
  if (cooldown.limited) {
    return res.status(429).json({
      ok: false,
      error: `Please wait ${cooldown.retryAfter}s before requesting another OTP for this number.`,
      retryAfter: cooldown.retryAfter,
    });
  }

  const otp = generateOtp(targetApp.otpLength);
  const text = renderOtpMessage({
    template: targetApp.messageTemplate,
    appName: targetApp.name,
    otp,
    ttlSeconds: targetApp.otpTtlSeconds,
    otpStyle: targetApp.otpStyle,
    boldOtp: targetApp.boldOtp,
    spintaxEnabled: settings.spintaxEnabled,
  });

  try {
    const result = await sendWhatsAppMessage({ to: phone, text, otp });
    saveOtp(targetApp.id, phone, otp, targetApp.otpTtlSeconds);
    startRecipientCooldown(phone, settings.recipientCooldownSeconds);
    recordAppStat(targetApp.id, 'sent');
    addLog({
      appId: targetApp.id,
      appName: targetApp.name,
      senderLabel: result.senderLabel || '',
      event: 'otp_sent',
      status: 'ok',
      phone,
      detail: `Expires in ${Math.round(targetApp.otpTtlSeconds / 60)}m${result.attempts > 1 ? ` (attempt ${result.attempts})` : ''}`,
    });

    // Security: NEVER expose the OTP or sender phone number in responses
    return res.json({
      ok: true,
      app: targetApp.slug,
      status: 'sent',
      message: `OTP sent to +${phone} on WhatsApp.`,
      expiresIn: targetApp.otpTtlSeconds,
      messageId: result.id,
      attempts: result.attempts || 1,
      ...(isAdminTest && result.senderLabel ? { sender: result.senderLabel } : {}),
    });
  } catch (err) {
    const status = err?.status || 502;
    recordAppStat(targetApp.id, 'failed');
    addLog({
      appId: targetApp.id,
      appName: targetApp.name,
      event: 'send_failed',
      status: 'err',
      phone,
      detail: err?.message || 'Send error',
    });
    // Clearly-typed failure: the caller's own integration can decide whether to show
    // the user a retry button or fall back to another channel (SMS, email, etc).
    return res.status(status).json({
      ok: false,
      status: 'failed',
      error: err?.message || 'Failed to send WhatsApp OTP.',
    });
  }
}

function handleVerifyOtpForApp(targetApp, rawPhone, rawOtp, res) {
  const phone = normalizePhone(rawPhone);
  const otp = String(rawOtp ?? '').replace(/\s+/g, '');

  if (!phone || !otp) {
    return res.status(400).json({ ok: false, error: 'Phone number and OTP are required.' });
  }

  const check = verifyOtp(targetApp.id, phone, otp);
  if (!check.ok) {
    recordAppStat(targetApp.id, 'failed');
    addLog({
      appId: targetApp.id,
      appName: targetApp.name,
      event: 'verify_failed',
      status: 'warn',
      phone,
      detail: check.error,
    });
    return res.status(check.status).json({
      ok: false,
      verified: false,
      error: check.error,
      ...(check.attemptsLeft !== undefined ? { attemptsLeft: check.attemptsLeft } : {}),
    });
  }

  recordAppStat(targetApp.id, 'verified');
  addLog({
    appId: targetApp.id,
    appName: targetApp.name,
    event: 'otp_verified',
    status: 'ok',
    phone,
    detail: 'Verified successfully',
  });
  return res.json({
    ok: true,
    app: targetApp.slug,
    verified: true,
    message: 'OTP verified successfully.',
  });
}

// ---------- Health Endpoints ----------
function healthHandler(_req, res) {
  const wa = getWhatsAppStatus();
  res.json({
    ok: true,
    service: 'otpkite',
    provider: wa.provider,
    whatsappReady: wa.ready,
    activeSenders: wa.activeCount,
    totalSenders: wa.totalCount,
    status: wa.status,
  });
}
app.get('/health', healthHandler);
app.get('/api/health', healthHandler);

// ---------- Admin Auth Endpoints (Public) ----------
app.get('/api/admin/auth/status', (req, res) => {
  res.json({ ok: true, ...getAuthStatusForRequest(req) });
});

app.post('/api/admin/auth/login', loginLimiter, (req, res) => {
  if (isProductionMissingPassword()) {
    return res.status(503).json({
      ok: false,
      error: 'Server misconfigured: ADMIN_PASSWORD must be configured in production.',
    });
  }

  if (!isAdminPasswordConfigured()) {
    return res.json({ ok: true, required: false, authenticated: true });
  }

  const clientIp = normalizeClientIp(req.ip || req.socket?.remoteAddress);
  const lock = checkLoginLockout(clientIp);
  if (lock.locked) {
    return res.status(429).json({
      ok: false,
      error: `Account temporarily locked due to failed attempts. Retry in ${lock.retryAfterSeconds}s.`,
      retryAfter: lock.retryAfterSeconds,
    });
  }

  const password = req.body?.password || '';
  if (!verifyAdminPassword(password)) {
    recordFailedLogin(clientIp);
    addLog({
      appName: 'Admin Auth',
      event: 'admin_login_failed',
      status: 'err',
      detail: `Failed login from ${clientIp}`,
    });
    return res.status(401).json({ ok: false, error: 'Invalid admin password.' });
  }

  clearFailedLogins(clientIp);

  // If TOTP 2FA is enabled, the password alone isn't enough: issue a short-lived
  // "pending" token and require a valid 6-digit code before a real session is created.
  const security = getAdminSecurity();
  if (security.totpEnabled && security.totpSecret) {
    const pre = signPreAuthToken();
    addLog({
      appName: 'Admin Auth',
      event: 'admin_login_password_ok',
      status: 'ok',
      detail: `Password verified from ${clientIp}, awaiting 2FA code`,
    });
    return res.json({
      ok: true,
      otpRequired: true,
      preAuthToken: pre.token,
      expiresAt: pre.expiresAt,
    });
  }

  const session = signAdminToken();
  setSessionCookie(res, session.token, session.maxAgeMs);
  addLog({
    appName: 'Admin Auth',
    event: 'admin_login',
    status: 'ok',
    detail: `Signed in from ${clientIp}`,
  });

  return res.json({
    ok: true,
    authenticated: true,
    token: session.token,
    expiresAt: session.expiresAt,
  });
});

app.post('/api/admin/auth/verify-2fa', loginLimiter, (req, res) => {
  const clientIp = normalizeClientIp(req.ip || req.socket?.remoteAddress);
  const lock = checkLoginLockout(clientIp);
  if (lock.locked) {
    return res.status(429).json({
      ok: false,
      error: `Account temporarily locked due to failed attempts. Retry in ${lock.retryAfterSeconds}s.`,
      retryAfter: lock.retryAfterSeconds,
    });
  }

  const { preAuthToken, code } = req.body || {};
  if (!verifyPreAuthToken(preAuthToken)) {
    return res.status(401).json({ ok: false, error: 'Your sign-in attempt expired. Please log in again.' });
  }

  const security = getAdminSecurity();
  if (!security.totpEnabled || !security.totpSecret || !verifyTotpToken(security.totpSecret, code)) {
    recordFailedLogin(clientIp);
    addLog({
      appName: 'Admin Auth',
      event: 'admin_2fa_failed',
      status: 'err',
      detail: `Invalid 2FA code from ${clientIp}`,
    });
    return res.status(401).json({ ok: false, error: 'Invalid or expired authentication code.' });
  }

  clearFailedLogins(clientIp);
  const session = signAdminToken();
  setSessionCookie(res, session.token, session.maxAgeMs);
  addLog({
    appName: 'Admin Auth',
    event: 'admin_login',
    status: 'ok',
    detail: `Signed in (2FA) from ${clientIp}`,
  });
  return res.json({ ok: true, authenticated: true, token: session.token, expiresAt: session.expiresAt });
});

app.post('/api/admin/auth/logout', (req, res) => {
  const token = extractAdminToken(req);
  if (token) revokeAdminToken(token);
  clearSessionCookie(res);
  res.json({ ok: true });
});

// ---------- Public Protected API v1 (Strictly requires x-api-key) ----------
function authenticateAppSlug(req, res, next) {
  const providedKey = extractApiKey(req);
  const targetApp = getAppBySlug(req.params.slug);
  const matchedKey = providedKey && targetApp ? verifyAppApiKey(targetApp, providedKey) : null;

  if (!matchedKey) {
    addLog({
      appId: targetApp?.id || null,
      appName: targetApp?.name || req.params.slug || 'Unknown',
      event: 'invalid_key',
      status: 'err',
      detail: providedKey ? 'Invalid API key' : 'Missing API key',
    });
    return res.status(401).json({
      ok: false,
      error: 'Unauthorized: invalid or missing API key for this endpoint.',
    });
  }

  req.targetApp = targetApp;
  req.matchedApiKey = matchedKey;
  return next();
}

function authenticateByKeyOnly(req, res, next) {
  const providedKey = extractApiKey(req);
  const targetApp = findAppByApiKey(providedKey);

  if (!targetApp) {
    addLog({
      appName: 'Gateway',
      event: 'invalid_key',
      status: 'err',
      detail: providedKey ? 'Invalid API key' : 'Missing API key',
    });
    return res.status(401).json({
      ok: false,
      error: 'Unauthorized: invalid or missing x-api-key.',
    });
  }

  req.targetApp = targetApp;
  return next();
}

app.post('/api/v1/apps/:slug/send-otp', enforceApiIpAllowlist, sendLimiter, authenticateAppSlug, (req, res) => {
  handleSendOtpForApp(req.targetApp, req.body?.phone, res);
});

app.post('/api/v1/apps/:slug/verify-otp', enforceApiIpAllowlist, verifyLimiter, authenticateAppSlug, (req, res) => {
  handleVerifyOtpForApp(req.targetApp, req.body?.phone, req.body?.otp, res);
});

app.post('/api/v1/send-otp', enforceApiIpAllowlist, sendLimiter, authenticateByKeyOnly, (req, res) => {
  handleSendOtpForApp(req.targetApp, req.body?.phone, res);
});

app.post('/api/v1/verify-otp', enforceApiIpAllowlist, verifyLimiter, authenticateByKeyOnly, (req, res) => {
  handleVerifyOtpForApp(req.targetApp, req.body?.phone, req.body?.otp, res);
});

// ---------- Protected Admin Dashboard API ----------
app.get('/api/admin/overview', requireAdminAuth, (req, res) => {
  res.json({
    ok: true,
    baseUrl: getBaseUrl(req),
    passwordProtected: isAdminPasswordConfigured(),
    defaultTemplate: DEFAULT_TEMPLATE,
    whatsapp: getWhatsAppStatus(),
    pool: getSenderPoolSnapshot(),
    settings: getSettings(),
    stats: getSummaryStats(),
    apps: listApps(),
    logs: listLogs(50),
    totpEnabled: Boolean(getAdminSecurity().totpEnabled),
  });
});

// Multi-Sender Pool Management
app.get('/api/admin/senders', requireAdminAuth, (_req, res) => {
  res.json({ ok: true, pool: getSenderPoolSnapshot(), whatsapp: getWhatsAppStatus() });
});

app.post('/api/admin/senders', requireAdminAuth, authLimiter, async (req, res) => {
  try {
    const result = await addAndPairSender({
      label: req.body?.label,
      phone: req.body?.phone,
    });
    res.status(201).json({ ok: true, ...result, whatsapp: getWhatsAppStatus() });
  } catch (err) {
    res.status(err.status || 500).json({
      ok: false,
      error: err?.message || 'Failed to add and pair sender.',
    });
  }
});

app.post('/api/admin/senders/:id/pair', requireAdminAuth, authLimiter, async (req, res) => {
  try {
    const result = await pairExistingSender(req.params.id, req.body?.phone);
    res.json({ ok: true, ...result, whatsapp: getWhatsAppStatus() });
  } catch (err) {
    res.status(err.status || 500).json({
      ok: false,
      error: err?.message || 'Failed to generate pairing code.',
    });
  }
});

app.patch('/api/admin/senders/:id', requireAdminAuth, async (req, res) => {
  try {
    let pool = null;
    if (typeof req.body?.paused === 'boolean') {
      pool = await toggleSenderPause(req.params.id, req.body.paused);
    }
    if (req.body?.label !== undefined) {
      pool = await updateSenderLabel(req.params.id, req.body.label);
    }
    res.json({ ok: true, pool: pool || getSenderPoolSnapshot(), whatsapp: getWhatsAppStatus() });
  } catch (err) {
    res.status(err.status || 400).json({ ok: false, error: err?.message || 'Update failed.' });
  }
});

app.delete('/api/admin/senders/:id', requireAdminAuth, async (req, res) => {
  try {
    const pool = await removeSender(req.params.id);
    res.json({ ok: true, pool, whatsapp: getWhatsAppStatus() });
  } catch (err) {
    res.status(err.status || 400).json({ ok: false, error: err?.message || 'Delete failed.' });
  }
});

// Settings (Anti-ban & Security)
app.get('/api/admin/settings', requireAdminAuth, (_req, res) => {
  res.json({ ok: true, settings: getSettings() });
});

app.patch('/api/admin/settings', requireAdminAuth, (req, res) => {
  const settings = updateSettings(req.body || {});
  addLog({
    appName: 'Security',
    event: 'settings_updated',
    status: 'ok',
    detail: 'Updated anti-ban / security settings',
  });
  res.json({ ok: true, settings });
});

// Apps Management
app.get('/api/admin/apps', requireAdminAuth, (_req, res) => {
  res.json({ ok: true, apps: listApps() });
});

app.post('/api/admin/apps', requireAdminAuth, (req, res) => {
  try {
    const result = createApp(req.body);
    addLog({
      appId: result.app.id,
      appName: result.app.name,
      event: 'app_created',
      status: 'ok',
      detail: `Endpoint /api/v1/apps/${result.app.slug}`,
    });
    res.status(201).json({ ok: true, ...result });
  } catch (err) {
    res.status(err.status || 400).json({ ok: false, error: err.message });
  }
});

app.patch('/api/admin/apps/:id', requireAdminAuth, (req, res) => {
  try {
    const updated = updateApp(req.params.id, req.body);
    addLog({
      appId: updated.id,
      appName: updated.name,
      event: 'app_updated',
      status: 'ok',
      detail: 'Updated settings or message template',
    });
    res.json({ ok: true, app: updated });
  } catch (err) {
    res.status(err.status || 400).json({ ok: false, error: err.message });
  }
});

app.post('/api/admin/apps/:id/keys', requireAdminAuth, (req, res) => {
  try {
    const result = createApiKeyForApp(req.params.id, req.body?.name);
    addLog({
      appId: result.app.id,
      appName: result.app.name,
      event: 'key_created',
      status: 'ok',
      detail: `Created key "${result.key.name}"`,
    });
    res.status(201).json({ ok: true, ...result });
  } catch (err) {
    res.status(err.status || 400).json({ ok: false, error: err.message });
  }
});

app.delete('/api/admin/apps/:id/keys/:keyId', requireAdminAuth, (req, res) => {
  try {
    const result = revokeApiKeyForApp(req.params.id, req.params.keyId);
    addLog({
      appId: result.app.id,
      appName: result.app.name,
      event: 'key_revoked',
      status: 'warn',
      detail: `Revoked key "${result.removedKey.name}"`,
    });
    res.json({ ok: true, ...result });
  } catch (err) {
    res.status(err.status || 400).json({ ok: false, error: err.message });
  }
});

app.post('/api/admin/apps/:id/rotate-key', requireAdminAuth, (req, res) => {
  try {
    const result = rotateApiKey(req.params.id);
    addLog({
      appId: result.app.id,
      appName: result.app.name,
      event: 'key_rotated',
      status: 'warn',
      detail: 'Previous API key revoked',
    });
    res.json({ ok: true, ...result });
  } catch (err) {
    res.status(err.status || 400).json({ ok: false, error: err.message });
  }
});

app.delete('/api/admin/apps/:id', requireAdminAuth, (req, res) => {
  try {
    const removed = deleteApp(req.params.id);
    addLog({
      appName: removed.name,
      event: 'app_deleted',
      status: 'warn',
      detail: `Removed /api/v1/apps/${removed.slug}`,
    });
    res.json({ ok: true, app: removed });
  } catch (err) {
    res.status(err.status || 400).json({ ok: false, error: err.message });
  }
});

// Dashboard Test Console endpoints
app.post('/api/admin/apps/:id/test-send-otp', requireAdminAuth, sendLimiter, (req, res) => {
  const targetApp = getAppById(req.params.id);
  if (!targetApp) {
    return res.status(404).json({ ok: false, error: 'App not found.' });
  }
  handleSendOtpForApp(targetApp, req.body?.phone, res, { isAdminTest: true });
});

app.post('/api/admin/apps/:id/test-verify-otp', requireAdminAuth, verifyLimiter, (req, res) => {
  const targetApp = getAppById(req.params.id);
  if (!targetApp) {
    return res.status(404).json({ ok: false, error: 'App not found.' });
  }
  handleVerifyOtpForApp(targetApp, req.body?.phone, req.body?.otp, res);
});

app.get('/api/admin/logs', requireAdminAuth, (_req, res) => {
  res.json({ ok: true, logs: listLogs(50), stats: getSummaryStats() });
});

// ---------- Admin Security: TOTP 2FA ----------
app.get('/api/admin/security/status', requireAdminAuth, (_req, res) => {
  const security = getAdminSecurity();
  res.json({ ok: true, totpEnabled: Boolean(security.totpEnabled) });
});

// Step 1: generate a new (not-yet-active) secret for the admin to scan/enter.
app.post('/api/admin/security/2fa/setup', requireAdminAuth, authLimiter, (_req, res) => {
  const secret = generateTotpSecret();
  // Stored but left disabled until the admin proves they captured it correctly (enable step).
  setAdminSecurity({ totpEnabled: false, totpSecretPending: secret });
  res.json({
    ok: true,
    secret,
    otpauthUri: buildOtpauthUri(secret),
  });
});

// Step 2: confirm the admin's authenticator app produces a matching code, then turn it on.
app.post('/api/admin/security/2fa/enable', requireAdminAuth, authLimiter, (req, res) => {
  const security = getAdminSecurity();
  const pendingSecret = security.totpSecretPending;
  if (!pendingSecret) {
    return res.status(400).json({ ok: false, error: 'Start 2FA setup first.' });
  }
  const code = req.body?.code;
  if (!verifyTotpToken(pendingSecret, code)) {
    return res.status(400).json({ ok: false, error: 'That code did not match. Check your authenticator app and try again.' });
  }
  setAdminSecurity({ totpEnabled: true, totpSecret: pendingSecret, totpSecretPending: null });
  addLog({ appName: 'Admin Auth', event: 'admin_2fa_enabled', status: 'ok', detail: 'Two-factor authentication enabled' });
  res.json({ ok: true, totpEnabled: true });
});

// Disabling requires the current password again, so a hijacked (already-logged-in)
// browser tab alone can't silently turn 2FA off.
app.post('/api/admin/security/2fa/disable', requireAdminAuth, authLimiter, (req, res) => {
  if (isAdminPasswordConfigured() && !verifyAdminPassword(req.body?.password || '')) {
    return res.status(401).json({ ok: false, error: 'Incorrect admin password.' });
  }
  setAdminSecurity({ totpEnabled: false, totpSecret: null, totpSecretPending: null });
  addLog({ appName: 'Admin Auth', event: 'admin_2fa_disabled', status: 'warn', detail: 'Two-factor authentication disabled' });
  res.json({ ok: true, totpEnabled: false });
});

// ---------- Backups (SQLite DB + WhatsApp sessions) ----------
app.get('/api/admin/backups', requireAdminAuth, (_req, res) => {
  res.json({ ok: true, backups: listBackups(), intervalHours: Number(process.env.BACKUP_INTERVAL_HOURS || 6) });
});

app.post('/api/admin/backups/run', requireAdminAuth, authLimiter, async (_req, res) => {
  try {
    const result = await runBackup();
    addLog({ appName: 'Backups', event: 'backup_run', status: 'ok', detail: `${result.files.length} file(s) written` });
    res.json({ ok: true, ...result, backups: listBackups() });
  } catch (err) {
    res.status(500).json({ ok: false, error: err?.message || 'Backup failed.' });
  }
});

app.get('/api/admin/backups/download/:name', requireAdminAuth, (req, res) => {
  const full = resolveBackupPath(req.params.name);
  if (!full) {
    return res.status(404).json({ ok: false, error: 'Backup file not found.' });
  }
  res.download(full);
});

app.use('/api', (_req, res) => {
  res.status(404).json({ ok: false, error: 'API route not found.' });
});

app.get('*', (_req, res) => {
  res.sendFile(path.join(DIST_DIR, 'index.html'));
});

app.listen(PORT, () => {
  console.log(`OTPKite running on port ${PORT} (env: ${process.env.NODE_ENV || 'development'})`);
  initWhatsApp().catch((err) => console.error('WhatsApp startup failed:', err));
  startBackupScheduler();
});
