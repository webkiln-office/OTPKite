import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { fileURLToPath } from 'node:url';
import { sqlite } from './store.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');
const DATA_DIR = path.join(ROOT_DIR, 'data');
const AUTH_ROOT_DIR = path.join(ROOT_DIR, 'auth_info');
const BACKUP_DIR = path.join(DATA_DIR, 'backups');

const RETENTION_COUNT = Math.max(1, Number(process.env.BACKUP_RETENTION_COUNT || 14));
const INTERVAL_HOURS = Math.max(1, Number(process.env.BACKUP_INTERVAL_HOURS || 6));

function ensureDir(dir) {
  if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
}

function timestampSlug() {
  return new Date().toISOString().replace(/[:.]/g, '-');
}

// Bundle every file under auth_info/ (WhatsApp session creds) into one gzip-compressed
// JSON blob. These files are small (a few KB each per sender) so this is cheap.
function snapshotAuthInfo() {
  const bundle = {};
  if (fs.existsSync(AUTH_ROOT_DIR)) {
    const walk = (dir, prefix = '') => {
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        const full = path.join(dir, entry.name);
        const rel = prefix ? `${prefix}/${entry.name}` : entry.name;
        if (entry.isDirectory()) {
          walk(full, rel);
        } else if (entry.isFile()) {
          bundle[rel] = fs.readFileSync(full).toString('base64');
        }
      }
    };
    walk(AUTH_ROOT_DIR);
  }
  return Buffer.from(JSON.stringify(bundle));
}

export async function runBackup() {
  ensureDir(BACKUP_DIR);
  const slug = timestampSlug();
  const results = { ts: new Date().toISOString(), files: [] };

  // 1. SQLite: use the library's own atomic online-backup API (safe even while the
  //    server keeps writing — this is the whole point of using a real DB engine).
  // better-sqlite3's .backup() is asynchronous (it returns a Promise), so it MUST be
  // awaited — reading the file before it resolves would see a partial/empty copy.
  const dbBackupPath = path.join(BACKUP_DIR, `db-${slug}.sqlite`);
  await sqlite.backup(dbBackupPath);
  results.files.push({ name: path.basename(dbBackupPath), kind: 'database', size: fs.statSync(dbBackupPath).size });

  // 2. WhatsApp session credentials (auth_info/), gzip-compressed.
  const authJson = snapshotAuthInfo();
  if (authJson.length > 2) {
    const authBackupPath = path.join(BACKUP_DIR, `auth-${slug}.json.gz`);
    fs.writeFileSync(authBackupPath, zlib.gzipSync(authJson));
    results.files.push({
      name: path.basename(authBackupPath),
      kind: 'whatsapp-sessions',
      size: fs.statSync(authBackupPath).size,
    });
  }

  pruneOldBackups();
  return results;
}

function pruneOldBackups() {
  if (!fs.existsSync(BACKUP_DIR)) return;
  for (const kindPrefix of ['db-', 'auth-']) {
    const files = fs
      .readdirSync(BACKUP_DIR)
      .filter((f) => f.startsWith(kindPrefix))
      .map((f) => ({ name: f, mtime: fs.statSync(path.join(BACKUP_DIR, f)).mtimeMs }))
      .sort((a, b) => b.mtime - a.mtime);
    for (const extra of files.slice(RETENTION_COUNT)) {
      try {
        fs.unlinkSync(path.join(BACKUP_DIR, extra.name));
      } catch {
        // ignore — will be retried next cycle
      }
    }
  }
}

export function listBackups() {
  if (!fs.existsSync(BACKUP_DIR)) return [];
  return fs
    .readdirSync(BACKUP_DIR)
    .map((name) => {
      const full = path.join(BACKUP_DIR, name);
      const stat = fs.statSync(full);
      return {
        name,
        kind: name.startsWith('db-') ? 'database' : name.startsWith('auth-') ? 'whatsapp-sessions' : 'other',
        sizeBytes: stat.size,
        createdAt: stat.mtime.toISOString(),
      };
    })
    .sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt));
}

// Resolve a backup file name to a safe absolute path (prevents path traversal).
export function resolveBackupPath(name) {
  const safeName = path.basename(String(name || ''));
  if (!safeName || safeName !== name) return null;
  const full = path.join(BACKUP_DIR, safeName);
  if (!full.startsWith(BACKUP_DIR)) return null;
  if (!fs.existsSync(full)) return null;
  return full;
}

let scheduled = false;
export function startBackupScheduler() {
  if (scheduled) return;
  scheduled = true;
  // One shortly after boot (lets the first app/sender get created first), then on a
  // fixed interval. Errors are logged but never crash the server.
  setTimeout(() => safeRunBackup(), 60_000).unref();
  setInterval(() => safeRunBackup(), INTERVAL_HOURS * 60 * 60 * 1000).unref();
}

async function safeRunBackup() {
  try {
    const result = await runBackup();
    console.log(`[OTPKite] Backup complete: ${result.files.map((f) => f.name).join(', ') || 'nothing to back up yet'}`);
  } catch (err) {
    console.error('[OTPKite] Backup failed:', err?.message || err);
  }
}
