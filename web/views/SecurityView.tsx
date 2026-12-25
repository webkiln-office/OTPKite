import { useEffect, useState, type FormEvent } from 'react';
import { Database, Download, KeyRound, Lock, RefreshCw, ShieldCheck, ShieldOff } from 'lucide-react';
import { ApiError, apiRequest } from '../lib/api';
import { cn } from '../lib/utils';
import type { BackupInfo } from '../types';

interface SecurityViewProps {
  totpEnabled: boolean;
  onTotpStateChanged: () => void;
  onCopied: (msg: string) => void;
}

function formatBytes(bytes: number) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

export function SecurityView({ totpEnabled, onTotpStateChanged, onCopied }: SecurityViewProps) {
  // ---- 2FA state ----
  const [setupSecret, setSetupSecret] = useState('');
  const [setupUri, setSetupUri] = useState('');
  const [setupBusy, setSetupBusy] = useState(false);
  const [enableCode, setEnableCode] = useState('');
  const [enableBusy, setEnableBusy] = useState(false);
  const [enableError, setEnableError] = useState('');
  const [disablePassword, setDisablePassword] = useState('');
  const [disableBusy, setDisableBusy] = useState(false);
  const [disableError, setDisableError] = useState('');
  const [showDisableForm, setShowDisableForm] = useState(false);

  // ---- Backups state ----
  const [backups, setBackups] = useState<BackupInfo[]>([]);
  const [backupsLoading, setBackupsLoading] = useState(true);
  const [backupRunning, setBackupRunning] = useState(false);
  const [intervalHours, setIntervalHours] = useState(6);

  const loadBackups = async () => {
    setBackupsLoading(true);
    try {
      const res = await apiRequest<{ ok: boolean; backups: BackupInfo[]; intervalHours: number }>(
        '/api/admin/backups'
      );
      setBackups(res.backups || []);
      setIntervalHours(res.intervalHours || 6);
    } catch {
      // non-fatal — the list just stays empty
    } finally {
      setBackupsLoading(false);
    }
  };

  useEffect(() => {
    loadBackups();
  }, []);

  const startSetup = async () => {
    setSetupBusy(true);
    setEnableError('');
    try {
      const res = await apiRequest<{ ok: boolean; secret: string; otpauthUri: string }>(
        '/api/admin/security/2fa/setup',
        { method: 'POST' }
      );
      setSetupSecret(res.secret);
      setSetupUri(res.otpauthUri);
    } catch (err) {
      onCopied(err instanceof Error ? err.message : 'Could not start 2FA setup.');
    } finally {
      setSetupBusy(false);
    }
  };

  const handleEnable = async (e: FormEvent) => {
    e.preventDefault();
    setEnableBusy(true);
    setEnableError('');
    try {
      await apiRequest('/api/admin/security/2fa/enable', {
        method: 'POST',
        body: JSON.stringify({ code: enableCode }),
      });
      setSetupSecret('');
      setSetupUri('');
      setEnableCode('');
      onTotpStateChanged();
      onCopied('Two-factor authentication enabled.');
    } catch (err) {
      setEnableError(err instanceof ApiError ? err.message : 'Could not verify that code.');
    } finally {
      setEnableBusy(false);
    }
  };

  const handleDisable = async (e: FormEvent) => {
    e.preventDefault();
    setDisableBusy(true);
    setDisableError('');
    try {
      await apiRequest('/api/admin/security/2fa/disable', {
        method: 'POST',
        body: JSON.stringify({ password: disablePassword }),
      });
      setDisablePassword('');
      setShowDisableForm(false);
      onTotpStateChanged();
      onCopied('Two-factor authentication disabled.');
    } catch (err) {
      setDisableError(err instanceof ApiError ? err.message : 'Could not disable 2FA.');
    } finally {
      setDisableBusy(false);
    }
  };

  const runBackupNow = async () => {
    setBackupRunning(true);
    try {
      await apiRequest('/api/admin/backups/run', { method: 'POST' });
      await loadBackups();
      onCopied('Backup created.');
    } catch (err) {
      onCopied(err instanceof Error ? err.message : 'Backup failed.');
    } finally {
      setBackupRunning(false);
    }
  };

  const downloadBackup = (name: string) => {
    // The admin session cookie (set at login) rides along automatically, so this
    // works the same way a normal authenticated navigation would.
    window.open(`/api/admin/backups/download/${encodeURIComponent(name)}`, '_blank');
  };

  return (
    <div className="flex flex-col gap-5">
      {/* ---------------- 2FA ---------------- */}
      <section className="rounded-2xl border border-zinc-200 bg-white p-5">
        <div className="flex items-center gap-2.5">
          <div
            className={cn(
              'grid size-9 place-items-center rounded-lg',
              totpEnabled ? 'bg-emerald-50 text-emerald-600' : 'bg-zinc-100 text-zinc-500'
            )}
          >
            {totpEnabled ? <ShieldCheck className="size-4.5" /> : <ShieldOff className="size-4.5" />}
          </div>
          <div>
            <h2 className="m-0 text-[15px] font-bold text-zinc-900">Two-Factor Authentication</h2>
            <p className="m-0 text-[12.5px] text-zinc-500">
              {totpEnabled
                ? 'Enabled — an authenticator code is required at every login.'
                : 'Add an authenticator-app code on top of your admin password.'}
            </p>
          </div>
        </div>

        {totpEnabled ? (
          <div className="mt-4">
            {!showDisableForm ? (
              <button
                type="button"
                onClick={() => setShowDisableForm(true)}
                className="rounded-lg border border-red-200 bg-red-50 px-3.5 py-2 text-[13px] font-semibold text-red-700 hover:bg-red-100"
              >
                Disable 2FA
              </button>
            ) : (
              <form onSubmit={handleDisable} className="flex max-w-xs flex-col gap-2.5">
                <label className="text-[12.5px] font-medium text-zinc-600">
                  Confirm your admin password to disable 2FA
                </label>
                <input
                  type="password"
                  required
                  value={disablePassword}
                  onChange={(e) => setDisablePassword(e.target.value)}
                  className="w-full rounded-lg border border-zinc-300 px-3 py-2 text-[13.5px]"
                  placeholder="Admin password"
                />
                <div className="flex gap-2">
                  <button
                    type="submit"
                    disabled={disableBusy}
                    className="rounded-lg bg-red-600 px-3.5 py-2 text-[13px] font-semibold text-white hover:bg-red-700 disabled:opacity-55"
                  >
                    {disableBusy ? 'Disabling…' : 'Confirm Disable'}
                  </button>
                  <button
                    type="button"
                    onClick={() => setShowDisableForm(false)}
                    className="rounded-lg border border-zinc-300 px-3.5 py-2 text-[13px] font-medium text-zinc-600"
                  >
                    Cancel
                  </button>
                </div>
                {disableError && <p className="m-0 text-[12.5px] font-medium text-red-600">{disableError}</p>}
              </form>
            )}
          </div>
        ) : !setupSecret ? (
          <button
            type="button"
            onClick={startSetup}
            disabled={setupBusy}
            className="mt-4 flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3.5 py-2 text-[13px] font-semibold text-white hover:bg-emerald-700 disabled:opacity-55"
          >
            <Lock className="size-3.5" />
            {setupBusy ? 'Generating…' : 'Set Up 2FA'}
          </button>
        ) : (
          <div className="mt-4 flex flex-col gap-3">
            <div className="rounded-lg border border-zinc-200 bg-zinc-50 p-3.5">
              <p className="m-0 text-[12.5px] text-zinc-600">
                In your authenticator app (Google Authenticator, Authy, 1Password, etc.), choose
                <span className="font-semibold"> “Enter a setup key”</span> and paste this secret:
              </p>
              <code className="mt-2 block break-all rounded-md bg-white px-2.5 py-2 text-[13px] font-semibold text-zinc-900">
                {setupSecret}
              </code>
            </div>
            <form onSubmit={handleEnable} className="flex max-w-xs flex-col gap-2.5">
              <label className="text-[12.5px] font-medium text-zinc-600">
                Enter the 6-digit code it generates to confirm
              </label>
              <input
                type="text"
                inputMode="numeric"
                maxLength={6}
                required
                value={enableCode}
                onChange={(e) => setEnableCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
                placeholder="123456"
                className="w-full rounded-lg border border-zinc-300 px-3 py-2 text-center text-[16px] tracking-[0.25em]"
              />
              <button
                type="submit"
                disabled={enableBusy || enableCode.length !== 6}
                className="flex items-center justify-center gap-1.5 rounded-lg bg-emerald-600 px-3.5 py-2 text-[13px] font-semibold text-white hover:bg-emerald-700 disabled:opacity-55"
              >
                <KeyRound className="size-3.5" />
                {enableBusy ? 'Confirming…' : 'Confirm & Enable'}
              </button>
              {enableError && <p className="m-0 text-[12.5px] font-medium text-red-600">{enableError}</p>}
            </form>
          </div>
        )}
      </section>

      {/* ---------------- Backups ---------------- */}
      <section className="rounded-2xl border border-zinc-200 bg-white p-5">
        <div className="flex items-center justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <div className="grid size-9 place-items-center rounded-lg bg-sky-50 text-sky-600">
              <Database className="size-4.5" />
            </div>
            <div>
              <h2 className="m-0 text-[15px] font-bold text-zinc-900">Backups</h2>
              <p className="m-0 text-[12.5px] text-zinc-500">
                Database + WhatsApp sessions, automatic every {intervalHours}h.
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={runBackupNow}
            disabled={backupRunning}
            className="flex items-center gap-1.5 rounded-lg border border-zinc-300 px-3 py-2 text-[12.5px] font-semibold text-zinc-700 hover:bg-zinc-50 disabled:opacity-55"
          >
            <RefreshCw className={cn('size-3.5', backupRunning && 'animate-spin')} />
            {backupRunning ? 'Running…' : 'Back up now'}
          </button>
        </div>

        <div className="mt-4 flex flex-col gap-1.5">
          {backupsLoading ? (
            <p className="m-0 text-[12.5px] text-zinc-400">Loading…</p>
          ) : backups.length === 0 ? (
            <p className="m-0 text-[12.5px] text-zinc-400">
              No backups yet — the first automatic one runs shortly after the server starts.
            </p>
          ) : (
            backups.map((b) => (
              <div
                key={b.name}
                className="flex items-center justify-between gap-3 rounded-lg border border-zinc-100 bg-zinc-50/60 px-3 py-2"
              >
                <div className="min-w-0">
                  <p className="m-0 truncate text-[12.5px] font-semibold text-zinc-800">{b.name}</p>
                  <p className="m-0 text-[11.5px] text-zinc-500">
                    {b.kind === 'database' ? 'Database' : b.kind === 'whatsapp-sessions' ? 'WhatsApp sessions' : 'File'}
                    {' · '}
                    {formatBytes(b.sizeBytes)} · {new Date(b.createdAt).toLocaleString()}
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => downloadBackup(b.name)}
                  className="shrink-0 rounded-lg border border-zinc-300 bg-white p-2 text-zinc-600 hover:bg-zinc-100"
                  title="Download"
                >
                  <Download className="size-3.5" />
                </button>
              </div>
            ))
          )}
        </div>
      </section>
    </div>
  );
}
